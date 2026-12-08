// Package authpolicy turns per-node SSH authentication attempts into local
// alert decisions.
//
// It is a pure component: it never contacts Telegram, never reads SSH logs and
// never touches system state. The integration layer parses logs, calls Observe
// serially and decides how to deliver a notification.
//
// State is bounded: per-source failure windows, per-account recent failures,
// invalid-user absorption tokens and the optional novelty baseline all have
// fixed limits. Expired temporary state is released by a sweep that runs at
// most once per failure window; no goroutines are started.
package authpolicy

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Failure modes.
const (
	// ModeOff computes counters but never asks for a failure notification.
	ModeOff = "off"
	// ModeImmediate asks for a notification on every failure event.
	ModeImmediate = "immediate"
	// ModeAggregate asks for one notification per source and window once the
	// threshold is reached.
	ModeAggregate = "aggregate"
)

// Attempt kinds. Any other kind is ignored.
const (
	KindAccepted    = "accepted"
	KindFailed      = "failed"
	KindInvalidUser = "invalid_user"
)

const (
	// DefaultWindow is the failure window used when Options.Window is zero.
	DefaultWindow = 5 * time.Minute
	// DefaultThreshold is the failure count used when Options.Threshold is zero.
	DefaultThreshold = 5
)

// Options configures a Policy.
type Options struct {
	// FailureMode is ModeOff, ModeImmediate or ModeAggregate. An empty value
	// means ModeOff. Other values are rejected.
	FailureMode string
	// Window bounds failure aggregation and recent-failure lookups. A zero
	// value means DefaultWindow.
	Window time.Duration
	// Threshold is the number of same-source failures that triggers one
	// aggregate notification. A zero value means DefaultThreshold.
	Threshold int
	// Novelty enables learning of per-account source networks and key
	// fingerprints. It requires BaselinePath.
	Novelty bool
	// BaselinePath is the novelty baseline file. The caller owns its parent
	// directory and is responsible for the file's location.
	BaselinePath string
}

// Attempt is one observed authentication event. At is the observation time used
// for all window calculations, which keeps the component testable without a
// wall clock. IP may be IPv4 or IPv4-in-IPv6; it is normalized with Unmap.
type Attempt struct {
	At             time.Time
	User           string
	IP             netip.Addr
	Port           uint16
	PID            int
	Method         string
	KeyFingerprint string
	InvalidUser    bool
	Kind           string
}

// Decision is the outcome of one Attempt.
//
// For failure kinds (KindFailed, KindInvalidUser) FailureCount, FailureUsers,
// FailureWindow and NotifyFailure describe the current per-source window. For
// KindAccepted, RecentFailures reports failures for the same normalized IP and
// account inside Window, and NewNetwork/NewKey classify the source. Counters
// are computed even when ModeOff, so the integration layer may use them
// without enabling delivery.
type Decision struct {
	NotifyFailure  bool
	FailureCount   int
	FailureUsers   []string
	FailureWindow  time.Duration
	RecentFailures int
	NewNetwork     bool
	NewKey         bool
}

// Policy holds all state. Observe is safe for concurrent use, although the
// integration contract calls it serially from one goroutine.
type Policy struct {
	opts         Options
	window       time.Duration
	threshold    int
	novelty      bool
	baselinePath string

	mu        sync.Mutex
	lastSeen  time.Time
	lastSweep time.Time

	failures map[string]*failureWindow
	recent   map[recentKey]*recentWindow
	pending  map[pendingKey]time.Time

	baseline      *baseline
	baselineDirty bool
}

// New validates opts and returns an empty Policy. A negative Window or
// Threshold and an unknown FailureMode are errors. When Novelty is enabled a
// non-empty BaselinePath is required; the baseline is loaded immediately and a
// corrupt or non-private file is reported as an error instead of being
// overwritten.
func New(opts Options) (*Policy, error) {
	switch opts.FailureMode {
	case "":
		opts.FailureMode = ModeOff
	case ModeOff, ModeImmediate, ModeAggregate:
	default:
		return nil, fmt.Errorf("authpolicy: invalid failure mode %q", opts.FailureMode)
	}

	if opts.Window < 0 {
		return nil, errors.New("authpolicy: window must not be negative")
	}
	if opts.Window == 0 {
		opts.Window = DefaultWindow
	}
	if opts.Threshold < 0 {
		return nil, errors.New("authpolicy: threshold must not be negative")
	}
	if opts.Threshold == 0 {
		opts.Threshold = DefaultThreshold
	}
	if opts.Novelty && strings.TrimSpace(opts.BaselinePath) == "" {
		return nil, errors.New("authpolicy: novelty requires a baseline path")
	}

	p := &Policy{
		opts:         opts,
		window:       opts.Window,
		threshold:    opts.Threshold,
		novelty:      opts.Novelty,
		baselinePath: opts.BaselinePath,
		failures:     make(map[string]*failureWindow),
		recent:       make(map[recentKey]*recentWindow),
		pending:      make(map[pendingKey]time.Time),
	}
	if opts.Novelty {
		b, err := loadBaseline(opts.BaselinePath)
		if err != nil {
			return nil, err
		}
		p.baseline = b
	}
	return p, nil
}

// Observe evaluates one attempt.
//
// Window boundaries are half-open: [start, start+Window). An event exactly at
// start+Window opens a new window. Events whose At is not after the latest
// observed time are evaluated at that latest time, so a backwards clock jump or
// out-of-order input cannot create a negative window or bypass the threshold.
//
// Invalid source addresses are ignored. A failure with an empty (or overly
// long) user still contributes to its source counter but is never associated
// with an account. The only errors Observe returns come from persisting the
// novelty baseline; the Decision is still returned in that case.
func (p *Policy) Observe(a Attempt) (Decision, error) {
	switch a.Kind {
	case KindAccepted, KindFailed, KindInvalidUser:
	default:
		return Decision{}, nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	now := a.At
	if p.lastSeen.IsZero() || now.After(p.lastSeen) {
		p.lastSeen = now
	} else {
		now = p.lastSeen
	}
	p.sweep(now)

	switch a.Kind {
	case KindAccepted:
		return p.observeAccepted(a, now)
	case KindInvalidUser:
		d, err := p.observeFailure(a, now)
		p.rememberPendingInvalid(a, now)
		return d, err
	default: // KindFailed
		if p.absorbFailure(a, now) {
			return Decision{}, nil
		}
		return p.observeFailure(a, now)
	}
}

func (p *Policy) observeAccepted(a Attempt, now time.Time) (Decision, error) {
	d := Decision{}
	ip, ok := normalizeIP(a.IP)
	if !ok {
		return d, nil
	}

	user := a.User
	userUsable := user != "" && len(user) <= maxUserLen
	if userUsable {
		d.RecentFailures = p.takeRecent(ip.String(), user, now)
	}

	if p.novelty {
		if userUsable {
			newNetwork, newKey, changed := p.learn(user, ip, a.KeyFingerprint)
			d.NewNetwork, d.NewKey = newNetwork, newKey
			if changed {
				p.baselineDirty = true
			}
		}
		if p.baselineDirty {
			if err := p.saveBaseline(); err != nil {
				return d, err
			}
			p.baselineDirty = false
		}
	}
	return d, nil
}

func (p *Policy) observeFailure(a Attempt, now time.Time) (Decision, error) {
	ip, ok := normalizeIP(a.IP)
	if !ok {
		return Decision{}, nil
	}
	ipKey := ip.String()
	user := a.User
	if len(user) > maxUserLen {
		user = ""
	}

	st := p.failures[ipKey]
	if st == nil || !now.Before(st.start.Add(p.window)) {
		p.ensureFailureCap(now)
		st = &failureWindow{start: now, users: make(map[string]struct{})}
		p.failures[ipKey] = st
	}
	st.count++
	if user != "" && len(st.users) < maxUsersPerIP {
		st.users[user] = struct{}{}
	}

	d := Decision{
		FailureCount:  st.count,
		FailureWindow: p.window,
	}
	switch p.opts.FailureMode {
	case ModeImmediate:
		d.NotifyFailure = true
	case ModeAggregate:
		if st.count >= p.threshold && !st.notified {
			st.notified = true
			d.NotifyFailure = true
		}
	}
	if len(st.users) > 0 {
		d.FailureUsers = sortedUsers(st.users)
	}

	if user != "" {
		p.recordRecent(ipKey, user, now)
	}
	return d, nil
}

// normalizeIP converts a valid address to its unmapped, zoneless form. It
// reports false for the zero Addr (and therefore for unparsable input).
func normalizeIP(addr netip.Addr) (netip.Addr, bool) {
	if !addr.IsValid() {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if addr.Zone() != "" {
		addr = addr.WithZone("")
	}
	return addr, true
}

// sourcePrefix returns the per-account source network: IPv4 /24 and IPv6 /64.
func sourcePrefix(addr netip.Addr) netip.Prefix {
	bits := 64
	if addr.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(addr, bits).Masked()
}
