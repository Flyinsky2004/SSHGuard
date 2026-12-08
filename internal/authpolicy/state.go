package authpolicy

import (
	"sort"
	"time"
)

// Bounds. They keep memory use predictable when source addresses or account
// strings are controlled by a remote peer.
const (
	maxAggregateIPs     = 4096
	maxUsersPerIP       = 16
	maxRecentKeys       = 8192
	maxPendingInvalid   = 1024
	invalidAbsorbTTL    = 5 * time.Second
	maxUserLen          = 256
	maxNoveltyUsers     = 1024
	maxNetworksPerUser  = 64
	maxKeysPerUser      = 64
	maxBaselineValueLen = 512

	evictionKeepNumerator   = 3
	evictionKeepDenominator = 4
)

type failureWindow struct {
	start    time.Time
	count    int
	notified bool
	users    map[string]struct{}
}

type recentKey struct {
	ip   string
	user string
}

type recentWindow struct {
	start time.Time
	count int
}

type pendingKey struct {
	ip   string
	port uint16
	user string
	pid  int
}

func (p *Policy) recordRecent(ip, user string, now time.Time) {
	key := recentKey{ip: ip, user: user}
	r := p.recent[key]
	if r == nil || !now.Before(r.start.Add(p.window)) {
		p.ensureRecentCap(now)
		r = &recentWindow{start: now}
		p.recent[key] = r
	}
	r.count++
}

// takeRecent returns the number of recent failures for ip+user and consumes the
// record, so a later successful login does not repeat the same count.
func (p *Policy) takeRecent(ip, user string, now time.Time) int {
	key := recentKey{ip: ip, user: user}
	r := p.recent[key]
	if r == nil {
		return 0
	}
	delete(p.recent, key)
	if !now.Before(r.start.Add(p.window)) {
		return 0
	}
	return r.count
}

// rememberPendingInvalid records an invalid_user event that can absorb the
// matching failed line. Only attempts that carry a source port and a non-empty
// user are eligible; without those fields the records cannot be paired safely.
func (p *Policy) rememberPendingInvalid(a Attempt, now time.Time) {
	ip, ok := normalizeIP(a.IP)
	if !ok || a.Port == 0 || a.User == "" || len(a.User) > maxUserLen {
		return
	}
	p.ensurePendingCap(now)
	key := pendingKey{ip: ip.String(), port: a.Port, user: a.User, pid: a.PID}
	p.pending[key] = now.Add(invalidAbsorbTTL)
}

// absorbFailure consumes one pending invalid_user token matching the failed
// line. The token is always removed, so only the immediately following matching
// failure is absorbed and every later real failure is counted.
func (p *Policy) absorbFailure(a Attempt, now time.Time) bool {
	ip, ok := normalizeIP(a.IP)
	if !ok || a.Port == 0 || a.User == "" {
		return false
	}
	key := pendingKey{ip: ip.String(), port: a.Port, user: a.User, pid: a.PID}
	expires, ok := p.pending[key]
	if !ok {
		return false
	}
	delete(p.pending, key)
	return now.Before(expires)
}

// sweep releases expired temporary state. It runs at most once per window, so a
// burst of events does not rescan every table, and it never starts a goroutine.
func (p *Policy) sweep(now time.Time) {
	if !p.lastSweep.IsZero() && now.Sub(p.lastSweep) < p.window {
		return
	}
	p.lastSweep = now
	for ip, st := range p.failures {
		if !now.Before(st.start.Add(p.window)) {
			delete(p.failures, ip)
		}
	}
	for key, r := range p.recent {
		if !now.Before(r.start.Add(p.window)) {
			delete(p.recent, key)
		}
	}
	for key, expires := range p.pending {
		if !now.Before(expires) {
			delete(p.pending, key)
		}
	}
}

func (p *Policy) ensureFailureCap(now time.Time) {
	if len(p.failures) < maxAggregateIPs {
		return
	}
	for ip, st := range p.failures {
		if !now.Before(st.start.Add(p.window)) {
			delete(p.failures, ip)
		}
	}
	if len(p.failures) >= maxAggregateIPs {
		evictTo(p.failures, maxAggregateIPs*evictionKeepNumerator/evictionKeepDenominator, func(st *failureWindow) time.Time {
			return st.start
		})
	}
}

func (p *Policy) ensureRecentCap(now time.Time) {
	if len(p.recent) < maxRecentKeys {
		return
	}
	for key, r := range p.recent {
		if !now.Before(r.start.Add(p.window)) {
			delete(p.recent, key)
		}
	}
	if len(p.recent) >= maxRecentKeys {
		evictTo(p.recent, maxRecentKeys*evictionKeepNumerator/evictionKeepDenominator, func(r *recentWindow) time.Time {
			return r.start
		})
	}
}

func (p *Policy) ensurePendingCap(now time.Time) {
	if len(p.pending) < maxPendingInvalid {
		return
	}
	for key, expires := range p.pending {
		if !now.Before(expires) {
			delete(p.pending, key)
		}
	}
	if len(p.pending) >= maxPendingInvalid {
		evictTo(p.pending, maxPendingInvalid*evictionKeepNumerator/evictionKeepDenominator, func(t time.Time) time.Time {
			return t
		})
	}
}

// evictTo removes the least recently started entries until at most target
// remain. It is only called when a table is full, so its scan cost is
// amortized over many events.
func evictTo[K comparable, V any](m map[K]V, target int, startedAt func(V) time.Time) {
	for len(m) > target {
		var (
			oldestKey K
			oldestAt  time.Time
			found     bool
		)
		for key, value := range m {
			at := startedAt(value)
			if !found || at.Before(oldestAt) {
				oldestKey, oldestAt, found = key, at, true
			}
		}
		if !found {
			return
		}
		delete(m, oldestKey)
	}
}

func sortedUsers(set map[string]struct{}) []string {
	users := make([]string, 0, len(set))
	for user := range set {
		users = append(users, user)
	}
	sort.Strings(users)
	return users
}
