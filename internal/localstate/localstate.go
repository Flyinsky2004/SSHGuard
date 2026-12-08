// Package localstate keeps a read-only view of observed SSH transports and a
// small, bounded local history for SSHGuard.
//
// The package is deliberately self-contained: it does not read system logs,
// inspect processes, or talk to a network. A daemon-side caller feeds parsed
// events through Store.Observe and calls Store.Refresh periodically; CLI-side
// callers use ReadActive and ReadHistory.
//
// The active snapshot is a heartbeat. ReadActive refuses to treat a snapshot
// as live when it is older than SnapshotTTL, when the caller's clock is behind
// the snapshot timestamp, when the snapshot is corrupt, or when the writer
// shut down cleanly. Open clears the active snapshot but keeps history, so a
// new daemon never resurrects transports it did not observe.
//
// At most MaxActiveSessions transports are retained. When the limit is
// reached the transport with the oldest StartedAt is dropped to make room for
// the new one; the eviction is not reported as a disconnect.
package localstate

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"time"
)

// Event kinds understood by Observe.
const (
	KindAccepted    = "accepted"
	KindFailed      = "failed"
	KindInvalidUser = "invalid_user"
	KindDisconnect  = "disconnect"
)

// Timing contract shared with the integration layer.
const (
	// RefreshInterval is how often the daemon is expected to call Refresh.
	RefreshInterval = 30 * time.Second
	// SnapshotTTL is how long a snapshot remains trustworthy without a refresh.
	SnapshotTTL = 90 * time.Second
)

// Bounds on retained state.
const (
	// MaxActiveSessions bounds the in-memory (and snapshotted) transports.
	MaxActiveSessions = 1024
	// MaxHistoryLimit is the largest value ReadHistory will honour.
	MaxHistoryLimit = 1000
)

// Field length bounds keep history lines small and reject hostile input.
const (
	maxUserLen        = 256
	maxMethodLen      = 64
	maxFingerprintLen = 256
)

// Sentinel errors returned by the package.
var (
	// ErrClosed means the Store was shut down cleanly; its snapshot must not
	// be shown as live state.
	ErrClosed = errors.New("localstate: store is closed")
	// ErrUnavailable means there is no active snapshot to read.
	ErrUnavailable = errors.New("localstate: active snapshot is unavailable")
	// ErrStaleSnapshot means the snapshot has not been refreshed in time.
	ErrStaleSnapshot = errors.New("localstate: active snapshot is stale")
	// ErrTimeWentBackwards means the caller's clock is behind the snapshot.
	ErrTimeWentBackwards = errors.New("localstate: clock went backwards")
	// ErrCorruptSnapshot means the snapshot could not be trusted.
	ErrCorruptSnapshot = errors.New("localstate: active snapshot is corrupt")
	// ErrInvalidEvent means Observe was given an unusable event.
	ErrInvalidEvent = errors.New("localstate: invalid event")
)

// Event is a parsed SSH authentication or transport event. Kind must be one
// of the Kind* constants. IP is the textual address already extracted from
// the authentication event; this package validates it before matching.
type Event struct {
	Kind           string    `json:"kind"`
	At             time.Time `json:"at"`
	User           string    `json:"user,omitempty"`
	IP             string    `json:"ip,omitempty"`
	Port           uint16    `json:"port,omitempty"`
	PID            int       `json:"pid,omitempty"`
	Method         string    `json:"method,omitempty"`
	KeyFingerprint string    `json:"key_fingerprint,omitempty"`
	InvalidUser    bool      `json:"invalid_user,omitempty"`
}

// Session is one observed SSH transport. It is not a claim about any shell,
// SFTP session, or port forward multiplexed over that transport.
type Session struct {
	User      string    `json:"user"`
	IP        string    `json:"ip"`
	Port      uint16    `json:"port"`
	PID       int       `json:"pid"`
	StartedAt time.Time `json:"started_at"`
	Method    string    `json:"method"`
}

// Ended describes a transport that was matched and closed by a disconnect
// event.
type Ended struct {
	Session  Session
	EndedAt  time.Time
	Duration time.Duration
}

// Store is the daemon-side writer. It is intended for use by a single
// goroutine; read-only callers use the package-level functions instead.
type Store struct {
	dir      string
	now      time.Time
	active   map[sessionKey]*Session
	closed   bool
	closeErr error
}

// sessionKey identifies the observed transport tuple used for idempotency. A
// source port belongs to exactly one live transport at a time.
type sessionKey struct {
	user string
	ip   string
	port uint16
}

func keyFor(s Session) sessionKey {
	return sessionKey{user: s.User, ip: s.IP, port: s.Port}
}

// Open initialises a daemon-side store in dir. It creates dir with mode 0700
// when missing, rejects a symlinked or insecure directory and rejects
// symlinked or insecure state files. The active snapshot is cleared; history
// is left untouched.
func Open(dir string, now time.Time) (*Store, error) {
	if dir == "" {
		return nil, fmt.Errorf("localstate: state directory is empty")
	}
	if now.IsZero() {
		return nil, fmt.Errorf("localstate: Open requires a non-zero time")
	}
	if err := ensureStateDir(dir); err != nil {
		return nil, err
	}
	for _, name := range []string{activeFile, historyFile, historyPrevFile} {
		if err := checkPrivateRegularFile(filepath.Join(dir, name)); err != nil {
			return nil, err
		}
	}

	s := &Store{
		dir:    dir,
		now:    now,
		active: make(map[sessionKey]*Session),
	}
	if err := s.writeActiveSnapshot(false); err != nil {
		return nil, err
	}
	return s, nil
}

// Observe processes one event. Accepted events create an active transport;
// failed and invalid-user events are recorded in history only; a disconnect
// closes a matching transport and is recorded in history. It returns the
// closed transport only when a disconnect matched.
//
// Duplicate accepted events and duplicate disconnects are idempotent. An end
// time before the transport start time is ignored. A disconnect is never
// matched by user name or IP alone, and a conflicting PID never matches.
func (s *Store) Observe(e Event) (*Ended, error) {
	if s == nil {
		return nil, fmt.Errorf("localstate: nil store")
	}
	if s.closed {
		return nil, ErrClosed
	}
	if err := validateEvent(&e); err != nil {
		return nil, err
	}

	switch e.Kind {
	case KindAccepted:
		return nil, s.observeAccepted(e)
	case KindFailed, KindInvalidUser:
		// Authentication failures are history only. They must not rewrite the
		// active snapshot or extend its heartbeat.
		return nil, s.appendHistory(e)
	case KindDisconnect:
		return s.observeDisconnect(e)
	default:
		return nil, fmt.Errorf("%w: unknown kind %q", ErrInvalidEvent, e.Kind)
	}
}

// Refresh renews the active snapshot timestamp and rewrites the snapshot. The
// integration layer is expected to call it every RefreshInterval.
func (s *Store) Refresh(now time.Time) error {
	if s == nil {
		return fmt.Errorf("localstate: nil store")
	}
	if s.closed {
		return ErrClosed
	}
	if now.IsZero() {
		return fmt.Errorf("localstate: Refresh requires a non-zero time")
	}
	if now.Before(s.now) {
		return fmt.Errorf("%w: refresh %s is before previous time %s", ErrTimeWentBackwards, now, s.now)
	}
	s.now = now
	return s.writeActiveSnapshot(false)
}

// Close marks the snapshot as closed and does not touch history. It is safe
// to call more than once; the first error is returned on later calls.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	if s.closed {
		return s.closeErr
	}
	s.closed = true
	s.active = nil
	s.closeErr = s.writeActiveSnapshot(true)
	return s.closeErr
}

func (s *Store) observeAccepted(e Event) error {
	key := sessionKey{user: e.User, ip: e.IP, port: e.Port}
	if old, ok := s.active[key]; ok {
		switch {
		case old.PID == 0 || e.PID == 0:
			// Without opposing PIDs the event cannot be distinguished from a
			// duplicate, so stay idempotent.
			changed := false
			if old.PID == 0 && e.PID != 0 {
				old.PID = e.PID
				changed = true
			}
			if old.Method == "" && e.Method != "" {
				old.Method = e.Method
				changed = true
			}
			if changed {
				return s.writeActiveSnapshot(false)
			}
			return nil
		case old.PID == e.PID:
			// Exact duplicate.
			if old.Method == "" && e.Method != "" {
				old.Method = e.Method
				return s.writeActiveSnapshot(false)
			}
			return nil
		default:
			// Same transport tuple with a different sshd PID means the source
			// port was reused. Replace the stale transport; there is no
			// matching disconnect to report.
		}
	} else if len(s.active) >= MaxActiveSessions {
		s.evictOldest()
	}

	s.active[key] = &Session{
		User:      e.User,
		IP:        e.IP,
		Port:      e.Port,
		PID:       e.PID,
		StartedAt: e.At,
		Method:    e.Method,
	}
	if err := s.appendHistory(e); err != nil {
		return err
	}
	return s.writeActiveSnapshot(false)
}

func (s *Store) observeDisconnect(e Event) (*Ended, error) {
	sess, ok := s.matchDisconnect(e)
	if !ok {
		// Unmatched disconnects are ignored, including duplicates.
		return nil, nil
	}

	ended := &Ended{
		Session:  *sess,
		EndedAt:  e.At,
		Duration: e.At.Sub(sess.StartedAt),
	}
	delete(s.active, keyFor(*sess))

	snapErr := s.writeActiveSnapshot(false)
	histErr := s.appendHistory(e)
	if err := errors.Join(snapErr, histErr); err != nil {
		return ended, err
	}
	return ended, nil
}

// matchDisconnect finds at most one transport. It requires both user and IP
// to avoid closing by either dimension alone, treats a known PID conflict as
// a mismatch, and refuses to guess between multiple candidates.
func (s *Store) matchDisconnect(e Event) (*Session, bool) {
	if e.User == "" || e.IP == "" {
		return nil, false
	}

	var match *Session
	for _, sess := range s.active {
		if sess.User != e.User || sess.IP != e.IP {
			continue
		}
		if e.Port != 0 && sess.Port != e.Port {
			continue
		}
		if e.PID != 0 && sess.PID != 0 && sess.PID != e.PID {
			// Port reuse or an unrelated sshd process.
			continue
		}
		if e.At.Before(sess.StartedAt) {
			// An old disconnect must not close a newer transport.
			continue
		}
		if match != nil {
			// Remaining information is not unique, so do not close anything.
			return nil, false
		}
		match = sess
	}
	return match, match != nil
}

func (s *Store) evictOldest() {
	var oldestKey sessionKey
	var oldest *Session
	for key, sess := range s.active {
		if oldest == nil || sess.StartedAt.Before(oldest.StartedAt) {
			oldestKey = key
			oldest = sess
		}
	}
	if oldest != nil {
		delete(s.active, oldestKey)
	}
}

func validateEvent(e *Event) error {
	switch e.Kind {
	case KindAccepted, KindFailed, KindInvalidUser, KindDisconnect:
	default:
		return fmt.Errorf("%w: unknown kind %q", ErrInvalidEvent, e.Kind)
	}
	if e.At.IsZero() {
		return fmt.Errorf("%w: zero timestamp", ErrInvalidEvent)
	}
	if len(e.User) > maxUserLen {
		return fmt.Errorf("%w: user name is too long", ErrInvalidEvent)
	}
	if len(e.Method) > maxMethodLen {
		return fmt.Errorf("%w: method is too long", ErrInvalidEvent)
	}
	if len(e.KeyFingerprint) > maxFingerprintLen {
		return fmt.Errorf("%w: key fingerprint is too long", ErrInvalidEvent)
	}
	if e.PID < 0 {
		return fmt.Errorf("%w: negative PID %d", ErrInvalidEvent, e.PID)
	}
	if e.IP != "" {
		ip := net.ParseIP(e.IP)
		if ip == nil {
			return fmt.Errorf("%w: invalid IP %q", ErrInvalidEvent, e.IP)
		}
		// Normalise so textual IPv6 variants match the same transport.
		e.IP = ip.String()
	}
	if e.Kind == KindAccepted {
		if e.User == "" || e.IP == "" || e.Port == 0 {
			return fmt.Errorf("%w: accepted event needs user, IP and source port", ErrInvalidEvent)
		}
	}
	return nil
}
