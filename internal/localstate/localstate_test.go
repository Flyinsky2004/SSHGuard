package localstate_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/flyinsky2004/sshguard/internal/localstate"
)

func baseTime() time.Time {
	return time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
}

func openStore(t *testing.T, dir string, now time.Time) *localstate.Store {
	t.Helper()
	s, err := localstate.Open(dir, now)
	if err != nil {
		t.Fatalf("Open(%q): %v", dir, err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func acceptedEvent(at time.Time, user string, port uint16, pid int) localstate.Event {
	return localstate.Event{
		Kind:   localstate.KindAccepted,
		At:     at,
		User:   user,
		IP:     "203.0.113.7",
		Port:   port,
		PID:    pid,
		Method: "publickey",
	}
}

func disconnectEvent(at time.Time, user string, port uint16, pid int) localstate.Event {
	return localstate.Event{
		Kind: localstate.KindDisconnect,
		At:   at,
		User: user,
		IP:   "203.0.113.7",
		Port: port,
		PID:  pid,
	}
}

func TestRestartPreservesHistoryAndClearsActive(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	now := baseTime()

	s := openStore(t, dir, now)
	if _, err := s.Observe(acceptedEvent(now, "alice", 2222, 4242)); err != nil {
		t.Fatalf("Observe accepted: %v", err)
	}
	if _, err := s.Observe(localstate.Event{
		Kind: localstate.KindFailed,
		At:   now.Add(time.Second),
		User: "bob",
		IP:   "198.51.100.9",
	}); err != nil {
		t.Fatalf("Observe failed: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// The closed snapshot must not be reported as live state.
	if _, err := localstate.ReadActive(dir, now); !errors.Is(err, localstate.ErrClosed) {
		t.Fatalf("ReadActive after Close = %v, want ErrClosed", err)
	}

	restarted := openStore(t, dir, now.Add(time.Minute))
	active, err := localstate.ReadActive(dir, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("ReadActive after restart: %v", err)
	}
	if len(active) != 0 {
		t.Fatalf("ReadActive after restart returned %d sessions, want 0", len(active))
	}

	history, err := localstate.ReadHistory(dir, 10)
	if err != nil {
		t.Fatalf("ReadHistory: %v", err)
	}
	if len(history) != 2 {
		t.Fatalf("ReadHistory returned %d events, want 2", len(history))
	}
	if history[0].Kind != localstate.KindFailed || history[1].Kind != localstate.KindAccepted {
		t.Fatalf("history order = %q, %q; want failed, accepted", history[0].Kind, history[1].Kind)
	}
	_ = restarted
}

func TestDuplicateAcceptedAndDisconnectAreIdempotent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	now := baseTime()
	s := openStore(t, dir, now)

	if _, err := s.Observe(acceptedEvent(now, "alice", 2222, 4242)); err != nil {
		t.Fatalf("first accepted: %v", err)
	}
	if _, err := s.Observe(acceptedEvent(now.Add(time.Second), "alice", 2222, 4242)); err != nil {
		t.Fatalf("duplicate accepted: %v", err)
	}
	active, err := localstate.ReadActive(dir, now)
	if err != nil {
		t.Fatalf("ReadActive: %v", err)
	}
	if len(active) != 1 {
		t.Fatalf("active sessions = %d, want 1", len(active))
	}

	ended, err := s.Observe(disconnectEvent(now.Add(5*time.Minute), "alice", 2222, 4242))
	if err != nil {
		t.Fatalf("disconnect: %v", err)
	}
	if ended == nil {
		t.Fatal("matched disconnect returned nil")
	}
	if ended.Duration != 5*time.Minute {
		t.Fatalf("duration = %s, want 5m", ended.Duration)
	}
	again, err := s.Observe(disconnectEvent(now.Add(5*time.Minute), "alice", 2222, 4242))
	if err != nil {
		t.Fatalf("duplicate disconnect: %v", err)
	}
	if again != nil {
		t.Fatal("duplicate disconnect matched a transport")
	}

	history, err := localstate.ReadHistory(dir, 10)
	if err != nil {
		t.Fatalf("ReadHistory: %v", err)
	}
	if len(history) != 2 {
		t.Fatalf("history events = %d, want 2", len(history))
	}
}

func TestUnmatchedDisconnectDoesNotClose(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	now := baseTime()
	s := openStore(t, dir, now)

	if _, err := s.Observe(acceptedEvent(now, "alice", 2222, 42)); err != nil {
		t.Fatalf("accepted: %v", err)
	}

	cases := []localstate.Event{
		disconnectEvent(now.Add(time.Minute), "alice", 2222, 99),                       // PID conflict
		disconnectEvent(now.Add(time.Minute), "bob", 2222, 42),                         // user conflict
		disconnectEvent(now.Add(time.Minute), "alice", 3333, 42),                       // port conflict
		{Kind: localstate.KindDisconnect, At: now.Add(time.Minute), IP: "203.0.113.7"}, // IP alone
		{Kind: localstate.KindDisconnect, At: now.Add(time.Minute), User: "alice"},     // user alone
		disconnectEvent(now.Add(-time.Minute), "alice", 2222, 42),                      // before start
	}
	for i, ev := range cases {
		ended, err := s.Observe(ev)
		if err != nil {
			t.Fatalf("case %d: Observe: %v", i, err)
		}
		if ended != nil {
			t.Fatalf("case %d: unexpected match %+v", i, ended)
		}
	}

	active, err := localstate.ReadActive(dir, now)
	if err != nil {
		t.Fatalf("ReadActive: %v", err)
	}
	if len(active) != 1 {
		t.Fatalf("active sessions = %d, want 1", len(active))
	}
}

func TestSnapshotTTLAndClockChecks(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	now := baseTime()
	s := openStore(t, dir, now)

	refreshed := now.Add(localstate.RefreshInterval)
	if err := s.Refresh(refreshed); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if _, err := localstate.ReadActive(dir, refreshed); err != nil {
		t.Fatalf("ReadActive at refresh time: %v", err)
	}
	if _, err := localstate.ReadActive(dir, refreshed.Add(localstate.SnapshotTTL+time.Second)); !errors.Is(err, localstate.ErrStaleSnapshot) {
		t.Fatalf("ReadActive stale = %v, want ErrStaleSnapshot", err)
	}
	if _, err := localstate.ReadActive(dir, now); !errors.Is(err, localstate.ErrTimeWentBackwards) {
		t.Fatalf("ReadActive backwards = %v, want ErrTimeWentBackwards", err)
	}
	if err := s.Refresh(now); !errors.Is(err, localstate.ErrTimeWentBackwards) {
		t.Fatalf("Refresh backwards = %v, want ErrTimeWentBackwards", err)
	}
}

func TestSourcePortReuseCannotBeClosedByOldDisconnect(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	now := baseTime()
	s := openStore(t, dir, now)

	if _, err := s.Observe(acceptedEvent(now, "alice", 40000, 100)); err != nil {
		t.Fatalf("first accepted: %v", err)
	}
	if ended, err := s.Observe(disconnectEvent(now.Add(time.Second), "alice", 40000, 99)); err != nil || ended != nil {
		t.Fatalf("old PID disconnect = (%v, %v), want no match", ended, err)
	}

	// The source port is reused by a new sshd process.
	if _, err := s.Observe(acceptedEvent(now.Add(2*time.Second), "alice", 40000, 200)); err != nil {
		t.Fatalf("reused accepted: %v", err)
	}
	active, err := localstate.ReadActive(dir, now)
	if err != nil {
		t.Fatalf("ReadActive: %v", err)
	}
	if len(active) != 1 || active[0].PID != 200 {
		t.Fatalf("active = %+v, want one session with PID 200", active)
	}

	if ended, err := s.Observe(disconnectEvent(now.Add(3*time.Second), "alice", 40000, 100)); err != nil || ended != nil {
		t.Fatalf("stale disconnect = (%v, %v), want no match", ended, err)
	}

	ended, err := s.Observe(disconnectEvent(now.Add(4*time.Second), "alice", 40000, 200))
	if err != nil {
		t.Fatalf("current disconnect: %v", err)
	}
	if ended == nil {
		t.Fatal("current disconnect did not match")
	}
	if ended.Duration != 2*time.Second {
		t.Fatalf("duration = %s, want 2s", ended.Duration)
	}
}

func TestDirectoryAndFilePermissions(t *testing.T) {
	base := t.TempDir()
	now := baseTime()

	openDir := filepath.Join(base, "open")
	if err := os.Mkdir(openDir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := os.Chmod(openDir, 0o755); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	if _, err := localstate.Open(openDir, now); err == nil {
		t.Fatal("Open accepted a group/other-accessible directory")
	}

	secureDir := filepath.Join(base, "secure", "state")
	openStore(t, secureDir, now)
	fi, err := os.Stat(secureDir)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		t.Fatalf("state directory mode = %04o, want 0700", perm)
	}
}

func TestSymlinkStateFileRejected(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	target := filepath.Join(base, "target")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "active.json")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := localstate.Open(dir, baseTime()); err == nil {
		t.Fatal("Open accepted a symlinked snapshot")
	}
}

func TestReadHistoryLimitAndOrder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	now := baseTime()
	s := openStore(t, dir, now)

	for i := 0; i < 5; i++ {
		ev := localstate.Event{
			Kind: localstate.KindFailed,
			At:   now.Add(time.Duration(i) * time.Second),
			User: "alice",
			IP:   "203.0.113.7",
		}
		if _, err := s.Observe(ev); err != nil {
			t.Fatalf("Observe failed %d: %v", i, err)
		}
	}

	latest, err := localstate.ReadHistory(dir, 2)
	if err != nil {
		t.Fatalf("ReadHistory: %v", err)
	}
	if len(latest) != 2 {
		t.Fatalf("limit 2 returned %d events", len(latest))
	}
	if !latest[0].At.Equal(now.Add(4*time.Second)) || !latest[1].At.Equal(now.Add(3*time.Second)) {
		t.Fatalf("history not newest-first: %v, %v", latest[0].At, latest[1].At)
	}

	if got, err := localstate.ReadHistory(dir, -1); err != nil || len(got) != 0 {
		t.Fatalf("negative limit = (%d, %v), want empty", len(got), err)
	}
	if got, err := localstate.ReadHistory(dir, localstate.MaxHistoryLimit+100); err != nil || len(got) != 5 {
		t.Fatalf("large limit = (%d, %v), want 5", len(got), err)
	}
}

func TestInvalidEventsRejected(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	now := baseTime()
	s := openStore(t, dir, now)

	cases := []localstate.Event{
		{Kind: "bogus", At: now},
		{Kind: localstate.KindAccepted, At: now, User: "alice", IP: "not-an-ip", Port: 22},
		{Kind: localstate.KindAccepted, At: now, User: "alice", IP: "203.0.113.7"},
		{Kind: localstate.KindAccepted, At: now, IP: "203.0.113.7", Port: 22},
		{Kind: localstate.KindFailed, At: now, PID: -1},
	}
	for i, ev := range cases {
		if _, err := s.Observe(ev); !errors.Is(err, localstate.ErrInvalidEvent) {
			t.Fatalf("case %d error = %v, want ErrInvalidEvent", i, err)
		}
	}
}

func TestReadActiveUnavailableWithoutSnapshot(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := localstate.ReadActive(missing, baseTime()); !errors.Is(err, localstate.ErrUnavailable) {
		t.Fatalf("ReadActive missing dir = %v, want ErrUnavailable", err)
	}

	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if _, err := localstate.ReadActive(empty, baseTime()); !errors.Is(err, localstate.ErrUnavailable) {
		t.Fatalf("ReadActive empty dir = %v, want ErrUnavailable", err)
	}
}
