package localstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const (
	activeFile      = "active.json"
	snapshotVersion = 1
	maxSnapshotSize = 1 << 20
)

type snapshot struct {
	Version   int       `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
	Closed    bool      `json:"closed"`
	Sessions  []Session `json:"sessions"`
}

func (s *Store) writeActiveSnapshot(closed bool) error {
	sessions := make([]Session, 0, len(s.active))
	if !closed {
		for _, sess := range s.active {
			sessions = append(sessions, *sess)
		}
	}
	sortSessions(sessions)

	snap := snapshot{
		Version:   snapshotVersion,
		UpdatedAt: s.now,
		Closed:    closed,
		Sessions:  sessions,
	}
	data, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("localstate: encode active snapshot: %w", err)
	}
	data = append(data, '\n')
	if len(data) > maxSnapshotSize {
		return fmt.Errorf("localstate: active snapshot exceeds %d bytes", maxSnapshotSize)
	}
	if err := writeFileAtomic(s.dir, activeFile, data); err != nil {
		return fmt.Errorf("localstate: write active snapshot: %w", err)
	}
	return nil
}

// ReadActive returns the observed transports from the active snapshot. It
// fails rather than returning stale or untrusted state.
func ReadActive(dir string, now time.Time) ([]Session, error) {
	if now.IsZero() {
		return nil, fmt.Errorf("%w: zero time", ErrUnavailable)
	}
	if err := checkStateDir(dir); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}

	path := filepath.Join(dir, activeFile)
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s not found", ErrUnavailable, activeFile)
		}
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: snapshot is a symlink", ErrCorruptSnapshot)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: snapshot is not a regular file", ErrCorruptSnapshot)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: snapshot has group/other permissions %04o", ErrCorruptSnapshot, fi.Mode().Perm())
	}
	if fi.Size() > maxSnapshotSize {
		return nil, fmt.Errorf("%w: snapshot exceeds %d bytes", ErrCorruptSnapshot, maxSnapshotSize)
	}

	data, err := readFileBounded(path, maxSnapshotSize)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s disappeared", ErrUnavailable, activeFile)
		}
		return nil, fmt.Errorf("%w: %w", ErrCorruptSnapshot, err)
	}

	var snap snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptSnapshot, err)
	}
	if snap.Version != snapshotVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrCorruptSnapshot, snap.Version)
	}
	if snap.UpdatedAt.IsZero() {
		return nil, fmt.Errorf("%w: missing update time", ErrCorruptSnapshot)
	}
	if snap.Closed {
		return nil, ErrClosed
	}
	if now.Before(snap.UpdatedAt) {
		return nil, fmt.Errorf("%w: snapshot time %s is ahead of %s", ErrTimeWentBackwards, snap.UpdatedAt, now)
	}
	if age := now.Sub(snap.UpdatedAt); age > SnapshotTTL {
		return nil, fmt.Errorf("%w: last refresh was %s ago", ErrStaleSnapshot, age)
	}

	sessions := make([]Session, 0, len(snap.Sessions))
	seen := make(map[sessionKey]struct{}, len(snap.Sessions))
	for _, sess := range snap.Sessions {
		if err := validateSession(sess); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCorruptSnapshot, err)
		}
		key := keyFor(sess)
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("%w: duplicate transport %s/%s/%d", ErrCorruptSnapshot, sess.User, sess.IP, sess.Port)
		}
		seen[key] = struct{}{}
		sessions = append(sessions, sess)
	}
	sortSessions(sessions)
	return sessions, nil
}

func validateSession(sess Session) error {
	if sess.User == "" {
		return fmt.Errorf("session has empty user")
	}
	if len(sess.User) > maxUserLen {
		return fmt.Errorf("session user name is too long")
	}
	if sess.IP == "" || net.ParseIP(sess.IP) == nil {
		return fmt.Errorf("session has invalid IP %q", sess.IP)
	}
	if sess.Port == 0 {
		return fmt.Errorf("session has zero source port")
	}
	if sess.PID < 0 {
		return fmt.Errorf("session has negative PID %d", sess.PID)
	}
	if sess.StartedAt.IsZero() {
		return fmt.Errorf("session has zero start time")
	}
	if len(sess.Method) > maxMethodLen {
		return fmt.Errorf("session method is too long")
	}
	return nil
}

func sortSessions(sessions []Session) {
	sort.Slice(sessions, func(i, j int) bool {
		a, b := sessions[i], sessions[j]
		if !a.StartedAt.Equal(b.StartedAt) {
			return a.StartedAt.Before(b.StartedAt)
		}
		if a.User != b.User {
			return a.User < b.User
		}
		if a.IP != b.IP {
			return a.IP < b.IP
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.PID < b.PID
	})
}

// readFileBounded reads at most max bytes and refuses files that grew beyond
// the bound between stat and read.
func readFileBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, max)
	}
	return data, nil
}
