package localstate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	historyFile     = "history.jsonl"
	historyPrevFile = "history.1.jsonl"
	maxHistoryBytes = 1 << 20
	maxHistoryLine  = 4096
)

// historyRecord is the on-disk line format. It contains only the safe fields
// defined on Event; raw log messages are never stored.
type historyRecord struct {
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

func encodeHistory(e Event) ([]byte, error) {
	rec := historyRecord{
		Kind:           e.Kind,
		At:             e.At,
		User:           e.User,
		IP:             e.IP,
		Port:           e.Port,
		PID:            e.PID,
		Method:         e.Method,
		KeyFingerprint: e.KeyFingerprint,
		InvalidUser:    e.InvalidUser,
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("localstate: encode history record: %w", err)
	}
	data = append(data, '\n')
	if len(data) > maxHistoryLine {
		return nil, fmt.Errorf("localstate: history record exceeds %d bytes", maxHistoryLine)
	}
	return data, nil
}

func (s *Store) appendHistory(e Event) error {
	line, err := encodeHistory(e)
	if err != nil {
		return err
	}

	cur := filepath.Join(s.dir, historyFile)
	prev := filepath.Join(s.dir, historyPrevFile)
	if err := checkPrivateRegularFile(cur); err != nil {
		return err
	}

	fi, statErr := os.Lstat(cur)
	switch {
	case statErr == nil && fi.Size()+int64(len(line)) > maxHistoryBytes:
		if err := rotateHistory(cur, prev); err != nil {
			return err
		}
	case statErr != nil && !os.IsNotExist(statErr):
		return fmt.Errorf("localstate: inspect history: %w", statErr)
	}

	f, err := os.OpenFile(cur, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("localstate: open history: %w", err)
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return fmt.Errorf("localstate: stat history: %w", err)
	}
	if !opened.Mode().IsRegular() {
		return fmt.Errorf("localstate: history is not a regular file")
	}
	if perm := opened.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("localstate: history has group/other permissions %04o", perm)
	}

	n, err := f.Write(line)
	if err != nil {
		return fmt.Errorf("localstate: append history: %w", err)
	}
	if n != len(line) {
		return fmt.Errorf("localstate: append history: %w", io.ErrShortWrite)
	}
	return nil
}

func rotateHistory(cur, prev string) error {
	if err := checkPrivateRegularFile(prev); err != nil {
		return err
	}
	if err := os.Remove(prev); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("localstate: remove previous history: %w", err)
	}
	if err := os.Rename(cur, prev); err != nil {
		return fmt.Errorf("localstate: rotate history: %w", err)
	}
	return nil
}

// ReadHistory returns at most limit events, newest first, restricted to
// [0, MaxHistoryLimit]. It reads the current file and the previous rotated
// file, tolerates a missing current file, and ignores a trailing partial line.
func ReadHistory(dir string, limit int) ([]Event, error) {
	if err := checkStateDir(dir); err != nil {
		return nil, err
	}
	if limit < 0 {
		limit = 0
	}
	if limit > MaxHistoryLimit {
		limit = MaxHistoryLimit
	}
	if limit == 0 {
		return []Event{}, nil
	}

	events := make([]Event, 0, limit)
	for _, name := range []string{historyFile, historyPrevFile} {
		lines, err := readHistoryLines(filepath.Join(dir, name), maxHistoryBytes)
		if err != nil {
			return nil, err
		}
		for i := len(lines) - 1; i >= 0 && len(events) < limit; i-- {
			ev, ok := decodeHistoryLine(lines[i])
			if !ok {
				continue
			}
			events = append(events, ev)
		}
		if len(events) >= limit {
			break
		}
	}
	return events, nil
}

// readHistoryLines returns complete lines in file order. When the file is
// larger than maxBytes it reads the tail and drops the partial first line; a
// trailing line without a newline is treated as an in-progress append.
func readHistoryLines(path string, maxBytes int64) ([]string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("localstate: inspect history %s: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("localstate: refusing symlink %s", path)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("localstate: history %s is not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("localstate: history %s has group/other permissions %04o", path, perm)
	}

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			// Rotation may have renamed the file between Lstat and Open.
			return nil, nil
		}
		return nil, fmt.Errorf("localstate: open history %s: %w", path, err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("localstate: stat history %s: %w", path, err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("localstate: history %s is not a regular file", path)
	}

	offset := int64(0)
	truncated := false
	if st.Size() > maxBytes {
		offset = st.Size() - maxBytes
		truncated = true
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, fmt.Errorf("localstate: seek history %s: %w", path, err)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, fmt.Errorf("localstate: read history %s: %w", path, err)
	}

	if truncated {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			data = data[i+1:]
		} else {
			data = nil
		}
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		if i := bytes.LastIndexByte(data, '\n'); i >= 0 {
			data = data[:i+1]
		} else {
			data = nil
		}
	}

	parts := bytes.Split(data, []byte{'\n'})
	lines := make([]string, 0, len(parts))
	for _, raw := range parts {
		if len(raw) == 0 {
			continue
		}
		lines = append(lines, string(raw))
	}
	return lines, nil
}

func decodeHistoryLine(line string) (Event, bool) {
	var rec historyRecord
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		return Event{}, false
	}
	switch rec.Kind {
	case KindAccepted, KindFailed, KindInvalidUser, KindDisconnect:
	default:
		return Event{}, false
	}
	if rec.At.IsZero() || rec.PID < 0 {
		return Event{}, false
	}
	if len(rec.User) > maxUserLen || len(rec.Method) > maxMethodLen || len(rec.KeyFingerprint) > maxFingerprintLen {
		return Event{}, false
	}
	if rec.IP != "" && net.ParseIP(rec.IP) == nil {
		return Event{}, false
	}
	return Event{
		Kind:           rec.Kind,
		At:             rec.At,
		User:           rec.User,
		IP:             rec.IP,
		Port:           rec.Port,
		PID:            rec.PID,
		Method:         rec.Method,
		KeyFingerprint: rec.KeyFingerprint,
		InvalidUser:    rec.InvalidUser,
	}, true
}
