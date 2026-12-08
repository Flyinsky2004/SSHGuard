// Package logfeed streams SSH server log records from either a text log file
// or journald. Parsing is left to the caller: this package only transports
// records and never interprets authentication data.
package logfeed

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/nxadm/tail"
)

// maxLineBytes bounds a single record read from any source. Longer lines are
// discarded (journal) or split (file) instead of growing memory without limit.
const maxLineBytes = 1 << 20

// ErrSourceStopped marks a log source that terminated for any reason other
// than context cancellation. Callers can test reports with errors.Is.
var ErrSourceStopped = errors.New("logfeed: log source stopped")

// stoppedError wraps a termination cause so errors.Is(err, ErrSourceStopped)
// holds. Ordinary per-record decoding errors are reported unwrapped.
func stoppedError(err error) error {
	if err == nil {
		return ErrSourceStopped
	}
	return fmt.Errorf("%w: %w", ErrSourceStopped, err)
}

// Record is one log entry. Text-file events carry Line only. journald events
// carry the decoded metadata fields instead.
type Record struct {
	Line    string
	Message string
	Program string
	Host    string
	At      time.Time
	PID     int
}

// StartFile follows path using nxadm/tail, starting at the current end of the
// file so no historical lines are replayed. It returns an error synchronously
// when the file is not currently readable; errors encountered while running are
// delivered to report. A source that stops for any reason other than context
// cancellation is reported wrapped so errors.Is(err, ErrSourceStopped) holds.
// Normal rotation (rename/recreate) and truncation are handled by tail's
// ReOpen support. The caller owns concurrency across sources.
func StartFile(ctx context.Context, path string, emit func(Record), report func(error)) error {
	if emit == nil || report == nil {
		return errors.New("logfeed: emit and report must not be nil")
	}
	if path == "" {
		return errors.New("logfeed: empty log path")
	}
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("logfeed: log file unavailable: %w", err)
	}

	t, err := tail.TailFile(path, tail.Config{
		Follow:      true,
		ReOpen:      true,
		MustExist:   true,
		Location:    &tail.SeekInfo{Offset: 0, Whence: io.SeekEnd},
		MaxLineSize: maxLineBytes,
		Logger:      tail.DiscardingLogger,
	})
	if err != nil {
		return fmt.Errorf("logfeed: cannot tail log file: %w", err)
	}

	go func() {
		defer func() { _ = t.Stop() }()
		for {
			select {
			case <-ctx.Done():
				return
			case line, ok := <-t.Lines:
				if !ok {
					if ctx.Err() == nil {
						report(stoppedError(t.Err()))
					}
					return
				}
				if line.Err != nil {
					// A per-line error is ordinary; the source is still running.
					if ctx.Err() == nil {
						report(line.Err)
					}
					continue
				}
				emit(Record{Line: line.Text})
			}
		}
	}()

	return nil
}
