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
// delivered to report. Normal rotation (rename/recreate) and truncation are
// handled by tail's ReOpen support. The caller owns concurrency across sources.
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
						report(errors.New("logfeed: tail stopped unexpectedly"))
					}
					return
				}
				if line.Err != nil {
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
