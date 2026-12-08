package logfeed

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"time"
)

// journalArgs are always passed before the integration-provided match
// arguments. Each element is a separate argv entry; no shell is involved.
var journalArgs = []string{"--follow", "--output=json", "--no-pager", "--lines=0"}

var errJournalLineTooLong = errors.New("logfeed: journal line exceeds size limit")

// StartJournal runs journalctl in follow mode with JSON output and no history
// and decodes records into Record values. filters are appended verbatim as
// journalctl arguments configured by the integration layer.
//
// The machine may not have journalctl at all, in which case an error is
// returned synchronously. Once the process has started this function returns
// nil and the remaining work runs in the background: the process is terminated
// when ctx is cancelled, and any other termination (including a clean exit) is
// reported wrapped so errors.Is(err, ErrSourceStopped) holds. Report errors
// never include the original log line or raw stderr content.
func StartJournal(ctx context.Context, filters []string, emit func(Record), report func(error)) error {
	if emit == nil || report == nil {
		return errors.New("logfeed: emit and report must not be nil")
	}

	binary, err := exec.LookPath("journalctl")
	if err != nil {
		return fmt.Errorf("logfeed: journalctl is not available: %w", err)
	}

	args := make([]string, 0, len(journalArgs)+len(filters))
	args = append(args, journalArgs...)
	args = append(args, filters...)

	cmd := exec.CommandContext(ctx, binary, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("logfeed: cannot attach to journalctl stdout: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("logfeed: cannot attach to journalctl stderr: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("logfeed: cannot start journalctl: %w", err)
	}

	// Drain stderr so a chatty journalctl can never block the process. The
	// content is deliberately discarded: it must not reach report.
	go func() { _, _ = io.Copy(io.Discard, stderr) }()

	go func() {
		scanErr := scanJournal(stdout, emit, report)
		if scanErr != nil {
			// Stop the process first so Wait cannot block on a still-running
			// journalctl after the read side failed.
			_ = cmd.Process.Kill()
		}
		waitErr := cmd.Wait()
		if ctx.Err() != nil {
			return // normal shutdown through context cancellation
		}
		// Any other termination, including a clean exit 0, means the source
		// is gone. Malformed JSON and oversized lines are ordinary reports
		// emitted by scanJournal and do not reach this point.
		switch {
		case scanErr != nil:
			report(stoppedError(scanErr))
		case waitErr != nil:
			report(stoppedError(waitErr))
		default:
			report(stoppedError(nil))
		}
	}()

	return nil
}

// scanJournal decodes one JSON object per line. Malformed and oversized lines
// are reported at most once each so a broken stream cannot flood report, while
// the reader keeps consuming until the process ends.
func scanJournal(r io.Reader, emit func(Record), report func(error)) error {
	br := bufio.NewReaderSize(r, 64*1024)
	reportedInvalid := false
	reportedTooLong := false

	for {
		line, tooLong, err := readLine(br, maxLineBytes)
		if err == nil || err == io.EOF {
			if tooLong {
				if !reportedTooLong {
					report(errJournalLineTooLong)
					reportedTooLong = true
				}
			} else if len(line) > 0 {
				record, ok, parseErr := parseJournalJSON(line)
				if parseErr != nil {
					if !reportedInvalid {
						report(parseErr)
						reportedInvalid = true
					}
				} else if ok {
					emit(record)
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

// readLine reads up to max bytes of one line. When the line is larger than
// max the flag is set and the bytes are discarded until the newline, keeping
// memory bounded. A partial final line at EOF is still returned.
func readLine(br *bufio.Reader, max int) ([]byte, bool, error) {
	var buf []byte
	tooLong := false
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLong {
			if len(buf)+len(chunk) > max {
				tooLong = true
				buf = nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		switch err {
		case nil:
			if !tooLong {
				buf = trimEOL(buf)
			}
			return buf, tooLong, nil
		case bufio.ErrBufferFull:
			continue
		case io.EOF:
			if !tooLong {
				buf = trimEOL(buf)
			}
			if len(buf) == 0 && !tooLong {
				return nil, false, io.EOF
			}
			return buf, tooLong, io.EOF
		default:
			return nil, tooLong, err
		}
	}
}

func trimEOL(b []byte) []byte {
	b = bytes.TrimSuffix(b, []byte("\n"))
	return bytes.TrimSuffix(b, []byte("\r"))
}

// parseJournalJSON decodes the subset of journal JSON fields this package
// understands. A record without MESSAGE is ignored. Error values are static
// and never contain the offending line.
func parseJournalJSON(line []byte) (Record, bool, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(line, &raw); err != nil {
		return Record{}, false, errors.New("logfeed: malformed journal record")
	}

	message := journalText(raw["MESSAGE"])
	if message == "" {
		return Record{}, false, nil
	}

	record := Record{
		Message: message,
		Program: firstNonEmpty(journalText(raw["SYSLOG_IDENTIFIER"]), journalText(raw["_COMM"])),
		Host:    journalText(raw["_HOSTNAME"]),
		PID:     firstPositive(int(journalInt(raw["_PID"])), int(journalInt(raw["SYSLOG_PID"]))),
	}
	if us := journalInt(raw["__REALTIME_TIMESTAMP"]); us > 0 {
		record.At = time.UnixMicro(us)
	}

	return record, true, nil
}

// journalText handles the string form journalctl normally emits and the byte
// array form used for non-UTF-8 values.
func journalText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var nums []int
	if err := json.Unmarshal(raw, &nums); err == nil {
		b := make([]byte, len(nums))
		for i, n := range nums {
			if n < 0 || n > 255 {
				return ""
			}
			b[i] = byte(n)
		}
		return string(b)
	}
	return ""
}

// journalInt accepts either a JSON string (the usual journalctl form) or a
// JSON number. Values that cannot be represented are reported as zero.
func journalInt(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0
		}
		return n
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err == nil {
		return n
	}
	return 0
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func firstPositive(values ...int) int {
	for _, v := range values {
		if v > 0 {
			return v
		}
	}
	return 0
}
