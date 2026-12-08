// Package sshlog parses OpenSSH server authentication log records produced by
// the logfeed package. Only recognizable server-side messages become events;
// the original log text, passwords and unrelated trailing data never leave
// this package.
package sshlog

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/flyinsky2004/sshguard/internal/logfeed"
)

// Event kinds. The set is closed: Parse never returns any other value.
const (
	KindAccepted    = "accepted"
	KindFailed      = "failed"
	KindInvalidUser = "invalid_user"
	KindDisconnect  = "disconnect"
)

// Event is a single parsed authentication or disconnection event.
type Event struct {
	Kind           string
	At             time.Time
	Host           string
	PID            int
	User           string
	IP             netip.Addr
	Port           uint16
	Method         string
	KeyFingerprint string
	InvalidUser    bool
}

var (
	// A complete syslog line: legacy "Jan  2 10:15:30" or ISO 8601 prefix,
	// host, one of the server-side program names, PID and message body.
	fullLineRe = regexp.MustCompile(`^(\w{3} +\d{1,2} +\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+) +(\S+) +(sshd(?:-session|-auth)?)\[(\d+)\]: +(.*)$`)

	// A message that still carries the program prefix but no date or host.
	// journald MESSAGE values occasionally keep this form.
	embeddedPrefixRe = regexp.MustCompile(`^(sshd(?:-session|-auth)?)\[(\d+)\]: +(.*)$`)

	acceptedRe = regexp.MustCompile(`^Accepted +(\S+) +for +(\S+) +from +(\S+) +port +(\d+)(?: +(ssh\d)(?::(.*))?)?\s*$`)

	failedRe = regexp.MustCompile(`^Failed +(\S+) +for +(invalid user +)?(\S+) +from +(\S+) +port +(\d+)(?: +|$)`)

	invalidUserRe = regexp.MustCompile(`^Invalid user +(\S+) +from +(\S+) +port +(\d+)(?: +|$)`)

	// Only recognizable SHA256/MD5 fields are kept; surrounding descriptions
	// (key type, comments, miscellaneous trailing text) are dropped.
	fingerprintRe = regexp.MustCompile(`(SHA256:[A-Za-z0-9+/]+={0,2}|MD5:(?:[0-9a-fA-F]{2}:){15}[0-9a-fA-F]{2})`)

	isoTimeRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T`)

	disconnectPatterns = []disconnectPattern{
		{re: regexp.MustCompile(`^Disconnected from user (\S+) (\S+) port (\d+)\s*$`), user: 1, ip: 2, port: 3},
		{re: regexp.MustCompile(`^Disconnected from (\S+) port (\d+)\s*$`), ip: 1, port: 2},
		{re: regexp.MustCompile(`^Received disconnect from user (\S+) (\S+) port (\d+):`), user: 1, ip: 2, port: 3},
		{re: regexp.MustCompile(`^Received disconnect from (\S+) port (\d+):`), ip: 1, port: 2},
		{re: regexp.MustCompile(`^Connection closed by user (\S+) (\S+) port (\d+)\s*$`), user: 1, ip: 2, port: 3},
		{re: regexp.MustCompile(`^Connection reset by user (\S+) (\S+) port (\d+)\s*$`), user: 1, ip: 2, port: 3},
	}
)

type disconnectPattern struct {
	re             *regexp.Regexp
	user, ip, port int
}

// Parse turns a logfeed record into an event. The boolean is false when the
// record is not a recognizable sshd message, carries no usable source address,
// or is an event type this package deliberately ignores (pre-auth
// disconnects, negotiation failures, probes, Partial/Postponed messages).
//
// now supplies the reference year for legacy syslog timestamps that omit it
// and a fallback time for records without any timestamp metadata. A legacy
// timestamp that appears more than a day in the future is treated as belonging
// to the previous year, covering the New Year boundary.
func Parse(record logfeed.Record, now time.Time) (Event, bool) {
	message, program, host, pid, at, ok := identify(record, now)
	if !ok || !isSSHDProgram(program) {
		return Event{}, false
	}

	event, ok := parseMessage(message)
	if !ok {
		return Event{}, false
	}
	event.Host = host
	event.PID = pid
	if at.IsZero() {
		at = now
		if at.IsZero() {
			at = time.Now()
		}
	}
	event.At = at
	return event, true
}

// identify normalizes the two record shapes (full text line versus journald
// metadata) into one message with its context. Only sshd, sshd-session and
// sshd-auth messages are accepted.
func identify(record logfeed.Record, now time.Time) (message, program, host string, pid int, at time.Time, ok bool) {
	at = record.At
	host = record.Host
	pid = record.PID
	program = record.Program

	switch {
	case record.Line != "":
		if m := fullLineRe.FindStringSubmatch(record.Line); m != nil {
			ts, err := parseLogTime(m[1], now)
			if err != nil {
				return "", "", "", 0, time.Time{}, false
			}
			if at.IsZero() {
				at = ts
			}
			return m[5], m[3], m[2], atoi(m[4]), at, true
		}
		if m := embeddedPrefixRe.FindStringSubmatch(record.Line); m != nil {
			return m[3], m[1], host, atoi(m[2]), at, true
		}
		return "", "", "", 0, time.Time{}, false

	case record.Message != "":
		if m := fullLineRe.FindStringSubmatch(record.Message); m != nil {
			ts, err := parseLogTime(m[1], now)
			if err != nil {
				return "", "", "", 0, time.Time{}, false
			}
			if at.IsZero() {
				at = ts
			}
			if m[2] != "" {
				host = m[2]
			}
			return m[5], m[3], host, atoi(m[4]), at, true
		}
		if m := embeddedPrefixRe.FindStringSubmatch(record.Message); m != nil {
			return m[3], m[1], host, atoi(m[2]), at, true
		}
		return record.Message, program, host, pid, at, true

	default:
		return "", "", "", 0, time.Time{}, false
	}
}

func parseMessage(message string) (Event, bool) {
	if m := acceptedRe.FindStringSubmatch(message); m != nil {
		ip, port, ok := source(m[3], m[4])
		if !ok {
			return Event{}, false
		}
		event := Event{
			Kind:   KindAccepted,
			User:   m[2],
			IP:     ip,
			Port:   port,
			Method: m[1],
		}
		event.KeyFingerprint = fingerprint(m[6])
		return event, true
	}

	if m := failedRe.FindStringSubmatch(message); m != nil {
		ip, port, ok := source(m[4], m[5])
		if !ok {
			return Event{}, false
		}
		return Event{
			Kind:        KindFailed,
			User:        m[3],
			IP:          ip,
			Port:        port,
			Method:      m[1],
			InvalidUser: m[2] != "",
		}, true
	}

	if m := invalidUserRe.FindStringSubmatch(message); m != nil {
		ip, port, ok := source(m[2], m[3])
		if !ok {
			return Event{}, false
		}
		return Event{
			Kind:        KindInvalidUser,
			User:        m[1],
			IP:          ip,
			Port:        port,
			InvalidUser: true,
		}, true
	}

	// An empty-username disconnect or any other teardown marked preauth is not
	// an authenticated disconnect. Negotiation failures and probes never reach
	// the patterns below.
	if strings.Contains(message, "[preauth]") {
		return Event{}, false
	}
	for _, pattern := range disconnectPatterns {
		m := pattern.re.FindStringSubmatch(message)
		if m == nil {
			continue
		}
		ip, port, ok := source(m[pattern.ip], m[pattern.port])
		if !ok {
			return Event{}, false
		}
		event := Event{Kind: KindDisconnect, IP: ip, Port: port}
		if pattern.user > 0 {
			event.User = m[pattern.user]
		}
		return event, true
	}

	return Event{}, false
}

// source validates and normalizes an authentication source. IPv4-mapped IPv6
// addresses are reduced to their IPv4 form and ports must be 1-65535.
func source(rawIP, rawPort string) (netip.Addr, uint16, bool) {
	addr, err := netip.ParseAddr(rawIP)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	addr = addr.Unmap()

	port, err := strconv.Atoi(rawPort)
	if err != nil || port < 1 || port > 65535 {
		return netip.Addr{}, 0, false
	}
	return addr, uint16(port), true
}

func fingerprint(suffix string) string {
	return fingerprintRe.FindString(suffix)
}

func isSSHDProgram(program string) bool {
	switch program {
	case "sshd", "sshd-session", "sshd-auth":
		return true
	default:
		return false
	}
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// parseLogTime handles ISO 8601 timestamps and the legacy syslog format, which
// has no year and is resolved against now. A legacy time more than 24 hours in
// the future is interpreted as last year (New Year rollover). An unparseable
// timestamp rejects the record outright; a record with no timestamp at all is
// given now by Parse.
func parseLogTime(value string, now time.Time) (time.Time, error) {
	ref := now
	if ref.IsZero() {
		ref = time.Now()
	}

	if isoTimeRe.MatchString(value) {
		if t, err := time.Parse(time.RFC3339Nano, value); err == nil {
			return t, nil
		}
		for _, layout := range []string{"2006-01-02T15:04:05.999999", "2006-01-02T15:04:05"} {
			if t, err := time.ParseInLocation(layout, value, ref.Location()); err == nil {
				return t, nil
			}
		}
		return time.Time{}, fmt.Errorf("sshlog: unsupported ISO timestamp")
	}

	t, err := time.ParseInLocation("2006 Jan _2 15:04:05", fmt.Sprintf("%d %s", ref.Year(), value), ref.Location())
	if err != nil {
		return time.Time{}, err
	}
	if t.After(ref.Add(24 * time.Hour)) {
		t = t.AddDate(-1, 0, 0)
	}
	return t, nil
}
