package fail2ban

import (
	"regexp"
	"strings"
	"time"
)

var (
	// fileLineRe matches native action-logger lines, optionally wrapped with
	// an RFC 3339 timestamp and a hostname (for syslog-style copies). The
	// action and address are anchored to the end of the line so arbitrary
	// trailing text is rejected rather than restated.
	fileLineRe = regexp.MustCompile(
		`^(?P<ts>` +
			`[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}` +
			`(?:[.,][0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})?` +
			`)(?:\s+(?P<host>\S+))?\s+` +
			`fail2ban\.actions(?:\.[A-Za-z0-9_]+)?\s*\[[0-9]+\]:\s+` +
			`NOTICE\s+\[(?P<jail>[^\]\r\n]+)\]\s+` +
			`(?P<action>Unban|Ban)\s+(?P<ip>\S+)\s*$`,
	)

	// journalLoggerRe matches the full action-logger line a journald MESSAGE
	// carries, without a timestamp (the journal supplies it via metadata).
	journalLoggerRe = regexp.MustCompile(
		`^fail2ban\.actions(?:\.[A-Za-z0-9_]+)?\s*\[[0-9]+\]:\s+` +
			`NOTICE\s+\[(?P<jail>[^\]\r\n]+)\]\s+` +
			`(?P<action>Unban|Ban)\s+(?P<ip>\S+)\s*$`,
	)

	// journalSimpleRe matches the simplified structured text: only the
	// notice level, action, jail, and address are accepted.
	journalSimpleRe = regexp.MustCompile(
		`^NOTICE\s+\[(?P<jail>[^\]\r\n]+)\]\s+` +
			`(?P<action>Unban|Ban)\s+(?P<ip>\S+)\s*$`,
	)
)

// group returns the named capture from a successful submatch.
func group(m []string, re *regexp.Regexp, name string) string {
	i := re.SubexpIndex(name)
	if i < 0 || i >= len(m) {
		return ""
	}
	return m[i]
}

// ParseLine parses one file-log line. now is used only to interpret a
// zone-less calendar timestamp in now's location; it is never used as the
// event time. It returns false for anything that is not a well-formed
// Fail2ban Ban/Unban action.
func ParseLine(line string, now time.Time) (Event, bool) {
	line, ok := sanitize(line)
	if !ok {
		return Event{}, false
	}
	m := fileLineRe.FindStringSubmatch(line)
	if m == nil {
		return Event{}, false
	}
	at, ok := parseTimestamp(group(m, fileLineRe, "ts"), now.Location())
	if !ok {
		return Event{}, false
	}
	return buildEvent(
		group(m, fileLineRe, "jail"),
		group(m, fileLineRe, "action"),
		group(m, fileLineRe, "ip"),
		at,
	)
}

// ParseJournal parses a journald MESSAGE field already matched to
// fail2ban.service. When at is set it is the authoritative journal timestamp
// and is always used. Otherwise a timestamp embedded in the message is used;
// without either, the record is rejected. The parser never calls time.Now.
func ParseJournal(message string, at time.Time) (Event, bool) {
	message, ok := sanitize(message)
	if !ok {
		return Event{}, false
	}

	if m := fileLineRe.FindStringSubmatch(message); m != nil {
		msgAt, ok := parseTimestamp(group(m, fileLineRe, "ts"), time.UTC)
		if !ok {
			return Event{}, false
		}
		eventAt := at
		if eventAt.IsZero() {
			eventAt = msgAt
		}
		return buildEvent(
			group(m, fileLineRe, "jail"),
			group(m, fileLineRe, "action"),
			group(m, fileLineRe, "ip"),
			eventAt,
		)
	}

	re := journalLoggerRe
	m := re.FindStringSubmatch(message)
	if m == nil {
		re = journalSimpleRe
		m = re.FindStringSubmatch(message)
	}
	if m == nil || at.IsZero() {
		return Event{}, false
	}
	return buildEvent(
		group(m, re, "jail"),
		group(m, re, "action"),
		group(m, re, "ip"),
		at,
	)
}

// parseTimestamp accepts the native Fail2ban calendar timestamp with a comma
// or dot fraction, and RFC 3339 timestamps (a T separator and/or a zone). A
// zone-less value is interpreted in loc.
func parseTimestamp(raw string, loc *time.Location) (time.Time, bool) {
	if raw == "" {
		return time.Time{}, false
	}
	s := strings.ReplaceAll(raw, ",", ".")

	if zoneSuffixRe.MatchString(s) {
		if i := strings.IndexByte(s, ' '); i >= 0 {
			s = s[:i] + "T" + s[i+1:]
		}
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return time.Time{}, false
		}
		return t, true
	}

	if i := strings.IndexByte(s, 'T'); i >= 0 {
		s = s[:i] + " " + s[i+1:]
	}
	t, err := time.ParseInLocation("2006-01-02 15:04:05.999999999", s, loc)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}
