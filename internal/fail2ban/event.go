package fail2ban

import (
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Kind values reported by the parser. Fail2ban emits exactly these two
// actions for the events this package restates.
const (
	KindBan   = "ban"
	KindUnban = "unban"
)

// Event is one observed Fail2ban jail transition.
type Event struct {
	At   time.Time
	Jail string
	IP   netip.Addr
	Kind string
}

const (
	// maxLineLen bounds both file lines and journal messages. Real
	// Fail2ban action lines are far shorter.
	maxLineLen = 2048
	// maxJailLen bounds jail names. Real jail names are short tokens.
	maxJailLen = 64
)

var (
	jailRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	zoneSuffixRe = regexp.MustCompile(`(?:Z|[+-][0-9]{2}:[0-9]{2})$`)
)

// normalizeKind maps the log action spelling to the fixed Event.Kind value.
func normalizeKind(action string) (string, bool) {
	switch action {
	case "Ban":
		return KindBan, true
	case "Unban":
		return KindUnban, true
	default:
		return "", false
	}
}

func validJail(jail string) bool {
	return len(jail) > 0 && len(jail) <= maxJailLen && jailRe.MatchString(jail)
}

// parseIP accepts only a bare, unzoned IPv4 or IPv6 address. IPv4-mapped
// IPv6 addresses are unmapped so the same peer has one stable representation.
func parseIP(token string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(token)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return netip.Addr{}, false
	}
	return addr, true
}

// buildEvent validates the parsed fields and assembles the Event. An invalid
// or zero time is rejected explicitly rather than replaced with time.Now.
func buildEvent(jail, action, ipToken string, at time.Time) (Event, bool) {
	if at.IsZero() || !validJail(jail) {
		return Event{}, false
	}
	kind, ok := normalizeKind(action)
	if !ok {
		return Event{}, false
	}
	ip, ok := parseIP(ipToken)
	if !ok {
		return Event{}, false
	}
	return Event{At: at, Jail: jail, IP: ip, Kind: kind}, true
}

// sanitize bounds input and rejects embedded control characters. A trailing
// line ending is tolerated because callers commonly hand over a raw line.
func sanitize(s string) (string, bool) {
	s = strings.TrimRight(s, "\r\n")
	if s == "" || len(s) > maxLineLen {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return "", false
		}
	}
	return s, true
}
