package fail2ban

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func fixedNow() time.Time {
	return time.Date(2026, 12, 9, 12, 0, 0, 0, time.FixedZone("CST", 8*60*60))
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("ParseAddr(%q): %v", s, err)
	}
	return a.Unmap()
}

func TestParseLine(t *testing.T) {
	now := fixedNow()
	local := func(h, m, s, ns int) time.Time {
		return time.Date(2026, 12, 9, h, m, s, ns, now.Location())
	}

	tests := []struct {
		name string
		line string
		want Event
		ok   bool
	}{
		{
			name: "comma millis ban ipv4",
			line: "2026-12-09 10:15:00,112 fail2ban.actions        [183]: NOTICE  [sshd] Ban 192.0.2.40",
			want: Event{At: local(10, 15, 0, 112000000), Jail: "sshd", IP: mustAddr(t, "192.0.2.40"), Kind: KindBan},
			ok:   true,
		},
		{
			name: "dot millis unban ipv6",
			line: "2026-12-09 10:15:01.113 fail2ban.actions [183]: NOTICE [sshd] Unban 2001:db8::40",
			want: Event{At: local(10, 15, 1, 113000000), Jail: "sshd", IP: mustAddr(t, "2001:db8::40"), Kind: KindUnban},
			ok:   true,
		},
		{
			name: "no millis",
			line: "2026-12-09 10:15:02 fail2ban.actions [183]: NOTICE [sshd] Ban 192.0.2.41",
			want: Event{At: local(10, 15, 2, 0), Jail: "sshd", IP: mustAddr(t, "192.0.2.41"), Kind: KindBan},
			ok:   true,
		},
		{
			name: "rfc3339 wrapper with host",
			line: "2026-12-09T10:15:00.112+00:00 host fail2ban.actions[183]: NOTICE [sshd] Ban 192.0.2.42",
			want: Event{At: time.Date(2026, 12, 9, 10, 15, 0, 112000000, time.UTC), Jail: "sshd", IP: mustAddr(t, "192.0.2.42"), Kind: KindBan},
			ok:   true,
		},
		{
			name: "ipv4 mapped unmapped",
			line: "2026-12-09 10:15:00,112 fail2ban.actions [183]: NOTICE [sshd] Ban ::ffff:192.0.2.43",
			want: Event{At: local(10, 15, 0, 112000000), Jail: "sshd", IP: mustAddr(t, "192.0.2.43"), Kind: KindBan},
			ok:   true,
		},
		{
			name: "custom jail",
			line: "2026-12-09 10:15:00,112 fail2ban.actions [183]: NOTICE [sshd-ddos] Ban 198.51.100.7",
			want: Event{At: local(10, 15, 0, 112000000), Jail: "sshd-ddos", IP: mustAddr(t, "198.51.100.7"), Kind: KindBan},
			ok:   true,
		},
		{
			name: "found ignored",
			line: "2026-12-09 10:15:00,112 fail2ban.actions [183]: WARNING [sshd] Found 192.0.2.40",
			ok:   false,
		},
		{
			name: "restore ban ignored",
			line: "2026-12-09 10:15:00,112 fail2ban.actions [183]: NOTICE [sshd] Restore Ban 192.0.2.40",
			ok:   false,
		},
		{
			name: "already banned ignored",
			line: "2026-12-09 10:15:00,112 fail2ban.actions [183]: NOTICE [sshd] Already banned",
			ok:   false,
		},
		{
			name: "non fail2ban line",
			line: "2026-12-09 10:15:00,112 sshd[123]: Accepted password for root from 192.0.2.40 port 22",
			ok:   false,
		},
		{
			name: "arbitrary ban sentence",
			line: "2026-12-09 10:15:00,112 app[1]: NOTICE we will Ban 192.0.2.40 later",
			ok:   false,
		},
		{
			name: "trailing text rejected",
			line: "2026-12-09 10:15:00,112 fail2ban.actions [183]: NOTICE [sshd] Ban 192.0.2.40 extra",
			ok:   false,
		},
		{
			name: "port rejected",
			line: "2026-12-09 10:15:00,112 fail2ban.actions [183]: NOTICE [sshd] Ban 192.0.2.40:22",
			ok:   false,
		},
		{
			name: "cidr rejected",
			line: "2026-12-09 10:15:00,112 fail2ban.actions [183]: NOTICE [sshd] Ban 192.0.2.0/24",
			ok:   false,
		},
		{
			name: "zoned ip rejected",
			line: "2026-12-09 10:15:00,112 fail2ban.actions [183]: NOTICE [sshd] Ban fe80::1%eth0",
			ok:   false,
		},
		{
			name: "invalid jail with space",
			line: "2026-12-09 10:15:00,112 fail2ban.actions [183]: NOTICE [bad jail] Ban 192.0.2.40",
			ok:   false,
		},
		{
			name: "overlong jail",
			line: "2026-12-09 10:15:00,112 fail2ban.actions [183]: NOTICE [" + strings.Repeat("a", maxJailLen+1) + "] Ban 192.0.2.40",
			ok:   false,
		},
		{
			name: "control char rejected",
			line: "2026-12-09 10:15:00,112 fail2ban.actions [183]: NOTICE [sshd] Ban 192.0.2.40\x00",
			ok:   false,
		},
		{
			name: "embedded newline injection rejected",
			line: "2026-12-09 10:15:00,112 fail2ban.actions [183]: NOTICE [sshd] Ban 192.0.2.40\nNOTICE [sshd] Ban 198.51.100.1",
			ok:   false,
		},
		{
			name: "overlong line rejected",
			line: strings.Repeat("a", maxLineLen+1),
			ok:   false,
		},
		{
			name: "empty rejected",
			line: "",
			ok:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := ParseLine(tt.line, now)
			if ok != tt.ok {
				t.Fatalf("ParseLine() ok = %v, want %v (event %+v)", ok, tt.ok, got)
			}
			if !ok {
				return
			}
			if got.At.Format(time.RFC3339Nano) != tt.want.At.Format(time.RFC3339Nano) {
				t.Fatalf("At = %v, want %v", got.At, tt.want.At)
			}
			if got.Jail != tt.want.Jail {
				t.Fatalf("Jail = %q, want %q", got.Jail, tt.want.Jail)
			}
			if got.IP != tt.want.IP {
				t.Fatalf("IP = %v, want %v", got.IP, tt.want.IP)
			}
			if got.Kind != tt.want.Kind {
				t.Fatalf("Kind = %q, want %q", got.Kind, tt.want.Kind)
			}
		})
	}
}

func TestParseJournal(t *testing.T) {
	at := time.Date(2026, 12, 9, 10, 15, 0, 0, time.UTC)

	tests := []struct {
		name    string
		message string
		at      time.Time
		want    Event
		ok      bool
	}{
		{
			name:    "full logger line uses metadata time",
			message: "fail2ban.actions        [183]: NOTICE  [sshd] Ban 192.0.2.40",
			at:      at,
			want:    Event{At: at, Jail: "sshd", IP: mustAddr(t, "192.0.2.40"), Kind: KindBan},
			ok:      true,
		},
		{
			name:    "simple text unban",
			message: "NOTICE [sshd] Unban 2001:db8::40",
			at:      at,
			want:    Event{At: at, Jail: "sshd", IP: mustAddr(t, "2001:db8::40"), Kind: KindUnban},
			ok:      true,
		},
		{
			name:    "embedded timestamp without metadata",
			message: "2026-12-09 10:15:00,112 fail2ban.actions [183]: NOTICE [sshd] Ban 192.0.2.40",
			at:      time.Time{},
			want:    Event{At: time.Date(2026, 12, 9, 10, 15, 0, 112000000, time.UTC), Jail: "sshd", IP: mustAddr(t, "192.0.2.40"), Kind: KindBan},
			ok:      true,
		},
		{
			name:    "metadata time wins over embedded timestamp",
			message: "2026-12-09 09:00:00,000 fail2ban.actions [183]: NOTICE [sshd] Ban 192.0.2.40",
			at:      at,
			want:    Event{At: at, Jail: "sshd", IP: mustAddr(t, "192.0.2.40"), Kind: KindBan},
			ok:      true,
		},
		{
			name:    "no time rejected",
			message: "NOTICE [sshd] Ban 192.0.2.40",
			at:      time.Time{},
			ok:      false,
		},
		{
			name:    "malformed embedded timestamp rejected even with metadata",
			message: "2026-13-40 10:15:00,112 fail2ban.actions [183]: NOTICE [sshd] Ban 192.0.2.40",
			at:      at,
			ok:      false,
		},
		{
			name:    "trailing text rejected",
			message: "NOTICE [sshd] Ban 192.0.2.40 and more",
			at:      at,
			ok:      false,
		},
		{
			name:    "wrong level rejected",
			message: "WARNING [sshd] Found 192.0.2.40",
			at:      at,
			ok:      false,
		},
		{
			name:    "control char rejected",
			message: "NOTICE [sshd] Ban 192.0.2.40\x01",
			at:      at,
			ok:      false,
		},
		{
			name:    "zone address rejected",
			message: "NOTICE [sshd] Ban fe80::1%eth0",
			at:      at,
			ok:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := ParseJournal(tt.message, tt.at)
			if ok != tt.ok {
				t.Fatalf("ParseJournal() ok = %v, want %v (event %+v)", ok, tt.ok, got)
			}
			if !ok {
				return
			}
			if !got.At.Equal(tt.want.At) {
				t.Fatalf("At = %v, want %v", got.At, tt.want.At)
			}
			if got.Jail != tt.want.Jail || got.IP != tt.want.IP || got.Kind != tt.want.Kind {
				t.Fatalf("event = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestMatchesJail(t *testing.T) {
	tests := []struct {
		name  string
		jail  string
		allow []string
		want  bool
	}{
		{name: "default sshd", jail: "sshd", want: true},
		{name: "default rejects sshd-ddos", jail: "sshd-ddos", want: false},
		{name: "case sensitive", jail: "SSHD", want: false},
		{name: "explicit sshd-ddos", jail: "sshd-ddos", allow: []string{"sshd", "sshd-ddos"}, want: true},
		{name: "explicit list miss", jail: "nginx", allow: []string{"sshd"}, want: false},
		{name: "empty jail", jail: "", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := MatchesJail(tt.jail, tt.allow); got != tt.want {
				t.Fatalf("MatchesJail(%q, %v) = %v, want %v", tt.jail, tt.allow, got, tt.want)
			}
		})
	}
}

func TestDeduper(t *testing.T) {
	var d Deduper
	ip := mustAddr(t, "192.0.2.40")
	at1 := time.Unix(1000, 0).UTC()
	at2 := time.Unix(2000, 0).UTC()
	at3 := time.Unix(3000, 0).UTC()

	ban := Event{At: at1, Jail: "sshd", IP: ip, Kind: KindBan}
	if !d.New(ban) {
		t.Fatal("first ban should be new")
	}
	if d.New(ban) {
		t.Fatal("identical duplicate should be suppressed")
	}
	if !d.New(Event{At: at2, Jail: "sshd", IP: ip, Kind: KindUnban}) {
		t.Fatal("unban should be new")
	}
	if !d.New(Event{At: at3, Jail: "sshd", IP: ip, Kind: KindBan}) {
		t.Fatal("ban after unban should be new")
	}
	if !d.New(Event{At: at1, Jail: "sshd-ddos", IP: ip, Kind: KindBan}) {
		t.Fatal("different jail should be independent")
	}
}

func TestDeduperBounded(t *testing.T) {
	var d Deduper
	d.Limit = 2
	at := time.Unix(4000, 0).UTC()

	for i := 1; i <= 2; i++ {
		e := Event{At: at, Jail: "sshd", IP: netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), Kind: KindBan}
		if !d.New(e) {
			t.Fatalf("insert %d should be new", i)
		}
	}
	if got := len(d.last); got > 2 {
		t.Fatalf("deduper kept %d entries, want <= 2", got)
	}
	third := Event{At: at, Jail: "sshd", IP: netip.AddrFrom4([4]byte{192, 0, 2, 3}), Kind: KindBan}
	if !d.New(third) {
		t.Fatal("third distinct address should be new")
	}
	if got := len(d.last); got > 2 {
		t.Fatalf("deduper kept %d entries after eviction, want <= 2", got)
	}
}
