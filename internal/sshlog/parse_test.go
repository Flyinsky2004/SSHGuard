package sshlog

import (
	"testing"
	"time"

	"github.com/flyinsky2004/sshguard/internal/logfeed"
)

var refNow = time.Date(2026, 2, 1, 12, 0, 0, 0, time.Local)

func parseLine(line string, now time.Time) (Event, bool) {
	return Parse(logfeed.Record{Line: line}, now)
}

func TestParseAccepted(t *testing.T) {
	tests := []struct {
		name   string
		line   string
		user   string
		ip     string
		method string
		fp     string
		port   uint16
		host   string
		pid    int
	}{
		{
			name:   "legacy syslog password",
			line:   "Jan 22 10:15:30 myhost sshd[12345]: Accepted password for admin from 192.0.2.5 port 54321 ssh2",
			user:   "admin",
			ip:     "192.0.2.5",
			method: "password",
			port:   54321,
			host:   "myhost",
			pid:    12345,
		},
		{
			name:   "split sshd-session with sha256",
			line:   "2026-09-25T02:48:45.511991+08:00 localhost sshd-session[14193]: Accepted publickey for root from 2001:db8::1 port 43156 ssh2: ED25519 SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
			user:   "root",
			ip:     "2001:db8::1",
			method: "publickey",
			fp:     "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
			port:   43156,
			host:   "localhost",
			pid:    14193,
		},
		{
			name:   "ipv4 mapped address normalized",
			line:   "Jan 22 10:15:30 myhost sshd[7]: Accepted publickey for bob from ::ffff:192.0.2.9 port 22 ssh2: RSA MD5:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
			user:   "bob",
			ip:     "192.0.2.9",
			method: "publickey",
			fp:     "MD5:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
			port:   22,
			host:   "myhost",
			pid:    7,
		},
		{
			name:   "sshd-auth program",
			line:   "2026-09-25T02:48:45Z node sshd-auth[555]: Accepted keyboard-interactive/pam for eve from 198.51.100.7 port 7000 ssh2",
			user:   "eve",
			ip:     "198.51.100.7",
			method: "keyboard-interactive/pam",
			port:   7000,
			host:   "node",
			pid:    555,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			event, ok := parseLine(tc.line, refNow)
			if !ok {
				t.Fatalf("line was not parsed: %s", tc.line)
			}
			if event.Kind != KindAccepted {
				t.Fatalf("kind = %q, want %q", event.Kind, KindAccepted)
			}
			if event.User != tc.user || event.IP.String() != tc.ip || event.Port != tc.port {
				t.Fatalf("unexpected source: %+v", event)
			}
			if event.Method != tc.method {
				t.Fatalf("method = %q, want %q", event.Method, tc.method)
			}
			if event.KeyFingerprint != tc.fp {
				t.Fatalf("fingerprint = %q, want %q", event.KeyFingerprint, tc.fp)
			}
			if event.Host != tc.host || event.PID != tc.pid {
				t.Fatalf("unexpected host/pid: host=%q pid=%d", event.Host, event.PID)
			}
		})
	}
}

func TestAcceptedFingerprintDropsExtraDescription(t *testing.T) {
	line := "2026-09-25T02:48:45Z h sshd[1]: Accepted publickey for alice from 192.0.2.10 port 22 ssh2: ED25519 SHA256:abc123= extra words that must not leak"
	event, ok := parseLine(line, refNow)
	if !ok {
		t.Fatal("line was not parsed")
	}
	if event.KeyFingerprint != "SHA256:abc123=" {
		t.Fatalf("fingerprint = %q", event.KeyFingerprint)
	}
}

func TestParseFailuresAndInvalidUsers(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		kind    string
		user    string
		method  string
		invalid bool
		ip      string
		port    uint16
	}{
		{
			name:   "failed password valid user",
			line:   "Jan 22 10:15:30 h sshd[1]: Failed password for admin from 192.0.2.5 port 54321 ssh2",
			kind:   KindFailed,
			user:   "admin",
			method: "password",
			ip:     "192.0.2.5",
			port:   54321,
		},
		{
			name:    "failed password invalid user stays failed",
			line:    "Jan 22 10:15:30 h sshd[1]: Failed password for invalid user mallory from 198.51.100.9 port 40000 ssh2",
			kind:    KindFailed,
			user:    "mallory",
			method:  "password",
			invalid: true,
			ip:      "198.51.100.9",
			port:    40000,
		},
		{
			name:    "failed publickey invalid user",
			line:    "2026-09-25T02:48:45Z h sshd-auth[9]: Failed publickey for invalid user bob from 2001:db8::5 port 1234 ssh2",
			kind:    KindFailed,
			user:    "bob",
			method:  "publickey",
			invalid: true,
			ip:      "2001:db8::5",
			port:    1234,
		},
		{
			name:    "standalone invalid user has no method",
			line:    "Jan 22 10:15:30 h sshd-session[2]: Invalid user carol from 203.0.113.4 port 2222",
			kind:    KindInvalidUser,
			user:    "carol",
			method:  "",
			invalid: true,
			ip:      "203.0.113.4",
			port:    2222,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			event, ok := parseLine(tc.line, refNow)
			if !ok {
				t.Fatalf("line was not parsed: %s", tc.line)
			}
			if event.Kind != tc.kind || event.User != tc.user || event.Method != tc.method {
				t.Fatalf("unexpected event: %+v", event)
			}
			if event.InvalidUser != tc.invalid {
				t.Fatalf("InvalidUser = %v, want %v", event.InvalidUser, tc.invalid)
			}
			if event.IP.String() != tc.ip || event.Port != tc.port {
				t.Fatalf("unexpected source: %+v", event)
			}
		})
	}
}

func TestParseDisconnect(t *testing.T) {
	tests := []struct {
		name string
		line string
		user string
		ip   string
		port uint16
	}{
		{
			name: "authenticated user",
			line: "2026-09-25T02:48:43.230992+08:00 localhost sshd-session[14158]: Disconnected from user root 192.0.2.10 port 34396",
			user: "root", ip: "192.0.2.10", port: 34396,
		},
		{
			name: "authenticated without user",
			line: "Jan 22 10:15:30 h sshd[1]: Disconnected from 192.0.2.10 port 22",
			ip:   "192.0.2.10", port: 22,
		},
		{
			name: "received disconnect user",
			line: "Jan 22 10:15:30 h sshd[1]: Received disconnect from user alice 198.51.100.8 port 1111:11: Bye Bye",
			user: "alice", ip: "198.51.100.8", port: 1111,
		},
		{
			name: "received disconnect no user",
			line: "Jan 22 10:15:30 h sshd[1]: Received disconnect from 198.51.100.8 port 2222:11: disconnected by user",
			ip:   "198.51.100.8", port: 2222,
		},
		{
			name: "connection closed by authenticated user",
			line: "Jan 22 10:15:30 h sshd-session[1]: Connection closed by user alice 192.0.2.10 port 54321",
			user: "alice", ip: "192.0.2.10", port: 54321,
		},
		{
			name: "connection reset by authenticated user",
			line: "Jan 22 10:15:30 h sshd-session[1]: Connection reset by user bob 198.51.100.11 port 6000",
			user: "bob", ip: "198.51.100.11", port: 6000,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			event, ok := parseLine(tc.line, refNow)
			if !ok {
				t.Fatalf("disconnect was not parsed: %s", tc.line)
			}
			if event.Kind != KindDisconnect || event.User != tc.user {
				t.Fatalf("unexpected event: %+v", event)
			}
			if event.IP.String() != tc.ip || event.Port != tc.port {
				t.Fatalf("unexpected source: %+v", event)
			}
		})
	}
}

func TestIgnoredLines(t *testing.T) {
	lines := []string{
		"2026-09-25T02:48:45Z h sshd[1]: Disconnected from 192.0.2.10 port 54321 [preauth]",
		"2026-09-25T02:48:45Z h sshd[1]: Disconnected from user alice 192.0.2.10 port 54321 [preauth]",
		"2026-09-25T02:48:45Z h sshd[1]: Unable to negotiate with 192.0.2.10 port 54321: no matching key exchange method found.",
		"2026-09-25T02:48:45Z h sshd[1]: Connection closed by 192.0.2.10 port 54321 [preauth]",
		"2026-09-25T02:48:45Z h sshd[1]: Connection closed by authenticating user alice 192.0.2.10 port 54321 [preauth]",
		"2026-09-25T02:48:45Z h sshd[1]: Connection closed by invalid user bob 192.0.2.10 port 54321 [preauth]",
		"2026-09-25T02:48:45Z h sshd[1]: Postponed publickey for alice from 192.0.2.10 port 54321 ssh2",
		"2026-09-25T02:48:45Z h sshd[1]: Postponed keyboard-interactive for alice from 192.0.2.10 port 54321 ssh2",
		"2026-09-25T02:48:45Z h sshd[1]: Connection closed by user alice 192.0.2.10 port 54321 [preauth]",
		"2026-09-25T02:48:45Z h sshd[1]: Connection reset by user alice 192.0.2.10 port 54321 [preauth]",
		"Jan 22 10:15:30 h sshd[1]: Accepted password for admin from 192.0.2.5 port 42suffix",
		"Jan 22 10:15:30 h sshd[1]: Accepted password for admin from 192.0.2.5 port 42:evil",
		"Jan 22 10:15:30 h sshd[1]: Failed password for admin from 192.0.2.5 port 42suffix",
		"Jan 22 10:15:30 h sshd[1]: Failed password for admin from 192.0.2.5 port 42:evil",
		"Jan 22 10:15:30 h sshd[1]: Invalid user carol from 192.0.2.5 port 42suffix",
		"2026-09-25T02:48:45Z h sshd[1]: pam_unix(sshd:session): session opened for user root(uid=0) by root(uid=0)",
		"Jan 22 10:15:30 h sudo[1]: Accepted password for admin from 192.0.2.5 port 54321 ssh2",
		"Jan 22 10:15:30 h sshd[1]: Accepted password for admin from not-an-ip port 54321",
		"Jan 22 10:15:30 h sshd[1]: Accepted password for admin from 192.0.2.5 port 0",
		"Jan 22 10:15:30 h sshd[1]: Accepted password for admin from 192.0.2.5 port 65536",
	}
	for _, line := range lines {
		if event, ok := parseLine(line, refNow); ok {
			t.Fatalf("line should have been ignored: %s -> %+v", line, event)
		}
	}
}

func TestParseJournalRecord(t *testing.T) {
	at := time.Date(2026, 9, 25, 2, 48, 45, 0, time.UTC)
	event, ok := Parse(logfeed.Record{
		Message: "Accepted password for alice from 198.51.100.20 port 2222 ssh2",
		Program: "sshd-session",
		Host:    "node1",
		PID:     4242,
		At:      at,
	}, refNow)
	if !ok {
		t.Fatal("journal record was not parsed")
	}
	if event.Kind != KindAccepted || event.Host != "node1" || event.PID != 4242 || !event.At.Equal(at) {
		t.Fatalf("unexpected event: %+v", event)
	}
	if event.User != "alice" || event.IP.String() != "198.51.100.20" || event.Port != 2222 {
		t.Fatalf("unexpected source: %+v", event)
	}
}

func TestParseJournalEmbeddedPrefix(t *testing.T) {
	event, ok := Parse(logfeed.Record{
		Message: "sshd-auth[777]: Failed password for root from 203.0.113.5 port 22 ssh2",
		Host:    "node2",
	}, refNow)
	if !ok {
		t.Fatal("journal record with embedded prefix was not parsed")
	}
	if event.Kind != KindFailed || event.User != "root" || event.PID != 777 || event.Host != "node2" {
		t.Fatalf("unexpected event: %+v", event)
	}
	if !event.At.Equal(refNow) {
		t.Fatalf("missing timestamp should fall back to now: %v", event.At)
	}
}

func TestParseRejectsNonSSHDProgram(t *testing.T) {
	_, ok := Parse(logfeed.Record{
		Message: "Accepted password for alice from 198.51.100.20 port 2222 ssh2",
		Program: "sudo",
		Host:    "node1",
		At:      refNow,
	}, refNow)
	if ok {
		t.Fatal("record from a non-sshd program was accepted")
	}

	if _, ok := Parse(logfeed.Record{}, refNow); ok {
		t.Fatal("empty record was accepted")
	}
}

func TestLegacyTimestampYearRollover(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 5, 0, 0, time.Local)

	old, ok := parseLine("Dec 31 23:59:59 h sshd[1]: Accepted password for a from 192.0.2.1 port 22", now)
	if !ok {
		t.Fatal("New Year line was not parsed")
	}
	if old.At.Year() != 2025 {
		t.Fatalf("year = %d, want 2025", old.At.Year())
	}

	same, ok := parseLine("Jan 1 00:01:00 h sshd[1]: Accepted password for a from 192.0.2.1 port 22", now)
	if !ok {
		t.Fatal("same-day line was not parsed")
	}
	if same.At.Year() != 2026 {
		t.Fatalf("year = %d, want 2026", same.At.Year())
	}
}

func TestISOTimestampPrecisionAndOffset(t *testing.T) {
	event, ok := parseLine("2026-09-25T02:48:45.511991+08:00 localhost sshd-session[1]: Accepted publickey for root from 192.0.2.1 port 22 ssh2", refNow)
	if !ok {
		t.Fatal("ISO line was not parsed")
	}
	want := time.Date(2026, 9, 25, 2, 48, 45, 511991000, time.FixedZone("", 8*3600))
	if !event.At.Equal(want) {
		t.Fatalf("timestamp = %v, want %v", event.At, want)
	}
}

func TestEmptyTimestampFallsBackToNow(t *testing.T) {
	event, ok := parseLine("sshd[1]: Accepted password for a from 192.0.2.1 port 22", refNow)
	if !ok {
		t.Fatal("bare sshd line was not parsed")
	}
	if !event.At.Equal(refNow) {
		t.Fatalf("timestamp = %v, want %v", event.At, refNow)
	}
}
