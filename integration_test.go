package main

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/flyinsky2004/sshguard/internal/authpolicy"
	"github.com/flyinsky2004/sshguard/internal/fail2ban"
	"github.com/flyinsky2004/sshguard/internal/logfeed"
	"github.com/flyinsky2004/sshguard/internal/sshlog"
)

func TestFormatSourceBracketsIPv6(t *testing.T) {
	got := formatSource(&SSHEvent{SourceIP: "2001:db8::1", SourcePort: "2222"})
	if got != "[2001:db8::1]:2222" {
		t.Fatalf("formatSource = %q, want [2001:db8::1]:2222", got)
	}
	if got := formatSource(&SSHEvent{SourceIP: "192.0.2.5", SourcePort: "22"}); got != "192.0.2.5:22" {
		t.Fatalf("formatSource IPv4 = %q", got)
	}
}

func TestDeduperKeepsDistinctPasswordSubmissions(t *testing.T) {
	d := newEventDeduper(time.Second, 16)
	base := sshlog.Event{
		Kind:   sshlog.KindFailed,
		PID:    4242,
		User:   "root",
		IP:     netip.MustParseAddr("192.0.2.5"),
		Port:   2200,
		Method: "password",
	}
	first := base
	first.At = time.Unix(100, 0)
	second := base
	second.At = time.Unix(101, 0)

	firstRecord := logfeed.Record{Line: "Jan  1 00:01:40 host sshd[4242]: Failed password for root from 192.0.2.5 port 2200 ssh2"}
	secondRecord := logfeed.Record{Line: "Jan  1 00:01:41 host sshd[4242]: Failed password for root from 192.0.2.5 port 2200 ssh2"}

	if d.duplicate(dedupKey(first, firstRecord)) {
		t.Fatal("first submission was treated as a duplicate")
	}
	if d.duplicate(dedupKey(second, secondRecord)) {
		t.Fatal("a later distinct password submission was merged into the first")
	}
	if !d.duplicate(dedupKey(first, firstRecord)) {
		t.Fatal("an identical repeated log line was not suppressed")
	}
}

func TestResolveAuthSourceExplicitFileMissing(t *testing.T) {
	cfg := &Config{AuthSource: "file", LogPath: "/nonexistent/sshguard/auth.log"}
	if _, err := resolveAuthSource(cfg); err == nil {
		t.Fatal("explicit missing file source was accepted")
	}
}

func TestFailureTextEscapesExternalText(t *testing.T) {
	ev := sshlog.Event{
		Kind:        sshlog.KindFailed,
		At:          time.Unix(100, 0),
		User:        "<bob>",
		IP:          netip.MustParseAddr("192.0.2.5"),
		Port:        2200,
		Method:      "password",
		InvalidUser: false,
	}
	decision := authpolicy.Decision{
		NotifyFailure: true,
		FailureCount:  5,
		FailureUsers:  []string{"<bob>"},
		FailureWindow: 5 * time.Minute,
	}
	text := buildFailureText(ev, decision)
	if strings.Contains(text, "<bob>") {
		t.Fatalf("user text was not escaped: %q", text)
	}
	if !strings.Contains(text, "&lt;bob&gt;") || !strings.Contains(text, "密码认证失败") {
		t.Fatalf("failure text lost escaped user or password method: %q", text)
	}
}

func TestLoginTextMarksNovelty(t *testing.T) {
	ev := &SSHEvent{
		Timestamp:  time.Unix(100, 0),
		User:       "root",
		SourceIP:   "2001:db8::1",
		SourcePort: "22",
		AuthMethod: "publickey",
	}
	text := buildLoginText(ev, loginNotice{NewNetwork: true, NewKey: true, Fingerprint: "SHA256:abc"})
	for _, want := range []string{"[2001:db8::1]:22", "新来源网段", "新公钥指纹", "SHA256:abc"} {
		if !strings.Contains(text, want) {
			t.Fatalf("login text missing %q: %q", want, text)
		}
	}
}

func TestLoginTextShowsFingerprintWithoutNovelty(t *testing.T) {
	ev := &SSHEvent{
		Timestamp:  time.Unix(100, 0),
		User:       "root",
		SourceIP:   "192.0.2.5",
		SourcePort: "22",
		AuthMethod: "publickey",
	}
	text := buildLoginText(ev, loginNotice{Fingerprint: "SHA256:abc"})
	if !strings.Contains(text, "公钥指纹") || !strings.Contains(text, "SHA256:abc") {
		t.Fatalf("fingerprint was not shown without novelty: %q", text)
	}
	if strings.Contains(text, "新公钥指纹") {
		t.Fatalf("novelty marker appeared with novelty off: %q", text)
	}
}

func TestDedupKeyIsFixedLengthDigest(t *testing.T) {
	ev := sshlog.Event{
		Kind:   sshlog.KindFailed,
		PID:    7,
		User:   "root",
		IP:     netip.MustParseAddr("192.0.2.5"),
		Port:   22,
		Method: "password",
		At:     time.Unix(100, 0),
	}
	long := strings.Repeat("A", 8192)
	key := dedupKey(ev, logfeed.Record{Line: long})
	if len(key) != 64 {
		t.Fatalf("dedup key length = %d, want fixed 64-char digest", len(key))
	}
	if other := dedupKey(ev, logfeed.Record{Line: long + "B"}); other == key {
		t.Fatal("different raw records produced the same dedup key")
	}
}

func TestInvalidKeyRequiresPairingFields(t *testing.T) {
	valid := sshlog.Event{
		Kind: sshlog.KindInvalidUser,
		PID:  7,
		User: "root",
		IP:   netip.MustParseAddr("192.0.2.5"),
		Port: 22,
	}
	if _, ok := invalidKeyFor(valid); !ok {
		t.Fatal("complete invalid-user event was not pairable")
	}
	noPort := valid
	noPort.Port = 0
	if _, ok := invalidKeyFor(noPort); ok {
		t.Fatal("invalid-user event without source port was pairable")
	}
	noUser := valid
	noUser.User = ""
	if _, ok := invalidKeyFor(noUser); ok {
		t.Fatal("invalid-user event without account was pairable")
	}
}

func TestFail2banTextIsStructured(t *testing.T) {
	event := fail2ban.Event{
		At:   time.Unix(100, 0),
		Jail: "sshd",
		IP:   netip.MustParseAddr("192.0.2.40"),
		Kind: fail2ban.KindBan,
	}
	text := buildFail2banText(event)
	for _, want := range []string{"封禁", "sshd", "192.0.2.40"} {
		if !strings.Contains(text, want) {
			t.Fatalf("fail2ban text missing %q: %q", want, text)
		}
	}
}

func TestNotifierOverloadAndClose(t *testing.T) {
	gate := make(chan struct{})
	started := make(chan struct{}, 1)
	n := newNotifierWithSend(1, func(string) error {
		select {
		case started <- struct{}{}:
		default:
		}
		<-gate
		return nil
	})

	if err := n.enqueue("one"); err != nil {
		t.Fatalf("enqueue one: %v", err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not start sending")
	}
	if err := n.enqueue("two"); err != nil {
		t.Fatalf("enqueue two: %v", err)
	}
	if err := n.enqueue("three"); !errors.Is(err, errNotifierBusy) {
		t.Fatalf("full queue error = %v, want errNotifierBusy", err)
	}

	close(gate)
	n.close(2 * time.Second)
	if err := n.enqueue("late"); !errors.Is(err, errNotifierClosed) {
		t.Fatalf("enqueue after close = %v, want errNotifierClosed", err)
	}
}

func TestEndpointTextHandlesIPv6(t *testing.T) {
	if got := endpointText("2001:db8::1", 22); got != "[2001:db8::1]:22" {
		t.Fatalf("endpointText = %q", got)
	}
	if got := endpointText("192.0.2.5", 0); got != "192.0.2.5" {
		t.Fatalf("endpointText without port = %q", got)
	}
}
