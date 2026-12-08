package authpolicy

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

var (
	baseTime = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	ipA      = netip.MustParseAddr("192.0.2.10")
	ipB      = netip.MustParseAddr("198.51.100.20")
	ipC      = netip.MustParseAddr("203.0.113.30")
)

func mustNew(t *testing.T, opts Options) *Policy {
	t.Helper()
	p, err := New(opts)
	if err != nil {
		t.Fatalf("New(%+v): %v", opts, err)
	}
	return p
}

func mustObserve(t *testing.T, p *Policy, a Attempt) Decision {
	t.Helper()
	d, err := p.Observe(a)
	if err != nil {
		t.Fatalf("Observe(%+v): %v", a, err)
	}
	return d
}

func failedAt(at time.Time, user string, ip netip.Addr) Attempt {
	return Attempt{Kind: KindFailed, At: at, User: user, IP: ip, Port: 2200, PID: 10}
}

func TestNewValidation(t *testing.T) {
	cases := []struct {
		name    string
		opts    Options
		wantErr bool
	}{
		{name: "zero", opts: Options{}},
		{name: "off", opts: Options{FailureMode: ModeOff}},
		{name: "immediate", opts: Options{FailureMode: ModeImmediate}},
		{name: "aggregate", opts: Options{FailureMode: ModeAggregate}},
		{name: "unknown mode", opts: Options{FailureMode: "burst"}, wantErr: true},
		{name: "negative window", opts: Options{Window: -time.Second}, wantErr: true},
		{name: "negative threshold", opts: Options{Threshold: -1}, wantErr: true},
		{name: "novelty without path", opts: Options{Novelty: true}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := New(tc.opts)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("New(%+v) succeeded, want error", tc.opts)
				}
				return
			}
			if err != nil {
				t.Fatalf("New(%+v): %v", tc.opts, err)
			}
			if p.window == 0 || p.threshold == 0 {
				t.Fatalf("defaults not applied: window=%v threshold=%d", p.window, p.threshold)
			}
		})
	}
}

func TestAggregateNotifiesOncePerWindow(t *testing.T) {
	p := mustNew(t, Options{FailureMode: ModeAggregate, Window: time.Minute, Threshold: 3})

	wantNotify := []bool{false, false, true, false, false}
	for i, want := range wantNotify {
		at := baseTime.Add(time.Duration(i) * time.Second)
		d := mustObserve(t, p, failedAt(at, "testuser", ipA))
		if d.NotifyFailure != want {
			t.Fatalf("event %d: NotifyFailure=%v, want %v", i, d.NotifyFailure, want)
		}
		if d.FailureCount != i+1 {
			t.Fatalf("event %d: FailureCount=%d, want %d", i, d.FailureCount, i+1)
		}
		if d.FailureWindow != time.Minute {
			t.Fatalf("event %d: FailureWindow=%v", i, d.FailureWindow)
		}
	}

	// Exactly at the window boundary a new window starts and counts again.
	d := mustObserve(t, p, failedAt(baseTime.Add(time.Minute), "testuser", ipA))
	if d.FailureCount != 1 || d.NotifyFailure {
		t.Fatalf("boundary: count=%d notify=%v, want 1/false", d.FailureCount, d.NotifyFailure)
	}
	// The new window triggers again at its own threshold.
	for i := 0; i < 2; i++ {
		d = mustObserve(t, p, failedAt(baseTime.Add(time.Minute+time.Duration(i+1)*time.Second), "testuser", ipA))
	}
	if !d.NotifyFailure || d.FailureCount != 3 {
		t.Fatalf("re-trigger: count=%d notify=%v, want 3/true", d.FailureCount, d.NotifyFailure)
	}
}

func TestWindowBoundaryIsHalfOpen(t *testing.T) {
	p := mustNew(t, Options{FailureMode: ModeAggregate, Window: time.Minute, Threshold: 2})
	mustObserve(t, p, failedAt(baseTime, "testuser", ipA))
	d := mustObserve(t, p, failedAt(baseTime.Add(time.Minute-time.Nanosecond), "testuser", ipA))
	if d.FailureCount != 2 || !d.NotifyFailure {
		t.Fatalf("just inside boundary: count=%d notify=%v, want 2/true", d.FailureCount, d.NotifyFailure)
	}

	other := mustNew(t, Options{FailureMode: ModeAggregate, Window: time.Minute, Threshold: 2})
	mustObserve(t, other, failedAt(baseTime, "testuser", ipB))
	d = mustObserve(t, other, failedAt(baseTime.Add(time.Minute), "testuser", ipB))
	if d.FailureCount != 1 || d.NotifyFailure {
		t.Fatalf("at boundary: count=%d notify=%v, want 1/false", d.FailureCount, d.NotifyFailure)
	}
}

func TestImmediateAndOffCounters(t *testing.T) {
	immediate := mustNew(t, Options{FailureMode: ModeImmediate, Window: time.Minute})
	for i := 0; i < 2; i++ {
		d := mustObserve(t, immediate, failedAt(baseTime.Add(time.Duration(i)*time.Second), "testuser", ipA))
		if !d.NotifyFailure {
			t.Fatalf("immediate event %d did not notify", i)
		}
	}

	off := mustNew(t, Options{FailureMode: ModeOff, Window: time.Minute})
	d := mustObserve(t, off, failedAt(baseTime, "testuser", ipA))
	if d.NotifyFailure || d.FailureCount != 1 {
		t.Fatalf("off: notify=%v count=%d, want false/1", d.NotifyFailure, d.FailureCount)
	}
	d = mustObserve(t, off, Attempt{Kind: KindAccepted, At: baseTime.Add(time.Second), User: "testuser", IP: ipA})
	if d.RecentFailures != 1 {
		t.Fatalf("off recent failures=%d, want 1", d.RecentFailures)
	}
}

func TestFailureUsersAreSortedAndBounded(t *testing.T) {
	p := mustNew(t, Options{FailureMode: ModeOff, Window: time.Minute})
	for _, user := range []string{"user-c", "user-a", "user-b"} {
		mustObserve(t, p, failedAt(baseTime, user, ipA))
	}
	d := mustObserve(t, p, failedAt(baseTime, "user-d", ipA))
	if want := []string{"user-a", "user-b", "user-c", "user-d"}; !reflect.DeepEqual(d.FailureUsers, want) {
		t.Fatalf("FailureUsers=%v, want %v", d.FailureUsers, want)
	}
}

func TestRecentFailuresFollowUserAndIP(t *testing.T) {
	p := mustNew(t, Options{FailureMode: ModeOff, Window: time.Minute})
	mustObserve(t, p, failedAt(baseTime, "testuser", ipA))
	mustObserve(t, p, failedAt(baseTime.Add(time.Second), "testuser", ipA))
	mustObserve(t, p, failedAt(baseTime.Add(time.Second), "otheruser", ipA))
	mustObserve(t, p, failedAt(baseTime.Add(time.Second), "testuser", ipB))

	d := mustObserve(t, p, Attempt{Kind: KindAccepted, At: baseTime.Add(2 * time.Second), User: "testuser", IP: ipA})
	if d.RecentFailures != 2 {
		t.Fatalf("RecentFailures=%d, want 2", d.RecentFailures)
	}
	// A successful login consumes its recent record; another success is quiet.
	d = mustObserve(t, p, Attempt{Kind: KindAccepted, At: baseTime.Add(3 * time.Second), User: "testuser", IP: ipA})
	if d.RecentFailures != 0 {
		t.Fatalf("second accepted RecentFailures=%d, want 0", d.RecentFailures)
	}
	// The same user on another IP is not associated.
	d = mustObserve(t, p, Attempt{Kind: KindAccepted, At: baseTime.Add(3 * time.Second), User: "testuser", IP: ipC})
	if d.RecentFailures != 0 {
		t.Fatalf("other IP RecentFailures=%d, want 0", d.RecentFailures)
	}
	// Recent failures expire with the window.
	late := mustObserve(t, p, Attempt{Kind: KindAccepted, At: baseTime.Add(2 * time.Minute), User: "otheruser", IP: ipA})
	if late.RecentFailures != 0 {
		t.Fatalf("expired RecentFailures=%d, want 0", late.RecentFailures)
	}
}

func TestInvalidIPAndEmptyUserAreNotAssociated(t *testing.T) {
	p := mustNew(t, Options{FailureMode: ModeImmediate, Window: time.Minute})
	d := mustObserve(t, p, Attempt{Kind: KindFailed, At: baseTime, User: "testuser", IP: netip.Addr{}})
	if d.NotifyFailure || d.FailureCount != 0 {
		t.Fatalf("invalid IP: notify=%v count=%d, want false/0", d.NotifyFailure, d.FailureCount)
	}

	d = mustObserve(t, p, failedAt(baseTime, "", ipA))
	if !d.NotifyFailure || d.FailureCount != 1 || len(d.FailureUsers) != 0 {
		t.Fatalf("empty user: notify=%v count=%d users=%v", d.NotifyFailure, d.FailureCount, d.FailureUsers)
	}
	d = mustObserve(t, p, Attempt{Kind: KindAccepted, At: baseTime.Add(time.Second), User: "", IP: ipA})
	if d.RecentFailures != 0 {
		t.Fatalf("empty user accepted RecentFailures=%d, want 0", d.RecentFailures)
	}

	// IPv4-in-IPv6 and plain IPv4 normalize to the same source.
	mapped := netip.MustParseAddr("::ffff:192.0.2.10")
	d = mustObserve(t, p, failedAt(baseTime.Add(2*time.Second), "", mapped))
	if d.FailureCount != 2 {
		t.Fatalf("mapped IPv4 FailureCount=%d, want 2", d.FailureCount)
	}
}

func TestInvalidUserAbsorbsOneFailedLine(t *testing.T) {
	p := mustNew(t, Options{FailureMode: ModeImmediate, Window: time.Minute})
	invalid := Attempt{
		Kind: KindInvalidUser, At: baseTime, User: "testuser", IP: ipA,
		Port: 2222, PID: 100, InvalidUser: true,
	}
	d := mustObserve(t, p, invalid)
	if !d.NotifyFailure || d.FailureCount != 1 {
		t.Fatalf("invalid_user: notify=%v count=%d, want true/1", d.NotifyFailure, d.FailureCount)
	}

	paired := invalid
	paired.Kind = KindFailed
	paired.At = baseTime.Add(time.Second)
	d = mustObserve(t, p, paired)
	if d.NotifyFailure || d.FailureCount != 0 {
		t.Fatalf("absorbed failed: notify=%v count=%d, want false/0", d.NotifyFailure, d.FailureCount)
	}

	// The next real failure on the same tuple must not be swallowed.
	paired.At = baseTime.Add(2 * time.Second)
	d = mustObserve(t, p, paired)
	if !d.NotifyFailure || d.FailureCount != 2 {
		t.Fatalf("next failed: notify=%v count=%d, want true/2", d.NotifyFailure, d.FailureCount)
	}

	// A different PID is a different candidate and is counted.
	other := paired
	other.PID = 101
	other.At = baseTime.Add(3 * time.Second)
	d = mustObserve(t, p, other)
	if !d.NotifyFailure || d.FailureCount != 3 {
		t.Fatalf("different PID: notify=%v count=%d, want true/3", d.NotifyFailure, d.FailureCount)
	}

	// The absorption token expires; a late failed line counts normally.
	lateInvalid := invalid
	lateInvalid.Port = 2223
	lateInvalid.PID = 200
	lateInvalid.At = baseTime.Add(10 * time.Second)
	if d = mustObserve(t, p, lateInvalid); d.FailureCount != 4 {
		t.Fatalf("late invalid count=%d, want 4", d.FailureCount)
	}
	lateFailed := lateInvalid
	lateFailed.Kind = KindFailed
	lateFailed.At = lateInvalid.At.Add(invalidAbsorbTTL)
	d = mustObserve(t, p, lateFailed)
	if !d.NotifyFailure || d.FailureCount != 5 {
		t.Fatalf("expired token: notify=%v count=%d, want true/5", d.NotifyFailure, d.FailureCount)
	}
}

func TestNoveltyBaselinesAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	p := mustNew(t, Options{Novelty: true, BaselinePath: path})

	accepted := func(at time.Time, user string, ip netip.Addr, fp string) Decision {
		return mustObserve(t, p, Attempt{Kind: KindAccepted, At: at, User: user, IP: ip, KeyFingerprint: fp})
	}

	d := accepted(baseTime, "testuser", ipA, "SHA256:first")
	if d.NewNetwork || d.NewKey {
		t.Fatalf("first source: newNetwork=%v newKey=%v, want false/false", d.NewNetwork, d.NewKey)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("baseline was not written: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("baseline mode=%04o, want 0600", perm)
	}

	d = accepted(baseTime.Add(time.Second), "testuser", ipB, "SHA256:first")
	if !d.NewNetwork || d.NewKey {
		t.Fatalf("second network: newNetwork=%v newKey=%v, want true/false", d.NewNetwork, d.NewKey)
	}
	d = accepted(baseTime.Add(2*time.Second), "testuser", ipB, "SHA256:second")
	if d.NewNetwork || !d.NewKey {
		t.Fatalf("second key: newNetwork=%v newKey=%v, want false/true", d.NewNetwork, d.NewKey)
	}
	d = accepted(baseTime.Add(3*time.Second), "testuser", ipB, "SHA256:second")
	if d.NewNetwork || d.NewKey {
		t.Fatalf("repeat: newNetwork=%v newKey=%v, want false/false", d.NewNetwork, d.NewKey)
	}

	// A restart keeps the learned values and does not alert again.
	reloaded := mustNew(t, Options{Novelty: true, BaselinePath: path})
	d = mustObserve(t, reloaded, Attempt{Kind: KindAccepted, At: baseTime.Add(4 * time.Second), User: "testuser", IP: ipB, KeyFingerprint: "SHA256:second"})
	if d.NewNetwork || d.NewKey {
		t.Fatalf("reloaded: newNetwork=%v newKey=%v, want false/false", d.NewNetwork, d.NewKey)
	}

	// Baselines are per account.
	d = accepted(baseTime.Add(5*time.Second), "otheruser", ipA, "SHA256:first")
	if d.NewNetwork || d.NewKey {
		t.Fatalf("first source for new account: newNetwork=%v newKey=%v, want false/false", d.NewNetwork, d.NewKey)
	}
}

func TestNoveltyIPv6PrefixAndMissingFingerprint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	p := mustNew(t, Options{Novelty: true, BaselinePath: path})

	ip1 := netip.MustParseAddr("2001:db8:1:2::1")
	ip2 := netip.MustParseAddr("2001:db8:1:2::2")
	ip3 := netip.MustParseAddr("2001:db8:1:3::1")

	d := mustObserve(t, p, Attempt{Kind: KindAccepted, At: baseTime, User: "testuser", IP: ip1})
	if d.NewNetwork || d.NewKey {
		t.Fatalf("first IPv6 source: newNetwork=%v newKey=%v", d.NewNetwork, d.NewKey)
	}
	d = mustObserve(t, p, Attempt{Kind: KindAccepted, At: baseTime.Add(time.Second), User: "testuser", IP: ip2})
	if d.NewNetwork {
		t.Fatalf("same /64 reported as new network")
	}
	d = mustObserve(t, p, Attempt{Kind: KindAccepted, At: baseTime.Add(2 * time.Second), User: "testuser", IP: ip3})
	if !d.NewNetwork {
		t.Fatalf("different /64 was not reported as new network")
	}

	// A missing fingerprint must not look like a new key; the first real one
	// seeds the baseline.
	path2 := filepath.Join(t.TempDir(), "baseline.json")
	q := mustNew(t, Options{Novelty: true, BaselinePath: path2})
	d = mustObserve(t, q, Attempt{Kind: KindAccepted, At: baseTime, User: "nokey", IP: ipA})
	if d.NewKey {
		t.Fatalf("missing fingerprint reported as new key")
	}
	d = mustObserve(t, q, Attempt{Kind: KindAccepted, At: baseTime.Add(time.Second), User: "nokey", IP: ipA, KeyFingerprint: "SHA256:later"})
	if d.NewKey {
		t.Fatalf("first fingerprint reported as new key")
	}
}

func TestNoveltyRejectsDamagedBaseline(t *testing.T) {
	dir := t.TempDir()

	corrupt := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{Novelty: true, BaselinePath: corrupt}); err == nil {
		t.Fatalf("corrupt baseline accepted")
	}

	insecure := filepath.Join(dir, "insecure.json")
	if err := os.WriteFile(insecure, []byte(`{"version":1,"users":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(insecure, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{Novelty: true, BaselinePath: insecure}); err == nil {
		t.Fatalf("insecure baseline accepted")
	}

	wrongVersion := filepath.Join(dir, "version.json")
	if err := os.WriteFile(wrongVersion, []byte(`{"version":99,"users":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{Novelty: true, BaselinePath: wrongVersion}); err == nil {
		t.Fatalf("unsupported baseline version accepted")
	}
}

func TestNoveltyDisabledDoesNotTouchBaseline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	p := mustNew(t, Options{BaselinePath: path})
	mustObserve(t, p, Attempt{Kind: KindAccepted, At: baseTime, User: "testuser", IP: ipA, KeyFingerprint: "SHA256:first"})
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("baseline touched with novelty disabled: %v", err)
	}
}

func TestClockAnomalyIsClamped(t *testing.T) {
	p := mustNew(t, Options{FailureMode: ModeAggregate, Window: time.Minute, Threshold: 2})
	mustObserve(t, p, failedAt(baseTime.Add(30*time.Second), "testuser", ipA))
	// An out-of-order event is evaluated at the latest observed time, so it
	// stays in the current window instead of opening a negative one.
	d := mustObserve(t, p, failedAt(baseTime, "testuser", ipA))
	if d.FailureCount != 2 || !d.NotifyFailure {
		t.Fatalf("clamped event: count=%d notify=%v, want 2/true", d.FailureCount, d.NotifyFailure)
	}
}

func TestUnknownKindIsIgnored(t *testing.T) {
	p := mustNew(t, Options{FailureMode: ModeImmediate, Window: time.Minute})
	d := mustObserve(t, p, Attempt{Kind: "session_open", At: baseTime, User: "testuser", IP: ipA})
	if !reflect.DeepEqual(d, Decision{}) {
		t.Fatalf("unknown kind produced %+v", d)
	}
}
