package fileaudit

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func newTestWatcher(patterns []string) (*watcher, *[]Change) {
	changes := new([]Change)
	return &watcher{
		patterns: patterns,
		interval: time.Hour,
		emit: func(change Change) {
			*changes = append(*changes, change)
		},
		report:   func(error) {},
		errTimes: make(map[string]time.Time),
	}, changes
}

func TestStartDisabled(t *testing.T) {
	if err := Start(context.Background(), nil, -time.Second, nil, nil); err != nil {
		t.Fatalf("空路径应立即关闭: %v", err)
	}
}

func TestStartValidation(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name     string
		paths    []string
		interval time.Duration
		wantErr  bool
	}{
		{"relative", []string{"etc/ssh/sshd_config"}, 0, true},
		{"negative interval", []string{filepath.Join(dir, "x")}, -time.Second, true},
		{"bad pattern", []string{filepath.Join(dir, "[bad")}, 0, true},
		{"nul", []string{"/tmp/\x00bad"}, 0, true},
		{"empty entry", []string{""}, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Start(context.Background(), tc.paths, tc.interval, nil, nil)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

func TestStartAcceptsMissingAbsolutePath(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := Start(ctx, []string{filepath.Join(t.TempDir(), "future")}, 0, nil, nil); err != nil {
		t.Fatalf("不存在的绝对路径应在基线阶段被接受: %v", err)
	}
}

func TestScanBaselineIsSilentThenDetectsModification(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(path, []byte("PermitRootLogin no\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, changes := newTestWatcher([]string{path})
	ctx := context.Background()

	if err := w.scan(ctx, true); err != nil {
		t.Fatal(err)
	}
	if len(*changes) != 0 {
		t.Fatalf("基线不应报告变化: %v", *changes)
	}
	if err := w.scan(ctx, false); err != nil {
		t.Fatal(err)
	}
	if len(*changes) != 0 {
		t.Fatalf("未变更的轮次不应报告: %v", *changes)
	}

	if err := os.WriteFile(path, []byte("PermitRootLogin yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.scan(ctx, false); err != nil {
		t.Fatal(err)
	}
	if len(*changes) != 1 || (*changes)[0].Kind != kindModified || (*changes)[0].Path != path {
		t.Fatalf("期望一次 modified, 得到 %v", *changes)
	}
}

func TestScanAtomicReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(path, []byte("ssh-ed25519 AAAA example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, changes := newTestWatcher([]string{path})
	ctx := context.Background()
	if err := w.scan(ctx, true); err != nil {
		t.Fatal(err)
	}

	replacement := filepath.Join(dir, "replacement")
	if err := os.WriteFile(replacement, []byte("ssh-ed25519 BBBB example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	if err := w.scan(ctx, false); err != nil {
		t.Fatal(err)
	}
	if len(*changes) != 1 || (*changes)[0].Kind != kindModified {
		t.Fatalf("原子替换应报告一次 modified: %v", *changes)
	}
}

func TestScanDeletion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	w, changes := newTestWatcher([]string{path})
	ctx := context.Background()
	if err := w.scan(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := w.scan(ctx, false); err != nil {
		t.Fatal(err)
	}
	if len(*changes) != 1 || (*changes)[0].Kind != kindRemoved {
		t.Fatalf("删除应报告一次 removed: %v", *changes)
	}
}

func TestScanPermissionChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte("data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	w, changes := newTestWatcher([]string{path})
	ctx := context.Background()
	if err := w.scan(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := w.scan(ctx, false); err != nil {
		t.Fatal(err)
	}
	if len(*changes) != 1 || (*changes)[0].Kind != kindModified {
		t.Fatalf("权限变化应报告一次 modified: %v", *changes)
	}
}

func TestExpandPatternsDeduplicatesAndSorts(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.conf", "b.conf", "c.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	got, err := expandPatterns([]string{
		filepath.Join(dir, "*.conf"),
		filepath.Join(dir, "a*"),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(dir, "a.conf"), filepath.Join(dir, "b.conf")}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}

func TestReadSignatureRejectsNonRegular(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("无法创建符号链接: %v", err)
	}

	for _, path := range []string{link, dir} {
		if _, _, err := readSignature(path); !errors.Is(err, errNotRegular) {
			t.Fatalf("%s 应被拒绝为非普通文件, 得到 %v", path, err)
		}
	}
	if _, _, err := readSignature(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("缺失文件应返回不存在, 得到 %v", err)
	}
}

func TestReadSignatureContentCap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large")
	data := bytes.Repeat([]byte("a"), maxDigestBytes+16)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sig, exceeds, err := readSignature(path)
	if err != nil {
		t.Fatal(err)
	}
	if !exceeds {
		t.Fatal("超过摘要上限应被标记")
	}
	if sig.size != int64(len(data)) {
		t.Fatalf("size=%d want %d", sig.size, len(data))
	}
}

func TestCompareStateTransitions(t *testing.T) {
	first := signature{digest: [32]byte{1}, size: 1, perm: 0o600, uid: 1000, gid: 1000}
	second := signature{digest: [32]byte{2}, size: 2, perm: 0o600, uid: 1000, gid: 1000}
	now := time.Unix(1, 0)

	cases := []struct {
		name     string
		prev     map[string]entry
		observed map[string]observation
		wantKind string
	}{
		{
			name:     "added",
			prev:     nil,
			observed: map[string]observation{"/a": {regular: true, sig: &first}},
			wantKind: kindAdded,
		},
		{
			name:     "modified",
			prev:     map[string]entry{"/a": {sig: first, has: true}},
			observed: map[string]observation{"/a": {regular: true, sig: &second}},
			wantKind: kindModified,
		},
		{
			name:     "removed because missing",
			prev:     map[string]entry{"/a": {sig: first, has: true}},
			observed: map[string]observation{},
			wantKind: kindRemoved,
		},
		{
			name:     "removed because non-regular",
			prev:     map[string]entry{"/a": {sig: first, has: true}},
			observed: map[string]observation{"/a": {regular: false}},
			wantKind: kindRemoved,
		},
		{
			name:     "unreadable keeps baseline",
			prev:     map[string]entry{"/a": {sig: first, has: true}},
			observed: map[string]observation{"/a": {regular: true, unreadable: true}},
			wantKind: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			next, changes := compareState(tc.prev, tc.observed, false, now)
			if tc.wantKind == "" {
				if len(changes) != 0 {
					t.Fatalf("不应报告变化: %v", changes)
				}
				if got := next["/a"]; !got.has || got.sig != first {
					t.Fatalf("应保留上次成功基线: %+v", got)
				}
				return
			}
			if len(changes) != 1 || changes[0].Kind != tc.wantKind {
				t.Fatalf("want %s, got %v", tc.wantKind, changes)
			}
		})
	}
}

func TestCompareStateBaselineSilent(t *testing.T) {
	sig := signature{digest: [32]byte{9}, size: 9, perm: 0o600}
	next, changes := compareState(nil, map[string]observation{
		"/file": {regular: true, sig: &sig},
		"/dir":  {regular: false},
	}, true, time.Unix(0, 0))
	if len(changes) != 0 {
		t.Fatalf("基线不应报告变化: %v", changes)
	}
	if got, ok := next["/file"]; !ok || !got.has || got.sig != sig {
		t.Fatalf("基线应记录可读文件: %+v", next)
	}
	if _, ok := next["/dir"]; ok {
		t.Fatalf("非普通文件不应进入状态: %+v", next)
	}
}

func TestSafePathHidesControlCharacters(t *testing.T) {
	if got := safePath("/tmp/a\nb"); got != "<路径含控制字符>" {
		t.Fatalf("控制字符路径应被替换, 得到 %q", got)
	}
	if got := safePath("/tmp/plain"); got != `"/tmp/plain"` {
		t.Fatalf("普通路径应被引用, 得到 %q", got)
	}
}

func TestStartStopsAfterCancellation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	var changes []Change
	if err := Start(ctx, []string{path}, 10*time.Millisecond, func(change Change) {
		mu.Lock()
		changes = append(changes, change)
		mu.Unlock()
	}, nil); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte("two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)

	cancel()
	time.Sleep(60 * time.Millisecond)

	mu.Lock()
	count := len(changes)
	mu.Unlock()

	if err := os.WriteFile(path, []byte("three\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)

	mu.Lock()
	after := len(changes)
	mu.Unlock()
	if after != count {
		t.Fatalf("取消后仍产生了事件: %d -> %d", count, after)
	}
}
