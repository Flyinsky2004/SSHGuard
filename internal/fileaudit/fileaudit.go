// Package fileaudit watches a fixed set of administrator-selected local files
// for content and metadata changes.
//
// It is a library only: the application decides which paths are monitored and
// remains responsible for handling Change values. The package never returns
// file contents, content digests, permission values or owner identifiers to
// callers, and it never follows symbolic links.
package fileaudit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// defaultInterval is used when Start receives an interval of zero.
	defaultInterval = 30 * time.Second

	// maxDigestBytes caps how much of a file contributes to its content
	// signature. Larger files are compared by their first maxDigestBytes
	// bytes, their size and their metadata.
	maxDigestBytes = 1 << 20

	// maxMatches caps the number of distinct paths observed in one round.
	maxMatches = 4096

	// errorCooldown limits repeated reports for the same failing path.
	errorCooldown = 5 * time.Minute

	// maxErrorEntries bounds the error rate-limit table.
	maxErrorEntries = 8192
)

const (
	kindAdded    = "added"
	kindModified = "modified"
	kindRemoved  = "removed"
)

// Change describes one observed change to a monitored path.
//
// Path is the absolute path that matched a configured path or glob, exactly as
// returned by filepath.Glob. The package never resolves or exposes symlink
// targets. Kind is one of "added", "modified" or "removed". At is the time the
// change was observed. Change carries no content, digest, permission or owner
// values.
type Change struct {
	At   time.Time
	Path string
	Kind string
}

// Start validates paths, records a silent baseline and then observes the
// matched files every interval until ctx is cancelled.
//
// An empty paths slice disables monitoring and returns nil without starting a
// goroutine. A zero interval selects 30 seconds; a negative interval is an
// error. Each entry in paths must be an absolute path or an absolute
// filepath.Glob pattern. A path that does not exist yet is accepted and
// reported as "added" when it first appears.
//
// emit and report may be nil. They are invoked sequentially from a single
// goroutine and are never invoked with a change after ctx is cancelled. The
// initial baseline is silent: no Change is emitted for files seen for the
// first time by Start.
func Start(ctx context.Context, paths []string, interval time.Duration, emit func(Change), report func(error)) error {
	if len(paths) == 0 {
		return nil
	}
	if ctx == nil {
		return errors.New("fileaudit: context 不能为 nil")
	}
	if interval < 0 {
		return fmt.Errorf("fileaudit: interval 不能为负数: %s", interval)
	}
	if interval == 0 {
		interval = defaultInterval
	}

	patterns, err := validatePatterns(paths)
	if err != nil {
		return err
	}
	if emit == nil {
		emit = func(Change) {}
	}
	if report == nil {
		report = func(error) {}
	}

	w := &watcher{
		patterns: patterns,
		interval: interval,
		emit:     emit,
		report:   report,
		errTimes: make(map[string]time.Time),
	}
	// The baseline runs synchronously so callers observe validation failures
	// before Start returns and so no event can be emitted for existing files.
	if err := w.scan(ctx, true); err != nil {
		return err
	}
	go w.run(ctx)
	return nil
}

type watcher struct {
	patterns []string
	interval time.Duration
	emit     func(Change)
	report   func(error)

	state    map[string]entry
	errTimes map[string]time.Time
}

func (w *watcher) run(ctx context.Context) {
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if err := w.scan(ctx, false); err != nil {
			return
		}
	}
}

// scan expands the configured patterns, reads one snapshot of every match and
// applies it to the previous state. On the baseline pass it only records
// state; on later passes it emits the changes through w.emit.
func (w *watcher) scan(ctx context.Context, baseline bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	matches, err := expandPatterns(w.patterns)
	if err != nil {
		if baseline {
			return err
		}
		w.reportLimited("expand", err)
		return nil
	}

	observed := make(map[string]observation, len(matches))
	for _, path := range matches {
		if err := ctx.Err(); err != nil {
			return err
		}
		sig, exceeds, err := readSignature(path)
		switch {
		case err == nil:
			observed[path] = observation{regular: true, sig: &sig}
			if exceeds {
				w.reportLimited("size\x00"+path, fmt.Errorf(
					"fileaudit: 文件超过 %d 字节的摘要上限，仅比较前 %d 字节和元数据: %s",
					maxDigestBytes, maxDigestBytes, safePath(path)))
			}
		case errors.Is(err, errNotRegular):
			// Directories, symlinks, devices, pipes and sockets are never
			// opened or followed. If such a path used to be a regular file it
			// is reported as removed by compareState.
			observed[path] = observation{regular: false}
		case errors.Is(err, os.ErrNotExist):
			// The path disappeared between globbing and stat. Leaving it out
			// of observed makes the previous state count as removed.
		default:
			// Keep the last successful baseline for this path so a transient
			// permission problem is not mistaken for a deletion.
			observed[path] = observation{regular: true, unreadable: true}
			w.reportLimited("read\x00"+path, fmt.Errorf("fileaudit: 无法读取 %s: %w", safePath(path), err))
		}
	}

	next, changes := compareState(w.state, observed, baseline, time.Now())
	w.state = next
	if baseline {
		return nil
	}
	for _, change := range changes {
		if err := ctx.Err(); err != nil {
			return err
		}
		w.emit(change)
	}
	return nil
}

// reportLimited reports at most one error per key during errorCooldown. The
// table is reset periodically to keep its memory bounded.
func (w *watcher) reportLimited(key string, err error) {
	now := time.Now()
	if last, ok := w.errTimes[key]; ok && now.Sub(last) < errorCooldown {
		return
	}
	if len(w.errTimes) >= maxErrorEntries {
		w.errTimes = make(map[string]time.Time)
	}
	w.errTimes[key] = now
	w.report(err)
}

// validatePatterns rejects empty, relative, NUL-containing and syntactically
// invalid patterns.
func validatePatterns(paths []string) ([]string, error) {
	patterns := make([]string, 0, len(paths))
	for _, path := range paths {
		if path == "" {
			return nil, errors.New("fileaudit: 路径不能为空")
		}
		if strings.IndexByte(path, 0) >= 0 {
			return nil, fmt.Errorf("fileaudit: 路径包含 NUL 字节: %s", safePath(path))
		}
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("fileaudit: 路径必须为绝对路径: %s", safePath(path))
		}
		if _, err := filepath.Match(path, ""); err != nil {
			return nil, fmt.Errorf("fileaudit: 无效的路径模式 %s: %w", safePath(path), err)
		}
		patterns = append(patterns, path)
	}
	return patterns, nil
}

// expandPatterns returns the union of all glob matches, deduplicated and
// sorted so overlapping patterns observe each path exactly once.
func expandPatterns(patterns []string) ([]string, error) {
	seen := make(map[string]struct{})
	matches := make([]string, 0, len(patterns))
	for _, pattern := range patterns {
		found, err := filepath.Glob(pattern)
		if err != nil {
			return nil, fmt.Errorf("fileaudit: 无效的路径模式 %s: %w", safePath(pattern), err)
		}
		for _, path := range found {
			if _, ok := seen[path]; ok {
				continue
			}
			seen[path] = struct{}{}
			matches = append(matches, path)
			if len(matches) > maxMatches {
				return nil, fmt.Errorf("fileaudit: 单轮匹配文件数超过上限 %d", maxMatches)
			}
		}
	}
	sort.Strings(matches)
	return matches, nil
}

// safePath renders a path for an error sentence. Paths containing control
// characters are replaced entirely so no control byte reaches a report.
func safePath(path string) string {
	for _, r := range path {
		if r < 0x20 || r == 0x7f {
			return "<路径含控制字符>"
		}
	}
	return strconv.Quote(path)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
