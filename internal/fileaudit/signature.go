package fileaudit

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"sort"
	"time"
)

// errNotRegular marks paths that are not ordinary files. Such paths are
// skipped rather than opened or followed.
var errNotRegular = errors.New("fileaudit: not a regular file")

// signature is the internal comparison record for one file. It is never
// returned outside the package.
type signature struct {
	digest [sha256.Size]byte
	size   int64
	perm   os.FileMode
	uid    uint32
	gid    uint32
}

// entry is the retained state for one observed path. has is false when the
// path has been seen but has never been read successfully.
type entry struct {
	sig signature
	has bool
}

// observation is one round's result for a matched path.
type observation struct {
	regular    bool
	unreadable bool
	sig        *signature
}

// readSignature returns a comparable signature for path. It uses Lstat and an
// O_NOFOLLOW open so a symlink swapped in after globbing is rejected instead
// of followed. FIFOs are never opened unless they replace a regular file
// between Lstat and open; the non-blocking open keeps that race from hanging.
//
// The returned bool reports whether the file is larger than maxDigestBytes.
func readSignature(path string) (signature, bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return signature{}, false, err
	}
	if !info.Mode().IsRegular() {
		return signature{}, false, errNotRegular
	}

	file, err := openNoFollow(path)
	if err != nil {
		if errors.Is(err, errSymlink) {
			return signature{}, false, errNotRegular
		}
		// The path may have changed to a non-regular file after Lstat.
		if current, statErr := os.Lstat(path); statErr == nil && !current.Mode().IsRegular() {
			return signature{}, false, errNotRegular
		}
		return signature{}, false, err
	}
	defer file.Close()

	info, err = file.Stat()
	if err != nil {
		return signature{}, false, err
	}
	if !info.Mode().IsRegular() {
		return signature{}, false, errNotRegular
	}

	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(file, maxDigestBytes)); err != nil {
		return signature{}, false, err
	}
	var digest [sha256.Size]byte
	copy(digest[:], hash.Sum(nil))

	uid, gid := fileOwner(info)
	return signature{
		digest: digest,
		size:   info.Size(),
		perm:   info.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky),
		uid:    uid,
		gid:    gid,
	}, info.Size() > maxDigestBytes, nil
}

// compareState is a pure state transition. It turns the previous baseline and
// this round's observations into the next baseline plus the ordered changes.
// The baseline pass never produces changes.
func compareState(prev map[string]entry, observed map[string]observation, baseline bool, now time.Time) (map[string]entry, []Change) {
	next := make(map[string]entry, len(observed))
	var changes []Change

	for _, path := range sortedKeys(observed) {
		current := observed[path]
		switch {
		case !current.regular:
			if previous, ok := prev[path]; ok && previous.has && !baseline {
				changes = append(changes, Change{At: now, Path: path, Kind: kindRemoved})
			}
		case current.unreadable:
			// Retain the last successful baseline; a new path without one is
			// remembered as seen but not yet readable.
			if previous, ok := prev[path]; ok {
				next[path] = previous
			} else {
				next[path] = entry{}
			}
		default:
			next[path] = entry{sig: *current.sig, has: true}
			if baseline {
				continue
			}
			previous, ok := prev[path]
			if !ok || !previous.has {
				changes = append(changes, Change{At: now, Path: path, Kind: kindAdded})
				continue
			}
			if previous.sig != *current.sig {
				changes = append(changes, Change{At: now, Path: path, Kind: kindModified})
			}
		}
	}

	for _, path := range sortedKeys(prev) {
		if _, ok := observed[path]; ok {
			continue
		}
		if previous := prev[path]; previous.has && !baseline {
			changes = append(changes, Change{At: now, Path: path, Kind: kindRemoved})
		}
	}

	sortChanges(changes)
	return next, changes
}

func sortChanges(changes []Change) {
	sort.Slice(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })
}
