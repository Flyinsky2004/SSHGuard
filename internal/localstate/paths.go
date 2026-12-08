package localstate

import (
	"fmt"
	"os"
	"path/filepath"
)

// ensureStateDir validates dir or creates it with private permissions. An
// existing directory is never chmodded; broad permissions are reported as an
// error so administrator-owned files are not altered.
func ensureStateDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err == nil {
		return validateStateDir(dir, fi)
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("localstate: inspect state directory: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("localstate: create state directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("localstate: set state directory permissions: %w", err)
	}
	fi, err = os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("localstate: inspect new state directory: %w", err)
	}
	return validateStateDir(dir, fi)
}

// checkStateDir validates an existing directory for read-only callers.
func checkStateDir(dir string) error {
	if dir == "" {
		return fmt.Errorf("localstate: state directory is empty")
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("localstate: inspect state directory: %w", err)
	}
	return validateStateDir(dir, fi)
}

func validateStateDir(dir string, fi os.FileInfo) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("localstate: state directory %s is a symlink", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("localstate: state path %s is not a directory", dir)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("localstate: state directory %s has group/other permissions %04o", dir, perm)
	}
	return nil
}

// checkPrivateRegularFile accepts a missing file, but rejects symlinks,
// non-regular files, and files readable or writable by group or others.
func checkPrivateRegularFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("localstate: inspect %s: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("localstate: refusing symlink %s", path)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("localstate: %s is not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("localstate: %s has group/other permissions %04o", path, perm)
	}
	return nil
}

// writeFileAtomic writes data through a private temporary file and renames it
// into place, so readers see either the old snapshot or the new one.
func writeFileAtomic(dir, name string, data []byte) error {
	target := filepath.Join(dir, name)
	if err := checkPrivateRegularFile(target); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, "."+name+".*.tmp")
	if err != nil {
		return fmt.Errorf("localstate: create temporary file: %w", err)
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("localstate: set temporary file permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("localstate: write temporary file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("localstate: sync temporary file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("localstate: close temporary file: %w", err)
	}

	// Re-check after writing so a symlink planted at the target is not
	// silently replaced.
	if err := checkPrivateRegularFile(target); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("localstate: replace %s: %w", target, err)
	}
	keep = true
	return nil
}
