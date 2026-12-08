package authpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const baselineVersion = 1

// baseline is the in-memory novelty state: per account, the source networks and
// key fingerprints already seen. Only accepted attempts feed it.
type baseline struct {
	users map[string]*userBaseline
}

type userBaseline struct {
	networks []string
	keys     []string
}

type baselineFile struct {
	Version int                       `json:"version"`
	Users   map[string]baselineRecord `json:"users"`
}

type baselineRecord struct {
	Networks []string `json:"networks,omitempty"`
	Keys     []string `json:"keys,omitempty"`
}

// loadBaseline reads path. A missing file starts an empty baseline. A file with
// group or other permission bits, invalid JSON or an unknown version is
// reported as an error so a damaged baseline is never silently overwritten.
func loadBaseline(path string) (*baseline, error) {
	b := &baseline{users: make(map[string]*userBaseline)}

	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return b, nil
		}
		return nil, fmt.Errorf("authpolicy: inspect baseline: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("authpolicy: baseline is not a regular file")
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("authpolicy: baseline mode %04o is not private", perm)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("authpolicy: read baseline: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return b, nil
	}

	var parsed baselineFile
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("authpolicy: parse baseline: %w", err)
	}
	if parsed.Version != baselineVersion {
		return nil, fmt.Errorf("authpolicy: unsupported baseline version %d", parsed.Version)
	}

	// Deterministic truncation keeps a hand-edited or oversized file bounded.
	names := make([]string, 0, len(parsed.Users))
	for name := range parsed.Users {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if name == "" || len(name) > maxUserLen {
			continue
		}
		if len(b.users) >= maxNoveltyUsers {
			break
		}
		record := parsed.Users[name]
		b.users[name] = &userBaseline{
			networks: boundedStrings(record.Networks, maxNetworksPerUser),
			keys:     boundedStrings(record.Keys, maxKeysPerUser),
		}
	}
	return b, nil
}

// boundedStrings keeps the first max distinct, non-empty, reasonably sized
// values. Loaded values that exceed the limits are dropped from memory.
func boundedStrings(values []string, max int) []string {
	out := make([]string, 0, max)
	seen := make(map[string]struct{}, max)
	for _, value := range values {
		if value == "" || len(value) > maxBaselineValueLen {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		if len(out) >= max {
			break
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

// saveBaseline replaces the file atomically with a 0600 file in the same
// directory. The caller owns the parent directory.
func (p *Policy) saveBaseline() error {
	out := baselineFile{
		Version: baselineVersion,
		Users:   make(map[string]baselineRecord, len(p.baseline.users)),
	}
	for name, ub := range p.baseline.users {
		out.Users[name] = baselineRecord{
			Networks: append([]string(nil), ub.networks...),
			Keys:     append([]string(nil), ub.keys...),
		}
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("authpolicy: encode baseline: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(p.baselinePath)
	tmp, err := os.CreateTemp(dir, ".authpolicy-baseline-*")
	if err != nil {
		return fmt.Errorf("authpolicy: create baseline temp file: %w", err)
	}
	tmpName := tmp.Name()
	discard := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		discard()
		return fmt.Errorf("authpolicy: secure baseline temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		discard()
		return fmt.Errorf("authpolicy: write baseline temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		discard()
		return fmt.Errorf("authpolicy: sync baseline temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("authpolicy: close baseline temp file: %w", err)
	}
	if err := os.Rename(tmpName, p.baselinePath); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("authpolicy: replace baseline: %w", err)
	}
	return nil
}

// learn classifies one accepted attempt against the account's baseline. The
// first valid source and the first fingerprint seed the baseline silently;
// later unseen values are reported once and then recorded so they do not alert
// again. An empty fingerprint is never a new key. When a per-account cap is
// reached the value is neither reported nor recorded, keeping both the file and
// the alert stream bounded.
func (p *Policy) learn(user string, addr netip.Addr, fingerprint string) (newNetwork, newKey, changed bool) {
	ub := p.baseline.users[user]
	if ub == nil {
		if len(p.baseline.users) >= maxNoveltyUsers {
			return false, false, false
		}
		ub = &userBaseline{}
		p.baseline.users[user] = ub
		changed = true
	}

	prefix := sourcePrefix(addr).String()
	if !containsString(ub.networks, prefix) {
		switch {
		case len(ub.networks) == 0:
			ub.networks = append(ub.networks, prefix)
			changed = true
		case len(ub.networks) < maxNetworksPerUser:
			ub.networks = append(ub.networks, prefix)
			newNetwork = true
			changed = true
		}
	}

	fingerprint = strings.TrimSpace(fingerprint)
	if fingerprint != "" && len(fingerprint) <= maxBaselineValueLen &&
		!containsString(ub.keys, fingerprint) {
		switch {
		case len(ub.keys) == 0:
			ub.keys = append(ub.keys, fingerprint)
			changed = true
		case len(ub.keys) < maxKeysPerUser:
			ub.keys = append(ub.keys, fingerprint)
			newKey = true
			changed = true
		}
	}
	return newNetwork, newKey, changed
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
