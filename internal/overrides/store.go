// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package overrides

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// SidecarPath returns the override file alongside the scan state.
func SidecarPath(statePath string) string {
	if statePath == "" {
		return ""
	}
	return statePath + ".overrides.json"
}

// LoadFile loads validated dashboard decisions. A missing sidecar starts with an empty file.
func LoadFile(path string) (File, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return File{Version: CurrentSchemaVersion}, nil
	}
	if err != nil {
		return File{}, err
	}
	defer file.Close()

	dec := json.NewDecoder(file)
	dec.DisallowUnknownFields()
	var f *File
	if err := dec.Decode(&f); err != nil {
		return File{}, fmt.Errorf("decode overrides %q: %w", path, err)
	}
	if f == nil {
		return File{}, fmt.Errorf("expected an overrides object in %q", path)
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return File{}, fmt.Errorf("trailing data in overrides %q", path)
	}
	if err := f.Validate(); err != nil {
		return File{}, fmt.Errorf("invalid overrides %q: %w", path, err)
	}
	return *f, nil
}

// SaveFile validates and atomically replaces the sidecar without modifying the caller's file.
func SaveFile(path string, f File) error {
	f = f.clone()
	if err := f.Validate(); err != nil {
		return err
	}
	return saveValidated(path, f)
}

// saveValidated writes in the destination directory so rename atomically publishes a complete file.
func saveValidated(path string, f File) error {
	if path == "" {
		return errors.New("empty overrides path")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".uniblue-overrides-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = tmp.Chmod(0o600); err == nil {
		err = json.NewEncoder(tmp).Encode(f)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}

// Store serializes dashboard edits and publishes them after the sidecar replacement succeeds.
type Store struct {
	mu   sync.RWMutex
	path string
	file File
}

// OpenStore opens the sidecar at path and reports corrupt or unsupported data before accepting edits.
func OpenStore(path string) (*Store, error) {
	f, err := LoadFile(path)
	if err != nil {
		return nil, err
	}
	return &Store{path: path, file: f}, nil
}

// Snapshot returns a deep copy that callers can modify without affecting the store.
func (s *Store) Snapshot() File {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.file.clone()
}

// clone detaches the category slices and the nested risk evidence.
func (f File) clone() File {
	f.Risks = slices.Clone(f.Risks)
	for i, r := range f.Risks {
		f.Risks[i] = r.clone()
	}
	f.PhysicalLocations = slices.Clone(f.PhysicalLocations)
	f.ProbeOptOuts = slices.Clone(f.ProbeOptOuts)
	f.AssetTiers = slices.Clone(f.AssetTiers)
	return f
}

// update holds the lock through persistence so concurrent edits always start from the last commit.
func (s *Store) update(edit func(*File)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.file.clone()
	edit(&next)
	if err := next.Validate(); err != nil {
		return err
	}
	return s.save(next)
}

// save publishes the new snapshot under the caller's lock only after the rename succeeds.
func (s *Store) save(next File) error {
	if err := saveValidated(s.path, next); err != nil {
		return err
	}
	s.file = next
	return nil
}

// upsert retains the original creation time when an edit omits it.
func upsert[T keyed](rules []T, rule T, createdAt func(*T) *time.Time) []T {
	key := rule.key(nil)
	i := slices.IndexFunc(rules, func(r T) bool { return r.key(nil) == key })
	stamp := createdAt(&rule)
	if stamp.IsZero() {
		if i >= 0 {
			*stamp = *createdAt(&rules[i])
		}
		if stamp.IsZero() {
			*stamp = time.Now().UTC()
		}
	}
	if i < 0 {
		return append(rules, rule)
	}
	rules[i] = rule
	return rules
}

// deleteRule checks the persisted selector under the write lock so a missing
// rule requires no write and concurrent edits cannot invalidate the index.
func deleteRule[T keyed](s *Store, key string, category func(*File) *[]T) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.file
	rules := category(&next)
	i := slices.IndexFunc(*rules, func(r T) bool { return r.key(nil) == key })
	if i < 0 {
		return false, nil
	}
	*rules = slices.Delete(slices.Clone(*rules), i, i+1)
	if err := s.save(next); err != nil {
		return false, err
	}
	return true, nil
}

// UpsertRisk persists a dashboard risk assessment and its evidence.
func (s *Store) UpsertRisk(r RiskOverride) error {
	return s.update(func(f *File) {
		f.Risks = upsert(f.Risks, r.clone(), func(r *RiskOverride) *time.Time { return &r.CreatedAt })
	})
}

// DeleteRisk reports whether it removed the dashboard disposition for an action.
func (s *Store) DeleteRisk(actionID string) (bool, error) {
	return deleteRule(s, RiskKey(actionID), func(f *File) *[]RiskOverride { return &f.Risks })
}

// UpsertLocation persists a dashboard device or port assignment.
func (s *Store) UpsertLocation(r LocationOverride) error {
	return s.update(func(f *File) {
		f.PhysicalLocations = upsert(f.PhysicalLocations, r, func(r *LocationOverride) *time.Time { return &r.CreatedAt })
	})
}

// DeleteLocation reports whether it removed the dashboard assignment for an exact device or port.
func (s *Store) DeleteLocation(device string, port int) (bool, error) {
	return deleteRule(s, LocationKey(device, port), func(f *File) *[]LocationOverride { return &f.PhysicalLocations })
}

// UpsertProbeOptOut persists a per-service dashboard opt-out.
func (s *Store) UpsertProbeOptOut(r ProbeOptOut) error {
	return s.update(func(f *File) {
		f.ProbeOptOuts = upsert(f.ProbeOptOuts, r, func(r *ProbeOptOut) *time.Time { return &r.CreatedAt })
	})
}

// DeleteProbeOptOut reports whether it removed the dashboard opt-out for an exact service.
func (s *Store) DeleteProbeOptOut(host, transport string, port int) (bool, error) {
	return deleteRule(s, ProbeKey(host, transport, port), func(f *File) *[]ProbeOptOut { return &f.ProbeOptOuts })
}

// UpsertAssetTier persists a dashboard asset tier assignment.
func (s *Store) UpsertAssetTier(r AssetTierOverride) error {
	return s.update(func(f *File) {
		f.AssetTiers = upsert(f.AssetTiers, r, func(r *AssetTierOverride) *time.Time { return &r.CreatedAt })
	})
}

// DeleteAssetTier reports whether it removed the dashboard tier for a host.
func (s *Store) DeleteAssetTier(host string) (bool, error) {
	return deleteRule(s, TierKey(host), func(f *File) *[]AssetTierOverride { return &f.AssetTiers })
}
