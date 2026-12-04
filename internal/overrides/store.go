// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package overrides

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/karalabe/uniblue/internal/config"
)

// maxSidecarBytes bounds the JSON document, including captured evidence and whitespace.
const maxSidecarBytes = 4 << 20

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

	data, err := io.ReadAll(io.LimitReader(file, maxSidecarBytes+1))
	if err != nil {
		return File{}, err
	}
	if len(data) > maxSidecarBytes {
		return File{}, fmt.Errorf("overrides file %q exceeds %d MiB; remove decisions or move the file aside", path, maxSidecarBytes>>20)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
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
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > maxSidecarBytes {
		return fmt.Errorf("%w: overrides file exceeds %d MiB", ErrInvalidRule, maxSidecarBytes>>20)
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
		_, err = tmp.Write(data)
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
	*storeData
	targets Merged
}

// storeData is shared by inventory-bound editors so every edit uses the same lock and file.
type storeData struct {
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
	return &Store{storeData: &storeData{path: path, file: f}}, nil
}

// NewMemoryStore starts a private, validated store for an interactive offline dashboard.
func NewMemoryStore(initial File) (*Store, error) {
	f := initial.clone()
	if err := f.Validate(); err != nil {
		return nil, err
	}
	return &Store{storeData: &storeData{file: f}}, nil
}

// WithTargets resolves edits through the inventory used to merge the displayed rules.
// An edit replaces all equivalent persisted selectors in a single transaction.
func (s *Store) WithTargets(m Merged) *Store {
	return &Store{storeData: s.storeData, targets: m}
}

// ErrInvalidRule identifies a rejected edit, including one exceeding the sidecar rule limit.
var ErrInvalidRule = errors.New("invalid override")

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
	return s.save(next)
}

// save publishes the new snapshot under the caller's lock only after the rename succeeds.
func (s *Store) save(next File) error {
	if err := next.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidRule, err)
	}
	if s.path != "" {
		if err := saveValidated(s.path, next); err != nil {
			return err
		}
	}
	s.file = next
	return nil
}

// upsert retains the original creation time when an edit omits it.
func upsert[T keyed](rules []T, rule T, aliases map[string]string, createdAt func(*T) *time.Time) []T {
	key := rule.key(aliases)
	i := slices.IndexFunc(rules, func(r T) bool { return r.key(aliases) == key })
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
	tail := slices.DeleteFunc(rules[i+1:], func(r T) bool { return r.key(aliases) == key })
	return rules[:i+1+len(tail)]
}

// deleteRule checks the persisted selector under the write lock so a missing
// rule requires no write and concurrent edits cannot invalidate the index.
func deleteRule[T keyed](s *Store, query T, aliases map[string]string, category func(*File) *[]T) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := query.key(aliases)
	next := s.file.clone()
	rules := category(&next)
	i := slices.IndexFunc(*rules, func(r T) bool { return r.key(aliases) == key })
	if i < 0 {
		return false, nil
	}
	*rules = slices.DeleteFunc(*rules, func(r T) bool { return r.key(aliases) == key })
	if err := s.save(next); err != nil {
		return false, err
	}
	return true, nil
}

// UpsertRisk persists a dashboard risk assessment and its evidence.
func (s *Store) UpsertRisk(r RiskOverride) error {
	return s.update(func(f *File) {
		f.Risks = upsert(f.Risks, r.clone(), nil, func(r *RiskOverride) *time.Time { return &r.CreatedAt })
	})
}

// DeleteRisk reports whether it removed the dashboard disposition for an action.
func (s *Store) DeleteRisk(actionID string) (bool, error) {
	return deleteRule(s, RiskOverride{ID: actionID}, nil, func(f *File) *[]RiskOverride { return &f.Risks })
}

// UpsertLocation persists a dashboard device or port assignment.
func (s *Store) UpsertLocation(r LocationOverride) error {
	return s.update(func(f *File) {
		if mac := s.targets.aliases.DeviceByName[config.CanonicalMAC(r.Device)]; mac != "" {
			r.Device = mac
		}
		f.PhysicalLocations = upsert(f.PhysicalLocations, r, s.targets.aliases.DeviceByName, func(r *LocationOverride) *time.Time { return &r.CreatedAt })
	})
}

// DeleteLocation reports whether it removed the dashboard assignment for an exact device or port.
func (s *Store) DeleteLocation(device string, port int) (bool, error) {
	return deleteRule(s, LocationOverride{Device: device, Port: port}, s.targets.aliases.DeviceByName, func(f *File) *[]LocationOverride { return &f.PhysicalLocations })
}

// UpsertProbeOptOut persists a per-service dashboard opt-out.
func (s *Store) UpsertProbeOptOut(r ProbeOptOut) error {
	return s.update(func(f *File) {
		if mac := s.targets.aliases.HostMACBySelector[TierKey(r.Host)]; mac != "" {
			r.Host = mac
		}
		f.ProbeOptOuts = upsert(f.ProbeOptOuts, r, s.targets.aliases.HostMACBySelector, func(r *ProbeOptOut) *time.Time { return &r.CreatedAt })
	})
}

// DeleteProbeOptOut reports whether it removed the dashboard opt-out for an exact service.
func (s *Store) DeleteProbeOptOut(host, transport string, port int) (bool, error) {
	return deleteRule(s, ProbeOptOut{Host: host, Transport: transport, Port: port}, s.targets.aliases.HostMACBySelector, func(f *File) *[]ProbeOptOut { return &f.ProbeOptOuts })
}

// UpsertAssetTier persists a dashboard asset tier assignment.
func (s *Store) UpsertAssetTier(r AssetTierOverride) error {
	return s.update(func(f *File) {
		if mac := s.targets.tierAliases[TierKey(r.Host)]; mac != "" {
			r.Host = mac
		}
		f.AssetTiers = upsert(f.AssetTiers, r, s.targets.tierAliases, func(r *AssetTierOverride) *time.Time { return &r.CreatedAt })
	})
}

// DeleteAssetTier reports whether it removed the dashboard tier for a host.
func (s *Store) DeleteAssetTier(host string) (bool, error) {
	return deleteRule(s, AssetTierOverride{Host: host}, s.targets.tierAliases, func(f *File) *[]AssetTierOverride { return &f.AssetTiers })
}
