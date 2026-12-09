// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package overrides

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karalabe/uniblue/internal/blast"
	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/unifi"
	"gopkg.in/yaml.v3"
)

// TestAliasesFromSnapshot checks uniqueness across clients and infrastructure,
// including repeated observations after an address or name has collided.
func TestAliasesFromSnapshot(t *testing.T) {
	if got := AliasesFromSnapshot(nil); !reflect.DeepEqual(got, Aliases{}) {
		t.Fatalf("nil snapshot aliases = %+v", got)
	}
	const core, ap, client = "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:03"
	snap := &unifi.Snapshot{
		Devices: []unifi.Device{
			{Name: " Core Switch ", ID: " Core ", MAC: "0000.5E00.5301", IP: "::ffff:192.0.2.1"},
			{Name: "Annex AP", ID: "Shared", MAC: ap, IP: "192.0.2.2"},
			{Name: " ANNEX AP ", MAC: core},
			{Name: "Annex AP", ID: "AP", MAC: ap},
			{Name: "Ghost", ID: "Ghost", MAC: "invalid", IP: "192.0.2.1"},
		},
		Clients: []unifi.Client{
			{ID: "Shared", MAC: client, IP: "::ffff:192.0.2.2", IPv6: []string{"2001:0db8::3", "fe80::1%en0", "invalid"}},
			{ID: "core", MAC: client, IP: "192.0.2.3", IPv6: []string{"::ffff:192.0.2.3"}},
			{ID: "Shared", MAC: ap, IP: "192.0.2.2", IPv6: []string{"2001:db8::2"}},
		},
	}
	want := Aliases{
		DeviceByName:      map[string]string{"core switch": core},
		SharedDeviceNames: map[string][]string{"annex ap": {core, ap}},
		HostMACBySelector: map[string]string{
			"Core": core, "AP": ap, "core": client, "192.0.2.1": core,
			"192.0.2.3": client, "2001:db8::2": ap, "2001:db8::3": client,
		},
	}
	if got := AliasesFromSnapshot(snap); !reflect.DeepEqual(got, want) {
		t.Fatalf("snapshot aliases = %+v, want %+v", got, want)
	}
}

// TestProbeOptOutsForClient resolves partial identities and keeps shared-IP rules
// effective for each owner even when the snapshot cannot assign that IP to a MAC.
func TestProbeOptOutsForClient(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:01", ID: "Host-A", IP: "192.0.2.1", IPv6: []string{"2001:db8::1", "2001:db8::2"}}
	other := unifi.Client{MAC: "02:00:00:00:00:02", IP: cl.IPv6[1]}
	aliases := AliasesFromSnapshot(&unifi.Snapshot{Clients: []unifi.Client{cl, other}})
	cfg := config.Default()
	cfg.Overrides.ProbeOptOuts = []config.ProbeOptOutConfig{
		{Host: cl.ID, Port: 22, Transport: "tcp", Mode: "skip-ssh-auth"},
		{Host: cl.IPv6[0], Port: 53, Transport: "udp", Mode: "skip-active-probe"},
	}
	m := Merge(cfg, File{}, aliases)
	for _, partial := range []unifi.Client{
		{MAC: cl.MAC}, {ID: cl.ID}, {IP: "::ffff:" + cl.IP}, {IPv6: []string{"2001:0db8::1"}},
	} {
		if got := m.ProbeOptOutsForClient(partial); !slices.Equal(got, m.ProbeOptOuts) {
			t.Errorf("lookup for %+v = %+v, want %+v", partial, got, m.ProbeOptOuts)
		}
	}
	ui := File{ProbeOptOuts: []ProbeOptOut{
		{Host: other.IP, Port: 22, Transport: "tcp", Mode: "skip-active-probe"},
		{Host: other.IP, Port: 2222, Transport: "tcp", Mode: "skip-ssh-auth"},
		{Host: cl.MAC, Port: 2222, Transport: "tcp", Mode: "skip-active-probe"},
		{Host: cl.MAC, IP: "192.0.2.55", Port: 8080, Transport: "tcp", Mode: "skip-active-probe"},
	}}
	m = Merge(cfg, ui, aliases)
	got := m.ProbeOptOutsForClient(cl)
	// Across distinct keys (cl.MAC vs shared other.IP), skip-active-probe wins
	// fail-safely in either key order, even when the weaker rule came from config.yaml.
	if len(got) != 4 || got[0].Port != 22 || got[0].Mode != "skip-active-probe" ||
		got[1].Port != 2222 || got[1].Mode != "skip-active-probe" ||
		got[2].Port != 8080 || got[2].Mode != "skip-active-probe" ||
		got[3].Transport != "udp" || got[3].Port != 53 {
		t.Fatalf("shared-IP precedence or ordering: %+v", got)
	}
	// Verify MAC-less lookup (e.g. `check test -target <ip>`): falls back to
	// recorded rule IP when no snapshot alias maps that IP, but does NOT match
	// a reassigned IP that aliases already bind to a different host.
	noAlias := Merge(nil, ui, Aliases{})
	if fb := noAlias.ProbeOptOutsForClient(unifi.Client{IP: "192.0.2.55"}); len(fb) != 1 || fb[0].Port != 8080 {
		t.Fatalf("MAC-less fallback lookup = %+v, want port 8080", fb)
	}
	reassigned := AliasesFromSnapshot(&unifi.Snapshot{Clients: []unifi.Client{{MAC: other.MAC, IP: "192.0.2.55"}}})
	if stale := Merge(nil, ui, reassigned).ProbeOptOutsForClient(unifi.Client{IP: "192.0.2.55"}); len(stale) != 0 {
		t.Fatalf("reassigned IP matched stale rule IP: %+v", stale)
	}
	for _, partial := range []unifi.Client{other, {IP: other.IP}} {
		got := m.ProbeOptOutsForClient(partial)
		if len(got) != 2 || got[0].Host != other.IP || got[1].Host != other.IP {
			t.Errorf("lookup for %+v = %+v, want both shared-IP rules", partial, got)
		}
	}
}

// TestMergeAndExport checks ownership, ordering, and the portable YAML seen by another controller.
func TestMergeAndExport(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	aliases := Aliases{DeviceByName: map[string]string{"garage": mac}, HostMACBySelector: map[string]string{"192.0.2.1": mac}}
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://controller.example", "test"
	cfg.Network = config.NetworkConfig{
		ExternalDevices: []string{"Garden"}, InternalDevices: []string{"Garage"},
		PhysicalPorts: []config.PhysicalPortRule{{Device: "Garage", Port: 1, Zone: "external"}, {Device: "Garage", Port: 2, Zone: "unused"}},
		Assets:        []config.AssetOverride{{ID: "NAS", MAC: mac, Tier: "high"}},
	}
	cfg.Overrides = config.OverridesConfig{
		Risks:             []config.RiskOverrideConfig{{ID: "act:patch:Example:NAS", Disposition: "false-positive", Reason: "vendor backport"}},
		PhysicalLocations: []config.PhysicalLocationOverrideConfig{{Device: "garage", Location: "indoor", Reason: "locked"}},
		ProbeOptOuts:      []config.ProbeOptOutConfig{{Host: "::ffff:192.0.2.1", Transport: "tcp", Port: 22, Mode: "skip-ssh-auth"}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	ui := File{
		Risks: []RiskOverride{{ID: "act:wan-pf:Web", Title: "Historical title"}, {ID: "act:patch:example:nas"}},
		PhysicalLocations: []LocationOverride{{Device: mac, Port: 2, Location: "outdoor"}, {Device: mac, Port: 1, Location: "indoor"}, {Device: mac, Location: "outdoor"},
			{Device: "garden", Location: "indoor"}, {Device: "Office", Location: "indoor"}},
		ProbeOptOuts: []ProbeOptOut{{Host: mac, Transport: "tcp", Port: 22, Mode: "skip-active-probe"},
			{Host: "192.0.2.1", Transport: "udp", Port: 22, Mode: "skip-active-probe"}},
		AssetTiers: []AssetTierOverride{{Host: "NAS", Tier: "low"}, {Host: "nas", Tier: "medium"}},
	}
	if err := ui.Validate(); err != nil {
		t.Fatal(err)
	}
	m := Merge(cfg, ui, aliases)
	if r, ok := m.FindRisk(" ACT:PATCH:example:nas "); !ok || r.ID != cfg.Overrides.Risks[0].ID || r.Disposition != DispositionFalsePositive || !m.IsConfigRisk(r.ID) {
		t.Fatalf("config risk lost: %+v", r)
	}
	if r, ok := m.FindRisk("act:wan-pf:web"); !ok || r.Source != SourceUI || r.Title == "" || m.IsConfigRisk(r.ID) {
		t.Fatalf("UI risk lost: %+v", r)
	}
	for _, device := range []string{"GarAge", mac} {
		if r, ok := m.FindLocation(device, 0); !ok || r.Reason != "locked" || r.Location != "indoor" || !m.IsConfigLocation(device, 0) {
			t.Fatalf("config location lost for %s: %+v", device, r)
		}
		if r, ok := m.FindLocation(device, 1); !ok || r.Location != "outdoor" || !m.IsConfigLocation(device, 1) {
			t.Fatalf("config jack lost for %s: %+v", device, r)
		}
		if _, ok := m.FindLocation(device, 2); ok || !m.IsConfigLocation(device, 2) {
			t.Fatalf("UI assignment displaced an unused port on %s", device)
		}
	}
	for _, host := range []string{"::ffff:192.0.2.1", mac} {
		if r, ok := m.FindProbeOptOut(host, "tcp", 22); !ok || r.Mode != "skip-ssh-auth" ||
			!m.IsConfigProbe(host, "tcp", 22) || m.IsConfigProbe(host, "udp", 22) {
			t.Fatalf("incorrect probe assignment for %s: %+v", host, r)
		}
	}
	if r, ok := m.FindAssetTier("NAS"); !ok || r.Host != mac || r.Tier != "high" || !m.IsConfigTier("0200.0000.0001") || m.IsConfigTier("nas") {
		t.Fatalf("incorrect tier ownership: %+v", r)
	}
	if len(m.Risks) != 2 || len(m.PhysicalLocations) != 4 || len(m.ProbeOptOuts) != 2 || len(m.AssetTiers) != 2 {
		t.Fatalf("unexpected merged categories: %+v", m)
	}
	effective, err := ExportYAML(m)
	if err != nil {
		t.Fatal(err)
	}
	uiOnly, err := ExportUIYAML(ui)
	if err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{"effective": effective, "dashboard": uiOnly} {
		t.Run(name, func(t *testing.T) {
			reloaded := config.Default()
			reloaded.UniFi = cfg.UniFi
			dec := yaml.NewDecoder(strings.NewReader(doc))
			dec.KnownFields(true)
			if err := dec.Decode(reloaded); err != nil {
				t.Fatal(err)
			}
			if err := reloaded.Validate(); err != nil {
				t.Fatal(err)
			}
			again, err := ExportYAML(Merge(reloaded, File{}, Aliases{}))
			if err != nil || again != doc {
				t.Fatalf("YAML round trip changed: %v\n%s", err, again)
			}
			if strings.Contains(doc, "Historical title") || strings.Contains(doc, "source:") ||
				strings.Contains(doc, "vendor backport") != (name == "effective") || strings.Contains(doc, "port: 2\n") != (name == "dashboard") {
				t.Fatalf("incorrect exported fields:\n%s", doc)
			}
		})
	}
	slices.Reverse(ui.Risks)
	slices.Reverse(ui.PhysicalLocations)
	slices.Reverse(ui.ProbeOptOuts)
	slices.Reverse(ui.AssetTiers)
	if again, err := ExportYAML(Merge(cfg, ui, aliases)); err != nil || again != effective {
		t.Fatalf("merge depends on sidecar order: %v\n%s", err, again)
	}
	if empty, err := ExportUIYAML(File{}); err != nil || strings.TrimSpace(empty) != "overrides: {}" {
		t.Fatalf("empty export = %q, %v", empty, err)
	}
}

// TestAssetTierAliases keeps the selected sidecar entry editable even when a host gains a known MAC.
func TestAssetTierAliases(t *testing.T) {
	const mac = "da:00:00:00:00:01"
	cfg := &config.Config{Network: config.NetworkConfig{Assets: []config.AssetOverride{{ID: "NAS", MAC: mac}}}}
	ui := File{AssetTiers: []AssetTierOverride{{Host: "NAS", Tier: "high"}}}
	m := Merge(cfg, ui, Aliases{})
	if r, ok := m.FindAssetTier(mac); !ok || r.Host != "NAS" || r.Source != SourceUI {
		t.Fatalf("lost original sidecar selector: %+v", r)
	}
	ui.AssetTiers = append(ui.AssetTiers, AssetTierOverride{Host: mac, Tier: "low"})
	cfg.Network.Assets[0].MAC = ""
	aliases := Aliases{HostMACBySelector: map[string]string{"NAS": mac}}
	for range 2 {
		m = Merge(cfg, ui, aliases)
		if r, ok := m.FindAssetTier("NAS"); !ok || r.Host != mac || r.Tier != "low" || len(m.AssetTiers) != 1 {
			t.Fatalf("ambiguous dashboard tier for known asset: %+v", m.AssetTiers)
		}
		slices.Reverse(ui.AssetTiers)
	}
	cfg.Network.Assets[0].Tier = "high"
	m = Merge(cfg, ui, aliases)
	if r, ok := m.FindAssetTier(mac); !ok || r.Tier != "high" || r.Host != "NAS" || !m.IsConfigTier(mac) || len(m.AssetTiers) != 1 {
		t.Fatalf("ID-only network asset lost its tier: %+v", m.AssetTiers)
	}
	cfg.Network.Assets[0].Tier = ""
	cfg.Overrides.AssetTiers = []config.AssetTierOverrideConfig{{Host: "NAS", Tier: "crown", Reason: "backup"}}
	m = Merge(cfg, ui, aliases)
	if r, ok := m.FindAssetTier(mac); !ok || r.Host != "NAS" || r.Reason != "backup" || !m.IsConfigTier(mac) {
		t.Fatalf("lost explicit YAML tier: %+v", r)
	}
	if n := EffectiveNetworkConfig(cfg.Network, m); len(n.Assets) != 1 || n.Assets[0].Tier != "crown" {
		t.Fatalf("failed to fold aliased assignment: %+v", n.Assets)
	}
}

// TestUIAliasCollisions checks which editable sidecar selector survives a snapshot alias collision.
func TestUIAliasCollisions(t *testing.T) {
	const mac = "da:00:00:00:00:01"
	aliases := Aliases{
		DeviceByName:      map[string]string{"annex": mac, "workshop": mac},
		HostMACBySelector: map[string]string{"ControllerID": mac, "192.0.2.1": mac},
	}
	ui := File{
		Risks:             []RiskOverride{{ID: "act:wan-pf:Web", Disposition: " FaLSe-PoSiTive ", Reason: "retired"}},
		PhysicalLocations: []LocationOverride{{Device: "Annex", Port: 1, Location: " INDOOR "}, {Device: "Workshop", Port: 1, Location: "outdoor"}},
		ProbeOptOuts: []ProbeOptOut{{Host: "ControllerID", Transport: "tcp", Port: 22, Mode: "skip-active-probe"},
			{Host: "192.0.2.1", Transport: " TCP ", Port: 22, Mode: " Skip-SSH-Auth "}},
	}
	for _, withMAC := range []bool{false, true} {
		device, host := "Annex", "192.0.2.1"
		if withMAC {
			device, host = mac, mac
			ui.PhysicalLocations = append(ui.PhysicalLocations, LocationOverride{Device: mac, Port: 1, Location: " INDOOR "})
			ui.ProbeOptOuts = append(ui.ProbeOptOuts, ProbeOptOut{Host: mac, Transport: " TCP ", Port: 22, Mode: " Skip-SSH-Auth "})
		}
		for range 2 {
			m := Merge(nil, ui, aliases)
			if r, ok := m.FindLocation("Workshop", 1); !ok || r.Device != device || r.Location != "indoor" || len(m.PhysicalLocations) != 1 {
				t.Fatalf("location collision: %+v", m.PhysicalLocations)
			}
			if r, ok := m.FindProbeOptOut("ControllerID", "tcp", 22); !ok || r.Host != host || r.Mode != "skip-ssh-auth" || r.Transport != "tcp" || len(m.ProbeOptOuts) != 1 {
				t.Fatalf("probe collision: %+v", m.ProbeOptOuts)
			}
			if m.Risks[0].Disposition != DispositionFalsePositive {
				t.Fatalf("unnormalized disposition %q", m.Risks[0].Disposition)
			}
			slices.Reverse(ui.PhysicalLocations)
			slices.Reverse(ui.ProbeOptOuts)
		}
	}
}

// TestEffectiveNetworkConfig checks location moves, retained port and asset details, and deep copies.
func TestEffectiveNetworkConfig(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	aliases := Aliases{DeviceByName: map[string]string{"garage": mac}, HostMACBySelector: map[string]string{"NAS": mac}}
	base := config.NetworkConfig{
		ExternalDevices: []string{"Garage"}, InternalDevices: []string{"Garden"},
		PhysicalPorts: []config.PhysicalPortRule{{Device: "Garage", Port: 1, Zone: "external", Label: "jack", AllowedMACs: []string{mac}},
			{Device: "Garage", Port: 2, Zone: "unused"}},
		Assets:          []config.AssetOverride{{ID: "NAS", Label: "backups", Consequences: []string{"data"}, Hosts: []string{"VM"}, Manages: []string{"Agent"}}},
		IsolationPolicy: config.IsolationIntent{GuestVLANs: []string{"guest"}, ApprovedPaths: []config.ApprovedPath{{SourceIPs: []string{"192.0.2.8"}}}},
	}
	ui := File{
		PhysicalLocations: []LocationOverride{{Device: mac, Location: " InDoor "}, {Device: "garden", Location: "outdoor"},
			{Device: mac, Port: 1, Location: "indoor"}, {Device: mac, Port: 2, Location: "outdoor"}, {Device: "garden", Port: 2, Location: "outdoor"}},
		AssetTiers: []AssetTierOverride{{Host: mac, Tier: " Crown "}, {Host: "020000000002", Tier: "low"}, {Host: "Guest", Tier: "medium"}},
	}
	m := Merge(nil, ui, aliases)
	n := EffectiveNetworkConfig(base, m)
	if !slices.Equal(n.InternalDevices, []string{mac}) || !slices.Equal(n.ExternalDevices, []string{"garden"}) ||
		len(n.PhysicalPorts) != 3 || n.PhysicalPorts[0].Zone != "internal" || n.PhysicalPorts[0].Label != "jack" ||
		!slices.Equal(n.PhysicalPorts[0].AllowedMACs, []string{mac}) || n.PhysicalPorts[1].Zone != "unused" || n.PhysicalPorts[2].Zone != "external" {
		t.Fatalf("unexpected device or port assignments: %+v", n)
	}
	if len(n.Assets) != 3 || n.Assets[0].Tier != "crown" || n.Assets[0].Label != "backups" ||
		n.Assets[1].MAC != "02:00:00:00:00:02" || n.Assets[2].ID != "Guest" {
		t.Fatalf("unexpected assets: %+v", n.Assets)
	}
	if again := EffectiveNetworkConfig(n, m); !reflect.DeepEqual(n, again) {
		t.Fatal("folding overrides twice changed the network configuration")
	}
	n.PhysicalPorts[0].AllowedMACs[0] = ""
	n.Assets[0].Consequences[0], n.Assets[0].Manages[0], n.Assets[0].Hosts[0] = "", "", ""
	n.IsolationPolicy.GuestVLANs[0], n.IsolationPolicy.ApprovedPaths[0].SourceIPs[0] = "", ""
	if base.PhysicalPorts[0].Zone != "external" || base.PhysicalPorts[0].AllowedMACs[0] == "" || base.Assets[0].Tier != "" ||
		base.Assets[0].Consequences[0] == "" || base.Assets[0].Manages[0] == "" || base.Assets[0].Hosts[0] == "" ||
		base.IsolationPolicy.GuestVLANs[0] == "" || base.IsolationPolicy.ApprovedPaths[0].SourceIPs[0] == "" {
		t.Fatal("effective network aliased the base configuration")
	}
}

// TestStorePersistence exercises canonical updates, audit evidence, deletes, and retry after a failed rename.
func TestStorePersistence(t *testing.T) {
	path := SidecarPath(filepath.Join(t.TempDir(), "state", "scan.json"))
	if filepath.Base(path) != "scan.json.overrides.json" || SidecarPath("") != "" {
		t.Fatalf("incorrect sidecar path %q", path)
	}
	s, err := OpenStore(path)
	if err != nil || s.Snapshot().Version != CurrentSchemaVersion {
		t.Fatalf("new store: %v", err)
	}
	deletes := []func() (bool, error){
		func() (bool, error) { return s.DeleteRisk("act:wan-pf:WEB") },
		func() (bool, error) { return s.DeleteLocation("edge", 3) },
		func() (bool, error) { return s.DeleteProbeOptOut("192.0.2.1", "tcp", 22) },
		func() (bool, error) { return s.DeleteAssetTier("02-00-00-00-00-01") },
	}
	for _, del := range deletes {
		if deleted, err := del(); deleted || err != nil {
			t.Fatalf("deleting missing rule = %t, %v", deleted, err)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("deleting missing rules created a sidecar: %v", err)
	}
	mtls := false
	r := RiskOverride{ID: " act:wan-pf:Web ", Baseline: &DriftBaseline{CVEIDs: []string{"CVE-example"}, MTLSEnforced: &mtls}, Title: "Web"}
	if err := s.UpsertRisk(r); err != nil {
		t.Fatal(err)
	}
	original := s.Snapshot().Risks[0]
	r.Baseline.CVEIDs[0], mtls = "changed", true
	snap := s.Snapshot()
	snap.Risks[0].Baseline.CVEIDs[0], *snap.Risks[0].Baseline.MTLSEnforced = "also changed", true
	if got := s.Snapshot().Risks[0]; got.Baseline.CVEIDs[0] != "CVE-example" || *got.Baseline.MTLSEnforced || got.CreatedAt.IsZero() ||
		got.ID != "act:wan-pf:Web" || got.Disposition != DispositionAccept || got.Source != SourceUI {
		t.Fatalf("stored evidence or defaults changed: %+v", got)
	}
	original.ID, original.Reason, original.Disposition = "act:wan-pf:web", " reviewed ", " FALSE-POSITIVE "
	stamp := original.CreatedAt
	original.CreatedAt = time.Time{}
	if err := s.UpsertRisk(original); err != nil {
		t.Fatal(err)
	}
	if rows := s.Snapshot().Risks; len(rows) != 1 || rows[0].CreatedAt != stamp || rows[0].Reason != "reviewed" || rows[0].Disposition != DispositionFalsePositive {
		t.Fatalf("upsert lost original timestamp or duplicated the action: %+v", rows)
	}
	if err := s.UpsertLocation(LocationOverride{Device: " EDGE ", Port: 3, Location: " OutDoor ", PortLabel: "drop"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertProbeOptOut(ProbeOptOut{Host: "::ffff:192.0.2.1", Transport: " TCP ", Port: 22, Mode: " Skip-SSH-Auth "}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertAssetTier(AssetTierOverride{Host: "0200.0000.0001", Tier: " Low "}); err != nil {
		t.Fatal(err)
	}
	before := s.Snapshot()
	if before.PhysicalLocations[0].Device != "EDGE" || before.PhysicalLocations[0].Location != "outdoor" ||
		before.ProbeOptOuts[0].Host != "192.0.2.1" || before.ProbeOptOuts[0].Transport != "tcp" || before.ProbeOptOuts[0].Mode != "skip-ssh-auth" ||
		before.AssetTiers[0].Host != "02:00:00:00:00:01" || before.AssetTiers[0].Tier != "low" {
		t.Fatalf("stored unnormalized rules: %+v", before)
	}
	disk, err := LoadFile(path)
	if err != nil || !reflect.DeepEqual(before, disk) {
		t.Fatalf("persisted overrides differ: %+v, %v", disk, err)
	}
	for path, mode := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != mode {
			t.Fatalf("unexpected permissions for %s: %v, %v", path, info, err)
		}
	}
	if err := s.UpsertAssetTier(AssetTierOverride{Host: "020000000001", Tier: "invalid"}); err == nil {
		t.Fatal("invalid update succeeded")
	}
	// A directory at the destination forces rename to fail even under privileged test users.
	if err := os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if deleted, err := s.DeleteRisk(original.ID); deleted || err == nil || !reflect.DeepEqual(s.Snapshot(), before) {
		t.Fatalf("failed deletion = %t, %v, snapshot %+v", deleted, err, s.Snapshot())
	}
	if tmp, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".uniblue-overrides-*.tmp")); err != nil || len(tmp) != 0 {
		t.Fatalf("temporary files after failed save: %v, %v", tmp, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".saved", path); err != nil {
		t.Fatal(err)
	}
	for _, del := range deletes {
		if deleted, err := del(); !deleted || err != nil {
			t.Fatalf("deleting existing rule = %t, %v", deleted, err)
		}
	}
	if disk, err := LoadFile(path); err != nil || !reflect.DeepEqual(disk, File{Version: CurrentSchemaVersion}) {
		t.Fatalf("deleted rules persisted: %+v, %v", disk, err)
	}
}

// TestInvalidSidecar checks that corrupt or unsupported decisions never become an empty writable store.
func TestInvalidSidecar(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sidecar")
	for _, raw := range []string{"{", "null", "{} {}", `{"version":2}`, `{"risk":[]}`,
		`{"risks":[{"id":"act:check:rule:host","disposition":"false-positive"}]}`,
		`{"physical_locations":[{"device":"Office","location":"indoor"},{"device":"office","location":"outdoor"}]}`,
		`{"probe_opt_outs":[{"host":"Host","transport":"tcp","mode":"skip-active-probe"}]}`,
		`{"asset_tiers":[{"host":"Host","tier":"unknown"}]}`} {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := OpenStore(path); err == nil || s != nil {
			t.Fatalf("opened invalid sidecar %s", raw)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != raw {
			t.Fatalf("corrupt sidecar changed: %q, %v", got, err)
		}
	}
	path = filepath.Join(t.TempDir(), "bounded")
	f := File{}
	for i := range MaxRulesPerCategory {
		f.AssetTiers = append(f.AssetTiers, AssetTierOverride{Host: fmt.Sprint(i), Tier: "medium"})
	}
	if err := SaveFile(path, f); err != nil {
		t.Fatal(err)
	}
	f.AssetTiers = append(f.AssetTiers, AssetTierOverride{Host: "one more", Tier: "medium"})
	if err := SaveFile(path, f); err == nil {
		t.Fatal("saved more than the maximum number of rules")
	}
	if disk, err := LoadFile(path); err != nil || len(disk.AssetTiers) != MaxRulesPerCategory {
		t.Fatalf("invalid replacement damaged the previous save: %v", err)
	}
}

// TestSidecarSizeLimits checks selector and aggregate limits before replacement.
func TestSidecarSizeLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overrides.json")
	f := File{PhysicalLocations: []LocationOverride{{Device: strings.Repeat("x", 1024), Location: "indoor"}}}
	if err := SaveFile(path, f); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("x", 1025)
	for _, edit := range []File{
		{PhysicalLocations: []LocationOverride{{Device: long, Location: "indoor"}}},
		{ProbeOptOuts: []ProbeOptOut{{Host: long, Transport: "tcp", Port: 22, Mode: "skip-ssh-auth"}}},
		{AssetTiers: []AssetTierOverride{{Host: long, Tier: "high"}}},
	} {
		if err := SaveFile(path, edit); err == nil || !strings.Contains(err.Error(), "selector exceeds 1024 bytes") {
			t.Errorf("oversized selector: %v", err)
		}
	}
	f = File{Risks: []RiskOverride{{ID: "act:wan-pf:test", Baseline: &DriftBaseline{Targets: []string{"x"}}}}}
	if err := SaveFile(path, f); err != nil {
		t.Fatal(err)
	}
	small, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	targets := f.Risks[0].Baseline.Targets
	targets[0] += strings.Repeat("x", 4<<20-int(small.Size()))
	if err := SaveFile(path, f); err != nil {
		t.Fatalf("save at 4 MiB: %v", err)
	}
	targets[0] += "x"
	if err := SaveFile(path, f); err == nil || !strings.Contains(err.Error(), "exceeds 4 MiB") {
		t.Errorf("save at 4 MiB plus one byte: %v", err)
	}
	if got, err := LoadFile(path); err != nil || len(got.Risks) != 1 || got.Risks[0].Baseline.Targets[0] != targets[0][:len(targets[0])-1] {
		t.Fatalf("load saved decision at 4 MiB: %v", err)
	}
	if err := os.WriteFile(path, []byte("{}"+strings.Repeat(" ", 4<<20)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "exceeds 4 MiB") || !strings.Contains(err.Error(), "move the file aside") {
		t.Errorf("oversized sidecar on disk: %v", err)
	}
}

// TestConcurrentStoreEdits checks that overlapping readers and writers see complete sidecars.
func TestConcurrentStoreEdits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overrides.json")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	const writers = 16
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			if err := s.UpsertAssetTier(AssetTierOverride{Host: fmt.Sprintf("host-%d", i), Tier: "high"}); err != nil {
				t.Error(err)
			}
			if _, err := LoadFile(path); err != nil {
				t.Error(err)
			}
			if len(s.Snapshot().AssetTiers) == 0 {
				t.Error("empty snapshot after write")
			}
		})
	}
	wg.Wait()
	if disk, err := LoadFile(path); err != nil || len(disk.AssetTiers) != writers || !reflect.DeepEqual(s.Snapshot(), disk) {
		t.Fatalf("lost concurrent edits: %d tiers, %v", len(disk.AssetTiers), err)
	}
}

// TestSharedNameKeepsConfigJack checks that a YAML port rule keyed by a name
// shared across multiple switches still takes precedence over a MAC-keyed UI rule.
func TestSharedNameKeepsConfigJack(t *testing.T) {
	const sw1, sw2 = "00:00:5e:00:53:01", "00:00:5e:00:53:02"
	snap := &unifi.Snapshot{Devices: []unifi.Device{{Name: "USW Flex Mini", MAC: sw1}, {Name: "usw flex mini", MAC: sw2}}}
	cfg := &config.Config{Network: config.NetworkConfig{PhysicalPorts: []config.PhysicalPortRule{
		{Device: "USW Flex Mini", Port: 3, Zone: "external", AllowedMACs: []string{"00:00:5e:00:53:10"}},
	}}}
	ui := File{PhysicalLocations: []LocationOverride{{Device: sw1, Port: 3, Location: "indoor"}, {Device: sw2, Port: 4, Location: "indoor"}}}
	m := Merge(cfg, ui, AliasesFromSnapshot(snap))
	if _, ok := m.FindLocation(sw1, 3); ok || !m.IsConfigLocation(sw1, 3) || m.IsConfigLocation(sw2, 4) {
		t.Fatalf("shared-name jack ownership: %+v", m.PhysicalLocations)
	}
	if n := EffectiveNetworkConfig(cfg.Network, m); len(n.PhysicalPorts) != 2 || n.PhysicalPorts[1].Device != sw2 {
		t.Fatalf("effective jacks = %+v", n.PhysicalPorts)
	}
}

func TestMemoryStore(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if _, err := NewMemoryStore(File{Version: -1}); err == nil {
		t.Fatal("invalid initial file accepted")
	}
	store, err := NewMemoryStore(File{})
	if err != nil {
		t.Fatal(err)
	}
	r := RiskOverride{ID: "act:wan-pf:test"}
	if err := store.UpsertRisk(r); err != nil || len(store.Snapshot().Risks) != 1 {
		t.Fatalf("in-memory upsert: %v", err)
	}
	if deleted, err := store.DeleteRisk(r.ID); !deleted || err != nil || len(store.Snapshot().Risks) != 0 {
		t.Fatalf("in-memory delete: %t, %v", deleted, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected files: %v, %v", entries, err)
	}
	if err := SaveFile("", File{}); err == nil {
		t.Fatal("SaveFile accepted an empty path")
	}
}

// TestIsConfigLocationSharedNameSpellsMAC covers a shared device name that is
// also one of its members' MACs, ensuring conflict checks terminate and claim both.
func TestIsConfigLocationSharedNameSpellsMAC(t *testing.T) {
	const a, b = "02:aa:bb:00:00:51", "02:aa:bb:00:00:52"
	snap := &unifi.Snapshot{Devices: []unifi.Device{{MAC: a, Name: "02:AA:BB:00:00:51"}, {MAC: b, Name: "02:AA:BB:00:00:51"}}}
	cfg := &config.Config{}
	cfg.Network.InternalDevices = []string{b}
	if !Merge(cfg, File{}, AliasesFromSnapshot(snap)).IsConfigLocation(a, 0) {
		t.Fatal("shared selector bypassed the configured member")
	}
}

// TestPublicationFindingActions checks that a decision on one public proxy route, tunnel or
// dynamic mapping covers only that route's finding. A missing or ambiguous route identity
// offers no dashboard action and leaves the alert open.
func TestPublicationFindingActions(t *testing.T) {
	const backend, host = "192.0.2.9", "admin.example"
	proxy := unifi.ProxyRoute{ProxyIP: "192.0.2.2", Hostname: host, BackendIP: backend, BackendPort: 443, PublicExposed: true, AdminVHost: true, FrontendAuth: new(false)}
	tunnel := unifi.PublishedTunnel{Provider: "relay", Hostname: host, BackendIP: backend, BackendPort: 443, AccessPolicy: "none", AdminEndpoint: true}
	lease := unifi.DynamicPortMapping{Protocol: "PCP", Transport: "TCP", ExtPort: 8443, InternalIP: backend, IntPort: 443, Source: "203.0.113.7"}
	snap := &unifi.Snapshot{Clients: []unifi.Client{{IP: backend, MAC: "00:00:5e:00:53:09"}},
		ProxyRoutes: []unifi.ProxyRoute{proxy}, PublishedTunnels: []unifi.PublishedTunnel{tunnel}, DynamicMappings: []unifi.DynamicPortMapping{lease}}
	findings, _ := risk.AnalyzeExtendedNetworkChecks(snap, config.NetworkConfig{})
	want := map[string]string{
		"UB-UNIFI-DYNAMIC-NAT-MAPPING": "act:dynamic-mapping:pcp:tcp:8443:192.0.2.9:443:203.0.113.7",
		"UB-UNIFI-PROXY-ADMIN-PUBLIC":  "act:proxy-route:192.0.2.2:admin.example",
		"UB-UNIFI-TUNNEL-ADMIN-PUBLIC": "act:published-tunnel:relay:admin.example",
	}
	if len(findings) != len(want) {
		t.Fatalf("got %d findings, want %d", len(findings), len(want))
	}
	routes := blast.Evaluate(blast.Input{Snapshot: snap}).Simulation.Edges
	for _, f := range findings {
		id := FindingActionID(f, snap)
		if id == "" || id != want[f.CheckID] || !slices.ContainsFunc(routes, func(e blast.SimEdge) bool { return slices.Contains(e.CutIDs, id) }) {
			t.Fatalf("%s dashboard action %q does not identify its Blast route %q", f.CheckID, id, want[f.CheckID])
		}
		in := EvaluateInput{Snapshot: snap, Merged: Merged{Risks: []RiskOverride{{ID: id, Source: SourceUI, Disposition: DispositionAccept}}}}
		// Route baselines measure the same evidence with or without a posture finding
		base := CaptureBaseline(id, in)
		in.Report.Findings = findings
		if base == nil || !reflect.DeepEqual(base, CaptureBaseline(id, in)) {
			t.Fatalf("finding changed the route evidence for %s", id)
		}
		in.Merged.Risks[0].Baseline = base
		e := EvaluateRisks(in)
		diff := risk.Diff{NewFindings: slices.Clone(findings)}
		st := risk.BuildState(snap, in.Report, config.NetworkConfig{})
		e.SuppressDiff(&diff, st, snap)
		if len(diff.NewFindings) != 2 || slices.ContainsFunc(diff.NewFindings, func(other checks.Finding) bool { return f.CheckID == other.CheckID }) {
			t.Fatalf("accepting %s left new findings %+v", id, diff.NewFindings)
		}
		if _, ok := st.Findings[risk.StateFindingKey(f)]; ok || len(st.Findings) != 2 {
			t.Fatalf("accepting %s retained the wrong state: %v", id, st.Findings)
		}
	}
	// Shared finding keys cannot distinguish sources or providers. A shared action ID
	// cannot distinguish two backends even when the finding keys do.
	lease.Source = "203.0.113.8"
	tunnel.Provider = "other-relay"
	proxy.BackendPort = 8443
	snap.DynamicMappings = append(snap.DynamicMappings, lease)
	snap.PublishedTunnels = append(snap.PublishedTunnels, tunnel)
	snap.ProxyRoutes = append(snap.ProxyRoutes, proxy)
	findings, _ = risk.AnalyzeExtendedNetworkChecks(snap, config.NetworkConfig{})
	in := EvaluateInput{Snapshot: snap, Report: risk.Report{Findings: findings}}
	for _, id := range want {
		in.Merged.Risks = append(in.Merged.Risks, RiskOverride{ID: id, Source: SourceConfig, Disposition: DispositionAccept})
	}
	e := EvaluateRisks(in)
	if e.AcceptedCount != 3 || len(findings) != 6 {
		t.Fatalf("ambiguous fixture has %d decisions and %d findings", e.AcceptedCount, len(findings))
	}
	for _, f := range findings {
		if id := FindingActionID(f, snap); id != "" || FindingActionID(f, nil) != "" {
			t.Fatalf("ambiguous or missing route offered %s for %s", id, f.CheckID)
		}
	}
	diff := risk.Diff{NewFindings: slices.Clone(findings)}
	e.SuppressDiff(&diff, risk.BuildState(snap, in.Report, config.NetworkConfig{}), snap)
	if len(diff.NewFindings) != len(findings) {
		t.Fatalf("suppression hid %d ambiguous findings", len(findings)-len(diff.NewFindings))
	}
}

// TestForwardFindingTupleCollision keeps a finding open when two named ID-less forwards share
// a translation but admit different WAN sources. Each forward stays individually assessable.
func TestForwardFindingTupleCollision(t *testing.T) {
	a := unifi.PortForward{Name: "first", Enabled: true, Proto: "tcp", FwdIP: "192.0.2.9", DstPort: "8443", FwdPort: "443", Src: "203.0.113.7"}
	b := a
	b.Name, b.Src = "second", "203.0.113.8"
	snap := &unifi.Snapshot{PortForwards: []unifi.PortForward{a, b}}
	f := checks.Finding{CheckID: "UB-UNIFI-PORTFWD", Property: "portfwd:tcp-8443-192.0.2.9-443", Port: 443}
	in := EvaluateInput{Snapshot: snap, Merged: Merged{Risks: []RiskOverride{{ID: "act:wan-pf:second", Source: SourceConfig, Disposition: DispositionAccept}}}}
	e := EvaluateRisks(in)
	if !e.IsPortForwardSuppressed(snap, b) || e.IsPortForwardSuppressed(snap, a) {
		t.Fatal("accepting the second forward did not cover that rule alone")
	}
	if id := FindingActionID(f, snap); id != "" || e.IsFindingSuppressed(snap, f) {
		t.Fatalf("ambiguous forward finding matched action %q", id)
	}
}
