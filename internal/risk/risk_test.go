// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package risk

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/unifi"
)

// TestFirmwareCoverage checks that a device without a reported update status counts as unknown
// rather than current, and that only an upgradable device gets a finding.
func TestFirmwareCoverage(t *testing.T) {
	snap := &unifi.Snapshot{Devices: []unifi.Device{
		{Name: "Current", FirmwareStatusKnown: true},
		{Name: "Update", FirmwareStatusKnown: true, Upgradable: true},
		{Name: "Unknown", Version: "7.1.26"},
		{Name: "Offline", State: "offline"},
	}}
	report := Evaluate(snap, nil, config.NetworkConfig{})
	var updates []string
	for _, f := range report.Findings {
		if f.CheckID == "UB-UNIFI-FIRMWARE" {
			updates = append(updates, f.Client.Name)
		}
	}
	if report.UniFiDeviceCount != 4 || report.CleanUniFiDevices != 1 || report.UnknownFirmwareDevices != 2 || !slices.Equal(updates, []string{"Update"}) {
		t.Errorf("firmware: %d/%d clean, %d unknown, update findings for %v", report.CleanUniFiDevices, report.UniFiDeviceCount, report.UnknownFirmwareDevices, updates)
	}
}

// TestCleanClientsRequiresCompleteAssessment excludes inventory-only and absent profiles.
func TestCleanClientsRequiresCompleteAssessment(t *testing.T) {
	snap := &unifi.Snapshot{Clients: []unifi.Client{{IP: "192.0.2.1"}, {IP: "192.0.2.2"}, {IP: "192.0.2.3"}}}
	profiles := []probe.HostProfile{
		{Client: snap.Clients[0], ScannedAt: time.Now(), AssessmentComplete: true},
		{Client: snap.Clients[1]},
	}
	if got := Evaluate(snap, nil, config.NetworkConfig{}, profiles...).CleanClients; got != 1 {
		t.Fatalf("clean clients = %d, want 1 completed assessment", got)
	}
}

// TestEvaluateBlastRadiusScoring checks that only a matching WAN forward raises the
// severity of a service finding.
func TestEvaluateBlastRadiusScoring(t *testing.T) {
	netCfg := config.NetworkConfig{
		TrustedVLANs:  []string{"Default"},
		IsolatedVLANs: []string{"IoT"},
	}

	snap := &unifi.Snapshot{
		Site: "default",
		Clients: []unifi.Client{
			{IP: "192.168.1.10", MAC: "aa:01", Name: "hvac-trusted", NetworkName: "Default"},
			{IP: "192.168.20.10", MAC: "aa:02", Name: "hvac-iot", NetworkName: "IoT"},
			{IP: "192.168.20.20", MAC: "aa:03", Name: "cam-exposed", NetworkName: "IoT"},
		},
		PortForwards: []unifi.PortForward{
			{ID: "custom", Name: "Custom service", Enabled: true, Proto: "tcp", DstPort: "49500", FwdIP: "192.168.1.10", FwdPort: "49500"},
			{Name: "Cam-WAN", Enabled: true, Proto: "tcp", DstPort: "554", FwdIP: "192.168.20.20", FwdPort: "554", Src: "any"},
		},
	}

	raw := []checks.Finding{
		{CheckID: "UB-0003", BaseSeverity: checks.SeverityHigh, Client: snap.Clients[0], Port: 502},
		{CheckID: "UB-0003", BaseSeverity: checks.SeverityHigh, Client: snap.Clients[1], Port: 502},
		{CheckID: "UB-0004", BaseSeverity: checks.SeverityMedium, Client: snap.Clients[2], Port: 554},
	}

	report := Evaluate(snap, raw, netCfg)
	got := make(map[string]checks.Severity)
	for _, f := range report.Findings {
		got[f.Key()] = f.EffectiveSeverity
	}

	if got["UB-0003|aa:01|502"] != checks.SeverityHigh {
		t.Fatalf("trusted VLAN finding = %v, want high", got["UB-0003|aa:01|502"])
	}
	// A configured VLAN name supplies no containment evidence.
	if got["UB-0003|aa:02|502"] != checks.SeverityHigh {
		t.Fatalf("unverified VLAN finding = %v, want high", got["UB-0003|aa:02|502"])
	}
	// A forward into the trusted VLAN keeps the classifier's own severity.
	if sev := got["UB-UNIFI-PORTFWD|aa:01|49500|portfwd:custom"]; sev != checks.SeverityMedium {
		t.Fatalf("unclassified port forward = %v, want medium", sev)
	}
	// WAN port forward forces medium -> critical even on IoT VLAN.
	if got["UB-0004|aa:03|554"] != checks.SeverityCritical {
		t.Fatalf("WAN-exposed finding = %v, want critical", got["UB-0004|aa:03|554"])
	}
}

// TestStatePersistenceAndDiffing verifies state save/load round-trips and diff
// detection for newly appearing trusted clients.
func TestStatePersistenceAndDiffing(t *testing.T) {
	netCfg := config.NetworkConfig{
		TrustedVLANs:  []string{"Default"},
		IsolatedVLANs: []string{"IoT"},
	}

	// The device initially appears on the IoT VLAN.
	snap1 := &unifi.Snapshot{
		Site: "default",
		Clients: []unifi.Client{
			{IP: "192.168.20.10", MAC: "aa:02", Name: "hvac", NetworkName: "IoT"},
		},
	}
	raw1 := []checks.Finding{
		{CheckID: "UB-0003", BaseSeverity: checks.SeverityHigh, Client: snap1.Clients[0], Port: 502},
	}
	rep1 := Evaluate(snap1, raw1, netCfg)
	st1 := BuildState(snap1, rep1, netCfg)

	statePath := filepath.Join(t.TempDir(), "state.json")
	if err := SaveState(statePath, st1); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	loaded, err := LoadState(statePath)
	if err != nil || loaded == nil {
		t.Fatalf("LoadState: %v (loaded=%v)", err, loaded)
	}

	// Second scan: same device moved onto Trusted VLAN + a brand new device joins Trusted VLAN.
	snap2 := &unifi.Snapshot{
		Site: "default",
		Clients: []unifi.Client{
			{IP: "192.168.1.10", MAC: "aa:02", Name: "hvac", NetworkName: "Default"},
			{IP: "192.168.1.99", MAC: "bb:99", Name: "rogue-laptop", NetworkName: "Default"},
		},
	}
	raw2 := []checks.Finding{
		{CheckID: "UB-0003", BaseSeverity: checks.SeverityHigh, Client: snap2.Clients[0], Port: 502},
	}
	rep2 := Evaluate(snap2, raw2, netCfg)

	diff := ComputeDiff(loaded, snap2, rep2, netCfg)
	if len(diff.EscalatedFindings) != 0 {
		t.Fatalf("moving VLANs escalated findings: %+v", diff.EscalatedFindings)
	}
	if len(diff.NewTrustedClients) != 2 {
		t.Fatalf("expected 2 newly seen trusted clients (moved hvac + rogue-laptop), got %d", len(diff.NewTrustedClients))
	}
	if !diff.HasAlerts(checks.SeverityHigh) {
		t.Fatal("expected diff to trigger high-severity alert")
	}
}

// TestExposureClassificationAndPostureNotes verifies WAN forward classification
// (expected P2P vs. critical RPC) and unused isolated VLAN posture notes.
func TestExposureClassificationAndPostureNotes(t *testing.T) {
	snap := &unifi.Snapshot{
		Site: "default",
		Networks: []unifi.Network{
			{ID: "n1", Name: "VLAN-Alpha", VLAN: "1", ZoneName: "Internal", Purpose: "corporate"},
			{ID: "n2", Name: "VLAN-Beta", VLAN: "40", ZoneName: "Hotspot", IsolationEnabled: true},
		},
		Clients: []unifi.Client{
			{IP: "10.0.1.50", MAC: "aa:01", Name: "appliance-1", NetworkName: "VLAN-Alpha"},
			{IP: "10.0.1.60", MAC: "aa:02", Name: "node-1", NetworkName: "VLAN-Alpha"},
		},
		PortForwards: []unifi.PortForward{
			{Name: "Ethereum DevP2P", Enabled: true, Proto: "tcp_udp", DstPort: "30303", FwdIP: "10.0.1.60", FwdPort: "30303", Src: "any"},
			{Name: "Accidental Eth RPC", Enabled: true, Proto: "tcp", DstPort: "8545", FwdIP: "10.0.1.60", FwdPort: "8545", Src: "any"},
		},
	}

	raw := []checks.Finding{
		{CheckID: "UB-2026-0001", BaseSeverity: checks.SeverityHigh, Client: snap.Clients[0], Port: 56747},
	}

	report := Evaluate(snap, raw, config.NetworkConfig{})

	// Expect 2 WAN surface entries: DevP2P classified INFO (expected-p2p), RPC classified CRITICAL (dangerous-rpc).
	if len(report.WANSurface) != 2 {
		t.Fatalf("expected 2 WAN surface items, got %d", len(report.WANSurface))
	}
	if report.WANSurface[0].Class != "dangerous-rpc" || report.WANSurface[0].Severity != checks.SeverityCritical {
		t.Fatalf("expected RPC forward to be CRITICAL dangerous-rpc, got %+v", report.WANSurface[0])
	}
	if report.WANSurface[1].Class != "expected-p2p" || report.WANSurface[1].Severity != checks.SeverityInfo {
		t.Fatalf("expected DevP2P forward to be INFO expected-p2p, got %+v", report.WANSurface[1])
	}

	// Only the CRITICAL RPC forward (not expected DevP2P) should appear as a Finding.
	portFwdFindings := 0
	for _, f := range report.Findings {
		if f.CheckID == "UB-UNIFI-PORTFWD" {
			portFwdFindings++
		}
	}
	if portFwdFindings != 1 {
		t.Fatalf("expected exactly 1 actionable port-forward finding (RPC only), got %d", portFwdFindings)
	}

	// Unused structurally-isolated VLAN posture note should fire regardless of VLAN name.
	if len(report.PostureNotes) == 0 || !strings.Contains(report.PostureNotes[0].Title, "VLAN-Beta") {
		t.Fatalf("expected posture note flagging unused isolated VLAN-Beta, got %+v", report.PostureNotes)
	}
}

// TestBenignForwardCoverage checks that a benign class rates a forward only when it covers every
// backend port and transport.
func TestBenignForwardCoverage(t *testing.T) {
	for _, tc := range []struct{ ports, proto, class string }{
		{"4001-4002", "tcp", "unclassified-wan"},
		{"8333,8080", "tcp", "unclassified-wan"},
		{"8333", "tcp_udp", "unclassified-wan"},
		{"8333", "tcp", "expected-p2p"},
		{"4001", "tcp_udp", "expected-p2p"},
		{"51820", "tcp_udp", "unclassified-wan"},
		{"51820", "udp", "vpn-entrypoint"},
		{"30303-30304", "tcp_udp", "expected-p2p"},
	} {
		pf := unifi.PortForward{Enabled: true, FwdIP: "192.0.2.4", FwdPort: tc.ports, DstPort: tc.ports, Proto: tc.proto}
		report := Evaluate(&unifi.Snapshot{PortForwards: []unifi.PortForward{pf}}, nil, config.NetworkConfig{})
		if got := report.WANSurface[0].Class; got != tc.class {
			t.Errorf("%s/%s: got %s, want %s", tc.proto, tc.ports, got, tc.class)
		}
	}
}

// TestUntranslatedForwardFinding reports the effective backend port in both descriptions.
func TestUntranslatedForwardFinding(t *testing.T) {
	pf := unifi.PortForward{Enabled: true, Proto: "tcp", DstPort: "3389", FwdIP: "192.0.2.7"}
	r := Evaluate(&unifi.Snapshot{PortForwards: []unifi.PortForward{pf}}, nil, config.NetworkConfig{})
	for _, f := range r.Findings {
		if f.CheckID == "UB-UNIFI-PORTFWD" && strings.Contains(f.Title, "192.0.2.7:3389") && strings.Contains(f.Evidence, "192.0.2.7:3389") {
			return
		}
	}
	t.Fatalf("no finding names the backend socket: %+v", r.Findings)
}

// TestStructuralZoneIsolationAndFlatTopology verifies zone-based isolation
// resolution without relying on VLAN names, plus flat-topology posture reporting.
func TestStructuralZoneIsolationAndFlatTopology(t *testing.T) {
	// Use completely opaque VLAN names ("ZoneA", "ZoneB", "ZoneC") to guarantee
	// zero reliance on user-chosen network names.
	snap := &unifi.Snapshot{
		Site: "default",
		Networks: []unifi.Network{
			{ID: "n1", Name: "ZoneA", VLAN: "10", ZoneName: "Internal", Purpose: "corporate"},
			{ID: "n2", Name: "ZoneB", VLAN: "20", ZoneName: "Hotspot"},
			{ID: "n3", Name: "ZoneC", VLAN: "30", ZoneName: "CustomSegmented"},
		},
		FirewallPolicies: []unifi.FirewallPolicy{
			{
				ID:      "p-block-custom",
				Name:    "Block CustomSegmented to Internal",
				Enabled: true,
				Action:  "BLOCK",
				Origin:  "USER_DEFINED",
				Source:  unifi.PolicyEndpoint{ZoneName: "CustomSegmented", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{
					ZoneName:  "Internal",
					AnyTarget: true,
					AnyPort:   true,
				},
			},
		},
		Clients: []unifi.Client{
			{IP: "10.10.0.5", MAC: "aa:01", Name: "host-a", NetworkName: "ZoneA", VLAN: "10"},
			{IP: "10.20.0.5", MAC: "aa:02", Name: "host-b", NetworkName: "ZoneB", VLAN: "20"},
			{IP: "10.30.0.5", MAC: "aa:03", Name: "host-c", NetworkName: "ZoneC", VLAN: "30"},
		},
	}
	raw := []checks.Finding{
		{CheckID: "UB-0001", BaseSeverity: checks.SeverityHigh, Client: snap.Clients[0], Port: 23},
		{CheckID: "UB-0001", BaseSeverity: checks.SeverityHigh, Client: snap.Clients[1], Port: 23},
		{CheckID: "UB-0001", BaseSeverity: checks.SeverityHigh, Client: snap.Clients[2], Port: 23},
	}

	report := Evaluate(snap, raw, config.NetworkConfig{})
	got := make(map[string]checks.Severity)
	for _, f := range report.Findings {
		got[f.Key()] = f.EffectiveSeverity
	}
	if got["UB-0001|aa:01|23"] != checks.SeverityHigh {
		t.Fatalf("expected Internal-zone VLAN to retain high severity, got %v", got["UB-0001|aa:01|23"])
	}
	if got["UB-0001|aa:02|23"] != checks.SeverityHigh {
		t.Fatalf("expected Hotspot VLAN with unverified peers to retain high severity, got %v", got["UB-0001|aa:02|23"])
	}
	if got["UB-0001|aa:03|23"] != checks.SeverityHigh {
		t.Fatalf("expected policy-blocked zone with unverified peers to retain high severity, got %v", got["UB-0001|aa:03|23"])
	}

	// Flat network (no isolated VLANs at all) should emit a flat-topology posture note.
	flatSnap := &unifi.Snapshot{
		Site: "default",
		Networks: []unifi.Network{
			{ID: "n1", Name: "OnlyNet", VLAN: "1", ZoneName: "Internal", Purpose: "corporate"},
		},
		Clients: []unifi.Client{
			{IP: "192.168.1.50", MAC: "aa:01", Name: "host-a", NetworkName: "OnlyNet", VLAN: "1"},
		},
	}
	flatReport := Evaluate(flatSnap, []checks.Finding{
		{CheckID: "UB-0001", BaseSeverity: checks.SeverityHigh, Client: flatSnap.Clients[0], Port: 23},
	}, config.NetworkConfig{})
	if len(flatReport.PostureNotes) != 1 || !strings.Contains(strings.ToLower(flatReport.PostureNotes[0].Title), "flat") {
		t.Fatalf("expected flat-topology posture note, got %+v", flatReport.PostureNotes)
	}
}

// TestFirewallPolicyAuditing verifies flagging of broad WAN-to-Gateway, WAN-to-LAN,
// and isolated-to-Internal ALLOW policies while ignoring system rules and pinpoint pinholes.
func TestFirewallPolicyAuditing(t *testing.T) {
	snap := &unifi.Snapshot{
		Site: "default",
		Devices: []unifi.Device{
			{Name: "Gateway", IP: "192.168.1.1", Model: "UDMPRO"},
		},
		FirewallPolicies: []unifi.FirewallPolicy{
			{
				ID:          "fw-1",
				Name:        "Allow WAN Admin",
				Enabled:     true,
				Action:      "ALLOW",
				Origin:      "USER_DEFINED",
				Protocol:    "all",
				Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Gateway", AnyTarget: true, AnyPort: true},
			},
			{
				ID:          "fw-2",
				Name:        "System WireGuard",
				Enabled:     true,
				Action:      "ALLOW",
				Origin:      "SYSTEM_DEFINED",
				Protocol:    "udp",
				Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Gateway", Ports: []int{51820}},
			},
			{
				ID:          "fw-3",
				Name:        "Hotspot Leak",
				Enabled:     true,
				Action:      "ALLOW",
				Origin:      "USER_DEFINED",
				Protocol:    "all",
				Source:      unifi.PolicyEndpoint{ZoneName: "Hotspot", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true},
			},
			{
				ID:          "fw-4",
				Name:        "Pinpoint MQTT Pinhole",
				Enabled:     true,
				Action:      "ALLOW",
				Origin:      "USER_DEFINED",
				Protocol:    "tcp",
				Source:      unifi.PolicyEndpoint{ZoneName: "Hotspot", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Internal", IPs: []string{"192.168.1.10"}, Ports: []int{1883}},
			},
		},
	}

	report := Evaluate(snap, nil, config.NetworkConfig{})
	byID := make(map[string]checks.Finding)
	for _, f := range report.Findings {
		byID[f.CheckID] = f
	}
	if f, ok := byID["UB-UNIFI-FW-WAN-GW"]; !ok || f.EffectiveSeverity != checks.SeverityCritical {
		t.Fatalf("expected CRITICAL UB-UNIFI-FW-WAN-GW finding, got %+v", byID)
	}
	if f, ok := byID["UB-UNIFI-FW-ISO-LEAK"]; !ok || f.EffectiveSeverity != checks.SeverityHigh {
		t.Fatalf("expected HIGH UB-UNIFI-FW-ISO-LEAK finding, got %+v", byID)
	}
	// System WireGuard and pinpoint MQTT pinhole should NOT generate findings.
	if len(report.Findings) != 2 {
		t.Fatalf("expected exactly 2 firewall findings, got %d: %+v", len(report.Findings), report.Findings)
	}
}

// TestNegatedPolicyAudit checks that equivalent wide lists get the same grade. Positive lists
// are broad above 1024 allowed ports and exclusions above four.
func TestNegatedPolicyAudit(t *testing.T) {
	span := func(lo, hi int) []unifi.PortRange { return []unifi.PortRange{{Start: lo, End: hi}} }
	for _, tc := range []struct {
		src, dst string
		ranges   []unifi.PortRange
		negate   bool
		want     checks.Severity
	}{
		{"External", "Internal", span(22, 22), true, checks.SeverityCritical},
		{"External", "Internal", span(2, 65535), true, checks.SeverityHigh},
		{"External", "Internal", span(1, 1023), true, checks.SeverityCritical},
		{"External", "Internal", span(1024, 65535), false, checks.SeverityCritical},
		{"Hotspot", "Internal", span(22, 22), true, checks.SeverityHigh},
		{"Hotspot", "Internal", []unifi.PortRange{{Start: 1, End: 21}, {Start: 23, End: 65535}}, false, checks.SeverityHigh},
		{"External", "Internal", span(8000, 9023), false, checks.SeverityHigh},
		{"External", "Internal", span(8000, 9024), false, checks.SeverityCritical},
		{"Hotspot", "Internal", span(8000, 8004), false, checks.SeverityInfo},
		{"External", "Gateway", span(22, 22), true, checks.SeverityCritical},
		{"External", "Gateway", span(5, 65535), true, checks.SeverityHigh},
		{"External", "Gateway", span(8000, 8004), false, checks.SeverityHigh},
	} {
		snap := &unifi.Snapshot{FirewallPolicies: []unifi.FirewallPolicy{{ID: "except", Enabled: true, Action: "ALLOW", Protocol: "tcp",
			Source:      unifi.PolicyEndpoint{ZoneName: tc.src, AnyTarget: true, AnyPort: true},
			Destination: unifi.PolicyEndpoint{ZoneName: tc.dst, AnyTarget: tc.dst == "Gateway", IPs: []string{"192.0.2.8"}, PortRanges: tc.ranges, NegatePort: tc.negate}}}}
		got := auditFirewallPolicies(snap, nil)
		if tc.want == checks.SeverityInfo {
			if len(got) != 0 {
				t.Errorf("explicit Hotspot pinhole: %+v", got)
			}
			continue
		}
		if len(got) != 1 || got[0].EffectiveSeverity != tc.want || strings.Contains(got[0].Evidence, "ports=except ") != tc.negate {
			t.Errorf("%s -> %s, negate=%t ports %v: %+v", tc.src, tc.dst, tc.negate, tc.ranges, got)
		}
	}
}

// TestSemiTrustedZoneNarrowBlockNotTreatedAsIsolationIntended verifies that a
// semi-trusted custom zone (such as Work) with only a narrow host/port BLOCK
// plus ALLOW all toward Internal is not classified as isolation-intended and
// does not raise false UB-UNIFI-FW-ISO-LEAK or UB-UNIFI-ISO-TRUSTED-TRANSIT.
func TestSemiTrustedZoneNarrowBlockNotTreatedAsIsolationIntended(t *testing.T) {
	snap := &unifi.Snapshot{
		Site: "default",
		Devices: []unifi.Device{
			{Name: "Gateway", MAC: "aa:00:00:00:00:01", IP: "192.168.1.1", Model: "UDM-Pro", Type: "udm"},
		},
		Networks: []unifi.Network{
			{ID: "net-lan", Name: "LAN", VLAN: "1", Subnet: "192.168.1.1/24", Purpose: "corporate", ZoneName: "Internal"},
			{ID: "net-work", Name: "Work", VLAN: "15", Subnet: "192.168.15.1/24", Purpose: "corporate", ZoneName: "Work"},
		},
		Clients: []unifi.Client{
			{MAC: "02:aa:00:00:00:15", IP: "192.168.15.10", Name: "work-laptop", NetworkID: "net-work", NetworkName: "Work", VLAN: "15"},
		},
		FirewallPolicies: []unifi.FirewallPolicy{
			{
				ID: "p-block-ssh", Index: 10, Name: "Block Work SSH to Server", Enabled: true, Action: "BLOCK", Origin: "USER_DEFINED",
				IPVersion: "both", Protocol: "tcp",
				Source:      unifi.PolicyEndpoint{ZoneName: "Work", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Internal", IPs: []string{"192.168.1.20"}, Ports: []int{22}},
			},
			{
				ID: "p-allow-work", Index: 20, Name: "Allow Work to Internal", Enabled: true, Action: "ALLOW", Origin: "USER_DEFINED",
				IPVersion: "both", Protocol: "all",
				Source:      unifi.PolicyEndpoint{ZoneName: "Work", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true},
			},
		},
		Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true},
	}

	if intendedIsolatedZoneSet(snap)["work"] {
		t.Fatal("semi-trusted Work zone with narrow SSH block must not be marked isolation-intended")
	}
	if isolatedZoneSet(snap)["work"] {
		t.Fatal("semi-trusted Work zone must not be marked isolated")
	}

	rep := Evaluate(snap, nil, config.NetworkConfig{})
	for _, f := range rep.Findings {
		if f.CheckID == "UB-UNIFI-FW-ISO-LEAK" || f.CheckID == "UB-UNIFI-ISO-TRUSTED-TRANSIT" {
			t.Fatalf("semi-trusted Work zone must not emit %s: %+v", f.CheckID, f)
		}
	}
}

// TestIsolatedZoneSetThoroughBoundaryChecks verifies that isolatedZoneSet
// checks every (srcNet, Internal dstNet) pair, rejects shadowed-443 leaks,
// negated-port ALLOWs, /25 half-subnet ALLOWs, and AnyPort single-host ALLOWs
// (never downgrading findings on such zones), while still honoring genuine
// single-host /32 narrow-port pinholes.
func TestIsolatedZoneSetThoroughBoundaryChecks(t *testing.T) {
	baseNetworks := []unifi.Network{
		{ID: "net-int1", Name: "LAN1", VLAN: "1", Subnet: "192.168.1.1/24", Purpose: "corporate", ZoneName: "Internal"},
		{ID: "net-int2", Name: "LAN2", VLAN: "2", Subnet: "192.168.2.1/24", Purpose: "corporate", ZoneName: "Internal"},
		{ID: "net-iot1", Name: "IoT1", VLAN: "20", Subnet: "192.168.20.1/24", Purpose: "corporate", ZoneName: "IoTZone"},
		{ID: "net-iot2", Name: "IoT2", VLAN: "21", Subnet: "192.168.21.1/24", Purpose: "corporate", ZoneName: "IoTZone"},
	}
	blockAll := unifi.FirewallPolicy{
		ID: "p-block-all", Index: 200, Name: "Block IoTZone to Internal", Enabled: true, Action: "BLOCK", Origin: "USER_DEFINED",
		IPVersion: "both", Protocol: "all",
		Source:      unifi.PolicyEndpoint{ZoneName: "IoTZone", AnyTarget: true, AnyPort: true},
		Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true},
	}

	notIsolatedCases := []struct {
		name string
		pols []unifi.FirewallPolicy
	}{
		{
			name: "second_internal_net_open",
			pols: []unifi.FirewallPolicy{
				{
					ID: "p-allow-int2", Index: 10, Name: "Allow IoT to LAN2", Enabled: true, Action: "ALLOW", Origin: "USER_DEFINED",
					IPVersion: "ipv4", Protocol: "tcp",
					Source:      unifi.PolicyEndpoint{ZoneName: "IoTZone", AnyTarget: true, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "Internal", NetworkIDs: []string{"net-int2"}, AnyPort: true},
				},
				blockAll,
			},
		},
		{
			name: "second_source_net_open",
			pols: []unifi.FirewallPolicy{
				{
					ID: "p-allow-src2", Index: 10, Name: "Allow IoT2 to Internal", Enabled: true, Action: "ALLOW", Origin: "USER_DEFINED",
					IPVersion: "ipv4", Protocol: "tcp",
					Source:      unifi.PolicyEndpoint{ZoneName: "IoTZone", NetworkIDs: []string{"net-iot2"}, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true},
				},
				blockAll,
			},
		},
		{
			name: "shadowed_443_tcp_any_open",
			pols: []unifi.FirewallPolicy{
				{
					ID: "p-block-443", Index: 10, Name: "Block 443", Enabled: true, Action: "BLOCK", Origin: "USER_DEFINED",
					IPVersion: "ipv4", Protocol: "tcp",
					Source:      unifi.PolicyEndpoint{ZoneName: "IoTZone", AnyTarget: true, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, Ports: []int{443}},
				},
				{
					ID: "p-allow-tcp-any", Index: 20, Name: "Allow TCP Any", Enabled: true, Action: "ALLOW", Origin: "USER_DEFINED",
					IPVersion: "ipv4", Protocol: "tcp",
					Source:      unifi.PolicyEndpoint{ZoneName: "IoTZone", AnyTarget: true, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true},
				},
				blockAll,
			},
		},
		{
			name: "negated_port_allow",
			pols: []unifi.FirewallPolicy{
				{
					ID: "p-allow-not-443", Index: 10, Name: "Allow Except 443", Enabled: true, Action: "ALLOW", Origin: "USER_DEFINED",
					IPVersion: "ipv4", Protocol: "tcp",
					Source:      unifi.PolicyEndpoint{ZoneName: "IoTZone", AnyTarget: true, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, Ports: []int{443}, NegatePort: true},
				},
				blockAll,
			},
		},
		{
			name: "slash25_half_subnet_allow",
			pols: []unifi.FirewallPolicy{
				{
					ID: "p-allow-slash25", Index: 10, Name: "Allow Half Subnet DNS", Enabled: true, Action: "ALLOW", Origin: "USER_DEFINED",
					IPVersion: "ipv4", Protocol: "udp",
					Source:      unifi.PolicyEndpoint{ZoneName: "IoTZone", AnyTarget: true, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "Internal", IPs: []string{"192.168.1.0/25"}, Ports: []int{53}},
				},
				blockAll,
			},
		},
		{
			name: "single_host_any_port_allow",
			pols: []unifi.FirewallPolicy{
				{
					ID: "p-allow-host-anyport", Index: 10, Name: "Allow All Ports to Host", Enabled: true, Action: "ALLOW", Origin: "USER_DEFINED",
					IPVersion: "ipv4", Protocol: "tcp",
					Source:      unifi.PolicyEndpoint{ZoneName: "IoTZone", AnyTarget: true, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "Internal", IPs: []string{"192.168.1.53/32"}, AnyPort: true},
				},
				blockAll,
			},
		},
	}

	for _, tc := range notIsolatedCases {
		t.Run(tc.name, func(t *testing.T) {
			client := unifi.Client{MAC: "02:cc:00:00:00:20", IP: "192.168.20.20", Name: "iot-sensor", NetworkID: "net-iot1", NetworkName: "IoT1", VLAN: "20"}
			snap := &unifi.Snapshot{
				Site: "default",
				Devices: []unifi.Device{
					{Name: "Gateway", MAC: "aa:00:00:00:00:01", IP: "192.168.1.1", Model: "UDM-Pro", Type: "udm"},
				},
				Networks:         baseNetworks,
				Clients:          []unifi.Client{client},
				FirewallPolicies: tc.pols,
				Visibility:       &unifi.SiteVisibility{GatewayPoliciesAvailable: true},
			}
			if isolatedZoneSet(snap)["iotzone"] {
				t.Fatalf("%s: expected IoTZone NOT to be counted isolated", tc.name)
			}
			raw := []checks.Finding{{CheckID: "UB-0001", BaseSeverity: checks.SeverityHigh, Client: client, Port: 23}}
			rep := Evaluate(snap, raw, config.NetworkConfig{})
			for _, f := range rep.Findings {
				if f.CheckID == "UB-0001" && f.EffectiveSeverity < checks.SeverityHigh {
					t.Fatalf("%s: non-isolated IoTZone finding must not be downgraded, got %v (%+v)", tc.name, f.EffectiveSeverity, f.RiskReasons)
				}
			}
		})
	}

	// Positive control: single-host /32 narrow-port DNS/NTP pinhole stays isolated.
	t.Run("single_host_narrow_port_pinhole_stays_isolated", func(t *testing.T) {
		client := unifi.Client{MAC: "02:cc:00:00:00:20", IP: "192.168.20.20", Name: "iot-sensor", NetworkID: "net-iot1", NetworkName: "IoT1", VLAN: "20"}
		snap := &unifi.Snapshot{
			Site: "default",
			Devices: []unifi.Device{
				{Name: "Gateway", MAC: "aa:00:00:00:00:01", IP: "192.168.1.1", Model: "UDM-Pro", Type: "udm"},
			},
			Networks: baseNetworks,
			Clients:  []unifi.Client{client},
			FirewallPolicies: []unifi.FirewallPolicy{
				{
					ID: "p-allow-dns-ntp", Index: 10, Name: "Allow DNS and NTP to Pi-hole", Enabled: true, Action: "ALLOW", Origin: "USER_DEFINED",
					IPVersion: "ipv4", Protocol: "udp",
					Source:      unifi.PolicyEndpoint{ZoneName: "IoTZone", AnyTarget: true, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "Internal", IPs: []string{"192.168.1.53/32"}, Ports: []int{53, 123}},
				},
				blockAll,
			},
			Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true},
		}
		if !isolatedZoneSet(snap)["iotzone"] {
			t.Fatal("expected IoTZone with /32 DNS/NTP pinhole to remain isolated")
		}
		raw := []checks.Finding{{CheckID: "UB-0001", BaseSeverity: checks.SeverityHigh, Client: client, Port: 23}}
		rep := Evaluate(snap, raw, config.NetworkConfig{})
		for _, f := range rep.Findings {
			if f.CheckID == "UB-0001" && f.EffectiveSeverity != checks.SeverityHigh {
				t.Fatalf("expected IoTZone finding with a LAN pinhole to retain high severity, got %v", f.EffectiveSeverity)
			}
		}
	})
}

// TestOnlineUnprobedHostCarryForwardTTL verifies that findings on an online but
// unprobed host (e.g., newly excluded from scanning) are carried forward with
// the 7-day TTL without being re-listed in ResolvedKeys on every cycle, and
// expire cleanly once past the TTL.
func TestOnlineUnprobedHostCarryForwardTTL(t *testing.T) {
	netCfg := config.NetworkConfig{TrustedVLANs: []string{"LAN"}}
	host := unifi.Client{MAC: "aa:bb:cc:dd:ee:10", IP: "192.168.1.10", Name: "nas-01", NetworkName: "LAN"}
	other := unifi.Client{MAC: "aa:bb:cc:dd:ee:20", IP: "192.168.1.20", Name: "desktop-01", NetworkName: "LAN"}
	snap := &unifi.Snapshot{
		Site:    "default",
		Clients: []unifi.Client{host, other},
	}

	raw := []checks.Finding{
		{CheckID: "UB-0001", BaseSeverity: checks.SeverityHigh, Client: host, Port: 23},
	}
	profiles := []probe.HostProfile{
		{Client: host, ProbeIP: host.IP, ScannedAt: time.Now(), SweepComplete: true},
		{Client: other, ProbeIP: other.IP, ScannedAt: time.Now(), SweepComplete: true},
	}
	probedAll := ProbedHosts(snap.Clients, profiles)
	probedWithoutHost := ProbedHosts(snap.Clients, profiles[1:])

	// Cycle 1: host is online and probed.
	rep1 := Evaluate(snap, raw, netCfg)
	st1 := BuildStateWithPrev(nil, snap, rep1, netCfg, probedAll)
	key := "UB-0001|aa:bb:cc:dd:ee:10|23"
	if _, ok := st1.Findings[key]; !ok {
		t.Fatalf("expected %q in st1.Findings, got %+v", key, st1.Findings)
	}

	// Cycle 2: host remains online, omitted from probedHostKeys.
	repEmpty := Evaluate(snap, nil, netCfg)
	diff2 := ComputeDiffWithProbed(st1, snap, repEmpty, netCfg, probedWithoutHost)
	if len(diff2.ResolvedKeys) != 0 {
		t.Fatalf("cycle 2: online-unprobed carried finding must not be in ResolvedKeys, got %+v", diff2.ResolvedKeys)
	}
	st2 := BuildStateWithPrev(st1, snap, repEmpty, netCfg, probedWithoutHost)
	if _, ok := st2.Findings[key]; !ok || !st2.CarriedFindings[key] {
		t.Fatalf("cycle 2: expected %q carried forward in st2, got findings=%+v carried=%+v", key, st2.Findings, st2.CarriedFindings)
	}

	// Cycles 3 & 4: even 4-arg ComputeDiff must not re-list carried-forward keys as resolved.
	diff3 := ComputeDiff(st2, snap, repEmpty, netCfg)
	if len(diff3.ResolvedKeys) != 0 {
		t.Fatalf("cycle 3: carried-forward key must not repeat in ResolvedKeys, got %+v", diff3.ResolvedKeys)
	}
	st3 := BuildStateWithPrev(st2, snap, repEmpty, netCfg, probedWithoutHost)
	diff4 := ComputeDiff(st3, snap, repEmpty, netCfg)
	if len(diff4.ResolvedKeys) != 0 {
		t.Fatalf("cycle 4: carried-forward key must not repeat in ResolvedKeys, got %+v", diff4.ResolvedKeys)
	}

	// Simulate 8 days elapsed (> offlineFindingTTL): expires once and is pruned.
	aged := &State{
		ScoringVersion:  CurrentScoringVersion,
		UpdatedAt:       time.Now().UTC().Add(-8 * 24 * time.Hour),
		Findings:        map[string]checks.Severity{key: st3.Findings[key]},
		FindingLastSeen: map[string]time.Time{key: time.Now().UTC().Add(-8 * 24 * time.Hour)},
		CarriedFindings: map[string]bool{key: true},
		TrustedClients:  st3.TrustedClients,
		PortForwards:    st3.PortForwards,
	}
	diffExp := ComputeDiff(aged, snap, repEmpty, netCfg)
	if len(diffExp.ResolvedKeys) != 1 || diffExp.ResolvedKeys[0] != key {
		t.Fatalf("expected expired online-unprobed key %q to resolve once, got %+v", key, diffExp.ResolvedKeys)
	}
	stExp := BuildStateWithPrev(aged, snap, repEmpty, netCfg, probedWithoutHost)
	if _, stillPresent := stExp.Findings[key]; stillPresent {
		t.Fatalf("expected expired online-unprobed key %q to be pruned from state", key)
	}
	diffAfter := ComputeDiff(stExp, snap, repEmpty, netCfg)
	if len(diffAfter.ResolvedKeys) != 0 {
		t.Fatalf("expected 0 resolved keys after expiration pruning, got %+v", diffAfter.ResolvedKeys)
	}
}

// TestInconclusiveFindingKeys retains only recent, unresolved keys on a probed host.
func TestInconclusiveFindingKeys(t *testing.T) {
	host := unifi.Client{MAC: "02:00:00:00:00:01", IP: "192.0.2.1"}
	snap := &unifi.Snapshot{Clients: []unifi.Client{host}}
	probed := ProbedHosts(snap.Clients, []probe.HostProfile{{Client: host, ProbeIP: host.IP, ScannedAt: time.Now(), SweepComplete: true}})
	key := "status|" + host.MAC + "|80|ready"
	expired, negative := key+"|udp", "status|"+host.MAC+"|443|ready"
	seen := time.Now().UTC().Add(-time.Hour)
	prev := &State{ScoringVersion: CurrentScoringVersion, UpdatedAt: seen,
		Findings:        map[string]checks.Severity{key: checks.SeverityHigh, expired: checks.SeverityHigh, negative: checks.SeverityHigh},
		FindingLastSeen: map[string]time.Time{expired: seen.Add(-8 * 24 * time.Hour)},
	}
	report := Report{InconclusiveKeys: InconclusiveEndpoints{key: {host.IP}, expired: {host.IP}}}
	diff := ComputeDiffWithProbed(prev, snap, report, config.NetworkConfig{}, probed)
	if len(diff.NewFindings)+len(diff.EscalatedFindings) != 0 || !slices.Equal(diff.ResolvedKeys, []string{negative, expired}) {
		t.Fatalf("unexpected finding diff: %+v", diff)
	}
	next := BuildStateWithPrev(prev, snap, report, config.NetworkConfig{}, probed)
	if len(next.Findings) != 1 || next.Findings[key] != checks.SeverityHigh || next.FindingLastSeen[key] != seen {
		t.Fatalf("retained keys %v with timestamps %v", next.Findings, next.FindingLastSeen)
	}
	unknown := (checks.Finding{CheckID: "status", Client: unifi.Client{IPv6: []string{"2001:db8::1"}}, Port: 80, Property: "ready"}).Key()
	prev.Findings[unknown] = checks.SeverityHigh
	absent := "status|" + host.MAC + "|8080|ready"
	if got := prev.RecentFindingKeys([]string{key, expired, absent, "status||80|ready"}, host.IP, time.Now()); len(got) != 1 || !got[key] {
		t.Fatalf("stored keys eligible to suppress another finding: %v", got)
	}
	sibling := host
	sibling.IP = "192.0.2.2"
	prev.recordFindingEndpoint(key, host.IP, findingEndpoint{Seen: seen, Severity: checks.SeverityMedium})
	prev.recordFindingEndpoint(key, sibling.IP, findingEndpoint{Seen: seen, Severity: checks.SeverityHigh})
	prev.recordFindingEndpoint(key, "192.0.2.3", findingEndpoint{Seen: seen.Add(-8 * 24 * time.Hour), Severity: checks.SeverityHigh})
	if prev.RecentFindingKeys([]string{key}, "192.0.2.3", time.Now())[key] || !prev.RecentFindingKeys([]string{key}, host.IP, time.Now())[key] {
		t.Error("a fresh finding at another address changed eligibility here")
	}
	partial := ProbedHosts(snap.Clients, []probe.HostProfile{{Client: host, ProbeIP: host.IP, ScannedAt: time.Now()}})
	if diff := ComputeDiffWithProbed(prev, snap, Report{}, config.NetworkConfig{}, partial); slices.Contains(diff.ResolvedKeys, negative) {
		t.Error("an unfinished scan resolved a finding")
	}
	coverage := ProbedHosts(snap.Clients, []probe.HostProfile{{Client: host, ProbeIP: host.IP, ScannedAt: time.Now(), SweepComplete: true}, {Client: sibling, ProbeIP: sibling.IP, ScannedAt: time.Now(), SweepComplete: true}})
	next = BuildStateWithPrev(prev, snap, report, config.NetworkConfig{}, coverage)
	if next.Findings[key] != checks.SeverityMedium || !next.FindingLastSeen[key].Equal(seen) || len(next.FindingEndpoints[key]) != 1 || next.FindingEndpoints[key][host.IP].Seen != seen {
		t.Fatalf("an inconclusive check retained a clean sibling: %+v", next.FindingEndpoints[key])
	}
	prev.FindingLastSeen[negative] = seen.Add(-8 * 24 * time.Hour)
	prev.Findings["other|"+host.MAC+"|8080"] = checks.SeverityHigh
	tcp := &checks.Check{ID: "status", Property: "ready", Probe: checks.ProbeSpec{Type: "http"}}
	if hints := prev.CheckPortHints([]*checks.Check{tcp}, time.Now()); len(hints) != 1 || !slices.Equal(hints[host.MAC], []int{80}) {
		t.Errorf("expected only the recent TCP check's port: %v", hints)
	}
}

// TestFindingAfterLeaseChange checks escalation at the new address whether the first
// scan there finds the service or the service returns after a clean scan.
func TestFindingAfterLeaseChange(t *testing.T) {
	host := unifi.Client{MAC: "02:00:00:00:00:50", IP: "192.0.2.10"}
	f := checks.Finding{CheckID: "NERVA-SMB-V1-ENABLED", Property: "smb-v1", Port: 445, Client: host,
		ConfirmedAt: time.Now().UTC().Add(-time.Hour), ObservedIPs: []string{host.IP}, EffectiveSeverity: checks.SeverityCritical}
	snap := &unifi.Snapshot{Clients: []unifi.Client{host}}
	initial := BuildState(snap, Report{Findings: []checks.Finding{f}}, config.NetworkConfig{})
	snap.Clients[0].IP = "192.0.2.11"
	prev := initial
	check := func(stage string, level checks.Severity) {
		t.Helper()
		hp := probe.HostProfile{Client: snap.Clients[0], ProbeIP: snap.Clients[0].IP, ScannedAt: time.Now(), SweepComplete: true}
		report := Report{}
		switch stage {
		case "inconclusive":
			report.InconclusiveKeys = InconclusiveEndpoints{f.Key(): {hp.ProbeIP}}
			report.Findings = []checks.Finding{f}
		case "clean":
			report.Findings = []checks.Finding{f} // stale cached profile
		default:
			f.Client, f.ObservedIPs, f.ConfirmedAt, f.EffectiveSeverity = hp.Client, []string{hp.ProbeIP}, hp.ScannedAt, level
			report.Findings = []checks.Finding{f}
		}
		coverage := ProbedHosts(snap.Clients, []probe.HostProfile{hp})
		if stage == "inconclusive" {
			fresh := ComputeDiffWithProbed(nil, snap, report, config.NetworkConfig{}, coverage)
			if len(fresh.NewFindings) != 1 || fresh.NewFindings[0].Key() != f.Key() {
				t.Fatalf("inconclusive scan hid the current finding: %+v", fresh.NewFindings)
			}
		}
		d := ComputeDiffWithProbed(prev, snap, report, config.NetworkConfig{}, coverage)
		prev = BuildStateWithPrev(prev, snap, report, config.NetworkConfig{}, coverage)
		severity, kept := prev.Findings[f.Key()]
		if kept != (stage != "clean") || kept && severity != level || slices.Contains(d.ResolvedKeys, f.Key()) != (stage == "clean") ||
			(len(d.NewFindings) == 1) != (stage == "new") || (len(d.EscalatedFindings) == 1) != (stage == "escalated") {
			t.Errorf("%s: retained=%t severity=%s, new=%d escalated=%d resolved=%v", stage, kept, severity, len(d.NewFindings), len(d.EscalatedFindings), d.ResolvedKeys)
		}
	}
	check("inconclusive", checks.SeverityCritical)
	check("clean", checks.SeverityInfo)
	check("new", checks.SeverityMedium)
	check("escalated", checks.SeverityCritical)
	prev = initial
	check("moved", checks.SeverityMedium)
	check("escalated", checks.SeverityCritical)
}

// TestExpiredAdvertisementAfterRotation checks that a scan carrying an expired
// advertisement does not resolve a fresher observation at the advertised address.
func TestExpiredAdvertisementAfterRotation(t *testing.T) {
	now := time.Now().UTC()
	cl := unifi.Client{MAC: "02:00:00:00:00:50", IP: "192.0.2.10", IPv6: []string{"2001:db8::10"}}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl}}
	f := checks.Finding{CheckID: "advertised", Port: 443, Client: cl, ObservedIPs: cl.IPv6,
		ConfirmedAt: now.Add(-time.Hour), EffectiveSeverity: checks.SeverityHigh}
	prev := BuildState(snap, Report{Findings: []checks.Finding{f}}, config.NetworkConfig{})
	cl.IPv6 = []string{"2001:db8::20"}
	snap.Clients[0] = cl
	f.Client, f.ConfirmedAt = cl, now
	f.EndpointTimes = map[string]time.Time{f.ObservedIPs[0]: now.Add(-8 * 24 * time.Hour)}
	coverage := ProbedHosts(snap.Clients, []probe.HostProfile{{Client: cl, ProbeIP: cl.IP, ScannedAt: now}})
	d := ComputeDiffWithProbed(prev, snap, Report{Findings: []checks.Finding{f}}, config.NetworkConfig{}, coverage)
	if len(d.ResolvedKeys) != 0 {
		t.Fatalf("expired advertisement resolved a newer observation: %v", d.ResolvedKeys)
	}
}

// TestLegacyThreePartStateKeyMigration verifies that upgrading from a state
// file storing 3-part finding keys to 4-part "|Property" keys does not trigger
// false NewFindings or list the migrated legacy key in ResolvedKeys.
func TestLegacyThreePartStateKeyMigration(t *testing.T) {
	netCfg := config.NetworkConfig{IsolatedVLANs: []string{"IoT"}}
	host := unifi.Client{MAC: "aa:bb:cc:dd:ee:30", IP: "192.168.20.30", Name: "legacy-nas", NetworkName: "IoT"}
	snap := &unifi.Snapshot{
		Site:    "default",
		Clients: []unifi.Client{host},
	}

	legacyKey := "NERVA-SMB-V1-ENABLED|aa:bb:cc:dd:ee:30|445"
	newKey := "NERVA-SMB-V1-ENABLED|aa:bb:cc:dd:ee:30|445|smb-v1"
	prev := &State{
		ScoringVersion: CurrentScoringVersion,
		UpdatedAt:      time.Now().UTC().Add(-10 * time.Minute),
		Findings:       map[string]checks.Severity{legacyKey: checks.SeverityHigh},
		TrustedClients: map[string]string{},
		PortForwards:   map[string]string{},
	}

	// An unchanged severity must migrate without a new, escalated, or resolved alert.
	raw := []checks.Finding{
		{CheckID: "NERVA-SMB-V1-ENABLED", Property: "smb-v1", BaseSeverity: checks.SeverityHigh, Client: host, Port: 445},
	}
	rep := Evaluate(snap, raw, netCfg)
	diff := ComputeDiff(prev, snap, rep, netCfg)
	if len(diff.NewFindings) != 0 || len(diff.EscalatedFindings) != 0 || len(diff.ResolvedKeys) != 0 {
		t.Fatalf("legacy 3-part key migration must not alert or resolve, got new=%+v esc=%+v resolved=%+v",
			diff.NewFindings, diff.EscalatedFindings, diff.ResolvedKeys)
	}

	// BuildStateWithPrev replaces the legacy 3-part key with the 4-part key.
	next := BuildStateWithPrev(prev, snap, rep, netCfg, ProbedHosts(snap.Clients, []probe.HostProfile{{Client: host, ProbeIP: host.IP, ScannedAt: time.Now(), SweepComplete: true}}))
	if _, hasNew := next.Findings[newKey]; !hasNew {
		t.Fatalf("expected migrated 4-part key %q in next state, got %+v", newKey, next.Findings)
	}
	if _, hasOld := next.Findings[legacyKey]; hasOld {
		t.Fatalf("expected legacy 3-part key %q to be retired from next state, got %+v", legacyKey, next.Findings)
	}

	// If severity increased compared to the legacy 3-part baseline, report escalation without false new/resolved.
	rawEsc := []checks.Finding{
		{CheckID: "NERVA-SMB-V1-ENABLED", Property: "smb-v1", BaseSeverity: checks.SeverityCritical, Client: host, Port: 445},
	}
	repEsc := Evaluate(snap, rawEsc, netCfg)
	diffEsc := ComputeDiff(prev, snap, repEsc, netCfg)
	if len(diffEsc.NewFindings) != 0 || len(diffEsc.ResolvedKeys) != 0 || len(diffEsc.EscalatedFindings) != 1 {
		t.Fatalf("expected 1 escalated finding and 0 new/resolved on legacy key escalation, got %+v", diffEsc)
	}
}

// TestVerifiedContainmentPreservesSeverity checks that containment evidence is
// reported separately from the finding severity.
func TestVerifiedContainmentPreservesSeverity(t *testing.T) {
	for _, tt := range []struct {
		name, peers, egress string
	}{
		{"contained", "isolated", "blocked"},
		{"open peers", "open", "blocked"},
		{"LAN leak", "isolated", "open"},
		{"missing ACL", "unknown", "blocked"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := wiredPeerSite(2)
			s.Networks[0].ZoneName, s.Networks[0].VLAN = "Hotspot", "20"
			s.Networks = append(s.Networks, unifi.Network{ID: "lan", Name: "Office", VLAN: "10", ZoneName: "Internal", Subnet: "198.51.100.1/24"})
			s.Visibility = &unifi.SiteVisibility{GatewayPoliciesAvailable: true, SwitchACLsAvailable: tt.peers != "unknown"}
			for i := range s.Devices[0].Ports {
				s.Devices[0].Ports[i].Isolation = tt.peers == "isolated"
			}
			if tt.peers == "unknown" {
				s.SwitchACLCoverage = nil
			}
			if tt.egress == "open" {
				s.FirewallPolicies = []unifi.FirewallPolicy{{ID: "leak", Name: "Sensors to Office", Enabled: true, Action: "ALLOW",
					Source: unifi.PolicyEndpoint{ZoneName: "Hotspot", AnyTarget: true, AnyPort: true}, Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true}}}
			}
			cl := s.Clients[0]
			cl.NetworkID, cl.VLAN = s.Networks[0].ID, s.Networks[0].VLAN
			finding := checks.Finding{CheckID: "service", Client: cl, BaseSeverity: checks.SeverityHigh, Port: 23}
			r := Evaluate(s, []checks.Finding{finding}, config.NetworkConfig{IsolatedVLANs: []string{"20"}, TrustedVLANs: []string{"10"}})
			if len(r.Isolation.Containment) != 1 {
				t.Fatalf("unexpected containment entries: %+v", r.Isolation.Containment)
			}
			n := r.Isolation.Containment[0]
			if n.Peers.State != tt.peers || n.LANEgress.State != tt.egress {
				t.Fatalf("expected peers=%s egress=%s, got %+v", tt.peers, tt.egress, n)
			}
			for _, f := range r.Findings {
				if f.CheckID == finding.CheckID {
					if f.EffectiveSeverity != checks.SeverityHigh || len(f.RiskReasons) != 0 {
						t.Fatalf("containment changed severity: %s %v", f.EffectiveSeverity, f.RiskReasons)
					}
					return
				}
			}
			t.Fatal("missing scored finding")
		})
	}
}

// TestLegacyStateScoringVersionSilentRebaseline exercises an upgrade on disk,
// including an empty action queue followed by its first actionable exposure.
func TestLegacyStateScoringVersionSilentRebaseline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "uniblue-state.json")
	const legacy = `{"scoring_version":3,"actions":{"act:retired":"P2"},"findings":{"service|02:00:00:00:00:01|23":"medium"}}`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	prev, err := LoadState(path)
	if err != nil || !prev.NeedsScoringRebaseline() || prev.Actions["act:retired"] != "P2" {
		t.Fatalf("legacy baseline = %+v, err = %v", prev, err)
	}
	cfg := config.NetworkConfig{IsolatedVLANs: []string{"Sensors"}}
	cl := unifi.Client{MAC: "02:00:00:00:00:01", IP: "192.0.2.1", VLAN: "20", NetworkName: "Sensors"}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl}}
	findings := []checks.Finding{{CheckID: "service", Port: 23, Client: cl, BaseSeverity: checks.SeverityHigh}}
	report := Evaluate(snap, findings, cfg)
	diff := ComputeDiff(prev, snap, report, cfg)
	next := BuildStateWithPrev(prev, snap, report, cfg, nil)
	diff.NewActions, diff.EscalatedActions, diff.ResolvedActionIDs, next.Actions, next.ActionLastSeen, next.ActionPeakAt, next.CarriedActions, next.ActionAssets, next.KnownClientIPs = ComputeActionDiff(prev, snap, nil, nil, nil, true)
	if diff.HasAlerts(checks.SeverityInfo) || len(diff.ResolvedKeys)+len(diff.ResolvedActionIDs) != 0 || next.Findings[findings[0].Key()] != checks.SeverityHigh {
		t.Fatalf("upgrade diff = %+v, findings = %v", diff, next.Findings)
	}
	if err := SaveState(path, next); err != nil {
		t.Fatal(err)
	}
	prev, err = LoadState(path)
	if err != nil || prev == nil || prev.ScoringVersion != CurrentScoringVersion || prev.Actions == nil || len(prev.Actions) != 0 {
		t.Fatalf("reloaded baseline = %+v, err = %v", prev, err)
	}
	action := ActionAlert{ID: "act:check:service:" + cl.MAC + ":23", Priority: "P3"}
	diff.NewActions, _, _, prev.Actions, prev.ActionLastSeen, prev.ActionPeakAt, _, _, _ = ComputeActionDiff(prev, snap, []ActionAlert{action}, nil, nil, true)
	if len(diff.NewActions) != 1 || diff.NewActions[0].ID != action.ID || !diff.HasAlerts(checks.SeverityMedium) {
		t.Fatalf("first action after empty seed = %+v", diff)
	}
	snap.Clients[0].NetworkName = "Building automation"
	findings[0].Client = snap.Clients[0]
	report = Evaluate(snap, findings, cfg)
	diff = ComputeDiff(prev, snap, report, cfg)
	diff.NewActions, diff.EscalatedActions, diff.ResolvedActionIDs, _, _, _, _, _, _ = ComputeActionDiff(prev, snap, []ActionAlert{action}, nil, nil, true)
	if diff.HasAlerts(checks.SeverityInfo) || report.Findings[0].EffectiveSeverity != checks.SeverityHigh {
		t.Fatalf("VLAN rename changed alerts or severity: %+v, %+v", diff, report.Findings)
	}
}

// TestForwardUpgradeDuringOutage seeds each forward table on its first clean read.
func TestForwardUpgradeDuringOutage(t *testing.T) {
	const old = "UB-UNIFI-PORTFWD|portfwd:rdp|0"
	cfg := config.NetworkConfig{}
	f := unifi.PortForward{ID: "rdp", Enabled: true, Proto: "tcp", DstPort: "3389", FwdIP: "192.0.2.9"}
	prev := &State{ScoringVersion: 4, Findings: map[string]checks.Severity{old: checks.SeverityCritical}, PortForwards: map[string]string{"tcp|3389|192.0.2.9|": "rdp"}}
	s := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{NATRulesAvailable: true}}
	for range 2 {
		r := Evaluate(s, nil, cfg)
		if d := ComputeDiff(prev, s, r, cfg); d.HasAlerts(checks.SeverityInfo) || len(d.ResolvedKeys) != 0 {
			t.Fatalf("upgrade outage: %+v", d)
		}
		prev = BuildStateWithPrev(prev, s, r, cfg, nil)
	}
	path := filepath.Join(t.TempDir(), "state.json")
	if err := SaveState(path, prev); err != nil {
		t.Fatal(err)
	}
	prev, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Visibility.PortForwardsAvailable = true
	s.PortForwards = []unifi.PortForward{f}
	s.NATRules = []unifi.NATRule{{Type: "DNAT", ExternalNetwork: true, PortForward: f}}
	r := Evaluate(s, nil, cfg)
	d := ComputeDiff(prev, s, r, cfg)
	if len(d.ResolvedKeys) != 0 || len(d.NewFindings) != 1 || d.NewFindings[0].Property != "portfwd:dnat:rdp" || len(d.NewPortForwards) != 1 || d.NewPortForwards[0].Kind != "dnat" {
		t.Fatalf("rebaselined classic and new DNAT after upgrade: %+v", d)
	}
	prev = BuildStateWithPrev(prev, s, r, cfg, nil)
	s.PortForwards = nil
	if d := ComputeDiff(prev, s, Evaluate(s, nil, cfg), cfg); !slices.Equal(d.ResolvedKeys, []string{"UB-UNIFI-PORTFWD|portfwd:rdp|3389"}) {
		t.Fatalf("classic removal after rebaseline: %+v", d)
	}
}

// TestNATUpgradeDuringOutage seeds a corrected inverted-port DNAT on recovery
// without announcing the existing finding or forward as new.
func TestNATUpgradeDuringOutage(t *testing.T) {
	cfg := config.NetworkConfig{}
	prev := &State{ScoringVersion: 5, Findings: map[string]checks.Severity{"UB-UNIFI-PORTFWD|portfwd:dnat:mail|25": checks.SeverityMedium},
		PortForwards: map[string]string{"tcp|25|192.0.2.9|25|wan||any|kind=dnat": "mail"}}
	s := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{PortForwardsAvailable: true, NATRulesAvailable: true, MissingFeeds: []string{"nat-rules (HTTP 503)"}}}
	r := Evaluate(s, nil, cfg)
	prev = BuildStateWithPrev(prev, s, r, cfg, nil)
	s.Visibility.MissingFeeds = nil
	s.NATRules = []unifi.NATRule{{Type: "DNAT", ExternalNetwork: true, PortForward: unifi.PortForward{
		ID: "mail", Enabled: true, Proto: "tcp", Interface: "wan", Src: "any", DstPort: "1-24,26-65535", FwdIP: "192.0.2.9", FwdPort: "1-24,26-65535",
	}}}
	r = Evaluate(s, nil, cfg)
	if d := ComputeDiff(prev, s, r, cfg); len(d.NewFindings)+len(d.NewPortForwards)+len(d.ResolvedKeys) != 0 {
		t.Fatalf("DNAT recovery: %d new findings, %d new forwards, resolved %v", len(d.NewFindings), len(d.NewPortForwards), d.ResolvedKeys)
	}
	prev = BuildStateWithPrev(prev, s, r, cfg, nil)
	s.NATRules = nil
	if d := ComputeDiff(prev, s, Evaluate(s, nil, cfg), cfg); !slices.Equal(d.ResolvedKeys, []string{"UB-UNIFI-PORTFWD|portfwd:dnat:mail|0"}) {
		t.Fatalf("DNAT removal after rebaseline: %+v", d)
	}
}

// TestUnnamedDNATRemoval resolves an ID-less NAT finding on a clean NAT poll
// even if the classic table cannot be read.
func TestUnnamedDNATRemoval(t *testing.T) {
	cfg := config.NetworkConfig{}
	s := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{PortForwardsAvailable: true, NATRulesAvailable: true},
		NATRules: []unifi.NATRule{{Type: "DNAT", ExternalNetwork: true, PortForward: unifi.PortForward{
			Enabled: true, Proto: "tcp", DstPort: "3389", FwdIP: "192.0.2.9", FwdPort: "3389",
		}}}}
	prev := BuildState(s, Evaluate(s, nil, cfg), cfg)
	s.Visibility.PortForwardsAvailable, s.NATRules = false, nil
	d := ComputeDiff(prev, s, Evaluate(s, nil, cfg), cfg)
	if !slices.Equal(d.ResolvedKeys, []string{"UB-UNIFI-PORTFWD|portfwd:dnat:tcp-3389-192.0.2.9-3389|3389"}) {
		t.Fatalf("ID-less DNAT removed while classic table is unavailable: resolved %v", d.ResolvedKeys)
	}
}

// actionCycle advances the action and client identity baselines together, as a saved scan does.
func actionCycle(prev *State, snap *unifi.Snapshot, current []ActionAlert, probed map[string]struct{}, cveMatched bool) (*State, Diff) {
	next := BuildStateWithPrev(prev, snap, Report{}, config.NetworkConfig{}, &ProbeCoverage{hosts: probed})
	var d Diff
	d.NewActions, d.EscalatedActions, d.ResolvedActionIDs, next.Actions, next.ActionLastSeen, next.ActionPeakAt, next.CarriedActions, next.ActionAssets, next.KnownClientIPs = ComputeActionDiff(prev, snap, current, probed, nil, cveMatched)
	return next, d
}

func TestLegacyOfflineFindingRebaseline(t *testing.T) {
	cl := unifi.Client{MAC: "02-00-00-00-00-0A", IP: "192.0.2.1", NetworkName: "Sensors"}
	cfg := config.NetworkConfig{IsolatedVLANs: []string{"Sensors"}}
	f := checks.Finding{CheckID: "service", Client: cl, Port: 23, BaseSeverity: checks.SeverityHigh}
	prev := &State{ScoringVersion: 1, Findings: map[string]checks.Severity{f.Key(): checks.SeverityMedium}}
	online := &unifi.Snapshot{Clients: []unifi.Client{cl}}
	host := config.CanonicalMAC(cl.MAC)
	current := []ActionAlert{
		{ID: "act:check:service:" + host + ":tcp/23", Priority: "P3"},
		{ID: "act:check-service:" + host + ":tcp/23", Priority: "P3"},
		{ID: "act:service:" + host + ":tcp/23", Priority: "P3"},
		{ID: "act:patch:CVE-1:" + host, Priority: "P3"},
		{ID: "act:wan-service:" + host + ":tcp/23", Priority: "P3"},
	}
	for _, snap := range []*unifi.Snapshot{{}, online} {
		st, _ := actionCycle(prev, snap, nil, map[string]struct{}{}, true)
		if st.Findings[f.Key()] != checks.SeverityHigh {
			t.Fatalf("unobserved legacy score = %v", st.Findings)
		}
		d := ComputeDiff(st, online, Evaluate(online, []checks.Finding{f}, cfg), cfg)
		if len(d.NewFindings)+len(d.EscalatedFindings) != 0 {
			t.Fatalf("reconnect alerted: %+v", d)
		}
		wan := *online
		wan.PortForwards = []unifi.PortForward{{Enabled: true, ID: "telnet", Proto: "tcp", FwdIP: cl.IP, DstPort: "23", FwdPort: "23"}}
		d = ComputeDiff(st, &wan, Evaluate(&wan, []checks.Finding{f}, cfg), cfg)
		if len(d.EscalatedFindings) != 1 || d.EscalatedFindings[0].Key() != f.Key() || d.EscalatedFindings[0].EffectiveSeverity != checks.SeverityCritical {
			t.Fatalf("new WAN exposure = %+v", d)
		}
		probed := map[string]struct{}{host: {}}
		st, _ = actionCycle(st, online, nil, map[string]struct{}{}, true)
		if st.UpgradeCarriedHosts[host].IsZero() {
			t.Fatal("unprobed reconnect lost the upgrade timestamp")
		}
		expired := BuildStateWithPrev(st, online, Report{}, cfg, nil)
		expired.UpgradeCarriedHosts[host] = time.Now().Add(-offlineFindingTTL - time.Hour)
		expired, d = actionCycle(expired, online, current, nil, true)
		if len(expired.UpgradeCarriedHosts) != 0 || len(d.NewActions) != len(current) {
			t.Fatalf("expired upgrade marker: hosts=%v diff=%+v", expired.UpgradeCarriedHosts, d)
		}
		st, d = actionCycle(st, online, current, probed, true)
		if len(d.NewActions) != 0 || len(st.Actions) != len(current) || len(st.UpgradeCarriedHosts) != 0 {
			t.Fatalf("first probe after upgrade: actions=%v hosts=%v diff=%+v", st.Actions, st.UpgradeCarriedHosts, d)
		}
		added := ActionAlert{ID: "act:service:" + host + ":tcp/80", Priority: "P2"}
		_, d = actionCycle(st, online, append(current, added), probed, true)
		if len(d.NewActions) != 1 || d.NewActions[0].ID != added.ID {
			t.Fatalf("new service after reconnect: %+v", d)
		}
	}
}

// TestOfflineV2FindingEscalation keeps the last observed score until the host returns.
func TestOfflineV2FindingEscalation(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:0a", IP: "192.0.2.2"}
	f := checks.Finding{CheckID: "service", Client: cl, Port: 23, BaseSeverity: checks.SeverityHigh}
	prev := &State{ScoringVersion: 2, Findings: map[string]checks.Severity{f.Key(): checks.SeverityHigh}}
	cfg := config.NetworkConfig{}
	st := BuildStateWithPrev(prev, &unifi.Snapshot{}, Report{}, cfg, nil)
	if got := st.Findings[f.Key()]; got != checks.SeverityHigh {
		t.Fatalf("offline score = %v", got)
	}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl}, PortForwards: []unifi.PortForward{{Enabled: true, Proto: "tcp", FwdIP: cl.IP, FwdPort: "23"}}}
	d := ComputeDiff(st, snap, Evaluate(snap, []checks.Finding{f}, cfg), cfg)
	if len(d.EscalatedFindings) != 1 || d.EscalatedFindings[0].Key() != f.Key() || d.EscalatedFindings[0].EffectiveSeverity != checks.SeverityCritical {
		t.Fatalf("new WAN exposure = %+v", d.EscalatedFindings)
	}
}

func TestLegacyUpgradeHostObservations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cl := unifi.Client{ID: "client-a", MAC: "02:00:00:00:00:0a", IP: "192.0.2.10"}
		seen := time.Now().UTC().Add(-6 * 24 * time.Hour)
		const cve = "02:00:00:00:00:0b|service|1|CVE-1"
		prev := &State{
			UpdatedAt:        seen.Add(-time.Hour),
			Findings:         map[string]checks.Severity{"service|" + cl.IP + "|23": checks.SeverityMedium},
			FindingLastSeen:  map[string]time.Time{"service|" + cl.IP + "|23": seen},
			ExactCVEs:        map[string]string{cve: "high", cl.IP + "|service|1|CVE-2": "high", "gateway|router|1|CVE-3": "high"},
			ExactCVELastSeen: map[string]time.Time{cve: seen},
			TrustedClients:   map[string]string{"02-00-00-00-00-0C": "tablet"},
		}
		snap := &unifi.Snapshot{Devices: []unifi.Device{{ID: "gateway"}}}
		st, _ := actionCycle(prev, snap, nil, nil, true)
		want := map[string]time.Time{cl.IP: seen, "02:00:00:00:00:0b": seen, "02:00:00:00:00:0c": prev.UpdatedAt}
		if !maps.Equal(st.UpgradeCarriedHosts, want) {
			t.Fatalf("upgrade observations = %v, want %v", st.UpgradeCarriedHosts, want)
		}
		snap.Clients = []unifi.Client{cl, {MAC: "02:00:00:00:00:0b"}, {MAC: "02:00:00:00:00:0c"}}
		probed := activeClientHostSet(snap)
		actions := []ActionAlert{
			{ID: "act:wan-service:" + cl.ID + ":tcp/23", Priority: "P2"},
			{ID: "act:patch:CVE-1:02:00:00:00:00:0b", Priority: "P2"},
			{ID: "act:service:02:00:00:00:00:0c:tcp/23", Priority: "P2"},
		}
		next, d := actionCycle(st, snap, actions, probed, true)
		if len(d.NewActions) != 0 || len(next.Actions) != len(actions) || len(next.UpgradeCarriedHosts) != 0 {
			t.Fatalf("reconnect: actions=%v markers=%v alerts=%v", next.Actions, next.UpgradeCarriedHosts, d.NewActions)
		}
		time.Sleep(3 * 24 * time.Hour)
		_, d = actionCycle(st, snap, actions, probed, true)
		if len(d.NewActions) != len(actions) {
			t.Fatalf("reconnect after expiry: alerts=%v", d.NewActions)
		}
	})
}

// TestActionDiffOfflineCarryForwardAndEscalation follows the same controls
// across a disconnect, an unprobed reconnect, and a fresh observation.
func TestActionDiffOfflineCarryForwardAndEscalation(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:0a", IP: "192.0.2.10"}
	online := &unifi.Snapshot{Clients: []unifi.Client{cl}}
	ids := []string{"act:check:C:" + cl.MAC + ":53:udp", "act:check:T:" + cl.MAC + ":tcp/80", "act:patch:CVE-1:" + cl.MAC, "act:service:" + cl.MAC + ":tcp/22"}
	var current []ActionAlert
	for _, id := range ids {
		current = append(current, ActionAlert{ID: id, Priority: "P3"})
	}
	current = append(current, ActionAlert{ID: "act:vlan-ingress:lab", Priority: "P2"}, ActionAlert{ID: "act:wan-pf:web", Priority: "P4"},
		ActionAlert{ID: ids[0], Priority: "P5"}, ActionAlert{Priority: "P1"}, ActionAlert{ID: "invalid", Priority: "verify"})
	prev, d := actionCycle(nil, online, current, nil, true)
	if len(d.NewActions) != len(ids)+2 || d.NewActions[0].ID != "act:vlan-ingress:lab" || d.NewActions[1].ID != ids[0] || d.NewActions[1].Severity != checks.SeverityMedium {
		t.Fatalf("first-run action order or priorities = %+v", d.NewActions)
	}
	prev.ActionLastSeen[ids[2]] = time.Now().Add(-3 * time.Hour)
	st, d := actionCycle(prev, &unifi.Snapshot{}, nil, nil, true)
	if !slices.Equal(d.ResolvedActionIDs, []string{"act:vlan-ingress:lab", "act:wan-pf:web"}) || len(st.Actions) != len(ids) || len(st.CarriedActions) != 0 {
		t.Fatalf("offline actions = %v, resolved = %v, carried = %v", st.Actions, d.ResolvedActionIDs, st.CarriedActions)
	}
	for _, id := range ids {
		if st.Actions[id] != "P3" || !st.ActionLastSeen[id].Equal(prev.ActionLastSeen[id]) {
			t.Fatalf("offline action %q lost priority or last observation", id)
		}
	}
	prev = st
	st, d = actionCycle(st, online, nil, map[string]struct{}{}, true)
	if len(d.ResolvedActionIDs) != 0 || len(st.CarriedActions) != len(ids) || !maps.Equal(st.ActionLastSeen, prev.ActionLastSeen) {
		t.Fatalf("unprobed reconnect: resolved=%v, seen=%v, carried=%v", d.ResolvedActionIDs, st.ActionLastSeen, st.CarriedActions)
	}
	st, d = actionCycle(st, online, nil, nil, true)
	if len(d.ResolvedActionIDs) != 0 || len(st.CarriedActions) != len(ids) {
		t.Fatalf("lost previously carried actions without probe evidence: %v %v", d.ResolvedActionIDs, st.CarriedActions)
	}
	st.ActionLastSeen[ids[1]] = time.Now().Add(-offlineFindingTTL - time.Hour)
	_, d = actionCycle(st, online, nil, map[string]struct{}{}, true)
	if !slices.Equal(d.ResolvedActionIDs, []string{ids[1]}) {
		t.Fatalf("TTL resolved = %v", d.ResolvedActionIDs)
	}
	fresh := []ActionAlert{{ID: ids[0], Priority: "P4"}, {ID: ids[0], Priority: "P1"}}
	st, d = actionCycle(st, online, fresh, map[string]struct{}{cl.MAC: {}}, true)
	if len(d.NewActions) != 0 || len(d.EscalatedActions) != 1 || d.EscalatedActions[0].ID != ids[0] || d.EscalatedActions[0].Previous != "P3" || d.EscalatedActions[0].Severity != checks.SeverityCritical ||
		!slices.Equal(d.ResolvedActionIDs, ids[1:]) || len(st.Actions) != 1 || len(st.CarriedActions) != 0 {
		t.Fatalf("rescanned host: %+v, actions=%v carried=%v", d, st.Actions, st.CarriedActions)
	}
}

func TestActionPriorityPeakExpires(t *testing.T) {
	snap := &unifi.Snapshot{}
	a := ActionAlert{ID: "act:vlan-ingress:lab", Priority: "P2"}
	st, _ := actionCycle(nil, snap, []ActionAlert{a}, nil, true)
	peak := time.Now().Add(-6 * 24 * time.Hour)
	// A baseline written before peak timestamps used the last-seen time.
	st.ActionPeakAt = nil
	st.ActionLastSeen[a.ID] = peak
	a.Priority = "P4"
	st, _ = actionCycle(st, snap, []ActionAlert{a}, nil, true)
	if st.Actions[a.ID] != "P2" || !st.ActionPeakAt[a.ID].Equal(peak) || !st.ActionLastSeen[a.ID].After(peak) {
		t.Fatalf("weaker observation: peak=%v seen=%v", st.ActionPeakAt, st.ActionLastSeen)
	}
	a.Priority = "P2"
	st, d := actionCycle(st, snap, []ActionAlert{a}, nil, true)
	if len(d.EscalatedActions) != 0 || !st.ActionPeakAt[a.ID].Equal(st.ActionLastSeen[a.ID]) {
		t.Fatalf("return to peak = %+v, seen = %v", d, st.ActionLastSeen)
	}
	a.Priority = "P4"
	st.ActionPeakAt[a.ID] = time.Now().Add(-offlineFindingTTL - time.Hour)
	st, _ = actionCycle(st, snap, []ActionAlert{a}, nil, true)
	if st.Actions[a.ID] != "P4" || !st.ActionPeakAt[a.ID].Equal(st.ActionLastSeen[a.ID]) {
		t.Fatalf("expired peak = %v %v", st.Actions, st.ActionLastSeen)
	}
}

func TestPatchGraceAfterPriorityDrop(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:0a"}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl}}
	a := ActionAlert{ID: "act:patch:CVE-1:" + cl.MAC, Priority: "P1"}
	st, _ := actionCycle(nil, snap, []ActionAlert{a}, nil, true)
	peak := time.Now().Add(-3 * time.Hour)
	st.ActionPeakAt[a.ID], st.ActionLastSeen[a.ID] = peak, peak
	a.Priority = "P3"
	st, _ = actionCycle(st, snap, []ActionAlert{a}, nil, true)
	seen := st.ActionLastSeen[a.ID]
	st, d := actionCycle(st, snap, nil, map[string]struct{}{cl.MAC: {}}, true)
	if len(d.ResolvedActionIDs) != 0 || st.Actions[a.ID] != "P1" || !st.ActionPeakAt[a.ID].Equal(peak) || !seen.After(peak) || !st.ActionLastSeen[a.ID].Equal(seen) {
		t.Fatalf("missed banner after weaker observation: %+v, state=%+v", d, st)
	}
	// The client goes offline. Its peak expires three hours before its last observation.
	st.ActionPeakAt[a.ID] = time.Now().Add(-offlineFindingTTL - time.Hour)
	st.ActionLastSeen[a.ID] = st.ActionPeakAt[a.ID].Add(3 * time.Hour)
	snap.Clients = nil
	st, d = actionCycle(st, snap, nil, nil, true)
	if st.Actions[a.ID] != "P1" || len(d.ResolvedActionIDs) != 0 {
		t.Fatalf("offline TTL measured from peak: %+v", d)
	}
	st.ActionLastSeen[a.ID] = time.Now().Add(-offlineFindingTTL - time.Minute)
	_, d = actionCycle(st, snap, nil, nil, true)
	if !slices.Equal(d.ResolvedActionIDs, []string{a.ID}) {
		t.Fatalf("expired last observation: %+v", d)
	}
}

// TestLegacyActionAssetTimestamps checks that the old host list survives a load and save.
func TestLegacyActionAssetTimestamps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	const id = "act:vlan-egress:lab"
	const raw = `{"scoring_version":2,"actions":{"act:vlan-egress:lab":"P2"},"action_assets":{"act:vlan-egress:lab":["Guest"]},"action_last_seen":{"act:vlan-egress:lab":"2026-01-01T00:00:00Z"}}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	prev, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	seen := prev.ActionLastSeen[id]
	if seen.IsZero() || !prev.ActionAssets[id]["guest"].Equal(seen) {
		t.Fatalf("migrated asset timestamps = %v", prev.ActionAssets)
	}
	next := BuildStateWithPrev(prev, &unifi.Snapshot{}, Report{}, config.NetworkConfig{}, nil)
	next.ActionAssets[id]["guest"] = next.UpdatedAt
	if !prev.ActionAssets[id]["guest"].Equal(seen) {
		t.Fatal("updating the next baseline changed the previous observation")
	}
	if err := SaveState(path, next); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadState(path)
	if err != nil || !maps.Equal(loaded.ActionAssets[id], next.ActionAssets[id]) {
		t.Fatalf("reloaded asset timestamps: state=%v err=%v", loaded, err)
	}
}

func TestNetworkActionProtectedAssets(t *testing.T) {
	const id = "act:vlan-ingress:lab"
	cl := unifi.Client{MAC: "02:00:00:00:00:0a"}
	gw := unifi.Device{ID: "Gateway"}
	snap := &unifi.Snapshot{Devices: []unifi.Device{gw}, Clients: []unifi.Client{cl}}
	a := ActionAlert{ID: id, Priority: "P2", AffectedAssets: []string{strings.ToUpper(cl.MAC), gw.ID}}
	st, _ := actionCycle(nil, snap, []ActionAlert{a}, nil, true)
	seen := st.ActionLastSeen[id]
	snap.Clients = nil
	st, d := actionCycle(st, snap, nil, nil, true)
	if len(d.ResolvedActionIDs) != 0 || st.Actions[id] != "P2" || !st.ActionLastSeen[id].Equal(seen) || !maps.Equal(st.ActionAssets[id], map[string]time.Time{cl.MAC: seen}) {
		t.Fatalf("offline protected host: %+v, state = %+v", d, st)
	}
	snap.Clients = []unifi.Client{cl}
	st, d = actionCycle(st, snap, nil, map[string]struct{}{}, true)
	if len(d.ResolvedActionIDs) != 0 || !st.CarriedActions[id] {
		t.Fatalf("unprobed protected host: %+v, state = %+v", d, st)
	}
	st, d = actionCycle(st, snap, nil, map[string]struct{}{cl.MAC: {}}, true)
	if !slices.Equal(d.ResolvedActionIDs, []string{id}) || len(st.ActionAssets) != 0 {
		t.Fatalf("fixed network control: %+v, assets = %v", d, st.ActionAssets)
	}
}

func TestPartialNetworkActionObservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		guest := unifi.Client{MAC: "02:00:00:00:00:0a"}
		const stableIP = "2001:db8:abcd::1"
		stable := unifi.Client{IPv6: []string{stableIP}}
		const id = "act:vlan-egress:lab"
		action := ActionAlert{ID: id, Priority: "P2", AffectedAssets: []string{guest.MAC, stableIP, "switch"}}
		snap := &unifi.Snapshot{Clients: []unifi.Client{guest, stable}, Devices: []unifi.Device{{ID: "switch"}}}
		st, _ := actionCycle(nil, snap, []ActionAlert{action}, nil, true)
		seen := st.ActionLastSeen[id]
		snap.Clients = []unifi.Client{stable}
		probed := map[string]struct{}{stableIP: {}}
		action.AffectedAssets = []string{stableIP}
		for day := 1; day <= 8; day++ {
			time.Sleep(24 * time.Hour)
			st, _ = actionCycle(st, snap, []ActionAlert{action}, probed, true)
			want := map[string]time.Time{stableIP: time.Now().UTC()}
			if day <= 7 {
				want[guest.MAC] = seen
			}
			if !maps.Equal(st.ActionAssets[id], want) {
				t.Fatalf("day %d: assets=%v want=%v", day, st.ActionAssets[id], want)
			}
			if day == 7 {
				missing, d := actionCycle(st, snap, nil, probed, true)
				if len(d.ResolvedActionIDs) != 0 || !maps.Equal(missing.ActionAssets[id], map[string]time.Time{guest.MAC: seen}) {
					t.Fatalf("missing action at TTL: assets=%v diff=%+v", missing.ActionAssets[id], d)
				}
			}
		}
		st, d := actionCycle(st, snap, nil, probed, true)
		if !slices.Equal(d.ResolvedActionIDs, []string{id}) || len(st.ActionAssets) != 0 {
			t.Fatalf("fixed control: assets=%v diff=%+v", st.ActionAssets, d)
		}
		_, d = actionCycle(st, snap, []ActionAlert{action}, probed, true)
		if len(d.NewActions) != 1 || d.NewActions[0].ID != id {
			t.Fatalf("regressed control: %+v", d)
		}
	})
}

func TestWANActionsAcrossDualStackDisconnect(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:0a", IP: "192.0.2.10", IPv6: []string{"2001:db8::a"}}
	pf := unifi.PortForward{ID: "https", Enabled: true, FwdIP: cl.IP, Proto: "tcp", DstPort: "443"}
	rule := unifi.FirewallPolicy{Name: "v6", Enabled: true, Action: "ALLOW", IPVersion: "ipv6", Protocol: "tcp",
		Source: unifi.PolicyEndpoint{ZoneName: "External"}, Destination: unifi.PolicyEndpoint{ZoneName: "Internal", IPs: cl.IPv6, Ports: []int{443}}}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl}, PortForwards: []unifi.PortForward{pf}, FirewallPolicies: []unifi.FirewallPolicy{rule},
		SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabledKnown: true}, Visibility: &unifi.SiteVisibility{SettingsAvailable: true, GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true}}
	bundle := ActionAlert{ID: "act:wan-service:" + cl.MAC + ":tcp/443", Priority: "P2"}
	routed := ActionAlert{ID: "act:gateway-routed:v6", Priority: "P2", AffectedAssets: []string{
		"child:" + cl.MAC + ":zigbee2mqtt:item-1", "managed:" + cl.IPv6[0], "server",
	}}
	fallback := ActionAlert{ID: "act:wan-pf:https", Priority: "P2"}
	online := []ActionAlert{bundle, routed}
	st, _ := actionCycle(nil, snap, online, nil, true)
	seen := st.ActionLastSeen[routed.ID]
	if !maps.Equal(st.ActionAssets[routed.ID], map[string]time.Time{cl.MAC: seen, cl.IPv6[0]: seen}) {
		t.Fatalf("protected clients = %v", st.ActionAssets[routed.ID])
	}
	snap.FirewallPolicies[0].Action = "BLOCK"
	for _, probed := range []map[string]struct{}{activeClientHostSet(snap), {}} {
		_, d := actionCycle(st, snap, []ActionAlert{bundle}, probed, true)
		if !slices.Equal(d.ResolvedActionIDs, []string{routed.ID}) {
			t.Fatalf("blocked gateway policy: resolved=%v", d.ResolvedActionIDs)
		}
	}
	snap.FirewallPolicies[0].Action = "ALLOW"
	snap.Clients = nil
	st, d := actionCycle(st, snap, []ActionAlert{fallback}, nil, true)
	if len(st.Actions) != 2 || st.Actions[bundle.ID] != "P2" || st.Actions[routed.ID] != "P2" ||
		len(d.NewActions)+len(d.EscalatedActions)+len(d.ResolvedActionIDs) != 0 {
		t.Fatalf("disconnect: %+v, actions=%v", d, st.Actions)
	}
	snap.Clients = []unifi.Client{cl}
	_, d = actionCycle(st, snap, online, nil, true)
	if len(d.NewActions)+len(d.EscalatedActions)+len(d.ResolvedActionIDs) != 0 {
		t.Fatalf("reconnect: %+v", d)
	}
	snap.Clients, snap.PortForwards = nil, nil
	st, d = actionCycle(st, snap, nil, nil, true)
	if st.Actions[bundle.ID] != "P2" || len(d.ResolvedActionIDs) != 0 {
		t.Fatalf("remaining IPv6 publication: %+v", d)
	}
	snap.FirewallPolicies[0].Destination.IPs = []string{"2001:db8::b"}
	st, d = actionCycle(st, snap, nil, nil, true)
	if !slices.Equal(d.ResolvedActionIDs, []string{bundle.ID}) || len(st.KnownClientIPs) != 0 {
		t.Fatalf("last matching publication removed: %+v, owners=%v", d, st.KnownClientIPs)
	}
	snap.FirewallPolicies = nil
	_, d = actionCycle(st, snap, nil, nil, true)
	if !slices.Equal(d.ResolvedActionIDs, []string{routed.ID}) {
		t.Fatalf("gateway policy deleted while client offline: %+v", d)
	}
}

// TestCarriedWANBundleForwardAlerts checks which forwards a retained bundle can cover.
func TestCarriedWANBundleForwardAlerts(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:0a", IPv6: []string{"2001:db8::a"}}
	bundle := ActionAlert{ID: "act:wan-service:" + cl.MAC + ":tcp/443", Priority: "P3"}
	for _, tc := range []struct {
		name, ruleID, ruleName, key, priority string
		duplicate, alert                      bool
	}{
		{"opened forward", "pf", "", "pf", "P2", false, true},
		{"unique name", "", "web", "web", "P3", false, false},
		{"socket", "", "", cl.IPv6[0] + ":tcp/443", "P3", false, false},
		{"ambiguous name", "", "web", "web", "P3", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := unifi.PortForward{ID: tc.ruleID, Name: tc.ruleName, Enabled: true, FwdIP: "2001:0db8:0000:0000:0000:0000:0000:000a", Proto: "tcp", DstPort: "443", Src: "2001:db8::1"}
			snap := &unifi.Snapshot{Clients: []unifi.Client{cl}, PortForwards: []unifi.PortForward{pf}}
			if tc.duplicate {
				snap.PortForwards = append(snap.PortForwards, unifi.PortForward{Enabled: true, Name: "WEB", FwdIP: "192.0.2.99", Proto: "tcp", DstPort: "80"})
			}
			st, _ := actionCycle(nil, snap, []ActionAlert{bundle}, nil, true)
			snap.Clients = nil
			if tc.priority == "P2" {
				snap.PortForwards[0].Src = "any"
			}
			fallback := ActionAlert{ID: "act:wan-pf:" + tc.key, Priority: tc.priority}
			st, d := actionCycle(st, snap, []ActionAlert{fallback}, nil, true)
			if st.Actions[bundle.ID] != "P3" || (st.Actions[fallback.ID] != "") != tc.alert || len(d.ResolvedActionIDs)+len(d.EscalatedActions) != 0 {
				t.Fatalf("disconnect: actions=%v diff=%+v", st.Actions, d)
			}
			if tc.alert {
				if len(d.NewActions) != 1 || d.NewActions[0].ID != fallback.ID || d.NewActions[0].Priority != tc.priority {
					t.Fatalf("missing fallback alert: %+v", d)
				}
				return
			}
			if len(d.NewActions) != 0 {
				t.Fatalf("unchanged forward alerted on disconnect: %+v", d)
			}
			snap.Clients = []unifi.Client{cl}
			_, d = actionCycle(st, snap, []ActionAlert{bundle}, nil, true)
			if len(d.NewActions)+len(d.EscalatedActions)+len(d.ResolvedActionIDs) != 0 {
				t.Fatalf("unchanged forward alerted on reconnect: %+v", d)
			}
		})
	}
}

func TestWANBackendOwners(t *testing.T) {
	cl := unifi.Client{MAC: "02-00-00-00-00-0A", IPv6: []string{"2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4", "2001:db8::5"}}
	phone := unifi.Client{MAC: "02:00:00:00:00:0b", IPv6: []string{"2001:db8::b"}}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl, phone},
		PortForwards: []unifi.PortForward{{FwdIP: cl.IPv6[0]}}, DynamicMappings: []unifi.DynamicPortMapping{{InternalIP: cl.IPv6[1]}},
		ProxyRoutes: []unifi.ProxyRoute{{BackendIP: cl.IPv6[2], PublicExposed: true}, {BackendIP: phone.IPv6[0]}}, PublishedTunnels: []unifi.PublishedTunnel{{BackendIP: cl.IPv6[3]}}}
	want := map[string]string{}
	for _, ip := range cl.IPv6[:4] {
		want[ip] = "02:00:00:00:00:0a"
	}
	st := BuildStateWithPrev(&State{KnownClientIPs: map[string]string{"2001:db8::abcd": phone.MAC}}, snap, Report{}, config.NetworkConfig{}, nil)
	if !maps.Equal(st.KnownClientIPs, want) {
		t.Fatalf("configured backends: %v", st.KnownClientIPs)
	}
	a := ActionAlert{ID: "act:wan-service:" + cl.IPv6[4] + ":tcp/443", Priority: "P2"}
	snap.Clients[1].IPv6 = []string{"2001:db8::c"}
	st, _ = actionCycle(st, snap, []ActionAlert{a}, nil, true)
	want[cl.IPv6[4]] = "02:00:00:00:00:0a"
	if !maps.Equal(st.KnownClientIPs, want) {
		t.Fatalf("backends and active service: %v", st.KnownClientIPs)
	}
	snap.PortForwards, snap.DynamicMappings, snap.ProxyRoutes, snap.PublishedTunnels = nil, nil, nil, nil
	st, _ = actionCycle(st, snap, nil, nil, true)
	if len(st.KnownClientIPs) != 0 {
		t.Fatalf("removed publications retained owners: %v", st.KnownClientIPs)
	}
}

// TestOfflineWANInventory retains an offline action and its backend addresses until
// the controller can verify the WAN configuration again.
func TestOfflineWANInventory(t *testing.T) {
	const mac, ip, alias = "00:00:5e:00:53:01", "192.0.2.7", "2001:db8::7"
	const id = "act:wan-service:" + mac + ":tcp/443"
	seen := time.Now().UTC().Add(-time.Hour)
	prev := &State{ScoringVersion: CurrentScoringVersion, UpdatedAt: seen, Actions: map[string]string{id: "P1"}, KnownClientIPs: map[string]string{ip: mac, alias: mac}}
	for _, tc := range []struct {
		name, missing, purpose, leaseIP string
		read, mode, upnp, keep          bool
	}{
		{name: "settings unreadable", mode: true, keep: true},
		{name: "mode missing", read: true, keep: true},
		{name: "known disabled", read: true, mode: true},
		{name: "missing subnets", read: true, mode: true, missing: "network-details (timeout)", keep: true},
		{name: "missing networks", read: true, mode: true, missing: "networks (timeout)", keep: true},
		{name: "third-party network", read: true, mode: true, purpose: "vlan-only", keep: true},
		{name: "UPnP without leases", read: true, mode: true, purpose: "corporate", upnp: true, keep: true},
		{name: "UPnP with leases", read: true, mode: true, purpose: "corporate", upnp: true, leaseIP: "192.0.2.8"},
	} {
		s := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true, SettingsAvailable: tc.read}, SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabledKnown: tc.mode, UPnPEnabled: tc.upnp}}
		if tc.purpose != "" {
			s.Networks = []unifi.Network{{ID: "lan", Purpose: tc.purpose, ZoneName: "Internal", Subnet: "192.0.2.0/24", IPv6Subnet: "2001:db8::/64"}}
		}
		if tc.leaseIP != "" {
			s.DynamicMappings = []unifi.DynamicPortMapping{{Protocol: "upnp", Transport: "tcp", ExtPort: 443, IntPort: 443, InternalIP: tc.leaseIP}}
		}
		if tc.missing != "" {
			s.Visibility.MissingFeeds = []string{tc.missing}
		}
		next, diff := actionCycle(prev, s, nil, nil, true)
		if (next.Actions[id] != "") != tc.keep || slices.Contains(diff.ResolvedActionIDs, id) == tc.keep || tc.keep && (!next.ActionLastSeen[id].Equal(seen) || !maps.Equal(next.KnownClientIPs, prev.KnownClientIPs)) {
			t.Errorf("%s: priority=%q resolved=%v owners=%v", tc.name, next.Actions[id], diff.ResolvedActionIDs, next.KnownClientIPs)
		}
	}
}

// TestOfflineWANPolicyOrder retains an offline service through an uncertain poll
// but resolves it when a decisive earlier block closes its last public route.
func TestOfflineWANPolicyOrder(t *testing.T) {
	const mac, ip = "00:00:5e:00:53:01", "2001:db8:1::7"
	const id = "act:wan-service:" + mac + ":tcp/443"
	settings := &unifi.SiteSecuritySettings{UPnPEnabledKnown: true}
	seen := time.Now().UTC().Add(-time.Hour)
	prev := &State{ScoringVersion: CurrentScoringVersion, UpdatedAt: seen, Actions: map[string]string{id: "P1"}, KnownClientIPs: map[string]string{ip: mac}}
	allow := unifi.FirewallPolicy{ID: "allow", Index: 20, Enabled: true, Action: "ALLOW", Protocol: "tcp", IPVersion: "ipv6",
		Source: unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true}, Destination: unifi.PolicyEndpoint{ZoneName: "Internal", IPs: []string{ip}, Ports: []int{443}}}
	for _, tc := range []struct {
		name                  string
		blockIndex            int
		source                string
		unavailable, resolved bool
	}{
		{"earlier deny", 10, "", false, true}, {"later deny", 30, "", false, false},
		{"source-specific deny", 10, "2001:db8:2::1", false, false}, {"missing policy feed", 10, "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deny := allow
			deny.ID, deny.Index, deny.Action = "deny", tc.blockIndex, "BLOCK"
			if tc.source != "" {
				deny.Source.AnyTarget, deny.Source.IPs = false, []string{tc.source}
			}
			s := &unifi.Snapshot{Networks: []unifi.Network{{ID: "lan", Name: "LAN", IPv6Subnet: "2001:db8:1::/64", ZoneName: "Internal"}},
				SecuritySettings: settings, Visibility: &unifi.SiteVisibility{SettingsAvailable: true, GatewayPoliciesAvailable: !tc.unavailable, PortForwardsAvailable: true, NATRulesAvailable: true}, FirewallPolicies: []unifi.FirewallPolicy{allow, deny}}
			if tc.unavailable {
				s.FirewallPolicies = nil
			}
			next, diff := actionCycle(prev, s, nil, nil, true)
			if (next.Actions[id] == "") != tc.resolved || slices.Contains(diff.ResolvedActionIDs, id) != tc.resolved || !tc.resolved && !next.ActionLastSeen[id].Equal(seen) {
				t.Errorf("actions=%v resolved=%v last seen=%v", next.Actions, diff.ResolvedActionIDs, next.ActionLastSeen)
			}
		})
	}
	for _, feed := range []string{"firewall-policies (timeout)", "nat-rules (timeout)", "site-supplement (read error)"} {
		v := &unifi.SiteVisibility{SettingsAvailable: true, GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true, MissingFeeds: []string{feed}}
		next, diff := actionCycle(prev, &unifi.Snapshot{Visibility: v, SecuritySettings: settings}, nil, nil, true)
		if next.Actions[id] == "" || !next.ActionLastSeen[id].Equal(seen) || len(diff.ResolvedActionIDs) != 0 {
			t.Errorf("cached %s: actions=%v resolved=%v last seen=%v", feed, next.Actions, diff.ResolvedActionIDs, next.ActionLastSeen)
		}
	}
	// LAN policy does not publish a removed forward's socket
	v := &unifi.SiteVisibility{SettingsAvailable: true, GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true, ActiveTrafficAllowRules: 1, ActiveObjectPolicies: 1}
	for _, missing := range [][]string{nil, {"trafficrules (timeout)", "object-oriented-network-configs (timeout)"}} {
		v.MissingFeeds = missing
		next, diff := actionCycle(prev, &unifi.Snapshot{Visibility: v, SecuritySettings: settings}, nil, nil, true)
		if next.Actions[id] != "" || !slices.Contains(diff.ResolvedActionIDs, id) {
			t.Errorf("removed forward with LAN policy: actions=%v resolved=%v", next.Actions, diff.ResolvedActionIDs)
		}
	}
	// A missing feed must not erase which addresses a multihomed backend owned
	prev.KnownClientIPs["192.0.2.7"] = mac
	s := &unifi.Snapshot{Networks: []unifi.Network{{ID: "lan", ZoneName: "Internal", IPv6Subnet: "2001:db8:1::/64"}}}
	carried, _ := actionCycle(prev, s, nil, nil, true)
	s.SecuritySettings = settings
	s.Visibility = &unifi.SiteVisibility{SettingsAvailable: true, GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true}
	s.FirewallPolicies = []unifi.FirewallPolicy{allow}
	recovered, diff := actionCycle(carried, s, nil, nil, true)
	if recovered.Actions[id] != "P1" || recovered.KnownClientIPs[ip] != mac || len(diff.ResolvedActionIDs) != 0 {
		t.Errorf("recovered publication: actions=%v owners=%v resolved=%v", recovered.Actions, recovered.KnownClientIPs, diff.ResolvedActionIDs)
	}
	// The controller cannot verify a third-party router's policy for a remembered address
	s.Networks[0].Purpose, s.Networks[0].ZoneName = "vlan-only", ""
	s.FirewallPolicies = nil
	for range 2 {
		prev, diff = actionCycle(prev, s, nil, nil, true)
		if prev.Actions[id] != "P1" || prev.KnownClientIPs[ip] != mac || !prev.ActionLastSeen[id].Equal(seen) || len(diff.ResolvedActionIDs) != 0 {
			t.Fatalf("third-party router: actions=%v owners=%v resolved=%v", prev.Actions, prev.KnownClientIPs, diff.ResolvedActionIDs)
		}
	}
}

func TestOfflineWANBundleRequiresPublicSocket(t *testing.T) {
	const ip = "192.0.2.10"
	a := ActionAlert{ID: "act:wan-service:" + ip + ":tcp/443", Priority: "P2"}
	prev, _ := actionCycle(nil, &unifi.Snapshot{}, []ActionAlert{a}, nil, true)
	now := time.Now()
	v6 := unifi.NATRule{Type: "DNAT", ExternalNetwork: true, PortForward: unifi.PortForward{Enabled: true, IPVersion: "ipv6", TargetUnknown: true, Proto: "tcp", FwdPort: "443"}}
	v4 := v6
	v4.IPVersion = "ipv4"
	permit := zoneRule(1, "External", "Internal", "ALLOW", "0")
	permit.ProtocolUnknown, permit.UnsupportedReason = true, "protocol"
	for _, tc := range []struct {
		name string
		snap unifi.Snapshot
		keep bool
	}{
		{"ambiguous firewall protocol", unifi.Snapshot{FirewallPolicies: []unifi.FirewallPolicy{permit}}, true},
		{"exact multicast protocol", unifi.Snapshot{FirewallPolicies: []unifi.FirewallPolicy{zoneRule(1, "External", "Internal", "ALLOW", "igmp")}}, false},
		{"dynamic mapping", unifi.Snapshot{DynamicMappings: []unifi.DynamicPortMapping{{InternalIP: ip, IntPort: 443, Transport: "tcp"}}}, true},
		{"expired mapping", unifi.Snapshot{CollectedAt: now, DynamicMappings: []unifi.DynamicPortMapping{{InternalIP: ip, IntPort: 443, Transport: "tcp", ExpiresAt: &now}}}, false},
		{"public proxy", unifi.Snapshot{ProxyRoutes: []unifi.ProxyRoute{{PublicExposed: true, BackendIP: ip, BackendPort: 443}}}, true},
		{"private proxy", unifi.Snapshot{ProxyRoutes: []unifi.ProxyRoute{{BackendIP: ip, BackendPort: 443}}}, false},
		{"tunnel", unifi.Snapshot{PublishedTunnels: []unifi.PublishedTunnel{{BackendIP: ip, BackendPort: 443}}}, true},
		{"other port", unifi.Snapshot{PublishedTunnels: []unifi.PublishedTunnel{{BackendIP: ip, BackendPort: 80}}}, false},
		{"other transport", unifi.Snapshot{PortForwards: []unifi.PortForward{{Enabled: true, Proto: "udp", FwdIP: ip, FwdPort: "443"}}}, false},
		{"disabled forward", unifi.Snapshot{PortForwards: []unifi.PortForward{{Proto: "tcp", FwdIP: ip, FwdPort: "443"}}}, false},
		{"unknown IPv6 target", unifi.Snapshot{NATRules: []unifi.NATRule{v6}}, false},
		{"unknown IPv4 target", unifi.Snapshot{NATRules: []unifi.NATRule{v4}}, true},
	} {
		tc.snap.SecuritySettings = &unifi.SiteSecuritySettings{UPnPEnabledKnown: true}
		tc.snap.Visibility = &unifi.SiteVisibility{SettingsAvailable: true, GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true}
		st, d := actionCycle(prev, &tc.snap, nil, nil, true)
		if (st.Actions[a.ID] != "") != tc.keep || slices.Contains(d.ResolvedActionIDs, a.ID) == tc.keep {
			t.Errorf("%s: actions=%v resolved=%v", tc.name, st.Actions, d.ResolvedActionIDs)
		}
	}
	// The IPv4 forward retains one address, not the full inventory of the offline host
	cl := unifi.Client{IP: ip, IPv6: []string{"2001:db8::10"}, MAC: "00:00:5e:00:53:01"}
	a.ID = "act:wan-service:" + cl.MAC + ":tcp/443"
	snap := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{SettingsAvailable: true, GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true},
		SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabledKnown: true}, Clients: []unifi.Client{cl}, NATRules: []unifi.NATRule{v6},
		PortForwards: []unifi.PortForward{{Enabled: true, Proto: "tcp", DstPort: "80", FwdIP: ip}}}
	prev, _ = actionCycle(nil, snap, []ActionAlert{a}, nil, true)
	snap.Clients = nil
	st, d := actionCycle(prev, snap, nil, nil, true)
	if st.Actions[a.ID] != a.Priority || slices.Contains(d.ResolvedActionIDs, a.ID) {
		t.Errorf("MAC-keyed action with unresolved IPv6 target: actions=%v resolved=%v", st.Actions, d.ResolvedActionIDs)
	}
}

// TestServiceSettingBundleHost verifies that actionClientHost preserves colons
// in MAC and IPv6 host keys for act:check-service: actions during state carry.
func TestServiceSettingBundleHost(t *testing.T) {
	for _, host := range []string{"02:00:00:00:00:0a", "2001:db8::a"} {
		if got := ActionClientHost("act:check-service:" + host + ":tcp/22"); got != host {
			t.Errorf("bundle host = %q, want %q", got, host)
		}
	}
}

func TestInfrastructureAndPatchActionResolution(t *testing.T) {
	snap := &unifi.Snapshot{Devices: []unifi.Device{{ID: "Gateway", MAC: "02-00-00-00-00-0A", IP: "2001:db8::A"}}}
	const patch = "act:patch:CVE-1:02:00:00:00:00:0a"
	ids := []string{"act:check:admin:gateway:80", "act:service:02-00-00-00-00-0a:tcp/22", "act:service:2001:db8::a:udp/53"}
	current := []ActionAlert{{ID: patch, Priority: "P1"}}
	for _, id := range ids {
		current = append(current, ActionAlert{ID: id, Priority: "P2"})
	}
	st, _ := actionCycle(nil, snap, current, nil, true)
	seen := time.Now().Add(-time.Hour)
	st.ActionLastSeen[patch] = seen
	st, d := actionCycle(st, snap, nil, map[string]struct{}{}, true)
	if !slices.Equal(d.ResolvedActionIDs, ids) || st.Actions[patch] != "P1" || !st.ActionLastSeen[patch].Equal(seen) {
		t.Fatalf("brief banner miss: %+v, seen = %v", d, st.ActionLastSeen)
	}
	st, d = actionCycle(st, snap, current[:1], nil, true)
	if len(d.NewActions)+len(d.EscalatedActions) != 0 {
		t.Fatalf("returning banner alerted: %+v", d)
	}
	seen = time.Now().Add(-offlineFindingTTL - time.Hour)
	st.ActionLastSeen[patch] = seen
	st.CarriedActions = map[string]bool{patch: true}
	st, d = actionCycle(st, snap, nil, nil, false)
	if len(d.ResolvedActionIDs) != 0 || st.Actions[patch] != "P1" || !st.CarriedActions[patch] || !st.ActionLastSeen[patch].Equal(seen) {
		t.Fatalf("cache outage: %+v, state = %+v", d, st)
	}
	st.ActionLastSeen[patch] = time.Now().Add(-transientPatchActionGrace - time.Minute)
	_, d = actionCycle(st, snap, nil, map[string]struct{}{}, true)
	if !slices.Equal(d.ResolvedActionIDs, []string{patch}) {
		t.Fatalf("patched infrastructure = %+v", d)
	}
}

func TestWANServiceActionIdentity(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:0a", IPv6: []string{"2001:DB8::A"}}
	settings := &unifi.SiteSecuritySettings{UPnPEnabledKnown: true}
	coverage := &unifi.SiteVisibility{SettingsAvailable: true, GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true}
	online := &unifi.Snapshot{Visibility: coverage, Clients: []unifi.Client{cl}, SecuritySettings: settings}
	offline := &unifi.Snapshot{Visibility: coverage, SecuritySettings: settings}
	const suffix = ":tcp/443"
	ipID := "act:wan-service:" + strings.ToLower(cl.IPv6[0]) + suffix
	macID := "act:wan-service:" + cl.MAC + suffix
	a := ActionAlert{ID: ipID, Priority: "P2"}
	st, _ := actionCycle(nil, offline, []ActionAlert{a}, nil, true)
	seen := st.ActionLastSeen[ipID]
	for _, step := range []struct {
		snap *unifi.Snapshot
		id   string
	}{{online, macID}, {offline, ipID}, {online, macID}} {
		a.ID, a.Priority = step.id, "P4"
		var d Diff
		st, d = actionCycle(st, step.snap, []ActionAlert{a}, nil, true)
		if len(d.NewActions)+len(d.ResolvedActionIDs)+len(d.EscalatedActions) != 0 || len(st.Actions) != 1 ||
			st.Actions[macID] != "P2" || !st.ActionPeakAt[macID].Equal(seen) || !st.ActionLastSeen[macID].After(seen) || st.KnownClientIPs["2001:db8::a"] != cl.MAC {
			t.Fatalf("observed %s: %+v, state = %+v", step.id, d, st)
		}
	}
	_, d := actionCycle(st, offline, nil, nil, true)
	if !slices.Equal(d.ResolvedActionIDs, []string{macID}) {
		t.Fatalf("removed forward = %+v", d)
	}
	online.Clients[0].MAC = "02:00:00:00:00:0b"
	a.ID = ipID
	_, d = actionCycle(st, online, []ActionAlert{a}, nil, true)
	if len(d.NewActions) != 1 || d.NewActions[0].ID != ipID || !slices.Equal(d.ResolvedActionIDs, []string{macID}) {
		t.Fatalf("IP action for a reassigned address = %+v", d)
	}
	a.ID = "act:wan-service:" + online.Clients[0].MAC + suffix
	st, d = actionCycle(st, online, []ActionAlert{a}, nil, true)
	if !slices.Equal(d.ResolvedActionIDs, []string{macID}) || len(d.NewActions) != 1 || d.NewActions[0].ID != a.ID || st.KnownClientIPs["2001:db8::a"] != online.Clients[0].MAC {
		t.Fatalf("reassigned forward = %+v, state = %+v", d, st)
	}
}

// TestPrivateRecursiveDNS keeps LAN recursion in inventory until a forward publishes it.
func TestPrivateRecursiveDNS(t *testing.T) {
	oracle := NewOracle(&unifi.Snapshot{SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabledKnown: true}, Networks: []unifi.Network{{ID: "lan", Name: "LAN", ZoneName: "Internal"}}, Visibility: &unifi.SiteVisibility{SettingsAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true, GatewayPoliciesAvailable: true}}, config.NetworkConfig{})
	f := checks.Finding{CheckID: "UB-0010", BaseSeverity: checks.SeverityLow, ClaimKind: checks.ClaimConfirmedPermission, Client: unifi.Client{NetworkID: "lan"}, Port: 53, Transport: "udp", ObservedIPs: []string{"10.0.0.3", "fd00::3"}}
	if got := scoreFinding(f, nil, oracle); got.EffectiveSeverity != checks.SeverityInfo || !got.IsInventoryOnly() {
		t.Fatal(got)
	}
	pf := unifi.PortForward{Enabled: true, Proto: "udp", DstPort: "53", FwdIP: "fd00::3", FwdPort: "53"}
	oracle.snap.PortForwards = []unifi.PortForward{pf}
	if got := scoreFinding(f, []unifi.PortForward{pf}, oracle); got.EffectiveSeverity != checks.SeverityCritical || got.IsInventoryOnly() {
		t.Fatal(got)
	}
	f.ObservedIPs = append(f.ObservedIPs, "2001:db8::3")
	if got := scoreFinding(f, nil, oracle); got.EffectiveSeverity != checks.SeverityCritical || got.IsInventoryOnly() {
		t.Fatal(got)
	}
}

// TestPrivateResolverForwardResolution checks state and alerts as a WAN forward closes and reopens.
func TestPrivateResolverForwardResolution(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:53", IP: "10.0.0.53", NetworkID: "lan"}
	forward := unifi.PortForward{ID: "dns", Enabled: true, Proto: "udp", DstPort: "53", FwdIP: cl.IP}
	snap := &unifi.Snapshot{
		Networks:         []unifi.Network{{ID: "lan", Name: "LAN", ZoneName: "Internal"}},
		Clients:          []unifi.Client{cl},
		PortForwards:     []unifi.PortForward{forward},
		SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabledKnown: true},
		Visibility:       &unifi.SiteVisibility{SettingsAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true, GatewayPoliciesAvailable: true},
	}
	cfg := config.NetworkConfig{}
	f := checks.Finding{CheckID: "UB-0010", Port: 53, Transport: "udp", Client: cl, ObservedIPs: []string{cl.IP},
		BaseSeverity: checks.SeverityLow, ClaimKind: checks.ClaimConfirmedPermission, ConfirmedAt: time.Now().UTC().Add(-time.Hour)}
	key := f.Key()
	prev := BuildState(snap, Evaluate(snap, []checks.Finding{f}, cfg), cfg)
	if prev.FindingEndpoints[key][cl.IP].Severity != checks.SeverityCritical {
		t.Fatalf("published DNS endpoint = %+v", prev.FindingEndpoints[key])
	}
	snap.PortForwards = nil
	f.ConfirmedAt = f.ConfirmedAt.Add(time.Minute)
	coverage := ProbedHosts(snap.Clients, []probe.HostProfile{{Client: cl, ProbeIP: cl.IP, ScannedAt: f.ConfirmedAt, SweepComplete: true}})
	report := Evaluate(snap, []checks.Finding{f}, cfg)
	if !slices.ContainsFunc(report.Findings, func(g checks.Finding) bool {
		return g.Key() == key && g.IsInventoryOnly() && g.ConfirmedAt.Equal(f.ConfirmedAt)
	}) {
		t.Fatal("missing inventory observation of private recursion on the second scan")
	}
	diff := ComputeDiffWithProbed(prev, snap, report, cfg, coverage)
	next := BuildStateWithPrev(prev, snap, report, cfg, coverage)
	if _, kept := next.Findings[key]; kept || len(next.FindingEndpoints[key]) != 0 || !slices.Contains(diff.ResolvedKeys, key) {
		t.Fatalf("closed DNS forward retained %v, resolved %v", next.FindingEndpoints[key], diff.ResolvedKeys)
	}
	snap.PortForwards = []unifi.PortForward{forward}
	diff = ComputeDiffWithProbed(next, snap, Evaluate(snap, []checks.Finding{f}, cfg), cfg, coverage)
	if !slices.ContainsFunc(diff.NewFindings, func(g checks.Finding) bool { return g.Key() == key && g.EffectiveSeverity == checks.SeverityCritical }) {
		t.Fatalf("reopened DNS forward produced new findings %v", diff.NewFindings)
	}
}

// TestPrivateResolverWANFeedOutages checks the resolver baseline across missing WAN
// feeds and fresh sweeps, including a confirmed exposure that spans an outage.
func TestPrivateResolverWANFeedOutages(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:53", IP: "10.0.0.53", NetworkID: "lan"}
	v := &unifi.SiteVisibility{SettingsAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true, GatewayPoliciesAvailable: true}
	snap := &unifi.Snapshot{Networks: []unifi.Network{{ID: "lan", Name: "LAN", ZoneName: "Internal"}}, Clients: []unifi.Client{cl},
		SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabledKnown: true}, Visibility: v}
	cfg := config.NetworkConfig{}
	f := checks.Finding{CheckID: "UB-0010", Port: 53, Transport: "udp", Client: cl, ObservedIPs: []string{cl.IP},
		BaseSeverity: checks.SeverityLow, ClaimKind: checks.ClaimConfirmedPermission, ConfirmedAt: time.Now().UTC().Add(-time.Hour)}
	key := f.Key()
	var prev *State
	poll := func() Diff {
		t.Helper()
		report := Evaluate(snap, []checks.Finding{f}, cfg)
		coverage := ProbedHosts(snap.Clients, []probe.HostProfile{{Client: cl, ProbeIP: cl.IP, ScannedAt: f.ConfirmedAt, SweepComplete: true}})
		diff := ComputeDiffWithProbed(prev, snap, report, cfg, coverage)
		prev = BuildStateWithPrev(prev, snap, report, cfg, coverage)
		return diff
	}
	quiet := func(stage string) {
		t.Helper()
		diff := poll()
		if len(diff.NewFindings)+len(diff.ResolvedKeys)+len(diff.EscalatedFindings) != 0 {
			t.Fatalf("%s: unexpected finding alerts %+v", stage, diff)
		}
		if _, tracked := prev.Findings[key]; tracked || len(prev.FindingEndpoints[key]) != 0 {
			t.Fatalf("%s: private resolver entered baseline at %v", stage, prev.FindingEndpoints[key])
		}
	}
	held := func(stage string, want checks.Severity) {
		t.Helper()
		seen, ep := prev.FindingLastSeen[key], prev.FindingEndpoints[key][cl.IP]
		f.ConfirmedAt = f.ConfirmedAt.Add(time.Minute)
		diff := poll()
		if len(diff.NewFindings)+len(diff.ResolvedKeys)+len(diff.EscalatedFindings) != 0 || prev.Findings[key] != want ||
			prev.FindingEndpoints[key][cl.IP] != ep || !prev.FindingLastSeen[key].Equal(seen) {
			t.Fatalf("%s changed the baseline: diff %+v, endpoint %+v", stage, diff, prev.FindingEndpoints[key][cl.IP])
		}
	}
	quiet("healthy")
	v.PortForwardsAvailable = false
	quiet("forward feed outage")
	v.PortForwardsAvailable = true
	quiet("forward feed recovery")
	f.ConfirmedAt = f.ConfirmedAt.Add(time.Minute)
	quiet("conclusive sweep")
	v.SettingsAvailable = false
	quiet("settings outage")
	v.SettingsAvailable = true
	quiet("settings recovery")

	forward := unifi.PortForward{ID: "dns", Enabled: true, Proto: "udp", DstPort: "53", FwdIP: cl.IP}
	snap.PortForwards = []unifi.PortForward{forward}
	if diff := poll(); !slices.ContainsFunc(diff.NewFindings, func(g checks.Finding) bool {
		return g.Key() == key && g.EffectiveSeverity == checks.SeverityCritical
	}) {
		t.Fatalf("opening DNS forward produced new findings %v", diff.NewFindings)
	}
	snap.PortForwards, v.PortForwardsAvailable = nil, false
	held("forward feed outage", checks.SeverityCritical)
	v.PortForwardsAvailable = true
	f.ConfirmedAt = f.ConfirmedAt.Add(time.Minute)
	if diff := poll(); !slices.Contains(diff.ResolvedKeys, key) {
		t.Fatalf("closed forward and conclusive sweep produced resolved keys %v", diff.ResolvedKeys)
	}
	if _, tracked := prev.Findings[key]; tracked || len(prev.FindingEndpoints[key]) != 0 {
		t.Fatalf("closed forward retained endpoint %+v", prev.FindingEndpoints[key])
	}

	snap.SecuritySettings.UPnPEnabled = true
	if diff := poll(); !slices.ContainsFunc(diff.NewFindings, func(g checks.Finding) bool {
		return g.Key() == key && g.EffectiveSeverity == checks.SeverityLow
	}) {
		t.Fatalf("unknown UPnP leases produced new findings %v", diff.NewFindings)
	}
	v.NATRulesAvailable = false
	held("NAT feed outage", checks.SeverityLow)
}

// TestEndpointRescoring checks that a topology change can lower and raise the score
// of the same probe observation while an unprobed sibling keeps its own score.
func TestEndpointRescoring(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:54", IP: "192.0.2.54", IPv6: []string{"2001:db8::54"}}
	f := checks.Finding{CheckID: "UB-0004", Port: 554, Client: cl, ObservedIPs: []string{cl.IP},
		BaseSeverity: checks.SeverityMedium, ConfirmedAt: time.Now().UTC().Add(-time.Hour)}
	key := f.Key()
	cfg := config.NetworkConfig{}
	forward := unifi.PortForward{ID: "camera", Enabled: true, Proto: "tcp", DstPort: "554", FwdIP: cl.IP}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl}, PortForwards: []unifi.PortForward{forward}}
	sibling := f
	sibling.ObservedIPs, sibling.BaseSeverity = cl.IPv6, checks.SeverityLow
	prev := BuildState(snap, Evaluate(snap, []checks.Finding{f, sibling}, cfg), cfg)
	if prev.Findings[key] != checks.SeverityCritical || prev.FindingEndpoints[key][cl.IP].Severity != checks.SeverityCritical {
		t.Fatalf("published listener = %s, endpoints %v", prev.Findings[key], prev.FindingEndpoints[key])
	}
	snap.PortForwards = nil
	weaker := f
	weaker.BaseSeverity = checks.SeverityLow
	coverage := ProbedHosts(snap.Clients, []probe.HostProfile{{Client: cl, ProbeIP: cl.IP, ScannedAt: f.ConfirmedAt, SweepComplete: true}})
	report := Evaluate(snap, []checks.Finding{f, weaker}, cfg)
	next := BuildStateWithPrev(prev, snap, report, cfg, coverage)
	ep := next.FindingEndpoints[key][cl.IP]
	if next.Findings[key] != checks.SeverityMedium || ep.Severity != checks.SeverityMedium || !ep.Seen.Equal(f.ConfirmedAt) || next.CarriedFindings[key] {
		t.Errorf("closed forward = %s, endpoint %+v, carried %t", next.Findings[key], ep, next.CarriedFindings[key])
	}
	if other := next.FindingEndpoints[key][cl.IPv6[0]]; other.Severity != checks.SeverityLow || !other.Seen.Equal(sibling.ConfirmedAt) {
		t.Errorf("unprobed sibling = %+v", other)
	}
	snap.PortForwards = []unifi.PortForward{forward}
	diff := ComputeDiffWithProbed(next, snap, Evaluate(snap, []checks.Finding{f}, cfg), cfg, coverage)
	if len(diff.EscalatedFindings) != 1 || diff.EscalatedFindings[0].Key() != key || diff.EscalatedFindings[0].EffectiveSeverity != checks.SeverityCritical {
		t.Fatalf("reopened forward escalations = %v", diff.EscalatedFindings)
	}
}

// TestPreservedForwardEscalation checks that new SSH evidence on a preserved forward
// raises the baseline once without renewing the forwarding table's observation time.
func TestPreservedForwardEscalation(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:22", IP: "192.0.2.22"}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl}, Visibility: &unifi.SiteVisibility{PortForwardsAvailable: true},
		PortForwards: []unifi.PortForward{{ID: "ssh", Enabled: true, Proto: "tcp", DstPort: "22", FwdPort: "22", FwdIP: cl.IP}}}
	cfg := config.NetworkConfig{}
	hp := probe.HostProfile{Client: cl, ProbeIP: cl.IP, SSH: &probe.SSHInfo{Port: 22, AuthMethods: []string{"publickey"}}}
	const key = "UB-UNIFI-PORTFWD|portfwd:ssh|22"
	prev := BuildState(snap, Evaluate(snap, nil, cfg, hp), cfg)
	if prev.Findings[key] != checks.SeverityMedium {
		t.Fatalf("key-only SSH forward = %s", prev.Findings[key])
	}
	seen := prev.FindingLastSeen[key]
	snap.Visibility.PortForwardsAvailable = false
	hp.SSH.AuthMethods = []string{"password"}
	report := Evaluate(snap, nil, cfg, hp)
	diff := ComputeDiff(prev, snap, report, cfg)
	if len(diff.EscalatedFindings) != 1 || StateFindingKey(diff.EscalatedFindings[0]) != key {
		t.Fatalf("first outage poll escalations = %v", diff.EscalatedFindings)
	}
	next := BuildStateWithPrev(prev, snap, report, cfg, nil)
	if next.Findings[key] != checks.SeverityHigh || !next.FindingLastSeen[key].Equal(seen) || next.CarriedFindings[key] {
		t.Errorf("preserved forward = %s, last seen %v, carried %t", next.Findings[key], next.FindingLastSeen[key], next.CarriedFindings[key])
	}
	if diff := ComputeDiff(next, snap, report, cfg); len(diff.EscalatedFindings) != 0 {
		t.Errorf("second outage poll escalations = %v", diff.EscalatedFindings)
	}
}

// TestResolverWANPaths checks live DNS scores and initial alerts against
// configured ingress, unknown UPnP leases, and incomplete WAN telemetry.
func TestResolverWANPaths(t *testing.T) {
	cl := unifi.Client{ID: "resolver", IP: "10.0.0.53", NetworkID: "lan"}
	f := checks.Finding{CheckID: "UB-0010", Client: cl, Port: 53, Transport: "tcp", ClaimKind: checks.ClaimConfirmedPermission, BaseSeverity: checks.SeverityLow}
	for _, tc := range []struct {
		name   string
		modify func(*unifi.Snapshot)
		want   checks.Severity
		alert  bool
	}{
		{"local", func(s *unifi.Snapshot) {}, checks.SeverityInfo, false},
		{"unresolved forward source", func(s *unifi.Snapshot) {
			s.PortForwards = []unifi.PortForward{{Enabled: true, Proto: "tcp", DstPort: "53", FwdIP: cl.IP, SourceUnknown: true}}
		}, checks.SeverityMedium, true},
		{"unresolved forward source during settings outage", func(s *unifi.Snapshot) {
			s.Visibility.SettingsAvailable = false
			s.PortForwards = []unifi.PortForward{{Enabled: true, Proto: "tcp", DstPort: "53", FwdIP: cl.IP, SourceUnknown: true}}
		}, checks.SeverityMedium, true},
		{"mapping", func(s *unifi.Snapshot) {
			s.DynamicMappings = []unifi.DynamicPortMapping{{Protocol: "upnp", InternalIP: cl.IP, IntPort: 53, ExtPort: 53, Transport: "tcp"}}
		}, checks.SeverityCritical, true},
		{"other socket", func(s *unifi.Snapshot) {
			s.DynamicMappings = []unifi.DynamicPortMapping{{InternalIP: cl.IP, IntPort: 53, Transport: "udp"}}
		}, checks.SeverityInfo, false},
		{"proxy", func(s *unifi.Snapshot) {
			s.ProxyRoutes = []unifi.ProxyRoute{{PublicExposed: true, BackendIP: cl.IP, BackendPort: 53}}
		}, checks.SeverityCritical, true},
		{"tunnel", func(s *unifi.Snapshot) {
			s.PublishedTunnels = []unifi.PublishedTunnel{{BackendIP: cl.IP, BackendPort: 53}}
		}, checks.SeverityCritical, true},
		{"firewall", func(s *unifi.Snapshot) {
			s.FirewallPolicies = []unifi.FirewallPolicy{{ID: "dns", Enabled: true, Action: "ALLOW", Protocol: "tcp", Source: unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true}, Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, Ports: []int{53}}}}
		}, checks.SeverityCritical, true},
		{"unknown leases", func(s *unifi.Snapshot) { s.SecuritySettings.UPnPEnabled = true }, checks.SeverityLow, true},
		{"missing settings", func(s *unifi.Snapshot) { s.SecuritySettings = nil }, checks.SeverityLow, true},
		{"unknown forwards", func(s *unifi.Snapshot) { s.Visibility.PortForwardsAvailable = false }, checks.SeverityLow, false},
		{"unknown NAT rules", func(s *unifi.Snapshot) { s.Visibility.NATRulesAvailable = false }, checks.SeverityLow, false},
		{"unknown settings feed", func(s *unifi.Snapshot) { s.Visibility.SettingsAvailable = false }, checks.SeverityLow, false},
		{"unknown firewall", func(s *unifi.Snapshot) { s.Visibility.GatewayPoliciesAvailable = false }, checks.SeverityLow, false},
	} {
		s := &unifi.Snapshot{SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabledKnown: true}, Networks: []unifi.Network{{ID: "lan", Name: "LAN", ZoneName: "Internal"}}, Clients: []unifi.Client{cl}, Visibility: &unifi.SiteVisibility{SettingsAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true, GatewayPoliciesAvailable: true}}
		tc.modify(s)
		cfg := config.NetworkConfig{}
		r := Evaluate(s, []checks.Finding{f}, cfg)
		i := slices.IndexFunc(r.Findings, func(g checks.Finding) bool { return g.CheckID == f.CheckID })
		if i < 0 || r.Findings[i].EffectiveSeverity != tc.want || r.Findings[i].IsInventoryOnly() != (tc.want == checks.SeverityInfo) {
			t.Fatalf("%s: %+v", tc.name, r.Findings)
		}
		diff := ComputeDiff(nil, s, r, cfg)
		alert := slices.ContainsFunc(diff.NewFindings, func(g checks.Finding) bool { return g.Key() == f.Key() })
		sev, tracked := BuildState(s, r, cfg).Findings[f.Key()]
		if alert != tc.alert || tracked != tc.alert || tracked && sev != tc.want {
			t.Errorf("%s: new alert = %t, tracked = %t, baseline = %s", tc.name, alert, tracked, sev)
		}
	}
}

// TestDynamicMappingSeverity raises a finding for an unexpired lease to its observed
// address, transport, and port, and only one step for a source-restricted lease.
func TestDynamicMappingSeverity(t *testing.T) {
	now := time.Now()
	f := checks.Finding{CheckID: "UB-0001", Port: 23, Transport: "tcp", BaseSeverity: checks.SeverityLow,
		Client: unifi.Client{IP: "192.0.2.8", IPv6: []string{"2001:db8::8"}}, ObservedIPs: []string{"2001:db8::8"}}
	for _, tc := range []struct {
		ip, transport, source string
		expires               *time.Time
		want                  checks.Severity
	}{
		{"2001:0db8::8", "tcp", "", nil, checks.SeverityCritical}, {"2001:db8::8", "tcp", "2001:db8::20", nil, checks.SeverityMedium},
		{"192.0.2.8", "tcp", "", nil, checks.SeverityLow}, {"2001:db8::8", "udp", "", nil, checks.SeverityLow}, {"2001:db8::8", "tcp", "", &now, checks.SeverityLow},
	} {
		s := &unifi.Snapshot{CollectedAt: now, DynamicMappings: []unifi.DynamicPortMapping{{Protocol: "pcp", Transport: tc.transport, IntPort: 23, ExtPort: 2323, InternalIP: tc.ip, Source: tc.source, ExpiresAt: tc.expires}}}
		if got := scoreFinding(f, nil, NewOracle(s, config.NetworkConfig{})); got.EffectiveSeverity != tc.want {
			t.Errorf("%+v: got %s, want %s", tc, got.EffectiveSeverity, tc.want)
		}
	}
}

// TestSSHForwardAssessment uses the same host and port evidence for both address families.
func TestSSHForwardAssessment(t *testing.T) {
	cl := unifi.Client{ID: "dual", IP: "192.0.2.2", IPv6: []string{"2001:db8::2"}}
	s := &unifi.Snapshot{Clients: []unifi.Client{cl}, PortForwards: []unifi.PortForward{{Enabled: true, Proto: "tcp", FwdPort: "22", FwdIP: cl.IPv6[0]}}}
	for _, tc := range []struct {
		method   string
		accepted bool
		want     checks.Severity
	}{
		{"publickey", false, checks.SeverityMedium}, {"none", false, checks.SeverityMedium}, {"none", true, checks.SeverityCritical}, {"password", false, checks.SeverityHigh}, {"keyboard-interactive", false, checks.SeverityHigh},
	} {
		hp := probe.HostProfile{Client: cl, ProbeIP: cl.IP, SSH: &probe.SSHInfo{Port: 22, AuthMethods: []string{tc.method}, NoneAuthAccepted: tc.accepted}}
		v6 := probe.HostProfile{Client: cl, ProbeIP: cl.IPv6[0], SSH: &probe.SSHInfo{Port: 22}}
		r := Evaluate(s, nil, config.NetworkConfig{}, hp, v6)
		if a := r.WANSurface[0]; a.Class != "ssh-entrypoint" || a.Severity != tc.want {
			t.Fatal(a)
		}
		v6.SSH.AuthMethods = []string{"publickey"}
		for _, profiles := range [][]probe.HostProfile{{hp, v6}, {v6, hp}} {
			r := Evaluate(s, nil, config.NetworkConfig{}, profiles...)
			if a := r.WANSurface[0]; a.Severity != checks.SeverityMedium {
				t.Fatalf("IPv6 key-only listener with IPv4 %s: %+v", tc.method, a)
			}
		}
	}
}

// TestAmbiguousWANBackend reports all claimants without assigning an owner.
// One claimant's authentication evidence can raise the risk but cannot lower it.
func TestAmbiguousWANBackend(t *testing.T) {
	const ip = "192.0.2.7"
	a := unifi.Client{MAC: "00:00:5e:00:53:01", IP: ip}
	b := unifi.Client{MAC: "00:00:5e:00:53:02", IP: ip}
	profile := probe.HostProfile{Client: a, ProbeIP: ip, HTTP: map[int]probe.HTTPBanner{443: {TLSClientAuth: "required"}}}
	pf := unifi.PortForward{ID: "web", Enabled: true, Proto: "tcp", FwdIP: ip, DstPort: "443", FwdPort: "443"}
	withSwitch := &unifi.Snapshot{Clients: []unifi.Client{a}, Devices: []unifi.Device{{Type: "usw", IP: ip, MAC: b.MAC}}, PortForwards: []unifi.PortForward{pf}}
	if got := Evaluate(withSwitch, nil, config.NetworkConfig{}, profile).WANSurface[0]; got.Client.MAC != "" || got.Class != "web-entrypoint" || !slices.Equal(got.BackendClaimants, []string{a.MAC, b.MAC}) {
		t.Errorf("client and switch share an address: %+v", got)
	}
	addressOnly := profile
	addressOnly.Client = unifi.Client{IP: ip}
	withSwitch.Clients = []unifi.Client{addressOnly.Client}
	if got := Evaluate(withSwitch, nil, config.NetworkConfig{}, addressOnly).WANSurface[0]; got.Class != "web-entrypoint" {
		t.Errorf("address-only evidence attributed to a shared backend: %s", got.Class)
	}
	openSSH := probe.HostProfile{Client: b, ProbeIP: ip, SSH: &probe.SSHInfo{Port: 22, NoneAuthAccepted: true}}
	for _, order := range [][]unifi.Client{{a, b}, {b, a}, {a, a}} {
		report := Evaluate(&unifi.Snapshot{Clients: order, PortForwards: []unifi.PortForward{pf}}, nil, config.NetworkConfig{}, profile, openSSH)
		got := report.WANSurface[0]
		if order[0].MAC == order[1].MAC {
			if got.Class != "mtls-entrypoint" || got.Client.MAC != a.MAC {
				t.Errorf("duplicate observation of one owner: %+v", got)
			}
			continue
		}
		if got.Class != "web-entrypoint" || got.Severity != checks.SeverityMedium || got.Client.MAC != "" || got.Client.IP != ip || !strings.Contains(got.Summary, a.MAC+", "+b.MAC) {
			t.Errorf("ambiguous backend: class=%s severity=%s MAC=%q summary=%q", got.Class, got.Severity, got.Client.MAC, got.Summary)
		}
		if !slices.ContainsFunc(report.Findings, func(f checks.Finding) bool {
			return f.CheckID == "UB-UNIFI-PORTFWD" && f.Client.MAC == "" && strings.Contains(strings.Join(f.RiskReasons, " "), a.MAC+", "+b.MAC)
		}) {
			t.Error("missing forward finding with both claimants")
		}
	}
	pf.DstPort, pf.FwdPort = "22", "22"
	ssh := &unifi.Snapshot{Clients: []unifi.Client{a, b}, PortForwards: []unifi.PortForward{pf}}
	for _, open := range []unifi.Client{a, b} {
		hp := probe.HostProfile{Client: open, ProbeIP: ip, SSH: &probe.SSHInfo{Port: 22, NoneAuthAccepted: true}}
		other := a
		if open.MAC == a.MAC {
			other = b
		}
		password := probe.HostProfile{Client: other, ProbeIP: ip, SSH: &probe.SSHInfo{Port: 22, AuthMethods: []string{"password"}}}
		got := Evaluate(ssh, nil, config.NetworkConfig{}, hp, password).WANSurface[0]
		if got.Class != "ssh-entrypoint" || got.Severity != checks.SeverityCritical || got.Client.MAC != "" {
			t.Errorf("credential-free SSH on %s: class=%s severity=%s MAC=%q", open.MAC, got.Class, got.Severity, got.Client.MAC)
		}
	}
}

// TestMTLSExposureClassification checks that certificate enforcement on a
// translated TLS listener cannot relax a wider or mixed-protocol forward.
func TestMTLSExposureClassification(t *testing.T) {
	cl := unifi.Client{ID: "files", IP: "192.0.2.4"}
	pf := unifi.PortForward{Enabled: true, Proto: "tcp", FwdIP: cl.IP, DstPort: "4443", FwdPort: "9443"}
	hp := probe.HostProfile{Client: cl, ProbeIP: cl.IP, HTTP: map[int]probe.HTTPBanner{9443: {Scheme: "https", TLSClientAuth: "required"}}}
	var classifier ExposureClassifier
	if got := classifier.Classify(pf, cl, hp); got.Class != "mtls-entrypoint" || got.Severity != checks.SeverityLow || !strings.Contains(got.Summary, "requires a client certificate") {
		t.Fatal(got)
	}
	for _, spec := range []struct{ proto, wan, backend string }{{"tcp_udp", "4443", "9443"}, {"tcp", "4443", "9443-9444"}, {"tcp", "4443,4444", "9443"}} {
		pf.Proto, pf.DstPort, pf.FwdPort = spec.proto, spec.wan, spec.backend
		if got := classifier.Classify(pf, cl, hp); got.Class == "mtls-entrypoint" {
			t.Fatal(got)
		}
	}
	anonymous := probe.Service{IP: cl.IP, Port: 9443, AnonymousAccess: true}
	for _, transport := range []string{"udp", "tcp"} {
		anonymous.Transport = transport
		hp.Services = []probe.Service{anonymous}
		want := "required"
		if transport == "tcp" {
			want = ""
		}
		if got := ObservedTLSClientAuth([]probe.HostProfile{hp}, cl, cl.IP, 9443); got != want {
			t.Errorf("anonymous %s service: client auth = %q, want %q", transport, got, want)
		}
	}
}

func TestBuildStatePreservesOverrideEvidence(t *testing.T) {
	required := true
	prev := &State{RiskOverrideBaselines: map[string]OverrideBaseline{
		"bundle": {MTLSEnforced: &required, CVEIDs: []string{"CVE-A"}, MemberIDs: []string{"member"}},
	}}
	next := BuildStateWithPrev(prev, &unifi.Snapshot{}, Report{}, config.NetworkConfig{}, nil)
	b := next.RiskOverrideBaselines["bundle"]
	b.CVEIDs[0], b.MemberIDs[0], *b.MTLSEnforced = "other", "another", false
	delete(next.RiskOverrideBaselines, "bundle")
	if original := prev.RiskOverrideBaselines["bundle"]; original.CVEIDs[0] != "CVE-A" || original.MemberIDs[0] != "member" || !*original.MTLSEnforced {
		t.Fatalf("building a new state mutated previous evidence: %+v", original)
	}
}

// TestUnverifiedDNATListener distinguishes an unresolved filter on this backend
// from confirmed publication, a different host, and a different transport.
func TestUnverifiedDNATListener(t *testing.T) {
	const ip = "192.0.2.7"
	cl := unifi.Client{IP: ip}
	f := checks.Finding{CheckID: "listener", Port: 3389, Transport: "tcp", Client: cl, BaseSeverity: checks.SeverityHigh}
	for _, tc := range []struct {
		backend, proto, family string
		unknown                bool
	}{{ip, "tcp", "", true}, {"192.0.2.8", "tcp", "", false}, {ip, "udp", "", false}, {"", "tcp", "", false}, {ip, "tcp", "ipv6", false}} {
		r := unifi.NATRule{Type: "DNAT", ExternalNetwork: true, PortForward: unifi.PortForward{ID: "rule", Enabled: true, TargetUnknown: true, AllPorts: true, Proto: tc.proto, IPVersion: tc.family, FwdIP: tc.backend}}
		report := Evaluate(&unifi.Snapshot{Clients: []unifi.Client{cl}, NATRules: []unifi.NATRule{r}}, []checks.Finding{f}, config.NetworkConfig{})
		var listener, forward bool
		for _, got := range report.Findings {
			switch got.CheckID {
			case f.CheckID:
				listener = true
				if got.EffectiveSeverity != f.BaseSeverity || strings.Contains(strings.Join(got.RiskReasons, " "), "unknown") != tc.unknown {
					t.Errorf("%+v: severity=%s reasons=%v", tc, got.EffectiveSeverity, got.RiskReasons)
				}
			case "UB-UNIFI-PORTFWD":
				forward = true
				if got.EffectiveSeverity != checks.SeverityMedium || strings.Contains(got.Evidence, " forwards ") || !strings.Contains(got.Evidence, "unverified") || slices.Contains(got.RiskReasons, "open to any source IP on WAN") {
					t.Errorf("%+v: forward severity=%s evidence=%q reasons=%v", tc, got.EffectiveSeverity, got.Evidence, got.RiskReasons)
				}
			}
		}
		if !listener || !forward {
			t.Errorf("%+v: listener=%v forward=%v", tc, listener, forward)
		}
	}
	verified := unifi.NATRule{Type: "DNAT", ExternalNetwork: true, PortForward: unifi.PortForward{ID: "verified", Enabled: true, Proto: "tcp", FwdIP: ip, FwdPort: "3389", DstPort: "3389"}}
	unknown := verified
	unknown.ID, unknown.TargetUnknown = "unknown", true
	for _, rules := range [][]unifi.NATRule{{verified, unknown}, {unknown, verified}} {
		r := Evaluate(&unifi.Snapshot{Clients: []unifi.Client{cl}, NATRules: rules}, []checks.Finding{f}, config.NetworkConfig{})
		if !slices.ContainsFunc(r.Findings, func(got checks.Finding) bool {
			return got.CheckID == f.CheckID && got.EffectiveSeverity == checks.SeverityCritical && strings.Contains(strings.Join(got.RiskReasons, " "), `exposed to WAN via TCP port forward "verified"`)
		}) {
			t.Error("unverified DNAT hid a verified route to the same listener")
		}
	}
}

// TestUnresolvedDNATFixedBackend scopes uncertain ingress to the translated
// listener in both the current report and the previous offline action set.
func TestUnresolvedDNATFixedBackend(t *testing.T) {
	const ip = "192.0.2.7"
	cl := unifi.Client{IP: ip, NetworkID: "lan"}
	s := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{SettingsAvailable: true, GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true},
		SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabledKnown: true},
		Networks:         []unifi.Network{{ID: "lan", ZoneName: "Internal", Subnet: "192.0.2.0/24"}}, Clients: []unifi.Client{cl},
		NATRules: []unifi.NATRule{{Type: "DNAT", ExternalNetwork: true, PortForward: unifi.PortForward{ID: "rule", Enabled: true, TargetUnknown: true, Proto: "tcp", FwdIP: ip, FwdPort: "9443"}}}}
	const target = "act:wan-service:" + ip + ":tcp/9443"
	const other = "act:wan-service:" + ip + ":tcp/3389"
	seen := time.Now().UTC().Add(-time.Hour)
	prev := &State{ScoringVersion: CurrentScoringVersion, UpdatedAt: seen, Actions: map[string]string{target: "P1", other: "P1"}}
	s.NATRules[0].DstPort = "9443"
	for _, tc := range []struct {
		port int
		wan  string
	}{{9443, "unknown"}, {3389, "deny"}} {
		if got := NewOracle(s, config.NetworkConfig{}).ListenerWAN(cl, ip, "tcp", tc.port); got != tc.wan {
			t.Errorf("TCP/%d WAN=%s want %s", tc.port, got, tc.wan)
		}
		f := checks.Finding{CheckID: "listener", Client: cl, Port: tc.port, Transport: "tcp", BaseSeverity: checks.SeverityHigh}
		r := Evaluate(s, []checks.Finding{f}, config.NetworkConfig{})
		i := slices.IndexFunc(r.Findings, func(g checks.Finding) bool { return g.CheckID == f.CheckID })
		if i == -1 || r.Findings[i].EffectiveSeverity != f.BaseSeverity || strings.Contains(strings.Join(r.Findings[i].RiskReasons, " "), "unknown") != (tc.wan == "unknown") {
			t.Errorf("TCP/%d: expected %s at base severity, findings=%+v", tc.port, tc.wan, r.Findings)
		}
	}
	s.Clients = nil
	next, diff := actionCycle(prev, s, nil, nil, true)
	if next.Actions[target] != "P1" || !next.ActionLastSeen[target].Equal(seen) || !slices.Equal(diff.ResolvedActionIDs, []string{other}) {
		t.Errorf("offline: actions=%v resolved=%v", next.Actions, diff.ResolvedActionIDs)
	}
}

// TestDNATExposure follows an all-port translation through classification,
// listener decisions and the persisted forward baseline.
func TestDNATExposure(t *testing.T) {
	cl := unifi.Client{ID: "archive", IP: "192.0.2.9", NetworkID: "lan"}
	r := unifi.NATRule{Type: "DNAT", PortForward: unifi.PortForward{
		ID: "one", Name: "WireGuard", Enabled: true, AllPorts: true, Proto: "all", DstPort: "1-65535", FwdIP: cl.IP, FwdPort: "1-65535",
	}}
	s := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true},
		Networks: []unifi.Network{{ID: "lan", Name: "LAN", ZoneName: "Internal"}}, Clients: []unifi.Client{cl}, NATRules: []unifi.NATRule{r}}
	for _, tc := range []struct {
		source   string
		unknown  bool
		severity checks.Severity
	}{
		{"any", false, checks.SeverityCritical}, {"203.0.113.8", false, checks.SeverityHigh}, {"unresolved", true, checks.SeverityCritical},
	} {
		s.NATRules[0].Src, s.NATRules[0].SourceUnknown = tc.source, tc.unknown
		rep := Evaluate(s, nil, config.NetworkConfig{})
		if len(rep.WANSurface) != 1 || rep.WANSurface[0].Class != "one-to-one-nat" || rep.WANSurface[0].Severity != tc.severity {
			t.Fatal(rep.WANSurface)
		}
		if !slices.ContainsFunc(rep.Findings, func(f checks.Finding) bool {
			return f.CheckID == "UB-UNIFI-PORTFWD" && f.Property == "portfwd:dnat:one" && f.EffectiveSeverity == tc.severity && strings.Contains(f.Title, "1:1 NAT") && strings.Contains(f.Evidence, "1:1 NAT")
		}) {
			t.Fatal(rep.Findings)
		}
		o := NewOracle(s, config.NetworkConfig{})
		for _, p := range []string{"tcp", "udp"} {
			want := "allow"
			if tc.unknown {
				want = "unknown"
			}
			if got := o.ListenerWAN(cl, cl.IP, p, 54321); got != want {
				t.Errorf("%s %s: %s", tc.source, p, got)
			}
		}
	}
	s.NATRules[0] = r
	st := BuildState(s, Report{}, config.NetworkConfig{})
	for _, edit := range []func(*unifi.PortForward){
		func(f *unifi.PortForward) { f.Src = "198.51.100.4" }, func(f *unifi.PortForward) { f.Interface = "wan2" },
		func(f *unifi.PortForward) { f.DestinationIP = "203.0.113.4" }, func(f *unifi.PortForward) { f.IPVersion = "both" },
	} {
		s.NATRules[0] = r
		edit(&s.NATRules[0].PortForward)
		if d := ComputeDiff(st, s, Report{}, config.NetworkConfig{}); len(d.NewPortForwards) != 1 || d.NewPortForwards[0].ID != "dnat:one" {
			t.Fatal(d)
		}
	}
	s.NATRules = nil
	s.PortForwards = []unifi.PortForward{r.PortForward}
	if d := ComputeDiff(st, s, Report{}, config.NetworkConfig{}); len(d.NewPortForwards) != 1 {
		t.Fatal("classic forward collided with custom NAT")
	}
}

// TestListenerWANScope distinguishes unknown custom NAT and dynamic leases from a verified deny.
func TestListenerWANScope(t *testing.T) {
	s := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{SettingsAvailable: true, GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true},
		Networks:         []unifi.Network{{ID: "off", Name: "Off", ZoneName: "Internal", UPnPLanEnabled: new(false)}, {ID: "on", Name: "On", ZoneName: "Internal", UPnPLanEnabled: new(true)}},
		SecuritySettings: &unifi.SiteSecuritySettings{UPnPSecureMode: true}}
	cl := unifi.Client{IP: "192.0.2.9"}
	state := func(net, want string) {
		t.Helper()
		cl.NetworkID = net
		o := NewOracle(s, config.NetworkConfig{})
		if got := o.ListenerWAN(cl, cl.IP, "tcp", 22); got != want {
			t.Fatalf("%s: %s, want %s", net, got, want)
		}
	}
	state("on", "unknown")
	s.PortForwards = []unifi.PortForward{{Enabled: true, Proto: "tcp", DstPort: "22", FwdIP: cl.IP}}
	state("on", "allow")
	s.PortForwards = nil
	s.SecuritySettings.UPnPEnabledKnown = true
	state("on", "deny")
	s.SecuritySettings.UPnPEnabled = true
	state("off", "deny")
	state("on", "unknown")
	state("missing", "unknown")
	s.SecuritySettings.UPnPSecureMode = false
	state("off", "unknown")
	state("on", "unknown")
	s.Networks[1].UPnPLanEnabled = new(false)
	state("off", "deny")
	state("on", "deny")
	if s.UPnPAppliesToNetwork(unifi.Network{}) {
		t.Fatal("all LANs disabled")
	}
	s.SecuritySettings.UPnPEnabled = false
	state("on", "deny")
	s.Visibility.NATRulesAvailable = false
	state("off", "unknown")
	s.Visibility.NATRulesAvailable = true
	s.NATRules = []unifi.NATRule{{Type: "DNAT", PortForward: unifi.PortForward{Enabled: true, TargetUnknown: true}}}
	state("off", "unknown")
	cl.IP = "192.0.2.10"
	state("off", "unknown")
	s.NATRules[0].FwdIP = "::ffff:192.0.2.9"
	state("off", "deny")
	cl.IP = "192.0.2.9"
	state("off", "unknown")
	s.NATRules[0].Exclude = true
	state("off", "deny")
	s.Visibility.SettingsAvailable = false
	s.DynamicMappings = []unifi.DynamicPortMapping{{Transport: "tcp", InternalIP: cl.IP, IntPort: 23, ExtPort: 23}}
	state("on", "unknown")
}

// TestPortForwardSourceIdentity keeps object membership changes out of new-forward alerts.
func TestPortForwardSourceIdentity(t *testing.T) {
	for _, tc := range []struct{ ref, before, after string }{
		{"group:office", "192.0.2.1,192.0.2.2", "unresolved"},
		{"net:office", "2001:db8:1::/64", "2001:db8:2::/64"},
	} {
		f := unifi.PortForward{Enabled: true, Interface: "WAN2", Src: tc.before, SrcRef: tc.ref}
		snap := &unifi.Snapshot{PortForwards: []unifi.PortForward{f}}
		before := BuildState(snap, Report{}, config.NetworkConfig{})
		f.Src, f.Interface = tc.after, "wan2"
		snap.PortForwards[0] = f
		if d := ComputeDiff(before, snap, Report{}, config.NetworkConfig{}); len(d.NewPortForwards) != 0 {
			t.Fatal(d.NewPortForwards)
		}
		snap.PortForwards[0].SrcRef += "-other"
		if d := ComputeDiff(before, snap, Report{}, config.NetworkConfig{}); len(d.NewPortForwards) != 1 {
			t.Fatal("configured source change missed")
		}
	}
}
