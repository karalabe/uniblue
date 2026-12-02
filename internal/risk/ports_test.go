// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package risk

import (
	"slices"
	"strings"
	"testing"

	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/unifi"
)

// TestIndoorPerimeterOverride checks both ends of an overridden feeder cable
// and the independently exposed jacks on the indoor switch.
func TestIndoorPerimeterOverride(t *testing.T) {
	const core, shed, ap = "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:03"
	snap := &unifi.Snapshot{
		Devices: []unifi.Device{
			{Name: "Core", MAC: core, Ports: []unifi.SwitchPort{{PortIdx: 1}, {PortIdx: 2}}},
			{Name: "Detached Shed Switch", MAC: shed, UplinkMAC: core, UplinkPort: 1, Ports: []unifi.SwitchPort{
				{PortIdx: 1, Enabled: true}, {PortIdx: 2, Enabled: true, Up: true},
				{PortIdx: 3, Enabled: true, Up: true}, {PortIdx: 4, Enabled: true, Up: true},
			}},
			{Name: "Garage AP", MAC: ap, UplinkMAC: core, UplinkPort: 2},
		},
		Clients: []unifi.Client{{Name: "Camera", SwitchMAC: shed, SwitchPort: 3}},
	}
	cfg := config.NetworkConfig{
		InternalDevices: []string{" detached SHED switch ", "0000.5e00.5303"},
		PhysicalPorts:   []config.PhysicalPortRule{{Device: shed, Port: 4, Zone: "external"}},
	}
	views, findings, notes := AnalyzeSwitchPorts(snap, cfg, nil, nil)
	if len(views) != 2 || views[0].MAC != core || views[1].ExternalDevice || views[1].ZoneSource != "config" {
		t.Fatalf("unexpected indoor device placement: %+v", views)
	}
	for _, p := range views[0].Ports {
		if p.Zone != "uplink" {
			t.Errorf("indoor feeder %d classified as %s", p.PortIdx, p.Zone)
		}
	}
	var exposed []int
	for _, f := range findings {
		if f.CheckID == "UB-UNIFI-PORT-EXT-UNUSED-OPEN" {
			t.Errorf("indoor socket reported as exposed: %+v", f)
		}
		if f.CheckID == "UB-UNIFI-PORT-EXT-UNRESTRICTED" {
			exposed = append(exposed, f.Port)
		}
	}
	if !slices.Equal(exposed, []int{3, 4}) || views[1].Ports[0].Zone != "internal" {
		t.Errorf("exposed ports = %v, shed ports = %+v", exposed, views[1].Ports)
	}
	for _, d := range snap.Devices[1:] {
		if !slices.ContainsFunc(notes, func(n PostureNote) bool {
			return n.Severity == checks.SeverityInfo && n.Title == "Physical location override: "+d.Name+" treated as indoor"
		}) {
			t.Errorf("missing indoor override note for %s", d.Name)
		}
	}
	cfg.ExternalDevices = []string{shed}
	snap.Devices = append(snap.Devices, unifi.Device{Name: "Garden AP", MAC: "00:00:5e:00:53:04", UplinkMAC: core, UplinkPort: 2})
	views, _, _ = AnalyzeSwitchPorts(snap, cfg, nil, nil)
	if !views[0].ExternalDevice || views[0].ZoneSource != "config" || views[1].Ports[1].Zone != "external_uplink" {
		t.Fatalf("explicit exterior placement or shared outdoor feeder lost: %+v", views)
	}
}

// TestAnalyzeSwitchPortsExternalDeviceAndFeederTracing verifies external switch
// sorting, LLDP feeder cable tracing, and exterior port security findings.
func TestAnalyzeSwitchPortsExternalDeviceAndFeederTracing(t *testing.T) {
	snap := &unifi.Snapshot{
		Site: "default",
		Devices: []unifi.Device{
			{
				Name:  "Core Switch",
				MAC:   "aa:aa:aa:aa:aa:01",
				IP:    "192.168.1.2",
				Model: "USW-24-PoE",
				Type:  "usw",
				Ports: []unifi.SwitchPort{
					{
						PortIdx:           1,
						Name:              "Port 1",
						Enabled:           true,
						Up:                true,
						Speed:             1000,
						IsUplink:          true,
						NativeNetworkName: "Default",
						Forward:           "all",
						TaggedVLANMgmt:    "auto",
					},
					{
						PortIdx:           5,
						Name:              "Port 5",
						Enabled:           true,
						Up:                true,
						Speed:             1000,
						NativeNetworkName: "Default",
						Forward:           "all",
						TaggedVLANMgmt:    "auto",
					},
					{
						PortIdx:           10,
						Name:              "Port 10",
						Enabled:           true,
						Up:                true,
						Speed:             1000,
						NativeNetworkName: "IoT",
						Forward:           "all",
						TaggedVLANMgmt:    "auto",
					},
					{
						PortIdx:           11,
						Name:              "Port 11",
						Enabled:           true,
						Up:                true,
						Speed:             1000,
						NativeNetworkName: "IoT",
						Forward:           "native",
						TaggedVLANMgmt:    "block_all",
					},
					{
						PortIdx:           12,
						Name:              "Port 12",
						Enabled:           true,
						Up:                false,
						NativeNetworkName: "Default",
						Forward:           "all",
						TaggedVLANMgmt:    "auto",
					},
				},
			},
			{
				Name:       "Outbuilding Switch",
				MAC:        "bb:bb:bb:bb:bb:02",
				IP:         "192.168.1.3",
				Model:      "USW-Flex-Mini",
				Type:       "usw",
				UplinkName: "Core Switch",
				UplinkMAC:  "aa:aa:aa:aa:aa:01",
				UplinkPort: 5,
				Ports: []unifi.SwitchPort{
					{
						PortIdx:           1,
						Name:              "Port 1",
						Enabled:           true,
						Up:                true,
						Speed:             1000,
						IsUplink:          true,
						NativeNetworkName: "Default",
						Forward:           "all",
						TaggedVLANMgmt:    "auto",
					},
					{
						PortIdx:           2,
						Name:              "Port 2",
						Enabled:           true,
						Up:                true,
						Speed:             100,
						NativeNetworkName: "Default",
						Forward:           "all",
						TaggedVLANMgmt:    "auto",
					},
					{
						PortIdx:             3,
						Name:                "Port 3",
						Enabled:             true,
						Up:                  true,
						Speed:               100,
						NativeNetworkName:   "IoT",
						Forward:             "native",
						TaggedVLANMgmt:      "block_all",
						PortSecurityEnabled: true,
						PortSecurityMACs:    []string{"cc:cc:cc:cc:cc:03"},
					},
					{
						PortIdx:           4,
						Name:              "Port 4",
						Enabled:           true,
						Up:                false,
						NativeNetworkName: "Default",
						Forward:           "all",
						TaggedVLANMgmt:    "auto",
					},
					{
						PortIdx: 5,
						Name:    "Port 5",
						Enabled: false,
						Up:      false,
					},
				},
			},
		},
		Clients: []unifi.Client{
			{
				Name:        "Unsecured Wallbox",
				MAC:         "cc:cc:cc:cc:cc:02",
				IP:          "192.168.1.50",
				IsWired:     true,
				SwitchMAC:   "bb:bb:bb:bb:bb:02",
				SwitchPort:  2,
				NetworkName: "Default",
			},
			{
				Name:        "Locked Charger",
				MAC:         "cc:cc:cc:cc:cc:03",
				IP:          "192.168.20.51",
				IsWired:     true,
				SwitchMAC:   "bb:bb:bb:bb:bb:02",
				SwitchPort:  3,
				NetworkName: "IoT",
			},
			{
				Name:        "IoT Bridge",
				MAC:         "cc:cc:cc:cc:cc:10",
				IP:          "192.168.20.10",
				IsWired:     true,
				SwitchMAC:   "aa:aa:aa:aa:aa:01",
				SwitchPort:  10,
				NetworkName: "IoT",
			},
			{
				Name:        "Locked IoT Hub",
				MAC:         "cc:cc:cc:cc:cc:11",
				IP:          "192.168.20.11",
				IsWired:     true,
				SwitchMAC:   "aa:aa:aa:aa:aa:01",
				SwitchPort:  11,
				NetworkName: "IoT",
			},
		},
	}

	netCfg := config.NetworkConfig{
		ExternalDevices: []string{"Outbuilding Switch"},
		PhysicalPorts: []config.PhysicalPortRule{
			{
				Device:      "Outbuilding Switch",
				Port:        3,
				Zone:        "external",
				Label:       "Locked EV Charger",
				AllowedMACs: []string{"cc:cc:cc:cc:cc:03"},
			},
		},
	}
	trusted := map[string]struct{}{"default": {}}
	isolated := map[string]struct{}{"iot": {}}

	views, findings, notes := AnalyzeSwitchPorts(snap, netCfg, trusted, isolated)
	if len(views) != 2 {
		t.Fatalf("expected 2 switch views, got %d", len(views))
	}

	// External switches should sort first.
	if !views[0].ExternalDevice || views[0].Name != "Outbuilding Switch" {
		t.Fatalf("expected Outbuilding Switch first as external device, got %+v", views[0])
	}
	if views[0].ZoneSource != "config" {
		t.Errorf("expected config zone source, got %q", views[0].ZoneSource)
	}

	// Verify Core Switch Port 5 was automatically traced as external_uplink.
	var corePort5, extPort3, extPort5 *SwitchPortView
	for i := range views {
		for j := range views[i].Ports {
			p := &views[i].Ports[j]
			if views[i].Name == "Core Switch" && p.PortIdx == 5 {
				corePort5 = p
			}
			if views[i].Name == "Outbuilding Switch" && p.PortIdx == 3 {
				extPort3 = p
			}
			if views[i].Name == "Outbuilding Switch" && p.PortIdx == 5 {
				extPort5 = p
			}
		}
	}
	if corePort5 == nil || corePort5.Zone != "external_uplink" || corePort5.Status != "critical" {
		t.Fatalf("expected Core Switch Port 5 to be critical external_uplink, got %+v", corePort5)
	}
	if extPort3 == nil || extPort3.Status != "ok" {
		t.Fatalf("expected properly locked external Port 3 to be ok, got %+v", extPort3)
	}
	if extPort5 == nil || extPort5.State != "disabled" || extPort5.Status != "ok" {
		t.Fatalf("expected disabled external Port 5 to be ok, got %+v", extPort5)
	}

	// Verify expected findings were emitted.
	seen := make(map[string]checks.Severity)
	for _, f := range findings {
		seen[f.CheckID] = f.EffectiveSeverity
		if f.CheckID == "UB-UNIFI-PORT-EXT-UPLINK" && (!strings.Contains(f.Remediation.Summary, "Unplugging the outdoor switch grants direct Ethernet access") ||
			strings.Contains(f.Remediation.Summary, "compromised outdoor switch")) {
			t.Errorf("unexpected unlocked feeder explanation: %s", f.Remediation.Summary)
		}
	}
	wantFindings := map[string]checks.Severity{
		"UB-UNIFI-PORT-EXT-UPLINK":       checks.SeverityCritical,
		"UB-UNIFI-PORT-EXT-UNRESTRICTED": checks.SeverityCritical,
		"UB-UNIFI-PORT-EXT-UNUSED-OPEN":  checks.SeverityHigh,
		"UB-UNIFI-PORT-VLAN-HOP":         checks.SeverityHigh,
	}
	for id, wantSev := range wantFindings {
		gotSev, ok := seen[id]
		if !ok {
			t.Errorf("missing expected finding %s", id)
		} else if gotSev != wantSev {
			t.Errorf("finding %s severity = %v, want %v", id, gotSev, wantSev)
		}
	}
	if len(notes) == 0 {
		t.Error("expected indoor unused port posture note on Core Switch Port 12")
	}
}

// TestAnalyzeSwitchPortsUnauthorizedMACAndAutoExternal verifies explicit
// allowed_macs enforcement and automatic outdoor switch inference by device name.
func TestAnalyzeSwitchPortsUnauthorizedMACAndAutoExternal(t *testing.T) {
	snap := &unifi.Snapshot{
		Site: "default",
		Devices: []unifi.Device{
			{
				Name:  "Garage Switch",
				MAC:   "dd:dd:dd:dd:dd:01",
				IP:    "192.168.1.9",
				Model: "USW-Flex",
				Type:  "usw",
				Ports: []unifi.SwitchPort{
					{
						PortIdx:             2,
						Name:                "Port 2",
						Enabled:             true,
						Up:                  true,
						Speed:               1000,
						NativeNetworkName:   "IoT",
						Forward:             "native",
						TaggedVLANMgmt:      "block_all",
						PortSecurityEnabled: true,
					},
				},
			},
		},
		Clients: []unifi.Client{
			{
				Name:        "Rogue Laptop",
				MAC:         "ee:ee:ee:ee:ee:99",
				IP:          "192.168.20.99",
				IsWired:     true,
				SwitchMAC:   "dd:dd:dd:dd:dd:01",
				SwitchPort:  2,
				NetworkName: "IoT",
			},
		},
	}

	netCfg := config.NetworkConfig{
		PhysicalPorts: []config.PhysicalPortRule{
			{
				Device:      "Garage Switch",
				Port:        2,
				Zone:        "external",
				AllowedMACs: []string{"11:22:33:44:55:66"},
			},
		},
	}

	views, findings, _ := AnalyzeSwitchPorts(snap, netCfg, map[string]struct{}{"default": {}}, map[string]struct{}{"iot": {}})
	if len(views) != 1 || !views[0].ExternalDevice || views[0].ZoneSource != "auto" {
		t.Fatalf("expected Garage Switch to auto-classify as external, got %+v", views)
	}
	foundUnauth := false
	for _, f := range findings {
		if f.CheckID == "UB-UNIFI-PORT-UNAUTHORIZED-MAC" && f.EffectiveSeverity == checks.SeverityCritical {
			foundUnauth = true
		}
	}
	if !foundUnauth {
		t.Fatalf("expected CRITICAL UB-UNIFI-PORT-UNAUTHORIZED-MAC finding, got %+v", findings)
	}
}

// TestUniFiDeviceLock checks that a trusted peer satisfies device restriction,
// while VLAN exposure and the switch's actual trust verdict remain independent.
func TestUniFiDeviceLock(t *testing.T) {
	const mac = "00:00:5e:00:53:ab"
	const mismatch = "UB-UNIFI-PORT-UNTRUSTED-DEVICE"
	const trunk = "UB-UNIFI-PORT-EXT-UPLINK"
	for _, tc := range []struct {
		name, zone, status string
		enabled, up        bool
		wantStatus         string
		findings           []string
	}{
		{"trusted camera", "external", "trusted", true, true, "ok", nil},
		{"no runtime status", "external", "", true, true, "ok", nil},
		{"untrusted camera", "external", "untrusted", true, true, "critical", []string{mismatch}},
		{"indoor mismatch", "internal", "mismatch", true, true, "critical", []string{mismatch}},
		{"inactive", "internal", "untrusted", true, false, "ok", nil},
		{"disabled", "external", "untrusted", false, true, "ok", nil},
		{"trusted outdoor trunk", "external_uplink", "trusted", true, true, "critical", []string{trunk}},
		{"untrusted outdoor trunk", "external_uplink", "untrusted", true, true, "critical", []string{trunk, mismatch}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := unifi.SwitchPort{PortIdx: 6, Enabled: tc.enabled, Up: tc.up, NativeNetworkName: "Cameras", TaggedVLANMgmt: "block_all", TrustedPortMAC: mac, TrustedPortStatus: tc.status}
			if tc.zone == "external_uplink" {
				p.NativeNetworkName, p.TaggedVLANMgmt, p.Forward = "Default", "", "all"
			}
			sw := unifi.Device{Name: "Switch", MAC: "00:00:5e:00:53:01", Ports: []unifi.SwitchPort{p}}
			cfg := config.NetworkConfig{PhysicalPorts: []config.PhysicalPortRule{{Device: sw.MAC, Port: 6, Zone: tc.zone}}}
			views, findings, _ := AnalyzeSwitchPorts(&unifi.Snapshot{Devices: []unifi.Device{sw}}, cfg, map[string]struct{}{"default": {}}, map[string]struct{}{"cameras": {}})
			pv := views[0].Ports[0]
			if pv.Status != tc.wantStatus || !pv.PortSecurity || pv.TrustedPortMAC != mac || pv.TrustedPortStatus != tc.status {
				t.Fatalf("unexpected port view: %+v", pv)
			}
			if views[0].AtRiskPorts != min(1, len(tc.findings)) {
				t.Errorf("at-risk port count = %d for %v", views[0].AtRiskPorts, tc.findings)
			}
			var ids []string
			for _, f := range findings {
				ids = append(ids, f.CheckID)
				if f.CheckID == trunk && (!strings.Contains(f.Remediation.Summary, "compromised outdoor switch") ||
					strings.Contains(f.Remediation.Summary, "Unplugging the outdoor switch")) {
					t.Errorf("unexpected locked feeder explanation: %s", f.Remediation.Summary)
				}
				if f.CheckID == mismatch && (f.EffectiveSeverity != checks.SeverityCritical || f.BaseSeverity != checks.SeverityCritical ||
					f.Category != "physical-port" || f.Port != 6 || f.Client.MAC != sw.MAC || !slices.Contains(pv.Issues, f.Evidence) ||
					!strings.Contains(f.Evidence, mac) || !strings.Contains(f.Evidence, tc.status)) {
					t.Errorf("unexpected mismatch finding: %+v", f)
				}
			}
			if !slices.Equal(ids, tc.findings) {
				t.Errorf("findings = %v, want %v", ids, tc.findings)
			}
		})
	}
}
