// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package risk

import (
	"slices"
	"strconv"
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
						IsLAGMember:       true,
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

// TestExteriorPortVLANMembership grades the same VLAN assignments on a locked outdoor jack and
// on an indoor feeder to an outdoor AP. Only a trusted VLAN the port provably carries earns a
// finding, and a network ID missing from the inventory marks VLAN coverage unknown.
func TestExteriorPortVLANMembership(t *testing.T) {
	const core = "00:00:5e:00:53:01"
	custom := func(in, out []string) unifi.SwitchPort {
		return unifi.SwitchPort{TaggedVLANMgmt: "custom", TaggedNetworkIDs: in, ExcludedNetworkIDs: out}
	}
	for _, tc := range []struct {
		name     string
		port     unifi.SwitchPort
		disabled bool
		status   string
		issues   []string
	}{
		{"trusted inclusion", custom([]string{"staff"}, nil), false, "critical", []string{`"Office"`}},
		{"trusted outside exclusions", custom(nil, []string{"guest"}), false, "critical", []string{`"Office"`}},
		{"isolated inclusion", custom([]string{"guest"}, nil), false, "ok", nil},
		{"all trusted excluded", custom(nil, []string{"staff", "mgmt"}), false, "ok", nil},
		{"exclusion overrides inclusion", custom([]string{"staff", "guest"}, []string{"staff"}), false, "ok", nil},
		{"empty inclusion", custom([]string{}, nil), false, "ok", nil},
		{"empty exclusion", custom(nil, []string{}), false, "critical", []string{`"Office"`}},
		{"missing native ID", unifi.SwitchPort{NativeNetworkID: "missing", NativeNetworkName: "Office"}, false, "warn", []string{"native", "unknown"}},
		{"missing voice ID", unifi.SwitchPort{VoiceNetworkID: "missing", VoiceNetworkName: "Office"}, false, "warn", []string{"voice", "unknown"}},
		{"missing included ID", custom([]string{"missing"}, nil), false, "warn", []string{"tagged", "unknown"}},
		{"missing excluded ID", custom(nil, []string{"missing", "mgmt"}), false, "warn", []string{"tagged", "unknown"}},
		{"trusted inclusion with unresolved exclusion", custom([]string{"staff"}, []string{"missing"}), false, "critical", []string{`"Office"`, "unknown"}},
		{"two trusted LANs with one unresolved exclusion", custom(nil, []string{"missing"}), false, "critical", []string{"at least one", "unknown"}},
		{"partly resolved inclusion", custom([]string{"missing", "staff"}, nil), false, "critical", []string{`"Office"`, "unknown"}},
		{"disabled", custom([]string{"missing", "staff"}, nil), true, "ok", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.port
			p.PortIdx, p.Enabled, p.Up, p.PortSecurityEnabled = 1, !tc.disabled, true, true
			if p.NativeNetworkID == "" {
				p.NativeNetworkID, p.NativeNetworkName = "cams", "Cameras"
			}
			if p.TaggedVLANMgmt == "" {
				p.TaggedVLANMgmt = "block_all"
			}
			snap := &unifi.Snapshot{
				Networks: []unifi.Network{{ID: "staff", Name: "Office", VLAN: "10"}, {ID: "mgmt", Name: "Management", VLAN: "11"}, {ID: "cams", Name: "Cameras"}, {ID: "guest", Name: "Guest"}},
				Devices: []unifi.Device{
					{Name: "Core", MAC: core, Ports: []unifi.SwitchPort{p}},
					{Name: "Garden AP", UplinkMAC: core, UplinkPort: 1},
					{Name: "Garage switch", MAC: "00:00:5e:00:53:02", Ports: []unifi.SwitchPort{p}},
				},
			}
			views, fs, _ := AnalyzeSwitchPorts(snap, config.NetworkConfig{}, map[string]struct{}{"10": {}, "11": {}}, map[string]struct{}{"cameras": {}, "guest": {}})
			wantID := map[string]string{"external": "UB-UNIFI-PORT-EXT-UNRESTRICTED", "external_uplink": "UB-UNIFI-PORT-EXT-UPLINK"}
			for _, sw := range views {
				v := sw.Ports[0]
				issues := strings.ToLower(strings.Join(v.Issues, "; "))
				if v.VLANCoverageUnknown != slices.Contains(tc.issues, "unknown") {
					t.Errorf("%s: VLAN coverage unknown=%t", v.Zone, v.VLANCoverageUnknown)
				}
				if v.Status != tc.status || (sw.AtRiskPorts == 1) != (tc.status != "ok") || (issues == "") != (tc.status == "ok") {
					t.Errorf("%s: status=%s at risk=%d issues=%q, want %s", v.Zone, v.Status, sw.AtRiskPorts, issues, tc.status)
				}
				for _, want := range tc.issues {
					if !strings.Contains(issues, strings.ToLower(want)) {
						t.Errorf("%s: issues %q missing %q", v.Zone, issues, want)
					}
				}
				if tc.status == "critical" && !slices.ContainsFunc(fs, func(f checks.Finding) bool {
					if slices.Contains(tc.issues, "at least one") && (strings.Contains(f.Evidence, `"Office"`) || strings.Contains(f.Evidence, `"Management"`)) {
						return false
					}
					return f.Client.MAC == sw.MAC && f.CheckID == wantID[v.Zone] && f.EffectiveSeverity == checks.SeverityCritical && strings.Contains(strings.ToLower(f.Evidence), strings.ToLower(tc.issues[0]))
				}) {
					t.Errorf("%s: missing critical finding with the confirmed VLAN exposure", v.Zone)
				}
			}
			if len(views) != 2 || tc.status == "critical" && len(fs) != 2 || tc.status != "critical" && len(fs) != 0 {
				t.Errorf("got %d switch views and %d findings", len(views), len(fs))
			}
		})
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

// TestPortAuthentication distinguishes configured authentication from enforcement
// and keeps an independent MAC restriction effective when the site disables 802.1X.
func TestPortAuthentication(t *testing.T) {
	on := &unifi.SiteSecuritySettings{Dot1XEnabled: new(true)}
	off := &unifi.SiteSecuritySettings{Dot1XEnabled: new(false)}
	unknown := &unifi.SiteSecuritySettings{}
	for _, tc := range []struct {
		mode                  string
		site                  *unifi.SiteSecuritySettings
		manual                bool
		bound                 string
		locked, unknown, weak bool
	}{
		{"auto", on, false, "", true, false, false}, {"mac_based", on, false, "", true, false, false},
		{"auto", nil, false, "", false, true, false}, {"mac_based", unknown, false, "", false, true, false},
		{"auto", unknown, true, "", true, false, false}, {"auto", nil, false, "00:00:5e:00:53:02", true, false, false},
		{"auto", off, false, "", false, false, false}, {"mac_based", off, true, "", true, false, false},
		{"multi_host", on, false, "", false, false, true}, {"multi_host", off, false, "", false, false, false},
		{"force_authorized", on, false, "", false, false, false}, {"force_unauthorized", on, false, "", false, false, false}, {"", on, false, "", false, false, false},
	} {
		p := unifi.SwitchPort{PortIdx: 1, Enabled: true, Up: true, Forward: "native", Dot1XCtrl: tc.mode, Dot1XStatus: "authorized", PortSecurityEnabled: tc.manual, TrustedPortMAC: tc.bound}
		if p.DeviceLocked() != (tc.manual || tc.bound != "") {
			t.Errorf("%s: wrong standalone device lock", tc.mode)
		}
		s := &unifi.Snapshot{Devices: []unifi.Device{{Name: "Garden", Ports: []unifi.SwitchPort{p}}}, SecuritySettings: tc.site}
		views, _, _ := AnalyzeSwitchPorts(s, config.NetworkConfig{}, nil, nil)
		v := views[0].Ports[0]
		if v.PortSecurity != tc.locked || v.PortSecurityUnknown != tc.unknown || v.Dot1XSiteDisabled != (tc.site == off) ||
			v.Dot1XCtrl != tc.mode || v.Dot1XStatus != "authorized" ||
			slices.Contains(v.Issues, "Device lock disabled") != (!tc.locked && !tc.unknown) ||
			strings.Contains(strings.Join(v.Issues, " "), "verify port authentication") != tc.unknown ||
			slices.Contains(v.Issues, "802.1X multi-host mode allows unauthenticated peers behind one authenticated device") != tc.weak {
			t.Errorf("%s site=%+v: %+v", tc.mode, tc.site, v)
		}
	}
}

// TestDisabledPortAuthenticationDuringOutage keeps the outdoor port finding
// visible while the last known site setting disables 802.1X.
func TestDisabledPortAuthenticationDuringOutage(t *testing.T) {
	port := unifi.SwitchPort{PortIdx: 1, Enabled: true, Up: true, Forward: "native", Dot1XCtrl: "auto"}
	snap := &unifi.Snapshot{
		Devices:          []unifi.Device{{Name: "Switch", Ports: []unifi.SwitchPort{port}}},
		SecuritySettings: &unifi.SiteSecuritySettings{Dot1XEnabled: new(false)},
		Visibility:       &unifi.SiteVisibility{},
	}
	cfg := config.NetworkConfig{PhysicalPorts: []config.PhysicalPortRule{{Device: "Switch", Port: 1, Zone: "external"}}}
	for _, available := range []bool{true, false, true} {
		snap.Visibility.SettingsAvailable = available
		views, findings, _ := AnalyzeSwitchPorts(snap, cfg, nil, nil)
		if len(findings) != 1 || findings[0].CheckID != "UB-UNIFI-PORT-EXT-UNRESTRICTED" || !strings.Contains(findings[0].Evidence, "Device lock disabled") {
			t.Errorf("settings available=%t: expected unrestricted port finding with disabled lock evidence, got %+v", available, findings)
		}
		v := views[0].Ports[0]
		if v.PortSecurity || v.PortSecurityUnknown || !v.Dot1XSiteDisabled {
			t.Errorf("settings available=%t: locked=%t unknown=%t site disabled=%t", available, v.PortSecurity, v.PortSecurityUnknown, v.Dot1XSiteDisabled)
		}
	}
}

// TestSwitchPortRoles checks role-specific findings and the absence of access
// port noise on aggregate members, monitor ports and administratively disabled jacks.
func TestSwitchPortRoles(t *testing.T) {
	trusted, isolated := map[string]struct{}{"office": {}}, map[string]struct{}{"20": {}}
	const sw = "00:00:5e:00:53:01"
	for _, tc := range []struct {
		name, zone string
		p          unifi.SwitchPort
		wantID     string
		severity   checks.Severity
		issue      string
		wantNote   bool
	}{
		{"external voice", "external", unifi.SwitchPort{Enabled: true, Up: true, VoiceNetworkID: "v"}, "UB-UNIFI-PORT-VOICE-VLAN", checks.SeverityCritical, `Voice VLAN "Office" carries a Trusted/Internal tagged VLAN`, false},
		{"custom voice", "external", unifi.SwitchPort{Enabled: true, Up: true, Forward: "custom", TaggedNetworkIDs: []string{"n"}, VoiceNetworkID: "v"}, "UB-UNIFI-PORT-VOICE-VLAN", checks.SeverityCritical, `Voice VLAN "Office"`, false},
		{"isolated voice", "internal", unifi.SwitchPort{Enabled: true, Up: true, VoiceNetworkName: "Office"}, "UB-UNIFI-PORT-VOICE-VLAN", checks.SeverityHigh, `Voice VLAN "Office" carries a Trusted/Internal tagged VLAN`, false},
		{"isolated voice network", "external", unifi.SwitchPort{Enabled: true, Up: true, VoiceNetworkName: "Phones"}, "", 0, "", false},
		{"external mirror", "external", unifi.SwitchPort{Enabled: true, Up: true, OpMode: "mirror", MirrorPortIdx: 17}, "UB-UNIFI-PORT-MIRROR", checks.SeverityHigh, "traffic from port #17", false},
		{"indoor mirror", "internal", unifi.SwitchPort{Enabled: true, OpMode: "mirror"}, "UB-UNIFI-PORT-MIRROR", checks.SeverityMedium, "passively copies", false},
		{"disabled mirror", "external", unifi.SwitchPort{OpMode: "mirror", STPPortMode: new(false)}, "", 0, "", false},
		{"down secondary", "internal", unifi.SwitchPort{Enabled: true, IsLAGMember: true, AggregatedBy: 8}, "", 0, "", false},
		{"active secondary", "external", unifi.SwitchPort{Enabled: true, Up: true, Forward: "all", IsLAGMember: true}, "", 0, "", false},
		{"indoor secondary with peer", "internal", unifi.SwitchPort{Enabled: true, Up: true, Forward: "all", IsLAGMember: true}, "", 0, "", false},
		{"secondary with voice and STP", "external", unifi.SwitchPort{Enabled: true, Up: true, IsLAGMember: true, VoiceNetworkID: "v", STPPortMode: new(false)}, "", 0, "", false},
		{"secondary trunk STP", "internal", unifi.SwitchPort{Enabled: true, Up: true, IsLAGMember: true, Forward: "all", STPPortMode: new(false)}, "", 0, "", false},
		{"WAN trunk STP", "wan", unifi.SwitchPort{Enabled: true, Up: true, Forward: "all", STPPortMode: new(false)}, "", 0, "", false},
		{"external STP", "external", unifi.SwitchPort{Enabled: true, Up: true, STPPortMode: new(false)}, "UB-UNIFI-PORT-STP-DISABLED", checks.SeverityMedium, "Spanning Tree (STP) disabled on port (L2 loop risk)", false},
		{"active uplink STP", "uplink", unifi.SwitchPort{Enabled: true, Up: true, STPPortMode: new(false)}, "", 0, "Spanning Tree (STP) disabled", true},
		{"custom trunk STP", "internal", unifi.SwitchPort{Enabled: true, Up: true, Forward: "custom", TaggedNetworkIDs: []string{"v"}, STPPortMode: new(false)}, "", 0, "Spanning Tree (STP) disabled", true},
		{"ordinary access STP", "internal", unifi.SwitchPort{Enabled: true, Up: true, STPPortMode: new(false)}, "", 0, "", false},
		{"STP enabled", "external", unifi.SwitchPort{Enabled: true, Up: true, STPPortMode: new(true)}, "", 0, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.p
			p.PortIdx, p.NativeNetworkName, p.PortSecurityEnabled = 2, "Phones", true
			if p.Forward == "" {
				p.Forward = "native"
			}
			s := &unifi.Snapshot{Networks: []unifi.Network{{ID: "v", Name: "Office"}, {ID: "n", Name: "Phones", VLAN: "20"}}, Devices: []unifi.Device{{MAC: sw, Name: "Switch", Ports: []unifi.SwitchPort{p}}},
				Clients: []unifi.Client{{MAC: "00:00:5e:00:53:02", SwitchPort: 2, SwitchMAC: sw}}}
			cfg := config.NetworkConfig{PhysicalPorts: []config.PhysicalPortRule{{Device: sw, Port: 2, Zone: tc.zone}}}
			views, fs, ns := AnalyzeSwitchPorts(s, cfg, trusted, isolated)
			v := views[0].Ports[0]
			if tc.wantID == "" && len(fs) != 0 || tc.wantID != "" && (len(fs) != 1 || fs[0].CheckID != tc.wantID || fs[0].EffectiveSeverity != tc.severity || !strings.Contains(fs[0].Evidence, tc.issue)) {
				t.Errorf("findings: %+v", fs)
			}
			if tc.wantNote && (len(ns) != 1 || ns[0].Severity != checks.SeverityLow) || !tc.wantNote && len(ns) != 0 {
				t.Errorf("notes: %+v", ns)
			}
			if tc.issue != "" && !strings.Contains(strings.Join(v.Issues, " "), tc.issue) || tc.issue == "" && len(v.Issues) > 0 ||
				(views[0].AtRiskPorts == 1) != (tc.issue != "") || (v.Status == "ok") != (tc.issue == "") ||
				v.AggregatedBy != p.AggregatedBy || v.MirrorPortIdx != p.MirrorPortIdx || p.IsLAGMember && v.OpMode != "aggregate" {
				t.Errorf("view: %+v", v)
			}
		})
	}
}

// TestObservedPortRestriction checks only confirmed single-client mismatches.
// Omitted allowlists and a switch's own trusted verdict are valid inputs.
func TestObservedPortRestriction(t *testing.T) {
	const sw, client, other = "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:03"
	for _, tc := range []struct {
		allowed       []string
		bound, status string
		want          bool
	}{
		{[]string{other}, "", "", true}, {[]string{other, "00-00-5E-00-53-02"}, "", "", false},
		{nil, "", "", false}, {[]string{}, "", "", false}, {nil, other, "", true}, {nil, client, "", false}, {nil, other, "trusted", false},
	} {
		p := unifi.SwitchPort{PortIdx: 1, Enabled: true, Up: true, Forward: "native", PortSecurityEnabled: true, PortSecurityMACs: tc.allowed, TrustedPortMAC: tc.bound, TrustedPortStatus: tc.status}
		s := &unifi.Snapshot{Devices: []unifi.Device{{Name: "Garden", MAC: sw, Ports: []unifi.SwitchPort{p}}}, Clients: []unifi.Client{{MAC: client, SwitchMAC: sw, SwitchPort: 1}}}
		views, fs, _ := AnalyzeSwitchPorts(s, config.NetworkConfig{}, nil, nil)
		if (len(fs) == 1) != tc.want || tc.want && (fs[0].CheckID != "UB-UNIFI-PORT-MAC-MISMATCH" || !strings.Contains(fs[0].Evidence, client)) || (views[0].AtRiskPorts == 1) != tc.want {
			t.Errorf("%+v: findings %+v", tc, fs)
		}
	}
}

// TestOutdoorAuthenticationFallback checks which fallback assignments permit
// 802.1X lock credit and keeps an independent MAC restriction effective.
func TestOutdoorAuthenticationFallback(t *testing.T) {
	for _, tc := range []struct {
		id                       string
		macLock, locked, exposed bool
	}{
		{"", false, true, false}, {"guest", false, true, false},
		{"office", false, false, true}, {"other", false, false, true},
		{"unresolved", false, false, true}, {"office", true, true, true},
	} {
		s := &unifi.Snapshot{
			SecuritySettings: &unifi.SiteSecuritySettings{Dot1XEnabled: new(true), Dot1XFallbackNetworkID: tc.id},
			Networks:         []unifi.Network{{ID: "office", Name: "Office"}, {ID: "guest", Name: "Guest", VLAN: "20"}, {ID: "other", Name: "Lab"}},
			Devices: []unifi.Device{{Name: "Garden", Ports: []unifi.SwitchPort{{PortIdx: 1, Up: true, Enabled: true,
				Forward: "native", NativeNetworkName: "Guest", Dot1XCtrl: "auto", PortSecurityEnabled: tc.macLock}}}},
		}
		views, findings, _ := AnalyzeSwitchPorts(s, config.NetworkConfig{}, map[string]struct{}{"office": {}}, map[string]struct{}{"20": {}})
		v := views[0].Ports[0]
		if v.PortSecurity != tc.locked || v.PortSecurityUnknown || (len(findings) > 0) != tc.exposed {
			t.Fatalf("%+v: %+v, %+v", tc, v, findings)
		}
		if tc.exposed && (findings[0].CheckID != "UB-UNIFI-PORT-EXT-UNRESTRICTED" ||
			!strings.Contains(findings[0].Evidence, "fallback VLAN "+strconv.Quote(v.Dot1XFallbackVLAN)) ||
			!strings.Contains(findings[0].Remediation.Summary, "isolated fallback VLAN") || slices.Contains(v.Issues, "Device lock disabled")) {
			t.Fatalf("%+v: %+v", tc, findings)
		}
	}
}
