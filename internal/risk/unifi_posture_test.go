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
	"time"

	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/unifi"
)

// TestAnalyzeUniFiPostureAndPhysicalTamper verifies Wi-Fi encryption/isolation,
// Evil-Twin vs. owned virtual BSSID filtering, unauthorized wired AP correlation,
// gateway security controls, and shared-VLAN BMC detection.
func TestAnalyzeUniFiPostureAndPhysicalTamper(t *testing.T) {
	snap := &unifi.Snapshot{
		Site: "default",
		Devices: []unifi.Device{
			{
				Name:  "Gateway",
				MAC:   "aa:bb:cc:11:22:01",
				IP:    "192.168.1.1",
				Model: "UDMPRO",
				Type:  "udm",
			},
			{
				Name:  "Core Switch",
				MAC:   "aa:bb:cc:11:22:02",
				IP:    "192.168.1.2",
				Model: "USW-24-PoE",
				Type:  "usw",
				Ports: []unifi.SwitchPort{
					{
						PortIdx:             1,
						Name:                "Driveway Camera",
						Enabled:             true,
						Up:                  true,
						Speed:               1000,
						NativeNetworkName:   "IoT",
						Forward:             "native",
						TaggedVLANMgmt:      "block_all",
						PortSecurityEnabled: true,
						MACTableCount:       3, // inline rogue hub / tap!
					},
					{
						PortIdx:           2,
						Name:              "Office Wall",
						Enabled:           true,
						Up:                true,
						Speed:             1000,
						NativeNetworkName: "Default",
						Forward:           "native",
						TaggedVLANMgmt:    "block_all",
						STPState:          "discarding",
						STPStateChanges:   4,
					},
				},
			},
		},
		Clients: []unifi.Client{
			{
				Name:        "Mystery Wired Box",
				MAC:         "de:ad:be:ef:01:10",
				IP:          "192.168.1.88",
				IsWired:     true,
				NetworkName: "Default",
			},
			{
				Name:        "Compute Server Management Console",
				MAC:         "aa:bb:cc:dd:ee:99",
				IP:          "192.168.2.5",
				IsWired:     true,
				NetworkName: "Servers",
			},
		},
		WLANs: []unifi.WLANConfig{
			{
				Name:        "HomeWiFi",
				Enabled:     true,
				Security:    "wpapsk",
				WPAMode:     "wpa2",
				WPA3Support: false,
				PMFMode:     "disabled",
				NetworkName: "Default",
			},
			{
				Name:        "GuestWiFi",
				Enabled:     true,
				Security:    "open",
				IsGuest:     true,
				L2Isolation: false,
				NetworkName: "Default",
			},
		},
		RogueAPs: []unifi.RogueAP{
			// Near-cloned BSSID broadcasting our SSID with is_rogue=false must still alert as Evil-Twin.
			{
				BSSID:   "ae:bb:cc:11:22:05",
				ESSID:   "HomeWiFi",
				Channel: 36,
				RSSI:    -45,
			},
			// Neighboring AP broadcasting a different SSID must not alert.
			{
				BSSID:   "cc:dd:ee:00:11:22",
				ESSID:   "NeighborWiFi",
				OUI:     "Netgear",
				Channel: 1,
				RSSI:    -78,
			},
			// True Evil-Twin broadcasting our SSID must alert Critical.
			{
				BSSID:    "66:77:88:99:aa:bb",
				ESSID:    "HomeWiFi",
				OUI:      "Espressif",
				Channel:  6,
				RSSI:     -52,
				Security: "wpapsk",
			},
			// Foreign BSSID sharing a MAC stem with wired client de:ad:be:ef:01:10 must alert High.
			{
				BSSID:   "de:ad:be:ef:01:12",
				ESSID:   "HiddenRouter",
				Channel: 11,
				RSSI:    -40,
			},
		},
		SecuritySettings: &unifi.SiteSecuritySettings{
			SSHEnabled:           true,
			SSHPasswordAuth:      true,
			SSHPasswordAuthKnown: true,
			SSHKeyCount:          0,
			UPnPEnabled:          true,
			IPSMode:              "disabled",
			HoneypotEnabled:      false,
			DoHState:             "off",
			TeleportEnabled:      true,
		},
		RecentLogs: []unifi.ControllerLogEvent{
			{Category: "ADMIN"},
			{Category: "SECURITY", SubCategory: "FIREWALL"},
			{Category: "SECURITY", Event: "THREAT_BLOCKED"},
			{Category: "SECURITY", Event: "OTHER"},
			{
				ID:        "hp-1",
				Timestamp: time.Now().UTC(),
				Category:  "SECURITY",
				Event:     "HONEYPOT_TRIGGERED",
				Severity:  "critical",
				Message:   "Honeypot hit from 192.168.1.99",
			},
		},
	}

	trusted := map[string]struct{}{"default": {}}
	isolated := map[string]struct{}{"iot": {}}

	_, portFindings, _ := AnalyzeSwitchPorts(snap, config.NetworkConfig{}, trusted, isolated)
	summary, postureFindings, notes := AnalyzeUniFiPosture(snap, trusted, isolated)
	for _, title := range []string{"Teleport VPN", "IDS/IPS blocked", "admin console access"} {
		if !slices.ContainsFunc(notes, func(n PostureNote) bool {
			return strings.Contains(n.Title, title) && strings.Contains(n.Detail, "Activity feed") && !strings.Contains(n.Detail, "`")
		}) {
			t.Errorf("missing Activity feed guidance for %s", title)
		}
	}
	if !slices.ContainsFunc(notes, func(n PostureNote) bool {
		return n.Title == "Gateway IDS/IPS blocked 1 intrusion attempt(s) in the last 24h"
	}) {
		t.Errorf("expected exactly one intrusion in posture notes: %v", notes)
	}

	if summary == nil || summary.EvilTwinCount != 2 {
		t.Fatalf("expected EvilTwinCount=2 (foreign + near-cloned BSSID), got %+v", summary)
	}

	all := append(portFindings, postureFindings...)
	got := make(map[string]checks.Severity, len(all))
	for _, f := range all {
		got[f.CheckID] = f.EffectiveSeverity
	}

	want := map[string]checks.Severity{
		"UB-UNIFI-PORT-EXT-MULTI-MAC":   checks.SeverityCritical,
		"UB-UNIFI-PORT-STP-BLOCKED":     checks.SeverityHigh,
		"UB-UNIFI-WIFI-OPEN":            checks.SeverityHigh,
		"UB-UNIFI-WIFI-IOT-ON-TRUSTED":  checks.SeverityHigh,
		"UB-UNIFI-WIFI-NO-L2-ISOLATION": checks.SeverityMedium,
		"UB-UNIFI-WIFI-EVIL-TWIN":       checks.SeverityCritical,
		"UB-UNIFI-WIFI-ROGUE-WIRED-AP":  checks.SeverityHigh,
		"UB-UNIFI-SSH-PASSWORD":         checks.SeverityHigh,
		"UB-UNIFI-UPNP-ENABLED":         checks.SeverityHigh,
		"UB-UNIFI-HONEYPOT-HIT":         checks.SeverityCritical,
		"UB-UNIFI-BMC-SHARED-VLAN":      checks.SeverityHigh,
	}
	for id, wantSev := range want {
		sev, ok := got[id]
		if !ok {
			t.Errorf("missing expected finding %s", id)
		} else if sev != wantSev {
			t.Errorf("finding %s severity = %v, want %v", id, sev, wantSev)
		}
	}
	if len(notes) < 3 {
		t.Errorf("expected posture notes for WPA2-only, IPS disabled, Honeypot disabled, DoH off; got %d", len(notes))
	}
}

// TestDeviceSSHAuthMode distinguishes missing telemetry from an explicit key-only setting.
func TestDeviceSSHAuthMode(t *testing.T) {
	for _, tc := range []struct {
		known bool
		want  string
	}{{false, "auth mode unknown"}, {true, "key-only"}} {
		snap := &unifi.Snapshot{SecuritySettings: &unifi.SiteSecuritySettings{SSHEnabled: true, SSHPasswordAuthKnown: tc.known, SSHKeyCount: 1}}
		_, _, notes := AnalyzeUniFiPosture(snap, nil, nil)
		if !slices.ContainsFunc(notes, func(n PostureNote) bool {
			return strings.Contains(n.Title, "Device SSH is enabled ("+tc.want+",")
		}) {
			t.Errorf("password setting known = %t: %v", tc.known, notes)
		}
	}
}

// TestEvilTwinClonedAndNearClonedBSSIDsDetected verifies that exact clones,
// locally-administered octet-0 flips, and last-octet near-clones carrying a
// Ubiquiti OUI with is_rogue=false are never silently suppressed as owned radios.
func TestEvilTwinClonedAndNearClonedBSSIDsDetected(t *testing.T) {
	snap := &unifi.Snapshot{
		Site: "default",
		Devices: []unifi.Device{
			{Name: "Hallway AP", MAC: "24:5a:4c:11:22:33", IP: "192.168.1.5", Model: "U6-Pro", Type: "uap"},
		},
		WLANs: []unifi.WLANConfig{
			{ID: "w1", Name: "HomeWiFi", Enabled: true, Security: "wpapsk", WPAMode: "wpa2", WPA3Support: true, PMFMode: "optional", NetworkName: "Default"},
		},
		RogueAPs: []unifi.RogueAP{
			// Exact BSSID clone with Ubiquiti OUI and is_rogue=false.
			{BSSID: "24:5a:4c:11:22:33", ESSID: "HomeWiFi", OUI: "Ubiquiti", Channel: 6, RSSI: -48, IsRogue: false},
			// Locally-administered octet-0 flip clone (24 -> 26).
			{BSSID: "26:5a:4c:11:22:33", ESSID: "HomeWiFi", OUI: "Ubiquiti", Channel: 11, RSSI: -50, IsRogue: false},
			// Last-octet near-clone (33 -> 34).
			{BSSID: "24:5a:4c:11:22:34", ESSID: "HomeWiFi", OUI: "Ubiquiti", Channel: 36, RSSI: -52, IsRogue: false},
			// Unrelated neighbor SSID must not trigger an evil-twin alert.
			{BSSID: "24:5a:4c:11:22:35", ESSID: "OtherNet", OUI: "Ubiquiti", Channel: 1, RSSI: -75, IsRogue: false},
		},
	}

	summary, findings, _ := AnalyzeUniFiPosture(snap, map[string]struct{}{"default": {}}, nil)
	if summary == nil || summary.EvilTwinCount != 3 {
		t.Fatalf("expected EvilTwinCount=3 for exact, LAA, and last-octet clones, got %+v", summary)
	}
	flagged := make(map[string]bool)
	for _, f := range findings {
		if f.CheckID == "UB-UNIFI-WIFI-EVIL-TWIN" {
			flagged[f.Client.MAC] = true
		}
	}
	for _, want := range []string{"24:5a:4c:11:22:33", "26:5a:4c:11:22:33", "24:5a:4c:11:22:34"} {
		if !flagged[want] {
			t.Fatalf("expected cloned BSSID %s to raise UB-UNIFI-WIFI-EVIL-TWIN, got %+v", want, flagged)
		}
	}

	// Verify explicit known VAP BSSID matching only suppresses non-rogue exact matches.
	knownVAPs := []string{"26:5a:4c:11:22:33"}
	if !isOwnedUniFiRadio(unifi.RogueAP{BSSID: "26:5a:4c:11:22:33", IsRogue: false}, knownVAPs) {
		t.Fatal("expected exact match in authoritative known VAP BSSID list to be recognized as owned")
	}
	if isOwnedUniFiRadio(unifi.RogueAP{BSSID: "26:5a:4c:11:22:33", IsRogue: true}, knownVAPs) {
		t.Fatal("expected is_rogue=true never to be suppressed even if BSSID matches known VAP")
	}
	if isOwnedUniFiRadio(unifi.RogueAP{BSSID: "24:5a:4c:11:22:34", IsRogue: false}, knownVAPs) {
		t.Fatal("expected near-clone not in authoritative known VAP list never to be suppressed")
	}
}

// TestGlobalSwitchPortPosture separates explicit disables from omitted switch settings.
func TestGlobalSwitchPortPosture(t *testing.T) {
	for _, tc := range []struct {
		settings            unifi.SiteSecuritySettings
		fallback, stp, dhcp bool
	}{
		{unifi.SiteSecuritySettings{Dot1XEnabled: new(true), Dot1XFallbackNetworkID: "v", STPVersion: "DISABLED", DHCPSnooping: new(false)}, true, true, true},
		{unifi.SiteSecuritySettings{Dot1XFallbackNetworkID: "v", STPVersion: "rstp", DHCPSnooping: new(true)}, false, false, false},
		{unifi.SiteSecuritySettings{Dot1XEnabled: new(true), Dot1XFallbackNetworkID: "guest", STPVersion: "stp"}, false, false, false},
		{unifi.SiteSecuritySettings{Dot1XEnabled: new(true)}, false, false, false},
	} {
		s := &unifi.Snapshot{Networks: []unifi.Network{{ID: "v", Name: "Office"}}, SecuritySettings: &tc.settings}
		_, fs, ns := AnalyzeUniFiPosture(s, map[string]struct{}{"office": {}}, nil)
		if slices.ContainsFunc(fs, func(f checks.Finding) bool {
			return f.CheckID == "UB-UNIFI-SWITCH-DOT1X-FALLBACK" && f.EffectiveSeverity == checks.SeverityHigh && strings.Contains(f.Evidence, "Office")
		}) != tc.fallback ||
			slices.ContainsFunc(fs, func(f checks.Finding) bool {
				return f.CheckID == "UB-UNIFI-SWITCH-STP-DISABLED" && f.EffectiveSeverity == checks.SeverityMedium
			}) != tc.stp ||
			slices.ContainsFunc(ns, func(n PostureNote) bool {
				return n.Title == "Global switch DHCP Snooping is disabled" && n.Severity == checks.SeverityInfo
			}) != tc.dhcp {
			t.Errorf("settings %+v: findings %+v, notes %+v", tc.settings, fs, ns)
		}
	}
}

// TestWiFiEncryptionPosture checks findings and notes on primary and PPSK
// networks, including owner-defined tiers identified by VLAN tag.
func TestWiFiEncryptionPosture(t *testing.T) {
	for _, tc := range []struct {
		name, security, mode, cipher              string
		ppsk, modern, transition, disabled, guest bool
		evidence, network                         string
		finding, note                             string
		severity                                  checks.Severity
	}{
		{name: "open", security: "open", finding: "UB-UNIFI-WIFI-OPEN", severity: checks.SeverityCritical},
		{name: "WEP", security: "wep", finding: "UB-UNIFI-WIFI-OPEN", severity: checks.SeverityCritical},
		{name: "trusted OWE", security: "owe", ppsk: true, finding: "UB-UNIFI-WIFI-OPEN", evidence: "without credentials", network: "Office", severity: checks.SeverityHigh},
		{name: "isolated OWE", security: "owe", finding: "UB-UNIFI-WIFI-OPEN", evidence: "without credentials", network: "Sensors", severity: checks.SeverityMedium},
		{name: "guest OWE", security: "owe", guest: true},
		{name: "OWE fallback", security: "owe_transition", ppsk: true, finding: "UB-UNIFI-WIFI-OPEN", evidence: "unencrypted open fallback", network: "Office", severity: checks.SeverityCritical},
		{name: "guest OWE fallback", guest: true, security: "owe_transition", finding: "UB-UNIFI-WIFI-OPEN", evidence: "unencrypted open fallback", network: "Sensors", severity: checks.SeverityHigh},
		{name: "unknown mode", security: "undocumented", note: "encryption mode could not be determined", severity: checks.SeverityInfo},
		{name: "trusted WPA1", security: "wpapsk", mode: "wpa1", ppsk: true, finding: "UB-UNIFI-WIFI-WEAK-CIPHER", severity: checks.SeverityHigh},
		{name: "isolated TKIP", security: "wpapsk", mode: "wpa2", cipher: "tkip", finding: "UB-UNIFI-WIFI-WEAK-CIPHER", severity: checks.SeverityMedium},
		{name: "auto cipher", security: "wpaeap", cipher: "auto", finding: "UB-UNIFI-WIFI-WEAK-CIPHER", severity: checks.SeverityMedium},
		{name: "disabled", security: "open", disabled: true},
		{name: "WPA2 personal", security: "wpapsk", note: "WPA2-only"},
		{name: "WPA2 enterprise", security: "wpaeap", note: "WPA2-only"},
		{name: "WPA3 only", security: "wpapsk", modern: true},
		{name: "WPA3 transition", security: "wpaeap", modern: true, transition: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := unifi.WLANConfig{ID: "w", Name: "Shared", NetworkID: "iot", PPSKEnabled: tc.ppsk, PPSKNetworkIDs: []string{"office"},
				Enabled: !tc.disabled, IsGuest: tc.guest, L2Isolation: true, Security: tc.security, WPAMode: tc.mode, WPAEnc: tc.cipher, WPA3Support: tc.modern, WPA3Transition: tc.transition}
			s := &unifi.Snapshot{WLANs: []unifi.WLANConfig{w}, Networks: []unifi.Network{{ID: "iot", Name: "Sensors", VLAN: "20"}, {ID: "office", Name: "Office", VLAN: "10"}}}
			_, fs, notes := AnalyzeUniFiPosture(s, map[string]struct{}{"10": {}}, map[string]struct{}{"20": {}})
			if tc.finding == "" {
				if len(fs) != 0 {
					t.Fatalf("unexpected findings: %+v", fs)
				}
			} else if len(fs) != 1 || fs[0].CheckID != tc.finding || fs[0].BaseSeverity != tc.severity || fs[0].Property != "wlan:w" || fs[0].EffectiveSeverity != tc.severity || !strings.Contains(fs[0].Evidence, tc.evidence) || tc.network != "" && fs[0].Client.NetworkName != tc.network {
				t.Fatalf("wrong wireless findings: %+v", fs)
			}
			found := false
			for _, note := range notes {
				if !strings.Contains(note.Title, w.Name) {
					continue
				}
				if tc.note != "" && strings.Contains(note.Title, tc.note) && note.Severity == tc.severity {
					found = true
					continue
				}
				if tc.finding == "" {
					t.Errorf("unexpected WLAN note: %+v", note)
				}
			}
			if tc.note != "" && !found {
				t.Errorf("missing %q note: %+v", tc.note, notes)
			}
		})
	}
}

// TestPPSKPlacement distinguishes guest policy from an SSID name shared by multiple VLANs.
func TestPPSKPlacement(t *testing.T) {
	w := unifi.WLANConfig{ID: "w", Name: "IoT", NetworkName: "Office", Enabled: true, PPSKEnabled: true, PPSKNetworkNames: []string{"Sensors"}, Security: "wpapsk"}
	for _, guest := range []bool{false, true} {
		w.IsGuest = guest
		_, fs, _ := AnalyzeUniFiPosture(&unifi.Snapshot{WLANs: []unifi.WLANConfig{w}}, map[string]struct{}{"office": {}}, map[string]struct{}{"sensors": {}})
		var placement, isolation bool
		for _, f := range fs {
			switch f.CheckID {
			case "UB-UNIFI-WIFI-IOT-ON-TRUSTED":
				placement = f.Client.NetworkName == "Office"
			case "UB-UNIFI-WIFI-NO-L2-ISOLATION":
				isolation = f.Client.NetworkName == "Sensors" && strings.Contains(f.Remediation.Summary, "dedicated isolated SSID")
			}
		}
		if placement != guest || !isolation {
			t.Fatalf("guest=%v: %+v", guest, fs)
		}
	}
	w.PPSKNetworkNames = nil
	w.PPSKNetworksUnknown = true
	for _, enabled := range []bool{true, false} {
		w.Enabled = enabled
		_, _, notes := AnalyzeUniFiPosture(&unifi.Snapshot{WLANs: []unifi.WLANConfig{w}}, nil, nil)
		found := slices.ContainsFunc(notes, func(n PostureNote) bool {
			return n.Severity == checks.SeverityInfo && strings.Contains(n.Title, "PPSK VLAN assignments") && strings.Contains(n.Title, w.Name)
		})
		if found != enabled {
			t.Fatalf("enabled=%v: %+v", enabled, notes)
		}
	}
}

// TestUPnPVLANPosture distinguishes inactive LAN scope and third-party mappings.
func TestUPnPVLANPosture(t *testing.T) {
	for _, tc := range []struct {
		enabled  *bool
		secure   bool
		want     checks.Severity
		evidence string
	}{
		{new(false), false, checks.SeverityLow, "No LAN VLAN"}, {new(true), true, checks.SeverityMedium, "requesting host"},
		{nil, true, checks.SeverityMedium, "Unknown per-VLAN scope"}, {new(true), false, checks.SeverityHigh, "third-party"},
	} {
		s := &unifi.Snapshot{SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabled: true, UPnPSecureMode: tc.secure, UPnPWANInterface: "wan2"},
			Networks: []unifi.Network{{Name: "Office", UPnPLanEnabled: tc.enabled}, {Purpose: "wan2"}, {ZoneName: "VPN"}}}
		_, fs, _ := AnalyzeUniFiPosture(s, nil, nil)
		i := slices.IndexFunc(fs, func(f checks.Finding) bool { return f.CheckID == "UB-UNIFI-UPNP-ENABLED" })
		if i < 0 {
			t.Fatal("missing UPnP finding")
		}
		f := fs[i]
		if f.BaseSeverity != tc.want || f.EffectiveSeverity != tc.want || !strings.Contains(f.Evidence, tc.evidence) || !strings.Contains(f.Evidence, "wan2") || tc.want != checks.SeverityLow && !strings.Contains(f.Evidence, "Office") {
			t.Fatal(f)
		}
	}
}

// TestGuestPreAuthScope checks host and subnet overlap and the priority of specific VLAN evidence.
func TestGuestPreAuthScope(t *testing.T) {
	s := &unifi.Snapshot{Networks: []unifi.Network{
		{Name: "Office", ID: "office", Subnet: "10.2.0.1/24"}, {Name: "Management", VLAN: "42", IPv6Subnet: "2001:db8:42::1/64"},
	}, SecuritySettings: &unifi.SiteSecuritySettings{GuestPortalEnabled: true, GuestPortalAuth: "NoNe",
		GuestPreAuthSubnets: []string{"0.0.0.0/0", "::/0", "10.0.0.0/8", "10.2.0.3", "10.80.0.0/16", "172.19.0.0/16", "10.88.0.0/17", "fc00::/7", "fd00::/64", "172.16.0.0/12", "192.168.0.0/15", "2001:db8:42::2", "192.0.2.0/28"}}}
	want := map[string]checks.Severity{"0.0.0.0/0": checks.SeverityHigh, "::/0": checks.SeverityHigh, "10.0.0.0/8": checks.SeverityHigh,
		"10.2.0.3": checks.SeverityHigh, "10.80.0.0/16": checks.SeverityMedium, "172.19.0.0/16": checks.SeverityMedium, "fc00::/7": checks.SeverityMedium, "172.16.0.0/12": checks.SeverityMedium, "192.168.0.0/15": checks.SeverityMedium, "2001:db8:42::2": checks.SeverityHigh}
	_, fs, notes := AnalyzeUniFiPosture(s, toLowerSet([]string{"office"}), nil, "42")
	for _, f := range fs {
		if f.CheckID != "UB-UNIFI-GUEST-PREAUTH-BROAD" {
			continue
		}
		subnet, ok := strings.CutPrefix(f.Property, "guest-preauth:")
		if !ok || f.EffectiveSeverity != want[subnet] || !strings.Contains(f.Evidence, subnet) || f.Remediation.Summary == "" {
			t.Fatal(f)
		}
		delete(want, subnet)
	}
	if len(want) != 0 {
		t.Fatal("missing findings", want)
	}
	portalNote := func(n PostureNote) bool {
		return n.Title == "Guest captive portal is enabled with no authentication" && n.Severity == checks.SeverityLow
	}
	if !slices.ContainsFunc(notes, portalNote) {
		t.Fatal(notes)
	}
	for _, settings := range []unifi.SiteSecuritySettings{{GuestPortalEnabled: true, GuestPortalHasAltAuth: true}, {GuestPortalEnabled: true, GuestPortalAuth: "password"}, {}} {
		s.SecuritySettings = &settings
		_, _, notes = AnalyzeUniFiPosture(s, nil, nil)
		if slices.ContainsFunc(notes, portalNote) {
			t.Fatal(settings, notes)
		}
	}
}

// TestGuestAllowancesRequireActiveGuestAccess checks dormant portal settings across network and SSID changes.
func TestGuestAllowancesRequireActiveGuestAccess(t *testing.T) {
	for _, tc := range []struct {
		network unifi.Network
		wlan    unifi.WLANConfig
		want    bool
	}{
		{unifi.Network{ZoneName: "Internal"}, unifi.WLANConfig{Enabled: true}, false},
		{unifi.Network{Disabled: true, Purpose: "guest"}, unifi.WLANConfig{IsGuest: true}, false},
		{unifi.Network{Purpose: "guest"}, unifi.WLANConfig{}, true},
		{unifi.Network{ZoneName: "Hotspot"}, unifi.WLANConfig{}, true},
		{unifi.Network{}, unifi.WLANConfig{Enabled: true, IsGuest: true}, true},
	} {
		s := &unifi.Snapshot{Networks: []unifi.Network{tc.network}, WLANs: []unifi.WLANConfig{tc.wlan},
			SecuritySettings: &unifi.SiteSecuritySettings{GuestPreAuthSubnets: []string{"::/0"}}}
		_, findings, _ := AnalyzeUniFiPosture(s, nil, nil)
		if got := slices.ContainsFunc(findings, func(f checks.Finding) bool { return f.CheckID == "UB-UNIFI-GUEST-PREAUTH-BROAD" }); got != tc.want {
			t.Fatal(tc, findings)
		}
	}
}

// TestSiteNetworkPosture checks that a named VLAN appears only in observations
// supported by its active configuration and owner-assigned tier.
func TestSiteNetworkPosture(t *testing.T) {
	s := &unifi.Snapshot{
		Networks: []unifi.Network{
			{ID: "mgmt", Name: "Office", VLAN: "10", MDNSReflectorEnabled: new(true), DHCPGuardEnabled: new(true), DHCPGuardServers: []string{"192.0.2.1"}},
			{ID: "iot", Name: "Cameras", Purpose: "guest", MDNSReflectorEnabled: new(true), DHCPGuardEnabled: new(false)},
			{ID: "lab", Name: "Lab", DHCPGuardEnabled: new(true)},
			{ID: "wan", Name: "Internet", Purpose: "wan", DHCPGuardEnabled: new(true)},
			{ID: "vlan", Name: "Bridged", Purpose: "vlan-only"},
			{ID: "sw", Name: "Switch", RouterDeviceMAC: "02:00:00:00:00:01"},
			{ID: "unknown", Name: "Unresolved switch", RouterUnresolved: true},
			{ID: "old", Name: "Retired", Disabled: true, Purpose: "guest", DHCPGuardEnabled: new(false)},
		},
		Devices: []unifi.Device{{Type: "uap", UplinkType: "wire"}, {Type: "udm"}},
		SecuritySettings: &unifi.SiteSecuritySettings{SNMPv1v2Enabled: true, IPSMode: "ids", IPSEnabledNetworksPresent: true,
			IPSEnabledNetworkIDs: []string{"mgmt", "lab"}, IPSSuppressedAlerts: 2, IPSAllowlistedEntries: 3, WirelessMeshingEnabled: true,
			ElementAdoptEnabled: true, EnabledConntrackALGs: []string{"ftp", "gre", "sip", "tftp"}, SynCookies: new(false), ReceiveRedirects: new(true), HoneypotEnabled: true},
	}
	_, findings, notes := AnalyzeUniFiPosture(s, nil, nil, "10")
	if len(findings) != 1 || findings[0].CheckID != "UB-UNIFI-SNMP-V1V2" || findings[0].Property != "site-setting:snmp-v1v2" ||
		findings[0].BaseSeverity != checks.SeverityMedium || findings[0].EffectiveSeverity != checks.SeverityMedium {
		t.Fatal(findings)
	}
	for _, want := range []struct {
		title, detail string
		severity      checks.Severity
	}{
		{"coverage excludes", "inspection excludes Cameras.", checks.SeverityLow},
		{"IDS/IPS exceptions", "2 alert suppressions and 3 allowlist entries", checks.SeverityInfo},
		{"Wireless meshing", "No access point", checks.SeverityInfo},
		{"auto-adoption", "hidden SSID", checks.SeverityInfo},
		{"ICMP redirects", "next hop", checks.SeverityLow}, {"SYN cookies", "TCP", checks.SeverityLow},
		{"connection tracking helpers", "ftp, sip, tftp.", checks.SeverityInfo},
		{"DHCP guarding is disabled", "Cameras.", checks.SeverityInfo}, {"no trusted servers", "Lab.", checks.SeverityLow},
		{"mDNS reflection", "between Office and Cameras", checks.SeverityLow},
	} {
		if !slices.ContainsFunc(notes, func(n PostureNote) bool {
			return n.Severity == want.severity && strings.Contains(n.Title, want.title) && strings.Contains(n.Detail, want.detail) &&
				!strings.Contains(n.Detail, "Internet") && !strings.Contains(n.Detail, "Retired")
		}) {
			t.Errorf("missing %+v in %+v", want, notes)
		}
	}
	s.SecuritySettings.SNMPDefaultCommunity = true
	_, findings, _ = AnalyzeUniFiPosture(s, nil, nil)
	if len(findings) != 1 || findings[0].EffectiveSeverity != checks.SeverityHigh || !strings.Contains(findings[0].Evidence, "default") {
		t.Fatal(findings)
	}
	s.Devices = []unifi.Device{{Type: "usw"}, {Type: "uap"}}
	_, _, notes = AnalyzeUniFiPosture(s, nil, nil)
	for _, n := range notes {
		if strings.Contains(n.Title, "ICMP redirects") || strings.Contains(n.Title, "SYN cookies") ||
			strings.Contains(n.Title, "connection tracking helpers") || strings.Contains(n.Title, "coverage excludes") {
			t.Fatalf("switch/AP-only site reported gateway posture: %+v", n)
		}
	}
	s.Devices = []unifi.Device{{Model: "UDM-Pro"}}
	s.SecuritySettings = &unifi.SiteSecuritySettings{SNMPv3Enabled: true, IPSMode: "ips", HoneypotEnabled: true, EnabledConntrackALGs: []string{"gre"}}
	s.Networks[0].MDNSReflectorEnabled = nil
	s.Networks[1].DHCPGuardEnabled, s.Networks[2].DHCPGuardEnabled = nil, nil
	_, findings, notes = AnalyzeUniFiPosture(s, nil, nil, "10")
	if len(findings)+len(notes) != 0 {
		t.Fatal(findings, notes)
	}
	s.SecuritySettings.IPSEnabledNetworksPresent = true
	_, _, notes = AnalyzeUniFiPosture(s, nil, nil)
	if len(notes) != 1 || !strings.Contains(notes[0].Detail, "Cameras, Lab, Office") {
		t.Fatal("explicit empty IPS selection", notes)
	}
	for _, devices := range [][]unifi.Device{nil, {{Type: "usw"}}, {{Type: "uap", UplinkType: "wireless"}},
		{{Type: "uap", MAC: "ap-a"}, {Type: "uap", UplinkMAC: "ap-a"}}} {
		if apsWithoutMesh(devices) {
			t.Errorf("unexpected unused mesh observation: %+v", devices)
		}
	}
}

// TestHoneypotCoverage checks assignments by network ID and by address against
// the LANs on which an adopted gateway can host an IPv4 honeypot.
func TestHoneypotCoverage(t *testing.T) {
	s := &unifi.Snapshot{
		Devices: []unifi.Device{{Type: "udm"}},
		Networks: []unifi.Network{
			{ID: "office", Name: "Office", Subnet: "192.0.2.1/26"},
			{ID: "cameras", Name: "Cameras", Subnet: "192.0.2.65/26"},
			{ID: "lab", Name: "Lab", Subnet: "192.0.2.129/26"},
			{ID: "voice", Name: "Voice", Subnet: "198.51.100.1/25", IPv6Subnet: "2001:db8:1::1/64"},
			{ID: "guests", Name: "Guests", Subnet: "198.51.100.129/25"},
			{ID: "external", Purpose: "third-party", Subnet: "203.0.113.1/28"},
			{ID: "switch", RouterDeviceMAC: "02:00:00:00:00:01", Subnet: "203.0.113.17/28"},
			{ID: "unknown", RouterUnresolved: true, Subnet: "203.0.113.33/28"},
			{ID: "retired", Disabled: true, Subnet: "203.0.113.49/28"},
			{ID: "wan", Purpose: "wan", Subnet: "203.0.113.65/28"},
			{ID: "v6", IPv6Subnet: "2001:db8:2::1/64"},
		},
		SecuritySettings: &unifi.SiteSecuritySettings{HoneypotEnabled: true,
			HoneypotNetworkIDs: []string{"office", "lab", "v6"},
			HoneypotIPs:        []string{"192.0.2.2", "192.0.2.66", "2001:db8:1::2", "invalid"}},
	}
	const title = "Honeypot coverage excludes some LANs"
	check := func(covered, eligible int, missing []string, wantNotes ...PostureNote) {
		t.Helper()
		summary, findings, notes := AnalyzeUniFiPosture(s, nil, nil)
		if summary.HoneypotCoveredLANs != covered || summary.HoneypotEligibleLANs != eligible || !slices.Equal(summary.HoneypotMissingLANs, missing) {
			t.Fatalf("want %d/%d missing %v, got %d/%d missing %v", covered, eligible, missing,
				summary.HoneypotCoveredLANs, summary.HoneypotEligibleLANs, summary.HoneypotMissingLANs)
		}
		if len(findings) != 0 || !slices.Equal(notes, wantNotes) {
			t.Fatalf("want notes %+v, got notes %+v and findings %+v", wantNotes, notes, findings)
		}
	}
	check(3, 5, []string{"Guests", "Voice"}, PostureNote{checks.SeverityLow, title,
		"UniFi Honeypot covers 3 of 5 gateway-routed IPv4 LANs; missing on Guests, Voice."})

	// Distinct networks can share a display name. Count both LANs but list the name once.
	s.Networks[4].Name = "Voice"
	check(3, 5, []string{"Voice"}, PostureNote{checks.SeverityLow, title,
		"UniFi Honeypot covers 3 of 5 gateway-routed IPv4 LANs; missing on Voice."})

	s.SecuritySettings.HoneypotNetworkIDs = nil
	s.SecuritySettings.HoneypotIPs = append(s.SecuritySettings.HoneypotIPs, "192.0.2.130", "198.51.100.2", "198.51.100.130")
	check(5, 5, nil)

	s.SecuritySettings.HoneypotIPs = nil
	s.Devices[0].Adopted = new(false)
	check(0, 0, nil)
	s.Devices[0].Adopted = new(true)
	s.SecuritySettings.HoneypotEnabled = false
	summary, _, notes := AnalyzeUniFiPosture(s, nil, nil)
	if summary.HoneypotCoveredLANs != 0 || summary.HoneypotEligibleLANs != 0 || len(summary.HoneypotMissingLANs) != 0 ||
		slices.ContainsFunc(notes, func(n PostureNote) bool { return n.Title == title }) {
		t.Fatal("disabled honeypot reported coverage", summary, notes)
	}
}

// TestScannerAllowlistPosture distinguishes possible routed probes from
// observed detections and checks exemptions against the scanner's source address.
func TestScannerAllowlistPosture(t *testing.T) {
	const (
		ip       = "192.0.2.10"
		ipv6     = "2001:db8:1::10"
		bridge   = "172.17.0.2"
		ipsTitle = "UniBlue scanner IP is not on the UniFi IPS allow list"
		idsTitle = "UniBlue scanner IP is not on the UniFi IDS allow list"
	)
	base := func() *unifi.Snapshot {
		return &unifi.Snapshot{
			Devices: []unifi.Device{{Type: "udm"}}, ScannerIPs: []string{ip},
			Networks: []unifi.Network{{ID: "scanner", Subnet: "192.0.2.1/24", IPv6Subnet: "2001:db8:1::1/64"},
				{ID: "remote", Subnet: "198.51.100.1/24", IPv6Subnet: "2001:db8:2::1/64"}},
			SecuritySettings: &unifi.SiteSecuritySettings{IPSMode: "ips", IPSSuppressionKnown: true, HoneypotEnabled: true},
		}
	}
	check := func(t *testing.T, s *unifi.Snapshot, title string, severity checks.Severity, details ...string) {
		t.Helper()
		summary, findings, notes := AnalyzeUniFiPosture(s, nil, nil)
		if summary.ScannerIPSAllowlistMissing != (title != "") {
			t.Errorf("ScannerIPSAllowlistMissing = %t for expected note %q", summary.ScannerIPSAllowlistMissing, title)
		}
		if len(findings) != 0 {
			t.Fatalf("unexpected findings: %+v", findings)
		}
		var scannerNotes []PostureNote
		for _, n := range notes {
			if strings.Contains(n.Title, "UniBlue scanner") {
				scannerNotes = append(scannerNotes, n)
			}
		}
		if title == "" && len(scannerNotes) == 0 {
			return
		}
		if len(scannerNotes) != 1 || scannerNotes[0].Title != title || scannerNotes[0].Severity != severity {
			t.Fatalf("want %q (%v), got %+v", title, severity, scannerNotes)
		}
		if s.SecuritySettings.IPSMode == "ids" {
			for _, word := range []string{"blocked", "dropped", "blind spots", "IPS blocking"} {
				if strings.Contains(scannerNotes[0].Detail, word) {
					t.Errorf("alert-only note mentions %q: %s", word, scannerNotes[0].Detail)
				}
			}
		}
		for _, detail := range details {
			if !strings.Contains(scannerNotes[0].Detail, detail) {
				t.Errorf("missing %q in %q", detail, scannerNotes[0].Detail)
			}
		}
	}
	inline := base()
	inline.SecuritySettings.IPSMode = "ipsinline"
	inline.SecuritySettings.IPSEnabledNetworksPresent = true
	inline.SecuritySettings.IPSEnabledNetworkIDs = []string{"scanner"}
	check(t, inline, ipsTitle, checks.SeverityLow)
	_, _, ns := AnalyzeUniFiPosture(inline, nil, nil)
	if !slices.ContainsFunc(ns, func(n PostureNote) bool { return n.Title == "IDS/IPS coverage excludes some LANs" }) {
		t.Fatal("inline IPS did not report its excluded LAN")
	}
	for _, tc := range []struct {
		name string
		edit func(*unifi.Snapshot)
	}{
		{"unreported suppression", func(s *unifi.Snapshot) { s.SecuritySettings.IPSSuppressionKnown = false }},
		{"missing settings", func(s *unifi.Snapshot) { s.SecuritySettings = nil }},
		{"global network only", func(s *unifi.Snapshot) { s.SecuritySettings.GlobalNetworkOnly = true }},
		{"inspection disabled", func(s *unifi.Snapshot) { s.SecuritySettings.IPSMode = "disabled" }},
		{"unadopted gateway", func(s *unifi.Snapshot) { s.Devices[0].Adopted = new(false) }},
		{"offline gateway", func(s *unifi.Snapshot) { s.Devices[0].State = "offline" }},
		{"no scanner addresses", func(s *unifi.Snapshot) { s.ScannerIPs = nil }},
		{"single VLAN", func(s *unifi.Snapshot) { s.Networks = s.Networks[:1] }},
		{"multi-homed", func(s *unifi.Snapshot) { s.ScannerIPs = append(s.ScannerIPs, "2001:db8:2::10") }},
		{"uninspected path", func(s *unifi.Snapshot) {
			s.SecuritySettings.IPSEnabledNetworksPresent = true
			s.SecuritySettings.IPSEnabledNetworkIDs = []string{"deleted"}
		}},
		{"only switch-routed LAN selected", func(s *unifi.Snapshot) {
			s.Networks[1].RouterDeviceMAC = "02:00:00:00:00:01"
			s.SecuritySettings.IPSEnabledNetworksPresent = true
			s.SecuritySettings.IPSEnabledNetworkIDs = []string{"remote"}
		}},
		{"only unresolved LAN selected", func(s *unifi.Snapshot) {
			s.Networks[0].RouterUnresolved = true
			s.SecuritySettings.IPSEnabledNetworksPresent = true
			s.SecuritySettings.IPSEnabledNetworkIDs = []string{"scanner"}
		}},
		{"third-party router", func(s *unifi.Snapshot) { s.Networks[1].Purpose = "vlan-only" }},
		{"remote VPN", func(s *unifi.Snapshot) { s.Networks[1].ZoneName = "VPN" }},
		{"Docker bridge", func(s *unifi.Snapshot) { s.ScannerIPs = []string{bridge} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := base()
			tc.edit(s)
			check(t, s, "", 0)
		})
	}
	for _, id := range []string{"remote", "scanner"} {
		s := base()
		s.SecuritySettings.IPSEnabledNetworksPresent = true
		s.SecuritySettings.IPSEnabledNetworkIDs = []string{id}
		check(t, s, ipsTitle, checks.SeverityLow, ip, "Cross-VLAN", "threat logs", "blind spots", "source", "dedicated IP", "shared workstation", "multi-container Docker host")
	}
	t.Run("inspected source with switch-routed target", func(t *testing.T) {
		s := base()
		s.Networks[1].RouterDeviceMAC = "02:00:00:00:00:01"
		s.SecuritySettings.IPSEnabledNetworksPresent = true
		s.SecuritySettings.IPSEnabledNetworkIDs = []string{"scanner"}
		check(t, s, ipsTitle, checks.SeverityLow, ip)
	})
	for _, entry := range []unifi.IPSAllowlistEntry{
		{Mode: "ip", Value: ip, Direction: "src"}, {Mode: "ip", Value: ip, Direction: "both"},
		{Mode: "subnet", Value: "192.0.2.0/28", Direction: "src"},
		{Mode: "network", Value: "scanner", Direction: "both"},
		{Value: ip, Direction: "src"}, {Value: "192.0.2.0/24", Direction: "src"},
	} {
		s := base()
		s.ScannerIPs = []string{ipv6, "192.0.2.9", ip}
		s.SecuritySettings.IPSAllowlist = []unifi.IPSAllowlistEntry{entry}
		check(t, s, "", 0)
	}
	s := base()
	s.ScannerIPs = []string{ipv6, ip}
	s.SecuritySettings.IPSAllowlist = []unifi.IPSAllowlistEntry{
		{Mode: "ip", Value: ip, Direction: "dest"}, {Mode: "ip", Value: ipv6, Direction: "src"},
		{Mode: "network", Value: "remote", Direction: "both"},
	}
	check(t, s, ipsTitle, checks.SeverityLow, ip)
	s.ScannerIPs = []string{bridge, ipv6}
	check(t, s, "", 0)
	s.SecuritySettings.IPSAllowlist = nil
	check(t, s, ipsTitle, checks.SeverityLow, ipv6)

	for _, tc := range []struct {
		mode, title, outsideTitle, detection string
	}{
		{"ids", idsTitle, "UniFi IDS flagged recent UniBlue scanner probes", "IDS flagged scanner probes in 2 of the recent log entries (alert-only mode does not drop traffic)."},
		{"ips", ipsTitle, "UniFi IPS blocked recent UniBlue scanner probes", "IPS blocked scanner probes in 2 of the recent log entries."},
	} {
		t.Run(tc.mode+" detections", func(t *testing.T) {
			s := base()
			s.SecuritySettings.IPSMode = tc.mode
			if tc.mode == "ids" {
				check(t, s, idsTitle, checks.SeverityInfo, ip)
			}
			s.RecentLogs = []unifi.ControllerLogEvent{{Kind: "scanner_ips_blocked"},
				{Category: "THREATS", SrcIP: ip, DstIP: "10.0.0.10"}}
			check(t, s, tc.title, checks.SeverityLow, ip, tc.detection)
			s.Networks[1] = unifi.Network{ID: "remote"}
			check(t, s, tc.title, checks.SeverityLow, ip, tc.detection)

			const vpn = "2001:db8:3::10"
			s.ScannerIPs = []string{vpn, "203.0.113.8", bridge}
			s.RecentLogs = []unifi.ControllerLogEvent{
				{Category: "THREATS", SrcIP: vpn, DstIP: "10.0.0.10"},
				{Category: "THREATS", SrcIP: "::ffff:" + bridge, DstIP: "10.0.0.10"},
				{Kind: "firewall_block", SrcIP: "203.0.113.8"},
			}
			check(t, s, tc.outsideTitle, checks.SeverityLow, bridge+", "+vpn+", outside", tc.detection)
			s.RecentLogs[0].SrcIP = bridge
			check(t, s, tc.outsideTitle, checks.SeverityLow, "from "+bridge+", outside", tc.detection)
			s.RecentLogs = []unifi.ControllerLogEvent{{Kind: "scanner_ips_blocked"}}
			check(t, s, tc.outsideTitle, checks.SeverityLow, strings.Join(s.ScannerIPs, ", ")+", outside")
		})
	}
}

// TestVPNPosture scopes weak encryption to individual enabled L2TP servers.
func TestVPNPosture(t *testing.T) {
	s := &unifi.Snapshot{Networks: []unifi.Network{
		{ID: "first", Name: "Old", VPNType: "L2TP-SERVER", L2TPAllowWeakCiphers: true},
		{Name: " Second Office ", VPNType: "l2tp-server", L2TPAllowWeakCiphers: true},
		{Name: "Branch", VPNType: "l2tp-server"},
		{Name: "Disabled", VPNType: "l2tp-server", Disabled: true, L2TPAllowWeakCiphers: true},
		{Name: "Modern", VPNType: "wireguard-server", L2TPAllowWeakCiphers: true},
	}, Devices: []unifi.Device{
		{Model: "U7-Pro", State: "offline", Adopted: new(true), Name: "Office"},
		{Type: "usw", State: "adoption_failed", Adopted: new(false), Name: "Annex"},
		{Type: "uap", Name: "Old inventory"}, {Type: "uap", State: "pending", Name: "New AP"},
	}}
	_, fs, notes := AnalyzeUniFiPosture(s, nil, nil)
	var properties, devices, legacy []string
	for _, f := range fs {
		if f.CheckID == "UB-UNIFI-VPN-WEAK-L2TP" {
			if f.EffectiveSeverity != checks.SeverityHigh || f.BaseSeverity != checks.SeverityHigh {
				t.Fatal(f)
			}
			properties = append(properties, f.Property)
		}
	}
	for _, n := range notes {
		if strings.Contains(n.Detail, "WireGuard") && n.Severity == checks.SeverityLow {
			legacy = append(legacy, n.Detail)
		}
		if strings.Contains(n.Detail, "device inventory") && n.Severity == checks.SeverityInfo {
			devices = append(devices, n.Detail)
		}
	}
	if !slices.Equal(properties, []string{"vpn:first", "vpn:second office"}) || len(legacy) != 1 || !strings.Contains(legacy[0], "Branch") ||
		len(devices) != 2 || !strings.Contains(devices[0], "Office") || !strings.Contains(devices[1], "Annex") {
		t.Fatal(fs, notes)
	}
}
