// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package risk

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/unifi"
)

// TestSwitchRoutedInternetEgress requires the routing switch's ACLs on the Internet
// path of a switch-routed VLAN, for both the containment axis and single sockets.
func TestSwitchRoutedInternetEgress(t *testing.T) {
	const sw = "02:00:00:00:00:02"
	for _, tc := range []struct{ state, axis, effective string }{
		{"block", "blocked", "deny"}, {"empty", "open", "allow"},
		{"unavailable", "unknown", "unknown"}, {"unresolved", "unknown", "unknown"},
	} {
		n := unifi.Network{ID: "lan", Name: "Sensors", ZoneName: "Internal", Subnet: "192.0.2.0/24", RouterDeviceMAC: sw, InternetAccessEnabled: new(true)}
		wan := unifi.Network{ID: "wan", Name: "Internet", ZoneName: "External", Purpose: "wan"}
		if tc.state == "unresolved" {
			n.RouterDeviceMAC, n.RouterUnresolved = "", true
		}
		s := &unifi.Snapshot{Networks: []unifi.Network{n, wan}, SwitchACLCoverage: &unifi.SwitchACLCoverage{Status: "complete"},
			Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true, SwitchACLsAvailable: tc.state != "unavailable"}}
		if tc.state == "block" {
			ep := unifi.PolicyEndpoint{AnyTarget: true, AnyPort: true}
			s.SwitchACLs = []unifi.SwitchACL{{ID: "filter", Enabled: true, Action: "BLOCK", Protocol: "all", RuleType: "IPV4", Source: ep, Destination: ep, DeviceMACs: []string{sw}}}
		}
		o := NewOracle(s, config.NetworkConfig{})
		cl := unifi.Client{IP: "192.0.2.2", NetworkID: n.ID}
		axis, _, _, _ := (containmentEvaluator{Oracle: o}).evaluateInternetEgress(n, "iot", true)
		for _, cell := range []IsolationCell{o.InternetEgress(cl, "ipv4"), o.Service(PositionForClient(cl), unifi.Client{IP: "203.0.113.2", NetworkID: wan.ID}, "tcp", 443, "ipv4")} {
			if cell.Effective != tc.effective || axis.State != tc.axis {
				t.Errorf("%s: Internet egress %s, path %+v", tc.state, axis.State, cell)
			}
		}
	}
}

// TestPrinterAdminLANEgress opens guest LAN egress when a permit reaches printer
// administration on a trusted or an isolated network.
func TestPrinterAdminLANEgress(t *testing.T) {
	guest := unifi.Network{ID: "guest", Name: "Guest", Purpose: "guest", ZoneName: "Hotspot", Subnet: "192.0.2.1/24"}
	office := unifi.Network{ID: "office", Name: "Office", ZoneName: "Internal", Subnet: "198.51.100.1/24"}
	devices := unifi.Network{ID: "devices", Name: "Devices", ZoneName: "Internal", Subnet: "203.0.113.1/24"}
	cfg := config.NetworkConfig{TrustedVLANs: []string{office.Name}, IsolatedVLANs: []string{devices.Name}}
	for _, tc := range []struct {
		net unifi.Network
		ip  string
	}{
		{devices, "203.0.113.20"},
		{office, "198.51.100.20"},
	} {
		t.Run(tc.net.Name, func(t *testing.T) {
			printer := unifi.Client{Name: "Printer", NetworkID: tc.net.ID, NetworkName: tc.net.Name, IP: tc.ip}
			allow := zoneRule(1, "Hotspot", "Internal", "ALLOW", "tcp")
			allow.Destination = unifi.PolicyEndpoint{ZoneName: "Internal", IPs: []string{tc.ip}, Ports: []int{443}}
			snap := &unifi.Snapshot{Networks: []unifi.Network{guest, office, devices}, Clients: []unifi.Client{printer},
				FirewallPolicies: []unifi.FirewallPolicy{allow}, Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true}}
			matrix, _, _ := EvaluateIsolation(snap, []checks.Finding{{CheckID: "UB-0040", Client: printer, Port: 631}}, cfg)
			var admin, transit bool
			for _, c := range matrix.Cells {
				if c.SourceNetwork == guest.Name && c.DestIP == tc.ip && c.Port == 443 && c.Verdict == IsolationViolation && c.DecisiveRuleID == allow.ID {
					admin = admin || c.DestFunction == "printer-admin"
					transit = transit || c.DestFunction == "trusted-lan-transit"
				}
			}
			if !admin || !transit {
				t.Fatalf("printer-admin violation=%t protected transit violation=%t, want both", admin, transit)
			}
			for _, n := range matrix.Containment {
				if n.NetworkID == guest.ID {
					if n.LANEgress.State != "open" || !n.LANEgress.Violation {
						t.Errorf("guest LAN egress = %+v, want open", n.LANEgress)
					}
					return
				}
			}
			t.Fatal("missing guest containment")
		})
	}
}

func TestSmartGuestVsIoTContainmentWithSharedHotspotZone(t *testing.T) {
	snap := &unifi.Snapshot{
		Networks: []unifi.Network{
			{ID: "net-def", Name: "Default", VLAN: "1", Purpose: "corporate", ZoneName: "Internal", Subnet: "10.0.0.1/16", InternetAccessEnabled: boolPtr(true)},
			{ID: "net-iot", Name: "Smart Devices", VLAN: "99", Purpose: "guest", ZoneName: "Hotspot", Subnet: "10.99.0.1/16", DomainName: "iot", InternetAccessEnabled: boolPtr(true)},
			{ID: "net-guest", Name: "Guest Devices", VLAN: "100", Purpose: "guest", ZoneName: "Hotspot", Subnet: "10.100.0.1/16", DomainName: "guest", InternetAccessEnabled: boolPtr(true)},
		},
		WLANs: []unifi.WLANConfig{
			{ID: "w-def", Name: "HomeWiFi", Enabled: true, Security: "wpapsk", NetworkName: "Default", L2Isolation: false, IsGuest: false},
			{ID: "w-iot", Name: "UPC029C724", Enabled: true, Security: "wpapsk", NetworkName: "Smart Devices", L2Isolation: true, IsGuest: false},
			{ID: "w-guest", Name: "UPC700343E", Enabled: true, Security: "wpapsk", NetworkName: "Guest Devices", L2Isolation: false, IsGuest: false},
		},
		Devices: []unifi.Device{
			{MAC: "aa:bb:cc:00:00:01", Name: "UDM Pro", Type: "udm", IP: "10.0.0.1"},
			{MAC: "aa:bb:cc:00:00:02", Name: "Core Switch", Type: "usw", Ports: []unifi.SwitchPort{
				{PortIdx: 9, Up: true, Isolation: false},
				{PortIdx: 10, Up: true, Isolation: false},
			}},
			{MAC: "aa:bb:cc:00:00:11", Name: "Downstairs AP", Type: "uap", UplinkMAC: "aa:bb:cc:00:00:02", UplinkPort: 9},
			{MAC: "aa:bb:cc:00:00:12", Name: "Upstairs AP", Type: "uap", UplinkMAC: "aa:bb:cc:00:00:02", UplinkPort: 10},
		},
		Clients: []unifi.Client{
			{MAC: "11:22:33:44:55:01", Name: "Galaxy-A12", IP: "10.100.1.10", NetworkName: "Guest Devices", APMAC: "aa:bb:cc:00:00:11"},
			{MAC: "11:22:33:44:55:02", Name: "Roomba", OUI: "iRobot", IP: "10.100.1.11", NetworkName: "Guest Devices", APMAC: "aa:bb:cc:00:00:12"},
		},
		KnownClients: []unifi.HistoricalClient{
			{MAC: "11:22:33:44:55:03", Name: "Visitor iPhone", Hostname: "iPhone", LastNetworkName: "Guest Devices"},
		},
		FirewallPolicies: []unifi.FirewallPolicy{
			{
				ID: "p-postauth", Name: "Post-Authorization Restrictions", Enabled: true, Index: 30002,
				Action: "BLOCK", IPVersion: "ipv4", Protocol: "all",
				Source:      unifi.PolicyEndpoint{ZoneName: "Hotspot", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: false, AnyPort: true, IPs: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}},
			},
			{
				ID: "p-hot-int", Name: "Block Hotspot to Internal", Enabled: true, Index: 2147483647,
				Action: "BLOCK", IPVersion: "both", Protocol: "all",
				Source:      unifi.PolicyEndpoint{ZoneName: "Hotspot", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true},
			},
			{
				ID: "p-hot-gw", Name: "Block Hotspot to Gateway", Enabled: true, Index: 2147483647,
				Action: "BLOCK", IPVersion: "both", Protocol: "all",
				Source:      unifi.PolicyEndpoint{ZoneName: "Hotspot", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Gateway", AnyTarget: true, AnyPort: true},
			},
			{
				ID: "p-hot-ext", Name: "Allow All Traffic", Enabled: true, Index: 2147483647,
				Action: "ALLOW", IPVersion: "both", Protocol: "all",
				Source:      unifi.PolicyEndpoint{ZoneName: "Hotspot", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true},
			},
			{
				ID: "p-int-hot", Name: "Allow All Traffic", Enabled: true, Index: 2147483647,
				Action: "ALLOW", IPVersion: "both", Protocol: "all",
				Source:      unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Hotspot", AnyTarget: true, AnyPort: true},
			},
		},
		SwitchACLCoverage: &unifi.SwitchACLCoverage{Status: "complete"},
		Visibility: &unifi.SiteVisibility{
			GatewayPoliciesAvailable: true,
			SwitchACLsAvailable:      true,
			WLANsAvailable:           true,
		},
	}

	report := Evaluate(snap, nil, config.NetworkConfig{})
	if report.Isolation == nil {
		t.Fatal("expected non-nil IsolationMatrix")
	}

	byNet := make(map[string]NetworkContainment)
	for _, nc := range report.Isolation.Containment {
		byNet[nc.NetworkName] = nc
	}

	iot, ok := byNet["Smart Devices"]
	if !ok {
		t.Fatalf("missing containment for Smart Devices: %+v", report.Isolation.Containment)
	}
	if iot.Archetype != "iot" {
		t.Fatalf("Smart Devices archetype = %q, want iot (reason=%q)", iot.Archetype, iot.ArchetypeReason)
	}
	if iot.Peers.State != "partial" {
		t.Fatalf("Smart Devices peers = %+v, want partial (same-AP ok, cross-AP open)", iot.Peers)
	}
	if iot.LANEgress.State != "blocked" {
		t.Fatalf("Smart Devices LAN egress = %+v, want blocked", iot.LANEgress)
	}
	if iot.InternetEgress.State != "open" {
		t.Fatalf("Smart Devices internet egress = %+v, want open", iot.InternetEgress)
	}
	if iot.LANInbound.State != "open" {
		t.Fatalf("Smart Devices LAN inbound = %+v, want open", iot.LANInbound)
	}
	if len(iot.SharedZoneWith) != 1 || iot.SharedZoneWith[0] != "Guest Devices" {
		t.Fatalf("expected Smart Devices SharedZoneWith=[Guest Devices], got %v", iot.SharedZoneWith)
	}

	guest, ok := byNet["Guest Devices"]
	if !ok {
		t.Fatalf("missing containment for Guest Devices: %+v", report.Isolation.Containment)
	}
	if guest.Archetype != "guest" {
		t.Fatalf("Guest Devices archetype = %q, want guest (reason=%q)", guest.Archetype, guest.ArchetypeReason)
	}
	if guest.Peers.State != "open" {
		t.Fatalf("Guest Devices peers = %+v, want open (l2_isolation=false)", guest.Peers)
	}
	if guest.InternetEgress.State != "open" {
		t.Fatalf("Guest Devices internet egress = %+v, want open", guest.InternetEgress)
	}

	hasFinding := func(id, net string) bool {
		for _, f := range report.Findings {
			if f.CheckID == id && (net == "" || strings.EqualFold(f.Client.NetworkName, net)) {
				return true
			}
		}
		return false
	}
	if !hasFinding("UB-UNIFI-WIFI-NO-L2-ISOLATION", "Guest Devices") {
		t.Fatalf("expected UB-UNIFI-WIFI-NO-L2-ISOLATION for generic SSID name UPC700343E on isolated Guest Devices, got findings=%+v", report.Findings)
	}
	if !hasFinding("UB-UNIFI-ISO-IOT-INTERNET", "Smart Devices") {
		t.Fatalf("expected UB-UNIFI-ISO-IOT-INTERNET for Smart Devices, got findings=%+v", report.Findings)
	}
	if hasFinding("UB-UNIFI-ISO-IOT-INTERNET", "Guest Devices") || hasFinding("UB-UNIFI-ISO-INTERNET-LEAK", "Guest Devices") {
		t.Fatalf("Guest Devices must NOT be flagged for open internet: %+v", report.Findings)
	}
	if !hasFinding("UB-UNIFI-ISO-IOT-INBOUND", "Smart Devices") {
		t.Fatalf("expected UB-UNIFI-ISO-IOT-INBOUND for wide-open Internal -> Smart Devices")
	}
	if !hasFinding("UB-UNIFI-ISO-SAME-VLAN", "Smart Devices") {
		t.Fatalf("expected cross-AP UB-UNIFI-ISO-SAME-VLAN for Smart Devices across 2 APs with 0 switch ACLs")
	}

	foundSharedNote := false
	foundMisplacedNote := false
	for _, n := range report.PostureNotes {
		if strings.Contains(n.Title, "shares firewall zone") {
			foundSharedNote = true
		}
		if strings.Contains(n.Title, "Roomba") {
			foundMisplacedNote = true
		}
	}
	if !foundSharedNote {
		t.Fatalf("expected shared firewall zone posture note, got %+v", report.PostureNotes)
	}
	if !foundMisplacedNote {
		t.Fatalf("expected misplaced Roomba on Guest Devices posture note, got %+v", report.PostureNotes)
	}
}

// TestContainmentCensusTie checks that network metadata breaks a tied census
// without suppressing IoT findings or overriding a strict majority.
func TestContainmentCensusTie(t *testing.T) {
	for _, tc := range []struct {
		name, domain, want string
		extra              []string
	}{
		{"tie on IoT VLAN", "iot", "iot", nil},
		{"tie without a VLAN hint", "", "iot", nil},
		{"tie on guest VLAN", "guest", "guest", nil},
		{"personal majority on IoT VLAN", "iot", "guest", []string{"iPad"}},
		{"IoT majority on guest VLAN", "guest", "iot", []string{"shelly-plug"}},
		{"camera and phone tie with one plug", "", "isolated", []string{"iPhone", "camera", "camera"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, cfg := dualStackContainmentSite()
			cfg.IsolationPolicy = config.IsolationIntent{}
			n := &s.Networks[2]
			n.Name = "VLAN30"
			n.DomainName, n.InternetAccessEnabled = tc.domain, new(true)
			s.FirewallPolicies = []unifi.FirewallPolicy{zoneRule(1, "Internal", n.ZoneName, "ALLOW", "all")}
			names := append([]string{"smart-plug", "iPhone"}, tc.extra...)
			for i, name := range names {
				s.Clients = append(s.Clients, unifi.Client{MAC: fmt.Sprintf("02:00:00:00:00:%02x", i+1), Name: name, NetworkID: n.ID})
			}
			mat, findings, _ := EvaluateIsolation(s, nil, cfg)
			if len(mat.Containment) != 1 || mat.Containment[0].Archetype != tc.want {
				t.Errorf("want %s containment, got %+v", tc.want, mat.Containment)
			}
			for _, id := range []string{"UB-UNIFI-ISO-IOT-INTERNET", "UB-UNIFI-ISO-IOT-INBOUND"} {
				found := slices.ContainsFunc(findings, func(f checks.Finding) bool { return f.CheckID == id })
				if found != (tc.want == "iot") {
					t.Errorf("%s present = %t on %s network", id, found, tc.want)
				}
			}
		})
	}
}

func TestLockedDownIoTAndIPv6InternetInboundParityLeaks(t *testing.T) {
	t.Run("fully locked down IoT passes all 4 axes", func(t *testing.T) {
		snap := &unifi.Snapshot{
			Networks: []unifi.Network{
				{ID: "net-def", Name: "Default", VLAN: "1", Purpose: "corporate", ZoneName: "Internal", Subnet: "10.0.0.1/24"},
				{ID: "net-iot", Name: "IoT", VLAN: "30", Purpose: "corporate", ZoneName: "IoT", Subnet: "10.30.0.1/24", IsolationEnabled: true, InternetAccessEnabled: boolPtr(false)},
			},
			WLANs: []unifi.WLANConfig{
				{ID: "w-iot", Name: "IoT-WiFi", Enabled: true, Security: "wpapsk", NetworkName: "IoT", L2Isolation: true},
			},
			Devices: []unifi.Device{
				{MAC: "aa:bb:cc:00:00:01", Name: "UDM", Type: "udm", IP: "10.0.0.1"},
				{MAC: "aa:bb:cc:00:00:02", Name: "Switch", Type: "usw", Ports: []unifi.SwitchPort{
					{PortIdx: 5, Up: true, Isolation: true, MACTableCount: 1},
					{PortIdx: 6, Up: true, Isolation: true, MACTableCount: 1},
				}},
			},
			Clients: []unifi.Client{
				{MAC: "11:22:33:44:55:10", Name: "Daikin AC", IP: "10.30.0.20", NetworkName: "IoT", IsWired: true, SwitchMAC: "aa:bb:cc:00:00:02", SwitchPort: 5},
				{MAC: "02:00:00:00:00:11", Name: "Thermostat", IP: "10.30.0.21", NetworkName: "IoT", IsWired: true, SwitchMAC: "aa:bb:cc:00:00:02", SwitchPort: 6},
			},
			FirewallPolicies: []unifi.FirewallPolicy{
				{ID: "p1", Name: "Block IoT to Internal", Enabled: true, Index: 100, Action: "BLOCK", IPVersion: "both", Protocol: "all",
					Source:      unifi.PolicyEndpoint{ZoneName: "IoT", AnyTarget: true, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true}},
				{ID: "p2", Name: "Block IoT to Gateway", Enabled: true, Index: 101, Action: "BLOCK", IPVersion: "both", Protocol: "all",
					Source:      unifi.PolicyEndpoint{ZoneName: "IoT", AnyTarget: true, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "Gateway", AnyTarget: true, AnyPort: true}},
				{ID: "p3", Name: "Allow HA to IoT", Enabled: true, Index: 102, Action: "ALLOW", IPVersion: "both", Protocol: "tcp",
					Source:      unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: false, IPs: []string{"10.0.0.50"}, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "IoT", AnyTarget: true, AnyPort: false, Ports: []int{80}}},
				{ID: "p4", Name: "Block Internal to IoT", Enabled: true, Index: 103, Action: "BLOCK", IPVersion: "both", Protocol: "all",
					Source:      unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "IoT", AnyTarget: true, AnyPort: true}},
			},
			SwitchACLCoverage: &unifi.SwitchACLCoverage{Status: "complete"},
			Visibility:        &unifi.SiteVisibility{GatewayPoliciesAvailable: true, SwitchACLsAvailable: true, WLANsAvailable: true},
		}

		mat, findings, _ := EvaluateIsolation(snap, nil, config.NetworkConfig{})
		if len(mat.Containment) != 1 {
			t.Fatalf("expected 1 containment entry, got %+v", mat.Containment)
		}
		nc := mat.Containment[0]
		if nc.Peers.State != "isolated" || nc.LANEgress.State != "blocked" || nc.InternetEgress.State != "blocked" || nc.LANInbound.State != "restricted" {
			t.Fatalf("unexpected locked-down IoT containment: %+v", nc)
		}
		for _, f := range findings {
			if strings.HasPrefix(f.CheckID, "UB-UNIFI-ISO-") {
				t.Fatalf("locked-down IoT should have zero isolation findings, got %+v", f)
			}
		}
	})

	t.Run("IPv4 blocked but IPv6 open fires high internet and inbound leak findings", func(t *testing.T) {
		snap := &unifi.Snapshot{
			Networks: []unifi.Network{
				{ID: "net-def", Name: "Default", VLAN: "1", Purpose: "corporate", ZoneName: "Internal", Subnet: "10.0.0.1/24", IPv6Subnet: "2001:db8:1::1/64"},
				{ID: "net-iot", Name: "IoT", VLAN: "30", Purpose: "corporate", ZoneName: "IoT", Subnet: "10.30.0.1/24", IPv6Subnet: "2001:db8:30::1/64", IsolationEnabled: true},
			},
			FirewallPolicies: []unifi.FirewallPolicy{
				{ID: "p-iot-int", Name: "Block IoT->Internal", Enabled: true, Index: 100, Action: "BLOCK", IPVersion: "both", Protocol: "all",
					Source: unifi.PolicyEndpoint{ZoneName: "IoT", AnyTarget: true, AnyPort: true}, Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true}},
				{ID: "p-iot-gw", Name: "Block IoT->GW", Enabled: true, Index: 101, Action: "BLOCK", IPVersion: "both", Protocol: "all",
					Source: unifi.PolicyEndpoint{ZoneName: "IoT", AnyTarget: true, AnyPort: true}, Destination: unifi.PolicyEndpoint{ZoneName: "Gateway", AnyTarget: true, AnyPort: true}},
				{ID: "p-ext-v4", Name: "Block IoT IPv4 Internet", Enabled: true, Index: 102, Action: "BLOCK", IPVersion: "ipv4", Protocol: "all",
					Source: unifi.PolicyEndpoint{ZoneName: "IoT", AnyTarget: true, AnyPort: true}, Destination: unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true}},
				{ID: "p-ext-all", Name: "Allow All External", Enabled: true, Index: 200, Action: "ALLOW", IPVersion: "both", Protocol: "all",
					Source: unifi.PolicyEndpoint{ZoneName: "IoT", AnyTarget: true, AnyPort: true}, Destination: unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true}},
				{ID: "p-in-v4", Name: "Block Internal->IoT v4", Enabled: true, Index: 103, Action: "BLOCK", IPVersion: "ipv4", Protocol: "all",
					Source: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true}, Destination: unifi.PolicyEndpoint{ZoneName: "IoT", AnyTarget: true, AnyPort: true}},
				{ID: "p-in-all", Name: "Allow Internal->IoT", Enabled: true, Index: 201, Action: "ALLOW", IPVersion: "both", Protocol: "all",
					Source: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true}, Destination: unifi.PolicyEndpoint{ZoneName: "IoT", AnyTarget: true, AnyPort: true}},
			},
			Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true},
		}

		mat, findings, _ := EvaluateIsolation(snap, nil, config.NetworkConfig{})
		nc := mat.Containment[0]
		if nc.InternetEgress.State != "partial" {
			t.Fatalf("expected partial internet egress on IPv4-only block, got %+v", nc.InternetEgress)
		}
		if nc.LANInbound.State != "partial" {
			t.Fatalf("expected partial LAN inbound on IPv4-only block, got %+v", nc.LANInbound)
		}
		var sawInetLeak, sawInLeak bool
		for _, f := range findings {
			if f.CheckID == "UB-UNIFI-ISO-INTERNET-LEAK" && f.EffectiveSeverity == checks.SeverityHigh {
				sawInetLeak = true
			}
			if f.CheckID == "UB-UNIFI-ISO-INBOUND-LEAK" && f.EffectiveSeverity == checks.SeverityHigh {
				sawInLeak = true
			}
		}
		if !sawInetLeak || !sawInLeak {
			t.Fatalf("expected both High IPv6 leak findings, got %+v", findings)
		}
	})

	t.Run("subnet-scoped Isolated Networks rule resolves Cameras to BMC as blocked-ok and LAN egress as blocked", func(t *testing.T) {
		snap := &unifi.Snapshot{
			Networks: []unifi.Network{
				{ID: "net-srv", Name: "Servers", VLAN: "2", Purpose: "corporate", ZoneName: "Internal", Subnet: "10.2.0.1/16"},
				{ID: "net-cam", Name: "Cameras", VLAN: "3", Purpose: "corporate", ZoneName: "Cameras", Subnet: "10.3.0.1/16", IsolationEnabled: true, InternetAccessEnabled: boolPtr(false)},
			},
			Devices: []unifi.Device{
				{MAC: "aa:bb:cc:00:00:01", Name: "UDM Pro", Type: "udm", IP: "10.0.0.1"},
				{MAC: "aa:bb:cc:00:00:02", Name: "Switch", Type: "usw", Ports: []unifi.SwitchPort{
					{PortIdx: 1, Up: true, Isolation: true, MACTableCount: 1},
					{PortIdx: 2, Up: true, Isolation: true, MACTableCount: 1},
				}},
			},
			Clients: []unifi.Client{
				{MAC: "11:22:33:44:55:99", Name: "Unraid Management Console", IP: "10.2.0.5", NetworkName: "Servers", IsWired: true},
				{MAC: "11:22:33:44:55:88", Name: "Camera - Fence", IP: "10.3.0.46", NetworkName: "Cameras", IsWired: true, SwitchMAC: "aa:bb:cc:00:00:02", SwitchPort: 1},
				{MAC: "02:00:00:00:00:12", Name: "Camera - Gate", IP: "10.3.0.47", NetworkName: "Cameras", IsWired: true, SwitchMAC: "aa:bb:cc:00:00:02", SwitchPort: 2},
			},
			FirewallPolicies: []unifi.FirewallPolicy{
				{
					ID: "p-iso", Name: "Isolated Networks", Enabled: true, Index: 30000, Action: "BLOCK", IPVersion: "both", Protocol: "all",
					Source:      unifi.PolicyEndpoint{ZoneName: "Cameras", IPs: []string{"10.3.0.0/16"}, AnyTarget: false, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true},
				},
				{
					ID: "p-cam-int", Name: "Block All Traffic", Enabled: true, Index: 2147483647, Action: "BLOCK", IPVersion: "both", Protocol: "all",
					Source:      unifi.PolicyEndpoint{ZoneName: "Cameras", AnyTarget: true, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true},
				},
				{
					ID: "p-cam-gw-dhcp", Name: "Allow DHCP & NTP", Enabled: true, Index: 10001, Action: "ALLOW", IPVersion: "both", Protocol: "udp",
					Source:      unifi.PolicyEndpoint{ZoneName: "Cameras", AnyTarget: true, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "Gateway", AnyTarget: true, AnyPort: false, Ports: []int{67, 123, 10001}},
				},
				{
					ID: "p-cam-gw-blk", Name: "Block All Traffic", Enabled: true, Index: 10003, Action: "BLOCK", IPVersion: "both", Protocol: "all",
					Source:      unifi.PolicyEndpoint{ZoneName: "Cameras", AnyTarget: true, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "Gateway", AnyTarget: true, AnyPort: true},
				},
				{
					ID: "p-int-cam", Name: "Block All Traffic", Enabled: true, Index: 2147483647, Action: "BLOCK", IPVersion: "both", Protocol: "all",
					Source:      unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true},
					Destination: unifi.PolicyEndpoint{ZoneName: "Cameras", AnyTarget: true, AnyPort: true},
				},
			},
			SwitchACLCoverage: &unifi.SwitchACLCoverage{Status: "complete"},
			Visibility:        &unifi.SiteVisibility{GatewayPoliciesAvailable: true, SwitchACLsAvailable: true},
		}

		mat, findings, notes := EvaluateIsolation(snap, nil, config.NetworkConfig{})
		if len(mat.Containment) != 1 {
			t.Fatalf("expected 1 containment entry, got %+v", mat.Containment)
		}
		nc := mat.Containment[0]
		if nc.Peers.State != "isolated" || nc.LANEgress.State != "blocked" || nc.InternetEgress.State != "blocked" || nc.LANInbound.State != "blocked" {
			t.Fatalf("expected all 4 Cameras containment axes green, got %+v", nc)
		}
		if mat.UnknownCount != 0 || mat.BrokenDepCount != 0 || mat.ViolationCount != 0 {
			t.Fatalf("expected 0 unknown/broken/violation cells for locked-down Cameras, got unknown=%d broken=%d viol=%d cells=%+v", mat.UnknownCount, mat.BrokenDepCount, mat.ViolationCount, mat.Cells)
		}
		if len(findings) != 0 || len(notes) != 0 {
			t.Fatalf("expected 0 findings and 0 notes, got findings=%+v notes=%+v", findings, notes)
		}

		// Turning off switch port isolation on the camera port MUST be detected
		// even when network-level IsolationEnabled ("Isolate Network") is true.
		snap.Devices[1].Ports[0].Isolation = false
		matOpen, findingsOpen, _ := EvaluateIsolation(snap, nil, config.NetworkConfig{})
		if matOpen.Containment[0].Peers.State != "open" {
			t.Fatalf("expected Peers=open when switch port isolation is off (despite IsolationEnabled=true), got %+v", matOpen.Containment[0].Peers)
		}
		foundWiredSameVLAN := false
		for _, f := range findingsOpen {
			if f.CheckID == "UB-UNIFI-ISO-SAME-VLAN" {
				foundWiredSameVLAN = true
				break
			}
		}
		if !foundWiredSameVLAN {
			t.Fatalf("expected UB-UNIFI-ISO-SAME-VLAN when wired camera port lacks isolation, got %+v", findingsOpen)
		}
	})
}

// dualStackContainmentSite returns a test snapshot with two trusted LANs
// sharing the Internal zone and one dual-stack isolated Sensors VLAN.
func dualStackContainmentSite() (*unifi.Snapshot, config.NetworkConfig) {
	snap := &unifi.Snapshot{
		Networks: []unifi.Network{
			{ID: "a", Name: "Office", ZoneName: "Internal", Subnet: "192.0.2.1/26", Purpose: "corporate"},
			{ID: "b", Name: "Lab", ZoneName: "Internal", Subnet: "192.0.2.65/26", Purpose: "corporate"},
			{ID: "s", Name: "Sensors", ZoneName: "Hotspot", Subnet: "198.51.100.1/24", IPv6Subnet: "2001:db8:1::1/64", Purpose: "corporate", IsolationEnabled: true},
		},
		Visibility:        &unifi.SiteVisibility{GatewayPoliciesAvailable: true, SwitchACLsAvailable: true},
		SwitchACLCoverage: &unifi.SwitchACLCoverage{Status: "complete"},
	}
	netCfg := config.NetworkConfig{
		TrustedVLANs: []string{"Office", "Lab"},
		IsolationPolicy: config.IsolationIntent{
			IoTVLANs:           []string{"Sensors"},
			NoInternetVLANs:    []string{"Sensors"},
			StrictInboundVLANs: []string{"Sensors"},
		},
	}
	return snap, netCfg
}

// zoneRule constructs an enabled dual-stack firewall policy between two zones.
func zoneRule(index int, src, dst, action, proto string) unifi.FirewallPolicy {
	return unifi.FirewallPolicy{
		ID:          action + proto,
		Name:        action + proto,
		Index:       index,
		Enabled:     true,
		Action:      action,
		Protocol:    proto,
		IPVersion:   "both",
		Source:      unifi.PolicyEndpoint{ZoneName: src, AnyTarget: true, AnyPort: true},
		Destination: unifi.PolicyEndpoint{ZoneName: dst, AnyTarget: true, AnyPort: true},
	}
}

// sensorContainment evaluates the snapshot and returns the containment profile
// for the Sensors network ("s").
func sensorContainment(t *testing.T, s *unifi.Snapshot, c config.NetworkConfig) NetworkContainment {
	t.Helper()
	r := Evaluate(s, nil, c)
	for _, v := range r.Isolation.Containment {
		if v.NetworkID == "s" {
			return v
		}
	}
	t.Fatal("no containment output for explicitly configured Sensors")
	return NetworkContainment{}
}

// TestUDPAllowedOnOtherwiseBlockedBoundaries verifies that permitting UDP ahead
// of a catch-all block prevents Internet Egress and LAN Inbound from reporting
// "blocked".
func TestUDPAllowedOnOtherwiseBlockedBoundaries(t *testing.T) {
	s, c := dualStackContainmentSite()
	s.FirewallPolicies = []unifi.FirewallPolicy{
		zoneRule(1, "Hotspot", "External", "ALLOW", "udp"),
		zoneRule(2, "Hotspot", "External", "BLOCK", "all"),
		zoneRule(1, "Internal", "Hotspot", "ALLOW", "udp"),
		zoneRule(2, "Internal", "Hotspot", "BLOCK", "all"),
	}
	r := sensorContainment(t, s, c)
	if r.InternetEgress.State == "blocked" {
		t.Errorf("internet: all UDP is permitted; got %+v", r.InternetEgress)
	}
	if r.LANInbound.State == "blocked" {
		t.Errorf("inbound: all UDP is permitted; got %+v", r.LANInbound)
	}
}

// TestInboundSourcesAreOrderIndependent verifies that LAN Inbound containment
// evaluates every trusted source network rather than only the first network in
// snapshot order.
func TestInboundSourcesAreOrderIndependent(t *testing.T) {
	s, c := dualStackContainmentSite()
	allow := zoneRule(1, "Internal", "Hotspot", "ALLOW", "all")
	allow.Source.AnyTarget = false
	allow.Source.NetworkIDs = []string{"b"}
	s.FirewallPolicies = []unifi.FirewallPolicy{allow, zoneRule(2, "Internal", "Hotspot", "BLOCK", "all")}

	a := sensorContainment(t, s, c).LANInbound
	s.Networks[0], s.Networks[1] = s.Networks[1], s.Networks[0]
	b := sensorContainment(t, s, c).LANInbound
	if a.State != b.State {
		t.Fatalf("identical policy and identical VLANs; Office first: %+v; Lab first: %+v", a, b)
	}
}

// TestFlatInternalNetworkWithExplicitContainment verifies that a network named
// in IsolationIntent containment lists still receives a containment profile even
// when it resides in the Internal zone without IsolationEnabled.
func TestFlatInternalNetworkWithExplicitContainment(t *testing.T) {
	s, c := dualStackContainmentSite()
	s.Networks[2].ZoneName = "Internal"
	s.Networks[2].IsolationEnabled = false
	s.FirewallPolicies = []unifi.FirewallPolicy{zoneRule(1, "Internal", "External", "ALLOW", "all")}
	_ = sensorContainment(t, s, c)
}

// TestDualStackPeersWithIPv4OnlyDeny verifies that an IPv4-only switch deny ACL
// does not certify dual-stack wired peers as isolated when IPv6 remains allowed.
func TestDualStackPeersWithIPv4OnlyDeny(t *testing.T) {
	s, c := dualStackContainmentSite()
	s.Networks[2].IPv6Subnet = ""
	s.Devices = []unifi.Device{{
		Type:  "usw",
		MAC:   "00:00:5e:00:53:01",
		Ports: []unifi.SwitchPort{{PortIdx: 1, Up: true}, {PortIdx: 2, Up: true}},
	}}
	s.Clients = []unifi.Client{
		{MAC: "00:00:5e:00:53:02", IP: "198.51.100.11", IPv6: []string{"fe80::11"}, NetworkName: "Sensors", IsWired: true, SwitchMAC: s.Devices[0].MAC, SwitchPort: 1},
		{MAC: "00:00:5e:00:53:03", IP: "198.51.100.12", IPv6: []string{"fe80::12"}, NetworkName: "Sensors", IsWired: true, SwitchMAC: s.Devices[0].MAC, SwitchPort: 2},
	}
	s.SwitchACLs = []unifi.SwitchACL{{
		ID:          "v4",
		Name:        "deny ipv4",
		Enabled:     true,
		Action:      "BLOCK",
		IPVersion:   "ipv4",
		Protocol:    "all",
		NetworkIDs:  []string{"s"},
		Source:      unifi.PolicyEndpoint{AnyTarget: true, AnyPort: true},
		Destination: unifi.PolicyEndpoint{AnyTarget: true, AnyPort: true},
	}}
	_, _, findings := NewOracle(s, config.NetworkConfig{}).evaluatePeerContainmentAxis(s.Networks[2])
	f := findPeerGap(t, findings, "isolation-wired-sensors")
	if !strings.Contains(f.Evidence, "Switch L2/L3 Default permits IPv6") || strings.Contains(f.Evidence, "IPv4") || strings.Contains(f.Remediation.Summary, "IPv4") {
		t.Fatalf("incorrect family attribution: %+v", f)
	}
	r := sensorContainment(t, s, c)
	if r.Peers.State == "isolated" {
		t.Fatalf("IPv6 switched peers remain unrestricted: %+v", r.Peers)
	}
}

// TestWiredPeerACLUsesBothRealEndpoints verifies that directional switch ACLs
// between two wired peers are checked in both directions using each client's
// concrete MAC and IP addresses.
func TestWiredPeerACLUsesBothRealEndpoints(t *testing.T) {
	s, cfg := dualStackContainmentSite()
	const sw = "00:00:5e:00:53:01"
	a := unifi.Client{MAC: "00:00:5e:00:53:02", IP: "198.51.100.11", NetworkName: "Sensors", IsWired: true, SwitchMAC: sw, SwitchPort: 1}
	b := unifi.Client{MAC: "00:00:5e:00:53:03", IP: "198.51.100.12", NetworkName: "Sensors", IsWired: true, SwitchMAC: sw, SwitchPort: 2}
	s.Clients = []unifi.Client{a, b}
	s.Devices = []unifi.Device{{
		Type:  "usw",
		MAC:   sw,
		Ports: []unifi.SwitchPort{{PortIdx: 1, Up: true}, {PortIdx: 2, Up: true}},
	}}
	anyEP := unifi.PolicyEndpoint{AnyTarget: true, AnyPort: true}
	s.SwitchACLs = []unifi.SwitchACL{
		{
			ID:          "exception",
			Name:        "Return camera connection",
			Enabled:     true,
			Index:       1,
			Action:      "ALLOW",
			IPVersion:   "ipv4",
			Protocol:    "tcp",
			Source:      unifi.PolicyEndpoint{MACs: []string{b.MAC}, AnyPort: true},
			Destination: unifi.PolicyEndpoint{IPs: []string{a.IP}, Ports: []int{8554}},
			DeviceMACs:  []string{sw},
		},
		{
			ID:          "block",
			Name:        "Block other peers",
			Enabled:     true,
			Index:       2,
			Action:      "BLOCK",
			IPVersion:   "both",
			Protocol:    "all",
			Source:      anyEP,
			Destination: anyEP,
			DeviceMACs:  []string{sw},
		},
	}
	if p := sensorContainment(t, s, cfg).Peers; !p.Violation {
		t.Fatalf("missed reverse connection: %+v", p)
	}
	_, _, findings := NewOracle(s, config.NetworkConfig{}).evaluatePeerContainmentAxis(s.Networks[2])
	f := findPeerGap(t, findings, "isolation-wired-sensors")
	flow := "IPv4 TCP/8554 from " + b.IP + " ("
	if !strings.Contains(f.Evidence, flow) || !strings.Contains(f.Evidence, "to "+a.IP) ||
		!strings.Contains(f.Remediation.Summary, "Narrow Return camera connection") ||
		!slices.Equal(f.AffectedClientMACs, []string{a.MAC, b.MAC}) {
		t.Fatalf("missing directional ACL witness: %+v", f)
	}
	s.SwitchACLs[0].Destination.IPs = []string{"198.51.100.77"}
	if p := sensorContainment(t, s, cfg).Peers; p.Violation || p.State != "isolated" {
		t.Fatalf("unrelated exception affected cameras: %+v", p)
	}
}

// findPeerGap checks that a VLAN has exactly one primary finding for the kind.
func findPeerGap(t *testing.T, findings []checks.Finding, property string) checks.Finding {
	t.Helper()
	var matches []checks.Finding
	for _, f := range findings {
		if f.CheckID == "UB-UNIFI-ISO-SAME-VLAN" && f.Property == property {
			matches = append(matches, f)
		}
	}
	if len(matches) != 1 {
		t.Fatalf("expected one %s finding, got %+v", property, matches)
	}
	return matches[0]
}

// wiredPeerSite returns a dual-stack VLAN with one camera per physical port.
func wiredPeerSite(count int) *unifi.Snapshot {
	const sw = "00:00:5e:00:53:01"
	s := &unifi.Snapshot{
		Networks:          []unifi.Network{{ID: "c", Name: "Cameras", Subnet: "192.0.2.0/24", IPv6Subnet: "2001:db8::/64"}},
		Devices:           []unifi.Device{{MAC: sw, Name: "Network POE Switch", Type: "usw"}},
		SwitchACLCoverage: &unifi.SwitchACLCoverage{Status: "complete"},
	}
	for i := 1; i <= count; i++ {
		s.Devices[0].Ports = append(s.Devices[0].Ports, unifi.SwitchPort{PortIdx: i, Enabled: true, Up: true, MACTableCount: 1})
		s.Clients = append(s.Clients, unifi.Client{
			MAC: fmt.Sprintf("02:00:00:00:00:%02x", i), IP: fmt.Sprintf("192.0.2.%d", i+10),
			IPv6: []string{fmt.Sprintf("2001:db8::%x", i+10)}, NetworkName: "Cameras",
			Name: fmt.Sprintf("Camera %d", i), IsWired: true, SwitchMAC: sw, SwitchPort: i,
		})
	}
	return s
}

// TestSupplementedPeerACLs checks whether an exported rule changes the decision
// for two wired peers when part of the live custom ACL table is unreadable.
func TestSupplementedPeerACLs(t *testing.T) {
	s := wiredPeerSite(2)
	any := unifi.PolicyEndpoint{AnyTarget: true, AnyPort: true}
	s.SwitchACLs = []unifi.SwitchACL{
		{ID: "permit", Name: "Live allow", Enabled: true, RuleType: "IPV4", Index: 5, Action: "ALLOW", Source: any, Destination: any},
		{ID: "block", Enabled: true, RuleType: "IPV4", Index: 7, Action: "BLOCK", Source: unifi.PolicyEndpoint{AnyTarget: true, AnyPort: true, UnsupportedSelector: "acl.protocolFilter"}, Destination: any},
	}
	s.SwitchACLCoverage = &unifi.SwitchACLCoverage{Status: "partial", Reason: "acl.protocolFilter"}
	path := filepath.Join(t.TempDir(), "supplement.json")
	const block = `{"id":"block","enabled":true,"action":"BLOCK","source":{"any_target":true,"any_port":true},"destination":{"any_target":true,"any_port":true}}`
	if err := os.WriteFile(path, []byte(`{"switch_acls":[`+block+`]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := unifi.ApplySiteSupplement(s, path); err != nil {
		t.Fatal(err)
	}
	o := NewOracle(s, config.NetworkConfig{})
	c := o.Service(PositionForClient(s.Clients[0]), s.Clients[1], "tcp", 443, "ipv4")
	if c.Verdict != IsolationViolation || c.DecisiveRuleName != "Live allow" {
		t.Fatalf("peer verdict %s via %q, want violation via Live allow", c.Verdict, c.DecisiveRuleName)
	}
	cam := wiredPeerSite(2)
	cam.SwitchACLs = []unifi.SwitchACL{{ID: "block", Name: "Cam allow", Enabled: true, RuleType: "IPV4", Index: 5, Action: "ALLOW",
		Source: unifi.PolicyEndpoint{AnyTarget: true, AnyPort: true, UnsupportedSelector: "acl.protocolFilter"}, Destination: any}}
	cam.SwitchACLCoverage = &unifi.SwitchACLCoverage{Status: "partial", Reason: "acl.protocolFilter"}
	if err := unifi.ApplySiteSupplement(cam, path); err != nil {
		t.Fatal(err)
	}
	c = NewOracle(cam, config.NetworkConfig{}).Service(PositionForClient(cam.Clients[0]), cam.Clients[1], "tcp", 443, "ipv4")
	if cam.SwitchACLCoverage.Status != "partial" || c.Verdict != IsolationUnknown {
		t.Errorf("export conflicts with live allow: %s coverage, %s via %q", cam.SwitchACLCoverage.Status, c.Verdict, c.DecisiveRuleName)
	}
	scoped := wiredPeerSite(2)
	scoped.SwitchACLs = []unifi.SwitchACL{{ID: "block", Name: "Block lab", Enabled: true, RuleType: "IPV4", Action: "BLOCK",
		Source: unifi.PolicyEndpoint{AnyTarget: true, AnyPort: true, UnsupportedSelector: "acl.protocolFilter"}, Destination: any, NetworkIDs: []string{"lab"}}}
	scoped.SwitchACLCoverage = &unifi.SwitchACLCoverage{Status: "partial", Reason: "acl.protocolFilter"}
	if err := unifi.ApplySiteSupplement(scoped, path); err != nil {
		t.Fatal(err)
	}
	c = NewOracle(scoped, config.NetworkConfig{}).Service(PositionForClient(scoped.Clients[0]), scoped.Clients[1], "tcp", 443, "ipv4")
	if scoped.SwitchACLCoverage.Status != "partial" || c.Verdict != IsolationUnknown {
		t.Errorf("export widened lab scope: %s coverage, %s via %q", scoped.SwitchACLCoverage.Status, c.Verdict, c.DecisiveRuleName)
	}
	const deleted = `{"id":"deleted","name":"Deleted MAC block","rule_type":"MAC","enabled":true,"action":"BLOCK","source":{"any_target":true,"any_port":true},"destination":{"any_target":true,"any_port":true}}`
	if err := os.WriteFile(path, []byte(`{"switch_acls":[`+block+`,`+deleted+`]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := unifi.ApplySiteSupplement(s, path); err != nil {
		t.Fatal(err)
	}
	o = NewOracle(s, config.NetworkConfig{})
	c = o.Service(PositionForClient(s.Clients[0]), s.Clients[1], "tcp", 443, "ipv4")
	if s.SwitchACLCoverage.Status != "partial" || c.Verdict != IsolationUnknown {
		t.Fatalf("export with a deleted MAC rule: %s coverage, %s via %q", s.SwitchACLCoverage.Status, c.Verdict, c.DecisiveRuleName)
	}
}

// TestWiredPeerPortEvidence distinguishes a missing peer attachment from a
// second isolated port and preserves blocks proved by a switch ACL alone.
func TestWiredPeerPortEvidence(t *testing.T) {
	for _, missing := range []bool{false, true} {
		s := wiredPeerSite(1)
		s.Devices[0].Ports[0].IsolationUnknown = true
		if missing {
			s.Devices[0].Ports = nil
		}
		axis, cells, _ := NewOracle(s, config.NetworkConfig{}).evaluatePeerContainmentAxis(s.Networks[0])
		if axis.State != "unknown" || !strings.Contains(axis.Detail, "effective switch port settings") || !slices.ContainsFunc(cells, func(c IsolationCell) bool {
			return c.Verdict == IsolationUnknown && strings.Contains(c.MissingInput, "Effective switch port settings unavailable")
		}) {
			t.Errorf("missing port=%v: %+v, %+v", missing, axis, cells)
		}
	}
	for _, tc := range []struct {
		name          string
		clients       int
		first, second bool
		acl, state    string
	}{
		{"unobserved peer", 1, true, true, "", "unknown"},
		{"unobserved peer with ACL", 1, true, false, "all", "isolated"},
		{"unobserved peer with directional block", 1, true, false, "outbound", "unknown"},
		{"unverified global rules", 1, true, false, "custom MAC", "isolated"},
		{"single plain port", 1, false, true, "", "open"},
		{"two isolated ports", 2, true, true, "", "isolated"},
		{"plain peer port", 2, true, false, "", "open"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := wiredPeerSite(2)
			s.Clients = s.Clients[:tc.clients]
			s.Devices[0].Ports[0].Isolation, s.Devices[0].Ports[1].Isolation = tc.first, tc.second
			if tc.acl != "" {
				anyEP := unifi.PolicyEndpoint{AnyTarget: true, AnyPort: true}
				s.SwitchACLs = []unifi.SwitchACL{{ID: "deny-peers", RuleType: "MAC", Enabled: true, Action: "BLOCK", IPVersion: "both", Protocol: "all", Source: anyEP, Destination: anyEP}}
				if tc.acl == "outbound" {
					s.SwitchACLs[0].Source = unifi.PolicyEndpoint{MACs: []string{s.Clients[0].MAC}, AnyPort: true}
				} else if tc.acl == "custom MAC" {
					s.SwitchACLCoverage = &unifi.SwitchACLCoverage{Status: "partial", CustomTableComplete: true, Reason: "switch isolation settings are no longer current"}
				}
			}
			axis, cells, _ := NewOracle(s, config.NetworkConfig{}).evaluatePeerContainmentAxis(s.Networks[0])
			if axis.State != tc.state || axis.Violation != (tc.state == "open") {
				t.Errorf("peer containment = %+v, want %s", axis, tc.state)
			}
			if tc.state == "unknown" && !slices.ContainsFunc(cells, func(c IsolationCell) bool {
				return c.Verdict == IsolationUnknown && strings.Contains(c.MissingInput, "second wired peer port")
			}) {
				t.Errorf("missing peer attachment not identified: %+v", cells)
			}
			if tc.acl != "" && tc.state == "isolated" && !slices.ContainsFunc(cells, func(c IsolationCell) bool {
				return c.DecisiveRuleID == "deny-peers" && c.Verdict == IsolationBlockedOK
			}) {
				t.Errorf("missing verified switch ACL block: %+v", cells)
			}
		})
	}
}

// TestWiredPeerAttributionAndSummary reproduces the five-camera faceplate case.
// IPv4 and IPv6 share a single pair count and stable physical remediation list.
func TestWiredPeerAttributionAndSummary(t *testing.T) {
	s := wiredPeerSite(5)
	var macs []string
	for i, name := range []string{"Camera - Fence", "Camera - Street", "Camera - Terrace", "Camera - Garden", "Doorbell"} {
		s.Clients[i].Name = name
		s.Devices[0].Ports[i].Isolation = i >= 2
		macs = append(macs, s.Clients[i].MAC)
	}
	axis, _, findings := NewOracle(s, config.NetworkConfig{}).evaluatePeerContainmentAxis(s.Networks[0])
	f := findPeerGap(t, findings, "isolation-wired-cameras")
	wantPorts := []checks.SwitchPortRef{{SwitchMAC: s.Devices[0].MAC, PortIdx: 1}, {SwitchMAC: s.Devices[0].MAC, PortIdx: 2}}
	if !slices.Equal(f.AffectedClientMACs, macs) || !slices.Equal(f.AffectedSwitchPorts, wantPorts) {
		t.Fatalf("incorrect attribution: %+v", f)
	}
	if axis.State != "partial" || !axis.Violation || axis.Detail != "7 of 10 wired peer pairs permit traffic. Port isolation is off on Network POE Switch ports 1 and 2." {
		t.Fatalf("peer axis: %+v", axis)
	}
	if f.Evidence != "Switch Port Isolation is off on Network POE Switch ports 1 (Camera - Fence) and 2 (Camera - Street). Switch L2/L3 Default permits IPv4 and IPv6 traffic across 7 of 10 wired peer pairs." ||
		f.Remediation.Summary != "Enable Switch Port Isolation on Network POE Switch ports 1 and 2, or apply a Cameras peer isolation ACL covering IPv4 and IPv6." {
		t.Fatalf("unexpected operator copy: %s / %s", f.Evidence, f.Remediation.Summary)
	}
	slices.Reverse(s.Clients)
	slices.Reverse(s.Devices[0].Ports)
	next, _, nextFindings := NewOracle(s, config.NetworkConfig{}).evaluatePeerContainmentAxis(s.Networks[0])
	if next != axis || !reflect.DeepEqual(nextFindings, findings) {
		t.Fatal("controller ordering changed the peer summary")
	}
}

// TestGlobalDeviceIsolationPeerGap checks evidence and remediation for a
// switch carrying actual isolated peers, including crossings between AP uplinks.
func TestGlobalDeviceIsolationPeerGap(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		deviceIsolation, capable, excluded bool
	}{
		{"unsupported", true, false, false},
		{"unsupported and excluded", true, false, true},
		{"excluded", true, true, true},
		{"custom ACL unavailable", false, false, false},
	} {
		for _, path := range []string{"access", "wired uplink", "cross-ap"} {
			t.Run(tc.name+"/"+path, func(t *testing.T) {
				s := wiredPeerSite(2)
				sw := &s.Devices[0]
				sw.Name, sw.Model = "", "USW-Flex-Mini"
				if tc.capable {
					sw.Name, sw.Model = "Studio", "USW-Pro"
				}
				sw.SupportsGlobalACLs, sw.SupportsCustomMACACLs, sw.SupportsCustomIPACLs = new(tc.capable), new(tc.capable), new(tc.capable)
				s.SecuritySettings = &unifi.SiteSecuritySettings{}
				if tc.deviceIsolation {
					s.SecuritySettings.DeviceIsolationNetworkIDs = []string{"c"}
				}
				if tc.excluded {
					s.SecuritySettings.SwitchACLExclusions = []string{sw.MAC}
				}
				for i := range sw.Ports {
					sw.Ports[i].NativeNetworkID, sw.Ports[i].Forward = "c", "all"
				}
				if path == "wired uplink" {
					sw.Ports[0].IsUplink = true
				}
				property := "isolation-wired-cameras"
				if path == "cross-ap" {
					s.Clients = nil
					s.WLANs = []unifi.WLANConfig{{Enabled: true, L2Isolation: true, Name: "Patio", NetworkName: "Cameras"}}
					s.Devices = append(s.Devices, unifi.Device{Type: "uap", Name: "AP A", UplinkMAC: sw.MAC, UplinkPort: 1}, unifi.Device{Type: "uap", Name: "AP B", UplinkMAC: sw.MAC, UplinkPort: 2})
					property = "isolation-cross-ap-cameras"
				}
				matrix, findings, notes := EvaluateIsolation(s, nil, config.NetworkConfig{IsolatedVLANs: []string{"Cameras"}})
				f := findPeerGap(t, findings, property)
				reason := "USW-Flex-Mini does not support hardware switch ACLs."
				if tc.deviceIsolation {
					reason = "Device Isolation (ACL) is enabled for Cameras, but USW-Flex-Mini does not support the built-in switch ACLs."
				}
				if tc.capable {
					reason = "Device Isolation (ACL) is enabled for Cameras, but Studio is excluded from Global Switch Settings."
				}
				checkFix := func(summary string) {
					t.Helper()
					if strings.Contains(summary, "peer isolation ACL") || strings.Contains(summary, "Switch Exclusions") != tc.capable ||
						strings.Contains(summary, "Switch Port Isolation") != (path == "access") ||
						strings.Contains(summary, "AP uplink") != (!tc.capable && path == "cross-ap") {
						t.Errorf("unexpected remediation %q", summary)
					}
					if tc.capable && path == "access" && !strings.Contains(summary, "Remove Studio from Switch Exclusions, or enable Switch Port Isolation") {
						t.Errorf("missing alternative remediation in %q", summary)
					}
				}
				checkFix(f.Remediation.Summary)
				if !strings.Contains(f.Evidence, reason) || slices.Contains(f.Remediation.UniFiActions, "add_switch_l2_isolation_acl") {
					t.Fatalf("unexpected finding: %+v", f)
				}
				if path == "access" {
					want := []checks.SwitchPortRef{{SwitchMAC: sw.MAC, PortIdx: 1}, {SwitchMAC: sw.MAC, PortIdx: 2}}
					if !slices.Equal(f.AffectedSwitchPorts, want) || !slices.Contains(f.Remediation.UniFiActions, "enable_switch_port_isolation") {
						t.Errorf("default access ports lost their remediation: %+v", f)
					}
				}
				seen := 0
				for _, cell := range matrix.Cells {
					if cell.DecisiveRuleName != "Switch L2/L3 Default" || cell.SourceNetwork != cell.DestNetwork {
						continue
					}
					if !strings.Contains(cell.DecisiveReason, reason) {
						t.Errorf("cell evidence: %q", cell.DecisiveReason)
					}
					checkFix(cell.RecommendedFix)
					seen++
				}
				if seen != 2 {
					t.Errorf("got %d peer cells", seen)
				}
				for _, note := range notes {
					if strings.Contains(note.Title, "Device Isolation") {
						t.Errorf("duplicate hardware note: %+v", note)
					}
				}
			})
		}
	}
}

// TestIPv6PeerGapWithLinkLocalPolicy covers IPv6 on the local link when
// the only configured switch block and all observed client addresses are IPv4.
func TestIPv6PeerGapWithLinkLocalPolicy(t *testing.T) {
	s := wiredPeerSite(2)
	s.Networks[0].IPv6Subnet = ""
	for i := range s.Clients {
		s.Clients[i].IPv6 = nil
	}
	s.FirewallPolicies = []unifi.FirewallPolicy{{Name: "Allow Link-Local DHCPv6", Origin: "SYSTEM_DEFINED", Enabled: true, IPVersion: "ipv6",
		Source: unifi.PolicyEndpoint{ZoneName: "External", IPs: []string{"fe80::/10"}}, Destination: unifi.PolicyEndpoint{ZoneName: "Gateway"}}}
	anyEndpoint := unifi.PolicyEndpoint{AnyTarget: true, AnyPort: true}
	s.SwitchACLs = []unifi.SwitchACL{{ID: "block-v4", Enabled: true, Action: "BLOCK", RuleType: "IPV4", IPVersion: "ipv4", Source: anyEndpoint, Destination: anyEndpoint}}
	o := NewOracle(s, config.NetworkConfig{})
	_, cells, findings := o.evaluatePeerContainmentAxis(s.Networks[0])
	if !slices.Equal(o.Families(s.Clients[0]), []string{"ipv4", "ipv6"}) || len(cells) != 2 ||
		cells[0].IPFamily != "ipv4" || cells[0].Verdict != IsolationBlockedOK || cells[1].IPFamily != "ipv6" || cells[1].Verdict != IsolationViolation {
		t.Fatalf("unexpected peer paths: %+v", cells)
	}
	f := findPeerGap(t, findings, "isolation-wired-cameras")
	if !strings.Contains(f.Evidence, "permits IPv6 traffic") || strings.Contains(f.Evidence, "permits IPv4") {
		t.Fatal(f.Evidence)
	}
}

// TestPeersOnlyIsolation follows a trusted VLAN with two wired clients through
// the full report. Only verified switch hardware can settle its default path.
func TestPeersOnlyIsolation(t *testing.T) {
	s := wiredPeerSite(2)
	n := &s.Networks[0]
	n.Name, n.ZoneName = "Office", "Internal"
	for i := range s.Clients {
		s.Clients[i].NetworkID, s.Clients[i].NetworkName = n.ID, n.Name
	}
	s.SecuritySettings = &unifi.SiteSecuritySettings{DeviceIsolationNetworkIDs: []string{n.ID}}
	for _, cap := range []*bool{nil, new(true), new(false)} {
		s.Devices[0].SupportsGlobalACLs = cap
		unifi.SyncGlobalSwitchACLs(s)
		report := Evaluate(s, nil, config.NetworkConfig{TrustedVLANs: []string{n.Name}})
		containment := report.Isolation.Containment
		if len(containment) != 1 || containment[0].ArchetypeReason != "Device Isolation (ACL)" ||
			containment[0].LANEgress.State != "" || containment[0].LANInbound.State != "" || containment[0].InternetEgress.State != "" {
			t.Fatalf("unexpected policy for trusted VLAN: %+v", containment)
		}
		want := IsolationUnknown
		if cap != nil && *cap {
			want = IsolationBlockedOK
		} else if cap != nil {
			want = IsolationViolation
		}
		count := 0
		for _, c := range report.Isolation.Cells {
			if c.PathKind != "wired-same-vlan" {
				continue
			}
			count++
			if c.Verdict != want || c.SourceNetwork != n.Name || c.DestNetwork != n.Name ||
				(cap == nil && (!strings.Contains(c.MissingInput, "Device Isolation (ACL) is enabled for Office") || !strings.Contains(c.MissingInput, "capability could not be verified") || c.RecommendedFix != "")) {
				t.Errorf("want %s: %+v", want, c)
			}
		}
		found := slices.ContainsFunc(report.Findings, func(f checks.Finding) bool { return f.Property == "isolation-wired-office" })
		if count != 2 || found != (want == IsolationViolation) {
			t.Errorf("%s: got %d cells, peer finding=%t", want, count, found)
		}
	}
}

// TestSwitchIsolationNotes reports only carried VLANs and ports, including
// enabled ports with no active link and trunks with exclusion-only membership.
func TestSwitchIsolationNotes(t *testing.T) {
	s := &unifi.Snapshot{
		SwitchACLCoverage: &unifi.SwitchACLCoverage{Status: "complete"},
		Networks:          []unifi.Network{{ID: "a", Name: "Guest"}, {ID: "b", Name: "Cameras"}, {ID: "c", Name: "Lab"}},
		SecuritySettings:  &unifi.SiteSecuritySettings{DeviceIsolationNetworkIDs: []string{"b", "a", "missing-id"}},
	}
	ports := []unifi.SwitchPort{
		{PortIdx: 12, Enabled: true, NativeNetworkID: "a"},
		{PortIdx: 3, Enabled: true, NativeNetworkName: "Cameras", Forward: "native"},
		{PortIdx: 8, Enabled: true, TaggedVLANMgmt: "custom", TaggedNetworkIDs: []string{"b"}, ExcludedNetworkIDs: []string{"b"}},
		{PortIdx: 7, Enabled: true, TaggedVLANMgmt: "custom", ExcludedNetworkIDs: []string{"a"}},
		{PortIdx: 1, Enabled: true, TaggedVLANMgmt: "custom", TaggedNetworkIDs: []string{"a"}},
		{PortIdx: 6, Enabled: true, Forward: "all"},
		{PortIdx: 11, Enabled: true, Forward: "all", IsUplink: true},
		{PortIdx: 2, Forward: "all", NativeNetworkID: "b"},
		{PortIdx: 4, Enabled: true, TaggedVLANMgmt: "custom", TaggedNetworkIDs: []string{}},
		{PortIdx: 5, Enabled: true, TaggedVLANUnknown: true, Forward: "all"},
		{PortIdx: 9, Enabled: true, NativeNetworkID: "c", NativeNetworkName: "Cameras", Forward: "native"},
	}
	for i, typ := range []string{"USW", "usw", "usw", "uap", "udm", "usw", "usw"} {
		s.Devices = append(s.Devices, unifi.Device{Type: typ, Name: fmt.Sprintf("Switch %d", i), Model: "USW-Flex-Mini", MAC: fmt.Sprintf("02:00:00:00:00:%02x", i), SupportsGlobalACLs: new(false), Ports: ports})
	}
	s.Devices[1].SupportsGlobalACLs = new(true)
	s.SecuritySettings.SwitchACLExclusions = []string{s.Devices[0].MAC, s.Devices[1].MAC}
	s.Devices[1].Ports = ports[:1]
	s.Devices[2].SupportsGlobalACLs = nil
	s.Devices[5].SupportsGlobalACLs = new(true)
	s.Devices[6].Ports = ports[6:]
	containment, cells, _, notes := NewOracle(s, config.NetworkConfig{}).evaluateNetworkContainment(nil, nil, nil, nil, nil)
	if len(containment) != 2 || len(cells) != 0 {
		t.Errorf("peer-only policy evaluated unrelated boundaries: %+v", cells)
	}
	if len(notes) != 2 {
		t.Fatalf("expected one note per affected switch, got %+v", notes)
	}
	if n := notes[0]; n.Severity != checks.SeverityInfo || n.Title != "Switch 0 (USW-Flex-Mini) cannot enforce Device Isolation (ACL)" ||
		n.Detail != "Device Isolation (ACL) is enabled for Cameras and Guest, but Switch 0 does not support the built-in switch ACLs. This affects enabled ports #1, #3, +3 more ports. Restrict its ports or uplink to trusted VLANs, or use Switch Port Isolation on access ports if you attach isolated devices." {
		t.Errorf("hardware note: %+v", n)
	}
	if n := notes[1]; n.Severity != checks.SeverityInfo || n.Title != "Switch 1 is excluded from Global Switch Settings (Device Isolation ACL)" ||
		n.Detail != "Device Isolation (ACL) is enabled for Guest, but Switch 1 is in Switch Exclusions. This affects enabled port #12. Remove the switch from Switch Exclusions or restrict its carried VLANs." {
		t.Errorf("exclusion note: %+v", n)
	}
	s.Clients = []unifi.Client{{NetworkID: "a", SwitchMAC: s.Devices[0].MAC, SwitchPort: 12, IsWired: true}}
	_, _, _, notes = NewOracle(s, config.NetworkConfig{}).evaluateNetworkContainment(nil, nil, nil, nil, nil)
	if len(notes) != 2 || !strings.Contains(notes[0].Detail, "enabled for Cameras,") || strings.Contains(notes[0].Detail, "Guest") {
		t.Errorf("a Guest violation suppressed another VLAN's limitation: %+v", notes)
	}
	// Phones can still join the isolated VLAN when the general tagged policy blocks all VLANs.
	s.Devices[1].Ports = []unifi.SwitchPort{{PortIdx: 13, Enabled: true, NativeNetworkID: "c", VoiceNetworkID: "a", TaggedVLANMgmt: "block_all"}}
	voiceNotes := NewOracle(s, config.NetworkConfig{}).switchIsolationNotes(nil)
	if !slices.ContainsFunc(voiceNotes, func(n PostureNote) bool {
		return strings.Contains(n.Detail, "enabled for Guest,") && strings.Contains(n.Detail, "enabled port #13.")
	}) {
		t.Errorf("missing voice VLAN isolation note: %+v", voiceNotes)
	}
	s.SecuritySettings.DeviceIsolationNetworkIDs = nil
	if notes := NewOracle(s, config.NetworkConfig{}).switchIsolationNotes(nil); len(notes) != 0 {
		t.Fatal(notes)
	}
}

// TestPeerRuleSummaries keeps the two directions and families associated with
// their own rules, even when the first direction already establishes exposure.
func TestPeerRuleSummaries(t *testing.T) {
	s := wiredPeerSite(2)
	for i, cl := range s.Clients {
		rule := fmt.Sprintf("Allow peer %d", i+1)
		s.SwitchACLs = append(s.SwitchACLs, unifi.SwitchACL{
			ID: rule, Name: rule, Enabled: true, Action: "ALLOW", IPVersion: "ipv4", Protocol: "all",
			Source:      unifi.PolicyEndpoint{MACs: []string{cl.MAC}, AnyPort: true},
			Destination: unifi.PolicyEndpoint{AnyTarget: true, AnyPort: true},
		})
	}
	_, cells, findings := NewOracle(s, config.NetworkConfig{}).evaluatePeerContainmentAxis(s.Networks[0])
	f := findPeerGap(t, findings, "isolation-wired-cameras")
	if len(cells) != 2 || !strings.Contains(f.Evidence, "Allow peer 1 on Network POE Switch permits IPv4") ||
		!strings.Contains(f.Evidence, "Allow peer 2 on Network POE Switch permits IPv4") ||
		!strings.Contains(f.Evidence, "Switch L2/L3 Default on Network POE Switch permits IPv6") ||
		strings.Contains(f.Evidence, "permits IPv4 and IPv6") {
		t.Fatalf("rule, family or direction lost: %s", f.Evidence)
	}
}

// TestSharedWiredPeerCoverage separates the upstream crossing from uncertainty
// about traffic forwarded locally behind a shared access socket.
func TestSharedWiredPeerCoverage(t *testing.T) {
	for _, tc := range []struct{ macs, attached int }{{3, 1}, {1, 3}, {3, 3}} {
		t.Run(fmt.Sprintf("%d-macs-%d-clients", tc.macs, tc.attached), func(t *testing.T) {
			s := wiredPeerSite(1 + tc.attached)
			for i := range s.Clients {
				s.Devices[0].Ports[i].Isolation = true
				if i > 0 {
					s.Clients[i].SwitchPort = 2
				}
			}
			s.Devices[0].Ports[1].MACTableCount = tc.macs
			axis, cells, findings := NewOracle(s, config.NetworkConfig{}).evaluatePeerContainmentAxis(s.Networks[0])
			unknown, blocked := 0, 0
			for _, c := range cells {
				switch c.Verdict {
				case IsolationUnknown:
					unknown++
					if !strings.Contains(c.MissingInput, "Network POE Switch port 2") {
						t.Fatalf("unattributed downstream gap: %+v", c)
					}
				case IsolationBlockedOK:
					blocked++
				}
			}
			if len(findings) != 0 || axis.State != "partial" || axis.Violation || unknown != 1 || blocked != tc.attached {
				t.Fatalf("shared socket incorrectly changed upstream verdict: %+v, cells %+v", axis, cells)
			}
		})
	}
}

// TestWiFiPeerRemediation keeps AP trunks out of port attribution and prevents
// offering an isolated wired socket as a complete fix when its AP peer is open.
func TestWiFiPeerRemediation(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		wiredOn, apOn, infra bool
		wantPort, portFix    bool
	}{
		{"both off", false, false, false, true, false},
		{"only wired off", false, true, false, true, true},
		{"only AP off", true, false, false, false, false},
		{"learned behind infrastructure", false, false, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := wiredPeerSite(1)
			sw := &s.Devices[0]
			sw.Ports[0].Isolation = tc.wiredOn
			for _, idx := range []int{9, 10} {
				sw.Ports = append(sw.Ports, unifi.SwitchPort{PortIdx: idx, Isolation: tc.apOn, TaggedVLANMgmt: "auto", MACTableCount: 12})
			}
			s.Devices = append(s.Devices,
				unifi.Device{Type: "uap", MAC: "02:00:00:01:00:09", UplinkMAC: sw.MAC, UplinkPort: 9, Name: "AP A"},
				unifi.Device{Type: "uap", MAC: "02:00:00:01:00:10", UplinkMAC: sw.MAC, UplinkPort: 10, Name: "AP B"})
			if tc.infra {
				s.Clients[0].SwitchPort = 9
			}
			s.Clients = append(s.Clients, unifi.Client{MAC: "02:00:00:02:00:11", APMAC: s.Devices[1].MAC, NetworkName: "Cameras"})
			s.WLANs = []unifi.WLANConfig{{Name: "Patio", NetworkName: "Cameras", Enabled: true}}
			axis, cells, findings := NewOracle(s, config.NetworkConfig{}).evaluatePeerContainmentAxis(s.Networks[0])
			if strings.Contains(axis.Detail, "Downstream") {
				t.Fatalf("AP trunk treated as a shared access socket: %+v", axis)
			}
			mixed := findPeerGap(t, findings, "isolation-mixed-cameras")
			var want []checks.SwitchPortRef
			if tc.wantPort {
				want = []checks.SwitchPortRef{{SwitchMAC: sw.MAC, PortIdx: 1}}
			}
			if !slices.Equal(mixed.AffectedSwitchPorts, want) || !slices.Equal(mixed.AffectedClientMACs, []string{s.Clients[0].MAC}) ||
				slices.Contains(mixed.Remediation.UniFiActions, "enable_switch_port_isolation") != tc.portFix ||
				strings.Contains(mixed.Remediation.Summary, "Enable Switch Port Isolation") != tc.portFix {
				t.Fatalf("wrong mixed attribution or fix: %+v", mixed)
			}
			for _, c := range cells {
				if c.PathKind == "mixed-same-vlan" && c.Verdict == IsolationViolation &&
					strings.Contains(c.RecommendedFix, "Enable Switch Port Isolation") != tc.portFix {
					t.Fatalf("wrong matrix remediation: %+v", c)
				}
			}
			if !tc.apOn {
				f := findPeerGap(t, findings, "isolation-cross-ap-cameras")
				if len(f.AffectedClientMACs)+len(f.AffectedSwitchPorts) != 0 || !slices.Equal(f.Remediation.UniFiActions, []string{"add_switch_l2_isolation_acl"}) {
					t.Fatalf("cross-AP gap escaped the VLAN: %+v", f)
				}
			}
			s.Clients = nil
			_, _, findings = NewOracle(s, config.NetworkConfig{}).evaluatePeerContainmentAxis(s.Networks[0])
			f := findPeerGap(t, findings, "isolation-same-ap-cameras")
			if f.Evidence != "Client Device Isolation is off on SSID Patio." || f.Remediation.Summary != "Enable Client Device Isolation on Patio." ||
				len(f.AffectedClientMACs)+len(f.AffectedSwitchPorts) != 0 {
				t.Fatalf("wrong same-AP finding without active clients: %+v", f)
			}
		})
	}
}

// TestPeerSummaryBounds checks the display limit independently of attribution
// and ensures a truncated pair search still surfaces its missing coverage.
func TestPeerSummaryBounds(t *testing.T) {
	s := wiredPeerSite(20)
	for i := range s.Clients {
		s.Clients[i].Name = strings.Repeat("x", 100)
	}
	axis, _, findings := NewOracle(s, config.NetworkConfig{}).evaluatePeerContainmentAxis(s.Networks[0])
	f := findPeerGap(t, findings, "isolation-wired-cameras")
	if len(f.AffectedClientMACs) != 20 || len(f.AffectedSwitchPorts) != 20 || !strings.Contains(f.Evidence, "190 of 190 wired peer pairs") ||
		!strings.Contains(f.Evidence, "+14 more ports") || !strings.Contains(f.Remediation.Summary, "+14 more ports") ||
		!strings.Contains(axis.Detail, "+18 more ports") || strings.Contains(f.Evidence, strings.Repeat("x", 65)) ||
		strings.Count(f.Evidence, "Switch L2/L3 Default") != 1 || len(f.Evidence) > 700 {
		t.Fatalf("unbounded or incomplete summary: %+v, %s", f, axis.Detail)
	}
	// Many distinct rule and SSID names must respect the same display bound.
	for i, cl := range s.Clients {
		name := fmt.Sprintf("Allow %02d", i+1)
		s.SwitchACLs = append(s.SwitchACLs, unifi.SwitchACL{
			ID: name, Name: name, Enabled: true, Action: "ALLOW", IPVersion: "both", Protocol: "all",
			Source:      unifi.PolicyEndpoint{MACs: []string{cl.MAC}, AnyPort: true},
			Destination: unifi.PolicyEndpoint{AnyTarget: true, AnyPort: true},
		})
		s.WLANs = append(s.WLANs, unifi.WLANConfig{Name: fmt.Sprintf("SSID %02d", i+1), Enabled: true, NetworkName: "Cameras"})
	}
	_, _, findings = NewOracle(s, config.NetworkConfig{}).evaluatePeerContainmentAxis(s.Networks[0])
	f = findPeerGap(t, findings, "isolation-wired-cameras")
	if !strings.Contains(f.Evidence, "+14 more rules") || !strings.Contains(f.Remediation.Summary, "+14 more rules") {
		t.Fatalf("rule display limit missing: %+v", f)
	}
	f = findPeerGap(t, findings, "isolation-same-ap-cameras")
	if !strings.Contains(f.Evidence, "+14 more SSIDs") || !strings.Contains(f.Remediation.Summary, "+14 more SSIDs") {
		t.Fatalf("SSID display limit missing: %+v", f)
	}
	s = wiredPeerSite(65)
	for i := range s.Devices[0].Ports {
		s.Devices[0].Ports[i].Isolation = i != 0
	}
	axis, _, findings = NewOracle(s, config.NetworkConfig{}).evaluatePeerContainmentAxis(s.Networks[0])
	f = findPeerGap(t, findings, "isolation-wired-cameras")
	if !strings.Contains(f.Evidence, "64 of 2048 evaluated wired peer pairs") || !strings.Contains(axis.Detail, "limit reached") || !axis.Violation {
		t.Fatalf("lost partial coverage: %+v, %s", f, axis.Detail)
	}
}

// TestApprovedInboundParity keeps the raw family mismatch visible and uses
// the first unapproved permit for every escalation of the inbound boundary.
func TestApprovedInboundParity(t *testing.T) {
	for _, strict := range []bool{false, true} {
		for _, other := range []string{"blocked", "allowed", "unknown"} {
			t.Run(fmt.Sprintf("strict=%t/%s", strict, other), func(t *testing.T) {
				s, cfg := dualStackContainmentSite()
				cfg.TrustedVLANs = []string{"Office"}
				s.Networks = slices.Delete(s.Networks, 1, 2)
				if !strict {
					cfg.IsolationPolicy.StrictInboundVLANs = nil
				}
				p := zoneRule(1, "Internal", "Hotspot", "ALLOW", "tcp")
				p.Name, p.ID, p.IPVersion = "Admin SSH", "admin", "ipv4"
				p.Destination.AnyPort, p.Destination.Ports = false, []int{22}
				s.FirewallPolicies = []unifi.FirewallPolicy{p, zoneRule(3, "Internal", "Hotspot", "BLOCK", "all")}
				cfg.IsolationPolicy.ApprovedPaths = []config.ApprovedPath{{Name: "Maintenance", SourceZone: "Office", DestZone: "Sensors", Transport: "tcp", Port: 22, PolicyName: p.Name}}
				if other != "blocked" {
					p.Name, p.ID, p.Index, p.Destination.Ports = "Second permit", "second", 2, []int{23}
					if other == "unknown" {
						p.Schedule = "weekdays"
					}
					s.FirewallPolicies = append(s.FirewallPolicies, p)
				}
				matrix, findings, _ := EvaluateIsolation(s, nil, cfg)
				axis := matrix.Containment[0].LANInbound
				wantHigh := other == "allowed"
				if axis.Violation != wantHigh || (other == "blocked" && axis.State != "partial") || (other == "unknown" && axis.State != "unknown") {
					t.Fatalf("unexpected inbound axis %+v", axis)
				}
				gotHigh := false
				for _, f := range findings {
					if f.CheckID == "UB-UNIFI-ISO-INBOUND-LEAK" {
						gotHigh = true
						if f.EffectiveSeverity != checks.SeverityHigh || f.Port != 23 || !strings.Contains(f.Evidence, "Second permit") {
							t.Fatal(f)
						}
					}
				}
				wantVerdict := map[string]IsolationVerdict{"allowed": IsolationViolation, "blocked": IsolationApproved, "unknown": IsolationUnknown}[other]
				if gotHigh != wantHigh || !slices.ContainsFunc(matrix.Cells, func(c IsolationCell) bool {
					return c.DestFunction == "lan-inbound" && c.IPFamily == "ipv4" && c.Verdict == wantVerdict &&
						(!wantHigh || (c.Port == 23 && c.DecisiveRuleID == "second"))
				}) {
					t.Fatalf("HIGH = %t, inbound cells = %+v", gotHigh, matrix.Cells)
				}
			})
		}
	}
}

// TestPeerPathAcrossSSIDs checks station isolation on a PPSK-assigned VLAN
// through the public oracle and the containment matrix.
func TestPeerPathAcrossSSIDs(t *testing.T) {
	const ap = "02:00:00:00:01:aa"
	for _, tc := range []struct {
		name, other                                      string
		enabled, ppsk, visible, srcIsolated, dstIsolated bool
		want                                             IsolationVerdict
	}{
		{"same SSID", "Shared", true, true, true, true, true, IsolationBlockedOK},
		{"isolated SSIDs", "Second", true, true, true, true, true, IsolationUnknown},
		{"unisolated source", "Second", true, true, true, false, true, IsolationViolation},
		{"unisolated destination", "Second", true, true, true, true, false, IsolationViolation},
		{"unisolated pair", "Second", true, true, true, false, false, IsolationViolation},
		{"disabled SSID", "Second", false, true, true, true, true, IsolationUnknown},
		{"unassigned VLAN", "Second", true, false, true, true, true, IsolationUnknown},
		{"SSID absent", "", true, true, true, true, true, IsolationUnknown},
		{"isolated SSIDs during WLAN outage", "Second", true, true, false, true, true, IsolationUnknown},
		{"unisolated destination during WLAN outage", "Second", true, true, false, true, false, IsolationViolation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := wiredPeerSite(2)
			s.Visibility = &unifi.SiteVisibility{WLANsAvailable: tc.visible}
			s.WLANs = []unifi.WLANConfig{
				{Name: "Shared", Enabled: true, IsGuest: true, L2Isolation: tc.srcIsolated, NetworkID: "primary", PPSKEnabled: true, PPSKNetworkIDs: []string{"c"}},
				{Name: "Second", Enabled: tc.enabled, L2Isolation: tc.dstIsolated, NetworkID: "primary", PPSKEnabled: tc.ppsk, PPSKNetworkIDs: []string{"c"}},
			}
			for i := range s.Clients {
				c := &s.Clients[i]
				c.IsWired, c.APMAC, c.ESSID, c.SwitchMAC, c.SwitchPort = false, ap, "Shared", "", 0
			}
			s.Clients[1].ESSID = tc.other
			o := NewOracle(s, config.NetworkConfig{})
			cell := o.Service(PositionForClient(s.Clients[0]), s.Clients[1], "tcp", 443, "ipv4")
			if cell.Verdict != tc.want || !slices.Equal(cell.EnforcerMACs, []string{ap}) {
				t.Fatalf("unexpected peer path: %+v", cell)
			}
			if tc.name == "isolated SSIDs" {
				ax, _, findings := o.evaluatePeerContainmentAxis(s.Networks[0])
				if cell.PathKind != "same-ap-cross-ssid" || cell.Enforcer != "Shared / Second" || cell.Effective != "unknown" || cell.MissingInput == "" ||
					!strings.Contains(cell.DecisiveReason, "Client Device Isolation") || !strings.Contains(cell.RecommendedFix, "separate VLANs") ||
					ax.Violation || ax.State != "partial" || !strings.Contains(ax.Detail, "cross-SSID AP isolation enforcement") || len(findings) != 0 {
					t.Fatalf("cross-SSID uncertainty lost: %+v %+v", cell, ax)
				}
			}
			if tc.want == IsolationViolation {
				ax, cells, findings := o.evaluatePeerContainmentAxis(s.Networks[0])
				if !strings.Contains(cell.RecommendedFix, "separate VLANs") || !ax.Violation ||
					!slices.ContainsFunc(cells, func(c IsolationCell) bool { return c.PathKind == cell.PathKind && c.Verdict == tc.want }) ||
					!slices.ContainsFunc(findings, func(f checks.Finding) bool { return strings.Contains(f.Remediation.Summary, "separate VLANs") }) {
					t.Fatalf("cross-SSID evidence missing: %+v %v", ax, findings)
				}
			}
			if role, _, _ := classifyIsolatedArchetype(s, s.Networks[0], config.IsolationIntent{}); role != "guest" {
				t.Errorf("PPSK captive portal role = %q", role)
			}
		})
	}
}

// TestPeerAPBroadcastScope checks mixed and cross-AP paths with observed,
// configured and unavailable broadcast membership on the secondary VLAN.
func TestPeerAPBroadcastScope(t *testing.T) {
	const ap1, ap2 = "02:00:00:00:01:ab", "02:00:00:00:01:bc"
	for _, tc := range []struct {
		name              string
		ssids, ids, group []string
		associated, cross bool
	}{
		{name: "unknown fallback", cross: true},
		{name: "different live SSID", ssids: []string{"Other"}},
		{name: "active WLAN ID", ids: []string{"w"}, cross: true},
		{name: "active SSID", ssids: []string{"Shared"}, cross: true},
		{name: "no active VAPs", ssids: []string{}},
		{name: "group excludes AP", group: []string{ap1}},
		{name: "group includes AP", group: []string{ap1, ap2}, cross: true},
		{name: "association overrides stale scope", ssids: []string{"Other"}, group: []string{ap1}, associated: true, cross: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := wiredPeerSite(3)
			s.Clients = s.Clients[:1]
			s.Devices = append(s.Devices, unifi.Device{Type: "uap", MAC: ap1, UplinkMAC: s.Devices[0].MAC, UplinkPort: 2, BroadcastSSIDs: []string{"Shared"}},
				unifi.Device{Type: "uap", MAC: ap2, UplinkMAC: s.Devices[0].MAC, UplinkPort: 3, BroadcastSSIDs: tc.ssids, BroadcastWLANIDs: tc.ids})
			s.WLANs = []unifi.WLANConfig{{ID: "w", Name: "Shared", Enabled: true, NetworkID: "primary", PPSKEnabled: true, PPSKNetworkIDs: []string{"c"}, BroadcastAPMACs: tc.group},
				{Name: "Other", Enabled: true, NetworkID: "elsewhere"}, {Name: "Other", NetworkID: "c"}}
			s.Clients = append(s.Clients, unifi.Client{NetworkID: "c", APMAC: ap1, ESSID: "Shared"})
			if tc.associated {
				s.Clients = append(s.Clients, unifi.Client{NetworkID: "c", APMAC: ap2})
			}
			o := NewOracle(s, config.NetworkConfig{})
			_, cells, _ := o.evaluatePeerContainmentAxis(s.Networks[0])
			has := func(kind string) bool {
				return slices.ContainsFunc(cells, func(c IsolationCell) bool { return c.PathKind == kind })
			}
			if !has("same-ap-wifi") || !has("mixed-same-vlan") || has("cross-ap-wifi") != tc.cross {
				t.Errorf("cross AP = %t, mixed = %t", has("cross-ap-wifi"), has("mixed-same-vlan"))
			}
		})
	}
}

// TestPeerWLANScope resolves duplicate names using AP groups and fails open on ambiguous isolation settings.
func TestPeerWLANScope(t *testing.T) {
	const ap, other = "02:00:00:00:00:a1", "02:00:00:00:00:a2"
	s := wiredPeerSite(2)
	s.Devices = []unifi.Device{{MAC: ap, Type: "uap", BroadcastSSIDs: []string{"Shared"}}}
	s.WLANs = []unifi.WLANConfig{
		{ID: "elsewhere", Name: "Shared", Enabled: true, NetworkID: "c", BroadcastAPMACs: []string{other}},
		{ID: "here", Name: "Shared", Enabled: true, NetworkID: "c", L2Isolation: true, BroadcastAPMACs: []string{ap}},
	}
	for i := range s.Clients {
		cl := &s.Clients[i]
		cl.IsWired, cl.APMAC, cl.ESSID, cl.SwitchMAC, cl.SwitchPort = false, ap, "Shared", "", 0
	}
	for _, overlap := range []bool{false, true} {
		want := IsolationBlockedOK
		if overlap {
			s.WLANs[0].BroadcastAPMACs = []string{ap, other}
			want = IsolationViolation
		}
		for range 2 {
			cell := NewOracle(s, config.NetworkConfig{}).Service(PositionForClient(s.Clients[0]), s.Clients[1], "tcp", 443, "ipv4")
			if cell.Verdict != want {
				t.Fatalf("overlap=%v: %+v", overlap, cell)
			}
			slices.Reverse(s.WLANs)
		}
	}
}

// TestPeerCrossSSIDThirdUnisolated checks every observed broadcast for an unisolated witness.
func TestPeerCrossSSIDThirdUnisolated(t *testing.T) {
	const ap = "02:00:00:00:00:a1"
	s := wiredPeerSite(0)
	s.Devices = []unifi.Device{{MAC: ap, Type: "uap"}}
	for _, name := range []string{"A", "B", "C"} {
		s.WLANs = append(s.WLANs, unifi.WLANConfig{Name: name, NetworkID: "c", Enabled: true, L2Isolation: name != "C"})
		s.Clients = append(s.Clients, unifi.Client{ESSID: name, APMAC: ap, NetworkID: "c"})
	}
	_, cells, fs := NewOracle(s, config.NetworkConfig{}).evaluatePeerContainmentAxis(s.Networks[0])
	if !slices.ContainsFunc(cells, func(c IsolationCell) bool {
		return c.PathKind == "same-ap-cross-ssid" && c.Verdict == IsolationViolation
	}) ||
		!slices.ContainsFunc(fs, func(f checks.Finding) bool { return strings.HasPrefix(f.Property, "isolation-cross-ssid-") }) {
		t.Fatalf("missing cross-SSID gap: %+v", cells)
	}
}

// TestPeerHiddenPPSKAssignments covers VLANs outside the SSID's visible primary assignment.
func TestPeerHiddenPPSKAssignments(t *testing.T) {
	s := wiredPeerSite(0)
	s.WLANs = []unifi.WLANConfig{{Name: "Known", NetworkID: "c", Enabled: true, L2Isolation: true}, {Name: "Shared", NetworkID: "other", Enabled: true, PPSKEnabled: true, PPSKNetworksUnknown: true}}
	for _, enabled := range []bool{true, false} {
		s.WLANs[1].Enabled = enabled
		axis, cells, fs := NewOracle(s, config.NetworkConfig{}).evaluatePeerContainmentAxis(s.Networks[0])
		hidden := slices.ContainsFunc(cells, func(c IsolationCell) bool {
			return c.Verdict == IsolationUnknown && c.PathKind == "peer-attachment" && strings.Contains(c.MissingInput, "Shared")
		})
		if hidden != enabled || strings.Contains(axis.Detail, "PPSK VLAN assignments") != enabled || (axis.State == "partial") != enabled || len(fs) > 0 {
			t.Fatalf("enabled=%v: %+v %+v", enabled, axis, cells)
		}
	}
}

// TestThirdPartyRouting checks both directions through service, boundary and containment evaluation.
func TestThirdPartyRouting(t *testing.T) {
	a := unifi.Network{ID: "guest", Name: "Guests", Purpose: "VLAN-ONLY", ZoneName: "Hotspot", Subnet: "192.0.2.1/24", IsolationEnabled: true, InternetAccessEnabled: new(false)}
	b := unifi.Network{ID: "office", Name: "Office", ZoneName: "Internal", Subnet: "198.51.100.1/24"}
	s := &unifi.Snapshot{Networks: []unifi.Network{a, b}, Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true}}
	o := NewOracle(s, config.NetworkConfig{})
	hosts := []unifi.Client{{NetworkID: a.ID, IP: "192.0.2.10"}, {NetworkID: b.ID, IP: "198.51.100.10"}}
	check := func(c IsolationCell) {
		t.Helper()
		if c.Verdict != IsolationUnknown || c.Effective != "unknown" || !strings.Contains(c.MissingInput, "Third-Party Gateway") {
			t.Error(c)
		}
	}
	for i, src := range hosts {
		check(o.Service(PositionForClient(src), hosts[1-i], "tcp", 443, "ipv4"))
		check(o.AnyPort(PositionForClient(src), hosts[1-i], "ipv4"))
	}
	check(o.InternetEgress(hosts[0], "ipv4"))
	for _, port := range []int{0, 443} {
		ingress := o.firewallIngress(a, hosts[0], "tcp", port, "ipv4")
		if len(ingress) != 1 {
			t.Fatalf("third-party ingress on port %d: %+v", port, ingress)
		}
		check(ingress[0])
	}
	if ips := slices.Collect(gatewayInterfaceIPs(a, "ipv4")); len(ips) != 0 {
		t.Errorf("third-party interface attributed to gateway: %v", ips)
	}
	if ips := slices.Collect(gatewayInterfaceIPs(b, "ipv4")); !slices.Equal(ips, []string{"198.51.100.1"}) {
		t.Errorf("gateway interface addresses: %v", ips)
	}
	matrix, _, _ := EvaluateIsolation(s, nil, config.NetworkConfig{IsolatedVLANs: []string{"Guests"}, TrustedVLANs: []string{"Office"}})
	seen := map[string]bool{}
	for _, c := range matrix.Cells {
		if c.SourceNetwork == "Guests" && c.DestNetwork != "Guests" || c.DestNetwork == "Guests" && c.SourceNetwork != "Guests" {
			check(c)
			seen[c.SourceNetwork+"/"+c.DestNetwork] = true
		}
	}
	if !seen["Guests/Office"] || !seen["Office/Guests"] || !seen["Guests/Internet"] {
		t.Fatal(seen)
	}
}

// TestVPNAndOfflinePeerAttachments preserves configured Wi-Fi exposure across AP restarts.
func TestVPNAndOfflinePeerAttachments(t *testing.T) {
	rawStates := []string{"ONLINE", "OFFLINE", "UPDATING", "GETTING_READY", "CONNECTION_INTERRUPTED", "INFORM_ERROR", "ISOLATED", "PENDING_ADOPTION", "ONLINE"}
	var rows []string
	for i, raw := range rawStates {
		rows = append(rows, fmt.Sprintf(`{"model":"U6-Pro","macAddress":"02:00:00:00:01:%02x","state":%q}`, i, raw))
	}
	const sites = "/proxy/network/integration/v1/sites"
	mux := http.NewServeMux()
	mux.HandleFunc(sites, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`)
	})
	mux.HandleFunc(sites+"/site/devices", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"count":%d,"totalCount":%d,"data":[%s]}`, len(rows), len(rows), strings.Join(rows, ","))
	})
	mux.HandleFunc(sites+"/site/", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"count":0,"totalCount":0,"data":[]}`)
	})
	ctrl := httptest.NewTLSServer(mux)
	defer ctrl.Close()
	reader, err := unifi.New(config.UniFiConfig{URL: ctrl.URL, Site: "default", APIKey: "fixture", InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := reader.FetchSnapshot(t.Context())
	if err != nil || len(inventory.Devices) != len(rawStates) {
		t.Fatalf("fetch AP states: %v, inventory %+v", err, inventory)
	}
	n := unifi.Network{ID: "lan", Name: "Office"}
	ap := unifi.Device{Type: "uap", MAC: "02:00:00:00:00:20", Adopted: new(true), Name: "Office AP"}
	s := &unifi.Snapshot{Networks: []unifi.Network{n}, Devices: []unifi.Device{ap}, WLANs: []unifi.WLANConfig{{Enabled: true, Name: "Staff", NetworkID: n.ID, BroadcastAPMACs: []string{ap.MAC}}},
		Clients: []unifi.Client{{NetworkID: n.ID, ClientType: "vpn"}, {NetworkID: n.ID, ClientType: "teleport"}}}
	cl := unifi.Client{NetworkID: n.ID, APMAC: ap.MAC, ESSID: "Staff"}
	var key string
	for i, state := range rawStates {
		s.Devices[0].State = inventory.Devices[i].State
		s.Devices[0].BroadcastSSIDs = []string{"Staff"}
		if state != "ONLINE" {
			s.Devices[0].BroadcastSSIDs = []string{}
		}
		o := NewOracle(s, config.NetworkConfig{})
		_, cells, fs := o.evaluatePeerContainmentAxis(n)
		if state == "PENDING_ADOPTION" {
			if len(cells) != 0 || len(fs) != 0 || s.WLANs[0].MayBroadcastOn(s.Devices[0], s.WLANs) {
				t.Fatalf("pending AP acquired a peer attachment: %+v", cells)
			}
			continue
		}
		f := findPeerGap(t, fs, "isolation-same-ap-office")
		if len(cells) != 1 || cells[0].Verdict != IsolationViolation || key != "" && StateFindingKey(f) != key {
			t.Fatalf("%s changed peer isolation: %+v, %+v", state, cells, f)
		}
		key = StateFindingKey(f)
		if c := o.Service(PositionForClient(cl), cl, "tcp", 443, "ipv4"); c.Effective != "allow" {
			t.Fatal(state, c)
		}
		_, _, notes := AnalyzeUniFiPosture(s, nil, nil)
		if hasNote := slices.ContainsFunc(notes, func(n PostureNote) bool {
			return n.Severity == checks.SeverityInfo && n.Title == "UniFi device is offline" && strings.Contains(n.Detail, ap.Name)
		}); hasNote != (state == "OFFLINE") {
			t.Fatal(state, notes)
		}
	}
	o := NewOracle(s, config.NetworkConfig{})
	for _, purpose := range []string{"site-vpn", "vpn-client", "remote-user-vpn"} {
		n.Purpose = purpose
		_, cells, _ := o.evaluatePeerContainmentAxis(n)
		if !n.IsVPN() || n.IsLAN() || len(cells) != 0 {
			t.Error(purpose, cells)
		}
	}
}

// TestUnadoptedPeerAttachments checks that stale station rows cannot add an
// unadopted radio to same-AP, cross-AP or wired-to-AP configuration paths.
func TestUnadoptedPeerAttachments(t *testing.T) {
	s := wiredPeerSite(3)
	s.Clients = s.Clients[:1]
	for i, mac := range []string{"02:00:00:00:01:a1", "02:00:00:00:01:a2"} {
		s.Devices = append(s.Devices, unifi.Device{Type: "uap", MAC: mac, UplinkMAC: s.Devices[0].MAC, UplinkPort: i + 2})
		s.Clients = append(s.Clients, unifi.Client{APMAC: mac, ESSID: "Shared", NetworkID: "c"})
	}
	s.WLANs = []unifi.WLANConfig{{Name: "Shared", Enabled: true, NetworkID: "c"}}
	n := s.Networks[0]
	check := func(mixed, cross bool) {
		t.Helper()
		o := NewOracle(s, config.NetworkConfig{})
		_, cells, _ := o.evaluatePeerContainmentAxis(n)
		for kind, want := range map[string]bool{"same-ap-wifi": mixed, "mixed-same-vlan": mixed, "cross-ap-wifi": cross} {
			if slices.ContainsFunc(cells, func(c IsolationCell) bool { return c.PathKind == kind }) != want {
				t.Fatalf("expected %s = %t: %+v", kind, want, cells)
			}
		}
		if !cross {
			for _, peer := range s.Clients {
				c := o.Service(PositionForClient(s.Clients[2]), peer, "tcp", 443, "ipv4")
				if c.Verdict != IsolationUnknown || !strings.Contains(c.MissingInput, "not adopted") {
					t.Fatal(c)
				}
			}
		}
	}
	check(true, true)
	s.Devices[2].State = "offline"
	check(true, true)
	s.Devices[2].State = "pending"
	check(true, false)
	s.Devices[1].Adopted = new(false)
	s.Devices[1].BroadcastSSIDs, s.Devices[2].BroadcastSSIDs = []string{"Old WLAN"}, []string{"Old WLAN"}
	check(false, false)
}
