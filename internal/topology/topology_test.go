// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package topology

import (
	"slices"
	"testing"

	"github.com/karalabe/uniblue/internal/classify"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/unifi"
)

// TestBuildTopologyPlacement verifies that Build groups clients by VLAN and
// assigns PlacementIsolate to internal IoT appliances and PlacementReview to WAN proxies.
func TestBuildTopologyPlacement(t *testing.T) {
	snap := &unifi.Snapshot{
		Site:           "default",
		ControllerType: "integration-v1",
		Devices: []unifi.Device{
			{Name: "Gateway", Model: "UDM Pro", IP: "192.168.1.1", Version: "4.1.0"},
			{Name: "Core Switch", Model: "USW 24 PoE", IP: "192.168.1.2", Version: "7.1.0", MAC: "aa:00:00:00:00:01", UplinkName: "Gateway", UplinkPort: 11},
		},
		Zones: []unifi.FirewallZone{
			{ID: "z1", Name: "Internal", NetworkIDs: []string{"n1"}},
			{ID: "z2", Name: "Hotspot", NetworkIDs: []string{"n2"}},
			{ID: "z3", Name: "Dmz"},
		},
		Networks: []unifi.Network{
			{ID: "n1", Name: "LAN-Main", VLAN: "1", Subnet: "192.168.1.1/24", Purpose: "corporate", ZoneName: "Internal"},
			{ID: "n2", Name: "VLAN-Isolated", VLAN: "50", Subnet: "192.168.50.1/24", Purpose: "guest", ZoneName: "Hotspot"},
		},
		Clients: []unifi.Client{
			{IP: "192.168.1.10", MAC: "aa:bb:cc:00:00:01", Name: "laptop-1", NetworkID: "n1", NetworkName: "LAN-Main"},
			{IP: "192.168.1.20", MAC: "aa:bb:cc:00:00:02", Name: "appliance-1", NetworkID: "n1", NetworkName: "LAN-Main", IsWired: true, SwitchMAC: "aa:00:00:00:00:01", SwitchPort: 4},
			{IP: "192.168.1.30", MAC: "aa:bb:cc:00:00:03", Name: "proxy-1", NetworkID: "n1", NetworkName: "LAN-Main", IsWired: true},
		},
		PortForwards: []unifi.PortForward{
			{Name: "HTTPS", Enabled: true, Proto: "tcp", DstPort: "443", FwdIP: "192.168.1.30", FwdPort: "443"},
		},
	}

	classes := map[string]classify.Result{
		"192.168.1.10": {Category: classify.CategoryPersonal, Role: "Mobile / Workstation"},
		"192.168.1.20": {Category: classify.CategoryIoT, Role: "IoT / Building Control"},
		"192.168.1.30": {Category: classify.CategoryNetService, Role: "WAN Web Entrypoint"},
	}

	model := Build(snap, classes, config.NetworkConfig{})
	if model.Gateway == nil || model.Gateway.Name != "Gateway" {
		t.Fatalf("expected Gateway device to be detected, got %+v", model.Gateway)
	}
	if !model.HasUnusedDMZ {
		t.Fatal("expected HasUnusedDMZ=true when WAN proxy sits in Internal and DMZ zone is empty")
	}

	// Verify appliance-1 gets PlacementIsolate and proxy-1 gets PlacementReview.
	placements := make(map[string]Placement)
	for _, vg := range model.VLANs {
		for _, cl := range vg.Clients {
			placements[cl.IP] = cl.Placement
		}
	}
	if placements["192.168.1.10"] != PlacementOK {
		t.Fatalf("laptop placement = %q, want ok", placements["192.168.1.10"])
	}
	if placements["192.168.1.20"] != PlacementIsolate {
		t.Fatalf("iot appliance placement = %q, want isolate", placements["192.168.1.20"])
	}
	if placements["192.168.1.30"] != PlacementReview {
		t.Fatalf("wan proxy placement = %q, want review", placements["192.168.1.30"])
	}
}

// TestBuildGroupsUnassignedClientsIntoSingleVLAN verifies that multiple clients
// without a resolvable NetworkName or NetworkID share a single "Unassigned"
// VLAN group rather than creating one duplicate group per client.
func TestBuildGroupsUnassignedClientsIntoSingleVLAN(t *testing.T) {
	snap := &unifi.Snapshot{
		Site:           "default",
		ControllerType: "classic",
		Networks: []unifi.Network{
			{ID: "n1", Name: "Default", VLAN: "1", Subnet: "192.168.1.1/24", Purpose: "corporate", ZoneName: "Internal"},
		},
		Clients: []unifi.Client{
			{IP: "192.168.1.10", MAC: "aa:bb:cc:00:00:01", Name: "known-host", NetworkID: "n1", NetworkName: "Default"},
			{IP: "192.168.1.20", MAC: "aa:bb:cc:00:00:02", Name: "orphan-1"},
			{IP: "192.168.1.21", MAC: "aa:bb:cc:00:00:03", Name: "orphan-2", NetworkName: "   "},
			{IP: "192.168.1.22", MAC: "aa:bb:cc:00:00:04", Name: "orphan-3", NetworkID: "missing-net"},
		},
	}

	model := Build(snap, nil, config.NetworkConfig{})
	if len(model.VLANs) != 2 {
		t.Fatalf("got %d VLAN groups (%+v), want 2 (Default + single Unassigned)", len(model.VLANs), model.VLANs)
	}

	unassignedGroups := 0
	unassignedClients := 0
	for _, vg := range model.VLANs {
		if vg.Name == "Unassigned" {
			unassignedGroups++
			unassignedClients += len(vg.Clients)
		}
	}
	if unassignedGroups != 1 {
		t.Fatalf("got %d Unassigned VLAN groups, want 1", unassignedGroups)
	}
	if unassignedClients != 3 {
		t.Fatalf("got %d clients in Unassigned VLAN group, want 3", unassignedClients)
	}
}

// TestBuildZoneIsolationMatchesEffectivePolicyOrder verifies that topology
// marks a custom zone isolated only when firewall policies effectively block
// general transit to Internal (respecting policy ordering, protocol, schedule,
// and pinpoint pinholes), matching risk package isolation semantics.
func TestBuildZoneIsolationMatchesEffectivePolicyOrder(t *testing.T) {
	snap := &unifi.Snapshot{
		Site:           "default",
		ControllerType: "integration-v1",
		Zones: []unifi.FirewallZone{
			{ID: "z-int", Name: "Internal", NetworkIDs: []string{"n-lan"}},
			{ID: "z-cam", Name: "CamZone", NetworkIDs: []string{"n-cam"}},
			{ID: "z-icmp", Name: "ICMPOnlyZone", NetworkIDs: []string{"n-icmp"}},
			{ID: "z-sched", Name: "ScheduledZone", NetworkIDs: []string{"n-sched"}},
			{ID: "z-iot", Name: "IoTZone", NetworkIDs: []string{"n-iot"}},
		},
		Networks: []unifi.Network{
			{ID: "n-lan", Name: "LAN", VLAN: "1", Subnet: "192.168.1.1/24", Purpose: "corporate", ZoneName: "Internal"},
			{ID: "n-cam", Name: "Cameras", VLAN: "20", Subnet: "192.168.20.1/24", Purpose: "corporate", ZoneName: "CamZone"},
			{ID: "n-icmp", Name: "Sensors", VLAN: "30", Subnet: "192.168.30.1/24", Purpose: "corporate", ZoneName: "ICMPOnlyZone"},
			{ID: "n-sched", Name: "Kids", VLAN: "40", Subnet: "192.168.40.1/24", Purpose: "corporate", ZoneName: "ScheduledZone"},
			{ID: "n-iot", Name: "IoT", VLAN: "50", Subnet: "192.168.50.1/24", Purpose: "corporate", ZoneName: "IoTZone"},
		},
		FirewallPolicies: []unifi.FirewallPolicy{
			// Shadowed BLOCK: earlier ALLOW at index 5 supersedes BLOCK at index 10.
			{
				ID: "cam-allow", Index: 5, Name: "Allow CamZone to Internal", Enabled: true, Action: "ALLOW",
				IPVersion: "both", Protocol: "all",
				Source:      unifi.PolicyEndpoint{ZoneName: "CamZone", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true},
			},
			{
				ID: "cam-block", Index: 10, Name: "Block CamZone to Internal", Enabled: true, Action: "BLOCK",
				IPVersion: "both", Protocol: "all",
				Source:      unifi.PolicyEndpoint{ZoneName: "CamZone", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true},
			},
			// ICMP-only BLOCK does not isolate TCP/UDP.
			{
				ID: "icmp-block", Index: 20, Name: "Block ICMP only", Enabled: true, Action: "BLOCK",
				IPVersion: "both", Protocol: "icmp",
				Source:      unifi.PolicyEndpoint{ZoneName: "ICMPOnlyZone", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true},
			},
			// Scheduled BLOCK does not provide continuous isolation.
			{
				ID: "sched-block", Index: 30, Name: "Nighttime Block", Enabled: true, Action: "BLOCK",
				IPVersion: "both", Protocol: "all", Schedule: "bedtime",
				Source:      unifi.PolicyEndpoint{ZoneName: "ScheduledZone", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true},
			},
			// Pinpoint DNS pinhole ahead of broad BLOCK still keeps IoTZone effectively isolated.
			{
				ID: "iot-dns", Index: 40, Name: "Allow IoT DNS to Pi-hole", Enabled: true, Action: "ALLOW",
				IPVersion: "ipv4", Protocol: "udp",
				Source:      unifi.PolicyEndpoint{ZoneName: "IoTZone", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Internal", IPs: []string{"192.168.1.53"}, Ports: []int{53}},
			},
			{
				ID: "iot-block", Index: 50, Name: "Block IoT to Internal", Enabled: true, Action: "BLOCK",
				IPVersion: "both", Protocol: "all",
				Source:      unifi.PolicyEndpoint{ZoneName: "IoTZone", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true},
			},
		},
	}

	model := Build(snap, nil, config.NetworkConfig{})
	vlanIso := make(map[string]bool, len(model.VLANs))
	for _, vg := range model.VLANs {
		vlanIso[vg.Name] = vg.Isolated
	}
	zoneIso := make(map[string]bool, len(model.Zones))
	for _, z := range model.Zones {
		zoneIso[z.Name] = z.Isolated
	}

	if vlanIso["Cameras"] || zoneIso["CamZone"] {
		t.Fatalf("expected CamZone with ALLOW ahead of BLOCK not to be isolated, vlan=%v zone=%v", vlanIso["Cameras"], zoneIso["CamZone"])
	}
	if vlanIso["Sensors"] || zoneIso["ICMPOnlyZone"] {
		t.Fatalf("expected ICMPOnlyZone not to be isolated, vlan=%v zone=%v", vlanIso["Sensors"], zoneIso["ICMPOnlyZone"])
	}
	if vlanIso["Kids"] || zoneIso["ScheduledZone"] {
		t.Fatalf("expected ScheduledZone not to be isolated, vlan=%v zone=%v", vlanIso["Kids"], zoneIso["ScheduledZone"])
	}
	if !vlanIso["IoT"] || !zoneIso["IoTZone"] {
		t.Fatalf("expected IoTZone with single-host DNS pinhole before BLOCK to remain isolated, vlan=%v zone=%v", vlanIso["IoT"], zoneIso["IoTZone"])
	}
}

// TestBuildWANRoutesSkipsReturnOnlyPolicies verifies that External ALLOW rules
// restricted to established/related return traffic are not flagged as inbound
// reviewable WAN routes.
func TestBuildWANRoutesSkipsReturnOnlyPolicies(t *testing.T) {
	snap := &unifi.Snapshot{
		FirewallPolicies: []unifi.FirewallPolicy{
			{
				ID:               "ret-only",
				Name:             "Allow Return Traffic",
				Enabled:          true,
				Action:           "ALLOW",
				Origin:           "USER_DEFINED",
				Protocol:         "all",
				ConnectionStates: []string{"established", "related"},
				Source:           unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true},
				Destination:      unifi.PolicyEndpoint{ZoneName: "Gateway", AnyTarget: true, AnyPort: true},
			},
			{
				ID:          "inbound-ssh",
				Name:        "Allow SSH",
				Enabled:     true,
				Action:      "ALLOW",
				Origin:      "USER_DEFINED",
				Protocol:    "tcp",
				Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Gateway", AnyTarget: true, Ports: []int{22}},
			},
		},
	}
	routes := buildWANRoutes(snap)
	if len(routes) != 1 || routes[0].Kind != "firewall-policy" || routes[0].Label != `Policy "Allow SSH": External -> Gateway (tcp)` {
		t.Fatalf("expected only inbound NEW policy route, got %+v", routes)
	}
}

// TestRecorderAndGatewayInventory keeps a model-only router distinct from a Protect recorder.
func TestRecorderAndGatewayInventory(t *testing.T) {
	s := &unifi.Snapshot{Devices: []unifi.Device{{Type: "uck", Model: "UNVR Pro"}, {Model: "UDR7"}}}
	m := Build(s, nil, config.NetworkConfig{})
	if m.Gateway == nil || m.Gateway.Model != "UDR7" || len(m.Infra) != 1 || m.Infra[0].Role != "NVR" || m.Infra[0].IsGateway {
		t.Fatal(m.Gateway, m.Infra)
	}
}

// TestPendingGatewayInventory lists a pending or unadopted router as infrastructure,
// never as the site gateway, in either device order.
func TestPendingGatewayInventory(t *testing.T) {
	for _, spare := range []unifi.Device{{Type: "uxg", State: "pending"}, {Model: "UDM", Adopted: new(false)}} {
		spare.Name = "Spare"
		s := &unifi.Snapshot{Devices: []unifi.Device{spare}}
		if m := Build(s, nil, config.NetworkConfig{}); m.Gateway != nil || len(m.Infra) != 1 || m.Infra[0].Name != spare.Name {
			t.Errorf("spare alone: gateway=%+v infra=%+v", m.Gateway, m.Infra)
		}
		s.Devices = append(s.Devices, unifi.Device{Name: "Main", Model: "UDM SE"})
		for range 2 {
			if m := Build(s, nil, config.NetworkConfig{}); m.Gateway == nil || m.Gateway.Name != "Main" || len(m.Infra) != 1 || m.Infra[0].Name != spare.Name {
				t.Errorf("gateway=%+v infra=%+v", m.Gateway, m.Infra)
			}
			slices.Reverse(s.Devices)
		}
	}
}

// TestManagementPlacement accepts a BMC on a network or zone that is declared management
// or whose name has a management token, and flags it elsewhere.
func TestManagementPlacement(t *testing.T) {
	for _, tc := range []struct {
		name, zone string
		want       Placement
	}{
		{"Foobar", "Internal", PlacementReview}, {"Lab", "Noob Lab", PlacementReview},
		{"MGMT_VLAN", "Internal", PlacementOK}, {"Servers", "oob_net", PlacementOK},
		{"Servers-iDRAC", "Internal", PlacementOK}, {"Servers", "Rack-MGMT", PlacementOK},
		{"Foobar Lab", "Internal", PlacementOK},
	} {
		s := &unifi.Snapshot{
			Networks: []unifi.Network{{ID: "lan", Name: tc.name, ZoneName: tc.zone}},
			Clients:  []unifi.Client{{Name: "r740-idrac", IP: "192.0.2.5", NetworkID: "lan"}},
		}
		cfg := config.NetworkConfig{IsolationPolicy: config.IsolationIntent{ManagementVLANs: []string{"Foobar Lab"}}}
		m := Build(s, map[string]classify.Result{"192.0.2.5": {Category: classify.CategoryBMC}}, cfg)
		if got := m.VLANs[0].Clients[0].Placement; got != tc.want {
			t.Errorf("%s in %s: got %s, want %s", tc.name, tc.zone, got, tc.want)
		}
	}
}

// TestUnresolvedWANRoutes retains each enabled rule without attributing it to a backend.
func TestUnresolvedWANRoutes(t *testing.T) {
	s := &unifi.Snapshot{PortForwards: []unifi.PortForward{
		{Enabled: true, DstPort: "25565", TargetUnknown: true},
		{Enabled: true, DstPort: "8443", TargetUnknown: true, FwdIP: "192.0.2.99"},
		{Enabled: false, DstPort: "80", TargetUnknown: true},
		{Enabled: true, DstPort: "22", FwdIP: "192.0.2.2"},
	}}
	routes := Build(s, nil, config.NetworkConfig{}).WANRoutes
	want := []WANRoute{
		{Kind: "port-forward", Label: "Ports 25565 -> unresolved destination", Review: true},
		{Kind: "port-forward", Label: "Ports 8443 -> unresolved destination", Review: true},
		{Kind: "port-forward", Label: "Ports 22 -> 192.0.2.2"},
	}
	if len(routes) != len(want) {
		t.Fatalf("routes = %+v, want %+v", routes, want)
	}
	for _, r := range want {
		if !slices.Contains(routes, r) {
			t.Errorf("missing %+v in %+v", r, routes)
		}
	}
}
