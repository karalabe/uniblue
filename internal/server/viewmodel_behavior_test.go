// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package server

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	embedded "github.com/karalabe/uniblue/checks"
	"github.com/karalabe/uniblue/internal/blast"
	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/classify"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/cve"
	"github.com/karalabe/uniblue/internal/overrides"
	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/topology"
	"github.com/karalabe/uniblue/internal/unifi"
)

// TestSkippedHostAndZeroScannedAt verifies that skipped hosts carry
// Skipped/SkipReason and an Excluded/Skipped label without counting in
// Census.UnassessedCount, while a non-nil zero LastScannedAt still counts as
// unassessed.
func TestSkippedHostAndZeroScannedAt(t *testing.T) {
	now := time.Now().UTC()
	zeroTime := time.Time{}
	snap := &unifi.Snapshot{
		Site: "default",
		Networks: []unifi.Network{
			{ID: "n1", Name: "LAN", VLAN: "1", Subnet: "192.0.2.1/24", Purpose: "corporate", ZoneName: "Internal"},
		},
		Devices: []unifi.Device{
			{Name: "Gateway", MAC: "aa:00:00:00:00:01", IP: "192.0.2.1", Model: "UDM-Pro", Type: "udm"},
		},
		Clients: []unifi.Client{
			{MAC: "11:11:11:11:00:01", IP: "192.0.2.10", Name: "excluded-box", NetworkName: "LAN"},
			{MAC: "11:11:11:11:00:02", IP: "192.0.2.11", Name: "zero-ts-box", NetworkName: "LAN"},
			{MAC: "11:11:11:11:00:03", IP: "192.0.2.12", Name: "scanned-box", NetworkName: "LAN"},
		},
	}
	clientViews := []ClientView{
		{Client: snap.Clients[0], Skipped: true, SkipReason: "IP excluded by network.exclude_ips"},
		{Client: snap.Clients[1], LastScannedAt: &zeroTime},
		{Client: snap.Clients[2], LastScannedAt: &now, AssessmentComplete: true},
	}

	pm := BuildPresentationModel(snap, risk.Report{}, config.NetworkConfig{}, nil, clientViews, nil, nil, nil)

	excl := pm.Entities["host:11:11:11:11:00:01"]
	if excl == nil || !excl.Skipped || excl.SkipReason == "" || excl.StateLabel != "Excluded" {
		t.Fatalf("expected skipped host with Excluded label, got %+v", excl)
	}
	zeroEnt := pm.Entities["host:11:11:11:11:00:02"]
	if zeroEnt == nil || zeroEnt.State != VerdictUnknown || zeroEnt.ScannedAt != nil {
		t.Fatalf("expected zero LastScannedAt host to remain VerdictUnknown, got %+v", zeroEnt)
	}
	if pm.Census.UnassessedCount != 1 {
		t.Fatalf("expected UnassessedCount=1 (only zero-ts host, not skipped host), got %d", pm.Census.UnassessedCount)
	}
}

// TestUniFiDeviceFirmwareCVEsAttached verifies that exact and potential CVEs
// matched against UniFi gateway/switch/AP firmware attach to dev:<mac>
// entities, raise exposed reasons, enter the queue, and count in ExactCVEHosts.
func TestUniFiDeviceFirmwareCVEsAttached(t *testing.T) {
	snap := &unifi.Snapshot{
		Site: "default",
		Devices: []unifi.Device{
			{Name: "Core UDM", MAC: "aa:00:00:00:00:01", IP: "10.0.1.1", Model: "UDM-Pro", Type: "udm", Version: "4.0.6"},
		},
	}
	exact := []cve.ProductSummary{
		{
			Product:     cve.Product{HostIP: "10.0.1.1", Label: "UniFi UDM Pro Firmware", Version: "4.0.6"},
			Confidence:  cve.ConfidenceExact,
			TotalCVEs:   2,
			KEVCount:    1,
			MaxSeverity: checks.SeverityCritical,
			MaxCVSS:     9.8,
			TopCVEs:     []string{"CVE-2026-1000"},
		},
	}
	pot := []cve.ProductSummary{
		{
			Product:     cve.Product{HostIP: "10.0.1.1", Label: "UniFi Web UI"},
			Confidence:  cve.ConfidencePotential,
			TotalCVEs:   1,
			MaxSeverity: checks.SeverityMedium,
		},
	}

	pm := BuildPresentationModel(snap, risk.Report{}, config.NetworkConfig{}, nil, nil, exact, pot, nil)
	gw := pm.Entities["dev:aa:00:00:00:00:01"]
	if gw == nil || gw.State != VerdictExposed || gw.ExactCVECount != 2 || gw.PotCVECount != 1 {
		t.Fatalf("expected gateway dev entity to be Exposed with 2 exact and 1 potential CVE, got %+v", gw)
	}
	if pm.Census.ExactCVEHosts != 1 {
		t.Fatalf("expected Census.ExactCVEHosts=1 for gateway firmware CVE, got %d", pm.Census.ExactCVEHosts)
	}
	if len(pm.Queue) == 0 || pm.Queue[0].SubjectID != gw.ID {
		t.Fatalf("expected gateway CVE in fix-next queue, got %+v", pm.Queue)
	}
	if strings.HasPrefix(pm.Headline, "All clear") {
		t.Fatalf("headline must not say All clear with gateway CVE: %q", pm.Headline)
	}
}

// TestUnauthorizedMACPortFindingResolutionAndFallback verifies that
// UB-UNIFI-PORT-UNAUTHORIZED-MAC resolves the switch port via SwitchMAC/Property
// or peer lists, attaches to both the switch port and intruding host without
// double-counting queue items or Census.ExposedCount, and falls back instead of
// silently dropping when the port entity is absent.
func TestUnauthorizedMACPortFindingResolutionAndFallback(t *testing.T) {
	now := time.Now().UTC()
	snap := &unifi.Snapshot{
		Site: "default",
		Devices: []unifi.Device{
			{Name: "Gateway", MAC: "aa:00:00:00:00:01", IP: "10.0.1.1", Model: "UDM-Pro", Type: "udm"},
			{Name: "Office Switch", MAC: "aa:00:00:00:00:02", IP: "10.0.1.2", Model: "USW-8", Type: "usw"},
		},
		Clients: []unifi.Client{
			{MAC: "66:66:66:66:66:66", IP: "10.0.1.66", Name: "Rogue Laptop", NetworkName: "LAN", IsWired: true, SwitchMAC: "aa:00:00:00:00:02", SwitchPort: 3},
		},
	}
	clientViews := []ClientView{
		{Client: snap.Clients[0], LastScannedAt: &now},
	}
	report := risk.Report{
		SwitchPorts: []risk.SwitchDeviceView{
			{
				Name: "Office Switch",
				MAC:  "aa:00:00:00:00:02",
				Ports: []risk.SwitchPortView{
					{
						PortIdx:    3,
						Zone:       "internal",
						State:      "active",
						NativeVLAN: "LAN",
						Peers:      []risk.PortPeer{{Kind: "client", MAC: "66:66:66:66:66:66", IP: "10.0.1.66", Name: "Rogue Laptop"}},
					},
				},
			},
		},
		Findings: []checks.Finding{
			{
				CheckID:           "UB-UNIFI-PORT-UNAUTHORIZED-MAC",
				Title:             "Unauthorized Device Connected to Office Switch Port 3",
				Property:          "port:aa:00:00:00:00:02/3",
				EffectiveSeverity: checks.SeverityCritical,
				Client: unifi.Client{
					MAC:        "66:66:66:66:66:66",
					IP:         "10.0.1.66",
					Name:       "Rogue Laptop",
					SwitchMAC:  "aa:00:00:00:00:02",
					SwitchPort: 3,
				},
				Port: 3,
			},
			// Missing port entity must fall back to gateway rather than drop silently.
			{
				CheckID:           "UB-UNIFI-PORT-STP-BLOCKED",
				Title:             "Switch Port Blocked by Spanning Tree (Missing Switch Port 9)",
				EffectiveSeverity: checks.SeverityHigh,
				Client:            unifi.Client{MAC: "cc:cc:cc:cc:cc:cc", IP: "10.0.1.99"},
				Port:              9,
			},
		},
	}

	pm := BuildPresentationModel(snap, report, config.NetworkConfig{}, nil, clientViews, nil, nil, nil)

	portEnt := pm.Entities["port:aa:00:00:00:00:02/3"]
	if portEnt == nil || portEnt.State != VerdictExposed || portEnt.MaxSeverity != "critical" {
		t.Fatalf("expected switch port entity to be Exposed/critical, got %+v", portEnt)
	}
	hostEnt := pm.Entities["host:66:66:66:66:66:66"]
	if hostEnt == nil || hostEnt.State != VerdictExposed || hostEnt.MaxSeverity != "critical" {
		t.Fatalf("expected intruding host entity to be Exposed/critical, got %+v", hostEnt)
	}
	if len(hostEnt.Reasons) != 1 || !hostEnt.Reasons[0].Secondary {
		t.Fatalf("expected secondary reason on host when primary port owns finding, got %+v", hostEnt.Reasons)
	}
	unauthQueueItems := 0
	for _, q := range pm.Queue {
		if q.ReasonRef == "UB-UNIFI-PORT-UNAUTHORIZED-MAC" {
			unauthQueueItems++
		}
	}
	if unauthQueueItems != 1 {
		t.Fatalf("expected exactly 1 queue item for UB-UNIFI-PORT-UNAUTHORIZED-MAC, got %d: %+v", unauthQueueItems, pm.Queue)
	}
	gwEnt := pm.Entities["dev:aa:00:00:00:00:01"]
	if gwEnt == nil || gwEnt.State != VerdictExposed {
		t.Fatalf("expected unattached port finding to fall back to gateway, got %+v", gwEnt)
	}
	// Two findings total (unauthorized MAC on port + STP fallback on gateway) -> ExposedCount == 2, not 3.
	if pm.Census.ExposedCount != 2 {
		t.Fatalf("expected Census.ExposedCount=2 (no port+host double count), got %d", pm.Census.ExposedCount)
	}
}

// TestUnscannedHostWithPlacementReviewStaysUnknown verifies that an unscanned
// host with heuristic Review reasons (such as VLAN placement advice) remains
// VerdictUnknown, preserves its review reasons, and still counts in
// Census.UnassessedCount.
func TestUnscannedHostWithPlacementReviewStaysUnknown(t *testing.T) {
	snap := &unifi.Snapshot{
		Site: "default",
		Networks: []unifi.Network{
			{ID: "n1", Name: "LAN", VLAN: "1", Subnet: "192.0.2.1/24", Purpose: "corporate", ZoneName: "Internal"},
		},
		Clients: []unifi.Client{
			{MAC: "22:22:22:22:22:01", IP: "192.0.2.50", Name: "Porch Cam", NetworkName: "LAN"},
		},
	}
	topo := &topology.Model{
		VLANs: []topology.VLANGroup{
			{
				Name: "LAN",
				Clients: []topology.ClientNode{
					{
						Name:            "Porch Cam",
						IP:              "192.0.2.50",
						MAC:             "22:22:22:22:22:01",
						Placement:       topology.PlacementIsolate,
						PlacementReason: "camera on flat trusted LAN",
					},
				},
			},
		},
	}
	clientViews := []ClientView{
		{Client: snap.Clients[0], Class: classify.Result{Category: classify.CategoryCamera, Role: "Camera"}, LastScannedAt: nil},
	}

	pm := BuildPresentationModel(snap, risk.Report{}, config.NetworkConfig{}, topo, clientViews, nil, nil, nil)
	cam := pm.Entities["host:22:22:22:22:22:01"]
	if cam == nil || cam.State != VerdictUnknown {
		t.Fatalf("expected unscanned host with placement review to stay VerdictUnknown, got %+v", cam)
	}
	if len(cam.Reasons) != 1 || cam.Reasons[0].Ref != "VLAN-PLACEMENT" {
		t.Fatalf("expected placement review reason to be preserved, got %+v", cam.Reasons)
	}
	if pm.Census.UnassessedCount != 1 {
		t.Fatalf("expected Census.UnassessedCount=1, got %d", pm.Census.UnassessedCount)
	}
}

// TestUnassignedNetworkHostsAppearInLogicalLanes verifies that hosts with empty
// or unresolved NetworkName appear inside the Unassigned logical lane instead
// of vanishing from Devices & Wi-Fi.
func TestUnassignedNetworkHostsAppearInLogicalLanes(t *testing.T) {
	now := time.Now().UTC()
	snap := &unifi.Snapshot{
		Site: "default",
		Networks: []unifi.Network{
			{ID: "n1", Name: "LAN", VLAN: "1", Subnet: "192.0.2.1/24", Purpose: "corporate", ZoneName: "Internal"},
		},
		Clients: []unifi.Client{
			{MAC: "33:33:33:33:33:01", IP: "192.0.2.10", Name: "lan-host", NetworkName: "LAN"},
			{MAC: "33:33:33:33:33:02", IP: "10.99.0.5", Name: "mystery-host", NetworkName: ""},
		},
	}
	topo := topology.Build(snap, nil, config.NetworkConfig{})
	clientViews := []ClientView{
		{Client: snap.Clients[0], LastScannedAt: &now},
		{Client: snap.Clients[1], LastScannedAt: &now},
	}

	pm := BuildPresentationModel(snap, risk.Report{}, config.NetworkConfig{}, topo, clientViews, nil, nil, nil)
	totalInLanes := 0
	unassignedFound := 0
	for _, lane := range pm.Logical {
		totalInLanes += lane.TotalHosts
		if strings.EqualFold(lane.Name, "Unassigned") {
			unassignedFound++
			if lane.TotalHosts != 1 {
				t.Fatalf("expected 1 host in Unassigned lane, got %+v", lane)
			}
		}
	}
	if totalInLanes != 2 || unassignedFound != 1 {
		t.Fatalf("expected 2 total hosts across lanes with 1 Unassigned lane, got total=%d unassignedLanes=%d lanes=%+v", totalInLanes, unassignedFound, pm.Logical)
	}
}

// TestHostScopedUniFiFindingsAttachToHostNotGateway verifies that host-scoped
// UB-UNIFI-* findings (rogue wired AP, public admin tunnel/proxy, dynamic NAT
// mapping) attach to the concrete host entity instead of the gateway.
func TestHostScopedUniFiFindingsAttachToHostNotGateway(t *testing.T) {
	now := time.Now().UTC()
	snap := &unifi.Snapshot{
		Site: "default",
		Devices: []unifi.Device{
			{Name: "Gateway", MAC: "aa:00:00:00:00:01", IP: "192.168.1.1", Model: "UDM-Pro", Type: "udm"},
		},
		Clients: []unifi.Client{
			{MAC: "44:44:44:44:44:77", IP: "192.168.1.77", Name: "lab-box", NetworkName: "LAN", IsWired: true},
		},
	}
	clientViews := []ClientView{
		{Client: snap.Clients[0], LastScannedAt: &now},
	}
	report := risk.Report{
		Findings: []checks.Finding{
			{
				CheckID:           "UB-UNIFI-WIFI-ROGUE-WIRED-AP",
				Title:             "Unauthorized Wireless AP Connected to Wired LAN (lab-box)",
				EffectiveSeverity: checks.SeverityHigh,
				Client:            snap.Clients[0],
			},
			{
				CheckID:           "UB-UNIFI-TUNNEL-ADMIN-PUBLIC",
				Title:             "Outbound Tunnel Publishes Internal Admin Endpoint",
				EffectiveSeverity: checks.SeverityHigh,
				Client:            unifi.Client{IP: "192.168.1.77", Name: "admin.example"},
				Port:              8443,
			},
			{
				CheckID:           "UB-UNIFI-SSH-PASSWORD",
				Title:             "UniFi Device SSH Enabled with Password Authentication",
				EffectiveSeverity: checks.SeverityHigh,
				Client:            unifi.Client{MAC: "aa:00:00:00:00:01", IP: "192.168.1.1", Name: "Gateway"},
			},
		},
	}

	pm := BuildPresentationModel(snap, report, config.NetworkConfig{}, nil, clientViews, nil, nil, nil)
	host := pm.Entities["host:44:44:44:44:44:77"]
	if host == nil || host.State != VerdictExposed || len(host.Reasons) != 2 {
		t.Fatalf("expected 2 host-scoped UB-UNIFI-* reasons on host, got %+v", host)
	}
	gw := pm.Entities["dev:aa:00:00:00:00:01"]
	if gw == nil || len(gw.Reasons) != 1 || gw.Reasons[0].Ref != "UB-UNIFI-SSH-PASSWORD" {
		t.Fatalf("expected only site-scoped SSH finding on gateway, got %+v", gw)
	}
}

// TestMultipleGatewayReasonsEmitSeparateQueueItems verifies that each distinct
// exposed gateway/controller reason emits its own controller queue item.
func TestMultipleGatewayReasonsEmitSeparateQueueItems(t *testing.T) {
	snap := &unifi.Snapshot{
		Site: "default",
		Devices: []unifi.Device{
			{Name: "Gateway", MAC: "aa:00:00:00:00:01", IP: "192.168.1.1", Model: "UDM-Pro", Type: "udm"},
		},
	}
	gwClient := unifi.Client{MAC: "aa:00:00:00:00:01", IP: "192.168.1.1", Name: "Gateway"}
	report := risk.Report{
		Findings: []checks.Finding{
			{CheckID: "UB-UNIFI-WIFI-OPEN", Title: "Unencrypted Wi-Fi (Guest)", EffectiveSeverity: checks.SeverityCritical, Client: gwClient},
			{CheckID: "UB-UNIFI-SSH-PASSWORD", Title: "SSH Password Auth Enabled", EffectiveSeverity: checks.SeverityHigh, Client: gwClient},
			{CheckID: "UB-UNIFI-UPNP-ENABLED", Title: "Gateway UPnP Enabled", EffectiveSeverity: checks.SeverityHigh, Client: gwClient},
		},
	}

	pm := BuildPresentationModel(snap, report, config.NetworkConfig{}, nil, nil, nil, nil, nil)
	ctrlCount := 0
	for _, q := range pm.Queue {
		if q.Category == "controller" {
			ctrlCount++
		}
	}
	if ctrlCount != 3 {
		t.Fatalf("expected 3 controller queue items for 3 gateway findings, got %d: %+v", ctrlCount, pm.Queue)
	}
}

// TestMissingWANTelemetryEmitsUnknownCoverageFlow verifies that missing
// firewall-policy and port-forward feeds emit an Unknown coverage WANFlow and
// report the exact missing feed count in PresentationModel.Headline.
func TestMissingWANTelemetryEmitsUnknownCoverageFlow(t *testing.T) {
	snap := &unifi.Snapshot{
		Site: "default",
		Devices: []unifi.Device{
			{Name: "Gateway", MAC: "aa:00:00:00:00:01", IP: "192.168.1.1", Model: "USG-3P", Type: "ugw"},
		},
		Visibility: &unifi.SiteVisibility{
			GatewayPoliciesAvailable: false,
			PortForwardsAvailable:    false,
			MissingFeeds:             []string{"firewall-policies", "port-forwards"},
		},
	}

	pm := BuildPresentationModel(snap, risk.Report{}, config.NetworkConfig{}, nil, nil, nil, nil, nil)
	foundCov := false
	for _, wf := range pm.WANFlows {
		if wf.Kind == "coverage" && wf.State == VerdictUnknown {
			foundCov = true
		}
	}
	if !foundCov {
		t.Fatalf("expected Unknown coverage WANFlow when firewall/port-forward feeds are missing, got %+v", pm.WANFlows)
	}
	if pm.Headline != "Coverage incomplete: 3 WAN telemetry feeds unavailable." {
		t.Fatalf("expected exact 3 missing WAN telemetry feeds headline, got %q", pm.Headline)
	}
}

// TestWANPolicyFeedNames keeps optional inventory errors out of WAN coverage.
func TestWANPolicyFeedNames(t *testing.T) {
	for _, name := range []string{"firewallrule", "trafficrules", "trafficroutes", "object-oriented-network-configs", "firewall-groups", "firewall-policies", "firewall-zones", "gateway-policies"} {
		s := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true, MissingFeeds: []string{name + " (HTTP 503)"}}}
		pm := BuildPresentationModel(s, risk.Report{}, config.NetworkConfig{}, nil, nil, nil, nil, nil)
		got := slices.ContainsFunc(pm.WANFlows, func(f WANFlow) bool { return f.Kind == "coverage" && f.Label == "Missing telemetry: firewall policies" })
		if want := name == "firewall-policies" || name == "firewall-zones" || name == "gateway-policies"; got != want {
			t.Errorf("%s: %+v", name, pm.WANFlows)
		}
	}
}

// TestWidePortRangeForwardMarksServiceWAN verifies that a port-range forward
// wider than 64 ports marks matching open TCP ports as "wan" and adds a concise
// UDP range chip when no concrete UDP service inside a wide UDP forward was observed.
func TestWidePortRangeForwardMarksServiceWAN(t *testing.T) {
	now := time.Now().UTC()
	snap := &unifi.Snapshot{
		Site: "default",
		Networks: []unifi.Network{
			{ID: "n1", Name: "LAN", VLAN: "1", Subnet: "192.168.1.1/24", Purpose: "corporate", ZoneName: "Internal"},
		},
		Clients: []unifi.Client{
			{MAC: "55:55:55:55:55:10", IP: "192.168.1.10", Name: "app-srv", NetworkName: "LAN"},
		},
	}
	clientViews := []ClientView{
		{Client: snap.Clients[0], OpenPorts: []int{8080}, LastScannedAt: &now},
	}
	report := risk.Report{
		WANSurface: []risk.ExposureAssessment{
			{
				Forward: unifi.PortForward{
					ID: "pf-wide", Name: "Wide Range", Enabled: true, Proto: "tcp",
					DstPort: "8000-9000", FwdIP: "192.168.1.10", FwdPort: "8000-9000", Src: "any",
				},
				Client:   snap.Clients[0],
				Severity: checks.SeverityCritical,
			},
			{
				Forward: unifi.PortForward{
					ID: "pf-udp-wide", Name: "RTP UDP Range", Enabled: true, Proto: "udp",
					DstPort: "10000-20000", FwdIP: "192.168.1.10", FwdPort: "10000-20000", Src: "any",
				},
				Client:   snap.Clients[0],
				Severity: checks.SeverityHigh,
			},
		},
	}

	pm := BuildPresentationModel(snap, report, config.NetworkConfig{}, nil, clientViews, nil, nil, nil)
	ent := pm.Entities["host:55:55:55:55:55:10"]
	if ent == nil || len(ent.Services) != 2 {
		t.Fatalf("expected TCP 8080 + wide UDP range chip (2 services), got %+v", ent)
	}
	var sawTCP, sawWideUDP bool
	for _, svc := range ent.Services {
		if svc.Port == 8080 && svc.Transport == "tcp" && svc.Reachable == "wan" {
			sawTCP = true
		}
		if svc.Transport == "udp" && svc.Reachable == "wan" && svc.Label == "UDP :10000-20000" {
			sawWideUDP = true
		}
	}
	if !sawTCP || !sawWideUDP {
		t.Fatalf("expected wan TCP :8080 and wan UDP :10000-20000 chips, got %+v", ent.Services)
	}
}

// TestForwardWithSharedAddress leaves an ambiguous WAN flow on its IP, not either claimant.
func TestForwardWithSharedAddress(t *testing.T) {
	const ip = "2001:db8::7"
	a := unifi.Client{MAC: "00:00:5e:00:53:01", IP: "192.0.2.7", IPv6: []string{ip}}
	b := unifi.Client{MAC: "00:00:5e:00:53:02", IP: a.IP, IPv6: []string{"2001:db8:0:0:0:0:0:7"}}
	s := &unifi.Snapshot{Clients: []unifi.Client{a, b}, PortForwards: []unifi.PortForward{
		{ID: "media", FwdIP: ip, FwdPort: "5555", DstPort: "5555", Enabled: true, Proto: "udp"},
		{ID: "web", FwdIP: a.IP, FwdPort: "443", DstPort: "443", Enabled: true, Proto: "tcp"},
	}}
	observed := ClientView{Client: a, OpenPorts: []int{443}}
	profiles := []probe.HostProfile{{Client: a, Services: []probe.Service{{IP: a.IP, Port: 443, Protocol: "https"}}}}
	for _, clients := range [][]ClientView{{observed, {Client: b}}, {{Client: b}, observed}} {
		pm := BuildPresentationModel(s, risk.Evaluate(s, nil, config.NetworkConfig{}), config.NetworkConfig{}, nil, clients, nil, nil, profiles)
		if !slices.ContainsFunc(pm.WANFlows, func(f WANFlow) bool { return f.TargetIP == ip && f.TargetID == "" }) {
			t.Errorf("ambiguous forward: %+v", pm.WANFlows)
		}
		if rows := pm.Entities["host:"+a.MAC].Services; len(rows) != 1 || rows[0].Port != 443 || rows[0].Reachable != "wan" {
			t.Errorf("observed forwarded listener: %+v", rows)
		}
		if rows := pm.Entities["host:"+b.MAC].Services; len(rows) != 0 {
			t.Errorf("unobserved services on claimant: %+v", rows)
		}
	}
	s.Clients = []unifi.Client{a}
	s.Devices = []unifi.Device{{Type: "usw", MAC: b.MAC, IP: a.IP}}
	pm := BuildPresentationModel(s, risk.Evaluate(s, nil, config.NetworkConfig{}), config.NetworkConfig{}, nil, []ClientView{observed}, nil, nil, profiles)
	if !slices.ContainsFunc(pm.WANFlows, func(f WANFlow) bool { return f.TargetIP == a.IP && f.TargetID == "" }) {
		t.Errorf("client and switch share a backend: %+v", pm.WANFlows)
	}
}

// TestSharedAddressFinding shows an address-only finding on each claimant but
// counts it once. A MAC-specific observation goes only to that device or client.
func TestSharedAddressFinding(t *testing.T) {
	const ip, v6 = "192.0.2.7", "2001:db8::7"
	nas := unifi.Client{MAC: "00:00:5e:00:53:01", Name: "nas", IP: ip, IPv6: []string{v6}}
	for _, tc := range []struct {
		subject          unifi.Client
		phoneIP, phoneV6 string
		observed         []string
		both             bool
	}{
		{unifi.Client{IP: ip}, ip, "2001:db8::8", nil, true},
		{nas, ip, v6, nil, false},
		{unifi.Client{IP: ip, IPv6: []string{v6}}, ip, "2001:db8::8", []string{v6}, false},
		{unifi.Client{IP: ip, IPv6: []string{v6}}, "192.0.2.8", v6, []string{v6}, true},
		{unifi.Client{IP: ip, IPv6: []string{v6}}, ip, "2001:db8::8", []string{ip, v6}, true},
	} {
		phone := unifi.Client{MAC: "00:00:5e:00:53:02", Name: "phone", IP: tc.phoneIP, IPv6: []string{tc.phoneV6}}
		s := &unifi.Snapshot{Clients: []unifi.Client{nas, phone}}
		f := checks.Finding{CheckID: "UB-0019", Category: "oob-bmc", Client: tc.subject, ObservedIPs: tc.observed, Port: 623, Transport: "udp", EffectiveSeverity: checks.SeverityHigh}
		pm := BuildPresentationModel(s, risk.Report{Findings: []checks.Finding{f}}, config.NetworkConfig{}, nil, []ClientView{{Client: nas}, {Client: phone}}, nil, nil, nil)
		if pm.Census.ExposedCount != 1 || len(pm.Queue) != 1 || pm.Queue[0].SubjectID != "host:"+nas.MAC {
			t.Errorf("MAC=%q endpoints=%v: exposed=%d queue=%+v", tc.subject.MAC, tc.observed, pm.Census.ExposedCount, pm.Queue)
		}
		for _, cl := range s.Clients {
			ent := pm.Entities["host:"+cl.MAC]
			got := slices.ContainsFunc(ent.Reasons, func(r Reason) bool { return r.Ref == f.CheckID && r.Port == 623 })
			if got != (cl.MAC == nas.MAC || tc.both) {
				t.Errorf("IPMI on %s: MAC=%q endpoints=%v attached=%t", cl.Name, tc.subject.MAC, tc.observed, got)
			}
			if ent.IsBMC != (cl.MAC == nas.MAC && !tc.both) {
				t.Errorf("%s BMC=%t with endpoints=%v both=%t", cl.Name, ent.IsBMC, tc.observed, tc.both)
			}
			if cl.MAC == phone.MAC && len(tc.observed) == 2 && (len(ent.Services) != 1 || ent.Services[0].AddressFamily != "ipv4") {
				t.Errorf("IPv4-only listener on phone: %+v", ent.Services)
			}
		}
	}
	sw := unifi.Device{Type: "usw", Name: "Switch", MAC: nas.MAC, IP: ip}
	other := unifi.Device{Type: "usw", Name: "Other switch", MAC: "00:00:5e:00:53:03", IP: ip}
	alias := nas
	alias.MAC = "00-00-5E-00-53-01"
	for _, tc := range []struct {
		name    string
		mac     string
		devices []unifi.Device
		clients []unifi.Client
		owners  []string
	}{
		{"device MAC", alias.MAC, []unifi.Device{sw, other}, nil, []string{"dev:" + sw.MAC}},
		{"device address", "", []unifi.Device{sw}, nil, []string{"dev:" + sw.MAC}},
		{"two switches", "", []unifi.Device{other, sw}, nil, []string{"dev:" + sw.MAC, "dev:" + other.MAC}},
		{"host and switch", "", []unifi.Device{other}, []unifi.Client{nas}, []string{"host:" + nas.MAC, "dev:" + other.MAC}},
		{"device also a client", "", []unifi.Device{sw}, []unifi.Client{nas}, []string{"host:" + nas.MAC}},
		{"same MAC in two formats", "", []unifi.Device{sw}, []unifi.Client{alias}, []string{"host:00-00-5e-00-53-01"}},
		{"distinct management address", "", []unifi.Device{sw}, []unifi.Client{{MAC: sw.MAC, IP: "192.0.2.8"}}, []string{"dev:" + sw.MAC}},
	} {
		s := &unifi.Snapshot{Devices: tc.devices, Clients: tc.clients}
		var clients []ClientView
		for _, cl := range s.Clients {
			clients = append(clients, ClientView{Client: cl})
		}
		f := checks.Finding{CheckID: "UB-0019", Category: "oob-bmc", Client: unifi.Client{IP: ip, MAC: tc.mac}, Port: 623, Transport: "udp", EffectiveSeverity: checks.SeverityHigh}
		pm := BuildPresentationModel(s, risk.Report{Findings: []checks.Finding{f}}, config.NetworkConfig{}, nil, clients, nil, nil, nil)
		if pm.Census.ExposedCount != 1 || len(pm.Queue) != 1 || pm.Queue[0].SubjectID != tc.owners[0] {
			t.Errorf("%s: exposed=%d queue=%+v", tc.name, pm.Census.ExposedCount, pm.Queue)
		}
		for id, ent := range pm.Entities {
			got := slices.ContainsFunc(ent.Reasons, func(r Reason) bool { return r.Ref == f.CheckID })
			if got != slices.Contains(tc.owners, id) {
				t.Errorf("%s: IPMI on %s = %t", tc.name, id, got)
			}
			if ent.Kind == "device" && (ent.IsBMC || ent.Role != "switch") {
				t.Errorf("%s: switch %s: role=%q BMC=%t", tc.name, id, ent.Role, ent.IsBMC)
			}
		}
	}
}

// TestFirewallPolicyWANFlowRoutingAndHostResolution verifies that
// UB-UNIFI-FW-ISO-LEAK does not appear in WANFlows, while UB-UNIFI-FW-WAN-LAN
// sets TargetIP, resolves TargetID to the concrete IPv4/IPv6 host entity, and
// does not double-count the finding across two queue items or Census.ExposedCount.
func TestFirewallPolicyWANFlowRoutingAndHostResolution(t *testing.T) {
	now := time.Now().UTC()
	snap := &unifi.Snapshot{
		Site: "default",
		Devices: []unifi.Device{
			{Name: "Gateway", MAC: "aa:00:00:00:00:01", IP: "192.168.1.1", Model: "UDM-Pro", Type: "udm"},
		},
		Clients: []unifi.Client{
			{MAC: "55:55:55:55:55:20", IP: "192.168.1.20", IPv6: []string{"2001:db8::20"}, Name: "Dev Laptop", NetworkName: "LAN"},
		},
	}
	clientViews := []ClientView{
		{Client: snap.Clients[0], LastScannedAt: &now},
	}
	report := risk.Report{
		Findings: []checks.Finding{
			{
				CheckID:           "UB-UNIFI-FW-ISO-LEAK",
				Title:             "Broad Isolated-to-Internal Firewall Policy (Guest Leak)",
				EffectiveSeverity: checks.SeverityHigh,
				Client:            unifi.Client{MAC: "fw:p1", IP: "192.168.1.1", Name: "Guest Leak", NetworkName: "Hotspot -> Internal"},
			},
			{
				CheckID:           "UB-UNIFI-FW-WAN-LAN",
				Title:             "WAN-to-LAN Firewall Policy Allows Inbound Traffic (IPv6 Pinhole)",
				EffectiveSeverity: checks.SeverityHigh,
				Client:            unifi.Client{MAC: "fw:p2", IP: "2001:db8::20", Name: "IPv6 Pinhole", NetworkName: "External -> Internal"},
			},
		},
	}

	pm := BuildPresentationModel(snap, report, config.NetworkConfig{}, nil, clientViews, nil, nil, nil)
	if len(pm.WANFlows) != 1 {
		t.Fatalf("expected only 1 WANFlow (WAN-LAN, not ISO-LEAK), got %+v", pm.WANFlows)
	}
	wf := pm.WANFlows[0]
	if wf.TargetID != "host:55:55:55:55:55:20" || wf.TargetIP != "2001:db8::20" || wf.TargetName != "Dev Laptop" {
		t.Fatalf("expected WAN-LAN WANFlow to target Dev Laptop, got %+v", wf)
	}
	laptop := pm.Entities["host:55:55:55:55:55:20"]
	if laptop == nil || laptop.State != VerdictExposed {
		t.Fatalf("expected IPv6-pinholed host to be Exposed, got %+v", laptop)
	}
	if len(laptop.Reasons) != 1 || !laptop.Reasons[0].Secondary {
		t.Fatalf("expected secondary reason on host for WAN-LAN rule already represented in WANFlows, got %+v", laptop.Reasons)
	}
	wanQueueItems := 0
	for _, q := range pm.Queue {
		if q.ReasonRef == "UB-UNIFI-FW-WAN-LAN" {
			wanQueueItems++
		}
	}
	if wanQueueItems != 1 {
		t.Fatalf("expected exactly 1 queue item for UB-UNIFI-FW-WAN-LAN, got %d: %+v", wanQueueItems, pm.Queue)
	}
}

// TestHeadlineNotAllClearWhenUnassessedOrUnexpectedWAN verifies that
// PresentationModel.Headline never says "All clear" when hosts are unassessed
// or when an unexpected WAN port forward is present.
func TestHeadlineNotAllClearWhenUnassessedOrUnexpectedWAN(t *testing.T) {
	now := time.Now().UTC()
	snap := &unifi.Snapshot{
		Site: "default",
		Clients: []unifi.Client{
			{MAC: "77:77:77:77:77:01", IP: "192.168.1.10", Name: "rdp-box", NetworkName: "LAN"},
		},
	}

	// Case 1: unassessed host with empty queue.
	pmUnassessed := BuildPresentationModel(snap, risk.Report{}, config.NetworkConfig{}, nil, []ClientView{{Client: snap.Clients[0], LastScannedAt: &now}}, nil, nil, nil)
	if strings.HasPrefix(pmUnassessed.Headline, "All clear") {
		t.Fatalf("headline must not say All clear while hosts are unassessed: %q", pmUnassessed.Headline)
	}

	// Case 2: scanned clean host with critical RDP WAN forward.
	repWAN := risk.Report{
		WANSurface: []risk.ExposureAssessment{
			{
				Forward:  unifi.PortForward{ID: "pf-rdp", Name: "RDP", Enabled: true, Proto: "tcp", DstPort: "3389", FwdIP: "192.168.1.10", FwdPort: "3389", Src: "any"},
				Client:   snap.Clients[0],
				Severity: checks.SeverityCritical,
			},
		},
	}
	pmWAN := BuildPresentationModel(snap, repWAN, config.NetworkConfig{}, nil, []ClientView{{Client: snap.Clients[0], LastScannedAt: &now, AssessmentComplete: true}}, nil, nil, nil)
	if strings.HasPrefix(pmWAN.Headline, "All clear") {
		t.Fatalf("headline must not say All clear with unexpected WAN forward: %q", pmWAN.Headline)
	}
}

// TestPlacementLookupFallsBackToMACForIPv6OnlyHost verifies that a host without
// an IPv4 address still receives its placement review via placementByMAC.
func TestPlacementLookupFallsBackToMACForIPv6OnlyHost(t *testing.T) {
	now := time.Now().UTC()
	snap := &unifi.Snapshot{
		Site: "default",
		Clients: []unifi.Client{
			{MAC: "88:88:88:88:88:01", IP: "", IPv6: []string{"2001:db8::99"}, Name: "IPv6 Cam", NetworkName: "LAN"},
		},
	}
	topo := &topology.Model{
		VLANs: []topology.VLANGroup{
			{
				Name: "LAN",
				Clients: []topology.ClientNode{
					{Name: "IPv6 Cam", IP: "", MAC: "88:88:88:88:88:01", Placement: topology.PlacementIsolate, PlacementReason: "camera on trusted LAN"},
				},
			},
		},
	}
	clientViews := []ClientView{
		{Client: snap.Clients[0], LastScannedAt: &now},
	}

	pm := BuildPresentationModel(snap, risk.Report{}, config.NetworkConfig{}, topo, clientViews, nil, nil, nil)
	cam := pm.Entities["host:88:88:88:88:88:01"]
	if cam == nil || len(cam.Reasons) != 1 || cam.Reasons[0].Ref != "VLAN-PLACEMENT" {
		t.Fatalf("expected IPv6-only host to get placement review via MAC fallback, got %+v", cam)
	}
}

// TestUnusedPortsCountedOnceWithoutDoubleCounting verifies that indoor ports
// zoned "unused" are aggregated once per switch without creating duplicate
// per-port queue items or mislabeling indoor unused ports as external even when
// the upstream risk finding title contains "External".
func TestUnusedPortsCountedOnceWithoutDoubleCounting(t *testing.T) {
	snap := &unifi.Snapshot{
		Site: "default",
		Devices: []unifi.Device{
			{Name: "Closet Switch", MAC: "aa:00:00:00:00:05", IP: "192.168.1.5", Model: "USW-8", Type: "usw"},
		},
	}
	report := risk.Report{
		SwitchPorts: []risk.SwitchDeviceView{
			{
				Name:           "Closet Switch",
				MAC:            "aa:00:00:00:00:05",
				ExternalDevice: false,
				Ports: []risk.SwitchPortView{
					{PortIdx: 5, Zone: "unused", State: "inactive_enabled", TaggedPolicy: "all"},
					{PortIdx: 6, Zone: "unused", State: "inactive_enabled", TaggedPolicy: "all"},
				},
			},
		},
		Findings: []checks.Finding{
			{
				CheckID:           "UB-UNIFI-PORT-EXT-UNUSED-OPEN",
				Title:             "Unused External Switch Ports Left Enabled (Closet Switch: 2 port(s))",
				EffectiveSeverity: checks.SeverityHigh,
				Client:            unifi.Client{MAC: "aa:00:00:00:00:05", IP: "192.168.1.5", Name: "Closet Switch"},
				Port:              5,
			},
		},
	}

	pm := BuildPresentationModel(snap, report, config.NetworkConfig{}, nil, nil, nil, nil, nil)
	perimItems := 0
	for _, q := range pm.Queue {
		if q.Category == "perimeter" {
			perimItems++
			if strings.Contains(strings.ToLower(q.Sentence), "external") {
				t.Fatalf("indoor unused-only switch must not say external in queue sentence: %q", q.Sentence)
			}
		}
	}
	if perimItems != 1 {
		t.Fatalf("expected exactly 1 perimeter queue item for 2 unused ports, got %d: %+v", perimItems, pm.Queue)
	}
	if pm.Census.ExposedCount != 1 {
		t.Fatalf("expected Census.ExposedCount=1 for single switch unused-ports rollup, got %d", pm.Census.ExposedCount)
	}
	t.Run("dashboard", func(t *testing.T) {
		payload, err := json.Marshal(pm)
		if err != nil {
			t.Fatal(err)
		}
		runDashboardScript(t, "const vm = "+string(payload)+";"+`
state = {view: vm};
const page = () => { renderCheckup(); return document.getElementById("view-checkup").innerHTML; };
assert.match(page(), /1 thing worth tightening up/);
assert.match(page(), /1 cable or port alert</);
assert.match(page(), /Indoor Switch Port Alerts \(1\)/);
assert.match(page(), /2 unused ports left enabled/);
assert.equal(physicalSocketAlerts(vm).length, 2);
const port = vm.entities[vm.physical[0].port_ids[0]];
assert.equal("assessment_complete" in port, false);
port.side = "outside";
assert.match(page(), /Cables Going Outside Your House \(1\)/);
assert.match(page(), /Closet Switch <span class="tag warn">Fix<\/span>/);
assert.doesNotMatch(page(), /Indoor Switch Port Alerts/);
port.reasons[0].override_status = "active";
assert.match(page(), /Indoor Switch Port Alerts \(1\)/);
assert.doesNotMatch(page(), /Cables Going Outside Your House/);`)
	})

	// The controller names the first jack in the aggregate. Accepting that
	// jack must leave its sibling and the switch's queue entry actionable.
	merged := overrides.Merged{Risks: []overrides.RiskOverride{{
		ID: overrides.FindingActionID(report.Findings[0], snap), Disposition: overrides.DispositionAccept, Source: overrides.SourceUI,
	}}}
	in := overrides.EvaluateInput{Snapshot: snap, Report: report, Merged: merged}
	merged.Risks[0].Baseline = overrides.CaptureBaseline(merged.Risks[0].ID, in)
	eval := overrides.EvaluateRisks(in)
	AttachOverrides(pm, snap, config.NetworkConfig{}, nil, merged, eval, true)
	if pm.Entities[portEntityID(snap.Devices[0].MAC, 5)].State != VerdictOK ||
		pm.Entities[portEntityID(snap.Devices[0].MAC, 6)].State != VerdictExposed ||
		pm.Census.ExposedCount != 1 || len(pm.Queue) != 1 || !strings.Contains(pm.Queue[0].Sentence, "1 unused port left enabled") {
		t.Fatalf("single jack override covered a sibling: census %+v, queue %+v", pm.Census, pm.Queue)
	}

}

// TestActivePortMarkedUnused checks that an active link on a jack marked unused appears on the
// house map and counts once in the switch's queue entry. The aggregate finding stays open until
// decisions cover every jack it lists.
func TestActivePortMarkedUnused(t *testing.T) {
	const mac = "00:00:5e:00:53:02"
	cfg := config.NetworkConfig{PhysicalPorts: []config.PhysicalPortRule{{Device: mac, Port: 2, Zone: "unused"}, {Device: mac, Port: 3, Zone: "unused"}}}
	snap := &unifi.Snapshot{Devices: []unifi.Device{{Name: "Garage Switch", MAC: mac, Type: "usw", Ports: []unifi.SwitchPort{
		{PortIdx: 1, Enabled: true, TaggedVLANMgmt: "block_all"},
		{PortIdx: 2, Enabled: true, Up: true, TaggedVLANMgmt: "block_all"},
		{PortIdx: 3},
		{PortIdx: 4, Enabled: true, Up: true, TaggedVLANMgmt: "block_all", PortSecurityEnabled: true},
	}}}}
	ports, findings, _ := risk.AnalyzeSwitchPorts(snap, cfg, nil, nil)
	pm := BuildPresentationModel(snap, risk.Report{SwitchPorts: ports, Findings: findings}, cfg, nil, nil, nil, nil, nil)
	active := pm.Entities[portEntityID(mac, 2)]
	if active.State != VerdictExposed || active.PortZone != "unused" || active.PortState != "active" || len(active.Reasons) != 1 {
		t.Errorf("active jack: verdict=%s zone=%s link=%s reasons=%d", active.State, active.PortZone, active.PortState, len(active.Reasons))
	} else if r := active.Reasons[0]; r.Ref != "UB-UNIFI-PORT-EXT-UNUSED-OPEN" || !strings.Contains(r.Title, "marked unused") || !strings.Contains(r.Observed, "active link") || !r.Secondary {
		t.Errorf("active jack reason: %+v", r)
	}
	for _, idx := range []int{3, 4} {
		if p := pm.Entities[portEntityID(mac, idx)]; p.State != VerdictOK || len(p.Reasons) != 0 {
			t.Errorf("port %d: unexpected %s with reasons %+v", idx, p.State, p.Reasons)
		}
	}
	if len(pm.Queue) != 1 || pm.Queue[0].SubjectID != devEntityID(mac) || pm.Census.ExposedCount != 1 || !strings.Contains(pm.Queue[0].Sentence, "2 ports should be disabled (1 with an active link)") {
		t.Errorf("switch rollup: queue=%+v exposed=%d", pm.Queue, pm.Census.ExposedCount)
	}
	payload, err := json.Marshal(pm)
	if err != nil {
		t.Fatal(err)
	}
	runDashboardScript(t, "const vm = "+string(payload)+";"+`
state = {view: vm};
renderHouse();
const house = document.getElementById("view-house").innerHTML;
assert.match(house, /Highlight Issues \(2\)/);
assert.match(house, /Socket #2 · active link · Needs attention/);
assert.deepEqual(physicalSocketAlerts(vm).map(p => p.port_idx), [1, 2]);`)
	in := overrides.EvaluateInput{Snapshot: snap, Report: risk.Report{SwitchPorts: ports, Findings: findings}, Merged: overrides.Merged{Risks: []overrides.RiskOverride{{ID: active.Reasons[0].ActionID, Source: overrides.SourceUI, Disposition: overrides.DispositionAccept}}}}
	in.Merged.Risks[0].Baseline = overrides.CaptureBaseline(active.Reasons[0].ActionID, in)
	AttachOverrides(pm, snap, cfg, nil, in.Merged, overrides.EvaluateRisks(in), true)
	if active.State != VerdictOK || pm.Entities[portEntityID(mac, 1)].State != VerdictExposed {
		t.Errorf("accepted second jack: first=%s second=%s", pm.Entities[portEntityID(mac, 1)].State, active.State)
	}
	first := overrides.RiskOverride{ID: "act:port-ext:" + mac + ":1", Source: overrides.SourceConfig, Disposition: overrides.DispositionAccept}
	second := in.Merged.Risks[0]
	for _, rules := range [][]overrides.RiskOverride{{first}, {first, second}} {
		in.Merged.Risks = rules
		diff := risk.Diff{NewFindings: slices.Clone(findings)}
		overrides.EvaluateRisks(in).SuppressDiff(&diff, &risk.State{}, snap)
		if len(diff.NewFindings) != 2-len(rules) {
			t.Errorf("%d accepted jack(s): %d new findings", len(rules), len(diff.NewFindings))
		}
	}
}

// TestQueueSentenceReportsActualCheckFindingCount verifies that when a host has
// both exact CVEs and check findings, the queue sentence reports the real
// check-finding count rather than hard-coded "0 check findings".
func TestQueueSentenceReportsActualCheckFindingCount(t *testing.T) {
	now := time.Now().UTC()
	snap := &unifi.Snapshot{
		Site: "default",
		Clients: []unifi.Client{
			{MAC: "99:99:99:99:99:01", IP: "192.168.1.30", Name: "media-box", NetworkName: "LAN"},
		},
	}
	clientViews := []ClientView{
		{Client: snap.Clients[0], OpenPorts: []int{5900, 23}, LastScannedAt: &now},
	}
	exact := []cve.ProductSummary{
		{
			Product:     cve.Product{HostIP: "192.168.1.30", Label: "OpenSSH", Version: "8.9p1"},
			Confidence:  cve.ConfidenceExact,
			TotalCVEs:   2,
			MaxSeverity: checks.SeverityCritical,
			MaxCVSS:     9.8,
			TopCVEs:     []string{"CVE-2026-2000"},
		},
	}
	report := risk.Report{
		Findings: []checks.Finding{
			{CheckID: "UB-0002", Title: "Open VNC", EffectiveSeverity: checks.SeverityHigh, Client: snap.Clients[0], Port: 5900},
			{CheckID: "UB-0009", Title: "TLS 1.0", EffectiveSeverity: checks.SeverityMedium, Client: snap.Clients[0], Port: 23},
		},
	}

	pm := BuildPresentationModel(snap, report, config.NetworkConfig{}, nil, clientViews, exact, nil, nil)
	if len(pm.Queue) != 1 || !strings.Contains(pm.Queue[0].Sentence, "2 check findings") {
		t.Fatalf("expected queue sentence to report 2 check findings, got %+v", pm.Queue)
	}
	// A critical check on a shared address belongs to the first claimant's queue item
	other := unifi.Client{MAC: "00:00:5e:00:53:01", IP: "192.0.2.7", IPv6: []string{"2001:db8::7"}}
	snap.Clients[0].IPv6 = other.IPv6
	snap.Clients = append(snap.Clients, other)
	clientViews[0].Client = snap.Clients[0]
	clientViews = append(clientViews, ClientView{Client: other})
	exact[0].MaxSeverity = checks.SeverityHigh
	report.Findings = append(report.Findings, checks.Finding{CheckID: "UB-0001", Port: 23, EffectiveSeverity: checks.SeverityCritical, ObservedIPs: other.IPv6})
	pm = BuildPresentationModel(snap, report, config.NetworkConfig{}, nil, clientViews, exact, nil, nil)
	if len(pm.Queue) != 2 || pm.Queue[0].SubjectID != "host:"+other.MAC || pm.Queue[1].Severity != "high" || !strings.Contains(pm.Queue[1].Sentence, "2 check findings") {
		t.Fatalf("secondary check raised a queue item's severity or count: %+v", pm.Queue)
	}
}

// TestUDPForwardServiceChipsAreDeterministicallySorted verifies that UDP
// forward service chips are appended in sorted port order across rebuilds.
func TestUDPForwardServiceChipsAreDeterministicallySorted(t *testing.T) {
	now := time.Now().UTC()
	snap := &unifi.Snapshot{
		Site: "default",
		Clients: []unifi.Client{
			{MAC: "aa:bb:cc:dd:ee:01", IP: "192.168.1.40", Name: "game-box", NetworkName: "LAN"},
		},
	}
	clientViews := []ClientView{
		{Client: snap.Clients[0], LastScannedAt: &now},
	}
	report := risk.Report{
		WANSurface: []risk.ExposureAssessment{
			{
				Forward:  unifi.PortForward{ID: "pf-udp", Name: "Game UDP", Enabled: true, Proto: "udp", DstPort: "27015-27030", FwdIP: "192.168.1.40", FwdPort: "27015-27030", Src: "any"},
				Client:   snap.Clients[0],
				Severity: checks.SeverityMedium,
			},
		},
	}

	for run := 0; run < 10; run++ {
		pm := BuildPresentationModel(snap, report, config.NetworkConfig{}, nil, clientViews, nil, nil, nil)
		ent := pm.Entities["host:aa:bb:cc:dd:ee:01"]
		if ent == nil || len(ent.Services) != 16 {
			t.Fatalf("expected 16 UDP services, got %+v", ent)
		}
		for i := 1; i < len(ent.Services); i++ {
			if ent.Services[i].Port <= ent.Services[i-1].Port {
				t.Fatalf("UDP services not sorted on run %d: %+v", run, ent.Services)
			}
		}
	}
}

// TestServiceChipKeepsHighestSeverityLabel verifies that a later lower-severity
// finding on the same port never overwrites the higher-severity service chip label.
func TestServiceChipKeepsHighestSeverityLabel(t *testing.T) {
	now := time.Now().UTC()
	snap := &unifi.Snapshot{
		Site: "default",
		Clients: []unifi.Client{
			{MAC: "aa:bb:cc:dd:ee:02", IP: "192.168.1.41", Name: "rack-bmc", NetworkName: "LAN"},
		},
	}
	clientViews := []ClientView{
		{Client: snap.Clients[0], OpenPorts: []int{443}, LastScannedAt: &now},
	}
	report := risk.Report{
		Findings: []checks.Finding{
			{CheckID: "UB-2026-0002", Title: "iDRAC Exposed", EffectiveSeverity: checks.SeverityCritical, Client: snap.Clients[0], Port: 443},
			{CheckID: "UB-0009", Title: "TLS 1.0/1.1", EffectiveSeverity: checks.SeverityMedium, Client: snap.Clients[0], Port: 443},
			{CheckID: "UB-0042", Title: "HTTPS Observed", ClaimKind: checks.ClaimServiceObserved, EffectiveSeverity: checks.SeverityInfo, Client: snap.Clients[0], Port: 443},
		},
	}

	pm := BuildPresentationModel(snap, report, config.NetworkConfig{}, nil, clientViews, nil, nil, nil)
	ent := pm.Entities["host:aa:bb:cc:dd:ee:02"]
	if ent == nil || len(ent.Services) != 1 {
		t.Fatalf("expected 1 service on port 443, got %+v", ent)
	}
	if ent.Services[0].Label != "iDRAC/iLO :443" || ent.Services[0].Severity != "critical" {
		t.Fatalf("expected highest-severity chip label iDRAC/iLO :443 (critical), got %+v", ent.Services[0])
	}
}

// TestNetIsolatedHonorsTopologyIsolatedVLANs checks that a VLAN assigned to an
// isolated zone does not certify its listeners as unreachable from other networks.
func TestNetIsolatedHonorsTopologyIsolatedVLANs(t *testing.T) {
	now := time.Now().UTC()
	snap := &unifi.Snapshot{
		Site: "default",
		Networks: []unifi.Network{
			{ID: "n-iot", Name: "IoT", VLAN: "30", Subnet: "192.168.30.1/24", Purpose: "corporate", ZoneName: "CustomIoT", IsolationEnabled: false},
		},
		Clients: []unifi.Client{
			{MAC: "aa:bb:cc:dd:ee:03", IP: "192.168.30.10", Name: "smart-plug", NetworkName: "IoT"},
		},
	}
	topo := topology.Build(snap, nil, config.NetworkConfig{IsolatedVLANs: []string{"IoT"}})
	clientViews := []ClientView{
		{Client: snap.Clients[0], OpenPorts: []int{80}, LastScannedAt: &now},
	}

	pm := BuildPresentationModel(snap, risk.Report{}, config.NetworkConfig{}, topo, clientViews, nil, nil, nil)
	ent := pm.Entities["host:aa:bb:cc:dd:ee:03"]
	if ent == nil || len(ent.Services) != 1 || ent.Services[0].Reachable != "unknown" {
		t.Fatalf("expected unverified lateral reach, got %+v", ent)
	}
}

// TestDashboardHTMLInvariants verifies UI/JS invariants in index.html including
// auth sign-in flow, initial splash gating, progress-tick view transitions,
// indoor vs outdoor port separation, reason_ref matching, Devices CVE filter
// accuracy, safe hash decoding, zero inline handlers, and typography rules.
func TestDashboardHTMLInvariants(t *testing.T) {
	html := string(dashboardHTML)

	// Checking indicator must derive from state.scanning / scan_progress.initial, not unassessed > 0.
	if strings.Contains(html, "Boolean(state.scanning || unassessed > 0)") {
		t.Fatal("index.html must not derive checking from unassessed > 0")
	}
	if !strings.Contains(html, "Boolean(state.scanning || (state.scan_progress && state.scan_progress.initial))") {
		t.Fatal("index.html must derive checking from state.scanning || scan_progress.initial")
	}

	// Initial splash must only activate when scan_progress.initial is true (not on targeted rescans).
	if !strings.Contains(html, "function isInitialScanActive() {\n  if (!state || isStaticMode) return false;\n  const hasBaseline = Boolean(state.last_full_scan_at && !String(state.last_full_scan_at).startsWith(\"0001-\"));\n  if (hasBaseline) return false;\n  return Boolean(state.scan_progress && state.scan_progress.initial);\n}") {
		t.Fatal("isInitialScanActive must gate strictly on scan_progress.initial")
	}

	// Safety Features must handle absent/null settings and unavailable settings feeds
	// as Unknown rather than green Off.
	for _, needle := range []string{
		"const hasSettings = rawSettings != null",
		"vis.settings_available === false",
		`includes("security-settings")`,
		`"Unknown (feed unavailable)"`,
		`!hasSettings ? settingsUnknownVal`,
		`sshModeUnknown = s.ssh_enabled && !s.ssh_password_auth_known`,
		`sshModeUnknown ? "Unknown"`,
		`sshModeUnknown ? "neutral"`,
	} {
		if !strings.Contains(html, needle) {
			t.Fatalf("index.html missing stale/absent settings guard %q", needle)
		}
	}

	// DOM patching must preserve focus/details state, skip scan_progress tab rebuilds
	// while a tab view is already active, and render when exiting the initial splash.
	if !strings.Contains(html, "function patchContainerHTML(") || !strings.Contains(html, "if (progressOnly && !hadSplash && hasActiveView) return;") {
		t.Fatal("index.html must preserve focus/details state and render full view when transitioning out of splash")
	}

	// Token sign-in overlay must post to /api/v1/session on HTTP 401, preserve existing
	// error text on subsequent 401 polls, and reconnect SSE once /api/v1/state succeeds.
	for _, needle := range []string{
		`id="auth-overlay"`,
		`id="auth-form"`,
		`fetch("/api/v1/session"`,
		`r.status === 401`,
		`if (!authRequired) showAuthOverlay("")`,
		`const needReconnectSSE = authRequired || !sseSource;`,
		`hideAuthOverlay();`,
		`sseDisconnected = false;`,
		`sseRetryMs = 1000;`,
		`connectSSE();`,
	} {
		if !strings.Contains(html, needle) {
			t.Fatalf("index.html missing API token auth/SSE recovery marker %q", needle)
		}
	}

	// Indoor switch port alerts must stay separate from outdoor cable alerts,
	// match reasons by reason_ref, and exclude secondary reasons from hero host counts.
	for _, needle := range []string{"Indoor Switch Port Alerts", "function matchQueueReason(", "function hasPrimaryExposedReason(", "Unused indoor switch ports are still active"} {
		if !strings.Contains(html, needle) {
			t.Fatalf("index.html missing indoor/dedupe/reason_ref marker %q", needle)
		}
	}

	// Unknown WAN coverage must not display Front door locked.
	if !strings.Contains(html, `"Coverage unknown"`) || !strings.Contains(html, "wanCoverageUnknown") {
		t.Fatal("index.html must handle unknown WAN coverage without claiming Front door locked")
	}

	// Splash must not appear when no scan runs, and last_scan_error must show Retry now banner.
	if strings.Contains(html, "|| (state.view?.census?.unassessed_count || 0) > 0") {
		t.Fatal("isInitialScanActive must not lock splash on unassessed_count when no scan runs")
	}
	if !strings.Contains(html, "state?.last_scan_error") || !strings.Contains(html, "Retry now") {
		t.Fatal("index.html must display last_scan_error with a Retry now button")
	}

	// Wi-Fi security badges must handle WEP, open, WPA1, WPA3, and disabled SSIDs.
	for _, needle := range []string{"function wifiSecurityBadge(", `"Legacy (WEP)"`, `"Legacy (WPA1/TKIP)"`, "w.enabled === false", ">Disabled<"} {
		if !strings.Contains(html, needle) {
			t.Fatalf("index.html missing Wi-Fi security marker %q", needle)
		}
	}

	// fmtTime must include date for static exports or non-today timestamps.
	if !strings.Contains(html, "isStaticMode || !sameDay") || !strings.Contains(html, "toLocaleDateString") {
		t.Fatal("fmtTime must include date for static snapshots and non-today timestamps")
	}

	// Friendly reason keys must match Go CheckIDs.
	if strings.Contains(html, `"UB-UNIFI-UPNP":`) || strings.Contains(html, `"UB-UNIFI-PORT-EXT-OPEN":`) {
		t.Fatal("index.html still contains mismatched UB-UNIFI-UPNP or UB-UNIFI-PORT-EXT-OPEN keys")
	}
	if !strings.Contains(html, `"UB-UNIFI-UPNP-ENABLED":`) || !strings.Contains(html, `"UB-UNIFI-PORT-EXT-UNRESTRICTED":`) {
		t.Fatal("index.html missing UB-UNIFI-UPNP-ENABLED or UB-UNIFI-PORT-EXT-UNRESTRICTED keys")
	}

	// Filter changes must call syncHash(false) (history.replaceState).
	for _, fn := range []string{"function setPortFilter(", "function setDeviceFilter(", "function setActivityFilter("} {
		if !strings.Contains(html, fn) {
			t.Fatalf("index.html missing filter history helper %q", fn)
		}
	}

	// decodeURIComponent in hash parsing must be wrapped in try/catch.
	if !strings.Contains(html, "try {\n      ent = decodeURIComponent(") {
		t.Fatal("index.html must wrap decodeURIComponent in try/catch when parsing location.hash")
	}

	// Zero inline onclick= handlers; use delegated data-entity-id / data-action listeners.
	if strings.Contains(html, "onclick=") {
		t.Fatal("index.html must not contain inline onclick= handlers")
	}
	if !strings.Contains(html, `closest("[data-action]")`) || !strings.Contains(html, `closest("[data-entity-id]")`) {
		t.Fatal("index.html missing delegated data-action / data-entity-id click handler")
	}

	// triggerRescan must send X-UniBlue-Request, check resp.ok, and surface errors via toast.
	for _, needle := range []string{`"X-UniBlue-Request": "1"`, "if (!resp.ok)", "Rescan request failed"} {
		if !strings.Contains(html, needle) {
			t.Fatalf("triggerRescan missing %q", needle)
		}
	}

	// SSE EventSource error handler must recreate on CLOSED with backoff and track sseDisconnected.
	for _, needle := range []string{"EventSource.CLOSED", "scheduleSSEReconnect()", "sseDisconnected"} {
		if !strings.Contains(html, needle) {
			t.Fatalf("SSE reconnect handler missing %q", needle)
		}
	}

	// Device-row WAN chips must render full port ranges (e.g. :10000-20000) instead
	// of truncating to the starting port.
	for _, needle := range []string{
		`const portDisp = /^\d+-\d+$/.test(labelPortPart) ? labelPortPart : String(svc.port);`,
		`Internet :${esc(portDisp)}`,
		`Internet (restricted) :${esc(portDisp)}`,
		`Forward (CGNAT) :${esc(portDisp)}`,
	} {
		if !strings.Contains(html, needle) {
			t.Fatalf("index.html missing device-row WAN range chip marker %q", needle)
		}
	}

	// Typography constraint: no en-dash or em-dash characters anywhere in index.html.
	if strings.ContainsAny(html, "\u2013\u2014") {
		t.Fatal("index.html must not contain en-dash or em-dash characters")
	}
}

// TestIPv6OnlyHostReceivesAdvisoriesAndClassification verifies that an
// IPv6-only client (Client.IP == "", Client.IPv6 populated) gets its exact and
// potential CVE advisories and profile services attached in BuildPresentationModel.
func TestIPv6OnlyHostReceivesAdvisoriesAndClassification(t *testing.T) {
	now := time.Now().UTC()
	v6Client := unifi.Client{
		MAC:         "00:17:88:aa:bb:99",
		IPv6:        []string{"fd00:30::99"},
		Name:        "hue-bridge",
		NetworkName: "IoT",
	}
	snap := &unifi.Snapshot{
		Site:    "default",
		Clients: []unifi.Client{v6Client},
	}
	clientViews := []ClientView{
		{
			Client:        v6Client,
			Class:         classify.Result{Category: classify.CategoryIoT, Role: "Philips Hue Bridge", Confidence: classify.ConfidenceHigh},
			LastScannedAt: &now,
		},
	}
	exact := []cve.ProductSummary{
		{
			Product:     cve.Product{HostIP: "fd00:30::99", Label: "Nginx", Version: "1.24.0"},
			Confidence:  cve.ConfidenceExact,
			TotalCVEs:   2,
			MaxSeverity: checks.SeverityHigh,
			MaxCVSS:     8.1,
			TopCVEs:     []string{"CVE-2026-9999"},
		},
	}
	profiles := []probe.HostProfile{
		{
			Client: v6Client,
			Services: []probe.Service{
				{Port: 443, Transport: "tcp", Protocol: "https", AddressFamily: "ipv6"},
			},
		},
	}

	pm := BuildPresentationModel(snap, risk.Report{}, config.NetworkConfig{}, nil, clientViews, exact, nil, profiles)
	ent := pm.Entities["host:00:17:88:aa:bb:99"]
	if ent == nil {
		t.Fatalf("missing IPv6-only host entity in presentation model")
	}
	if ent.Subtitle != "Philips Hue Bridge" {
		t.Fatalf("expected role Philips Hue Bridge, got %q", ent.Subtitle)
	}
	if ent.ExactCVECount != 2 || len(ent.ExactCVEs) != 1 {
		t.Fatalf("expected IPv6-only host to receive 2 exact CVEs, got count=%d list=%+v", ent.ExactCVECount, ent.ExactCVEs)
	}
}

// TestHostServicesPreservesDistinctProtocolsAcrossAddressFamiliesOnSamePort
// verifies that buildHostServices preserves both IPv4 HTTPS and IPv6 MQTT on
// the same TCP port as distinct service rows (labeled with IPv4/IPv6) while
// still collapsing identical protocols across dual-stack families.
func TestHostServicesPreservesDistinctProtocolsAcrossAddressFamiliesOnSamePort(t *testing.T) {
	now := time.Now().UTC()
	cl := unifi.Client{
		MAC:         "02:aa:bb:cc:dd:44",
		Name:        "dual-broker",
		IP:          "10.0.10.44",
		IPv6:        []string{"fd00:10::44"},
		NetworkName: "LAN",
	}
	snap := &unifi.Snapshot{
		Site: "default",
		Networks: []unifi.Network{
			{ID: "net-lan", Name: "LAN", VLAN: "1", Subnet: "10.0.10.1/24", IPv6Subnet: "fd00:10::1/64", Purpose: "corporate", ZoneName: "Internal"},
		},
		Clients: []unifi.Client{cl},
	}
	clientViews := []ClientView{
		{
			Client:        cl,
			OpenPorts:     []int{22, 443},
			LastScannedAt: &now,
		},
	}
	profiles := []probe.HostProfile{
		{
			Client:    cl,
			OpenPorts: []int{22, 443},
			Services: []probe.Service{
				{Port: 22, Transport: "tcp", Protocol: "ssh", AddressFamily: "ipv4", State: probe.ServiceStateObservedProtocol},
				{Port: 22, Transport: "tcp", Protocol: "ssh", AddressFamily: "ipv6", State: probe.ServiceStateObservedProtocol},
				{Port: 443, Transport: "tcp", Protocol: "https", AddressFamily: "ipv4", State: probe.ServiceStateObservedProtocol},
				{Port: 443, Transport: "tcp", Protocol: "mqtt", AddressFamily: "ipv6", State: probe.ServiceStateObservedProtocol},
			},
		},
	}

	pm := BuildPresentationModel(snap, risk.Report{}, config.NetworkConfig{}, nil, clientViews, nil, nil, profiles)
	ent := pm.Entities["host:02:aa:bb:cc:dd:44"]
	if ent == nil {
		t.Fatal("missing dual-broker entity")
	}

	var hasHTTPSv4, hasMQTTv6 bool
	sshCount := 0
	for _, s := range ent.Services {
		if s.Port == 22 && s.Name == "ssh" {
			sshCount++
		}
		if s.Port == 443 && s.Name == "https" && s.AddressFamily == "ipv4" && strings.Contains(s.Label, "IPv4") {
			hasHTTPSv4 = true
		}
		if s.Port == 443 && s.Name == "mqtt" && s.AddressFamily == "ipv6" && strings.Contains(s.Label, "IPv6") {
			hasMQTTv6 = true
		}
	}
	if !hasHTTPSv4 || !hasMQTTv6 {
		t.Fatalf("expected distinct IPv4 HTTPS and IPv6 MQTT rows on port 443, got %+v", ent.Services)
	}
	if sshCount != 1 {
		t.Fatalf("expected identical dual-stack SSH on port 22 to stay collapsed into 1 row, got %d (%+v)", sshCount, ent.Services)
	}
}

// TestPresentationModelVisibilityForStaleSettings verifies that when
// security settings were carried forward from a prior snapshot while the
// settings feed is currently unavailable (SettingsAvailable == false), the
// serialized StateSnapshot exposes view.visibility.settings_available=false
// and missing_feeds so the dashboard renders "Unknown (feed unavailable)"
// instead of stale green settings.
func TestPresentationModelVisibilityForStaleSettings(t *testing.T) {
	cachedSettings := &unifi.SiteSecuritySettings{
		SSHEnabled:  false,
		UPnPEnabled: false,
		IPSMode:     "ips",
	}
	snap := &unifi.Snapshot{
		Site:             "default",
		SecuritySettings: cachedSettings,
		Devices: []unifi.Device{
			{Name: "Gateway", MAC: "aa:00:00:00:00:01", IP: "192.168.1.1", Model: "UDM-Pro", Type: "udm"},
		},
		Visibility: &unifi.SiteVisibility{
			SettingsAvailable:        false,
			GatewayPoliciesAvailable: true,
			PortForwardsAvailable:    true,
			MissingFeeds:             []string{"security-settings (unavailable)"},
		},
	}
	report := risk.Report{
		UniFiPosture: &risk.UniFiPostureSummary{
			Settings: cachedSettings,
		},
	}

	pm := BuildPresentationModel(snap, report, config.NetworkConfig{}, nil, nil, nil, nil, nil)
	if pm.Visibility == nil {
		t.Fatal("expected PresentationModel.Visibility to be populated when snap.Visibility is non-nil")
	}
	if pm.Visibility.SettingsAvailable {
		t.Fatalf("expected SettingsAvailable=false, got %+v", pm.Visibility)
	}

	// Mutating the source slice must not affect the copied PresentationModel visibility.
	snap.Visibility.MissingFeeds[0] = "mutated"
	if len(pm.Visibility.MissingFeeds) != 1 || pm.Visibility.MissingFeeds[0] != "security-settings (unavailable)" {
		t.Fatalf("expected deep-copied MissingFeeds, got %+v", pm.Visibility.MissingFeeds)
	}

	// Verify the wire JSON shape read by index.html.
	raw, err := json.Marshal(StateSnapshot{
		Site:   "default",
		Report: report,
		View:   pm,
	})
	if err != nil {
		t.Fatalf("json.Marshal(StateSnapshot): %v", err)
	}
	var decoded struct {
		Report struct {
			UniFiPosture struct {
				Settings map[string]any `json:"settings"`
			} `json:"unifi_posture"`
		} `json:"report"`
		View struct {
			Visibility struct {
				SettingsAvailable *bool    `json:"settings_available"`
				MissingFeeds      []string `json:"missing_feeds"`
			} `json:"visibility"`
		} `json:"view"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(StateSnapshot): %v", err)
	}
	if decoded.Report.UniFiPosture.Settings == nil {
		t.Fatal("expected cached report.unifi_posture.settings to remain present")
	}
	if decoded.View.Visibility.SettingsAvailable == nil || *decoded.View.Visibility.SettingsAvailable {
		t.Fatalf("expected view.visibility.settings_available=false in JSON, got %+v", decoded.View.Visibility)
	}
	if len(decoded.View.Visibility.MissingFeeds) != 1 || !strings.Contains(decoded.View.Visibility.MissingFeeds[0], "security-settings") {
		t.Fatalf("expected security-settings in view.visibility.missing_feeds, got %+v", decoded.View.Visibility.MissingFeeds)
	}
}

// TestMixedWideUDPForwardSpecEmitsBothSingleAndRangeChips verifies that a UDP
// port forward mixing a wide range with single ports (e.g. "10000-20000,5060")
// emits both the individual UDP :5060 service and the wide UDP :10000-20000
// range chip, keeps the wide range when only port 5060 is observed, suppresses
// the wide range only when a UDP service inside 10000-20000 is observed, and
// lets an unrestricted forward win over a restricted forward on the same range.
func TestMixedWideUDPForwardSpecEmitsBothSingleAndRangeChips(t *testing.T) {
	now := time.Now().UTC()
	cl := unifi.Client{
		MAC:         "55:55:55:55:55:60",
		IP:          "192.168.1.60",
		Name:        "pbx-box",
		NetworkName: "LAN",
	}
	snap := &unifi.Snapshot{
		Site: "default",
		Networks: []unifi.Network{
			{ID: "n1", Name: "LAN", VLAN: "1", Subnet: "192.168.1.1/24", Purpose: "corporate", ZoneName: "Internal"},
		},
		Clients: []unifi.Client{cl},
	}
	clientViews := []ClientView{
		{Client: cl, LastScannedAt: &now},
	}
	report := risk.Report{
		WANSurface: []risk.ExposureAssessment{
			{
				Forward: unifi.PortForward{
					ID: "pf-sip-rtp-restricted", Name: "SIP + RTP Restricted", Enabled: true, Proto: "udp",
					DstPort: "10000-20000,5060", FwdIP: "192.168.1.60", FwdPort: "10000-20000,5060", Src: "203.0.113.10",
				},
				Client:   cl,
				Severity: checks.SeverityMedium,
			},
			{
				Forward: unifi.PortForward{
					ID: "pf-rtp-open", Name: "RTP Open", Enabled: true, Proto: "udp",
					DstPort: "10000-20000", FwdIP: "192.168.1.60", FwdPort: "10000-20000", Src: "any",
				},
				Client:   cl,
				Severity: checks.SeverityHigh,
			},
		},
	}

	// Case 1: no observed UDP services -> both UDP :5060 (restricted) and UDP :10000-20000 (unrestricted).
	pm := BuildPresentationModel(snap, report, config.NetworkConfig{}, nil, clientViews, nil, nil, nil)
	ent := pm.Entities["host:55:55:55:55:55:60"]
	if ent == nil {
		t.Fatal("missing pbx-box entity")
	}
	var saw5060, sawRange bool
	for _, svc := range ent.Services {
		if svc.Transport == "udp" && svc.Port == 5060 && svc.Label == "UDP :5060" && svc.Reachable == "wan-restricted" {
			saw5060 = true
		}
		if svc.Transport == "udp" && svc.Port == 10000 && svc.Label == "UDP :10000-20000" && svc.Reachable == "wan" {
			sawRange = true
		}
	}
	if !saw5060 || !sawRange {
		t.Fatalf("expected both UDP :5060 (wan-restricted) and UDP :10000-20000 (wan), got %+v", ent.Services)
	}

	// Case 2: observed UDP service on 5060 must NOT suppress the 10000-20000 wide range chip.
	profilesOutside := []probe.HostProfile{
		{
			Client: cl,
			Services: []probe.Service{
				{Port: 5060, Transport: "udp", Protocol: "sip", State: probe.ServiceStateObservedProtocol},
			},
		},
	}
	pmOutside := BuildPresentationModel(snap, report, config.NetworkConfig{}, nil, clientViews, nil, nil, profilesOutside)
	entOutside := pmOutside.Entities["host:55:55:55:55:55:60"]
	sawRange = false
	for _, svc := range entOutside.Services {
		if svc.Transport == "udp" && svc.Label == "UDP :10000-20000" {
			sawRange = true
		}
	}
	if !sawRange {
		t.Fatalf("expected UDP :10000-20000 chip to remain when only UDP 5060 is observed, got %+v", entOutside.Services)
	}

	// Case 3: observed UDP service inside 10000-20000 covers the wide range chip.
	profilesInside := []probe.HostProfile{
		{
			Client: cl,
			Services: []probe.Service{
				{Port: 12000, Transport: "udp", Protocol: "rtp", State: probe.ServiceStateObservedProtocol},
			},
		},
	}
	pmInside := BuildPresentationModel(snap, report, config.NetworkConfig{}, nil, clientViews, nil, nil, profilesInside)
	entInside := pmInside.Entities["host:55:55:55:55:55:60"]
	for _, svc := range entInside.Services {
		if svc.Label == "UDP :10000-20000" {
			t.Fatalf("expected wide range chip to be suppressed when UDP 12000 is observed, got %+v", entInside.Services)
		}
	}
}

// TestDualStackIPv4PortForwardDoesNotMarkIPv6ServiceWAN verifies that an IPv4
// port forward on TCP 443 labels only the IPv4 service row as WAN-reachable,
// keeping the IPv6 service row on the same port as LAN/VLAN-only (both when
// IPv4/IPv6 run different protocols and when they share the same protocol).
func TestDualStackIPv4PortForwardDoesNotMarkIPv6ServiceWAN(t *testing.T) {
	cl := unifi.Client{
		MAC:         "aa:bb:cc:dd:ee:44",
		Name:        "dualstack-app",
		IP:          "192.168.10.25",
		IPv6:        []string{"2001:db8:10::25"},
		NetworkName: "Servers",
	}
	cv := ClientView{
		Client:    cl,
		OpenPorts: []int{443},
	}
	wanV4Only := []risk.ExposureAssessment{{
		Forward: unifi.PortForward{
			ID:        "pf-v4-443",
			Name:      "HTTPS IPv4",
			Enabled:   true,
			Proto:     "tcp",
			DstPort:   "443",
			FwdIP:     "192.168.10.25",
			FwdPort:   "443",
			Src:       "any",
			IPVersion: "ipv4",
		},
		Client: cl,
	}}

	t.Run("distinct_protocols_ipv4_https_ipv6_mqtt", func(t *testing.T) {
		hp := probe.HostProfile{
			Client: cl,
			Services: []probe.Service{
				{Port: 443, Transport: "tcp", Protocol: "https", AddressFamily: "ipv4", State: probe.ServiceStateObservedProtocol},
				{Port: 443, Transport: "tcp", Protocol: "mqtt", AddressFamily: "ipv6", State: probe.ServiceStateObservedProtocol},
			},
		}
		svcs := buildHostServices(cv, hp, wanV4Only, false, nil)
		if len(svcs) != 2 {
			t.Fatalf("expected 2 services, got %+v", svcs)
		}
		byFam := map[string]ServiceView{}
		for _, s := range svcs {
			byFam[s.AddressFamily] = s
		}
		if byFam["ipv4"].Reachable != "wan" || byFam["ipv4"].Name != "https" {
			t.Fatalf("expected IPv4 HTTPS to be wan, got %+v", byFam["ipv4"])
		}
		if byFam["ipv6"].Reachable != "lan" || byFam["ipv6"].Name != "mqtt" {
			t.Fatalf("expected IPv6 MQTT to remain lan (not wan), got %+v", byFam["ipv6"])
		}
	})

	t.Run("same_protocol_split_when_only_ipv4_forwarded", func(t *testing.T) {
		hp := probe.HostProfile{
			Client: cl,
			Services: []probe.Service{
				{Port: 443, Transport: "tcp", Protocol: "https", AddressFamily: "ipv4", State: probe.ServiceStateObservedProtocol},
				{Port: 443, Transport: "tcp", Protocol: "https", AddressFamily: "ipv6", State: probe.ServiceStateObservedProtocol},
			},
		}
		svcs := buildHostServices(cv, hp, wanV4Only, true, nil)
		if len(svcs) != 2 {
			t.Fatalf("expected 2 separate rows when only IPv4 is forwarded, got %+v", svcs)
		}
		byFam := map[string]ServiceView{}
		for _, s := range svcs {
			byFam[s.AddressFamily] = s
		}
		if byFam["ipv4"].Reachable != "wan" {
			t.Fatalf("expected IPv4 HTTPS to be wan, got %+v", byFam["ipv4"])
		}
		if byFam["ipv6"].Reachable != "unknown" {
			t.Fatalf("expected IPv6 HTTPS reach to remain unknown, got %+v", byFam["ipv6"])
		}
	})

	t.Run("ipv6_only_passive_service_with_open_ipv4_forwarded_port", func(t *testing.T) {
		cvOpen := ClientView{Client: cl, OpenPorts: []int{443}}
		hp := probe.HostProfile{
			Client:    cl,
			OpenPorts: []int{443},
			Services: []probe.Service{
				{Port: 443, Transport: "tcp", Protocol: "https", AddressFamily: "ipv6", State: probe.ServiceStateObservedProtocol},
			},
		}
		svcs := buildHostServices(cvOpen, hp, wanV4Only, false, nil)
		byFam := map[string]ServiceView{}
		for _, s := range svcs {
			byFam[s.AddressFamily] = s
		}
		if byFam["ipv4"].Reachable != "wan" {
			t.Fatalf("expected synthesized IPv4 WAN row for open forwarded port, got %+v", svcs)
		}
		if byFam["ipv6"].Reachable != "lan" {
			t.Fatalf("expected IPv6 passive service row to remain lan, got %+v", svcs)
		}
	})
}

// TestIPv6ServiceForwardMatchesObservedIP keeps identical listeners on different
// addresses separate when only one is the target of a WAN forward.
func TestIPv6ServiceForwardMatchesObservedIP(t *testing.T) {
	cl := unifi.Client{IPv6: []string{"2001:db8::1", "2001:db8::2"}}
	hp := probe.HostProfile{Client: cl, ProbeIP: cl.IPv6[0], Services: []probe.Service{
		{Port: 443, Protocol: "https", AddressFamily: "ipv6"},
		{Port: 443, Protocol: "https", AddressFamily: "ipv6", IP: cl.IPv6[1]},
	}}
	forward := unifi.PortForward{Enabled: true, Proto: "tcp", FwdPort: "443"}
	for i, ip := range cl.IPv6 {
		forward.FwdIP = ip
		rows := buildHostServices(ClientView{Client: cl}, hp, []risk.ExposureAssessment{{Forward: forward}}, false, nil)
		if len(rows) != 2 || rows[i].Reachable != "wan-ipv6-unknown" || rows[1-i].Reachable != "lan" {
			t.Fatalf("forward to %s: got %+v", ip, rows)
		}
		f := checks.Finding{Client: cl, Port: 443, ObservedIPs: []string{cl.IPv6[1-i]}}
		if idx := findMatchingServiceIndex(rows, f); idx != 1-i {
			t.Errorf("finding on %s matched row %d, want %d", cl.IPv6[1-i], idx, 1-i)
		}
	}
	forward.TargetUnknown = true
	rows := buildHostServices(ClientView{Client: cl}, hp, []risk.ExposureAssessment{{Forward: forward}}, false, nil)
	if len(rows) != 2 || rows[0].Reachable != "lan" || rows[1].Reachable != "unknown" {
		t.Errorf("unresolved forward: %+v", rows)
	}
}

// TestForwardedIPv6OpenPort keeps the scanned listener alongside a protocol
// observed on the same port at another address.
func TestForwardedIPv6OpenPort(t *testing.T) {
	cl := unifi.Client{IPv6: []string{"2001:db8::1", "2001:db8::2"}}
	hp := probe.HostProfile{Client: cl, ProbeIP: cl.IPv6[1], OpenPorts: []int{443}, Services: []probe.Service{
		{IP: cl.IPv6[0], Port: 443, Protocol: "https"},
	}}
	for _, target := range cl.IPv6 {
		wan := []risk.ExposureAssessment{{Forward: unifi.PortForward{Enabled: true, Proto: "tcp", FwdIP: target, FwdPort: "443"}}}
		rows := buildHostServices(ClientView{Client: cl, OpenPorts: hp.OpenPorts}, hp, wan, false, nil)
		if len(rows) != 2 {
			t.Fatalf("forward to %s: want both IPv6 listeners, got %+v", target, rows)
		}
		for _, tc := range []struct{ ip, state string }{
			{hp.ProbeIP, probe.ServiceStateCandidatePort},
			{cl.IPv6[0], probe.ServiceStateObservedProtocol},
		} {
			reach := "lan"
			if tc.ip == target {
				reach = "wan-ipv6-unknown"
			}
			i := findMatchingServiceIndex(rows, checks.Finding{Port: 443, ObservedIPs: []string{tc.ip}})
			if i < 0 || rows[i].Reachable != reach || rows[i].State != tc.state || rows[i].AddressFamily != "ipv6" {
				t.Errorf("listener %s: want %s (%s), got %+v", tc.ip, reach, tc.state, rows)
			}
		}
	}
}

// TestAddresslessServiceCoversScannedPort checks that a scan reuses an
// addressless observation unless the scanned address has its own WAN forward.
func TestAddresslessServiceCoversScannedPort(t *testing.T) {
	cl := unifi.Client{IP: "192.0.2.1", IPv6: []string{"2001:db8::1"}}
	hp := probe.HostProfile{Client: cl, OpenPorts: []int{3000}, Services: []probe.Service{{Port: 3000, Protocol: "http"}}}
	cv := ClientView{Client: cl, OpenPorts: hp.OpenPorts}
	finding := checks.Finding{Port: 3000, ObservedIPs: []string{cl.IP}}

	t.Run("without_forward", func(t *testing.T) {
		rows := buildHostServices(cv, hp, nil, false, nil)
		if len(rows) != 1 || rows[0].Name != "http" || rows[0].Reachable != "lan" {
			t.Fatalf("want one LAN HTTP row, got %+v", rows)
		}
		if i := findMatchingServiceIndex(rows, finding); i != 0 {
			t.Errorf("IPv4 finding matched row %d, want 0", i)
		}
	})

	t.Run("ipv6_http_with_ipv4_scan", func(t *testing.T) {
		client := unifi.Client{IP: cl.IP, IPv6: []string{"2001:db8::1", "2001:db8::2"}}
		profile := probe.HostProfile{
			Client:    client,
			OpenPorts: []int{3000},
			Services:  []probe.Service{{Port: 3000, Protocol: "http", AddressFamily: "ipv6"}},
		}
		rows := buildHostServices(ClientView{Client: client, OpenPorts: profile.OpenPorts}, profile, nil, false, nil)
		if len(rows) != 2 {
			t.Fatalf("want separate IPv4 scan and IPv6 HTTP rows, got %+v", rows)
		}
		i := findMatchingServiceIndex(rows, finding)
		if i < 0 || rows[i].AddressFamily != "ipv4" || rows[i].State != probe.ServiceStateCandidatePort {
			t.Fatalf("IPv4 finding should match the scanned IPv4 port, got row %d in %+v", i, rows)
		}
		if s := rows[1-i]; s.AddressFamily != "ipv6" || s.Name != "http" {
			t.Errorf("want an IPv6 HTTP row, got %+v", s)
		}
	})

	t.Run("with_ipv4_forward", func(t *testing.T) {
		wan := []risk.ExposureAssessment{{Forward: unifi.PortForward{Enabled: true, Proto: "tcp", FwdIP: cl.IP, FwdPort: "3000"}}}
		rows := buildHostServices(cv, hp, wan, false, nil)
		if len(rows) != 2 {
			t.Fatalf("want separate LAN and WAN rows, got %+v", rows)
		}
		i := findMatchingServiceIndex(rows, finding)
		if i < 0 || rows[i].Reachable != "wan" || rows[i].State != probe.ServiceStateCandidatePort {
			t.Fatalf("IPv4 finding should match the WAN candidate, got row %d in %+v", i, rows)
		}
		if s := rows[1-i]; s.Name != "http" || s.Reachable != "lan" {
			t.Errorf("want the addressless HTTP row to remain on the LAN, got %+v", s)
		}
	})
}

// TestAddresslessServiceReachability covers legacy observations that could
// belong to either IPv6 listener on a host.
func TestAddresslessServiceReachability(t *testing.T) {
	cl := unifi.Client{IPv6: []string{"2001:db8::1", "2001:db8::2"}}
	hp := probe.HostProfile{Client: cl, Services: []probe.Service{{AddressFamily: "ipv6", Port: 443, Protocol: "https"}}}
	wan := []risk.ExposureAssessment{{Forward: unifi.PortForward{Enabled: true, Proto: "tcp", FwdIP: cl.IPv6[0], FwdPort: "443"}}}
	rows := buildHostServices(ClientView{Client: cl}, hp, wan, false, nil)
	if len(rows) != 1 || rows[0].Reachable != "lan" {
		t.Fatalf("want a LAN service for the unresolved address, got %+v", rows)
	}
	hp.Services = append(hp.Services, probe.Service{IP: cl.IPv6[0], Port: 443, Protocol: "https"})
	rows = buildHostServices(ClientView{Client: cl}, hp, wan, false, nil)
	for i, reach := range []string{"wan-ipv6-unknown", "lan"} {
		f := checks.Finding{Port: 443, ObservedIPs: []string{cl.IPv6[i]}}
		if idx := findMatchingServiceIndex(rows, f); idx < 0 || rows[idx].Reachable != reach {
			t.Errorf("finding on %s: want %s, matched row %d in %+v", cl.IPv6[i], reach, idx, rows)
		}
	}
}

// TestMergedServiceMatchesEveryAddress keeps findings on the merged row
// regardless of how many observations came from the same family.
func TestMergedServiceMatchesEveryAddress(t *testing.T) {
	cl := unifi.Client{IP: "192.0.2.1", IPv6: []string{"2001:db8::1", "2001:db8::2"}}
	hp := probe.HostProfile{Client: cl, Services: []probe.Service{
		{IP: cl.IP, AddressFamily: "ipv4", Port: 443, Protocol: "https"},
		{IP: cl.IPv6[0], AddressFamily: "ipv6", Port: 443, Protocol: "https"},
		{IP: cl.IPv6[1], AddressFamily: "ipv6", Port: 443, Protocol: "https"},
	}}
	rows := buildHostServices(ClientView{Client: cl}, hp, nil, false, nil)
	if len(rows) != 1 || rows[0].AddressFamily != "" {
		t.Fatalf("want one dual-stack row, got %+v", rows)
	}
	for _, ip := range cl.AllIPs() {
		if i := findMatchingServiceIndex(rows, checks.Finding{Port: 443, ObservedIPs: []string{ip}}); i != 0 {
			t.Errorf("finding on %s matched row %d, want 0", ip, i)
		}
	}
}

func TestDualStackHomeKitFindingDashboardRowFollowsObservedEndpoint(t *testing.T) {
	all, err := checks.LoadFromFS(embedded.BuiltinFS)
	if err != nil {
		t.Fatal(err)
	}
	var hap *checks.Check
	for _, chk := range all {
		if chk.ID == "UB-2026-0022" {
			hap = chk
			break
		}
	}
	if hap == nil {
		t.Fatal("missing UB-2026-0022 HomeKit check")
	}

	cl := unifi.Client{
		Name:        "dual-stack accessory",
		IP:          "192.0.2.10",
		IPv6:        []string{"2001:db8::10"},
		MAC:         "00:00:5e:00:53:10",
		NetworkName: "Lab",
	}
	snap := &unifi.Snapshot{
		Site:    "default",
		Clients: []unifi.Client{cl},
		PortForwards: []unifi.PortForward{
			{Name: "IPv4-only web", Enabled: true, Proto: "tcp", DstPort: "8080", FwdPort: "8080", FwdIP: cl.IP},
		},
	}

	for _, fam := range []string{"ipv6", "ipv4"} {
		t.Run(fam, func(t *testing.T) {
			addr := cl.IP
			if fam == "ipv6" {
				addr = cl.IPv6[0]
			}
			hp := probe.HostProfile{
				Client: cl,
				MDNSServices: []probe.MDNSService{{
					Type: "_hap._tcp", TXT: []string{"sf=1"}, Port: 8080,
					Transport: "tcp", AddressFamily: fam, TargetIPs: []string{addr}, ResponderIP: addr,
				}},
			}
			raw := checks.NewRunner([]*checks.Check{hap}, 1).RunHost(context.Background(), hp)
			report := risk.Evaluate(snap, raw, config.NetworkConfig{})
			topo := topology.Build(snap, nil, config.NetworkConfig{})
			pm := BuildPresentationModel(snap, report, config.NetworkConfig{}, topo, []ClientView{{Client: cl}}, nil, nil, []probe.HostProfile{hp})

			var ent *Entity
			for _, cand := range pm.Entities {
				if cand.MAC == cl.MAC {
					ent = cand
					break
				}
			}
			if ent == nil {
				t.Fatalf("missing entity for %s", cl.MAC)
			}

			var matched *ServiceView
			for i := range ent.Services {
				s := &ent.Services[i]
				if s.Port == 8080 && s.AddressFamily == fam {
					matched = s
					break
				}
			}
			if matched == nil {
				t.Fatalf("expected dashboard row for %s TCP/8080, got %+v", fam, ent.Services)
			}
			if fam == "ipv6" {
				if matched.Reachable != "lan" || matched.Severity != hap.Severity.String() {
					t.Fatalf("IPv6-only HomeKit dashboard row must keep base severity %q on lan, got %+v", hap.Severity, *matched)
				}
			} else {
				if matched.Reachable != "wan" || !matched.Exposed || matched.Severity != "critical" {
					t.Fatalf("IPv4 HomeKit dashboard row must be WAN-escalated critical, got %+v", *matched)
				}
			}
		})
	}
}

func TestConnectOnlyPortsSurfacedOnEntityAndCoverage(t *testing.T) {
	cl := unifi.Client{
		MAC:         "aa:bb:cc:dd:ee:91",
		IP:          "192.168.1.91",
		Name:        "Brother Laser",
		NetworkName: "LAN",
	}
	snap := &unifi.Snapshot{
		Site:    "default",
		Clients: []unifi.Client{cl},
	}
	hp := probe.HostProfile{
		Client:           cl,
		OpenPorts:        []int{9100},
		RawPrintPorts:    []int{9100},
		ConnectOnlyPorts: []int{9100},
	}
	report := risk.Evaluate(snap, nil, config.NetworkConfig{})
	topo := topology.Build(snap, nil, config.NetworkConfig{})
	pm := BuildPresentationModel(snap, report, config.NetworkConfig{}, topo, []ClientView{{Client: cl, OpenPorts: []int{9100}}}, nil, nil, []probe.HostProfile{hp})
	if pm.ServiceCoverage == nil || pm.ServiceCoverage.ConnectOnlyPorts != 1 {
		t.Fatalf("expected service coverage connect_only_ports=1, got %+v", pm.ServiceCoverage)
	}
	ent := pm.Entities[hostEntityID(cl)]
	if ent == nil {
		t.Fatalf("missing host entity for %s", cl.MAC)
	}
	if len(ent.ConnectOnlyPorts) != 1 || ent.ConnectOnlyPorts[0] != 9100 {
		t.Fatalf("expected entity ConnectOnlyPorts=[9100], got %v", ent.ConnectOnlyPorts)
	}
	if len(ent.Services) != 1 || ent.Services[0].State != "connect-only" {
		t.Fatalf("expected connect-only service state for port 9100, got %+v", ent.Services)
	}
}

func TestFindingSubjectEntityIDResolvesNonHostEntities(t *testing.T) {
	snap := &unifi.Snapshot{
		Networks: []unifi.Network{
			{ID: "net-cam", Name: "Cameras"},
		},
		Devices: []unifi.Device{
			{MAC: "02:00:00:00:00:02", Type: "udm", Adopted: new(false)},
			{MAC: "aa:bb:cc:00:00:01", Name: "UDM Pro", Type: "udm"},
		},
	}
	for _, tc := range []struct {
		name string
		f    checks.Finding
		want string
	}{
		{"vlan", checks.Finding{Client: unifi.Client{MAC: "vlan:net-cam", NetworkName: "Cameras"}}, "net:net-cam"},
		{"iso", checks.Finding{Client: unifi.Client{MAC: "iso:net-cam:net-def", NetworkName: "Cameras"}}, "net:net-cam"},
		{"gw", checks.Finding{Client: unifi.Client{MAC: "gw:net-cam"}}, "dev:aa:bb:cc:00:00:01"},
		{"wlan", checks.Finding{Client: unifi.Client{MAC: "wlan:w1", NetworkName: "Cameras"}}, "net:net-cam"},
		{"device", checks.Finding{Client: unifi.Client{MAC: "AA:BB:CC:00:00:01"}}, "dev:aa:bb:cc:00:00:01"},
		{"host", checks.Finding{Client: unifi.Client{MAC: "11:22:33:44:55:66"}}, "host:11:22:33:44:55:66"},
	} {
		if got := findingSubjectEntityID(tc.f, snap); got != tc.want {
			t.Errorf("%s: findingSubjectEntityID = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestPostOverridePosture follows a single assessment through suppression,
// drift and restore, including the counts and drilldowns published with it.
func TestPostOverridePosture(t *testing.T) {
	now := time.Now().UTC()
	cl := unifi.Client{MAC: "02:00:00:00:00:10", IP: "192.0.2.10", IPv6: []string{"2001:db8::10"}, Name: "Files", NetworkName: "Office"}
	sw := unifi.Device{MAC: "02:00:00:00:00:01", Name: "Switch", Type: "usw"}
	port := unifi.PortForward{ID: "files", Enabled: true, Proto: "tcp", FwdIP: cl.IP, FwdPort: "443", DstPort: "443"}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl}, Devices: []unifi.Device{sw}, PortForwards: []unifi.PortForward{port}}
	check := checks.Finding{CheckID: "UB-0009", Title: "Old TLS", EffectiveSeverity: checks.SeverityHigh, Client: cl, Port: 443}
	jack := checks.Finding{CheckID: "UB-UNIFI-PORT-EXT-UNRESTRICTED", Title: "Unrestricted cable", Client: unifi.Client{MAC: sw.MAC}, Port: 2, EffectiveSeverity: checks.SeverityHigh}
	forward := checks.Finding{CheckID: "UB-UNIFI-PORTFWD", Property: "portfwd:files", Client: cl, Port: 443, EffectiveSeverity: checks.SeverityHigh}
	report := risk.Report{
		Findings:    []checks.Finding{check, jack, forward},
		SwitchPorts: []risk.SwitchDeviceView{{MAC: sw.MAC, Name: sw.Name, Ports: []risk.SwitchPortView{{PortIdx: 2, Zone: "external", State: "active"}}}},
		WANSurface:  []risk.ExposureAssessment{{Forward: port, Client: cl, Severity: checks.SeverityHigh}},
	}
	product := cve.Product{Label: "Example server", Version: "1", HostIP: cl.IP}
	match := cve.Match{Product: product, Confidence: cve.ConfidenceExact, Record: cve.Record{ID: "CVE-2026-1234", Severity: checks.SeverityCritical}}
	exact := cve.ProductSummary{Product: product, Confidence: cve.ConfidenceExact, TopCVEs: []string{match.Record.ID}, TotalCVEs: 1, MaxSeverity: checks.SeverityCritical}
	v6 := exact
	v6.Product.HostIP = cl.IPv6[0]
	potential := []cve.ProductSummary{exact, v6}
	for i := range potential {
		potential[i].ClientOnly, potential[i].TotalCVEs = true, 2
	}
	pm := BuildPresentationModel(snap, report, config.NetworkConfig{}, nil, []ClientView{{Client: cl, LastScannedAt: &now, AssessmentComplete: true}}, []cve.ProductSummary{exact, v6}, potential, nil)
	host, socket := pm.Entities[hostEntityID(cl)], pm.Entities[portEntityID(sw.MAC, 2)]
	if host.ExactCVECount != 1 || host.PotCVECount != 2 || len(host.ExactCVEs) != 1 || len(host.PotentialCVEs) != 1 {
		t.Fatalf("dual-stack product counted twice: %+v", host)
	}
	match.Product.HostIP = cl.IPv6[0]
	input := overrides.EvaluateInput{Snapshot: snap, Report: report, CVEMatches: []cve.Match{match}}
	for _, id := range []string{overrides.FindingActionID(check, snap), overrides.FindingActionID(jack, snap), "act:wan-pf:files", "act:patch:" + match.Record.ID + ":" + cl.IPv6[0]} {
		input.Merged.Risks = append(input.Merged.Risks, overrides.RiskOverride{ID: id, Disposition: overrides.DispositionAccept, Source: overrides.SourceUI, Baseline: overrides.CaptureBaseline(id, input)})
	}
	input.Merged.Risks[0].Disposition = overrides.DispositionFalsePositive
	apply := func() {
		AttachOverrides(pm, snap, config.NetworkConfig{}, nil, input.Merged, overrides.EvaluateRisks(input), true)
	}
	apply()
	if host.State != VerdictOK || host.MaxSeverity != "ok" || host.StateLabel != "No findings" || host.PinNumber != 0 ||
		host.ExactCVECount != 0 || len(host.ExactCVEs) != 1 || len(host.Reasons) != 3 || host.Services[0].Exposed ||
		host.CVEOverrides[product.Label].Status != "active" || socket.State != VerdictOK ||
		pm.Census != (Census{TotalWallGates: 1}) || len(pm.Queue) != 0 || !strings.HasPrefix(pm.Headline, "All clear") ||
		pm.WallGates[0].State != VerdictOK || pm.WallGates[0].PinNumber != 0 || pm.WANFlows[0].State != VerdictOK || pm.WANFlows[0].Override.Status != "active" ||
		!slices.Equal(pm.Logical[0].CleanHostIDs, []string{host.ID}) || len(pm.Logical[0].PinnedHostIDs) != 0 {
		t.Fatalf("suppressed posture: census %+v, queue %+v, host %+v, flows %+v, lanes %+v", pm.Census, pm.Queue, host, pm.WANFlows, pm.Logical)
	}
	input.Merged.Risks[0].Baseline = &overrides.DriftBaseline{Severity: "low"}
	apply()
	if host.State != VerdictExposed || host.MaxSeverity != "high" || host.StateLabel != "Exposed" || host.PinNumber != 1 ||
		!host.Services[0].Exposed || host.ExactCVECount != 0 || pm.Census.ExposedCount != 1 || len(pm.Queue) != 1 ||
		pm.Queue[0].ReasonRef != check.CheckID || pm.Headline != pm.Queue[0].Sentence || pm.Overrides.Counts.Drifted != 1 ||
		!slices.Equal(pm.Logical[0].PinnedHostIDs, []string{host.ID}) {
		t.Fatalf("drifted posture: census %+v, queue %+v, host %+v", pm.Census, pm.Queue, host)
	}
	input.Merged = overrides.Merged{}
	apply()
	if host.ExactCVECount != 1 || pm.Census.ExactCVEHosts != 1 || pm.Census.OpenWallGates != 1 || pm.Census.ExposedCount != 3 ||
		pm.WANFlows[0].State != VerdictExposed || socket.PinNumber == 0 || pm.WallGates[0].PinNumber != socket.PinNumber {
		t.Fatalf("restored posture: %+v, queue %+v", pm.Census, pm.Queue)
	}
}

// TestIndividualPatchRollup follows a product from two open advisories to full
// coverage, including a duplicate observation from the host's other address.
func TestIndividualPatchRollup(t *testing.T) {
	now := time.Now()
	cl := unifi.Client{Name: "Files", MAC: "02:00:00:00:00:10", IP: "192.0.2.10", IPv6: []string{"2001:db8::10"}}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl}}
	product := cve.Product{Label: "Example server", Version: "1", HostIP: cl.IP}
	first := cve.Match{Product: product, Confidence: cve.ConfidenceExact, Record: cve.Record{ID: "CVE-2026-1001", Severity: checks.SeverityHigh}}
	second := first
	second.Record.ID = "CVE-2026-1002"
	second.Record.Severity = checks.SeverityMedium
	alias := first
	alias.Product.HostIP = cl.IPv6[0]
	input := overrides.EvaluateInput{Snapshot: snap, CVEMatches: []cve.Match{first, second, alias}}
	exact := cve.RollupMatches([]cve.Match{first, second})
	pm := BuildPresentationModel(snap, risk.Report{}, config.NetworkConfig{}, nil, []ClientView{{Client: cl, LastScannedAt: &now, AssessmentComplete: true}}, exact, nil, nil)
	host := pm.Entities[hostEntityID(cl)]
	apply := func(wantCount int, wantState VerdictState) {
		t.Helper()
		AttachOverrides(pm, snap, config.NetworkConfig{}, nil, input.Merged, overrides.EvaluateRisks(input), true)
		if host.ExactCVECount != wantCount || host.State != wantState {
			t.Fatalf("got %d open CVEs and verdict %s, want %d and %s", host.ExactCVECount, host.State, wantCount, wantState)
		}
	}
	apply(2, VerdictExposed)
	rule := overrides.RiskOverride{ID: "act:patch:" + first.Record.ID + ":" + cl.IPv6[0], Source: overrides.SourceUI, Disposition: overrides.DispositionAccept}
	rule.Baseline = overrides.CaptureBaseline(rule.ID, input)
	input.Merged.Risks = append(input.Merged.Risks, rule)
	apply(1, VerdictExposed)
	if r := host.Reasons[0]; r.Ref != second.Record.ID || r.Severity != "medium" || !strings.Contains(r.Title, "1 exact CVE") {
		t.Fatalf("partial product reason includes covered advisory: %+v", r)
	}
	rule.ID = "act:patch:" + second.Record.ID + ":" + cl.MAC
	rule.Baseline = overrides.CaptureBaseline(rule.ID, input)
	input.Merged.Risks = append(input.Merged.Risks, rule)
	apply(0, VerdictOK)
	ref := host.CVEOverrides[product.Label]
	if ref.Status != "active" || ref.OverrideID != input.Merged.Risks[0].ID || host.Reasons[0].OverrideID != ref.OverrideID || len(pm.Queue) != 0 {
		t.Fatalf("covered product ref %+v, reasons %+v, queue %+v", ref, host.Reasons, pm.Queue)
	}
}

// TestUnassessedHostWithFindings guards the distinction between scan coverage
// and controller evidence, including findings owned by a VLAN.
func TestUnassessedHostWithFindings(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:10", Name: "Control", NetworkName: "Office"}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl}, Networks: []unifi.Network{{Name: cl.NetworkName}}}
	rep := risk.Report{Findings: []checks.Finding{
		{CheckID: "UB-UNIFI-BMC-VLAN", Client: cl, EffectiveSeverity: checks.SeverityHigh},
	}}
	pm := BuildPresentationModel(snap, rep, config.NetworkConfig{}, nil, []ClientView{{Client: cl}}, nil, nil, nil)
	net := pm.Entities[pm.Logical[0].NetworkID]
	net.Reasons = []Reason{{State: VerdictExposed, Severity: "high"}}
	pm.refreshPosture()
	if pm.Census.ExposedCount != 2 || pm.Census.UnassessedCount != 1 || pm.Census.BMCCount != 1 || pm.Logical[0].ValveState != VerdictExposed ||
		!slices.Equal(pm.Logical[0].BMCIDs, []string{hostEntityID(cl)}) {
		t.Fatalf("controller findings changed inventory coverage: %+v, lanes %+v", pm.Census, pm.Logical)
	}
	net.Reasons[0].State = VerdictReview
	pm.refreshPosture()
	if pm.Census.ExposedCount != 1 || pm.Census.ReviewCount != 1 || pm.Logical[0].ValveState != VerdictReview {
		t.Fatalf("VLAN review missing from census: %+v", pm.Census)
	}
}

// TestDashboardCountDrilldowns renders the same mixed inventory in each tab,
// including searches and secondary findings that only count in the device list.
func TestDashboardCountDrilldowns(t *testing.T) {
	runDashboardScript(t, `
const el = id => document.getElementById(id);
const html = id => el(id).innerHTML;
document.querySelector = () => null;
for (const id of ["status-pill", "nb-ck", "nb-hs", "nb-dv", "nb-ov", "app-footer"]) {
  Object.assign(el(id), {style: {}, parentElement: {}, firstElementChild: {}, lastElementChild: {}});
}
el("ov-yaml-modal").classList = {contains: () => false};
const primary = {id: "h1", label: "Files", kind: "host", state: "exposed", scanned_at: "2026-01-01", assessment_complete: true, exact_cve_count: 2,
  services: [{transport: "tcp", port: 443, exposed: true, label: "Old TLS", reachable: "wan"}]};
const linked = {id: "h2", label: "Camera", kind: "host", state: "exposed", reasons: [{state: "exposed", secondary: true}]};
const review = {id: "h3", label: "Printer", kind: "host", state: "review", scanned_at: "2026-01-01", assessment_complete: true, reasons: [{kind: "placement", state: "review"}]};
const net = {id: "net", kind: "network", label: "Work", state: "exposed", reasons: [
  {title: "Accepted path", override_status: "active"}, {ref: "segmentation", state: "exposed", title: "Open path from Guest"}]};
const sw = {id: "switch", label: "In-Wall", kind: "device", state: "ok", child_ids: ["managed"]};
const router = {id: "router", label: "Gateway", kind: "device", state: "exposed", reasons: [
  {state: "exposed", ref: "UB-UNIFI-SSH-PASSWORD", title: "SSH password"},
  {state: "exposed", ref: "UB-UNIFI-UPNP-ENABLED", title: "UPnP enabled"},
  {state: "exposed", ref: "UB-UNIFI-PORT-EXT-UNUSED-OPEN", override_status: "active"}
]};
const p1 = {id: "port:sw/1", kind: "port", label: "Socket 1", port_idx: 1, side: "inside", state: "exposed", max_severity: "high"};
const p2 = {...p1, id: "port:sw/2", port_idx: 2, side: "outside"};
const rule = {id: "rule:wan", kind: "firewall", action_id: "act:gateway-local:web", state: "exposed", rule_name: "Public web", severity: "high"};
const vm = {entities: Object.fromEntries([primary, linked, review, net, sw, p1, p2, router].map(e => [e.id, e])),
  census: {review_count: 1, unassessed_count: 1}, service_coverage: {total_observed_endpoints: 2, by_state: {"advertised-service": 1, unknown: 1}},
  logical: [{name: net.label, network_id: net.id, total_hosts: 3, pinned_host_ids: [primary.id, linked.id, review.id]}],
  physical: [{device_id: sw.id, name: sw.label, side: "outside", port_ids: [p1.id, p2.id], ssids: ["Work"], client_count: 3}, {device_id: router.id}],
  queue: [{category: "service", subject_id: net.id, reason_ref: "segmentation"},
    ...router.reasons.slice(0, 2).map(r => ({category: "controller", subject_id: router.id, reason_ref: r.ref}))],
  wan_flows: [rule, {...rule, id: "accepted", action_id: "other", rule_name: "Accepted web", override: {status: "active", disposition: "accept"}}],
  blast: {actions: [{id: rule.action_id, lane: "fix-now", highest_tier_reduced: "P2", title: "Close web"},
    {id: "act:published-tunnel:files", lane: "fix-now", highest_tier_reduced: "P2", title: "Close tunnel"},
    {id: "act:patch:local", lane: "reduce-exposure", highest_tier_reduced: "P1", title: "Update files"}]}};
state = {view: vm, scanning: true};
renderHeader();
renderCheckup();
assert.equal(el("nb-ck").textContent, 6);
assert.match(html("view-checkup"), /ring-center"[^>]*>6</);
assert.match(html("view-checkup"), /Quick Router &amp; Wi-Fi Settings \(2\)/);
assert.doesNotMatch(html("view-checkup"), /Indoor Switch Port Alerts|Cables Going Outside Your House/);
assert.match(html("view-checkup"), /VLAN Isolation Alerts \(1\)/);
assert.match(html("view-checkup"), /story-ico warn"><svg[^]*?VLAN Isolation Alerts \(1\)[^]*?Isolated VLANs where devices[^]*?1 isolation issue · Open path from Guest[^]*?Inspect VLAN →/);
assert.match(html("view-checkup"), /Advertised services<\/div><div class="chk-hint">Announced locally \(mDNS \/ UPnP\)/);
assert.match(html("view-checkup"), /Unknown evidence<\/div><div class="chk-hint">Awaiting evidence/);
assert.equal(el("nb-dv").textContent, 2);
assert.match(html("view-checkup"), /2 need attention/);
assert.match(html("view-checkup"), /2 open doors to review/);
assert.match(html("view-checkup"), /Open Doors to the Internet \(2\)/);
assert.match(html("view-checkup"), /1 overridden/);
assert.match(html("view-checkup"), /Fix now \(2\)/);
assert.match(el("status-lbl").textContent, /2\/3/);
assert.equal(el("nb-hs").textContent, 2);
assert.match(el("nb-hs").className, /warn/);
portFilter = "external";
renderHouse();
assert.match(html("view-house"), /Highlight Issues \(2\)/);
assert.match(html("view-house"), /Outdoor Cables \(1\)/);
assert.match(html("view-house"), /class="sock [^"]* dim"[^>]*data-stop-entity-id="port:sw\/1"/);
assert.doesNotMatch(html("view-house"), /class="wall-band"/);
assert.match(html("view-house"), /3 wireless devices connected/);
assert.match(html("view-house"), /\+1 managed/);
assert.match(plainSummaryForEntity(vm, sw), /2 of 2 ports need attention/);
assert.match(plainSummaryForEntity(vm, sw), /data-entity-id="port:sw\/2"/);
assert.match(plainSummaryForEntity(vm, review), /1 item worth checking/);
deviceFilter = "cve";
renderDevices();
assert.match(html("view-devices"), /<strong>1<\/strong> of 3 devices/);
assert.match(html("view-devices"), /1 needs attention/);
assert.match(html("view-devices"), /Needs attention \(2\)/);
assert.match(html("view-devices"), /Security updates \(1\)/);
assert.match(html("view-devices"), /Checking \(1\)/);
assert.match(html("view-devices"), /Internet :443/);
assert.match(html("view-devices"), /Inspect VLAN \(1 issue\)/);
deviceSearch = "Printer";
deviceFilter = "all";
renderDevices();
assert.match(html("view-devices"), /Needs attention \(0\)/);
assert.match(html("view-devices"), /Worth checking \(1\)/);
assert.doesNotMatch(html("view-devices"), /Checking \(0\)/);
deviceFilter = "checking";
renderDevices();
assert.match(html("view-devices"), /active" data-action="device-filter" data-filter="checking">Checking \(0\)/);
assert.doesNotMatch(html("view-devices"), /color:var\(--crit\)">\d+ needs? attention/);
vm.wan_flows = [];
vm.blast.actions = [{id: "act:patch:local", lane: "fix-now", highest_tier_reduced: "P1", title: "Update files"}];
renderCheckup();
assert.match(html("view-checkup"), /pillar-ico ok"[^]*?Internet Front Door<\/div>\s*<div class="pillar-val">Front door locked/);
vm.queue = []; vm.blast.actions = [];
vm.entities = Object.fromEntries([review, sw, p1, p2].map(e => [e.id, e]));
vm.physical = vm.physical.slice(0, 1);
p1.state = "review"; p2.state = "ok";
vm.census = {review_count: 2};
state.scanning = false;
renderHeader();
renderCheckup();
assert.equal(el("nb-dv").style.display, "none");
assert.match(html("view-checkup"), /hero-title">Review</);
assert.match(html("view-checkup"), /data-tab-target="house" data-port-filter="risk">\s*<div class="pillar-ico blue"/);
assert.match(html("view-checkup"), /1 socket to review/);
assert.match(html("view-checkup"), /data-tab-target="devices" data-device-filter="review"/);
portFilter = "risk";
renderHouse();
assert.match(html("view-house"), /Highlight Issues \(1\)/);
assert.match(html("view-house"), /1 socket to check/);
assert.doesNotMatch(html("view-house"), /class="sock [^"]* dim"[^>]*data-stop-entity-id="port:sw\/1"/);
assert.match(html("view-house"), /class="sock [^"]* dim"[^>]*data-stop-entity-id="port:sw\/2"/);
assert.match(plainSummaryForEntity(vm, sw), /1 of 2 ports needs attention/);
assert.doesNotMatch(html("view-checkup"), /Nothing needs fixing/);`)
}

// TestCheckupWANBundle counts the remaining publications when a bundle includes
// both a listed forward and independently accepted routes.
func TestCheckupWANBundle(t *testing.T) {
	runDashboardScript(t, `
const forward = "act:wan-pf:files";
const tunnel = "act:published-tunnel:files";
const mapping = "act:dynamic-mapping:files";
const bundle = {id: "act:wan-service:files:tcp/443", lane: "fix-now", highest_tier_reduced: "P2",
  bundled_actions: [forward, tunnel, mapping]};
const vm = {wan_flows: [{id: "files", action_id: forward, kind: "forward", state: "exposed"}],
  blast: {actions: [bundle], suppressed_actions: [tunnel, mapping].map(id => ({action: {id}}))}};
state = {view: vm};
renderCheckup();
const page = document.getElementById("view-checkup");
assert.match(page.innerHTML, /1 open door to review/);
assert.match(page.innerHTML, /Open Doors to the Internet \(1\)/);
bundle.bundled_actions.push("act:proxy-route:one", "act:proxy-route:two");
assert.deepEqual(checkupItems(vm).extraWANFixes, [bundle]);
renderCheckup();
assert.match(page.innerHTML, /Open Doors to the Internet \(2\)/);`)
}

// TestCheckupIsolationPriorities ensures a ranked isolation action covers its
// VLAN queue row while a similarly named network keeps its own alert.
func TestCheckupIsolationPriorities(t *testing.T) {
	runDashboardScript(t, `
const networks = [{id: "net:abc", label: "Work"}, {id: "net:abcd", label: "Work Lab"}];
const vm = {entities: Object.fromEntries(networks.map(n => [n.id, {...n, kind: "network"}])),
  queue: networks.map(n => ({subject_id: n.id})), blast: {}};
for (const id of ["act:vlan-egress:ABC->internet", "act:vlan-ingress:work", "act:l2-peers:abc:wifi:Guest"]) {
  vm.blast.actions = [{id, lane: "fix-now", highest_tier_reduced: "P2"}];
  assert.equal(checkupItems(vm).openCount, 2, id);
}
vm.blast.actions = [{id: "act:vlan-egress:other->internet", lane: "fix-now", highest_tier_reduced: "P2"}];
assert.equal(checkupItems(vm).openCount, 3);`)
}

// TestDashboardOverrideAndActivityFilters checks that pill counts reflect the
// selected filters and that independent log hits with identical text survive.
func TestDashboardOverrideAndActivityFilters(t *testing.T) {
	runDashboardScript(t, `
const el = id => document.getElementById(id);
el("ov-yaml-modal").classList = {contains: () => false};
const risks = [{id: "a", source: "ui", title: "Camera", status: "inactive"}, {id: "b", source: "config.yaml", title: "Camera", status: "drifted"}];
state = {view: {overrides: {counts: {...emptyOverrideCounts, total: 3, risks: 2, inactive: 1, drifted: 1, physical_locations: 1},
  risks, physical_locations: [{device: "Other", location: "indoor", source: "ui"}]}}};
ovSourceFilter = "ui";
ovCategoryFilter = "risk";
ovSearch = "camera";
renderOverridesTab();
const page = el("view-overrides").innerHTML;
for (const label of ["1 Active", "1 Inactive", "1 Drifted", "Risks (1)", "Locations (0)", "All sources (2)", "config.yaml (1)"]) assert.ok(page.includes(label), label);
assert.equal((page.match(/<article /g) || []).length, 1);
state.view.overrides = {counts: emptyOverrideCounts};
renderOverridesTab();
assert.match(el("view-overrides").innerHTML, />0 Active<[^]*No overrides are active\./);
const time = "2026-01-03T08:00:00Z";
const live = {log_id: "today", type: "ids_threat", time, ip: "192.0.2.1", summary: "Matched"};
const history = {id: "today", kind: live.type, timestamp: time, src_ip: live.ip, message: live.summary};
state.events = [live, {type: "override_updated"}, {type: "startup"}, {type: "network_alert"}];
state.report = {unifi_posture: {recent_logs: [history, {...history, id: "yesterday", timestamp: "2026-01-02T18:00:00Z"}]}};
activityFilter = "threats";
renderActivity();
for (const label of ["Everything (5)", "Security alerts (3)", "Settings (1)", "Blocks &amp; Logs (1)"]) assert.ok(el("view-activity").innerHTML.includes(label), label);
assert.equal((el("view-activity").innerHTML.match(/class="act-row/g) || []).length, 3);`)
}

// TestDashboardBlastOverrideCounts verifies that changing mode or cutting an
// edge updates the banner while excluded rule counts remain stable.
func TestDashboardBlastOverrideCounts(t *testing.T) {
	runDashboardScript(t, `
const nodes = ["one", "two", "three"].map(id => ({id, entity_id: id, name: id, role: "server", vlan: "Work", zone: "Internal"}));
const edge = {from: "one", to: "two", tier: "takeover", override_state: "accepted", override_ids: ["assessment"]};
const sim = {nodes, edges: [edge, {...edge, to: "three", tier: "pivot", cut_ids: ["isolate"]}],
  excluded_false_positive_ids: ["mistake"], excluded_false_positive_count: 70, inventory_count: 84};
const map = () => {
  const graph = blastGraph(sim);
  return blastMap(graph, {node: nodes[0], reach: blastReach(graph, 0)}, sim);
};
blastMode = "proven";
assert.match(map(), /1 accepted rule<\/strong> · 1 reachable path in this mode/);
blastMode = "worst";
assert.match(map(), /1 accepted rule<\/strong> · 2 reachable paths in this mode/);
blastAppliedFixes.add("isolate");
assert.match(map(), /1 accepted rule<\/strong> · 1 reachable path in this mode/);
assert.match(map(), /1 false positive rule<\/strong> excluded/);
assert.doesNotMatch(map(), /70 false positive/);`)
}

// TestDashboardBlastUnknownFrontierAndWANEntry checks that control-capable
// unknown edges propagate a separate unknown frontier without inflating proven
// reach or critical counts, and that wan_entry_unknown stays visible alongside
// surviving WAN routes and after cutting the last known public leg.
func TestDashboardBlastUnknownFrontierAndWANEntry(t *testing.T) {
	runDashboardScript(t, `
const nodes = [
  {id: "a", entity_id: "host:a", name: "Alpha", ip: "192.0.2.10", role: "iot", tier: "low", vlan: "Guest", zone: "Guest", entry_exposure: "Local LAN (WAN unverified)", local_exposure: "Local LAN", wan_entry_unknown: true},
  {id: "b", entity_id: "host:b", name: "Beta", ip: "192.0.2.20", role: "server", tier: "high", vlan: "Work", zone: "Internal", entry_exposure: "WAN TCP/443 (WAN unverified)", local_exposure: "Local LAN", wan_entry_unknown: true},
  {id: "c", entity_id: "host:c", name: "Crown", ip: "192.0.2.30", role: "server", tier: "crown", vlan: "Work", zone: "Internal", entry_exposure: "Local LAN", local_exposure: "Local LAN"},
  {id: "d", entity_id: "host:d", name: "Leaf", ip: "192.0.2.40", role: "server", tier: "crown", vlan: "Work", zone: "Internal", entry_exposure: "Local LAN", local_exposure: "Local LAN"}
];
const wanEdge = {from: "internet", to: "b", tier: "wan", label: "WAN TCP/443", cut_ids: ["cut-wan"]};

// 1. unknown-takeover propagates through downstream takeover without adding proven reach or critical threats.
const simTakeover = {nodes, edges: [
  wanEdge,
  {from: "a", to: "b", tier: "unknown-takeover"},
  {from: "b", to: "c", tier: "takeover"}
]};
blastMode = "proven";
let g = blastGraph(simTakeover);
let r = blastReach(g, 0);
assert.equal(r.total, 0);
assert.equal(r.order.length, 0);
assert.equal(r.critical.length, 0);
assert.deepEqual([...r.unknown].sort(), [1, 2]);

// 2. Plain unknown into B is terminal.
const simPlain = {nodes, edges: [
  {from: "a", to: "b", tier: "unknown"},
  {from: "b", to: "c", tier: "takeover"}
]};
blastMode = "worst";
r = blastReach(blastGraph(simPlain), 0);
assert.equal(r.total, 0);
assert.deepEqual([...r.unknown].sort(), [1]);

// 3. unknown-worst is active only in Worst-Case.
const simWorst = {nodes, edges: [
  {from: "a", to: "b", tier: "unknown-worst"},
  {from: "b", to: "c", tier: "takeover"}
]};
for (const mode of ["proven", "realistic"]) {
  blastMode = mode;
  r = blastReach(blastGraph(simWorst), 0);
  assert.equal(r.unknown.size, 0, mode);
}
blastMode = "worst";
r = blastReach(blastGraph(simWorst), 0);
assert.equal(r.total, 0);
assert.deepEqual([...r.unknown].sort(), [1, 2]);

// 4. Verified path to C keeps C reached and out of unknown.
const simVerified = {nodes, edges: [
  {from: "a", to: "b", tier: "unknown-takeover"},
  {from: "b", to: "c", tier: "takeover"},
  {from: "a", to: "c", tier: "takeover"}
]};
blastMode = "proven";
r = blastReach(blastGraph(simVerified), 0);
assert.equal(r.total, 1);
assert.deepEqual(r.order, [2]);
assert.deepEqual([...r.unknown], [1]);

// 5. WAN unverified stays visible alongside a surviving known WAN route and after cutting the last known public leg.
const viewEl = document.getElementById("view-blast");
viewEl.querySelector = () => ({dataset: {}, scrollTop: 0});
blastMapObserver.observe = () => {};
blastMapObserver.disconnect = () => {};
globalThis.requestAnimationFrame = () => 0;
globalThis.cancelAnimationFrame = () => {};
const actions = [{id: "cut-wan", lane: "fix-now", title: "Close WAN 443", reason: "Stop inbound traffic"}];
state = {view: {entities: {}, blast: {actions, simulation: simTakeover}}};
blastPatient = "b";
blastAppliedFixes.clear();
renderBlast();
let html = viewEl.innerHTML;
assert.match(html, /Initial Entry Exposure[\s\S]*WAN TCP\/443[\s\S]*WAN unverified/);
assert.match(html, /WAN TCP\/443<\/span> <span class="tag warn">WAN unverified/);

blastAppliedFixes.add("cut-wan");
renderBlast();
html = viewEl.innerHTML;
assert.match(html, /Initial Entry Exposure[\s\S]*Local LAN[\s\S]*WAN unverified/);
assert.match(html, /Local LAN<\/span> <span class="tag warn">WAN unverified/);
const crownRow = html.match(/<tr[^>]*>\s*<td><strong>Crown<\/strong>[\s\S]*?<\/tr>/)?.[0] || "";
assert.ok(crownRow, "missing Crown table row");
assert.doesNotMatch(crownRow, /WAN unverified/);`)
}

// TestPhysicalWirelessBroadcasts checks per-AP rows for observed, scoped,
// unavailable and explicitly empty radio inventories.
func TestPhysicalWirelessBroadcasts(t *testing.T) {
	s := &unifi.Snapshot{Devices: []unifi.Device{{MAC: "ap1", Type: "uap", BroadcastSSIDs: []string{"Observed"}},
		{MAC: "ap2", Type: "uap"}, {MAC: "ap3", Type: "uap", BroadcastSSIDs: []string{}}, {MAC: "ap4", Type: "uap", BroadcastWLANIDs: []string{"w"}}},
		WLANs: []unifi.WLANConfig{{ID: "w", Name: "Lobby", Enabled: true}, {Name: "Staff", Enabled: true}, {Name: "Staff", Enabled: true}, {Name: "Disabled"}}}
	entities := map[string]*Entity{}
	for _, d := range s.Devices {
		id := devEntityID(d.MAC)
		entities[id] = &Entity{ID: id}
	}
	want := map[string][]string{"dev:ap1": {"Observed"}, "dev:ap2": {"Lobby", "Staff"}, "dev:ap3": {}, "dev:ap4": {"Lobby"}}
	rows := buildPhysicalRows(s, nil, "ap1", nil, entities)
	if len(rows) != len(want) {
		t.Fatal("missing AP rows")
	}
	for _, row := range rows {
		if !slices.Equal(row.SSIDs, want[row.DeviceID]) {
			t.Errorf("%s: SSIDs = %v", row.DeviceID, row.SSIDs)
		}
	}
}

// TestDashboardWirelessSecurity executes the badge and remedy code used by the
// live dashboard and offline exports.
func TestDashboardWirelessSecurity(t *testing.T) {
	runDashboardScript(t, `
for (const [w, label, tone] of [
  [{security:"open"}, "Open (no password)", "crit"],
  [{security:"open",owe:true}, "Enhanced Open (OWE)", "warn"],
  [{security:"owe",is_guest:true}, "Enhanced Open (OWE)", "ok"],
  [{security:"owe_transition",is_guest:true}, "OWE Transition (open fallback)", "crit"],
  [{security:"wpapsk",wpa_enc:"auto"}, "Legacy (WPA1/TKIP)", "warn"],
  [{security:"wpapsk",wpa_mode:"wpa1"}, "Legacy (WPA1/TKIP)", "warn"],
  [{security:"wpapsk",wpa_enc:"tkip"}, "Legacy (WPA1/TKIP)", "warn"],
  [{wpa_enc:"tkip"}, "Legacy (WPA1/TKIP)", "warn"],
  [{security:"wpapsk"}, "Personal (WPA2)", "neutral"],
  [{security:"wpapsk",wpa3_support:true,wpa3_transition:true}, "Personal (WPA2/WPA3)", "ok"],
  [{security:"wpapsk",wpa3_support:true,wpa3_transition:true,wpa_enc:"auto"}, "Legacy (WPA1/TKIP)", "warn"],
  [{security:"wpapsk",wpa_mode:"wpa3",wpa_enc:"auto"}, "Personal (WPA3)", "ok"],
  [{security:"wpaeap"}, "Enterprise (WPA2)", "neutral"],
  [{security:"wpaeap",wpa3_support:true,wpa3_transition:true}, "Enterprise (WPA2/WPA3)", "ok"],
  [{security:"wpaeap",wpa3_enhanced_192:true}, "Enterprise (WPA3)", "ok"],
  [{}, "Unknown", "neutral"],
]) assert.deepEqual(wifiSecurityBadge(w), {label, tone});
assert.match(humanReason({ref:"UB-UNIFI-VPN-WEAK-L2TP"}, {}).fix, /WireGuard/);
assert.equal(humanReason({ref:"UB-UNIFI-VPN-WEAK-L2TP", title:"Weak ciphers (Branch VPN)"}, {}).title, "Weak ciphers (Branch VPN)");
for (const role of ["nvr", "controller", "device"]) assert.notEqual(roleIcon(role), ICONS.laptop);
assert.ok(isIndividualOverrideActionID("act:vpn-security:branch"));
assert.match(humanReason({ref:"UB-UNIFI-WIFI-WEAK-CIPHER"}, {}).fix, /Disable WPA1 and TKIP/);
assert.ok(isIndividualOverrideActionID("act:wan-pf:dnat:office"));
assert.ok(wanPublication({kind:"dnat"}));
assert.ok(isIndividualOverrideActionID("act:guest-preauth:::/0"));
assert.ok(isIndividualOverrideActionID("act:site-setting:snmp-v1v2"));
assert.match(humanReason({ref:"UB-UNIFI-SNMP-V1V2"}, {}).fix, /SNMPv3/);
assert.equal(humanReason({ref:"UB-UNIFI-GUEST-PREAUTH-BROAD", evidence:"Allows the default route."}, {}).why, "Allows the default route.");
assert.ok(isIndividualOverrideActionID("act:wifi-security:open:office"));
assert.ok(isIndividualOverrideActionID("act:wifi-security:weak-cipher:office"));
assert.equal(humanReason({ref:"UB-UNIFI-WIFI-OPEN", evidence:"Anyone in range can join."}, {}).why, "Anyone in range can join.");`)
}

// TestForwardActionAfterRestart keeps a forward's action while a restart leaves its table unread.
func TestForwardActionAfterRestart(t *testing.T) {
	const id = "act:wan-pf:rdp"
	for _, tc := range []struct {
		sources      []string
		classic, nat bool
	}{
		{nil, false, true},                   // baseline saved without sources, classic table unread
		{[]string{"nat-rules"}, true, false}, // custom NAT table unread
	} {
		prev := &risk.State{UpdatedAt: time.Now().UTC(), ScoringVersion: risk.CurrentScoringVersion,
			Actions: map[string]string{id: "P1"}, ActionSources: map[string][]string{id: tc.sources}}
		snap := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{PortForwardsAvailable: tc.classic, NATRulesAvailable: tc.nat}}
		var missed risk.Diff
		prev.Actions, prev.ActionLastSeen, prev.ActionPeakAt, prev.CarriedActions, prev.ActionAssets, prev.KnownClientIPs = ApplyBlastActionsToDiff(&missed, prev, snap, blast.Report{}, nil, nil, true)
		snap.Visibility.PortForwardsAvailable, snap.Visibility.NATRulesAvailable = true, true
		var recovered risk.Diff
		ApplyBlastActionsToDiff(&recovered, prev, snap, blast.Report{Actions: []blast.Action{{ID: id, HighestTierReduced: blast.P1}}}, nil, nil, true)
		if len(missed.ResolvedActionIDs) != 0 || len(recovered.NewActions) != 0 {
			t.Fatalf("sources %v: outage resolved=%v; recovery new=%v", tc.sources, missed.ResolvedActionIDs, recovered.NewActions)
		}
	}
}

// TestDNATDashboard follows the rule identity and per-uplink reach through the dashboard and topology.
func TestDNATDashboard(t *testing.T) {
	cl := unifi.Client{ID: "srv", MAC: "02:00:00:00:00:09", IP: "192.0.2.9", Name: "Server", NetworkID: "lan"}
	rule := unifi.NATRule{Type: "DNAT", PortForward: unifi.PortForward{ID: "rule", Name: "App", Enabled: true, Proto: "tcp", Interface: "wan", DstPort: "8443", FwdPort: "9443", FwdIP: cl.IP}}
	public := unifi.PortForward{ID: "rule", Name: "Web", Enabled: true, Proto: "tcp", Interface: "wan2", DstPort: "443", FwdPort: "443", FwdIP: cl.IP}
	s := &unifi.Snapshot{Clients: []unifi.Client{cl}, Networks: []unifi.Network{{ID: "lan", Name: "LAN", ZoneName: "Internal"}},
		NATRules: []unifi.NATRule{rule}, PortForwards: []unifi.PortForward{public}, Health: &unifi.SystemHealth{WANInterfaces: []unifi.WANInterface{
			{Name: "wan", IP: "100.64.1.1", Up: true}, {Name: "wan2", IP: "203.0.113.1", Up: true},
		}}}
	const id = "act:wan-pf:dnat:rule"
	rep, pm := runFullPipelineForTest(t, s, []probe.HostProfile{{Client: cl, OpenPorts: []int{443, 9443}}}, config.NetworkConfig{}, nil)
	index := slices.IndexFunc(pm.WANFlows, func(f WANFlow) bool { return f.Kind == "dnat" && f.ActionID == id })
	if index < 0 || !strings.Contains(pm.WANFlows[index].Label, "CGNAT") || !strings.Contains(pm.WANFlows[index].Label, "DNAT") {
		t.Fatal(pm.WANFlows)
	}
	ent := pm.Entities[pm.WANFlows[index].TargetID]
	if ent == nil {
		t.Fatal("missing DNAT target")
	}
	for _, svc := range []struct {
		port  int
		reach string
	}{{443, "wan"}, {9443, "wan-cgnat"}} {
		if !slices.ContainsFunc(ent.Services, func(r ServiceView) bool { return r.Port == svc.port && r.Reachable == svc.reach }) {
			t.Fatal(ent.Services)
		}
	}
	if !slices.ContainsFunc(topology.Build(s, nil, config.NetworkConfig{}).WANRoutes, func(r topology.WANRoute) bool { return strings.Contains(r.Label, "8443") }) {
		t.Fatal("missing DNAT topology route")
	}
	fi := slices.IndexFunc(rep.Findings, func(f checks.Finding) bool { return f.Property == "portfwd:dnat:rule" })
	if fi < 0 || overrides.FindingActionID(rep.Findings[fi], s) != id || !config.ValidRiskActionID(id) || !blastCoversForward(s, rep.Findings[fi], func(got string) bool { return got == id }) {
		t.Fatal(rep.Findings)
	}
	ent = &Entity{}
	serviceForFinding(ent, rep.Findings[fi], rep.WANSurface, false, s)
	if len(ent.Services) != 1 || ent.Services[0].Reachable != "wan-cgnat" {
		t.Fatal(ent.Services)
	}
	s.NATRules[0].AllPorts = true
	s.NATRules[0].FwdPort = "1-65535"
	s.NATRules[0].DstPort = "1-65535"
	_, pm = runFullPipelineForTest(t, s, nil, config.NetworkConfig{}, nil)
	if !slices.ContainsFunc(pm.WANFlows, func(f WANFlow) bool { return f.Kind == "dnat" && strings.Contains(f.Label, "1:1 NAT") }) {
		t.Fatal(pm.WANFlows)
	}
}

// TestForwardAddressScopePresentation carries a forward's IPv6 address scope and source
// limits to WAN flows, observed listeners, scanned ports, configured UDP ranges, and
// finding-only services, and keeps the broadest of each across both address families.
func TestForwardAddressScopePresentation(t *testing.T) {
	for _, tc := range []struct {
		listener, source, reach, suffix string
		restricted, unknown             bool
	}{
		{"", "2001:db8:1::/64", "wan-ipv6-unknown", " (IPv6 WAN address unknown)", true, false},
		{"fd00::1", "any", "wan-ipv6-nonpublic", " (nonpublic IPv6 WAN address)", false, false},
		{"2001:db8::1", "unresolved", "wan-ipv6-public", " (public IPv6 WAN address)", false, true},
	} {
		cl := unifi.Client{MAC: "02:00:00:00:00:09", IPv6: []string{"fd00::9"}, NetworkName: "LAN"}
		p := unifi.PortForward{ID: "app", Enabled: true, Proto: "tcp_udp", Interface: "wan", FwdIP: cl.IPv6[0], DestinationIP: tc.listener,
			DstPort: "443,444,500,10000-20000", FwdPort: "443,444,500,10000-20000", Src: tc.source, SourceUnknown: tc.unknown}
		s := &unifi.Snapshot{Clients: []unifi.Client{cl}, Health: &unifi.SystemHealth{WANIP: "100.64.1.1"}, PortForwards: []unifi.PortForward{p}}
		wan := []risk.ExposureAssessment{{Forward: p, Client: cl, Severity: checks.SeverityHigh}}
		hp := probe.HostProfile{Client: cl, ProbeIP: p.FwdIP, OpenPorts: []int{444}, Services: []probe.Service{{Port: 443, IP: p.FwdIP, Protocol: "https"}}}
		pm := BuildPresentationModel(s, risk.Report{WANSurface: wan}, config.NetworkConfig{}, nil, []ClientView{{Client: cl, OpenPorts: hp.OpenPorts}}, nil, nil, []probe.HostProfile{hp})
		flow := pm.WANFlows[0]
		if flow.Reachable != tc.reach || flow.SourceRestricted != tc.restricted || flow.SourceUnknown != tc.unknown || !strings.HasSuffix(flow.Label, tc.suffix) {
			t.Fatalf("%s: unexpected flow %+v", tc.reach, flow)
		}
		ent := pm.Entities[flow.TargetID]
		serviceForFinding(ent, checks.Finding{Client: cl, Port: 500, Transport: "tcp", ObservedIPs: cl.IPv6}, wan, false, s)
		for proto, ports := range map[string][]int{"tcp": {443, 444, 500}, "udp": {443, 444, 500, 10000}} {
			for _, port := range ports {
				if !slices.ContainsFunc(ent.Services, func(svc ServiceView) bool {
					return svc.Transport == proto && svc.Port == port && svc.Reachable == tc.reach && svc.SourceRestricted == tc.restricted && svc.SourceUnknown == tc.unknown
				}) {
					t.Errorf("missing %s:%d with scope %s in %+v", proto, port, tc.reach, ent.Services)
				}
			}
		}
	}
	v4, v6 := "192.0.2.9", "2001:db8::9"
	wan := []risk.ExposureAssessment{
		{Forward: unifi.PortForward{Enabled: true, Proto: "tcp", FwdIP: v4, FwdPort: "443", Src: "198.51.100.7"}},
		{Forward: unifi.PortForward{Enabled: true, Proto: "tcp", FwdIP: v6, FwdPort: "443"}},
		{Forward: unifi.PortForward{Enabled: true, Proto: "tcp", FwdIP: v4, TargetUnknown: true, FwdPort: "443"}},
		{Forward: unifi.PortForward{Enabled: true, Proto: "tcp", FwdIP: "192.0.2.11", TargetUnknown: true, FwdPort: "443"}},
	}
	for _, tc := range []struct {
		ips   []string
		reach string
	}{
		{[]string{v6}, "wan-ipv6-unknown"}, {[]string{v4, v6}, "wan"}, {[]string{v4}, "wan-restricted"}, {[]string{"192.0.2.10"}, "lan"},
		{[]string{"192.0.2.11"}, "unknown"},
	} {
		var ent Entity
		i := serviceForFinding(&ent, checks.Finding{Port: 443, ObservedIPs: tc.ips}, wan, false, nil)
		if row := ent.Services[i]; row.Reachable != tc.reach || row.SourceRestricted != (tc.reach == "wan-restricted") {
			t.Errorf("observed %v: got %+v, want %s", tc.ips, row, tc.reach)
		}
	}
}

// TestUnresolvedIPv6ForwardScope reports the WAN address scope of a forward whose
// backend is unresolved.
func TestUnresolvedIPv6ForwardScope(t *testing.T) {
	p := unifi.PortForward{Kind: "dnat", IPVersion: "both", DestinationIP: "fd00::1", Enabled: true, TargetUnknown: true, SourceUnknown: true}
	pm := BuildPresentationModel(&unifi.Snapshot{}, risk.Report{WANSurface: []risk.ExposureAssessment{{Forward: p}}}, config.NetworkConfig{}, nil, nil, nil, nil, nil)
	if len(pm.WANFlows) != 1 {
		t.Fatal(pm.WANFlows)
	}
	f := pm.WANFlows[0]
	if f.Reachable != "wan-ipv6-nonpublic" || f.Label != "DNAT destination unresolved (nonpublic IPv6 WAN address)" || f.State != VerdictUnknown || !f.SourceUnknown || f.SourceRestricted {
		t.Fatal(f)
	}
}

// TestUDPForwardAddressScopes keeps distinct backend addresses separate when configured
// forwards share a port or range, even if one backend also has an observed listener.
func TestUDPForwardAddressScopes(t *testing.T) {
	cl := unifi.Client{IP: "192.0.2.9", IPv6: []string{"fd00::9"}}
	wan := []risk.ExposureAssessment{
		{Forward: unifi.PortForward{Enabled: true, Proto: "udp", FwdIP: cl.IP, FwdPort: "443,10000-20000"}},
		{Forward: unifi.PortForward{Enabled: true, Proto: "udp", FwdIP: cl.IPv6[0], FwdPort: "443,10000-20000", SourceUnknown: true}},
	}
	for _, observed := range []bool{false, true} {
		hp := probe.HostProfile{Client: cl}
		if observed {
			hp.Services = []probe.Service{{IP: cl.IP, Port: 443, Transport: "udp"}, {IP: cl.IP, Port: 10000, Transport: "udp"}}
		}
		rows := buildHostServices(ClientView{Client: cl}, hp, wan, false, nil)
		for _, port := range []int{443, 10000} {
			for _, reach := range []string{"wan", "wan-ipv6-unknown"} {
				if !slices.ContainsFunc(rows, func(s ServiceView) bool {
					return s.Port == port && s.Reachable == reach && s.SourceUnknown == (reach == "wan-ipv6-unknown")
				}) {
					t.Errorf("observed=%t port=%d: missing %s in %+v", observed, port, reach, rows)
				}
			}
		}
	}
}

// TestUnresolvedDNATOverride keeps incomplete coverage visible after attaching an override reference.
func TestUnresolvedDNATOverride(t *testing.T) {
	for _, severity := range []string{"medium", "high"} {
		pm := &PresentationModel{WANFlows: []WANFlow{{Kind: "dnat", ActionID: "act:wan-pf:dnat:router", State: VerdictUnknown, Severity: severity}}}
		AttachOverrides(pm, nil, config.NetworkConfig{}, nil, overrides.Merged{}, nil, true)
		if pm.WANFlows[0].Override == nil || pm.WANFlows[0].State != VerdictUnknown || !strings.Contains(pm.Headline, "unresolved") || strings.Contains(pm.Headline, "feed") {
			t.Fatal(pm.WANFlows, pm.Headline)
		}
		data, err := json.Marshal(pm)
		if err != nil {
			t.Fatal(err)
		}
		runDashboardScript(t, `state = {view: `+string(data)+`}; renderCheckup(); assert.match(document.getElementById("view-checkup").innerHTML, /Internet edge coverage is incomplete/);`)

	}
}

// TestInventoryRoles keeps Protect inventory separate from gateways in the entity index.
func TestInventoryRoles(t *testing.T) {
	s := &unifi.Snapshot{Devices: []unifi.Device{{Type: "uck", Model: "UNVR", MAC: "recorder", State: "offline"}}}
	build := func() *PresentationModel {
		return BuildPresentationModel(s, risk.Report{}, config.NetworkConfig{}, nil, nil, nil, nil, nil)
	}
	v := build()
	if v.GatewayID != "" || v.Entities["dev:recorder"].Role != "nvr" || len(v.Physical) != 1 || v.Physical[0].State != "offline" {
		t.Fatal(v.GatewayID, v.Physical)
	}
	s.Devices = append(s.Devices, unifi.Device{Model: "UX7", MAC: "replacement", Adopted: new(false)}, unifi.Device{Model: "UX7", MAC: "router"})
	v = build()
	if v.GatewayID != "dev:router" || v.Entities[v.GatewayID].Role != "gateway" {
		t.Fatal(v.GatewayID)
	}
}

// TestSitePostureWithoutGateway keeps site findings in the Checkup queue on bridged networks.
func TestSitePostureWithoutGateway(t *testing.T) {
	const sw = "02:00:00:00:00:01"
	s := &unifi.Snapshot{
		Devices: []unifi.Device{{Type: "udm", MAC: "02:00:00:00:00:03", State: "pending"},
			{Type: "usw", MAC: sw, Adopted: new(true)}, {Type: "uap", Model: "UX7", MAC: "02:00:00:00:00:02"}},
		WLANs:    []unifi.WLANConfig{{ID: "wifi", Name: "Guest", Enabled: true, Security: "open", IsGuest: true}},
		Networks: []unifi.Network{{ID: "office", Name: "Office"}},
		SecuritySettings: &unifi.SiteSecuritySettings{SNMPv1v2Enabled: true, SSHEnabled: true, SSHPasswordAuthKnown: true, SSHPasswordAuth: true,
			GuestPreAuthSubnets: []string{"0.0.0.0/0"}, ReceiveRedirects: new(true), SynCookies: new(false), EnabledConntrackALGs: []string{"ftp"},
			IPSMode: "ips", IPSEnabledNetworksPresent: true},
	}
	report, view := runFullPipelineForTest(t, s, nil, config.NetworkConfig{}, nil)
	if view.GatewayID != "" {
		t.Fatal("unexpected gateway", view.GatewayID)
	}
	for _, ref := range []string{"UB-UNIFI-WIFI-OPEN", "UB-UNIFI-SNMP-V1V2", "UB-UNIFI-SSH-PASSWORD", "UB-UNIFI-GUEST-PREAUTH-BROAD"} {
		if !slices.ContainsFunc(report.Findings, func(f checks.Finding) bool { return f.CheckID == ref && f.Client.MAC == sw }) ||
			!slices.ContainsFunc(view.Entities[devEntityID(sw)].Reasons, func(r Reason) bool { return r.Ref == ref }) ||
			!slices.ContainsFunc(view.Queue, func(q QueueItem) bool { return q.SubjectID == devEntityID(sw) && q.ReasonRef == ref }) {
			t.Errorf("missing site finding %s on switch or Checkup queue", ref)
		}
	}
	for _, note := range report.PostureNotes {
		if strings.Contains(note.Title, "ICMP redirects") || strings.Contains(note.Title, "SYN cookies") ||
			strings.Contains(note.Title, "connection tracking helpers") || strings.Contains(note.Title, "IDS/IPS coverage") {
			t.Error(note)
		}
	}
}
