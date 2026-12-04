// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package server

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/classify"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/cve"
	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/topology"
	"github.com/karalabe/uniblue/internal/unifi"
)

// TestIncompleteCheckup distinguishes missing evidence from actionable findings.
func TestIncompleteCheckup(t *testing.T) {
	for _, tc := range []struct {
		name       string
		iso        *risk.IsolationMatrix
		feed       string
		incomplete bool
		cable      bool
	}{
		{"complete", nil, "", false, false},
		{"cross-network cell", &risk.IsolationMatrix{UnknownCount: 1}, "", true, false},
		{"inbound axis", &risk.IsolationMatrix{Containment: []risk.NetworkContainment{{LANInbound: risk.ContainmentAxis{State: "unknown"}}}}, "", true, false},
		{"switch ports", nil, "switch-ports (HTTP 503)", true, true},
		{"wireless", nil, "wlan-config (unavailable)", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vis := &unifi.SiteVisibility{GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true, WLANsAvailable: true, SettingsAvailable: true}
			if tc.feed != "" {
				vis.MissingFeeds = []string{tc.feed}
			}
			pm := BuildPresentationModel(&unifi.Snapshot{Visibility: vis}, risk.Report{Isolation: tc.iso}, config.NetworkConfig{}, nil, nil, nil, nil, nil)
			if strings.HasPrefix(pm.Headline, "Coverage incomplete") != tc.incomplete || len(pm.Queue) != 0 ||
				pm.Census.CoverageIncomplete != tc.incomplete || pm.Census.CableCoverageIncomplete != tc.cable {
				t.Fatalf("headline %q, census %+v, queue %v", pm.Headline, pm.Census, pm.Queue)
			}
		})
	}
}

// TestPortCoverageVerdict carries unreadable exterior port settings into the wall gates.
func TestPortCoverageVerdict(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	for _, p := range []risk.SwitchPortView{
		{PortIdx: 2, Enabled: true, Zone: "external_uplink", Status: "warn", TaggedPolicy: "unknown"},
		{PortIdx: 2, Enabled: true, Zone: "external", Status: "warn", PortSecurityUnknown: true},
		{PortIdx: 2, Enabled: true, Zone: "external", Status: "critical", TaggedPolicy: "all", PortSecurityUnknown: true},
		{PortIdx: 2, Enabled: true, Zone: "external", Status: "warn", TaggedPolicy: "block_all", PortSecurity: true, VLANCoverageUnknown: true},
	} {
		report := risk.Report{SwitchPorts: []risk.SwitchDeviceView{{MAC: mac, Ports: []risk.SwitchPortView{p}}}}
		pm := BuildPresentationModel(&unifi.Snapshot{Devices: []unifi.Device{{MAC: mac, Type: "usw"}}}, report, config.NetworkConfig{}, nil, nil, nil, nil, nil)
		if pm.Entities[portEntityID(mac, 2)].State != VerdictUnknown || pm.WallGates[0].State != VerdictUnknown || !strings.HasPrefix(pm.Headline, "Coverage incomplete") {
			t.Fatal(pm.WallGates, pm.Headline)
		}
		report.Findings = []checks.Finding{{CheckID: "UB-UNIFI-PORT-EXT-UNRESTRICTED", Client: unifi.Client{MAC: mac}, Port: 2, EffectiveSeverity: checks.SeverityHigh}}
		pm = BuildPresentationModel(&unifi.Snapshot{}, report, config.NetworkConfig{}, nil, nil, nil, nil, nil)
		if len(pm.Queue) != 1 || !pm.Census.CableCoverageIncomplete || !pm.Census.CoverageIncomplete || pm.Entities[portEntityID(mac, 2)].State != VerdictExposed {
			t.Errorf("confirmed exposure alongside missing port settings: queue %v, census %+v", pm.Queue, pm.Census)
		}
	}
}

// TestBridgeChildCoverage distinguishes routed children from inventory-only radios.
func TestBridgeChildCoverage(t *testing.T) {
	parent := unifi.Client{Name: "Bridge", MAC: "02:00:00:00:00:01", NetworkName: "IoT"}
	now := time.Now()
	for _, reach := range []string{"routed", "Unknown", "non-ip-radio"} {
		s := &unifi.Snapshot{Clients: []unifi.Client{parent}, Networks: []unifi.Network{{Name: "IoT"}}}
		p := probe.HostProfile{Client: parent, Children: []probe.ChildDevice{{ID: "sensor", DirectLANReachability: reach}}}
		pm := BuildPresentationModel(s, risk.Report{}, config.NetworkConfig{}, nil, []ClientView{{Client: parent, LastScannedAt: &now, AssessmentComplete: true}}, nil, nil, []probe.HostProfile{p})
		child := pm.Entities["child:"+hostEntityID(parent)+"/sensor"]
		if child.State == VerdictOK || strings.HasPrefix(pm.Headline, "All clear") != (reach == "non-ip-radio") {
			t.Errorf("reach %q: %s, %s", reach, child.State, pm.Headline)
		}
	}
}

// TestUnplacedTopology keeps devices in an uplink cycle and unresolved host networks visible.
func TestUnplacedTopology(t *testing.T) {
	s := &unifi.Snapshot{Devices: []unifi.Device{{MAC: "leaf", UplinkMAC: "b"}, {MAC: "a", UplinkMAC: "b"}, {MAC: "b", UplinkMAC: "a"}}}
	for _, typ := range []string{"usw", "udm"} {
		s.Devices[1].Type = typ
		report := risk.Report{Isolation: &risk.IsolationMatrix{Containment: []risk.NetworkContainment{{NetworkName: "IoT", Peers: risk.ContainmentAxis{State: "unknown"}}}}}
		s.Networks = []unifi.Network{{ID: "iot", Name: "IoT"}}
		pm := BuildPresentationModel(s, report, config.NetworkConfig{}, nil, []ClientView{{Client: unifi.Client{MAC: "c", NetworkName: "Office"}}}, nil, nil, nil)
		if len(pm.Physical) != 3 {
			t.Fatalf("%s cycle: %+v", typ, pm.Physical)
		}
		root := pm.Physical[0]
		if root.Depth != 0 || root.ParentID != "" || root.UplinkUnknown != (typ == "usw") || root.DeviceID == devEntityID("leaf") || typ == "udm" && root.DeviceID != devEntityID("a") {
			t.Errorf("%s root: %+v", typ, root)
		}
		depths := map[string]int{root.DeviceID: 0}
		for _, row := range pm.Physical[1:] {
			depth, ok := depths[row.ParentID]
			if !ok || row.Depth != depth+1 || row.UplinkUnknown || row.DeviceID == devEntityID("leaf") && row.ParentID != devEntityID("b") {
				t.Errorf("%s branch: %+v", typ, row)
			}
			depths[row.DeviceID] = row.Depth
		}
		if len(pm.Logical) != 2 || slices.ContainsFunc(pm.Logical, func(l LogicalLane) bool { return l.ValveState != VerdictUnknown }) {
			t.Errorf("lanes: %+v", pm.Logical)
		}
	}
	s.Devices[1].UplinkMAC, s.Devices[1].UplinkName, s.Devices[1].UplinkPort = "isp", "ISP Router", 4
	pm := BuildPresentationModel(s, risk.Report{}, config.NetworkConfig{}, nil, nil, nil, nil, nil)
	root := pm.Physical[0]
	if root.Depth != 0 || root.UplinkUnknown || root.ParentID != "dev:isp" || root.ParentPortID != "port:isp/4" || root.ParentLabel != "ISP Router #4" {
		t.Errorf("gateway with ISP uplink: %+v", root)
	}
}

// TestFindingOwnership preserves host and site findings without a gateway or hardware identity.
func TestFindingOwnership(t *testing.T) {
	cl := unifi.Client{IPv6: []string{"2001:db8::50"}}
	empty := BuildPresentationModel(&unifi.Snapshot{}, risk.Report{}, config.NetworkConfig{}, nil, nil, nil, nil, nil)
	if empty.Entities["site"] != nil {
		t.Error("empty network has a site entity without findings")
	}
	gateway := &unifi.Snapshot{Devices: []unifi.Device{{MAC: "gw", Type: "udm"}}}
	orphan := checks.Finding{CheckID: "UB-0002", EffectiveSeverity: checks.SeverityHigh}
	view := BuildPresentationModel(gateway, risk.Report{Findings: []checks.Finding{orphan}}, config.NetworkConfig{}, nil, nil, nil, nil, nil)
	if len(view.Queue) != 1 || view.Queue[0].SubjectID != devEntityID("gw") || view.Entities["site"] != nil {
		t.Errorf("orphan finding with gateway: %+v", view.Queue)
	}
	for _, f := range []checks.Finding{
		{CheckID: "UB-0002", Client: cl},
		{CheckID: "UB-0002", ObservedIPs: cl.IPv6},
		{CheckID: "UB-UNIFI-TUNNEL-ADMIN-PUBLIC", Client: unifi.Client{IP: "192.0.2.9"}},
		{CheckID: "UB-0002", Client: unifi.Client{IP: "192.0.2.9"}},
	} {
		f.EffectiveSeverity = checks.SeverityHigh
		pm := BuildPresentationModel(&unifi.Snapshot{}, risk.Report{Findings: []checks.Finding{f}}, config.NetworkConfig{}, nil, []ClientView{{Client: cl}}, nil, nil, nil)
		if len(pm.Queue) != 1 || pm.GatewayID != "" {
			t.Errorf("%+v: queue %+v, gateway %q", f, pm.Queue, pm.GatewayID)
			continue
		}
		wantHost := len(f.ObservedIPs)+len(f.Client.IPv6) != 0
		if (pm.Queue[0].SubjectID == hostEntityID(cl)) != wantHost {
			t.Errorf("%s: wrong owner %s", f.CheckID, pm.Queue[0].SubjectID)
		}
	}
}

// TestForwardQueueOwnership ranks the configured forward separately from a backend finding.
func TestForwardQueueOwnership(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:10", IP: "192.0.2.10", NetworkName: "Office"}
	f := checks.Finding{CheckID: "UB-0032", Client: cl, Title: "Local service finding", BaseSeverity: checks.SeverityMedium, EffectiveSeverity: checks.SeverityMedium}
	pf := unifi.PortForward{ID: "remote", FwdIP: cl.IP, FwdPort: "3389", DstPort: "3389", Enabled: true, Proto: "tcp"}
	s := &unifi.Snapshot{Clients: []unifi.Client{cl}, PortForwards: []unifi.PortForward{pf}}
	pm := BuildPresentationModel(s, risk.Evaluate(s, []checks.Finding{f}, config.NetworkConfig{}), config.NetworkConfig{}, nil, []ClientView{{Client: cl}}, nil, nil, nil)
	if len(pm.Queue) != 2 || pm.Queue[0].Category != "wan" || pm.Queue[0].Severity != "critical" || pm.Queue[1].Severity != "medium" || !strings.Contains(pm.Headline, pm.Queue[0].Sentence) {
		t.Fatal(pm.Headline, pm.Queue)
	}
	if got := pm.Entities[hostEntityID(cl)].Reasons; len(got) != 2 || !got[0].Secondary || got[0].Ref != "UB-UNIFI-PORTFWD" {
		t.Fatal(got)
	}
}

// TestDeviceSwitchACLSupport keeps reported hardware capability in technical
// details without raising a finding or changing the hardware card verdict.
func TestDeviceSwitchACLSupport(t *testing.T) {
	s := &unifi.Snapshot{Devices: []unifi.Device{
		{MAC: "02:00:00:00:00:01", Type: "udm", SupportsGlobalACLs: new(false)},
		{MAC: "02:00:00:00:00:02", Type: "usw", SupportsGlobalACLs: new(true)},
		{MAC: "02-00-00-00-00-A3", Type: "usw", SupportsGlobalACLs: new(false)},
		{MAC: "02:00:00:00:00:04", Type: "uap"},
		{MAC: "02:00:00:00:00:05", Type: "uap", Ports: []unifi.SwitchPort{{PortIdx: 1}}, SupportsGlobalACLs: new(true)},
	}, SecuritySettings: &unifi.SiteSecuritySettings{SwitchACLExclusions: []string{"02:00:00:00:00:a3", "02:00:00:00:00:05"}}}
	for _, mode := range []string{"unused", "peers", "l3"} {
		s.SecuritySettings.DeviceIsolationNetworkIDs = nil
		switch mode {
		case "peers":
			s.SecuritySettings.DeviceIsolationNetworkIDs = []string{"a"}
		case "l3":
			s.SecuritySettings.L3Isolation = []unifi.L3IsolationRule{{SourceNetworkID: "a", DestinationNetworkIDs: []string{"b"}}}
		}
		pm := BuildPresentationModel(s, risk.Report{}, config.NetworkConfig{}, nil, nil, nil, nil, nil)
		for i, want := range []string{"", "supported", "unsupported", "", "excluded"} {
			if mode == "unused" {
				want = ""
			}
			e := pm.Entities[devEntityID(s.Devices[i].MAC)]
			if e == nil || e.SwitchACLSupport != want || len(e.Reasons) != 0 || e.State != VerdictOK {
				t.Errorf("%s/device %d: %+v, want healthy with support %q", mode, i, e, want)
			}
		}
	}
}

// TestEmptyDeviceIsolationVLAN keeps an empty peer matrix out of the fix queue.
func TestEmptyDeviceIsolationVLAN(t *testing.T) {
	n := unifi.Network{ID: "empty", Name: "Office"}
	s := &unifi.Snapshot{Networks: []unifi.Network{n}, SecuritySettings: &unifi.SiteSecuritySettings{DeviceIsolationNetworkIDs: []string{n.ID}}}
	cfg := config.NetworkConfig{TrustedVLANs: []string{n.Name}}
	report := risk.Evaluate(s, nil, cfg)
	pm := BuildPresentationModel(s, report, cfg, nil, nil, nil, nil, nil)
	ent := pm.Entities[netEntityID(n.ID, n.Name)]
	if len(report.Isolation.Containment) != 1 || report.Isolation.Containment[0].Peers.State != "unknown" || ent == nil {
		t.Fatalf("empty VLAN missing from containment: %+v", report.Isolation)
	}
	for _, r := range ent.Reasons {
		if r.Title == "Peer isolation unverified" {
			t.Fatalf("empty VLAN acquired a coverage finding: %+v", r)
		}
	}
}

// TestHostPatchAdvisories keeps each verification step visible for a single
// packaged OpenSSH release, including client advisories on an sshd listener.
func TestHostPatchAdvisories(t *testing.T) {
	host := unifi.Client{IP: "192.0.2.10", Name: "debian"}
	p := cve.Product{HostIP: host.IP, Label: "OpenSSH", Version: "10.0p2", VersionAmbiguous: true}
	groups := []cve.ProductSummary{
		{Product: p, Confidence: cve.ConfidenceVersionAmbiguous, TotalCVEs: 1},
		{Product: p, Confidence: cve.ConfidencePotential, NeedsContext: true, ClientOnly: true, TotalCVEs: 2,
			TopCVEs: []string{"CVE-2026-60002", "CVE-2026-35385"}},
		{Product: p, Confidence: cve.ConfidencePotential, NeedsContext: true, TotalCVEs: 1},
		{Product: p, Confidence: cve.ConfidencePotential, TotalCVEs: 1},
	}
	pm := BuildPresentationModel(&unifi.Snapshot{Clients: []unifi.Client{host}}, risk.Report{}, config.NetworkConfig{}, nil,
		[]ClientView{{Client: host}}, nil, append(groups, groups[1]), nil)
	ent := pm.Entities[hostEntityID(host)]
	if ent == nil || ent.PotCVECount != 5 || !reflect.DeepEqual(ent.PotentialCVEs, groups) {
		t.Fatalf("unexpected host advisories: %+v", ent)
	}
}

// TestLogicalLaneSpelling keeps configured names and selects one host spelling for extra lanes.
func TestLogicalLaneSpelling(t *testing.T) {
	snap := &unifi.Snapshot{Networks: []unifi.Network{{ID: "iot", Name: "IoT"}}}
	hosts := []ClientView{
		{Client: unifi.Client{IP: "192.0.2.1", NetworkName: "IOT"}},
		{Client: unifi.Client{IP: "192.0.2.2", NetworkName: "lab"}},
		{Client: unifi.Client{IP: "192.0.2.3", NetworkName: "Lab"}},
	}
	for range 2 {
		snap.Clients = []unifi.Client{hosts[0].Client, hosts[1].Client, hosts[2].Client}
		for _, topo := range []*topology.Model{nil, topology.Build(snap, nil, config.NetworkConfig{})} {
			lanes := BuildPresentationModel(snap, risk.Report{}, config.NetworkConfig{}, topo, hosts, nil, nil, nil).Logical
			if len(lanes) != 2 || lanes[0].Name != "IoT" || lanes[1].Name != "Lab" {
				t.Fatalf("expected IoT and Lab lanes in order, got %+v", lanes)
			}
		}
		hosts[1], hosts[2] = hosts[2], hosts[1]
	}
}

// TestBuildPresentationModelInvariants verifies PresentationModel verdict and
// layout invariants: exact-CVE hosts are Exposed, unscanned hosts are Unknown,
// BMCs stay pinned in their VLAN lane, and census counts match entity predicates.
func TestBuildPresentationModelInvariants(t *testing.T) {
	now := time.Now().UTC()
	snap := &unifi.Snapshot{
		Site: "default",
		Networks: []unifi.Network{
			{ID: "n1", Name: "Servers", VLAN: "2", Subnet: "192.0.2.1/24", Purpose: "corporate", ZoneName: "Internal"},
			{ID: "n2", Name: "IoT", VLAN: "30", Subnet: "198.51.100.1/24", Purpose: "guest", ZoneName: "Hotspot", IsolationEnabled: true},
		},
		Devices: []unifi.Device{
			{Name: "Gateway", MAC: "aa:00:00:00:00:01", IP: "192.0.2.1", Model: "UDM Pro", Type: "udm"},
			{Name: "Orphan Switch", MAC: "aa:00:00:00:00:02", IP: "192.0.2.2", Model: "USW-8", Type: "usw"},
		},
		Clients: []unifi.Client{
			// Fixture: 0 check findings + 3 exact CVEs must be Exposed, never OK.
			{MAC: "11:11:11:11:11:01", IP: "192.0.2.10", Name: "app-cve-host", NetworkName: "Servers", IsWired: true},
			// Unscanned host must be Unknown, never OK.
			{MAC: "11:11:11:11:11:02", IP: "192.0.2.11", Name: "unscanned-host", NetworkName: "Servers", IsWired: true},
			// BMC host must be placed in LogicalLane.BMCIDs (never collapsed into CleanHostIDs) with Weight=3.
			{MAC: "11:11:11:11:11:03", IP: "192.0.2.5", Name: "Server Management Console", NetworkName: "Servers", IsWired: true},
			// Freshly scanned clean host must be OK.
			{MAC: "11:11:11:11:11:04", IP: "192.0.2.12", Name: "clean-host", NetworkName: "Servers", IsWired: true},
		},
	}

	classes := []classify.Result{
		{Category: classify.CategoryServer, Role: "Server"},
		{Category: classify.CategoryPersonal, Role: "Laptop"},
		{Category: classify.CategoryBMC, Role: "Out-of-Band BMC / IPMI"},
		{Category: classify.CategoryServer, Role: "Server"},
	}

	clientViews := []ClientView{
		{Client: snap.Clients[0], Class: classes[0], MaxSeverity: "clean", LastScannedAt: &now, AssessmentComplete: true},
		{Client: snap.Clients[1], Class: classes[1], MaxSeverity: "clean", LastScannedAt: nil},
		{Client: snap.Clients[2], Class: classes[2], MaxSeverity: "clean", LastScannedAt: &now, AssessmentComplete: true},
		{Client: snap.Clients[3], Class: classes[3], MaxSeverity: "clean", LastScannedAt: &now, AssessmentComplete: true},
	}

	exactCVEs := []cve.ProductSummary{
		{
			Product: cve.Product{
				HostIP:   "192.0.2.10",
				HostName: "app-cve-host",
				Label:    "OpenSSH",
				Version:  "8.9p1",
			},
			Confidence:  cve.ConfidenceExact,
			TotalCVEs:   3,
			MaxSeverity: checks.SeverityHigh,
			MaxCVSS:     8.1,
			TopCVEs:     []string{"CVE-2024-6387", "CVE-2023-38408", "CVE-2023-48795"},
		},
	}

	report := risk.Evaluate(snap, nil, config.NetworkConfig{})
	topo := topology.Build(snap, classes, config.NetworkConfig{})
	pm := BuildPresentationModel(snap, report, config.NetworkConfig{}, topo, clientViews, exactCVEs, nil, nil)

	// 1. Exact-CVE-only host MUST be Exposed (never OK/Clean), with 3 exact CVEs.
	cveEnt := pm.Entities["host:11:11:11:11:11:01"]
	if cveEnt == nil || cveEnt.State != VerdictExposed || cveEnt.ExactCVECount != 3 || cveEnt.MaxSeverity != "high" {
		t.Fatalf("expected exact-CVE host to be Exposed/high/3 CVEs, got %+v", cveEnt)
	}

	// 2. Unscanned host MUST be Unknown.
	unscanned := pm.Entities["host:11:11:11:11:11:02"]
	if unscanned == nil || unscanned.State != VerdictUnknown {
		t.Fatalf("expected unscanned host to be Unknown, got %+v", unscanned)
	}

	// 3. BMC MUST be marked IsBMC, Weight >= 3, Exposed (UB-UNIFI-BMC-SHARED-VLAN), and placed in Servers BMCIDs.
	bmc := pm.Entities["host:11:11:11:11:11:03"]
	if bmc == nil || !bmc.IsBMC || bmc.Weight < 3 || bmc.State != VerdictExposed {
		t.Fatalf("expected BMC to be IsBMC=true Weight>=3 Exposed, got %+v", bmc)
	}
	foundBMCInLane := false
	for _, lane := range pm.Logical {
		if lane.Name == "Servers" && len(lane.BMCIDs) == 1 && lane.BMCIDs[0] == bmc.ID {
			foundBMCInLane = true
		}
	}
	if !foundBMCInLane {
		t.Fatalf("expected BMC in Servers lane BMCIDs, got %+v", pm.Logical)
	}

	// 4. Clean assessed host MUST be OK.
	clean := pm.Entities["host:11:11:11:11:11:04"]
	if clean == nil || clean.State != VerdictOK {
		t.Fatalf("expected freshly scanned clean host to be OK, got %+v", clean)
	}

	// 5. Switch missing uplink MUST be marked UplinkUnknown rather than Root Gateway.
	foundUnknown := false
	for _, row := range pm.Physical {
		if row.Name == "Orphan Switch" && row.UplinkUnknown {
			foundUnknown = true
		}
	}
	if !foundUnknown {
		t.Fatalf("expected Orphan Switch to have UplinkUnknown=true, got %+v", pm.Physical)
	}

	// 6. Census counts MUST match entity predicates.
	if pm.Census.BMCCount != 1 || pm.Census.ExactCVEHosts != 1 || pm.Census.UnassessedCount != 1 {
		t.Fatalf("unexpected census counts: %+v", pm.Census)
	}
}

// TestUplinkQueueSentence names the peer once for controller and user-provided port labels.
func TestUplinkQueueSentence(t *testing.T) {
	port := &Entity{
		ID: "port:switch/6", Kind: "port", Label: "Switch #6", PortZone: "external_uplink", TaggedPolicy: "all",
		State: VerdictExposed, Reasons: []Reason{{State: VerdictExposed, Ref: "UB-UNIFI-PORT-EXT-UPLINK"}},
	}
	pm := &PresentationModel{Entities: map[string]*Entity{port.ID: port}}
	for _, subtitle := range []string{"Feeds external Shed switch", "Feeds Shed switch", "Shed switch"} {
		port.Subtitle = subtitle
		if queue := buildFixNextQueue(pm); len(queue) != 1 || queue[0].Sentence != "Switch #6 carries all VLANs to external Shed switch" {
			t.Errorf("queue for %q: %+v", subtitle, queue)
		}
	}
}

// TestUntrustedFeederQueue keeps the live alert first on both unrestricted and isolated feeders.
func TestUntrustedFeederQueue(t *testing.T) {
	const sw = "00:00:5e:00:53:01"
	const mismatch = "UB-UNIFI-PORT-UNTRUSTED-DEVICE"
	cfg := config.NetworkConfig{PhysicalPorts: []config.PhysicalPortRule{{Device: sw, Port: 6, Zone: "external_uplink"}}}
	for _, policy := range []string{"all", "block_all"} {
		t.Run(policy, func(t *testing.T) {
			p := unifi.SwitchPort{PortIdx: 6, Enabled: true, Up: true, NativeNetworkName: "Cameras", TaggedVLANMgmt: policy,
				TrustedPortMAC: "00:00:5e:00:53:ab", TrustedPortStatus: "untrusted"}
			snap := &unifi.Snapshot{Devices: []unifi.Device{{Type: "usw", MAC: sw, Name: "Switch", Ports: []unifi.SwitchPort{p}}}}
			ports, findings, _ := risk.AnalyzeSwitchPorts(snap, cfg, nil, map[string]struct{}{"cameras": {}})
			pm := BuildPresentationModel(snap, risk.Report{SwitchPorts: ports, Findings: findings}, cfg, nil, nil, nil, nil, nil)
			ent := pm.Entities[portEntityID(sw, 6)]
			if ent == nil || len(ent.Reasons) == 0 || ent.Reasons[0].Ref != mismatch {
				t.Fatalf("expected untrusted device first in inspector: %+v", ent)
			}
			if policy == "all" && (len(ent.Reasons) != 2 || ent.Reasons[1].Ref != "UB-UNIFI-PORT-EXT-UPLINK") {
				t.Errorf("expected feeder configuration finding second: %+v", ent.Reasons)
			}
			if policy == "block_all" && len(ent.Reasons) != 1 {
				t.Errorf("unexpected findings on isolated feeder: %+v", ent.Reasons)
			}
			if len(pm.Queue) != 1 || pm.Queue[0].ReasonRef != mismatch || pm.Queue[0].Sentence != ent.Label+": "+ent.Reasons[0].Title {
				t.Errorf("unexpected feeder queue: %+v", pm.Queue)
			}
		})
	}
}
