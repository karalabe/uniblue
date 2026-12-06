// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package blast

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	builtinchecks "github.com/karalabe/uniblue/checks"
	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/classify"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/cve"
	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/unifi"
)

func network(id string) unifi.Network { return unifi.Network{ID: id, Name: id, ZoneName: id} }
func client(id, ip, net string) unifi.Client {
	return unifi.Client{ID: id, Name: id, IP: ip, NetworkID: net, NetworkName: net}
}
func allow(src, dst string) unifi.FirewallPolicy {
	return unifi.FirewallPolicy{ID: src + "-" + dst, Name: "Allow " + src + " to " + dst, Enabled: true, Protocol: "all", Action: "ALLOW", IPVersion: "both", Source: unifi.PolicyEndpoint{ZoneName: src, AnyTarget: true, AnyPort: true}, Destination: unifi.PolicyEndpoint{ZoneName: dst, AnyTarget: true, AnyPort: true}}
}
func observed(in *Input, cl unifi.Client, port int, effect checks.GrantEffect) {
	id := string(effect) + "-" + cl.ID
	in.Checks = append(in.Checks, &checks.Check{ID: id, Grants: []checks.GrantSpec{{Effect: effect, Basis: checks.BasisImplied}}})
	in.Findings = append(in.Findings, checks.Finding{CheckID: id, Client: cl, Port: port, Transport: "tcp", ObservedIPs: []string{cl.IP}})
}

func exposure(t *testing.T, r Report, e Entry, asset, effect string) Exposure {
	t.Helper()
	for _, x := range r.Exposures {
		if x.Entry == e && x.Asset == asset && x.Consequence == effect {
			return x
		}
	}
	t.Fatalf("missing %s/%s/%s in %+v", e, asset, effect, r.Exposures)
	return Exposure{}
}
func action(t *testing.T, r Report, id string) Action {
	t.Helper()
	for _, a := range r.Actions {
		if a.ID == id {
			return a
		}
	}
	t.Fatalf("missing %s in %+v", id, r.Actions)
	return Action{}
}

// TestPublishedPivotAndPlatformControl follows a public backend through its controller to an offline server and VM.
func TestPublishedPivotAndPlatformControl(t *testing.T) {
	proxy := client("automation", "192.0.2.10", "apps")
	bmc := client("bmc", "198.51.100.7", "management")
	auth := false
	s := &unifi.Snapshot{Clients: []unifi.Client{proxy, bmc}, Networks: []unifi.Network{network("apps"), network("management")},
		FirewallPolicies: []unifi.FirewallPolicy{allow("apps", "management")},
		ProxyRoutes:      []unifi.ProxyRoute{{Hostname: "automation.example", BackendIP: proxy.IP, BackendPort: 1880, PublicExposed: true, FrontendAuth: &auth}}}
	in := Input{Snapshot: s, Assets: map[string]classify.AssetProfile{"automation": {Tier: classify.TierHigh}, "bmc": {Tier: classify.TierCrown, Manages: []string{"server"}}, "server": {Tier: classify.TierCrown, Hosts: []string{"guest-vm"}}, "guest-vm": {Tier: classify.TierHigh}},
		Profiles: []probe.HostProfile{{Client: bmc, OpenPorts: []int{623}, Children: []probe.ChildDevice{{ID: "console", Name: "Remote console"}}}}}
	observed(&in, proxy, 1880, checks.GrantPivot)
	observed(&in, bmc, 443, checks.GrantControl)
	r := Evaluate(in)
	for _, h := range []string{"bmc", "server", "guest-vm", "child:bmc:console"} {
		x := exposure(t, r, Internet, h, "control")
		if x.State != "exposed" || (h != "child:bmc:console" && x.Priority != P1) {
			t.Fatal(x)
		}
	}
	// Protecting the frontend leaves the listener published but qualifies downstream access.
	auth = true
	if x := exposure(t, Evaluate(in), Internet, "server", "control"); x.Difficulty != DifficultyModerate || x.Lane != LaneVerify {
		t.Fatal(x)
	}
	in.Assets["bmc"] = classify.AssetProfile{Tier: classify.TierCrown}
	if x := exposure(t, Evaluate(in), Internet, "managed:bmc", "control"); !strings.Contains(x.Name, "Unidentified server") {
		t.Fatal(x)
	}
}

// TestAssumedBreachBoundaryAndApprovedPath checks that moving through a second interface retains the original audience.
func TestAssumedBreachBoundaryAndApprovedPath(t *testing.T) {
	sensor := client("sensor", "192.0.2.5", "iot")
	bridge := client("bridge", "198.51.100.5", "devices")
	second := bridge
	second.IP = "203.0.113.5"
	second.NetworkName = "inside"
	second.NetworkID = "inside"
	nas := client("files", "192.0.2.100", "storage")
	s := &unifi.Snapshot{Networks: []unifi.Network{network("iot"), network("devices"), network("inside"), network("storage")}, Clients: []unifi.Client{sensor, bridge, second, nas},
		FirewallPolicies: []unifi.FirewallPolicy{allow("iot", "devices"), allow("inside", "storage")}}
	in := Input{Snapshot: s, Assets: map[string]classify.AssetProfile{"files": {Tier: classify.TierCrown}}, NetCfg: config.NetworkConfig{IsolationPolicy: config.IsolationIntent{IoTVLANs: []string{"iot"}, ApprovedPaths: []config.ApprovedPath{{Name: "Bridge updates", SourceZone: "iot", DestIP: bridge.IP, Port: 80, Transport: "tcp"}}}}}
	observed(&in, bridge, 80, checks.GrantPivot)
	observed(&in, nas, 443, checks.GrantRead)
	r := Evaluate(in)
	x := exposure(t, r, AssumeBreach, "files", "read")
	if x.State != "exposed" || x.Lane != LaneReduceExposure {
		t.Fatal(x)
	}
	a := action(t, r, "act:vlan-egress:iot->devices")
	if a.Lane != LaneReduceExposure || !slices.Contains(a.BreaksApproved, "Bridge updates") {
		t.Fatal(a)
	}
	// Independent network positions must not be joined by device name.
	s.Clients[2].ID = "different-bridge"
	r = Evaluate(in)
	for _, x := range r.Exposures {
		if x.Entry == AssumeBreach && x.Asset == "files" && x.Consequence == "read" && x.State == "exposed" {
			t.Fatal(x)
		}
	}
}

// TestOutdoorPortMembershipAndRecorder separates native camera access from the removable trunk tags.
func TestOutdoorPortMembershipAndRecorder(t *testing.T) {
	nvr := client("Protect", "198.51.100.8", "recorders")
	s := &unifi.Snapshot{Clients: []unifi.Client{nvr}, Networks: []unifi.Network{network("cameras"), network("recorders"), network("office"), network("guests")},
		FirewallPolicies: []unifi.FirewallPolicy{allow("cameras", "recorders")},
		Devices:          []unifi.Device{{MAC: "02:00:00:00:00:10", Name: "Garden", Ports: []unifi.SwitchPort{{PortIdx: 3, Enabled: true, TaggedNetworkIDs: []string{"office"}}}}}}
	in := Input{Snapshot: s, SwitchPorts: []risk.SwitchDeviceView{{MAC: s.Devices[0].MAC, Name: "Garden", Ports: []risk.SwitchPortView{{PortIdx: 3, Zone: "external_uplink", Enabled: true, NativeVLAN: "cameras", TaggedPolicy: "custom", PortSecurity: true}}}}}
	r := Evaluate(in)
	x := exposure(t, r, Physical, "Protect", "network access")
	if x.State != "no-known-path" || x.Lane != LaneReduceExposure {
		t.Fatal(x)
	}
	a := action(t, r, "act:port-ext:"+s.Devices[0].MAC+":3")
	if a.Title != "Secure outdoor port 3 on Garden" || !strings.Contains(a.Reason, "MAC pinning") {
		t.Fatal(a)
	}
	if a := action(t, r, "act:port-tags:"+s.Devices[0].MAC+":3"); a.HighestTierReduced != "" {
		t.Fatal("removing tags received credit for the native camera path", a)
	}
	const bound = "00:00:5e:00:53:ab"
	in.SwitchPorts[0].Ports[0].TrustedPortMAC = bound
	r = Evaluate(in)
	if a := action(t, r, "act:port-ext:"+s.Devices[0].MAC+":3"); !strings.Contains(a.Reason, "UniFi Device Lock restricts casual swaps to "+bound) || strings.Contains(a.Reason, "MAC pinning") {
		t.Errorf("unexpected device-lock explanation: %s", a.Reason)
	}
	if got := exposure(t, r, Physical, "Protect", "network access"); got.State != x.State {
		t.Errorf("device lock changed the outdoor cable's network exposure: %+v", got)
	}
	// Only the recorded custom member may contribute traffic.
	s.FirewallPolicies = []unifi.FirewallPolicy{allow("guests", "recorders")}
	if x := exposure(t, Evaluate(in), Physical, "Protect", "network access"); x.State != "contained" {
		t.Fatal(x)
	}
	s.Devices[0].Ports[0].NativeNetworkID = "retired-camera-vlan"
	r = Evaluate(in)
	if x := exposure(t, r, Physical, "Protect", "network access"); x.State != "unknown" {
		t.Fatalf("unresolved native VLAN: %+v", x)
	}
	action(t, r, "act:verify:port-profile:"+s.Devices[0].MAC+":3")
}

// TestParallelFamiliesAndStableQueue checks that independent publications retain one service exposure.
func TestParallelFamiliesAndStableQueue(t *testing.T) {
	cl := client("web", "192.0.2.2", "web")
	cl.IPv6 = []string{"2001:db8::2"}
	s := &unifi.Snapshot{Clients: []unifi.Client{cl}, Networks: []unifi.Network{network("web")}, Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true},
		PortForwards: []unifi.PortForward{{ID: "v4", Enabled: true, Proto: "tcp", FwdIP: cl.IP, FwdPort: "8443", IPVersion: "ipv4"}, {ID: "v6", Enabled: true, Proto: "tcp", FwdIP: cl.IPv6[0], FwdPort: "8443", IPVersion: "ipv6"}}}
	in := Input{Snapshot: s}
	before, _ := json.Marshal(s)
	r := Evaluate(in)
	after, _ := json.Marshal(s)
	if string(before) != string(after) {
		t.Fatal("evaluation changed snapshot")
	}
	both := action(t, r, "act:wan-service:web:tcp/8443")
	if both.PairsByTier != [5]int{0, 1, 0, 0, 0} || both.HighestTierReduced != P2 {
		t.Fatal(both)
	}
	for _, id := range []string{"v4", "v6"} {
		if a := action(t, r, "act:wan-pf:"+id); a.HighestTierReduced != "" {
			t.Fatal(a)
		}
	}
	slices.Reverse(s.PortForwards)
	if other := Evaluate(in); !reflect.DeepEqual(r, other) {
		t.Fatal("queue changed when forwards were reordered")
	}
	// With distinct bindings, a finding on IPv4 cannot describe its IPv6 sibling.
	in.Snapshot.PortForwards = in.Snapshot.PortForwards[:1]
	in.Assets = map[string]classify.AssetProfile{"web": {Tier: classify.TierCrown}}
	observed(&in, cl, 8443, checks.GrantControl)
	for _, x := range Evaluate(in).Exposures {
		if x.Entry == Internet && x.Consequence == "control" {
			t.Fatal(x)
		}
	}
}

// TestMissingEnforcementAndVersionEvidence keeps absent policy and ambiguous patches in the verification lane.
func TestMissingEnforcementAndVersionEvidence(t *testing.T) {
	cl := client("storage", "198.51.100.1", "storage")
	iot := client("plug", "192.0.2.2", "iot")
	s := &unifi.Snapshot{Networks: []unifi.Network{network("iot"), network("storage")}, Clients: []unifi.Client{iot, cl}, Visibility: &unifi.SiteVisibility{NATRulesAvailable: true, PortForwardsAvailable: true}}
	in := Input{Snapshot: s, NetCfg: config.NetworkConfig{IsolationPolicy: config.IsolationIntent{IoTVLANs: []string{"iot"}}}}
	observed(&in, cl, 5900, checks.GrantControl)
	in.Findings = append(in.Findings, checks.Finding{Client: cl, CheckID: "NERVA-SSH-WEAK-KEX", Port: 22, BaseSeverity: checks.SeverityMedium})
	for _, kind := range []string{"firewall", "switch", "router"} {
		switch kind {
		case "switch":
			s.Networks[0].RouterDeviceMAC = "02:00:00:00:00:10"
			s.Networks[1].RouterDeviceMAC = s.Networks[0].RouterDeviceMAC
			s.Visibility.GatewayPoliciesAvailable = true
		case "router":
			s.Networks[0].RouterUnresolved = true
		}
		r := Evaluate(in)
		if x := exposure(t, r, AssumeBreach, "storage", "network access"); x.State != "unknown" || x.Lane != LaneVerify {
			t.Fatal(kind, x)
		}
		if !slices.ContainsFunc(r.Simulation.Edges, func(e SimEdge) bool {
			return e.From == iot.ID && e.To == cl.ID && e.Tier == "unknown" && len(e.CutIDs) == 0
		}) {
			t.Fatalf("%s telemetry gap missing from the map: %+v", kind, r.Simulation.Edges)
		}
		if !slices.ContainsFunc(r.Simulation.Edges, func(e SimEdge) bool {
			return e.From == iot.ID && e.To == cl.ID && e.Tier == "unknown-takeover" && slices.Contains(e.CutIDs, "act:check:control-storage:storage:5900")
		}) {
			t.Fatal("missing unknown takeover", kind)
		}
		if !slices.ContainsFunc(r.Simulation.Edges, func(e SimEdge) bool {
			return e.From == iot.ID && e.To == cl.ID && e.Tier == "unknown-likely" && slices.Contains(e.CutIDs, "act:check:NERVA-SSH-WEAK-KEX:storage:tcp/22")
		}) {
			t.Fatal("missing unverified weak SSH path", kind)
		}
		if !slices.ContainsFunc(r.Actions, func(a Action) bool { return a.Lane == LaneVerify && strings.Contains(a.ID, kind) }) {
			t.Fatal(kind, r.Actions)
		}
	}
	s.PortForwards = []unifi.PortForward{{ID: "public", Enabled: true, FwdIP: cl.IP, FwdPort: "443", Proto: "tcp"}}
	m := cve.Match{Record: cve.Record{ID: "CVE-example", AttackVector: "N", KEV: true}, Product: cve.Product{HostIP: cl.IP, Ports: []cve.EndpointPort{{Port: 443, Transport: "tcp"}}}, Confidence: cve.ConfidenceVersionAmbiguous}
	in.CVEMatches = []cve.Match{m}
	r := Evaluate(in)
	if x := exposure(t, r, Internet, "storage", m.Record.ID); x.Lane != LaneVerify || x.Difficulty != DifficultyModerate {
		t.Fatal(x)
	}
	in.CVEMatches[0].Confidence = cve.ConfidenceExact
	if x := exposure(t, Evaluate(in), Internet, "storage", m.Record.ID); x.Difficulty != DifficultyTrivial || x.Lane != LaneFixNow {
		t.Fatal(x)
	}
}

// TestUnmodeledGatewayVerify identifies the active LAN policy engine in the verification action.
func TestUnmodeledGatewayVerify(t *testing.T) {
	sensor, storage := client("sensor", "192.0.2.5", "iot"), client("files", "198.51.100.5", "storage")
	for _, v := range []unifi.SiteVisibility{{ActiveTrafficAllowRules: 1}, {ActiveObjectPolicies: 1}} {
		v.GatewayPoliciesAvailable, v.PortForwardsAvailable, v.NATRulesAvailable = true, true, true
		s := &unifi.Snapshot{Networks: []unifi.Network{network("iot"), network("storage")}, Clients: []unifi.Client{sensor, storage}, Visibility: &v}
		in := Input{Snapshot: s, NetCfg: config.NetworkConfig{IsolationPolicy: config.IsolationIntent{IoTVLANs: []string{"iot"}}}}
		observed(&in, storage, 443, checks.GrantRead)
		r := Evaluate(in)
		x := exposure(t, r, AssumeBreach, "files", "network access")
		a := action(t, r, "act:verify:other-gateway-policies:site")
		if x.State != "unknown" || x.Lane != LaneVerify || !strings.Contains(a.Title, "Traffic Rules") ||
			!strings.Contains(a.Reason, "cannot rule out a permit") || strings.Contains(a.Reason, "data is missing") {
			t.Fatal(x, a)
		}
	}
}

// TestCloudPolicyAndObservation distinguishes hosts on the same VLAN with different rules or vendor traffic.
func TestCloudPolicyAndObservation(t *testing.T) {
	a := client("local", "192.0.2.1", "iot")
	b := client("possible", "192.0.2.2", "iot")
	c := client("observed", "192.0.2.3", "iot")
	block := allow("iot", "External")
	block.Action = "BLOCK"
	block.Source.AnyTarget = false
	block.Source.IPs = []string{a.IP}
	block.Index = 1
	open := allow("iot", "External")
	open.Index = 2
	s := &unifi.Snapshot{Networks: []unifi.Network{network("iot")}, Clients: []unifi.Client{a, b, c}, FirewallPolicies: []unifi.FirewallPolicy{block, open}}
	in := Input{Snapshot: s, NetCfg: config.NetworkConfig{IsolationPolicy: config.IsolationIntent{IoTVLANs: []string{"iot"}}}, Profiles: []probe.HostProfile{{Client: b, OutboundDependencies: []probe.OutboundDependency{{Category: "firmware-updates", Source: "device-config"}}}, {Client: c, OutboundDependencies: []probe.OutboundDependency{{Category: "vendor-control", Source: "zeek"}}}}}
	r := Evaluate(in)
	got := map[string]string{}
	for _, e := range r.Cloud {
		got[e.Asset] = e.State
	}
	if !reflect.DeepEqual(got, map[string]string{"local": localOnly, "possible": cloudCapable, "observed": cloudConnected}) {
		t.Fatal(got)
	}
	a.IPv6 = []string{"2001:db8::1"}
	s.Clients[0] = a
	if e := Evaluate(in).Cloud[0]; e.Asset != "local" || e.State != cloudCapable {
		t.Fatal("IPv6 exception lost", e)
	}
}

// TestSimulationEgressCuts checks which VLAN controls can close a multi-homed client's egress.
func TestSimulationEgressCuts(t *testing.T) {
	in := Input{Snapshot: &unifi.Snapshot{
		Networks:         []unifi.Network{network("iot"), network("sensors")},
		Clients:          []unifi.Client{client("bridge", "192.0.2.1", "iot"), client("bridge", "198.51.100.1", "sensors")},
		FirewallPolicies: []unifi.FirewallPolicy{allow("iot", "External")},
	}, NetCfg: config.NetworkConfig{IsolationPolicy: config.IsolationIntent{IoTVLANs: []string{"iot", "sensors"}}}}
	check := func(want ...string) {
		t.Helper()
		if got := Evaluate(in).Simulation.Nodes[0].EgressCutIDs; !slices.Equal(got, want) {
			t.Fatalf("got egress cuts %v, want %v", got, want)
		}
	}
	check() // The missing sensors policy leaves this attachment's egress unknown.
	in.Snapshot.FirewallPolicies = append(in.Snapshot.FirewallPolicies, allow("sensors", "External"))
	check("act:vlan-egress:iot->internet", "act:vlan-egress:sensors->internet")
	in.Snapshot.FirewallPolicies[1].Action = "BLOCK"
	check("act:vlan-egress:iot->internet")
}

// TestCloudEgressVelocityTieBreak keeps equally effective outbound controls in their usual order.
func TestCloudEgressVelocityTieBreak(t *testing.T) {
	a, b := client("alpha", "192.0.2.1", "a"), client("beta", "198.51.100.1", "b")
	vendor := []probe.OutboundDependency{{Category: "vendor-control", Source: "zeek"}}
	in := Input{Snapshot: &unifi.Snapshot{
		Networks: []unifi.Network{network("a"), network("b")}, Clients: []unifi.Client{a, b},
		FirewallPolicies: []unifi.FirewallPolicy{allow("a", "External"), allow("b", "External")},
	}, NetCfg: config.NetworkConfig{IsolationPolicy: config.IsolationIntent{IoTVLANs: []string{"a", "b"}}}, Profiles: []probe.HostProfile{{Client: a, OutboundDependencies: vendor}, {Client: b, OutboundDependencies: vendor}},
		TargetSignals: []TargetSignal{{Asset: b.IP, Velocity: cve.TargetVelocity{Class: cve.VelocityHighProfile}}}}
	var ranked []Action
	for _, a := range Evaluate(in).Actions {
		if strings.HasSuffix(a.ID, "->internet") {
			ranked = append(ranked, a)
		}
	}
	if len(ranked) != 2 || ranked[0].ID != "act:vlan-egress:a->internet" || !ranked[1].HighProfile || ranked[0].HighestTierReduced != ranked[1].HighestTierReduced {
		t.Fatalf("unexpected egress ranking: %+v", ranked)
	}
}

// TestPriorityTableAndImpactCap checks every table axis and the per-tier cap on distinct improvements.
func TestPriorityTableAndImpactCap(t *testing.T) {
	values := []classify.AssetTier{classify.TierCrown, classify.TierHigh, classify.TierMedium, classify.TierLow, classify.TierDisposable}
	audiences := []EntryAudience{AudienceInternetAny, AudienceInternetRestricted, AudiencePhysical, AudienceGuestOrUntrusted, AudienceAssumeBreach, AudienceTrustedLAN}
	for i, a := range audiences {
		for j, d := range difficulties {
			for k, v := range values {
				p := PriorityFor(a, d, v)
				if p < P1 || p > P5 || i > 0 && p < PriorityFor(audiences[i-1], d, v) || j > 0 && p < PriorityFor(a, difficulties[j-1], v) || k > 0 && p < PriorityFor(a, d, values[k-1]) {
					t.Fatalf("%s %s %s -> %s", a, d, v, p)
				}
			}
		}
	}
	highest, counts := impact([]Priority{P1, P4, P4, P4, P4, P4}, []Priority{P2, "", "", "", "", ""}, "")
	if highest != P1 || counts != [5]int{1, 0, 0, 3, 0} {
		t.Fatal(highest, counts)
	}
}

// TestWirelessAndExternalScopes keeps the audience distinct from an IP family
// or a device label, including when no active service probe was run.
func TestWirelessAndExternalScopes(t *testing.T) {
	cl := client("recorder", "192.0.2.8", "storage")
	rule := allow("External", "storage")
	rule.Source.AnyTarget = false
	rule.Source.IPs = []string{"198.51.100.0/24"}
	rule.Destination.AnyPort = false
	rule.Destination.Ports = []int{443, 8443}
	s := &unifi.Snapshot{Networks: []unifi.Network{network("visitors"), network("storage")}, Clients: []unifi.Client{cl},
		FirewallPolicies: []unifi.FirewallPolicy{rule, allow("visitors", "storage")}, WLANs: []unifi.WLANConfig{{Name: "Lobby", NetworkID: "visitors", Security: "open", Enabled: true}},
		DynamicMappings: []unifi.DynamicPortMapping{{Protocol: "pcp", Transport: "udp", ExtPort: 5300, InternalIP: cl.IP, IntPort: 53}}}
	in := Input{Snapshot: s, Assets: map[string]classify.AssetProfile{cl.ID: {Tier: classify.TierCrown}}}
	r := Evaluate(in)
	for _, port := range []string{"443", "8443"} {
		if x := exposure(t, r, InternetSource, cl.ID, "public access to tcp/"+port); x.Priority != P1 {
			t.Fatal(x)
		}
	}
	if x := exposure(t, r, Internet, cl.ID, "public access to udp/53"); x.Priority != P1 {
		t.Fatal(x)
	}
	if x := exposure(t, r, WiFi, cl.ID, "network access"); x.State != "no-known-path" {
		t.Fatal(x)
	}
	s.Clients[0].Name = "Another label"
	s.WLANs[0].Name = "Another SSID"
	other := Evaluate(in)
	if len(other.Exposures) != len(r.Exposures) {
		t.Fatal("relabeling changed exposure count")
	}
	for i, x := range other.Exposures {
		before := r.Exposures[i]
		x.Name = before.Name
		if x != before {
			t.Fatal("relabeling changed an assessment", before, x)
		}
	}
	for i, a := range other.Actions {
		if a.ID != r.Actions[i].ID || a.PairsByTier != r.Actions[i].PairsByTier {
			t.Fatal("relabeling changed priority", a)
		}
	}
}

// TestGreedyComplementaryCuts verifies that neither unbundled parallel cut
// claims arbitrary credit on its own, while a bundle covering both earns credit.
func TestGreedyComplementaryCuts(t *testing.T) {
	g := graph{ids: map[fact]int{}, actionIDs: map[string]int{}, assets: map[string]asset{"device": {name: "device", profile: classify.AssetProfile{Tier: classify.TierCrown}}}, actions: []candidate{{}}}
	for i, s := range starts {
		g.roots[i] = g.node(root(s.entry))
	}
	for _, id := range []string{"b", "a"} {
		cut := g.action(id, id, "", LaneFixNow, 1)
		g.link(root(Internet), fact{consequence, "device", "control"}, trivial, cut, 0)
	}
	got := g.rank(g.solve(nil))
	if len(got) != 2 || got[0].HighestTierReduced != "" || got[1].HighestTierReduced != "" {
		t.Fatalf("parallel cuts must not claim fake standalone credit: %+v", got)
	}
	bundle := g.action("both", "both", "", LaneFixNow, 2)
	for i := range g.edges[g.roots[0]] {
		g.edges[g.roots[0]][i].bundle = bundle
	}
	got = g.rank(g.solve(nil))
	if got[0].ID != "both" || got[0].HighestTierReduced != P1 || got[0].PairsByTier[0] != 1 {
		t.Fatalf("bundle covering both routes should win with P1: %+v", got)
	}
}

// TestRankUnknownWANPatch checks that removing the last path to a CVE earns its full
// priority even after a forward cut leaves only an unverified proxy route.
func TestRankUnknownWANPatch(t *testing.T) {
	g := graph{ids: map[fact]int{}, actionIDs: map[string]int{}, actions: []candidate{{}},
		assets: map[string]asset{"web": {profile: classify.AssetProfile{Tier: classify.TierCrown}}}}
	for r, s := range starts {
		g.roots[r] = g.node(root(s.entry))
	}
	forward := g.action("act:wan-pf:web", "", "", LaneFixNow, 1)
	proxy := g.action("act:proxy-route:proxy:web.example", "", "", LaneReduceExposure, 1)
	patch := g.action("act:patch:CVE-2026-1000:web", "", "", LaneFixNow, 1)
	socket := fact{endpoint, "web", "192.0.2.2/tcp/443"}
	cve := fact{consequence, "web", "CVE-2026-1000"}
	g.link(root(Internet), socket, trivial, forward, 0)
	g.link(root(Internet), socket, unknown, proxy, 0)
	g.link(socket, cve, low, patch, 0)
	policy := g.action("policy-only", "", "", LaneReduceExposure, 1)
	g.link(root(AssumeBreach), cve, trivial, policy, 0).policyOnly = true
	for _, service := range []string{"tcp/80", "tcp/8443"} {
		g.link(root(Internet), fact{consequence, "web", "public access to " + service}, trivial, forward, 0)
	}
	got := g.rank(g.solve(nil))
	if len(got) != 2 || got[0].ID != "act:wan-pf:web" || got[0].PairsByTier != [5]int{2} ||
		got[1].ID != "act:patch:CVE-2026-1000:web" || got[1].HighestTierReduced != P1 || got[1].PairsByTier != [5]int{1} {
		t.Fatalf("WAN remedies in marginal credit order: %+v", got)
	}
	// With the patch unavailable, only the unverified proxy route can earn the second cut
	g.edges[g.ids[socket]][0].cut = 0
	port := g.action("act:port-ext:switch:1", "", "", LaneReduceExposure, 1)
	g.link(root(Physical), fact{permission, "switch", "network access"}, unknown, port, 0)
	got = g.rank(g.solve(nil))
	if len(got) != 2 || got[0].ID != "act:wan-pf:web" || got[1].ID != "act:proxy-route:proxy:web.example" ||
		got[1].HighestTierReduced != P1 || got[1].PairsByTier != [5]int{1} {
		t.Fatalf("unknown-only proxy and port cuts: %+v", got)
	}
}

// TestRankAgainstFullSolves checks that bounded ranking picks the same action with the
// same credit in every round as scoring each remaining cut against all roots. The sites
// vary how host remedies overlap the shared boundary cuts.
func TestRankAgainstFullSolves(t *testing.T) {
	for seed := range 5 {
		g := graph{ids: map[fact]int{}, assets: map[string]asset{}, actionIDs: map[string]int{}, actions: []candidate{{}}}
		for r, s := range starts {
			g.roots[r] = g.node(root(s.entry))
		}
		for i := range 9 {
			host := fmt.Sprintf("host%d", i)
			g.assets[host] = asset{profile: classify.AssetProfile{Tier: []classify.AssetTier{classify.TierLow, classify.TierCrown, classify.TierHigh}[(i+seed)%3]}}
			service := g.action(host, host, "", LaneFixNow, i%2)
			boundary := g.action(fmt.Sprintf("boundary%d", (i+seed)%3), "", "", LaneReduceExposure, 2)
			target := fact{consequence, host, "control"}
			g.link(root(WiFi), target, low, service, boundary)
			if (i+seed)%3 != 0 {
				g.link(root(Internet), target, trivial, service, 0)
			} else {
				g.link(root(TrustedLAN), target, unknown, 0, 0)
			}
		}
		// Either cut removes the high-profile signal without cutting the ordinary WAN path
		target := fact{consequence, "web", "control"}
		source := fact{endpoint, "web", "https"}
		g.link(root(Internet), target, moderate, 0, 0)
		g.link(root(Internet), source, moderate, g.action("route", "", "", LaneReduceExposure, seed%2), 0)
		listener := g.action("listener", "", "", LaneReduceExposure, 1-seed%2)
		g.link(source, target, trivial, 0, 0).tagCut = listener
		g.highProfileSources = make(map[int][]highProfileEdge)
		g.markHighProfile(source, source)
		g.link(root(Internet), source, unknown, listener, 0)
		// The high-profile Wi-Fi fix wins a tie despite its later ID
		g.highProfileHost = map[string]bool{"tagged": true}
		for _, host := range []string{"plain", "tagged"} {
			a := g.action(host, "", "", LaneReduceExposure, 0)
			g.link(root(WiFi), fact{consequence, host, "control"}, trivial, 0, 0).tagCut = a
		}
		// Two WAN fixes remove the confirmed and unknown Wi-Fi routes in order.
		// The physical cut then earns credit without touching any Wi-Fi edge.
		shared := fact{consequence, "shared", "control"}
		for i, level := range []uint8{trivial, unknown} {
			id := fmt.Sprintf("wan%d", i)
			a := g.action(id, "", "", LaneFixNow, i)
			g.actions[a].priorityCap = P4
			g.link(root(Internet), fact{consequence, id, "control"}, trivial, a, 0)
			g.link(root(WiFi), shared, level, a, 0)
		}
		port := g.action("secure-port", "", "", LaneReduceExposure, 0)
		g.link(root(Physical), shared, trivial, port, 0)
		// Each root can retain a confirmed priority through an unknown path after a cut
		ingress := g.action("ingress", "", "", LaneFixNow, 1)
		for i, s := range starts {
			host := fmt.Sprintf("server%d", i)
			socket := fact{endpoint, host, "https"}
			g.link(root(s.entry), socket, trivial, ingress, 0)
			g.link(root(s.entry), socket, unknown, 0, g.actionIDs[fmt.Sprintf("boundary%d", (i+seed)%3)])
			patch := g.action("patch:"+host, "", "", LaneFixNow, 1)
			g.link(socket, fact{consequence, host, "CVE-2026-1000"}, low, patch, 0)
			g.link(root(s.entry), fact{consequence, host, "public access to tcp/80"}, trivial, ingress, 0)
		}
		got := checkRankAgainstFullSolves(t, &g, seed)
		if a := action(t, Report{Actions: got}, "secure-port"); a.PairsByTier != [5]int{0, 0, 1} {
			t.Fatalf("physical cut after both Wi-Fi routes close: %+v", a)
		}
	}
	for seed := range 64 {
		rng := rand.New(rand.NewPCG(uint64(seed), 1))
		g := graph{ids: map[fact]int{}, assets: map[string]asset{}, actionIDs: map[string]int{}, actions: []candidate{{}},
			highProfileHost: map[string]bool{}, highProfileSources: map[int][]highProfileEdge{}}
		for r, s := range starts {
			g.roots[r] = g.node(root(s.entry))
		}
		bundles := []int{0, g.action("boundary", "", "", LaneReduceExposure, 2), g.action("service", "", "", LaneFixNow, 2)}
		var sockets []fact
		for i := range 3 + rng.IntN(6) {
			host := fmt.Sprintf("host%d", i)
			g.assets[host] = asset{profile: classify.AssetProfile{Tier: []classify.AssetTier{classify.TierLow, classify.TierHigh, classify.TierCrown}[rng.IntN(3)]}}
			g.highProfileHost[host] = rng.IntN(4) == 0
			socket := fact{endpoint, host, "https"}
			sockets = append(sockets, socket)
			from := root(starts[rng.IntN(len(starts))].entry)
			for route, level := range []uint8{uint8(rng.IntN(int(unknown))), unknown} {
				cut := g.action(fmt.Sprintf("route%d-%d", i, route), "", "", LaneFixNow, rng.IntN(3))
				g.link(from, socket, level, cut, bundles[rng.IntN(len(bundles))])
			}
			target := fact{consequence, host, "control"}
			fix := g.action("patch:"+host, "", "", LaneFixNow, rng.IntN(3))
			g.link(socket, target, low, fix, 0)
			g.markHighProfile(socket, socket)
			g.link(root(starts[rng.IntN(len(starts))].entry), target, moderate, fix, 0)
		}
		for range 2 * len(sockets) {
			from, to := sockets[rng.IntN(len(sockets))], sockets[rng.IntN(len(sockets))]
			cut := 1 + rng.IntN(len(g.actions)-1)
			g.link(from, to, uint8(rng.IntN(int(unknown)+1)), 0, 0).tagCut = cut
		}
		checkRankAgainstFullSolves(t, &g, seed)
	}
}

// checkRankAgainstFullSolves compares each greedy winner and its credit with an
// exhaustive solve over all roots and remaining actions, then returns the ranking.
func checkRankAgainstFullSolves(t *testing.T, g *graph, seed int) []Action {
	t.Helper()
	initial := g.solve(nil)
	got := g.rank(initial)
	cuts := make([]bool, len(g.actions))
	pairs := g.pairIndexes()
	for round := 0; ; round++ {
		before, hp, untrustedHP := g.prioritiesByFact(initial, g.solve(cuts), cuts, pairs, nil)
		best := -1
		var want candidate
		for id := 1; id < len(cuts); id++ {
			if cuts[id] {
				continue
			}
			cuts[id] = true
			after, _, _ := g.prioritiesByFact(initial, g.solve(cuts), cuts, pairs, nil)
			cuts[id] = false
			c := g.actions[id]
			c.HighestTierReduced, c.PairsByTier = impact(before, after, c.priorityCap)
			c.HighProfile, c.tieBreakHP = false, false
			for n, p := range before {
				if p != "" && (after[n] == "" || after[n] > p) {
					c.HighProfile = c.HighProfile || hp[n]
					c.tieBreakHP = c.tieBreakHP || untrustedHP[n]
				}
			}
			if c.HighestTierReduced != "" && (best < 0 || compareCandidates(&c, &want) < 0) {
				best, want = id, c
			}
		}
		if best < 0 {
			residual := map[int]bool{}
			for n, edges := range g.edges {
				if !slices.ContainsFunc(initial, func(d []uint8) bool { return d[n] < unknown }) {
					continue
				}
				for _, e := range edges {
					if e.level < unknown && !e.policyOnly {
						for _, id := range []int{e.cut, e.bundle, e.tagCut} {
							if id != 0 && !cuts[id] {
								residual[id] = true
							}
						}
					}
				}
			}
			wantIDs := slices.Collect(maps.Keys(residual))
			slices.SortFunc(wantIDs, func(i, j int) int {
				a, b := g.actions[i], g.actions[j]
				return cmp.Or(cmp.Compare(laneOrder(a.Lane), laneOrder(b.Lane)), cmp.Compare(a.effort, b.effort), cmp.Compare(a.ID, b.ID))
			})
			if len(got)-round != len(wantIDs) {
				t.Fatalf("site %d: want %d residual actions after %d rounds, got %v", seed, len(wantIDs), round, got[round:])
			}
			for i, id := range wantIDs {
				a := got[round+i]
				if a.ID != g.actions[id].ID || a.HighestTierReduced != "" || a.PairsByTier != [5]int{} || a.HighProfile {
					t.Fatalf("site %d residual %d: want %s with zero credit, got %+v", seed, i, g.actions[id].ID, a)
				}
			}
			break
		}
		if round >= len(got) || got[round].ID != want.ID || got[round].PairsByTier != want.PairsByTier || got[round].HighestTierReduced != want.HighestTierReduced || got[round].HighProfile != want.HighProfile {
			t.Fatalf("site %d round %d: want %s with %v; got %+v", seed, round, want.ID, want.PairsByTier, got)
		}
		cuts[best] = true
	}
	return got
}

// BenchmarkEvaluateRemediations ranks many listener fixes against a shared VLAN control
// and checks that every listener fix still earns credit.
func BenchmarkEvaluateRemediations(b *testing.B) {
	in := Input{Snapshot: &unifi.Snapshot{
		Networks:         []unifi.Network{network("guest"), network("servers")},
		FirewallPolicies: []unifi.FirewallPolicy{allow("guest", "servers")},
		WLANs:            []unifi.WLANConfig{{Name: "Visitors", NetworkID: "guest", Security: "open", Enabled: true}},
	}}
	for i := range 64 {
		cl := client(fmt.Sprintf("server-%02d", i), fmt.Sprintf("192.0.2.%d", i+1), "servers")
		in.Snapshot.Clients = append(in.Snapshot.Clients, cl)
		observed(&in, cl, 80, checks.GrantControl)
		observed(&in, cl, 445, checks.GrantRead)
	}
	b.ReportAllocs()
	for b.Loop() {
		credited := 0
		for _, a := range Evaluate(in).Actions {
			if strings.HasPrefix(a.ID, "act:check:") && a.HighestTierReduced != "" {
				credited++
			}
		}
		if want := len(in.Findings); credited != want {
			b.Fatalf("got %d credited listener fixes, want %d", credited, want)
		}
	}
}

// TestAutoPortForwardAndScopedPolicyPorts verifies that UniFi's auto-generated
// "Allow Port Forward" policy does not steal credit from closing the forward,
// and that ports from an External rule for one zone do not bleed onto other hosts.
func TestAutoPortForwardAndScopedPolicyPorts(t *testing.T) {
	web := client("web", "192.0.2.10", "servers")
	gw := unifi.Device{ID: "gw", Name: "Gateway", MAC: "02:00:00:00:00:01", IP: "192.0.2.1", Type: "udm"}
	autoPF := unifi.FirewallPolicy{
		ID: "sys-pf", Name: "Allow Port Forward Web", Origin: "SYSTEM_DEFINED", Enabled: true, Action: "ALLOW",
		Protocol: "tcp", IPVersion: "ipv4",
		Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true},
		Destination: unifi.PolicyEndpoint{ZoneName: "servers", IPs: []string{web.IP}, Ports: []int{8443}},
	}
	gwAny := unifi.FirewallPolicy{
		ID: "gw-any", Name: "Allow Gateway", Origin: "USER_DEFINED", Enabled: true, Action: "ALLOW",
		Protocol: "all", IPVersion: "ipv4",
		Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true},
		Destination: unifi.PolicyEndpoint{ZoneName: "Gateway", AnyTarget: true, AnyPort: true},
	}
	otherPort := unifi.FirewallPolicy{
		ID: "wg", Name: "Allow WG", Origin: "USER_DEFINED", Enabled: true, Action: "ALLOW",
		Protocol: "udp", IPVersion: "ipv4",
		Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true},
		Destination: unifi.PolicyEndpoint{ZoneName: "servers", IPs: []string{web.IP}, Ports: []int{51820}},
	}
	s := &unifi.Snapshot{
		Networks:         []unifi.Network{network("servers")},
		Clients:          []unifi.Client{web},
		Devices:          []unifi.Device{gw},
		FirewallPolicies: []unifi.FirewallPolicy{autoPF, gwAny, otherPort},
		PortForwards:     []unifi.PortForward{{ID: "pf-web", Name: "Web", Enabled: true, Proto: "tcp", FwdIP: web.IP, FwdPort: "8443", IPVersion: "ipv4"}},
		Visibility:       &unifi.SiteVisibility{GatewayPoliciesAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true},
	}
	r := Evaluate(Input{Snapshot: s, Assets: map[string]classify.AssetProfile{"web": {Tier: classify.TierCrown}, "02:00:00:00:00:01": {Tier: classify.TierCrown}}})
	pf := action(t, r, "act:wan-pf:pf-web")
	if pf.HighestTierReduced != P1 {
		t.Fatalf("closing single port forward should earn P1 without auto-policy double counting: %+v", pf)
	}
	for _, x := range r.Exposures {
		if x.Asset == "02:00:00:00:00:01" && strings.Contains(x.Consequence, "51820") {
			t.Fatalf("unrelated policy port bled onto gateway: %+v", x)
		}
	}
}

// TestUnknownRouteBlocksCreditAndMissingEvidenceNeverContains verifies that:
// 1) closing IPv4 earns zero credit while IPv6 remains unknown;
// 2) UPnP without leases, unknown outdoor native VLAN, and duplicate IPs never claim "contained".
func TestUnknownRouteBlocksCreditAndMissingEvidenceNeverContains(t *testing.T) {
	// 1. Dual-stack NAS: IPv4 port forward + IPv6 unknown selector.
	nas := client("nas", "192.0.2.20", "storage")
	nas.IPv6 = []string{"2001:db8::20"}
	v6Unknown := unifi.FirewallPolicy{
		ID: "v6-unk", Name: "V6 Custom", Enabled: true, Action: "ALLOW", Protocol: "tcp", IPVersion: "ipv6",
		Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true, UnsupportedSelector: "region"},
		Destination: unifi.PolicyEndpoint{ZoneName: "storage", AnyTarget: true, Ports: []int{443}},
	}
	s := &unifi.Snapshot{
		Networks:         []unifi.Network{network("storage")},
		Clients:          []unifi.Client{nas},
		FirewallPolicies: []unifi.FirewallPolicy{v6Unknown},
		PortForwards:     []unifi.PortForward{{ID: "pf-v4", Name: "NAS v4", Enabled: true, Proto: "tcp", FwdIP: nas.IP, FwdPort: "443", IPVersion: "ipv4"}},
		Visibility:       &unifi.SiteVisibility{GatewayPoliciesAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true},
	}
	in := Input{Snapshot: s, Assets: map[string]classify.AssetProfile{"nas": {Tier: classify.TierCrown}}}
	observed(&in, nas, 443, checks.GrantControl)
	in.Findings[0].ObservedIPs = []string{nas.IP, nas.IPv6[0]}
	r := Evaluate(in)
	if pf := action(t, r, "act:wan-pf:pf-v4"); pf.HighestTierReduced != "" {
		t.Fatalf("IPv4 cut must not earn credit while IPv6 is unknown: %+v", pf)
	}

	// 2. UPnP enabled without lease data must not claim "contained".
	sUPnP := &unifi.Snapshot{
		Networks:         []unifi.Network{network("storage")},
		Clients:          []unifi.Client{client("nas", "192.0.2.20", "storage")},
		SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabled: true},
		Visibility:       &unifi.SiteVisibility{GatewayPoliciesAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true},
	}
	rUPnP := Evaluate(Input{Snapshot: sUPnP, Profiles: []probe.HostProfile{{Client: sUPnP.Clients[0], OpenPorts: []int{443}}}})
	if x := exposure(t, rUPnP, Internet, "nas", "network access"); x.State != "unknown" {
		t.Fatalf("UPnP without leases should yield unknown, got %+v", x)
	}

	// 3. Outdoor port with unknown native VLAN must not claim "contained" from Physical.
	sPhys := &unifi.Snapshot{
		Networks: []unifi.Network{network("storage")},
		Clients:  []unifi.Client{client("nas", "192.0.2.20", "storage")},
		Devices:  []unifi.Device{{MAC: "02:00:00:00:00:10", Name: "Switch", Ports: []unifi.SwitchPort{{PortIdx: 1, Enabled: true}}}},
	}
	rPhys := Evaluate(Input{
		Snapshot:    sPhys,
		SwitchPorts: []risk.SwitchDeviceView{{MAC: "02:00:00:00:00:10", Name: "Switch", Ports: []risk.SwitchPortView{{PortIdx: 1, Zone: "external", Enabled: true}}}},
	})
	if x := exposure(t, rPhys, Physical, "nas", "network access"); x.State != "unknown" {
		t.Fatalf("unknown outdoor native VLAN should yield unknown, got %+v", x)
	}

	// 4. Duplicate IP across two inventory clients must yield unknown + Verify, never "contained".
	dupA := client("host-a", "192.0.2.50", "storage")
	dupB := client("host-b", "192.0.2.50", "storage")
	sDup := &unifi.Snapshot{
		Networks:     []unifi.Network{network("storage")},
		Clients:      []unifi.Client{dupA, dupB},
		PortForwards: []unifi.PortForward{{ID: "pf-dup", Name: "Dup", Enabled: true, Proto: "tcp", FwdIP: "192.0.2.50", FwdPort: "443"}},
		Visibility:   &unifi.SiteVisibility{GatewayPoliciesAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true},
	}
	rDup := Evaluate(Input{Snapshot: sDup, Profiles: []probe.HostProfile{{Client: dupA, OpenPorts: []int{443}}}})
	if x := exposure(t, rDup, Internet, "host-a", "network access"); x.State != "unknown" {
		t.Fatalf("duplicate IP target should yield unknown, got %+v", x)
	}
}

// TestMultiVLANIngressBundle verifies that two open untrusted VLANs targeting
// the same destination VLAN produce an honest combined ingress bundle while
// neither individual egress cut claims fake standalone credit.
func TestMultiVLANIngressBundle(t *testing.T) {
	iot := client("plug", "192.0.2.5", "iot")
	cam := client("cam", "192.0.2.6", "cameras")
	srv := client("srv", "198.51.100.10", "servers")
	s := &unifi.Snapshot{
		Networks:         []unifi.Network{network("iot"), network("cameras"), network("servers")},
		Clients:          []unifi.Client{iot, cam, srv},
		FirewallPolicies: []unifi.FirewallPolicy{allow("iot", "servers"), allow("cameras", "servers")},
	}
	in := Input{
		Snapshot: s,
		NetCfg:   config.NetworkConfig{IsolationPolicy: config.IsolationIntent{IoTVLANs: []string{"iot"}, CameraVLANs: []string{"cameras"}}},
		Assets:   map[string]classify.AssetProfile{"srv": {Tier: classify.TierCrown}},
	}
	r := Evaluate(in)
	bundle := action(t, r, "act:vlan-ingress:servers")
	if bundle.HighestTierReduced != P3 || !strings.Contains(bundle.Title, "cameras") || !strings.Contains(bundle.Title, "iot") {
		t.Fatalf("combined ingress bundle should win P3 and name source networks: %+v", bundle)
	}
	for _, id := range []string{"act:vlan-egress:iot->servers", "act:vlan-egress:cameras->servers"} {
		if a := action(t, r, id); a.HighestTierReduced != "" {
			t.Fatalf("single-VLAN cut %s should not claim credit while other VLAN stays open: %+v", id, a)
		}
	}
}

// TestShadowedWANRuleAndCacheDeterminism verifies that:
// 1) a later WAN allow rule shadowing behind an earlier allow denies standalone credit to the first rule;
// 2) MAC-filtered cross-VLAN rules stay deterministic when another client lacks a MAC;
// 3) negated destination selectors keep eligible hosts; and local-only ambiguous CVEs stay excluded.
func TestShadowedWANRuleAndCacheDeterminism(t *testing.T) {
	// 1. Two overlapping WAN allow rules on udp/51820: closing only the first earns 0 credit.
	gw := unifi.Device{ID: "gw", Name: "Gateway", MAC: "02:00:00:00:00:01", IP: "192.0.2.1", Type: "udm"}
	first := unifi.FirewallPolicy{
		ID: "r1", Name: "First Allow", Origin: "USER_DEFINED", Enabled: true, Action: "ALLOW", Index: 100,
		Protocol: "udp", IPVersion: "ipv4",
		Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true},
		Destination: unifi.PolicyEndpoint{ZoneName: "Gateway", AnyTarget: true, Ports: []int{51820}},
	}
	second := unifi.FirewallPolicy{
		ID: "r2", Name: "Allow WG", Origin: "USER_DEFINED", Enabled: true, Action: "ALLOW", Index: 200,
		Protocol: "udp", IPVersion: "ipv4",
		Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true},
		Destination: unifi.PolicyEndpoint{ZoneName: "Gateway", AnyTarget: true, Ports: []int{51820}},
	}
	s := &unifi.Snapshot{
		Devices:          []unifi.Device{gw},
		FirewallPolicies: []unifi.FirewallPolicy{first, second},
		Visibility:       &unifi.SiteVisibility{GatewayPoliciesAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true},
	}
	r := Evaluate(Input{Snapshot: s, Assets: map[string]classify.AssetProfile{"02:00:00:00:00:01": {Tier: classify.TierCrown}}})
	if a := action(t, r, "act:gateway-local:r1"); a.HighestTierReduced != "" {
		t.Fatalf("shadowing rule r1 must not earn credit while r2 stays open: %+v", a)
	}
	if b := action(t, r, "act:wan-service:02:00:00:00:00:01:udp/51820"); b.HighestTierReduced != P1 {
		t.Fatalf("combined WAN service bundle should earn P1: %+v", b)
	}

	// 2. MAC-filtered rule with both a MAC-only guest client and an open SSID must never flip to contained.
	guestMAC := unifi.Client{ID: "gmac", Name: "GuestPhone", MAC: "02:00:00:00:00:99", NetworkID: "guest", NetworkName: "guest"}
	srv := client("srv", "198.51.100.10", "servers")
	allowMAC := unifi.FirewallPolicy{
		ID: "allow-mac", Name: "Allow Guest MAC", Enabled: true, Action: "ALLOW", Index: 10, Protocol: "all", IPVersion: "both",
		Source:      unifi.PolicyEndpoint{ZoneName: "guest", MACs: []string{"02:00:00:00:00:aa"}, AnyPort: true},
		Destination: unifi.PolicyEndpoint{ZoneName: "servers", AnyTarget: true, AnyPort: true},
	}
	blockRest := allow("guest", "servers")
	blockRest.Action = "BLOCK"
	blockRest.Index = 20
	sMAC := &unifi.Snapshot{
		Networks:         []unifi.Network{network("guest"), network("servers")},
		Clients:          []unifi.Client{guestMAC, srv},
		WLANs:            []unifi.WLANConfig{{Name: "OpenGuest", NetworkID: "guest", Security: "open", Enabled: true}},
		FirewallPolicies: []unifi.FirewallPolicy{allowMAC, blockRest},
	}
	for range 5 {
		if x := exposure(t, Evaluate(Input{Snapshot: sMAC}), WiFi, "srv", "network access"); x.State == "contained" {
			t.Fatalf("open WiFi entrant must not reuse known-MAC client deny: %+v", x)
		}
	}

	// 3. Negated destination selector keeps eligible host, and local-only ambiguous CVE is ignored.
	eligible := client("eligible", "192.0.2.30", "servers")
	neg := unifi.FirewallPolicy{
		ID: "neg", Name: "Allow Except One", Enabled: true, Action: "ALLOW", Protocol: "tcp", IPVersion: "ipv4",
		Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true},
		Destination: unifi.PolicyEndpoint{ZoneName: "servers", IPs: []string{"192.0.2.99"}, NegateTarget: true, Ports: []int{8443}},
	}
	sNeg := &unifi.Snapshot{
		Networks:         []unifi.Network{network("servers")},
		Clients:          []unifi.Client{eligible},
		FirewallPolicies: []unifi.FirewallPolicy{neg},
		Visibility:       &unifi.SiteVisibility{GatewayPoliciesAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true},
	}
	inNeg := Input{
		Snapshot: sNeg,
		CVEMatches: []cve.Match{{
			Record:     cve.Record{ID: "CVE-2026-LOCAL", AttackVector: "L", Severity: checks.SeverityCritical},
			Product:    cve.Product{HostIP: eligible.IP, Ports: []cve.EndpointPort{{Port: 8443, Transport: "tcp"}}},
			Confidence: cve.ConfidenceVersionAmbiguous,
		}},
	}
	rNeg := Evaluate(inNeg)
	if x := exposure(t, rNeg, Internet, "eligible", "public access to tcp/8443"); x.State != "exposed" {
		t.Fatalf("negated selector should expose eligible host: %+v", x)
	}
	for _, x := range rNeg.Exposures {
		if x.Consequence == "CVE-2026-LOCAL" {
			t.Fatalf("local-only ambiguous CVE leaked into blast report: %+v", x)
		}
	}

	// 4. Dual-family gateway rule on an IPv4-only gateway with site IPv6 context merges into one action.
	gwV4 := unifi.Device{ID: "gw", Name: "Gateway", MAC: "02:00:00:00:00:01", IP: "192.0.2.1", Type: "udm"}
	wgBoth := unifi.FirewallPolicy{
		ID: "wg-both", Name: "Allow WG", Origin: "USER_DEFINED", Enabled: true, Action: "ALLOW",
		Protocol: "udp", IPVersion: "both",
		Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true},
		Destination: unifi.PolicyEndpoint{ZoneName: "Gateway", AnyTarget: true, Ports: []int{51820}},
	}
	v6Context := unifi.FirewallPolicy{
		ID: "v6-ctx", Name: "Block V6", Enabled: true, Action: "BLOCK", Protocol: "all", IPVersion: "ipv6",
		Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true},
		Destination: unifi.PolicyEndpoint{ZoneName: "servers", AnyTarget: true, AnyPort: true},
	}
	rGW := Evaluate(Input{
		Snapshot: &unifi.Snapshot{
			Devices:          []unifi.Device{gwV4},
			FirewallPolicies: []unifi.FirewallPolicy{wgBoth, v6Context},
			Visibility:       &unifi.SiteVisibility{GatewayPoliciesAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true},
		},
		Assets: map[string]classify.AssetProfile{"02:00:00:00:00:01": {Tier: classify.TierCrown}},
	})
	matches := 0
	for _, a := range rGW.Actions {
		if strings.HasSuffix(a.ID, ":wg-both") {
			matches++
		}
	}
	if matches != 1 {
		t.Fatalf("expected single merged action for wg-both, got %d in %+v", matches, rGW.Actions)
	}
}

// TestInfraCompromiseScopes separates the uplink, the subtree and the controller host.
func TestInfraCompromiseScopes(t *testing.T) {
	const gw, sw, ap = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"
	phone := client("phone", "192.0.2.3", "iot")
	phone.APMAC, phone.ESSID = ap, "wifi"
	desk := client("desk", "198.51.100.2", "private")
	desk.IsWired, desk.SwitchMAC, desk.SwitchPort = true, gw, 2
	parentPort := unifi.SwitchPort{PortIdx: 1, Enabled: true, NativeNetworkID: "lan", TaggedVLANMgmt: "custom", ExcludedNetworkIDs: []string{"private"}}
	s := &unifi.Snapshot{Devices: []unifi.Device{
		{MAC: gw, Type: "udm", Name: "Console", Ports: []unifi.SwitchPort{parentPort}},
		{MAC: sw, Type: "usw", Name: "Core", UplinkMAC: gw, UplinkPort: 1, Ports: []unifi.SwitchPort{parentPort}},
		{MAC: ap, Type: "uap", Name: "Office AP", UplinkMAC: sw, UplinkPort: 1},
	}, Clients: []unifi.Client{phone, desk}, Networks: []unifi.Network{network("iot"), network("lan"), network("private")},
		WLANs: []unifi.WLANConfig{{Enabled: true, Name: "wifi", NetworkID: "iot", Security: "wpapsk", WPAMode: "wpa3", L2Isolation: true}}}
	s.Networks[0].RouterDeviceMAC = sw
	in := Input{Snapshot: s, Profiles: []probe.HostProfile{{Client: phone, Services: []probe.Service{{Protocol: "ssh", Port: 22}}}, {Client: desk, OpenPorts: []int{80}}}}
	run := func(target string) InfraReport {
		t.Helper()
		r, err := EvaluateInfraCompromise(in, target)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := run("Office AP")
	if r.UplinkUnknown || !slices.Equal(r.UplinkVLANs, []string{"iot", "lan"}) || !slices.Equal(r.Clients, []string{"phone"}) ||
		len(r.Legs) != 1 || r.Legs[0].Reachability != "allow" || r.Legs[0].Confidentiality != conditional || !strings.Contains(r.Legs[0].Wireless, "WPA3-SAE") {
		t.Fatal(r)
	}
	s.Devices[1].Ports[0].TaggedVLANUnknown = true
	r = run(ap)
	if !r.UplinkUnknown || !slices.Equal(r.UplinkVLANs, []string{"lan"}) {
		t.Fatal(r)
	}
	r = run(sw)
	if !slices.Equal(r.Downstream, []string{"Office AP"}) || !slices.Equal(r.RoutedVLANs, []string{"iot"}) || !slices.Equal(r.Ports, []int{1}) || !slices.Equal(r.Clients, []string{"phone"}) {
		t.Fatal(r)
	}
	any := unifi.PolicyEndpoint{AnyTarget: true, AnyPort: true}
	s.SwitchACLs = []unifi.SwitchACL{{Enabled: true, Action: "BLOCK", DeviceMACs: []string{sw}, Source: any, Destination: any}}
	s.Health = &unifi.SystemHealth{VPNConnections: []unifi.VPNConnection{
		{Name: "wgsrv1", User: "Remote Laptop", Type: "wireguard-server", LocalIP: "192.0.2.2"},
		{Name: "wgsrv1", User: "Remote Laptop", Type: "wireguard-server", LocalIP: "192.0.2.3"},
		{Name: "wgsrv1", User: "Phone", Type: "wireguard-server", LocalIP: "192.0.2.4"},
		{Name: "Tablet", Type: "UniFi Teleport"},
	}}
	// Integrated console hosts the controller, so losing it owns all managed switches/APs too.
	r = run(gw)
	if r.HostedOn != "Console" || len(r.Manages) != 2 || !slices.Equal(r.RoutedVLANs, []string{"iot", "lan", "private"}) {
		t.Fatal(r)
	}
	if !slices.ContainsFunc(r.Legs, func(l TransportSurvival) bool { return l.To == "phone" && l.Reachability == "allow" }) {
		t.Fatalf("console reachability lost: %+v", r.Legs)
	}
	for _, label := range []string{"Remote Laptop (192.0.2.2)", "Remote Laptop (192.0.2.3)", "Phone"} {
		if !slices.ContainsFunc(r.Legs, func(l TransportSurvival) bool {
			return l.From == label && l.Protocol == "wireguard-server" && l.Class == "e2e" && l.Confidentiality == exposed && l.Integrity == exposed
		}) {
			t.Errorf("missing WireGuard leg for %q: %+v", label, r.Legs)
		}
	}
	if !slices.ContainsFunc(r.Legs, func(l TransportSurvival) bool { return l.From == "Tablet" && l.Class == "e2e" }) {
		t.Fatal(r.Legs)
	}
	r = run("controller")
	if r.HostedOn != "Console" || !slices.Equal(r.Manages, []string{"Console", "Core", "Office AP"}) || !slices.Contains(r.Clients, "desk") {
		t.Fatal(r)
	}
	// Separate UXG gateway (not hosting controller): intact switch ACL still blocks phone!
	s.Devices[0].Type = "uxg"
	s.Devices = append(s.Devices, unifi.Device{Type: "uck", Name: "Cloud Key", MAC: "02:00:00:00:00:04"})
	if r = run(gw); r.HostedOn != "" || len(r.Manages) != 0 || !slices.Equal(r.RoutedVLANs, []string{"lan", "private"}) {
		t.Fatal(r)
	}
	if !slices.ContainsFunc(r.Legs, func(l TransportSurvival) bool { return l.To == "phone" && l.Reachability == "deny" }) {
		t.Fatalf("standalone gateway compromise should still respect intact L3 switch ACL: %+v", r.Legs)
	}
	if r = run("Cloud Key"); r.HostedOn != "Cloud Key" || len(r.Manages) != 3 || !slices.Contains(r.Manages, "Console") {
		t.Fatal(r)
	}
}

// TestControllerHostFallback assigns inferred controller privileges only to an adopted console.
func TestControllerHostFallback(t *testing.T) {
	s := &unifi.Snapshot{ControllerType: "integration-v1", Devices: []unifi.Device{
		{MAC: "02:00:00:00:00:01", Type: "udm", Name: "Spare", State: "pending"},
		{MAC: "02:00:00:00:00:02", Type: "udm", Name: "Main", IP: "192.0.2.1"},
		{MAC: "02:00:00:00:00:03", Type: "uck", Name: "Cloud Key", Adopted: new(false)},
	}}
	for _, host := range []string{"unifi.home.arpa", "", "192.0.2.1"} {
		r, err := EvaluateInfraCompromise(Input{Snapshot: s, ControllerHost: host}, "Main")
		if err != nil || r.HostedOn != "Main" {
			t.Errorf("controller %q: hosted on %q, err %v", host, r.HostedOn, err)
		}
	}
}

// TestThirdPartyRouterScope checks which clients actually depend on the UniFi gateway.
func TestThirdPartyRouterScope(t *testing.T) {
	gateway := unifi.Device{MAC: "02:00:00:00:00:01", Type: "uxg", Name: "Router"}
	s := &unifi.Snapshot{Devices: []unifi.Device{gateway}, Networks: []unifi.Network{network("local"), network("bridged")},
		Clients: []unifi.Client{client("local host", "192.0.2.2", "local"), client("bridged host", "198.51.100.2", "bridged")}}
	s.Networks[1].Purpose = "THIRD_PARTY_GATEWAY"
	r, err := EvaluateInfraCompromise(Input{Snapshot: s}, gateway.MAC)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.RoutedVLANs, []string{"local"}) || !slices.Equal(r.Clients, []string{"local host"}) {
		t.Fatal(r.RoutedVLANs, r.Clients)
	}
}

// TestRecorderScope keeps Protect storage independent of the Network controller.
func TestRecorderScope(t *testing.T) {
	in := Input{Snapshot: &unifi.Snapshot{Devices: []unifi.Device{
		{Type: "uck", Model: "UNVR-Pro", Name: "Recorder", MAC: "02:00:00:00:00:01"},
		{Model: "UX7", Name: "Express", MAC: "02:00:00:00:00:02"},
		{Type: "usw", Name: "Switch", MAC: "02:00:00:00:00:03"},
	}}}
	r, err := EvaluateInfraCompromise(in, "Recorder")
	if err != nil || r.Scope != "NVR" || r.HostedOn != "" || len(r.Manages) != 0 || len(r.Effects) != 1 || !strings.Contains(r.Effects[0], "footage") {
		t.Fatal(r, err)
	}
	r, err = EvaluateInfraCompromise(in, "controller")
	if err != nil || r.HostedOn != "Express" || slices.Contains(r.Manages, "Recorder") {
		t.Fatal(r, err)
	}
}

// TestTransportDisclosure verifies the actual serialized verdict for every protected class.
func TestTransportDisclosure(t *testing.T) {
	for _, tc := range []struct {
		protocol string
		banner   probe.HTTPBanner
		class    string
		verdict  TransportVerdict
	}{
		{"ssh", probe.HTTPBanner{}, "e2e", conditional},
		{"wireguard", probe.HTTPBanner{}, "e2e", resilient},
		{"matter", probe.HTTPBanner{}, "e2e", resilient},
		{"hap", probe.HTTPBanner{}, "e2e", resilient},
		{"esphome-noise", probe.HTTPBanner{}, "e2e", resilient},
		{"https", probe.HTTPBanner{TLSVerified: true}, "tls-ca", resilient},
		{"https", probe.HTTPBanner{TLSSelfSigned: true}, "tls-unverifiable", conditional},
		{"https", probe.HTTPBanner{TLSExpired: true}, "tls-unverifiable", conditional},
		{"https", probe.HTTPBanner{}, "tls-unverifiable", conditional},
		{"ftp", probe.HTTPBanner{}, "cleartext-auth", exposed},
		{"dns", probe.HTTPBanner{}, "cleartext-noauth", exposed},
		{"smb", probe.HTTPBanner{}, "unknown", unverified},
	} {
		l := assessTransport(probe.Service{Protocol: tc.protocol}, tc.banner)
		if l.Class != tc.class || l.Confidentiality != tc.verdict || l.Integrity != tc.verdict || l.Availability != exposed {
			t.Fatal(l)
		}
		if l.Confidentiality != resilient {
			continue
		}
		raw, err := json.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err = json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"confidentiality", "integrity"} {
			var v struct {
				Verdict    string
				BlindSpots []string `json:"blind_spots"`
			}
			if err = json.Unmarshal(fields[field], &v); err != nil {
				t.Fatal(err)
			}
			want := []string{"unsigned firmware", "check TLS certificates", "first SSH connection", "DHCP option 121", "UDP services, and IPv6", "WPA3-SAE"}
			if v.Verdict != "resilient (observed inbound surfaces)" || len(v.BlindSpots) != len(want) {
				t.Fatal(v)
			}
			for i, w := range want {
				if !strings.Contains(v.BlindSpots[i], w) {
					t.Fatalf("missing %q: %+v", w, v)
				}
			}
		}
	}
}

// TestTargetVelocityPriorityAndTieBreak verifies the target velocity rules:
// +1 step on any-source internet reach (not P1, not version-matched KEV), no
// cross-port bleed, no boost on source-restricted WAN or KEV, no discount for
// unknown/opaque IoT velocity, and upward tie-break on equal untrusted-LAN
// actions.
func TestTargetVelocityPriorityAndTieBreak(t *testing.T) {
	web := client("web", "192.0.2.10", "lan")
	web.MAC = "02:00:00:00:01:10"
	iot := client("iot", "192.0.2.20", "lan")
	iot.MAC = "02:00:00:00:01:20"
	aHost := client("alpha", "192.0.2.30", "lan")
	aHost.MAC = "02:00:00:00:01:30"
	bHost := client("beta", "192.0.2.31", "lan")
	bHost.MAC = "02:00:00:00:01:31"

	snap := &unifi.Snapshot{
		Networks: []unifi.Network{network("lan"), network("guest")},
		Clients:  []unifi.Client{web, iot, aHost, bHost},
		WLANs:    []unifi.WLANConfig{{Enabled: true, Name: "Guest", NetworkID: "guest", Security: "open"}},
		FirewallPolicies: []unifi.FirewallPolicy{
			allow("guest", "lan"),
		},
		PortForwards: []unifi.PortForward{
			{ID: "pf-443", Name: "HTTPS", Enabled: true, Proto: "tcp", DstPort: "443", FwdIP: web.IP, FwdPort: "443", Src: "any"},
			{ID: "pf-8080", Name: "AltHTTP", Enabled: true, Proto: "tcp", DstPort: "8080", FwdIP: web.IP, FwdPort: "8080", Src: "any"},
			{ID: "pf-restr", Name: "Restricted", Enabled: true, Proto: "tcp", DstPort: "8443", FwdIP: web.IP, FwdPort: "8443", Src: "198.51.100.1"},
			{ID: "pf-iot", Name: "IoT", Enabled: true, Proto: "tcp", DstPort: "9000", FwdIP: iot.IP, FwdPort: "9000", Src: "any"},
		},
	}
	in := Input{
		Snapshot: snap,
		Assets: map[string]classify.AssetProfile{
			web.MAC:   {Tier: classify.TierMedium},
			iot.MAC:   {Tier: classify.TierMedium},
			aHost.MAC: {Tier: classify.TierMedium},
			bHost.MAC: {Tier: classify.TierMedium},
		},
		CVEMatches: []cve.Match{
			{
				Confidence: cve.ConfidenceExact,
				Record: cve.Record{
					ID:                 "CVE-2025-9999",
					Severity:           checks.SeverityHigh,
					AttackVector:       "N",
					PrivilegesRequired: "L",
					KEV:                true,
				},
				Product: cve.Product{
					Label:          "WebApp",
					HostIP:         web.IP,
					HighConfidence: true,
					Ports:          []cve.EndpointPort{{Transport: "tcp", Port: 443}},
				},
			},
		},
		TargetSignals: []TargetSignal{
			{Asset: web.IP, Proto: "tcp", Port: 443, Product: "Nginx", Velocity: cve.TargetVelocity{Class: cve.VelocityHighProfile}},
			{Asset: web.IP, Proto: "tcp", Port: 8443, Product: "Nginx", Velocity: cve.TargetVelocity{Class: cve.VelocityHighProfile}},
			{Asset: iot.IP, Proto: "tcp", Port: 9000, Product: "UnknownIoT", Velocity: cve.TargetVelocity{Class: cve.VelocityUnknown}},
			{Asset: bHost.IP, Proto: "tcp", Port: 8000, Product: "PopularApp", Velocity: cve.TargetVelocity{Class: cve.VelocityHighProfile}},
		},
	}
	// Attach equal unauthenticated service checks to alpha and beta so untrusted
	// Wi-Fi reaches both at equal priority; beta's high-profile signal must win
	// the tie-break despite sorting after alpha by ID.
	observed(&in, aHost, 8000, checks.GrantControl)
	observed(&in, bHost, 8000, checks.GrantControl)

	r := Evaluate(in)

	// 1. Public tcp/443 on TierMedium promotes P2 -> P1 with HighProfile=true.
	pub443 := exposure(t, r, Internet, web.MAC, "public access to tcp/443")
	if pub443.Priority != P1 || !pub443.HighProfile {
		t.Fatalf("expected tcp/443 promoted to P1 + HighProfile, got %+v", pub443)
	}
	// 2. Unrelated tcp/8080 on the same host does NOT inherit tcp/443 signal.
	pub8080 := exposure(t, r, Internet, web.MAC, "public access to tcp/8080")
	if pub8080.Priority != P2 || pub8080.HighProfile {
		t.Fatalf("expected tcp/8080 to stay P2 without HighProfile bleed, got %+v", pub8080)
	}
	// 3. Source-restricted tcp/8443 must NOT receive a priority boost (stays P2, not P1).
	restr := exposure(t, r, InternetSource, web.MAC, "public access to tcp/8443")
	if restr.Priority != P2 || !restr.HighProfile {
		t.Fatalf("expected source-restricted tcp/8443 to stay P2 (no priority boost), got %+v", restr)
	}
	// 4. Version-matched KEV (moderate difficulty on TierMedium = P3) must NOT double-stack.
	kevExp := exposure(t, r, Internet, web.MAC, "CVE-2025-9999")
	if kevExp.Priority != P3 {
		t.Fatalf("expected KEV fact not to double-stack target velocity (want P3), got %+v", kevExp)
	}
	// 5. VelocityUnknown on opaque IoT must NOT discount below base P2.
	iotExp := exposure(t, r, Internet, iot.MAC, "public access to tcp/9000")
	if iotExp.Priority != P2 || iotExp.HighProfile {
		t.Fatalf("expected VelocityUnknown IoT to stay P2 without discount, got %+v", iotExp)
	}
	// 6. On equal untrusted-LAN check actions, beta (HighProfile) must outrank alpha.
	idxA, idxB := -1, -1
	for i, a := range r.Actions {
		if strings.Contains(a.ID, aHost.MAC) {
			idxA = i
		}
		if strings.Contains(a.ID, bHost.MAC) {
			idxB = i
		}
	}
	if idxA < 0 || idxB < 0 || idxB > idxA {
		t.Fatalf("expected high-profile beta action before alpha (idxB=%d, idxA=%d): %+v", idxB, idxA, r.Actions)
	}
	if !r.Actions[idxB].HighProfile || r.Actions[idxA].HighProfile {
		t.Fatalf("expected HighProfile flag only on beta action: beta=%+v alpha=%+v", r.Actions[idxB], r.Actions[idxA])
	}

	// 7. Cross-port consequence bleed check: private high-profile tcp/443 and
	// public port-forwarded non-high-profile tcp/8080 both grant "control".
	// Internet "control" must stay P2 (NOT promoted to P1) with HighProfile=false.
	dual := client("dual", "192.0.2.40", "lan")
	dual.MAC = "02:00:00:00:01:40"
	inDual := Input{
		Snapshot: &unifi.Snapshot{
			Networks: []unifi.Network{network("lan")},
			Clients:  []unifi.Client{dual},
			PortForwards: []unifi.PortForward{
				{ID: "pf-dual", Name: "Alt8080", Enabled: true, Proto: "tcp", DstPort: "8080", FwdIP: dual.IP, FwdPort: "8080", Src: "any"},
			},
		},
		Assets: map[string]classify.AssetProfile{dual.MAC: {Tier: classify.TierMedium}},
		Checks: []*checks.Check{
			{ID: "CHK-443", Grants: []checks.GrantSpec{{Effect: checks.GrantControl, Basis: checks.BasisImplied}}},
			{ID: "CHK-8080", Grants: []checks.GrantSpec{{Effect: checks.GrantControl, Basis: checks.BasisImplied}}},
		},
		Findings: []checks.Finding{
			{CheckID: "CHK-443", Client: dual, Port: 443, Transport: "tcp", ObservedIPs: []string{dual.IP}},
			{CheckID: "CHK-8080", Client: dual, Port: 8080, Transport: "tcp", ObservedIPs: []string{dual.IP}},
		},
		TargetSignals: []TargetSignal{
			{Asset: dual.IP, Proto: "tcp", Port: 443, Product: "PrivateHP", Velocity: cve.TargetVelocity{Class: cve.VelocityHighProfile}},
		},
	}
	rDual := Evaluate(inDual)
	ctrlExp := exposure(t, rDual, Internet, dual.MAC, "control")
	if ctrlExp.Priority != P2 || ctrlExp.HighProfile {
		t.Fatalf("private tcp/443 signal must not promote public tcp/8080 control (want P2, HighProfile=false), got %+v", ctrlExp)
	}

	// 8. Trusted-LAN-only actions must NOT reverse order on target velocity tie-break.
	tA := client("t-alpha", "192.0.2.50", "lan")
	tA.MAC = "02:00:00:00:01:50"
	tB := client("t-beta", "192.0.2.51", "lan")
	tB.MAC = "02:00:00:00:01:51"
	inTrust := Input{
		Snapshot: &unifi.Snapshot{
			Networks: []unifi.Network{network("lan")},
			Clients:  []unifi.Client{tA, tB},
		},
		Assets: map[string]classify.AssetProfile{
			tA.MAC: {Tier: classify.TierMedium},
			tB.MAC: {Tier: classify.TierMedium},
		},
		TargetSignals: []TargetSignal{
			{Asset: tB.IP, Proto: "tcp", Port: 8000, Product: "PopularApp", Velocity: cve.TargetVelocity{Class: cve.VelocityHighProfile}},
		},
	}
	observed(&inTrust, tA, 8000, checks.GrantControl)
	observed(&inTrust, tB, 8000, checks.GrantControl)
	rTrust := Evaluate(inTrust)
	idxTA, idxTB := -1, -1
	for i, a := range rTrust.Actions {
		if strings.Contains(a.ID, tA.MAC) {
			idxTA = i
		}
		if strings.Contains(a.ID, tB.MAC) {
			idxTB = i
		}
	}
	if idxTA < 0 || idxTB < 0 || idxTA > idxTB {
		t.Fatalf("trusted-LAN-only tie-break must not reverse alpha/beta (idxTA=%d, idxTB=%d): %+v", idxTA, idxTB, rTrust.Actions)
	}

	// 9. IPv6-only high-profile signal on a dual-stack host must not promote a
	// forwarded IPv4 listener on the same port.
	ds := unifi.Client{ID: "ds", MAC: "02:00:00:00:01:60", Name: "dualstack", IP: "192.0.2.60", IPv6: []string{"2001:db8::60"}, NetworkID: "lan", NetworkName: "lan"}
	inDS := Input{
		Snapshot: &unifi.Snapshot{
			Networks: []unifi.Network{network("lan")},
			Clients:  []unifi.Client{ds},
			PortForwards: []unifi.PortForward{
				{ID: "pf-ds-v4", Name: "HTTPSv4", Enabled: true, Proto: "tcp", DstPort: "443", FwdIP: ds.IP, FwdPort: "443", Src: "any"},
			},
		},
		Assets: map[string]classify.AssetProfile{ds.MAC: {Tier: classify.TierMedium}},
		TargetSignals: []TargetSignal{
			{Asset: "2001:db8::60", Proto: "tcp", Port: 443, Product: "IPv6OnlyHP", Velocity: cve.TargetVelocity{Class: cve.VelocityHighProfile}},
		},
	}
	rDS := Evaluate(inDS)
	dsExp := exposure(t, rDS, Internet, ds.MAC, "public access to tcp/443")
	if dsExp.Priority != P3 || dsExp.HighProfile {
		t.Fatalf("IPv6-only high-profile signal must not promote IPv4 forward (want P3, HighProfile=false), got %+v", dsExp)
	}

	// 10. Closing a port forward when UPnP leases are unknown must earn zero
	// credit even when the exposed service carries a high-profile signal.
	upnpHost := client("sshbox", "192.0.2.70", "lan")
	upnpHost.MAC = "02:00:00:00:01:70"
	inUPnP := Input{
		Snapshot: &unifi.Snapshot{
			Visibility:       &unifi.SiteVisibility{GatewayPoliciesAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true, SettingsAvailable: true},
			SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabled: true},
			Networks:         []unifi.Network{network("lan")},
			Clients:          []unifi.Client{upnpHost},
			PortForwards: []unifi.PortForward{
				{ID: "pf-22", Name: "SSH", Enabled: true, Proto: "tcp", DstPort: "22", FwdIP: upnpHost.IP, FwdPort: "22", Src: "any"},
			},
		},
		Assets: map[string]classify.AssetProfile{upnpHost.MAC: {Tier: classify.TierMedium}},
		CVEMatches: []cve.Match{
			{
				Confidence: cve.ConfidenceExact,
				Record:     cve.Record{ID: "CVE-2025-1111", Severity: checks.SeverityHigh, AttackVector: "N"},
				Product:    cve.Product{Label: "OpenSSH", HostIP: upnpHost.IP, HighConfidence: true, Ports: []cve.EndpointPort{{Transport: "tcp", Port: 22}}},
			},
		},
		TargetSignals: []TargetSignal{
			{Asset: upnpHost.IP, Proto: "tcp", Port: 22, Product: "OpenSSH", Velocity: cve.TargetVelocity{Class: cve.VelocityHighProfile}},
		},
	}
	rUPnP := Evaluate(inUPnP)
	if pf := action(t, rUPnP, "act:wan-pf:pf-22"); pf.HighestTierReduced != "" {
		t.Fatalf("closing forward while UPnP leases are unknown must earn zero credit even with high-profile signal, got %+v", pf)
	}

	// 11. Exact KEV CVE must never rank below an exact non-KEV CVE on the same
	// high-profile product.
	kevBox := client("kevbox", "192.0.2.80", "lan")
	kevBox.MAC = "02:00:00:00:01:80"
	nonKevBox := client("nonkevbox", "192.0.2.81", "lan")
	nonKevBox.MAC = "02:00:00:00:01:81"
	inKEV := Input{
		Snapshot: &unifi.Snapshot{
			Networks: []unifi.Network{network("lan")},
			Clients:  []unifi.Client{kevBox, nonKevBox},
			PortForwards: []unifi.PortForward{
				{ID: "pf-kev", Name: "KEVWeb", Enabled: true, Proto: "tcp", DstPort: "443", FwdIP: kevBox.IP, FwdPort: "443", Src: "any"},
				{ID: "pf-nonkev", Name: "NonKEVWeb", Enabled: true, Proto: "tcp", DstPort: "443", FwdIP: nonKevBox.IP, FwdPort: "443", Src: "any"},
			},
		},
		Assets: map[string]classify.AssetProfile{
			kevBox.MAC:    {Tier: classify.TierMedium},
			nonKevBox.MAC: {Tier: classify.TierMedium},
		},
		CVEMatches: []cve.Match{
			{
				Confidence: cve.ConfidenceExact,
				Record:     cve.Record{ID: "CVE-2025-2001", Severity: checks.SeverityCritical, AttackVector: "N", KEV: true},
				Product:    cve.Product{Label: "WebEdge", HostIP: kevBox.IP, HighConfidence: true, Ports: []cve.EndpointPort{{Transport: "tcp", Port: 443}}},
			},
			{
				Confidence: cve.ConfidenceExact,
				Record:     cve.Record{ID: "CVE-2025-2002", Severity: checks.SeverityHigh, AttackVector: "N"},
				Product:    cve.Product{Label: "WebEdge", HostIP: nonKevBox.IP, HighConfidence: true, Ports: []cve.EndpointPort{{Transport: "tcp", Port: 443}}},
			},
		},
		TargetSignals: []TargetSignal{
			{Asset: kevBox.IP, Proto: "tcp", Port: 443, Product: "WebEdge", Velocity: cve.TargetVelocity{Class: cve.VelocityHighProfile}},
			{Asset: nonKevBox.IP, Proto: "tcp", Port: 443, Product: "WebEdge", Velocity: cve.TargetVelocity{Class: cve.VelocityHighProfile}},
		},
	}
	rKEV := Evaluate(inKEV)
	expKEV := exposure(t, rKEV, Internet, kevBox.MAC, "CVE-2025-2001")
	expNonKEV := exposure(t, rKEV, Internet, nonKevBox.MAC, "CVE-2025-2002")
	if expNonKEV.Priority < expKEV.Priority {
		t.Fatalf("non-KEV CVE must never outrank KEV CVE on same product: kev=%+v nonKev=%+v", expKEV, expNonKEV)
	}
}

// TestRelabellingInvariance verifies that renaming VLANs (including an isolated
// VLAN renamed between "Hall" and "IoT" through risk.Evaluate), SSIDs, and
// neutral client display labels does not change exposure priorities, cloud
// states, or action ranking.
func TestRelabellingInvariance(t *testing.T) {
	build := func(vlan1Name, vlan2Name, ssidName, camName, nasName string) Report {
		dev1 := unifi.Client{ID: "c1", MAC: "02:00:00:00:02:01", Name: camName, IP: "192.0.2.11", NetworkID: "n1", NetworkName: vlan1Name}
		dev2 := unifi.Client{ID: "c2", MAC: "02:00:00:00:02:02", Name: nasName, IP: "198.51.100.11", NetworkID: "n2", NetworkName: vlan2Name}
		snap := &unifi.Snapshot{
			Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true, WLANsAvailable: true},
			Networks: []unifi.Network{
				{ID: "n1", Name: vlan1Name, ZoneName: "z1", VLAN: "10", Subnet: "192.0.2.1/24", IsolationEnabled: true},
				{ID: "n2", Name: vlan2Name, ZoneName: "z2", VLAN: "20", Subnet: "198.51.100.1/24"},
			},
			Clients: []unifi.Client{dev1, dev2},
			WLANs:   []unifi.WLANConfig{{Enabled: true, Name: ssidName, NetworkID: "n1", Security: "open"}},
			FirewallPolicies: []unifi.FirewallPolicy{
				allow("z1", "z2"),
				allow("z1", "External"),
			},
			PortForwards: []unifi.PortForward{
				{ID: "pf1", Name: "Web", Enabled: true, Proto: "tcp", DstPort: "8080", FwdIP: dev2.IP, FwdPort: "8080", Src: "any"},
			},
		}
		findings := []checks.Finding{
			{CheckID: "UB-TEST-AUTH", Client: dev2, Port: 8080, Transport: "tcp", ObservedIPs: []string{dev2.IP}},
		}
		riskRep := risk.Evaluate(snap, findings, config.NetworkConfig{})
		in := Input{
			Snapshot:    snap,
			Isolation:   riskRep.Isolation,
			SwitchPorts: riskRep.SwitchPorts,
			Assets: map[string]classify.AssetProfile{
				dev1.MAC: {Tier: classify.TierLow},
				dev2.MAC: {Tier: classify.TierHigh},
			},
			Checks: []*checks.Check{
				{ID: "UB-TEST-AUTH", Grants: []checks.GrantSpec{{Effect: checks.GrantControl, Basis: checks.BasisImplied}}},
			},
			Findings: findings,
		}
		return Evaluate(in)
	}

	r1 := build("IoT", "Trusted", "GuestWiFi", "Device-A", "Storage-A")
	r2 := build("Hall", "Segment-B", "Wireless-X", "Device-B", "Storage-B")

	if len(r1.Exposures) != len(r2.Exposures) {
		t.Fatalf("exposure count changed after relabelling: %d vs %d", len(r1.Exposures), len(r2.Exposures))
	}
	for i := range r1.Exposures {
		e1, e2 := r1.Exposures[i], r2.Exposures[i]
		if e1.Entry != e2.Entry || e1.Asset != e2.Asset || e1.Consequence != e2.Consequence || e1.State != e2.State || e1.Priority != e2.Priority || e1.Lane != e2.Lane {
			t.Fatalf("exposure %d changed after relabelling: %+v vs %+v", i, e1, e2)
		}
	}
	if len(r1.Cloud) != len(r2.Cloud) {
		t.Fatalf("cloud count changed after relabelling: %d vs %d", len(r1.Cloud), len(r2.Cloud))
	}
	for i := range r1.Cloud {
		if r1.Cloud[i].Asset != r2.Cloud[i].Asset || r1.Cloud[i].State != r2.Cloud[i].State {
			t.Fatalf("cloud %d changed after relabelling: %+v vs %+v", i, r1.Cloud[i], r2.Cloud[i])
		}
	}
	if len(r1.Actions) != len(r2.Actions) {
		t.Fatalf("action count changed after relabelling: %d vs %d", len(r1.Actions), len(r2.Actions))
	}
	for i := range r1.Actions {
		a1, a2 := r1.Actions[i], r2.Actions[i]
		if a1.ID != a2.ID || a1.Lane != a2.Lane || a1.HighestTierReduced != a2.HighestTierReduced || a1.PairsByTier != a2.PairsByTier {
			t.Fatalf("action %d changed after relabelling: %+v vs %+v", i, a1, a2)
		}
	}
}

// TestEvaluateAllInfraKeepsDuplicateNames verifies that multiple UniFi devices
// sharing a display label (such as two unnamed U6-Lite APs) each keep their own
// deterministic InfraReport keyed by canonical MAC.
func TestEvaluateAllInfraKeepsDuplicateNames(t *testing.T) {
	snap := &unifi.Snapshot{
		Devices: []unifi.Device{
			{MAC: "02:00:00:00:aa:01", Type: "udm", Name: "Gateway"},
			{MAC: "02:00:00:00:aa:03", Type: "uap", Model: "U6-Lite", UplinkMAC: "02:00:00:00:aa:01", UplinkPort: 1},
			{MAC: "02:00:00:00:aa:02", Type: "uap", Model: "U6-Lite", UplinkMAC: "02:00:00:00:aa:01", UplinkPort: 2},
		},
	}
	reps := EvaluateAllInfra(Input{Snapshot: snap})
	var aps []InfraReport
	for _, r := range reps {
		if r.Scope == "AP" {
			aps = append(aps, r)
		}
	}
	if len(aps) != 2 {
		t.Fatalf("expected 2 AP infra reports for duplicate-named APs, got %d: %+v", len(aps), aps)
	}
	if aps[0].TargetID != "02:00:00:00:aa:02" || aps[1].TargetID != "02:00:00:00:aa:03" {
		t.Fatalf("expected deterministic MAC tie-break ordering, got %+v", aps)
	}
}

// TestExpectedP2PAndVPNForwardsNotFlaggedAsUrgent verifies that intentionally
// public P2P peering ports (such as Ethereum DevP2P 30303) and VPN endpoints
// (such as WireGuard 51820) are not flagged as Fix now actions on their own,
// while a real unauthenticated grant or CVE on that port still surfaces.
func TestExpectedP2PAndVPNForwardsNotFlaggedAsUrgent(t *testing.T) {
	node := client("eth-node", "192.0.2.90", "lan")
	node.MAC = "02:00:00:00:01:90"
	snap := &unifi.Snapshot{
		Networks: []unifi.Network{network("lan")},
		Clients:  []unifi.Client{node},
		PortForwards: []unifi.PortForward{
			{ID: "pf-eth", Name: "Ethereum Execution DevP2P", Enabled: true, Proto: "tcp_udp", DstPort: "30303", FwdIP: node.IP, FwdPort: "30303", Src: "any"},
			{ID: "pf-consensus", Name: "Ethereum Consensus LibP2P", Enabled: true, Proto: "tcp_udp", DstPort: "9000", FwdIP: node.IP, FwdPort: "9000", Src: "any"},
			{ID: "pf-wg", Name: "WireGuard VPN", Enabled: true, Proto: "udp", DstPort: "51820", FwdIP: node.IP, FwdPort: "51820", Src: "any"},
		},
	}
	in := Input{
		Snapshot: snap,
		Assets:   map[string]classify.AssetProfile{node.MAC: {Tier: classify.TierHigh}},
	}
	clean := Evaluate(in)
	for _, a := range clean.Actions {
		if a.ID == "act:wan-pf:pf-eth" || a.ID == "act:wan-pf:pf-consensus" || a.ID == "act:wan-pf:pf-wg" {
			t.Fatalf("clean expected-p2p/vpn forward should not be flagged as an urgent action: %+v", a)
		}
	}

	// If an exact remote CVE affects that forwarded port, closing/patching must still surface.
	in.CVEMatches = []cve.Match{
		{
			Confidence: cve.ConfidenceExact,
			Record:     cve.Record{ID: "CVE-2025-30303", Severity: checks.SeverityCritical, AttackVector: "N", KEV: true},
			Product:    cve.Product{Label: "Geth", HostIP: node.IP, HighConfidence: true, Ports: []cve.EndpointPort{{Transport: "tcp", Port: 30303}}},
		},
	}
	vuln := Evaluate(in)
	exp := exposure(t, vuln, Internet, node.MAC, "CVE-2025-30303")
	if exp.Priority != P1 || exp.Lane != LaneFixNow {
		t.Fatalf("real CVE on forwarded P2P port must still surface as P1 Fix now, got %+v", exp)
	}
	patch := "act:patch:CVE-2025-30303:" + node.MAC
	if !slices.ContainsFunc(vuln.Simulation.Edges, func(e SimEdge) bool {
		return e.Tier == "wan" && e.To == node.MAC && slices.Contains(e.CutIDs, patch) && slices.Contains(e.CutIDs, "act:wan-pf:pf-eth")
	}) {
		t.Fatal("the vulnerable peering listener must be containable by patching it or closing its forward")
	}
}

// TestSimulationParallelCuts ensures each route carries only its own remedies.
// A second listener or publication must survive a cut to the first.
func TestSimulationParallelCuts(t *testing.T) {
	src := client("guest", "192.0.2.10", "guest")
	dst := client("storage", "198.51.100.10", "storage")
	in := Input{Snapshot: &unifi.Snapshot{
		Networks: []unifi.Network{network("guest"), network("storage")},
		Clients:  []unifi.Client{src, dst}, FirewallPolicies: []unifi.FirewallPolicy{allow("guest", "storage")},
		PortForwards:     []unifi.PortForward{{ID: "web", Enabled: true, FwdIP: dst.IP, DstPort: "9443", FwdPort: "443", Proto: "tcp"}},
		PublishedTunnels: []unifi.PublishedTunnel{{Provider: "relay", Hostname: "files.example", BackendIP: dst.IP, BackendPort: 443, AccessPolicy: "public"}},
	}, NetCfg: config.NetworkConfig{IsolationPolicy: config.IsolationIntent{GuestVLANs: []string{"guest"}}}}
	observed(&in, dst, 443, checks.GrantControl)
	observed(&in, dst, 8080, checks.GrantPivot)
	r := Evaluate(in)
	sim := r.Simulation
	if sim == nil || len(sim.Nodes) != 2 {
		t.Fatalf("missing inventory: %+v", sim)
	}
	if n := sim.Nodes[0]; n.ID != "storage" || n.EntityID != "host:ip/"+dst.IP || n.EntryExposure != "WAN TCP/9443" || n.InternetState == "" {
		t.Fatal(n)
	}
	want := map[string]string{
		"act:wan-pf:web": "act:wan-service:storage:tcp/443",
		"act:published-tunnel:relay:files.example": "act:wan-service:storage:tcp/443",
		"act:check:control-storage:storage:443":    "act:vlan-egress:guest->storage",
		"act:check:pivot-storage:storage:8080":     "act:vlan-egress:guest->storage",
	}
	for _, e := range sim.Edges {
		for _, id := range e.CutIDs {
			action(t, r, id)
		}
		if e.To != dst.ID {
			continue
		}
		for id, boundary := range want {
			if !slices.Contains(e.CutIDs, id) {
				continue
			}
			if len(e.CutIDs) != 2 || !slices.Contains(e.CutIDs, boundary) {
				t.Fatalf("wrong route remedies: %+v", e)
			}
			if strings.HasPrefix(id, "act:check:") {
				if e.Tier != "takeover" || e.From != src.ID {
					t.Fatal(e)
				}
			} else if e.Tier != "wan" || e.From != "internet" {
				t.Fatal(e)
			}
			delete(want, id)
		}
	}
	if len(want) > 0 {
		t.Fatalf("missing independently cuttable paths: %+v", want)
	}
	slices.Reverse(in.Snapshot.Clients)
	slices.Reverse(in.Findings)
	if !reflect.DeepEqual(sim, Evaluate(in).Simulation) {
		t.Fatal("inventory order changed the simulation")
	}
}

// TestSystemWireGuardGatewayRule distinguishes UniFi's VPN listener from a
// user rule with the same name and preserves confirmed findings on its port.
func TestSystemWireGuardGatewayRule(t *testing.T) {
	d := unifi.Device{MAC: "02:00:00:00:00:01", Name: "Router", Type: "udm", IP: "192.0.2.1"}
	p := allow("External", "Gateway")
	p.ID, p.Name, p.Origin, p.Protocol = "vpn", "Allow WireGuard VPN", "SYSTEM_DEFINED", "udp"
	p.Destination.AnyPort = false
	p.Destination.Ports = []int{51820}
	in := Input{Snapshot: &unifi.Snapshot{Devices: []unifi.Device{d}, FirewallPolicies: []unifi.FirewallPolicy{p}}}
	// A configuration review on this port is not proof of anonymous access.
	gw := risk.NewOracle(in.Snapshot, in.NetCfg).DeviceClient(d)
	gw.ID = "gateway"
	in.Findings = []checks.Finding{{CheckID: "config-review", Client: gw, Port: 51820, Transport: "udp", ObservedIPs: []string{d.IP}}}
	r := Evaluate(in)
	for _, a := range r.Actions {
		if a.ID == "act:gateway-local:vpn" {
			t.Fatal(a)
		}
	}
	for _, e := range r.Simulation.Edges {
		if e.Tier == "wan" {
			t.Fatal(e)
		}
	}
	user := p
	user.ID, user.Origin = "custom", "USER_DEFINED"
	in.Snapshot.FirewallPolicies = append(in.Snapshot.FirewallPolicies, user)
	action(t, Evaluate(in), "act:gateway-local:custom")
	in.Snapshot.FirewallPolicies = in.Snapshot.FirewallPolicies[:1]
	observed(&in, gw, 51820, checks.GrantControl)
	in.Findings[len(in.Findings)-1].Transport = "udp"
	r = Evaluate(in)
	if x := exposure(t, r, Internet, d.MAC, "control"); x.State != "exposed" {
		t.Fatal(x)
	}
	routeID := "act:gateway-local:vpn"
	action(t, r, routeID)
	if !slices.ContainsFunc(r.Simulation.Edges, func(e SimEdge) bool {
		return e.Tier == "wan" && e.To == d.MAC && slices.Contains(e.CutIDs, routeID) && slices.Contains(e.CutIDs, "act:check:control-gateway:"+d.MAC+":51820:udp")
	}) {
		t.Fatalf("missing confirmed WAN path: %+v", r.Simulation.Edges)
	}
}

// TestGatewayControlTraffic keeps built-in gateway services out of the action
// queue while preserving an independent user publication on the same gateway.
// Built-in control traffic leaves the gateway contained, and a built-in VPN does not.
func TestGatewayControlTraffic(t *testing.T) {
	gw := unifi.Device{Type: "udm", MAC: "02:00:00:00:00:01", IP: "2001:db8::1"}
	s := &unifi.Snapshot{Devices: []unifi.Device{gw}}
	rule := func(name, origin, proto string, port int) unifi.FirewallPolicy {
		p := allow("External", "Gateway")
		p.ID, p.Name, p.Origin, p.IPVersion, p.Protocol = name, name, origin, "ipv6", proto
		if port != 0 {
			p.Destination.AnyPort, p.Destination.Ports = false, []int{port}
		}
		return p
	}
	s.FirewallPolicies = []unifi.FirewallPolicy{
		rule("Allow DHCPv6", "SYSTEM_DEFINED", "udp", 547),
		rule("Allow Neighbor Solicitations", "SYSTEM_DEFINED", "icmpv6", 0),
	}
	s.Visibility = &unifi.SiteVisibility{GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true}
	in := Input{Snapshot: s, Assets: map[string]classify.AssetProfile{gw.MAC: {Tier: classify.TierCrown}}}
	if x := exposure(t, Evaluate(in), Internet, gw.MAC, "network access"); x.State != "contained" {
		t.Fatalf("gateway with only IPv6 control traffic: %+v", x)
	}
	s.FirewallPolicies = append(s.FirewallPolicies, rule("Allow WireGuard VPN", "SYSTEM_DEFINED", "udp", 51820))
	if slices.ContainsFunc(Evaluate(in).Exposures, func(x Exposure) bool { return x.Entry == Internet && x.Asset == gw.MAC && x.State == "contained" }) {
		t.Fatal("published VPN reported as contained")
	}
	s.FirewallPolicies = append(s.FirewallPolicies, rule("Allow Return Traffic", "SYSTEM_DEFINED", "all", 0), rule("Secure Shell", "USER_DEFINED", "all", 0))
	r := Evaluate(in)
	for _, a := range r.Actions {
		if strings.HasPrefix(a.ID, "act:gateway-local:Allow ") {
			t.Errorf("system gateway control traffic produced an action: %+v", a)
		}
	}
	if a := action(t, r, "act:gateway-local:Secure Shell"); a.Lane != LaneFixNow || a.HighestTierReduced != P1 {
		t.Fatal(a)
	}
	in.CVEMatches = []cve.Match{{
		Confidence: cve.ConfidenceExact, Record: cve.Record{ID: "CVE-example", AttackVector: "N", KEV: true},
		Product: cve.Product{HostIP: gw.IP, Ports: []cve.EndpointPort{{Transport: "udp", Port: 547}}},
	}}
	r = Evaluate(in)
	if x := exposure(t, r, Internet, gw.MAC, "CVE-example"); x.State != "exposed" {
		t.Fatal(x)
	}
	if !slices.ContainsFunc(r.Simulation.Edges, func(e SimEdge) bool {
		return e.Tier == "wan" && e.To == gw.MAC && slices.Contains(e.CutIDs, "act:gateway-local:Allow DHCPv6") && slices.Contains(e.CutIDs, "act:patch:CVE-example:"+gw.MAC)
	}) {
		t.Fatalf("missing confirmed DHCPv6 finding: %+v", r.Simulation.Edges)
	}
}

// routedSimulation gives each listener a real inter-VLAN path and a ranked boundary action.
func routedSimulation() (Input, unifi.Client, unifi.Client) {
	src, dst := client("guest", "192.0.2.1", "guest"), client("service", "198.51.100.1", "lan")
	in := Input{Snapshot: &unifi.Snapshot{Networks: []unifi.Network{network("guest"), network("lan")},
		Clients: []unifi.Client{src, dst}, FirewallPolicies: []unifi.FirewallPolicy{allow("guest", "lan")}},
		NetCfg: config.NetworkConfig{IsolationPolicy: config.IsolationIntent{GuestVLANs: []string{"guest"}}}}
	return in, src, dst
}

// TestSimulationProtocolGrants keeps a remedy for each recognized protocol. Protocol
// identity and an anonymous reply leave control conditional, and a configure grant rates
// as low difficulty and adds no simulated route.
func TestSimulationProtocolGrants(t *testing.T) {
	in, src, dst := routedSimulation()
	in.Assets = map[string]classify.AssetProfile{dst.ID: {Tier: classify.TierCrown}}
	in.Profiles = []probe.HostProfile{{Client: dst, ProbeIP: dst.IP, Services: []probe.Service{
		{Protocol: "modbus", Port: 502, State: probe.ServiceStateObservedProtocol, AnonymousAccess: true},
		{Protocol: "upnp", Port: 1900, Transport: "udp", State: probe.ServiceStateObservedProtocol},
	}}}
	r := Evaluate(in)
	action(t, r, "act:service:service:udp/1900")
	if x := exposure(t, r, TrustedLAN, dst.ID, "configure"); x.State != "exposed" || x.Difficulty != DifficultyLow || x.Priority != P3 || x.Lane != LaneReduceExposure {
		t.Errorf("UPnP configuration access: %+v", x)
	}
	if x := exposure(t, r, TrustedLAN, dst.ID, "control"); x.State != "needs-verification" {
		t.Errorf("protocol identity and an anonymous reply give control state %q", x.State)
	}
	id := "act:service:service:tcp/502"
	action(t, r, id)
	var routes []SimEdge
	for _, e := range r.Simulation.Edges {
		if e.From == src.ID && e.To == dst.ID {
			routes = append(routes, e)
		}
	}
	if len(routes) != 1 || routes[0].Tier != "likely" || routes[0].Label != "Conditional control - tcp/502" || !slices.Contains(routes[0].CutIDs, id) {
		t.Errorf("want only a conditional control route for %s, got %+v", id, routes)
	}
}

// TestSimulationCVEImpact keeps the patch for every version-matched advisory. Each one adds
// a likely control path, cut by individual and bundled patches, unless its vector rates
// integrity impact as none or low.
func TestSimulationCVEImpact(t *testing.T) {
	in, src, dst := routedSimulation()
	for _, r := range []cve.Record{
		{ID: "CVE-dos", CVSSVector: "CVSS:3.1/AV:N/C:N/I:N/A:H"},
		{ID: "CVE-dos-trailing", CVSSVector: "CVSS:3.1/AV:N/A:H/C:N/I:N"},
		{ID: "CVE-dos-v4", CVSSVector: "CVSS:4.0/AV:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"},
		{ID: "CVE-disclosure", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
		{ID: "CVE-low-integrity", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"},
		{ID: "CVE-subsequent", CVSSVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:H/SI:H/SA:H"},
		{ID: "CVE-low-v4", CVSSVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:H/SA:H"},
		{ID: "CVE-dos-v2", CVSSVector: "(AV:N/AC:L/Au:N/C:N/I:N/A:C)"},
		{ID: "CVE-no-vector", KEV: true},
		{ID: "CVE-control", CVSSVector: "CVSS:3.1/AV:N/C:N/I:H/A:H"},
		{ID: "CVE-control-v4", CVSSVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N"},
		{ID: "CVE-admin", PrivilegesRequired: "H", CVSSVector: "CVSS:3.1/AV:N/PR:H/UI:N/C:H/I:H/A:H"},
		{ID: "CVE-click", UserInteraction: "R", CVSSVector: "CVSS:3.1/AV:N/PR:N/UI:R/C:H/I:H/A:H"},
		{ID: "CVE-single-auth", CVSSVector: "(AV:N/AC:L/Au:S/C:C/I:C/A:C)", KEV: true},
		{ID: "CVE-multiple-auth", CVSSVector: "AV:N/AC:L/Au:M/C:P/I:P/A:P"},
		{ID: "CVE-no-auth", CVSSVector: "AV:N/AC:L/Au:N/C:C/I:C/A:C"},
	} {
		r.Severity = checks.SeverityHigh
		if r.CVSSVector != "" {
			r.AttackVector = "N"
		}
		in.CVEMatches = append(in.CVEMatches, cve.Match{Confidence: cve.ConfidenceExact, Record: r,
			Product: cve.Product{HostIP: dst.IP, Label: "Web service", Version: "1.0", Ports: []cve.EndpointPort{{Transport: "tcp", Port: 8000}}}})
	}
	report := Evaluate(in)
	for _, m := range in.CVEMatches {
		action(t, report, "act:patch:"+m.Record.ID+":service")
	}
	want := map[string]string{"CVE-control": "likely", "CVE-control-v4": "likely", "CVE-admin": "likely", "CVE-click": "likely",
		"CVE-single-auth": "likely", "CVE-multiple-auth": "likely", "CVE-no-auth": "likely", "CVE-no-vector": "likely"}
	for _, e := range report.Simulation.Edges {
		if e.From != src.ID || e.To != dst.ID {
			continue
		}
		id := strings.TrimSuffix(e.Label, " (version matched, control unproven) - tcp/8000")
		if e.Tier != want[id] || !slices.Contains(e.CutIDs, "act:patch:"+id+":service") ||
			!slices.Contains(e.CutIDs, "act:patch-product:web-service:service") {
			t.Errorf("unexpected CVE path or missing patch: %+v", e)
		}
		delete(want, id)
	}
	if len(want) != 0 {
		t.Fatal("missing CVE paths", want)
	}
	for mode, reach := range map[SimulationMode]int{ModeProven: 0, ModeRealistic: 1, ModeWorstCase: 1} {
		sim, ok := report.Simulation.SimulateHost(src.ID, mode, nil)
		if !ok || sim.TotalReach != reach {
			t.Errorf("%s reaches %d hosts, want %d", mode, sim.TotalReach, reach)
		}
	}
}

// TestSSHClientAdvisories keeps client tools out of inbound paths in every mode.
func TestSSHClientAdvisories(t *testing.T) {
	in, src, dst := routedSimulation()
	ssh := cve.Product{Label: "OpenSSH", Source: "ssh-banner", HostIP: dst.IP, Ports: []cve.EndpointPort{{Transport: "tcp", Port: 22}}}
	for _, version := range []string{"8.9p1", ""} {
		ssh.Version = version
		in.CVEMatches = []cve.Match{{Product: ssh, ClientOnly: true, Confidence: cve.ConfidencePotential,
			Record: cve.Record{ID: "CVE-2023-38408", Severity: checks.SeverityCritical, AttackVector: "N", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}}
		r := Evaluate(in)
		for _, e := range r.Simulation.Edges {
			if e.From == src.ID && e.To == dst.ID && strings.Contains(e.Label, "CVE") {
				t.Errorf("SSH client advisory produced an inbound edge: %+v", e)
			}
		}
		for _, a := range r.Actions {
			if strings.Contains(a.ID, "CVE-2023-38408") || strings.HasPrefix(a.Title, "Verify OpenSSH patches") {
				t.Errorf("SSH client advisory produced a listener action: %+v", a)
			}
		}
	}
	ssh.Version = "8.9p1"
	in.CVEMatches = append(in.CVEMatches, cve.Match{Product: ssh, Confidence: cve.ConfidenceExact,
		Record: cve.Record{ID: "CVE-2024-6387", Severity: checks.SeverityHigh, AttackVector: "N", CVSSVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}})
	if !slices.ContainsFunc(Evaluate(in).Simulation.Edges, func(e SimEdge) bool {
		return e.From == src.ID && e.To == dst.ID && e.Tier == "likely" && e.Label == "CVE-2024-6387 (version matched, control unproven) - tcp/22"
	}) {
		t.Fatal("missing inbound edge for the sshd advisory")
	}
}

// TestSimulationConditionalGrants retains the boundary fix even when a read-only
// check cannot establish whether the listener will authorize a control request.
func TestSimulationConditionalGrants(t *testing.T) {
	in, src, dst := routedSimulation()
	catalog, err := checks.LoadFromFS(builtinchecks.BuiltinFS)
	if err != nil {
		t.Fatal(err)
	}
	in.Checks = catalog
	peer := client("peer", "198.51.100.2", "lan")
	dst.ESSID, dst.APMAC = "Home", "02:00:00:00:00:01"
	peer.ESSID, peer.APMAC = dst.ESSID, dst.APMAC
	in.Snapshot.Clients = []unifi.Client{src, dst, peer}
	in.Snapshot.WLANs = []unifi.WLANConfig{{Name: dst.ESSID, NetworkName: dst.NetworkName, Enabled: true}}
	in.Findings = []checks.Finding{
		{Client: dst, CheckID: "UB-2026-0039", Port: 56747},
		{Client: dst, CheckID: "UB-0019", Port: 623},
		{Client: dst, CheckID: "UB-2026-0001", Port: 443},
		{Client: dst, CheckID: "UB-0012", Port: 161},
		{Client: dst, CheckID: "UB-0015", Port: 1900},
		{Client: dst, CheckID: "UB-2026-0022", Port: 51826},
		{Client: dst, CheckID: "UB-2026-0063", Title: "Unauthenticated Roku External Control Protocol (ECP)", Port: 8060},
	}
	want := map[string]string{
		"Conditional control (Zehnder ComfoConnect) - tcp/56747": "act:check:UB-2026-0039:service:56747",
		"Conditional control (IPMI) - udp/623":                   "act:check:UB-0019:service:623:udp",
		"Conditional control (MegaRAC) - tcp/443":                "act:check:UB-2026-0001:service:443",
		"Conditional control (Roku ECP) - tcp/8060":              "act:check:UB-2026-0063:service:8060",
	}
	r := Evaluate(in)
	if !slices.ContainsFunc(r.Simulation.Edges, func(e SimEdge) bool {
		return e.From == peer.ID && e.To == dst.ID && e.Tier == "likely" && e.Label == "Conditional control (HomeKit) - tcp/51826"
	}) {
		t.Error("missing same-network HomeKit pairing route")
	}
	boundary := "act:vlan-egress:guest->lan"
	action(t, r, boundary)
	for _, e := range r.Simulation.Edges {
		if e.From != src.ID || e.To != dst.ID || e.Tier == "pivot" {
			continue
		}
		if e.Tier != "likely" || !slices.Equal(e.RiskIDs, []string{want[e.Label]}) || !slices.Equal(e.CutIDs, []string{boundary}) {
			t.Errorf("unexpected conditional path: %+v", e)
		}
		delete(want, e.Label)
	}
	if len(want) != 0 {
		t.Fatal("missing conditional paths", want)
	}
}

// TestRankedHomeKitProximity checks that only a local peer can earn pairing exposure.
func TestRankedHomeKitProximity(t *testing.T) {
	in, src, dst := routedSimulation()
	catalog, err := checks.LoadFromFS(builtinchecks.BuiltinFS)
	if err != nil {
		t.Fatal(err)
	}
	in.Checks = catalog
	in.Assets = map[string]classify.AssetProfile{dst.ID: {Tier: classify.TierHigh}}
	boundary := "act:vlan-egress:guest->lan"
	before := action(t, Evaluate(in), boundary)
	in.Findings = []checks.Finding{{Client: dst, CheckID: "UB-2026-0022", Port: 51826}}
	r := Evaluate(in)
	for _, e := range r.Exposures {
		if e.Entry == AssumeBreach && e.Asset == dst.ID && (e.Consequence == "control" || e.Consequence == "configure") {
			t.Errorf("guest reached a local HomeKit grant: %+v", e)
		}
	}
	if after := action(t, r, boundary); after.PairsByTier != before.PairsByTier {
		t.Errorf("HomeKit changed guest boundary credit from %v to %v", before.PairsByTier, after.PairsByTier)
	}

	src.NetworkID, src.NetworkName = dst.NetworkID, dst.NetworkName
	src.ESSID, dst.ESSID = "Home", "Home"
	src.APMAC, dst.APMAC = "02:00:00:00:00:01", "02:00:00:00:00:01"
	in.Snapshot.Clients = []unifi.Client{src, dst}
	in.Snapshot.WLANs = []unifi.WLANConfig{{Name: dst.ESSID, NetworkName: dst.NetworkName, Enabled: true}}
	in.NetCfg.IsolationPolicy.GuestVLANs = []string{dst.NetworkName}
	in.Findings[0].Client = dst
	r = Evaluate(in)
	for _, effect := range []string{"control", "configure"} {
		if e := exposure(t, r, AssumeBreach, dst.ID, effect); e.State != "needs-verification" {
			t.Errorf("unexpected local pairing exposure: %+v", e)
		}
	}
}

// TestReflectedHomeKitProximity checks that only a direct answer puts pairing
// on the trusted LAN's verification list.
func TestReflectedHomeKitProximity(t *testing.T) {
	in, accessory, reflector := routedSimulation()
	catalog, err := checks.LoadFromFS(builtinchecks.BuiltinFS)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(catalog, func(c *checks.Check) bool { return c.ID == "UB-2026-0022" })
	if i < 0 {
		t.Fatal("missing HomeKit check")
	}
	in.Checks = []*checks.Check{catalog[i]}
	hp := probe.HostProfile{Client: accessory, MDNSServices: []probe.MDNSService{{
		Type: "_hap._tcp", TXT: []string{"sf=1"}, Port: 51826, Transport: "tcp",
		TargetIPs: []string{accessory.IP}, ResponderIP: reflector.IP, Reflected: true, TrustedReflector: true,
	}}}
	in.Profiles = []probe.HostProfile{hp}
	runner := checks.NewRunner(in.Checks, 1)
	in.Findings = runner.RunHost(t.Context(), in.Profiles[0])
	if len(in.Findings) != 1 || !slices.Equal(in.Findings[0].ObservedIPs, []string{accessory.IP}) {
		t.Fatalf("expected a reflected finding for the guest accessory, got %+v", in.Findings)
	}
	for _, e := range Evaluate(in).Exposures {
		if e.Entry == TrustedLAN && e.Asset == accessory.ID && (e.Consequence == "configure" || e.Consequence == "control") {
			t.Errorf("reflected advertisement granted local pairing access: %+v", e)
		}
	}
	md := &in.Profiles[0].MDNSServices[0]
	md.ResponderIP, md.Reflected, md.TrustedReflector = accessory.IP, false, false
	in.Findings = runner.RunHost(t.Context(), in.Profiles[0])
	r := Evaluate(in)
	for _, effect := range []string{"configure", "control"} {
		if e := exposure(t, r, TrustedLAN, accessory.ID, effect); e.State != "needs-verification" {
			t.Errorf("direct answer: want pairing verification, got %+v", e)
		}
	}
}

// TestSimulationPotentialCVEs binds each product once per reachable listener.
// Advertisements and configured forwards alone cannot make a quiet appliance reachable.
func TestSimulationPotentialCVEs(t *testing.T) {
	in, src, dst := routedSimulation()
	dst.Name = "HP LaserJet M453"
	in.Snapshot.Clients[1] = dst
	hp := probe.HostProfile{Client: dst, ProbeIP: dst.IP, Services: []probe.Service{
		{State: probe.ServiceStateAdvertisedService, Protocol: "http", Port: 80},
	}}
	in.Snapshot.PortForwards = []unifi.PortForward{{ID: "printer", Enabled: true, Proto: "tcp", FwdIP: dst.IP, FwdPort: "9100", DstPort: "9100"}}
	appliance := cve.Product{Label: "HP LaserJet M453", Source: "hostname", HostIP: dst.IP}
	const vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	for i := range 7 {
		in.CVEMatches = append(in.CVEMatches, cve.Match{Product: appliance, Confidence: cve.ConfidencePotential,
			Record: cve.Record{ID: "CVE-printer-" + strconv.Itoa(i), AttackVector: "N", Severity: checks.SeverityCritical, CVSSVector: vector}})
	}
	web := client("web", "198.51.100.2", "lan")
	in.Snapshot.Clients = append(in.Snapshot.Clients, web)
	bound := cve.Product{Label: "Nginx", HostIP: web.IP, Ports: []cve.EndpointPort{{Transport: "tcp", Port: 9443}}}
	in.CVEMatches = append(in.CVEMatches, cve.Match{Product: bound, Confidence: cve.ConfidencePotential,
		Record: cve.Record{ID: "CVE-web", KEV: true, Severity: checks.SeverityHigh}})
	for _, tc := range []struct {
		version    string
		port       int
		confidence cve.Confidence
	}{
		{"10.2p1", 22, cve.ConfidencePotential},
		{"7.4p1", 2222, cve.ConfidenceVersionAmbiguous},
	} {
		in.CVEMatches = append(in.CVEMatches, cve.Match{Confidence: tc.confidence,
			Product: cve.Product{Label: "OpenSSH", HostIP: web.IP, Version: tc.version, Ports: []cve.EndpointPort{{Port: tc.port}}},
			Record:  cve.Record{ID: "CVE-ssh", AttackVector: "N", Severity: checks.SeverityCritical, CVSSVector: "AV:N/AC:L/Au:N/C:C/I:C/A:C"}})
	}
	in.CVEMatches = append(in.CVEMatches, cve.Match{Confidence: cve.ConfidencePotential,
		Product: cve.Product{Label: "Ollama", Source: "hostname", HostIP: web.IP},
		Record:  cve.Record{ID: "CVE-ollama", AttackVector: "N", Severity: checks.SeverityCritical, CVSSVector: vector}})
	for _, r := range []cve.Record{
		{ID: "CVE-local", KEV: true, AttackVector: "L", CVSSVector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},
		{ID: "CVE-high", Severity: checks.SeverityHigh, AttackVector: "N", CVSSVector: vector},
		{ID: "CVE-dos", KEV: true, AttackVector: "N", CVSSVector: "CVSS:3.1/AV:N/C:N/I:N/A:H"},
		{ID: "CVE-unspecified", Severity: checks.SeverityCritical},
	} {
		product := bound
		product.Label = r.ID
		in.CVEMatches = append(in.CVEMatches, cve.Match{Product: product, Confidence: cve.ConfidencePotential, Record: r})
	}
	for _, tc := range []struct {
		name       string
		open, want []int
	}{
		{"preferred", []int{9100, 443, 631, 2222}, []int{443, 631, 9100}},
		{"unrelated listeners", []int{22, 2222, 9999}, nil},
		{"no observation", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hp.OpenPorts = tc.open
			in.Profiles = []probe.HostProfile{hp}
			want := []string{"Potential known-exploited CVEs (Nginx) - tcp/9443", "Potential critical CVEs (OpenSSH) (upstream version matched, patch status and control unproven) - tcp/2222"}
			for _, port := range tc.want {
				want = append(want, "Potential critical CVEs (HP LaserJet M453) - tcp/"+strconv.Itoa(port))
			}
			slices.Sort(want)
			var got []string
			for _, e := range Evaluate(in).Simulation.Edges {
				if e.From == src.ID && e.Tier != "pivot" {
					tier := "worst"
					if strings.Contains(e.Label, "(OpenSSH)") {
						tier = "likely"
					}
					ids := []string{"act:patch-product:hp-laserjet-m453:" + dst.ID}
					switch {
					case strings.Contains(e.Label, "(OpenSSH)"):
						ids = []string{"act:patch-product:openssh:" + web.ID, "act:patch:CVE-ssh:" + web.ID}
					case strings.Contains(e.Label, "(Nginx)"):
						ids = []string{"act:patch-product:nginx:" + web.ID, "act:patch:CVE-web:" + web.ID}
					}
					if e.Tier != tier || !slices.Equal(e.RiskIDs, ids) {
						t.Fatal(e)
					}
					got = append(got, e.Label)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
		})
	}
	// Allow only IPP so a management-port pivot cannot account for this path.
	policy := &in.Snapshot.FirewallPolicies[0]
	policy.Protocol, policy.Destination.AnyPort, policy.Destination.Ports = "tcp", false, []int{631}
	in.Profiles[0].OpenPorts = []int{443, 631}
	var paths []string
	r := Evaluate(in)
	for _, e := range r.Simulation.Edges {
		if e.From == src.ID && e.To == dst.ID && e.Tier == "worst" {
			paths = append(paths, e.Label)
		}
	}
	if !slices.Equal(paths, []string{"Potential critical CVEs (HP LaserJet M453) - tcp/631"}) {
		t.Fatal("unexpected permitted listeners", paths)
	}
	if a := action(t, r, "act:verify:unversioned:service:hp-laserjet-m453"); a.Lane != LaneVerify {
		t.Fatal(a)
	}
	for _, mode := range []SimulationMode{ModeRealistic, ModeWorstCase} {
		sim, ok := r.Simulation.SimulateHost(src.ID, mode, nil)
		reached := slices.ContainsFunc(sim.Paths, func(p HostBlastPath) bool { return p.Target.ID == dst.ID })
		if !ok || reached != (mode == ModeWorstCase) {
			t.Errorf("%s reached unversioned printer: %t", mode, reached)
		}
	}
}

// TestWorkstationHostnameCVE keeps a software name from claiming workstation listeners.
func TestWorkstationHostnameCVE(t *testing.T) {
	in, src, dst := routedSimulation()
	dst.Name = "thinkpad-homeassistant"
	in.Snapshot.Clients[1] = dst
	in.CVEMatches = []cve.Match{{Confidence: cve.ConfidencePotential,
		Product: cve.Product{Label: "Home Assistant", Source: "hostname", HostIP: dst.IP},
		Record:  cve.Record{ID: "CVE-example", AttackVector: "N", Severity: checks.SeverityCritical, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}}
	for _, port := range []int{22, 443} {
		in.Profiles = []probe.HostProfile{{Client: dst, ProbeIP: dst.IP, OpenPorts: []int{port}}}
		if role := classify.ClientRoles(in.Snapshot, in.Profiles)[dst.ID]; role.Category != classify.CategoryPersonal {
			t.Fatalf("expected a personal workstation, got %+v", role)
		}
		for _, e := range Evaluate(in).Simulation.Edges {
			if e.From == src.ID && e.To == dst.ID && strings.Contains(e.Label, "CVE") {
				t.Errorf("hostname fingerprint borrowed port %d: %+v", port, e)
			}
		}
	}
}

// TestSimulationIPv6Listeners lets policy reach one of two addresses on the
// same host so a service or CVE attributed to the wrong listener changes the map.
func TestSimulationIPv6Listeners(t *testing.T) {
	in, src, dst := routedSimulation()
	dst.Name = "HP LaserJet M453"
	first, second := "2001:db8:2::1", "2001:db8:2::2"
	src.IP, dst.IPv6 = "2001:db8:1::1", []string{first, second}
	in.Snapshot.Clients = []unifi.Client{src, dst}
	in.Profiles = []probe.HostProfile{{Client: dst, ProbeIP: first, OpenPorts: []int{443}, Services: []probe.Service{
		{Port: 502, Protocol: "http", AddressFamily: "ipv6"},
	}}}
	probe.ApplyPassiveFlows(in.Profiles, []probe.PassiveFlowRecord{
		{Direction: "hosted", LocalIP: second, Port: 502, Transport: "tcp", Protocol: "modbus"},
		{Direction: "hosted", LocalIP: second, Port: 631, Transport: "tcp", Protocol: "ipp"},
	})
	for _, p := range []cve.Product{
		{Label: "HP LaserJet M453", HostIP: first, Source: "hostname"},
		{Label: "Nginx", HostIP: second, Ports: []cve.EndpointPort{{Port: 9443}}},
	} {
		in.CVEMatches = append(in.CVEMatches, cve.Match{Product: p, Confidence: cve.ConfidencePotential,
			Record: cve.Record{ID: "CVE-example", AttackVector: "N", Severity: checks.SeverityCritical, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}})
	}
	for _, tc := range []struct {
		ip   string
		want []string
	}{
		{first, []string{"Potential critical CVEs (HP LaserJet M453) - tcp/443"}},
		{second, []string{"Conditional control - tcp/502", "Potential critical CVEs (Nginx) - tcp/9443"}},
	} {
		allow := &in.Snapshot.FirewallPolicies[0]
		allow.IPVersion, allow.Destination.AnyTarget, allow.Destination.IPs = "ipv6", false, []string{tc.ip}
		var got []string
		for _, e := range Evaluate(in).Simulation.Edges {
			if e.From == src.ID && e.To == dst.ID && (e.Tier == "worst" || e.Tier == "likely" || e.Tier == "takeover") {
				got = append(got, e.Label)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("allow %s: got %v, want %v", tc.ip, got, tc.want)
		}
	}
}

// TestSimulationWeakAuth keeps relay and SSH authentication risks on their observed sockets.
// Unrelated SSH hygiene has its own remedy and cannot create a control path.
func TestSimulationWeakAuth(t *testing.T) {
	in, src, dst := routedSimulation()
	in.Findings = []checks.Finding{
		{Client: dst, CheckID: "NERVA-SMB-SIGNING-NOT-REQUIRED", Port: 445, BaseSeverity: checks.SeverityMedium},
		{Client: dst, CheckID: "NERVA-SSH-WEAK-KEX", Port: 2222, BaseSeverity: checks.SeverityMedium},
		{Client: dst, CheckID: "NERVA-SMB-V1-ENABLED", Port: 445, BaseSeverity: checks.SeverityMedium},
		{Client: dst, CheckID: "NERVA-SSH-WEAK-CIPHER", Port: 2222, BaseSeverity: checks.SeverityMedium},
		{Client: dst, CheckID: "NERVA-SSH-WEAK-MAC", Port: 2222, BaseSeverity: checks.SeverityLow},
	}
	for _, tc := range []struct {
		methods []string
		none    bool
		label   string
	}{
		{[]string{"password"}, false, "SSH password auth"},
		{[]string{"keyboard-interactive"}, false, "SSH interactive auth"},
		{[]string{"keyboard-interactive", "password"}, false, "SSH password auth"},
		{[]string{"publickey"}, false, ""}, {[]string{"password"}, true, ""},
	} {
		in.Profiles = []probe.HostProfile{{Client: dst, ProbeIP: dst.IP, SSH: &probe.SSHInfo{
			Port: 2222, AuthMethods: tc.methods, NoneAuthAccepted: tc.none}}}
		want := map[string][]string{
			"Unsigned SMB (relay risk) - tcp/445": {"act:check:NERVA-SMB-SIGNING-NOT-REQUIRED:service:tcp/445", "act:check-service:service:tcp/445", "act:vlan-egress:guest->lan"},
			"Weak SSH key exchange - tcp/2222":    {"act:check:NERVA-SSH-WEAK-KEX:service:tcp/2222", "act:check-service:service:tcp/2222", "act:vlan-egress:guest->lan"},
			"Legacy SMBv1 enabled - tcp/445":      {"act:check:NERVA-SMB-V1-ENABLED:service:tcp/445", "act:check-service:service:tcp/445", "act:vlan-egress:guest->lan"},
			"Weak SSH cipher - tcp/2222":          {"act:check:NERVA-SSH-WEAK-CIPHER:service:tcp/2222", "act:check-service:service:tcp/2222", "act:vlan-egress:guest->lan"},
		}
		if tc.label != "" {
			want[tc.label+" - tcp/2222"] = []string{"act:vlan-egress:guest->lan"}
		}
		for _, e := range Evaluate(in).Simulation.Edges {
			if e.From != src.ID || e.To != dst.ID || e.Tier == "pivot" {
				continue
			}
			if cuts, ok := want[e.Label]; e.Tier != "likely" || !ok || !slices.Equal(cuts, e.CutIDs) {
				t.Errorf("auth %v: unexpected path %+v", tc, e)
			}
			delete(want, e.Label)
		}
		if len(want) > 0 {
			t.Errorf("auth %v: missing paths %v", tc, want)
		}
	}
}

// TestParseSimulationMode verifies the shared API and dashboard vocabulary.
func TestParseSimulationMode(t *testing.T) {
	for raw, want := range map[string]SimulationMode{
		"": ModeRealistic, "pRoVeN": ModeProven, "REALISTIC": ModeRealistic, "worst": ModeWorstCase,
	} {
		if got, err := ParseSimulationMode(raw); err != nil || got != want {
			t.Errorf("ParseSimulationMode(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"strict", "worst-case", "typo"} {
		if _, err := ParseSimulationMode(raw); err == nil {
			t.Errorf("accepted unknown mode %q", raw)
		}
	}
}

// TestSimulateHost exercises competing witnesses, equal-length paths, cycles
// and terminal exposure before and after applying hypothetical controls.
func TestSimulateHost(t *testing.T) {
	s := Simulation{Nodes: []SimNode{
		{ID: "root", Name: "Proxy", EgressCutIDs: []string{"egress"}},
		{ID: "b", Name: "BMC", Tier: "high"}, {ID: "a"}, {ID: "server", Tier: "crown"},
		{ID: "admin"}, {ID: "local", Tier: "high"}, {ID: "unseen"}, {ID: "conditional"}, {ID: "uncertain"},
	}}
	edge := func(from, to, tier string, cuts ...string) {
		s.Edges = append(s.Edges, SimEdge{From: from, To: to, Tier: tier, CutIDs: cuts})
	}
	edge("internet", "root", "wan", "wan")
	edge("internet", "b", "wan", "other-wan")
	edge("root", "a", "likely", "auth")
	edge("root", "b", "likely", "auth")
	edge("root", "b", "takeover", "patch")
	edge("root", "server", "l2", "isolate")
	edge("a", "server", "takeover", "second")
	s.Edges = append(s.Edges, SimEdge{From: "b", To: "server", Tier: "takeover",
		Label: "Manages server", Via: "Management relationship", CutIDs: []string{"managed"}})
	edge("b", "root", "takeover")
	edge("server", "admin", "pivot", "admin-login")
	edge("admin", "local", "l2", "isolate")
	edge("local", "unseen", "takeover", "out-of-scope")
	edge("local", "unseen", "unknown-takeover", "also-out-of-scope")
	edge("root", "b", "unknown-takeover")
	edge("b", "unseen", "unknown-takeover", "verify")
	edge("a", "conditional", "unknown-likely", "conditional-rule")
	edge("admin", "uncertain", "unknown", "unknown-rule")

	for _, tc := range []struct {
		mode                            SimulationMode
		cuts                            []string
		direct, cascade, l2             int
		paths, critical, unknown, fixes []string
	}{
		{ModeProven, nil, 1, 1, 0, []string{"b", "server"}, []string{"b", "server"}, []string{"unseen"},
			[]string{"egress", "managed", "patch", "verify", "wan"}},
		{ModeRealistic, nil, 2, 1, 0, []string{"b", "a", "server"}, []string{"b", "server"}, []string{"unseen", "conditional"},
			[]string{"auth", "conditional-rule", "egress", "managed", "patch", "second", "verify", "wan"}},
		{ModeWorstCase, nil, 2, 2, 1, []string{"b", "a", "server", "admin", "local"}, []string{"b", "server", "local"}, []string{"unseen", "conditional", "uncertain"},
			[]string{"admin-login", "auth", "conditional-rule", "egress", "isolate", "managed", "patch", "second", "unknown-rule", "verify", "wan"}},
		{ModeRealistic, []string{"patch", "verify"}, 2, 1, 0, []string{"b", "a", "server"}, []string{"b", "server"}, []string{"conditional"},
			[]string{"auth", "conditional-rule", "egress", "managed", "patch", "second", "verify", "wan"}},
		{ModeRealistic, []string{"patch", "auth", "patch"}, 0, 0, 0, nil, nil, []string{"b", "server", "unseen"},
			[]string{"auth", "conditional-rule", "egress", "managed", "patch", "second", "verify", "wan"}},
	} {
		t.Run(string(tc.mode)+"/"+strings.Join(tc.cuts, "+"), func(t *testing.T) {
			before := slices.Clone(tc.cuts)
			got, ok := s.SimulateHost("root", tc.mode, tc.cuts)
			if !ok || got.Host.ID != "root" || got.Mode != tc.mode || got.PeerCount != len(s.Nodes)-1 ||
				got.DirectReach != tc.direct || got.CascadedReach != tc.cascade || got.L2Exposed != tc.l2 || got.TotalReach != len(tc.paths) {
				t.Fatalf("unexpected reach: %+v", got)
			}
			if !slices.Equal(tc.cuts, before) || !slices.Equal(got.AppliedFixes, slices.Compact(slices.Sorted(slices.Values(before)))) {
				t.Fatalf("applied fixes %v for input %v", got.AppliedFixes, tc.cuts)
			}
			var paths, critical, unknown []string
			for _, p := range got.Paths {
				paths = append(paths, p.Target.ID)
				switch p.Target.ID {
				case "b":
					wantTier := "takeover"
					if slices.Contains(tc.cuts, "patch") {
						wantTier = "likely"
					}
					if p.Tier != wantTier || p.Hop != 1 {
						t.Errorf("parallel route = %+v", p)
					}
				case "server":
					if p.From != "b" || p.FromName != "BMC" || p.Hop != 2 || p.Tier != "takeover" || p.TerminalL2 ||
						p.Label != "Manages server" || p.Via != "Management relationship" || !slices.Equal(p.CutIDs, []string{"managed"}) {
						t.Errorf("management path = %+v", p)
					}
				case "local":
					if !p.TerminalL2 || p.Tier != "l2" || p.From != "admin" || p.Hop != 4 {
						t.Errorf("terminal path = %+v", p)
					}
				}
			}
			for _, n := range got.CriticalThreatened {
				critical = append(critical, n.ID)
			}
			for _, n := range got.UnknownTargets {
				unknown = append(unknown, n.ID)
			}
			if !slices.Equal(paths, tc.paths) || !slices.Equal(critical, tc.critical) ||
				!slices.Equal(unknown, tc.unknown) || !slices.Equal(got.RelevantFixes, tc.fixes) {
				t.Errorf("paths %v, critical %v, unknown %v, relevant fixes %v", paths, critical, unknown, got.RelevantFixes)
			}
		})
	}
	empty, ok := s.SimulateHost("unseen", ModeWorstCase, nil)
	if !ok || empty.Paths == nil || empty.UnknownTargets == nil || empty.CriticalThreatened == nil || empty.RelevantFixes == nil {
		t.Errorf("isolated host: %+v", empty)
	}
	if _, ok := s.SimulateHost("absent", ModeRealistic, nil); ok {
		t.Error("simulated absent host")
	}
	t.Run("equal-tier witnesses", func(t *testing.T) {
		s := s
		s.Edges = append(slices.Clone(s.Edges), SimEdge{From: "b", To: "server", Tier: "takeover", Label: "Second witness"})
		for _, tc := range []struct {
			cuts []string
			want string
		}{{nil, "Manages server"}, {[]string{"managed"}, "Second witness"}} {
			got, _ := s.SimulateHost("b", ModeProven, tc.cuts)
			if !slices.ContainsFunc(got.Paths, func(p HostBlastPath) bool {
				return p.Target.ID == "server" && p.From == "b" && p.Label == tc.want
			}) {
				t.Errorf("fixes %v: missing witness %q in %+v", tc.cuts, tc.want, got.Paths)
			}
		}
	})
	t.Run("entry and egress", func(t *testing.T) {
		s := Simulation{
			Nodes: []SimNode{{ID: "proxy", Tier: "high", EntryExposure: "WAN TCP/443", LocalExposure: "Local LAN",
				InternetState: cloudCapable, EgressCutIDs: []string{"lan", "wifi"}}, {ID: "peer"}, {ID: "uncertain"}},
			Edges: []SimEdge{
				{From: "internet", To: "proxy", Tier: "wan", Label: "WAN TCP/22 (restricted)", CutIDs: []string{"ssh"}},
				{From: "internet", To: "proxy", Tier: "wan", Label: "WAN TCP/443", CutIDs: []string{"https"}},
				{From: "peer", To: "proxy", Tier: "takeover"},
				{From: "uncertain", To: "proxy", Tier: "unknown-takeover"},
			},
		}
		for _, tc := range []struct {
			cuts          []string
			entry, egress string
		}{
			{[]string{"https", "lan"}, "WAN TCP/22 (restricted)", cloudCapable},
			{[]string{"https", "ssh", "lan", "wifi"}, "Local LAN", localOnly},
			{nil, "WAN TCP/443", cloudCapable},
		} {
			got, _ := s.SimulateHost("proxy", ModeRealistic, tc.cuts)
			peer, _ := s.SimulateHost("peer", ModeRealistic, tc.cuts)
			uncertain, _ := s.SimulateHost("uncertain", ModeRealistic, tc.cuts)
			if len(peer.Paths) != 1 || len(peer.CriticalThreatened) != 1 || len(uncertain.UnknownTargets) != 1 {
				t.Fatal("expected proxy as a reached, critical, and unknown target")
			}
			for _, n := range []SimNode{got.Host, peer.Paths[0].Target, peer.CriticalThreatened[0], uncertain.UnknownTargets[0]} {
				if n.ID != "proxy" || n.EntryExposure != tc.entry || n.InternetState != tc.egress {
					t.Errorf("fixes %v: %s has entry %q and egress %q, want %q and %q", tc.cuts, n.ID, n.EntryExposure, n.InternetState, tc.entry, tc.egress)
				}
			}
		}
	})
}

// TestSimulationManagementControl checks that hardware ownership survives network isolation.
func TestSimulationManagementControl(t *testing.T) {
	bmc, host, vm := client("bmc", "192.0.2.1", "management"), client("server", "198.51.100.1", "servers"), client("vm", "203.0.113.1", "guests")
	in := Input{Snapshot: &unifi.Snapshot{Clients: []unifi.Client{bmc, host, vm}},
		Assets: map[string]classify.AssetProfile{"bmc": {Manages: []string{host.ID}}, "server": {Hosts: []string{vm.ID}}}}
	want := map[string]string{bmc.ID: host.ID, host.ID: vm.ID}
	for _, e := range Evaluate(in).Simulation.Edges {
		if e.Tier == "takeover" {
			if want[e.From] != e.To || len(e.CutIDs) != 0 {
				t.Error(e)
			}
			delete(want, e.From)
		}
	}
	if len(want) != 0 {
		t.Fatal("missing hardware control", want)
	}
}

// TestInventoryGrants checks that discovery can leave a conditional question
// without turning an ordinary time reply into a read-access consequence.
func TestInventoryGrants(t *testing.T) {
	catalog, err := checks.LoadFromFS(builtinchecks.BuiltinFS)
	if err != nil {
		t.Fatal(err)
	}
	cl := client("server", "192.0.2.2", "lan")
	r := Evaluate(Input{Snapshot: &unifi.Snapshot{Clients: []unifi.Client{cl}}, Checks: catalog, Findings: []checks.Finding{
		{Client: cl, CheckID: "UB-0011", ClaimKind: checks.ClaimServiceObserved, BaseSeverity: checks.SeverityInfo, Category: "service-inventory", Transport: "udp", Port: 123},
		{Client: cl, CheckID: "UB-0014", Transport: "udp", Port: 5351},
	}})
	for _, a := range r.Actions {
		if strings.Contains(a.ID, "UB-0011") || (strings.Contains(a.ID, "UB-0014") && a.Lane != LaneVerify) {
			t.Fatal(a)
		}
	}
	for _, x := range r.Exposures {
		if x.Asset == cl.ID && x.Consequence == "read" {
			t.Fatal(x)
		}
	}
	action(t, r, "act:verify:UB-0014:server:udp/5351")
}

// TestSimulationInfrastructurePaths distinguishes control of adopted equipment
// from the VLANs and client attachments each device actually serves.
func TestSimulationInfrastructurePaths(t *testing.T) {
	const gw, sw, ap, leaf = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03", "02:00:00:00:00:04"
	camera := client("camera", "192.0.2.2", "cameras")
	camera.IsWired, camera.SwitchMAC = true, leaf
	phone := client("phone", "198.51.100.2", "staff")
	phone.APMAC = ap
	s := &unifi.Snapshot{
		Devices:  []unifi.Device{{MAC: gw, Type: "udm"}, {MAC: sw, Type: "usw", UplinkMAC: gw}, {MAC: ap, Type: "uap", UplinkMAC: sw}, {MAC: leaf, Type: "usw", UplinkMAC: sw}},
		Networks: []unifi.Network{{ID: "cameras", Name: "Cameras", VLAN: "3", IsolationEnabled: true}, {ID: "staff", Name: "Staff", RouterDeviceMAC: sw}},
		Clients:  []unifi.Client{camera, phone},
	}
	edges := Evaluate(Input{Snapshot: s}).Simulation.Edges
	for _, want := range []SimEdge{
		{From: gw, To: sw, Tier: "takeover", Label: "Managed UniFi gear", Via: "Controller owns device config"},
		{From: gw, To: ap, Tier: "takeover", Label: "Managed UniFi gear", Via: "Controller owns device config"},
		{From: gw, To: camera.ID, Tier: "pivot", Label: "Routed VLAN gateway", Via: "Routes Cameras"},
		{From: sw, To: phone.ID, Tier: "pivot", Label: "Routed VLAN gateway", Via: "Routes Staff"},
		{From: sw, To: ap, Tier: "pivot", Label: "Downstream UniFi gear", Via: "Switch uplink"},
		{From: sw, To: leaf, Tier: "pivot", Label: "Downstream UniFi gear", Via: "Switch uplink"},
		{From: leaf, To: camera.ID, Tier: "pivot", Label: "Wired client", Via: "Direct switch port"},
		{From: ap, To: phone.ID, Tier: "pivot", Label: "Wireless client", Via: "Associated with AP"},
	} {
		if !slices.ContainsFunc(edges, func(e SimEdge) bool { return reflect.DeepEqual(e, want) }) {
			t.Errorf("missing infrastructure path: %+v", want)
		}
	}
	for _, e := range edges {
		if (e.From == gw && e.To == phone.ID) || (e.From == sw && e.To == camera.ID) {
			t.Errorf("indirect route reported as a direct attachment: %+v", e)
		}
	}
	const cloudKey = "02:00:00:00:00:05"
	s.Devices[0].Type = "uxg"
	s.Devices = append(s.Devices, unifi.Device{MAC: cloudKey, Type: "uck"})
	edges = Evaluate(Input{Snapshot: s}).Simulation.Edges
	if !slices.ContainsFunc(edges, func(e SimEdge) bool { return e.From == cloudKey && e.To == gw && e.Tier == "takeover" }) ||
		slices.ContainsFunc(edges, func(e SimEdge) bool { return e.From == gw && e.Tier == "takeover" }) {
		t.Error("a standalone gateway must be managed by its Cloud Key")
	}
}

// TestPublicListenerPosture checks WAN priority and simulator entry against listener evidence.
func TestPublicListenerPosture(t *testing.T) {
	cl := client("server", "192.0.2.20", "lan")
	for _, tc := range []struct {
		name             string
		port             int
		methods          []string
		open, vulnerable bool
		lane             Lane
		tier             Priority
	}{
		{"HTTP", 80, nil, false, false, LaneReduceExposure, P3}, {"HTTPS", 443, nil, false, false, LaneReduceExposure, P3},
		{"vulnerable HTTPS", 443, nil, false, true, LaneFixNow, P1}, {"SSH key", 22, []string{"publickey"}, false, false, LaneReduceExposure, P3},
		{"SSH password", 22, []string{"publickey", "password"}, false, false, LaneFixNow, P1}, {"SSH interactive", 22, []string{"keyboard-interactive"}, false, false, LaneFixNow, P1},
		{"SSH advertised none", 22, []string{"none"}, false, false, LaneReduceExposure, P3}, {"SSH none", 22, nil, true, false, LaneFixNow, P1}, {"SSH unknown", 22, nil, false, false, LaneReduceExposure, P3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := strconv.Itoa(tc.port)
			pf := unifi.PortForward{ID: "forward", Enabled: true, Proto: "tcp", DstPort: port, FwdIP: cl.IP, FwdPort: port}
			in := Input{Snapshot: &unifi.Snapshot{Networks: []unifi.Network{network("lan")}, Clients: []unifi.Client{cl}, PortForwards: []unifi.PortForward{pf}, Visibility: &unifi.SiteVisibility{NATRulesAvailable: true, PortForwardsAvailable: true, GatewayPoliciesAvailable: true}},
				Assets: map[string]classify.AssetProfile{cl.ID: {Tier: classify.TierHigh}}, TargetSignals: []TargetSignal{{Asset: cl.ID, Velocity: cve.TargetVelocity{Class: cve.VelocityHighProfile}}},
				Profiles: []probe.HostProfile{{Client: cl, ProbeIP: cl.IP, SSH: &probe.SSHInfo{Port: 22, AuthMethods: tc.methods, NoneAuthAccepted: tc.open}}}}
			if tc.vulnerable {
				observed(&in, cl, tc.port, checks.GrantControl)
			}
			r := Evaluate(in)
			if a := action(t, r, "act:wan-pf:forward"); a.Lane != tc.lane || a.HighestTierReduced != tc.tier {
				t.Fatal(a)
			}
			if !slices.ContainsFunc(r.Simulation.Edges, func(e SimEdge) bool { return e.To == cl.ID && e.Tier == "wan" }) {
				t.Fatal("lost WAN entry")
			}
			verify := slices.ContainsFunc(r.Actions, func(a Action) bool { return a.Lane == LaneVerify && strings.HasPrefix(a.ID, "act:verify:ssh-auth:") })
			if verify != (tc.name == "SSH unknown" || tc.name == "SSH key" || tc.name == "SSH advertised none") {
				t.Fatal("unexpected SSH verification status", verify)
			}
		})
	}
}

// TestGatewaySSHScope separates a confirmed TCP/22 rule from broad gateway access.
func TestGatewaySSHScope(t *testing.T) {
	gw := unifi.Device{MAC: "02:00:00:00:00:01", IP: "192.0.2.1", Type: "udm"}
	policy := allow("External", "Gateway")
	policy.Protocol = "tcp"
	policy.Destination.AnyPort, policy.Destination.Ports = false, []int{22}
	snap := &unifi.Snapshot{Devices: []unifi.Device{gw}, FirewallPolicies: []unifi.FirewallPolicy{policy}}
	in := Input{Snapshot: snap, Assets: map[string]classify.AssetProfile{gw.MAC: {Tier: classify.TierCrown}}}
	for _, tc := range []struct {
		settings *unifi.SiteSecuritySettings
		want     Priority
	}{
		{nil, P3}, {&unifi.SiteSecuritySettings{SSHEnabled: true, SSHPasswordAuthKnown: true}, P3},
		{&unifi.SiteSecuritySettings{SSHEnabled: true, SSHPasswordAuth: true}, P1},
		{&unifi.SiteSecuritySettings{SSHEnabled: false, SSHPasswordAuth: true}, P3},
	} {
		snap.SecuritySettings = tc.settings
		r := Evaluate(in)
		verify := slices.ContainsFunc(r.Actions, func(a Action) bool {
			return strings.HasPrefix(a.ID, "act:verify:ssh-auth:") && strings.Contains(a.Reason, "unknown")
		})
		if verify != (tc.want == P3) {
			t.Fatal("console SSH verification", tc.settings, verify)
		}
		if a := action(t, r, "act:gateway-local:"+policy.ID); a.HighestTierReduced != tc.want {
			t.Fatal(a)
		}
	}
}

// TestApplianceOnSharedNetworks preserves internet access for ordinary and guest devices.
func TestApplianceOnSharedNetworks(t *testing.T) {
	for _, zone := range []string{"Internal", "Hotspot"} {
		cl := client("printer", "192.0.2.31", "shared")
		cl.MAC = "02:00:00:00:00:31"
		n := network("shared")
		n.Name, n.ZoneName = "Default", zone
		if zone == "Hotspot" {
			n.Name = "Guest"
			n.IsolationEnabled = true
		}
		in := Input{Snapshot: &unifi.Snapshot{Networks: []unifi.Network{n}, Clients: []unifi.Client{cl}, FirewallPolicies: []unifi.FirewallPolicy{allow(zone, "External")}}, Profiles: []probe.HostProfile{{Client: cl, OpenPorts: []int{631}}}}
		r := Evaluate(in)
		if a := action(t, r, "act:move-iot:shared"); a.Lane != LaneReduceExposure || a.HighestTierReduced == "" {
			t.Fatal(a)
		}
		if exposure(t, r, AssumeBreach, cl.MAC, "shared network placement on "+n.Name).Lane != LaneReduceExposure ||
			slices.ContainsFunc(r.Exposures, func(x Exposure) bool { return x.Entry == CloudEgress && x.Consequence == "internet access" }) ||
			len(r.Simulation.Nodes[0].EgressCutIDs) > 0 {
			t.Fatal(r.Exposures)
		}
		if slices.ContainsFunc(r.Actions, func(a Action) bool { return a.ID == "act:vlan-egress:shared->internet" }) {
			t.Fatal(zone, "blanket egress cut")
		}
	}
}

// TestServiceRemedyBundles checks credit for controls that remove every parallel witness.
func TestServiceRemedyBundles(t *testing.T) {
	cl := client("compute", "192.0.2.9", "lan")
	in := Input{Snapshot: &unifi.Snapshot{Clients: []unifi.Client{cl}, Networks: []unifi.Network{network("lan")}},
		Checks: []*checks.Check{{ID: "UB-0002", Title: "Passwordless VNC", Grants: []checks.GrantSpec{{Effect: checks.GrantControl, Basis: checks.BasisProven}}}}}
	for _, p := range []int{5900, 5901} {
		in.Findings = append(in.Findings, checks.Finding{CheckID: "UB-0002", Client: cl, Port: p, BaseSeverity: checks.SeverityCritical})
	}
	product := cve.Product{HostIP: cl.IP, Label: "Web Server", Ports: []cve.EndpointPort{{Transport: "tcp", Port: 443}}}
	for _, id := range []string{"CVE-2022-1000", "CVE-2023-1000"} {
		m := cve.Match{Product: product, Record: cve.Record{ID: id, Severity: checks.SeverityCritical, AttackVector: "N"}, Confidence: cve.ConfidenceExact}
		in.CVEMatches = append(in.CVEMatches, m)
		proxy := m
		proxy.Product.Label = "Proxy"
		proxy.Record.ID = strings.Replace(id, "1000", "2000", 1)
		in.CVEMatches = append(in.CVEMatches, proxy)
		m.Product = cve.Product{HostIP: cl.IP, Label: "Printer OS"}
		m.Confidence = cve.ConfidencePotential
		in.CVEMatches = append(in.CVEMatches, m)
	}
	for _, tc := range []struct{ label, version, vector string }{
		{"Packaged OS", "3.2", "N"}, {"Local Printer", "", "L"}, {"Local Package", "4.1", "L"},
	} {
		in.CVEMatches = append(in.CVEMatches, cve.Match{Product: cve.Product{Label: tc.label, HostIP: cl.IP, Version: tc.version}, Record: cve.Record{KEV: true, AttackVector: tc.vector}, Confidence: cve.ConfidencePotential})
	}
	r := Evaluate(in)
	for id, members := range map[string][]string{
		"act:check-host:UB-0002:compute":       {"act:check:UB-0002:compute:5900", "act:check:UB-0002:compute:5901"},
		"act:patch-product:web-server:compute": {"act:patch:CVE-2022-1000:compute", "act:patch:CVE-2023-1000:compute"},
		"act:patch-product:proxy:compute":      {"act:patch:CVE-2022-2000:compute", "act:patch:CVE-2023-2000:compute"},
	} {
		if a := action(t, r, id); a.HighestTierReduced == "" || a.Lane != LaneFixNow || !slices.Equal(a.BundledActions, members) {
			t.Fatal(a)
		}
	}
	if title := action(t, r, "act:patch-product:web-server:compute").Title; !strings.HasSuffix(title, "(2 remote CVEs)") {
		t.Errorf("unexpected product patch title %q", title)
	}
	if a := action(t, r, "act:verify:potential:compute:packaged-os"); a.Lane != LaneVerify || !strings.Contains(a.Reason, "version was reported") {
		t.Fatal(a)
	}
	for _, a := range r.Actions {
		if strings.HasPrefix(a.ID, "act:verify:") && (strings.Contains(a.ID, ":local-") || a.ID == "act:verify:unversioned:compute:packaged-os") {
			t.Fatal(a)
		}
	}
	notices := 0
	for _, a := range r.Actions {
		if a.ID == "act:verify:unversioned:compute:printer-os" && a.Lane == LaneVerify {
			notices++
		}
	}
	if notices != 1 {
		t.Fatal("unversioned verification count", notices)
	}
}

// TestSwitchOutdoorBundle confirms that two exposed sockets require a shared remedy.
func TestSwitchOutdoorBundle(t *testing.T) {
	cl := client("recorder", "192.0.2.10", "storage")
	const u7MAC = "02:00:00:00:00:a7"
	const otherMAC = "02:00:00:00:00:10"
	sw := risk.SwitchDeviceView{MAC: "02:00:00:00:00:09", Name: "Garden", Ports: []risk.SwitchPortView{
		{PortIdx: 13, Enabled: true, Zone: "external_uplink", Label: "Feeds external U7 Outdoor", NativeVLAN: "cameras", TaggedPolicy: "all", PortSecurity: true,
			Peers: []risk.PortPeer{{Name: "U7 Outdoor", MAC: strings.ToUpper(u7MAC)}, {Name: "Bridge", MAC: otherMAC}}},
		{PortIdx: 2, Enabled: true, Zone: "external", NativeVLAN: "cameras"},
	}}
	in := Input{SwitchPorts: []risk.SwitchDeviceView{sw}, Snapshot: &unifi.Snapshot{Clients: []unifi.Client{cl}, Networks: []unifi.Network{network("cameras"), network("storage")}, FirewallPolicies: []unifi.FirewallPolicy{allow("cameras", "storage")}}}
	observed(&in, cl, 5900, checks.GrantControl)
	r := Evaluate(in)
	secure := action(t, r, "act:port-ext:"+sw.MAC+":13")
	tags := action(t, r, "act:port-tags:"+sw.MAC+":13")
	bundle := action(t, r, "act:port-ext-switch:"+sw.MAC)
	if bundle.HighestTierReduced == "" || bundle.Lane != LaneReduceExposure ||
		!slices.Equal(bundle.BundledActions, []string{secure.ID, "act:port-ext:" + sw.MAC + ":2"}) ||
		!slices.Contains(bundle.AffectedAssets, cl.ID) || !slices.Contains(bundle.Benefits, cl.Name) {
		t.Fatal(bundle)
	}
	const port = "port 13 on Garden (feeds U7 Outdoor)"
	if secure.Title != "Secure outdoor "+port || tags.Title != "Remove unused tagged VLANs from "+port || !strings.Contains(secure.Reason, "connected device's MAC address") {
		t.Fatal(secure.Title, tags.Title, secure.Reason)
	}
	for _, a := range []Action{secure, tags, bundle} {
		for _, mac := range []string{u7MAC, otherMAC} {
			if !a.TargetsAsset(mac) || slices.Contains(a.AffectedAssets, mac) {
				t.Errorf("%s: direct peer %s, targets %v, protected assets %v", a.ID, mac, a.targetAssets, a.AffectedAssets)
			}
		}
	}
}

// TestOutdoorPortSubject verifies port subject formatting for explicit labels,
// duplicate peer records, single-peer fallbacks, and ambiguous multi-peer ports.
func TestOutdoorPortSubject(t *testing.T) {
	for _, tc := range []struct {
		label string
		peers []risk.PortPeer
		want  string
	}{
		{" Driveway PoE camera drop ", []risk.PortPeer{{Name: "Camera"}}, "Driveway PoE camera drop"},
		{"", []risk.PortPeer{{Name: " "}, {Name: " U7 Outdoor "}}, "feeds U7 Outdoor"},
		{"", []risk.PortPeer{{MAC: "02:00:00:00:00:a7", Name: "U7 Outdoor"}, {MAC: "02-00-00-00-00-A7", Name: "U7 Outdoor"}}, "feeds U7 Outdoor"},
		{"", []risk.PortPeer{{MAC: "02:00:00:00:00:a7", Name: "U7 Outdoor"}, {MAC: "02:00:00:00:00:b8"}}, ""},
		{"", []risk.PortPeer{{Name: "AP"}, {Name: "Camera"}}, ""},
		{"", []risk.PortPeer{{Name: " "}}, ""},
		{"", nil, ""},
	} {
		if got := outdoorPortSubject(risk.SwitchPortView{Label: tc.label, Peers: tc.peers}); got != tc.want {
			t.Errorf("label %q, peers %v: got %q, want %q", tc.label, tc.peers, got, tc.want)
		}
	}
}

// TestLocalServiceHygiene keeps low-priority maintenance and LAN-only SNMP out of Fix now.
func TestLocalServiceHygiene(t *testing.T) {
	cl := client("storage", "192.0.2.7", "servers")
	in := Input{Snapshot: &unifi.Snapshot{Clients: []unifi.Client{cl}, Networks: []unifi.Network{network("servers")}},
		Assets: map[string]classify.AssetProfile{cl.ID: {Tier: classify.TierHigh}},
		Findings: []checks.Finding{{CheckID: "NERVA-SSH-WEAK-MAC", Port: 22, Client: cl, BaseSeverity: checks.SeverityLow},
			{CheckID: "UB-0012", Port: 161, Client: cl, BaseSeverity: checks.SeverityMedium}},
		Checks: []*checks.Check{{ID: "UB-0012", Grants: []checks.GrantSpec{{Effect: checks.GrantRead, Basis: checks.BasisProven}}}}}
	r := Evaluate(in)
	if a := action(t, r, "act:check:NERVA-SSH-WEAK-MAC:storage:tcp/22"); a.HighestTierReduced != P4 {
		t.Fatal(a)
	}
	if a := action(t, r, "act:check:UB-0012:storage:161:udp"); a.Lane != LaneReduceExposure {
		t.Fatal(a)
	}
}

// TestServiceSettingCredit verifies per-socket setting credit, medium/low bundle
// tie-breaking, distinct UDP/TCP titles, and that a single dual-stack finding
// does not create a bundle.
func TestServiceSettingCredit(t *testing.T) {
	cl := client("storage", "192.0.2.7", "servers")
	cl.IPv6 = []string{"2001:db8::7"}
	kex := checks.Finding{CheckID: "NERVA-SSH-WEAK-KEX", Port: 22, Client: cl, ObservedIPs: cl.AllIPs(), BaseSeverity: checks.SeverityMedium}
	mac, otherPort, otherTransport := kex, kex, kex
	mac.CheckID, mac.BaseSeverity = "NERVA-SSH-WEAK-MAC", checks.SeverityLow
	otherPort.Port, otherTransport.Transport = 2222, "udp"
	r := Evaluate(Input{Assets: map[string]classify.AssetProfile{cl.ID: {Tier: classify.TierHigh}},
		Findings: []checks.Finding{kex, mac, otherPort, otherTransport}})

	bundle := action(t, r, "act:check-service:storage:tcp/22")
	members := []string{"act:check:NERVA-SSH-WEAK-KEX:storage:tcp/22", "act:check:NERVA-SSH-WEAK-MAC:storage:tcp/22"}
	if bundle.PairsByTier != [5]int{0, 0, 1, 0, 0} || !slices.Equal(bundle.BundledActions, members) {
		t.Fatal(bundle)
	}
	for _, id := range members {
		if a := action(t, r, id); a.HighestTierReduced != "" || a.Title != "Review storage on port 22" {
			t.Fatal(a)
		}
	}
	for _, svc := range []string{"tcp/2222", "udp/22"} {
		a := action(t, r, "act:check:NERVA-SSH-WEAK-KEX:storage:"+svc)
		if a.HighestTierReduced != P3 {
			t.Fatal(a)
		}
		if svc == "udp/22" && a.Title != "Review storage on UDP port 22" {
			t.Fatalf("UDP title = %q, want UDP port label", a.Title)
		}
		if slices.ContainsFunc(r.Actions, func(a Action) bool { return a.ID == "act:check-service:storage:"+svc }) {
			t.Fatalf("single dual-stack check on %s created a bundle", svc)
		}
	}
}

// TestDNSListenerScope distinguishes private LAN service traits from public or unresolved sockets.
func TestDNSListenerScope(t *testing.T) {
	cl := client("resolver", "10.0.0.53", "lan")
	for _, proto := range []string{"tcp", "udp"} {
		hp := probe.HostProfile{Client: cl, Services: []probe.Service{{Protocol: "dns", Port: 53, Transport: proto}}}
		s := &unifi.Snapshot{Clients: []unifi.Client{cl}, Networks: []unifi.Network{network("lan")}, SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabledKnown: true}, Visibility: &unifi.SiteVisibility{SettingsAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true, GatewayPoliciesAvailable: true}}
		in := Input{Snapshot: s, Profiles: []probe.HostProfile{hp}}
		has := func() bool {
			return slices.ContainsFunc(Evaluate(in).Actions, func(a Action) bool { return a.ID == "act:service:resolver:"+proto+"/53" })
		}
		if has() {
			t.Fatal(proto, "local DNS trait")
		}
		s.DynamicMappings = []unifi.DynamicPortMapping{{InternalIP: cl.IP, Transport: proto, IntPort: 53, ExtPort: 5353}}
		if !has() {
			t.Fatal(proto, "missing mapped DNS trait")
		}
		s.DynamicMappings = nil
		s.Visibility.GatewayPoliciesAvailable = false
		if !has() {
			t.Fatal(proto, "unknown visibility suppressed DNS")
		}
	}
}

// TestDNSOnlyTransit keeps generic transit separate from a system DNS exception.
func TestDNSOnlyTransit(t *testing.T) {
	src, dst := network("guest"), network("lan")
	src.ZoneName, dst.ZoneName = "Hotspot", "Internal"
	dns := allow("Hotspot", "Internal")
	dns.ID, dns.Name, dns.Origin, dns.Protocol = "dns", "Allow Public DNS", "SYSTEM_DEFINED", "tcp_udp"
	dns.Destination.AnyPort, dns.Destination.Ports = false, []int{53}
	extra := dns
	extra.ID, extra.Index, extra.Destination.Ports = "web", 10, []int{443}
	for _, tc := range []struct {
		name   string
		rules  []unifi.FirewallPolicy
		ranked bool
	}{
		{"built-in", []unifi.FirewallPolicy{dns}, false},
		{"independent opening", []unifi.FirewallPolicy{dns, extra}, true},
	} {
		s := &unifi.Snapshot{Networks: []unifi.Network{src, dst}, Clients: []unifi.Client{client("guest", "198.51.100.2", "guest"), client("lan", "192.0.2.2", "lan")}, FirewallPolicies: tc.rules}
		got := slices.ContainsFunc(Evaluate(Input{Snapshot: s}).Actions, func(a Action) bool { return a.ID == "act:vlan-egress:guest->lan" && a.HighestTierReduced != "" })
		if got != tc.ranked {
			t.Errorf("%s: ranked = %t", tc.name, got)
		}
	}
}

// TestDualStackWANListeners exercises actual IPv6 firewall rules alongside IPv4 forwards.
func TestDualStackWANListeners(t *testing.T) {
	cl := client("dual", "192.0.2.2", "lan")
	cl.IPv6 = []string{"2001:db8::2"}
	rule := allow("External", "lan")
	rule.Protocol, rule.IPVersion = "tcp", "ipv6"
	rule.Destination.AnyPort, rule.Destination.Ports = false, []int{22}
	in := Input{Snapshot: &unifi.Snapshot{Clients: []unifi.Client{cl}, Networks: []unifi.Network{network("lan")}, FirewallPolicies: []unifi.FirewallPolicy{rule}},
		Assets:   map[string]classify.AssetProfile{cl.ID: {Tier: classify.TierCrown}},
		Profiles: []probe.HostProfile{{Client: cl, ProbeIP: cl.IP, SSH: &probe.SSHInfo{Port: 22, AuthMethods: []string{"keyboard-interactive"}}}}}
	id := "act:gateway-routed:" + rule.ID
	r := Evaluate(in)
	if a := action(t, r, id); a.Lane != LaneFixNow || a.HighestTierReduced != P1 {
		t.Fatal(a)
	}
	in.Profiles[0].SSH.AuthMethods = []string{"publickey"}
	if a := action(t, Evaluate(in), "act:verify:ssh-auth:dual:"+cl.IPv6[0]); !strings.Contains(a.Reason, "unknown") {
		t.Fatal(a)
	}
	in.Profiles[0].SSH.NoneAuthAccepted = true
	in.Profiles = append(in.Profiles, probe.HostProfile{Client: cl, ProbeIP: cl.IPv6[0], SSH: &probe.SSHInfo{Port: 22, AuthMethods: []string{"publickey"}}})
	r = Evaluate(in)
	if a := action(t, r, id); a.Lane != LaneReduceExposure {
		t.Fatal(a)
	}
	if a := action(t, r, "act:verify:ssh-auth:dual:"+cl.IPv6[0]); !strings.Contains(a.Reason, "only public-key") {
		t.Fatal(a)
	}
	in.Snapshot.FirewallPolicies[0].Destination.Ports = []int{80, 443}
	in.Snapshot.PortForwards = []unifi.PortForward{{ID: "web", Enabled: true, Proto: "tcp", FwdIP: cl.IP, DstPort: "80,443"}}
	r = Evaluate(in)
	for _, id := range []string{"act:wan-pf:web", id, "act:wan-service:dual:tcp/443"} {
		if a := action(t, r, id); a.Lane != LaneReduceExposure || (a.HighestTierReduced != "" && a.HighestTierReduced != P3) {
			t.Fatal(a)
		}
	}
	in.Snapshot.PortForwards[0].DstPort = "80-89"
	if a := action(t, Evaluate(in), "act:wan-pf:web"); a.Lane != LaneFixNow {
		t.Fatal(a)
	}
	in.Snapshot.PortForwards[0].Name, in.Snapshot.PortForwards[0].DstPort = "NAS admin", "443"
	in.Snapshot.FirewallPolicies[0].Name, in.Snapshot.FirewallPolicies[0].Destination.Ports = "NAS admin", []int{443}
	r = Evaluate(in)
	if a := action(t, r, "act:wan-service:dual:tcp/443"); a.HighestTierReduced != P1 || a.Lane != LaneFixNow {
		t.Fatal(a)
	}
	for _, route := range []string{"act:wan-pf:web", id} {
		if a := action(t, r, route); a.Lane != LaneFixNow {
			t.Fatal(a)
		}
	}
}

// TestGatewayServiceCuts checks the membership and simulation edges of a service
// bundle when a gateway rule sharing the listener changes scope.
func TestGatewayServiceCuts(t *testing.T) {
	cl := client("web", "192.0.2.2", "servers")
	fw := allow("External", "servers")
	fw.ID, fw.Protocol, fw.IPVersion = "fw1", "tcp", "ipv4"
	fw.Destination = unifi.PolicyEndpoint{ZoneName: "servers", IPs: []string{cl.IP}, Ports: []int{443}}
	in := Input{Snapshot: &unifi.Snapshot{Clients: []unifi.Client{cl}, Networks: []unifi.Network{network("servers")},
		FirewallPolicies: []unifi.FirewallPolicy{fw}, PortForwards: []unifi.PortForward{
			{ID: "https", Enabled: true, Proto: "tcp", FwdIP: cl.IP, DstPort: "443"},
			{ID: "alt", Enabled: true, Proto: "tcp", FwdIP: cl.IP, DstPort: "8443", FwdPort: "443"},
		}, Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true}}}
	const bundle, gateway = "act:wan-service:web:tcp/443", "act:gateway-routed:fw1"
	for _, scope := range []string{"dedicated", "multi-port", "zone-wide", "unverified"} {
		p := fw
		switch scope {
		case "multi-port":
			p.Destination.Ports = []int{443, 8443}
		case "zone-wide":
			p.Destination.IPs, p.Destination.AnyTarget = nil, true
		case "unverified":
			p.Destination.UnsupportedSelector = "application"
		}
		in.Snapshot.FirewallPolicies[0] = p
		r := Evaluate(in)
		a := action(t, r, bundle)
		if slices.Contains(a.BundledActions, gateway) != (scope != "unverified") {
			t.Errorf("%s gateway membership: %+v", scope, a)
		}
		found := false
		for _, edge := range r.Simulation.Edges {
			if edge.Tier == "wan" && slices.Contains(edge.CutIDs, gateway) {
				found = true
				if strings.Contains(edge.Label, "TCP/443") != slices.Contains(edge.CutIDs, bundle) {
					t.Errorf("%s gateway edge cuts: %v", scope, edge.CutIDs)
				}
			}
		}
		if found != (scope != "unverified") {
			t.Errorf("%s gateway edge present: %t", scope, found)
		}
		r.Simulation.ApplyRiskDispositions(func(id string) (string, string) {
			if id == bundle {
				return "false-positive", bundle
			}
			return "", ""
		})
		open := slices.ContainsFunc(r.Simulation.Edges, func(e SimEdge) bool {
			return e.Tier == "wan" && slices.Contains(e.CutIDs, gateway) && strings.Contains(e.Label, "TCP/443")
		})
		if open {
			t.Errorf("%s gateway TCP/443 edge after service suppression: %t", scope, open)
		}
	}
}

// TestStrictSSHRemedy binds confirmed unauthenticated login to its observed listener.
func TestStrictSSHRemedy(t *testing.T) {
	src, dst := client("source", "192.0.2.2", "lan"), client("server", "198.51.100.2", "lab")
	hp := probe.HostProfile{Client: dst, ProbeIP: dst.IP, SSH: &probe.SSHInfo{Port: 22, NoneAuthAccepted: true}}
	in := Input{Snapshot: &unifi.Snapshot{Clients: []unifi.Client{src, dst}, Networks: []unifi.Network{network("lan"), network("lab")}, FirewallPolicies: []unifi.FirewallPolicy{allow("lan", "lab")}}, Profiles: []probe.HostProfile{hp}}
	in.Findings = checks.FindingsFromProfiles(in.Profiles, nil)
	r := Evaluate(in)
	id := "act:check:UB-SSH-NONE-AUTH:server:22"
	if !slices.ContainsFunc(r.Simulation.Edges, func(e SimEdge) bool {
		return e.From == src.ID && e.To == dst.ID && e.Tier == "takeover" && slices.Contains(e.CutIDs, id)
	}) {
		t.Fatal(r.Simulation.Edges)
	}
}

// TestWANRuleAudience distinguishes a WAN rule that selects a narrow set of sources from
// one that selects a broad set, either directly or by negation, counting overlaps once.
// MAC selectors are narrow, and any unparseable selector makes the rule broad.
func TestWANRuleAudience(t *testing.T) {
	cl := client("storage", "192.0.2.20", "lan")
	rule := allow("External", "lan")
	rule.Protocol, rule.IPVersion = "tcp", "ipv4"
	rule.Source.AnyTarget = false
	rule.Destination.AnyPort, rule.Destination.Ports = false, []int{443}
	for _, tc := range []struct {
		ips, macs []string
		negate    bool
		entry     Entry
	}{
		{[]string{"203.0.113.5"}, nil, false, InternetSource},
		{[]string{"203.0.113.5"}, nil, true, Internet},
		{[]string{"203.0.113.5", "unresolved"}, nil, false, Internet},
		{[]string{"203.0.113.5", "2001:db8::1"}, nil, false, InternetSource},
		{nil, []string{"02:00:00:00:00:01"}, false, InternetSource},
		{nil, []string{"02:00:00:00:00:01", "unresolved"}, false, Internet},
		{[]string{"203.0.113.5", "unresolved"}, []string{"02:00:00:00:00:01"}, false, Internet},
		{[]string{"0.0.0.0-203.0.113.4", "203.0.113.6-255.255.255.255"}, nil, true, InternetSource},
		{[]string{"0.0.0.0/2", "0.0.0.0/2", "0.0.0.0/3"}, nil, true, Internet},
	} {
		rule.Source.IPs, rule.Source.MACs, rule.Source.NegateTarget = tc.ips, tc.macs, tc.negate
		in := Input{Snapshot: &unifi.Snapshot{Networks: []unifi.Network{network("lan")}, Clients: []unifi.Client{cl}, FirewallPolicies: []unifi.FirewallPolicy{rule}}}
		observed(&in, cl, 443, checks.GrantControl)
		r := Evaluate(in)
		if !slices.ContainsFunc(r.Exposures, func(x Exposure) bool {
			return x.Entry == tc.entry && x.Asset == cl.ID && x.Consequence == "control" && x.State == "exposed"
		}) {
			t.Errorf("IPs %v MACs %v negated %v: missing %v exposure", tc.ips, tc.macs, tc.negate, tc.entry)
		}
	}
}

// TestPublishedHostAttachments keeps a host with a port forward on one attachment from
// being reported as contained through another attachment without a listener.
func TestPublishedHostAttachments(t *testing.T) {
	cl := client("vpn", "192.0.2.90", "lan")
	s := &unifi.Snapshot{Networks: []unifi.Network{network("lan"), network("mgmt")}, Clients: []unifi.Client{cl, client("vpn", "198.51.100.90", "mgmt")},
		PortForwards: []unifi.PortForward{{ID: "wg", Name: "WireGuard VPN", Enabled: true, Proto: "udp", DstPort: "51820", FwdIP: cl.IP, FwdPort: "51820", Src: "any"}},
		Visibility:   &unifi.SiteVisibility{GatewayPoliciesAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true}}
	for _, x := range Evaluate(Input{Snapshot: s}).Exposures {
		if x.Entry == Internet && x.Asset == cl.ID && x.State == "contained" {
			t.Errorf("published VPN: %+v", x)
		}
	}
}

// TestGatewayManagementBundle preserves approved DNS for all sources of a gateway cut.
func TestGatewayManagementBundle(t *testing.T) {
	gw := unifi.Device{MAC: "02:00:00:00:00:01", IP: "192.0.2.1", Type: "udm"}
	lan, iot := network("Default"), network("IoT")
	lan.ZoneName = "Internal"
	s := &unifi.Snapshot{Devices: []unifi.Device{gw}, Networks: []unifi.Network{lan, iot}, WLANs: []unifi.WLANConfig{{Enabled: true, Security: "open", NetworkID: lan.ID, Name: "wifi"}}, FirewallPolicies: []unifi.FirewallPolicy{allow("Internal", "Gateway"), allow("IoT", "Gateway")}}
	in := Input{Snapshot: s, NetCfg: config.NetworkConfig{IsolationPolicy: config.IsolationIntent{IoTVLANs: []string{"IoT"}, ApprovedPaths: []config.ApprovedPath{
		{Name: "DNS", DestZone: "Gateway", Transport: "udp", Port: 53}, {Name: "Admin", DestZone: "Gateway", Transport: "tcp", Port: 443},
		{Name: "All TCP", DestZone: "Gateway", Transport: "tcp"},
	}}}}
	vlan := network("user-vlan")
	vlan.Name = "Gateway"
	s.Networks = append(s.Networks, vlan)
	s.Clients = append(s.Clients, client("storage", "198.51.100.2", vlan.ID))
	s.FirewallPolicies = append(s.FirewallPolicies, allow("Internal", vlan.ZoneName), allow("IoT", vlan.ZoneName))
	src := client("camera", "198.51.100.8", iot.ID)
	s.Clients = append(s.Clients, src)
	observed(&in, unifi.Client{ID: gw.MAC, MAC: gw.MAC, IP: gw.IP}, 53, checks.GrantControl)
	in.Findings[len(in.Findings)-1].Transport = "udp"
	r := Evaluate(in)
	mgmt := "act:vlan-egress:" + iot.ID + "->" + risk.GatewayNetworkID
	if !slices.ContainsFunc(r.Simulation.Edges, func(e SimEdge) bool {
		return e.From == src.ID && e.To == gw.MAC && strings.Contains(e.Label, "udp/53") && !slices.Contains(e.CutIDs, mgmt) && !slices.Contains(e.CutIDs, "act:vlan-ingress:"+risk.GatewayNetworkID)
	}) {
		t.Fatalf("gateway DNS must survive the management restriction: %+v", r.Simulation.Edges)
	}
	for _, id := range []string{"act:vlan-egress:Default->" + risk.GatewayNetworkID, "act:vlan-ingress:" + risk.GatewayNetworkID} {
		a := action(t, r, id)
		if !strings.Contains(a.Title, "Gateway management") || !slices.Equal(a.BreaksApproved, []string{"Admin", "All TCP"}) {
			t.Fatal(a)
		}
	}
	for _, id := range []string{"act:vlan-egress:Default->" + vlan.ID, "act:vlan-ingress:" + vlan.ID} {
		if a := action(t, r, id); strings.Contains(a.Title, "Gateway management") || len(a.BreaksApproved) > 0 {
			t.Fatal(a)
		}
	}
}

// TestBundleCutsHighProfileEvidence leaves the ordinary parallel path reachable.
func TestBundleCutsHighProfileEvidence(t *testing.T) {
	g := graph{ids: map[fact]int{}, highProfileSources: map[int][]highProfileEdge{}}
	s := socket{host: "web", ip: "192.0.2.1", proto: "tcp", port: 443}.fact()
	cf := fact{consequence, "web", "control"}
	g.link(s, cf, trivial, 1, 0)
	g.markHighProfile(s, s)
	g.edges[g.ids[s]][0].bundle = 2
	g.link(s, cf, trivial, 3, 0)
	dist := []uint8{trivial, trivial}
	if !g.isHighProfileIn(g.ids[cf], cf, dist, nil, nil) || g.isHighProfileIn(g.ids[cf], cf, dist, nil, []bool{false, false, true, false}) {
		t.Fatal("bundle did not remove high-profile evidence")
	}
}

// TestSwitchRoutingLabel identifies the inter-VLAN hop for a reachable management service
// and credits its switch ACL. Once the gateway also routes the path, the gateway rule takes
// the credit, even when the gateway MAC is unknown.
func TestSwitchRoutingLabel(t *testing.T) {
	const sw = "02:00:00:00:00:02"
	a, b := network("a"), network("b")
	a.RouterDeviceMAC, b.RouterDeviceMAC = sw, sw
	src, dst := client("source", "192.0.2.2", "a"), client("target", "198.51.100.2", "b")
	in := Input{Snapshot: &unifi.Snapshot{Clients: []unifi.Client{src, dst}, Networks: []unifi.Network{a, b}, Devices: []unifi.Device{{MAC: sw, Type: "usw"}}, SwitchACLCoverage: &unifi.SwitchACLCoverage{Status: "complete"}, Visibility: &unifi.SiteVisibility{SwitchACLsAvailable: true}}, Profiles: []probe.HostProfile{{Client: dst, ProbeIP: dst.IP, OpenPorts: []int{22}}}}
	in.NetCfg.IsolationPolicy.IoTVLANs = []string{"a"}
	r := Evaluate(in)
	if !slices.ContainsFunc(r.Simulation.Edges, func(e SimEdge) bool {
		return e.From == src.ID && e.To == dst.ID && e.Via == "Switch routing from a to b" && slices.Contains(e.CutIDs, "act:switch-acl:a->b") && !slices.Contains(e.CutIDs, "act:vlan-egress:a->b")
	}) {
		t.Fatal(r.Simulation.Edges)
	}
	in.Snapshot.Networks[1].RouterDeviceMAC = ""
	in.Snapshot.Devices = append(in.Snapshot.Devices, unifi.Device{Type: "udm"})
	in.Snapshot.Visibility.GatewayPoliciesAvailable = true
	in.Snapshot.FirewallPolicies = []unifi.FirewallPolicy{allow("a", "b")}
	any := unifi.PolicyEndpoint{AnyTarget: true, AnyPort: true}
	in.Snapshot.SwitchACLs = []unifi.SwitchACL{{ID: "permit", Enabled: true, Action: "ALLOW", Source: any, Destination: any}}
	for _, mac := range []string{"02:00:00:00:00:01", ""} {
		in.Snapshot.Devices[1].MAC = mac
		r = Evaluate(in)
		if !slices.ContainsFunc(r.Simulation.Edges, func(e SimEdge) bool {
			return e.From == src.ID && e.To == dst.ID && slices.Contains(e.CutIDs, "act:vlan-egress:a->b") && !slices.Contains(e.CutIDs, "act:switch-acl:a->b")
		}) {
			t.Fatalf("mixed route with gateway MAC %q: %+v", mac, r.Simulation.Edges)
		}
		action(t, r, "act:vlan-egress:a->b")
	}
}

// TestKeyOnlyHygiene caps the remaining benefit of a public SSH restriction on a high-profile host.
func TestKeyOnlyHygiene(t *testing.T) {
	cl := client("storage", "192.0.2.7", "lan")
	in := Input{Snapshot: &unifi.Snapshot{Visibility: &unifi.SiteVisibility{NATRulesAvailable: true, PortForwardsAvailable: true, GatewayPoliciesAvailable: true}, Clients: []unifi.Client{cl}, Networks: []unifi.Network{network("lan")}, PortForwards: []unifi.PortForward{{ID: "ssh", Enabled: true, FwdIP: cl.IP, Proto: "tcp", DstPort: "22"}}},
		Assets:        map[string]classify.AssetProfile{cl.ID: {Tier: classify.TierCrown}},
		TargetSignals: []TargetSignal{{Asset: cl.ID, Velocity: cve.TargetVelocity{Class: cve.VelocityHighProfile}}},
		Profiles:      []probe.HostProfile{{Client: cl, ProbeIP: cl.IP, SSH: &probe.SSHInfo{Port: 22, AuthMethods: []string{"publickey"}}}},
		Findings:      []checks.Finding{{CheckID: "NERVA-SSH-WEAK-MAC", Port: 22, Client: cl, BaseSeverity: checks.SeverityLow}}}
	r := Evaluate(in)
	if x := exposure(t, r, Internet, cl.ID, "service setting: tcp/22 - NERVA-SSH-WEAK-MAC"); x.Priority != P3 {
		t.Fatal(x)
	}
	if a := action(t, r, "act:wan-pf:ssh"); a.HighestTierReduced != P3 || a.Lane != LaneReduceExposure {
		t.Fatal(a)
	}
	for _, method := range []string{"password", "none"} {
		in.Snapshot.PortForwards[0].Src = "198.51.100.1"
		in.Profiles[0].SSH.AuthMethods = []string{method}
		in.Profiles[0].SSH.NoneAuthAccepted = method == "none"
		if a := action(t, Evaluate(in), "act:wan-pf:ssh"); a.Lane != LaneReduceExposure {
			t.Fatal(a)
		}
	}
}

// TestSubnetlessIPv6GatewayManagement keeps the assumed-breach path from an
// empty VLAN unresolved when the first gateway rule depends on its IPv6 prefix.
func TestSubnetlessIPv6GatewayManagement(t *testing.T) {
	iot := network("IoT")
	gw := unifi.Device{ID: "gateway", Type: "udm", IP: "2001:db8:1::1"}
	catchAll := allow(iot.ZoneName, "Gateway")
	catchAll.IPVersion, catchAll.Index = "ipv6", 1
	block := catchAll
	block.ID, block.Name, block.Action, block.Index = "block", "Block isolated prefixes", "BLOCK", 0
	block.Source.AnyTarget = false
	block.Source.IPs = []string{"2001:db8:20::/64", "fc00::/7"}
	snap := &unifi.Snapshot{Networks: []unifi.Network{iot}, Devices: []unifi.Device{gw},
		FirewallPolicies: []unifi.FirewallPolicy{block, catchAll}}
	in := Input{Snapshot: snap, NetCfg: config.NetworkConfig{IsolationPolicy: config.IsolationIntent{IoTVLANs: []string{iot.Name}}}}
	if got := exposure(t, Evaluate(in), AssumeBreach, gw.ID, "network management"); got.State != "unknown" {
		t.Fatalf("gateway management from a VLAN with no known IPv6 prefix: %+v", got)
	}
}

// TestMulticastTransitCache keeps a multicast destination from sharing the
// forwarding decision of a unicast host on the same VLAN in either visit order.
func TestMulticastTransitCache(t *testing.T) {
	iot := network("iot")
	iot.IPv6Subnet = "2001:db8:1::1/64"
	p := allow("iot", "lan")
	p.IPVersion = "ipv6"
	group := client("group", "ff05::123", "lan")
	host := client("host", "2001:db8:2::5", "lan")
	snap := &unifi.Snapshot{Networks: []unifi.Network{iot, network("lan")}, FirewallPolicies: []unifi.FirewallPolicy{p}}
	in := Input{Snapshot: snap, NetCfg: config.NetworkConfig{IsolationPolicy: config.IsolationIntent{IoTVLANs: []string{"iot"}}}}
	for _, clients := range [][]unifi.Client{{group, host}, {host, group}} {
		snap.Clients = clients
		r := Evaluate(in)
		if got := exposure(t, r, AssumeBreach, host.ID, "network access"); got.State != "no-known-path" {
			t.Fatalf("unicast host after %s: %+v", clients[0].ID, got)
		}
		if got := exposure(t, r, AssumeBreach, group.ID, "network access"); got.State != "contained" {
			t.Fatalf("multicast group after %s: %+v", clients[0].ID, got)
		}
	}
}

// TestGatewaySecondaryIPv6 checks management reachable only on a secondary interface.
func TestGatewaySecondaryIPv6(t *testing.T) {
	iot := network("iot")
	iot.IPv6Subnets = []string{"2001:db8::1/64", "fd00:1234::7/64"}
	gw := unifi.Device{ID: "gateway", Type: "udm", IP: "192.0.2.1"}
	p := allow("iot", "Gateway")
	p.Destination.AnyTarget, p.Destination.IPs = false, []string{"fd00:1234::7"}
	snap := &unifi.Snapshot{Networks: []unifi.Network{iot}, Devices: []unifi.Device{gw}, FirewallPolicies: []unifi.FirewallPolicy{p}}
	in := Input{Snapshot: snap, NetCfg: config.NetworkConfig{IsolationPolicy: config.IsolationIntent{IoTVLANs: []string{"iot"}}}}
	if got := exposure(t, Evaluate(in), AssumeBreach, gw.ID, "network management"); got.State != "no-known-path" {
		t.Fatalf("secondary gateway interface: %+v", got)
	}
}

// TestClientCertificatePublication binds authenticated WAN ingress to the exact
// listener and restores urgency when a client certificate no longer protects it.
func TestClientCertificatePublication(t *testing.T) {
	for _, mode := range []string{"required", "requested", "unobserved", "other IP", "range", "CVE", "post-auth CVE", "grant", "anonymous finding", "restricted"} {
		t.Run(mode, func(t *testing.T) {
			cl := client("files", "192.0.2.8", "lan")
			pf := unifi.PortForward{ID: "files", Enabled: true, Name: "Files", FwdIP: cl.IP, DstPort: "4443", FwdPort: "9443", Proto: "tcp"}
			svc := probe.Service{Port: 9443, IP: cl.IP, Transport: "tcp", TLS: true, TLSClientAuth: "required"}
			entry := Internet
			switch mode {
			case "requested", "unobserved":
				svc.TLSClientAuth = ""
				if mode == "requested" {
					svc.TLSClientAuth = mode
				}
			case "other IP":
				svc.IP = "2001:db8::8"
			case "range":
				pf.DstPort = "4443-4444"
			case "restricted":
				pf.Src = "198.51.100.8"
				entry = InternetSource
			}
			in := Input{Snapshot: &unifi.Snapshot{Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true}, Networks: []unifi.Network{network("lan")}, Clients: []unifi.Client{cl}, PortForwards: []unifi.PortForward{pf}},
				Assets: map[string]classify.AssetProfile{cl.ID: {Tier: classify.TierCrown}}, Profiles: []probe.HostProfile{{Client: cl, ProbeIP: cl.IP, Services: []probe.Service{svc}}}}
			if mode == "CVE" || mode == "post-auth CVE" {
				in.CVEMatches = []cve.Match{{Confidence: cve.ConfidenceExact, Record: cve.Record{ID: "CVE-2025-1234", Severity: checks.SeverityCritical, AttackVector: "N", KEV: true},
					Product: cve.Product{Label: "Files", HostIP: cl.IP, HighConfidence: true, Ports: []cve.EndpointPort{{Transport: "tcp", Port: 9443}}}}}
			}
			if mode == "post-auth CVE" {
				in.CVEMatches[0].Record.PrivilegesRequired = "H"
			}
			if mode == "anonymous finding" {
				in.Findings = []checks.Finding{{Client: cl, CheckID: "anon-access", ClaimKind: checks.ClaimConfirmedPermission, BaseSeverity: checks.SeverityHigh, ObservedIPs: []string{cl.IP}, Port: 9443, Transport: "tcp"}}
			}
			if mode == "grant" {
				observed(&in, cl, 9443, checks.GrantControl)
			}
			r := Evaluate(in)
			act := action(t, r, "act:wan-pf:files")
			x := exposure(t, r, entry, cl.ID, "public access to tcp/9443")
			switch mode {
			case "required", "restricted", "post-auth CVE":
				if act.Title != "Review public port forward Files (client certificate required)" || act.Lane != LaneReduceExposure ||
					act.HighestTierReduced < P3 || x.Priority < P3 || x.Lane != LaneReduceExposure {
					t.Fatalf("action %+v, exposure %+v", act, x)
				}
			default:
				title := "Review public port forward Files"
				if mode == "range" || mode == "grant" || mode == "CVE" || mode == "anonymous finding" {
					title = "Close port forward Files"
				}
				if act.Title != title || act.Lane != LaneFixNow || x.Priority != P1 {
					t.Fatalf("action %+v, exposure %+v", act, x)
				}
			}
		})
	}
}

// TestScopedApprovedCut checks that a VLAN-wide cut can break a narrow service
// even when the first permitted packet is outside its approved source range.
func TestScopedApprovedCut(t *testing.T) {
	p := allow("IoT", "Office")
	p.Protocol = "tcp"
	p.Source.AnyTarget, p.Source.IPs, p.Source.GroupNames = false, []string{"192.0.2.0/25"}, []string{"Controllers"}
	p.Destination.AnyPort, p.Destination.Ports = false, []int{22}
	src, dst := network("IoT"), network("Office")
	src.Subnet, dst.Subnet = "192.0.2.0/25", "198.51.100.0/24"
	s := &unifi.Snapshot{Networks: []unifi.Network{src, dst}, Clients: []unifi.Client{client("files", "198.51.100.8", dst.Name)}, FirewallPolicies: []unifi.FirewallPolicy{p}}
	ap := config.ApprovedPath{Name: "Maintenance", SourceZone: src.Name, DestZone: dst.Name, Port: 22, Transport: "tcp",
		SourceIPs: []string{"192.0.2.64/26"}, SourceGroup: "Controllers", PolicyName: p.Name}
	intent := config.IsolationIntent{IoTVLANs: []string{src.Name}, ApprovedPaths: []config.ApprovedPath{ap}}
	in := Input{Snapshot: s, NetCfg: config.NetworkConfig{IsolationPolicy: intent}}
	for _, changed := range []string{"none", "source", "policy", "group"} {
		path := ap
		switch changed {
		case "source":
			path.SourceIPs = []string{"192.0.2.250"}
		case "policy":
			path.PolicyName = "Other policy"
		case "group":
			path.SourceGroup = "Other group"
		}
		in.NetCfg.IsolationPolicy.ApprovedPaths[0] = path
		a := action(t, Evaluate(in), "act:vlan-egress:IoT->Office")
		if slices.Contains(a.BreaksApproved, ap.Name) != (changed == "none") {
			t.Fatalf("%s: %+v", changed, a)
		}
	}
}

// TestApprovedVLANInternetCut includes offline workflows on their own VLAN
// even when a different client supplies the evidence for the egress action.
func TestApprovedVLANInternetCut(t *testing.T) {
	iot, lab := network("IoT"), network("Lab")
	iot.Subnet, lab.Subnet = "192.0.2.0/24", "198.51.100.0/24"
	iot.ZoneName, lab.ZoneName = "Devices", "Devices"
	const mac = "02:00:00:00:00:42"
	group := allow("Devices", "External")
	group.Name = "Controller updates"
	group.Source.AnyTarget, group.Source.MACs, group.Source.GroupNames = false, []string{mac}, []string{"Controllers"}
	fallback := allow("Devices", "External")
	fallback.Index = 1
	in := Input{Snapshot: &unifi.Snapshot{
		Networks:         []unifi.Network{iot, lab},
		Clients:          []unifi.Client{client("sensor", "192.0.2.10", iot.Name), client("meter", "198.51.100.10", lab.Name)},
		KnownClients:     []unifi.HistoricalClient{{MAC: mac, LastNetworkName: iot.Name}},
		FirewallPolicies: []unifi.FirewallPolicy{group, fallback},
	}, NetCfg: config.NetworkConfig{IsolationPolicy: config.IsolationIntent{
		IoTVLANs: []string{iot.Name, lab.Name},
		ApprovedPaths: []config.ApprovedPath{
			{Name: "IP", SourceZone: "Devices", DestZone: "Internet", SourceIPs: []string{"192.0.2.64/26"}, DestIP: "8.8.8.8"},
			{Name: "MAC", SourceZone: "Devices", DestZone: "External", SourceMACs: []string{mac}, Transport: "tcp", Port: 443},
			{Name: "Group", SourceZone: "Devices", DestZone: "External", SourceGroup: "Controllers", PolicyName: group.Name, Transport: "tcp", Port: 443},
		},
	}}}
	r := Evaluate(in)
	if a := action(t, r, "act:vlan-egress:IoT->internet"); !slices.Equal(a.BreaksApproved, []string{"Group", "IP", "MAC"}) {
		t.Fatalf("offline workflows on IoT: %+v", a)
	}
	if a := action(t, r, "act:vlan-egress:Lab->internet"); len(a.BreaksApproved) != 0 {
		t.Fatalf("workflows on another VLAN: %+v", a)
	}
}

// TestDispositionTraversal exercises competing evidence for the same destination.
func TestDispositionTraversal(t *testing.T) {
	s := Simulation{
		Nodes: []SimNode{{ID: "src"}, {ID: "dst", LocalExposure: "Local LAN", EntryExposure: "WAN TCP/443"}, {ID: "peer"}},
		Edges: []SimEdge{
			{From: "src", To: "dst", Tier: "likely", RiskIDs: []string{"accepted"}},
			{From: "src", To: "dst", Tier: "likely", Label: "independent"},
			{From: "dst", To: "peer", Tier: "likely", CutIDs: []string{"also-accepted", "accepted"}, RiskIDs: []string{"accepted"}},
			{From: "internet", To: "dst", Tier: "wan", Label: "WAN TCP/443", CutIDs: []string{"accepted", "excluded"}},
			{From: "src", To: "peer", Tier: "takeover", RiskIDs: []string{"excluded"}},
		},
	}
	s.ApplyRiskDispositions(func(id string) (string, string) {
		if id == "excluded" {
			return "false-positive", id
		}
		return "accept", id
	})
	host, ok := s.SimulateHost("src", ModeRealistic, nil)
	if !ok || len(host.Paths) != 2 || host.Paths[0].Label != "independent" || host.Paths[0].OverrideState != "" || host.Paths[0].Target.EntryExposure != "Local LAN" {
		t.Fatalf("independent route or local entry lost: %+v", host)
	}
	if p := host.Paths[1]; p.Hop != 2 || p.OverrideState != "accepted" || !slices.Equal(p.OverrideIDs, []string{"accepted", "also-accepted"}) {
		t.Fatalf("expected accepted second hop, got %+v", p)
	}
	if s.AcceptedEdgeCount != 2 || s.ExcludedFalsePositiveCount != 2 || !slices.Equal(s.ExcludedFalsePositiveIDs, []string{"excluded"}) || slices.Contains(host.RelevantFixes, "excluded") {
		t.Fatalf("unexpected projected simulation: %+v", s)
	}
}

// TestOutdoorVoiceAndMonitorPorts keeps a phone VLAN reachable independently
// of trunk policy and distinguishes copied frames from a routed network path.
func TestOutdoorVoiceAndMonitorPorts(t *testing.T) {
	const sw = "00:00:5e:00:53:01"
	s := &unifi.Snapshot{
		Networks:         []unifi.Network{network("guest"), network("voice"), network("office")},
		Clients:          []unifi.Client{client("desk", "192.0.2.20", "office")},
		FirewallPolicies: []unifi.FirewallPolicy{allow("voice", "office")},
		Devices:          []unifi.Device{{MAC: sw, Name: "Garden", Type: "usw", Ports: []unifi.SwitchPort{{PortIdx: 2, Enabled: true, Up: true, NativeNetworkID: "guest", NativeNetworkName: "guest", Forward: "native"}}}},
	}
	port := &s.Devices[0].Ports[0]
	run := func() Report {
		ports, _, _ := risk.AnalyzeSwitchPorts(s, config.NetworkConfig{}, nil, nil)
		return Evaluate(Input{Snapshot: s, SwitchPorts: ports})
	}
	if x := exposure(t, run(), Physical, "desk", "network access"); x.State != "contained" {
		t.Fatal(x)
	}
	// The custom allowlist alone cannot reach the office. Its only allowed tag is guest.
	port.TaggedVLANMgmt, port.TaggedNetworkIDs = "custom", []string{"guest"}
	if x := exposure(t, run(), Physical, "desk", "network access"); x.State != "contained" {
		t.Fatal(x)
	}
	port.VoiceNetworkID = "voice"
	for _, mode := range []string{"block_all", "custom"} {
		port.TaggedVLANMgmt = mode
		r := run()
		if x := exposure(t, r, Physical, "desk", "network access"); x.State != "no-known-path" {
			t.Fatal(mode, x)
		}
		action(t, r, "act:port-tags:"+sw+":2")
		child := unifi.Device{UplinkMAC: sw, UplinkPort: 2}
		nets, unknown := uplinkNetworks(s, child)
		if unknown || !slices.ContainsFunc(nets, func(n unifi.Network) bool { return n.ID == "voice" }) {
			t.Fatal(mode, nets, unknown)
		}
	}
	port.TaggedVLANMgmt, port.VoiceNetworkID = "block_all", "missing"
	if _, unknown := uplinkNetworks(s, unifi.Device{UplinkMAC: sw, UplinkPort: 2}); !unknown {
		t.Fatal("unresolved voice VLAN was treated as known")
	}
	action(t, run(), "act:verify:tagged-vlans:"+sw+":2")
	port.OpMode, port.MirrorPortIdx = "mirror", 7
	r := run()
	if x := exposure(t, r, Physical, sw, "mirrored traffic on port #2"); x.State != "exposed" {
		t.Fatal(x)
	}
	if a := action(t, r, "act:port-ext:"+sw+":2"); !strings.Contains(a.Reason, "passive copy of traffic from port #7") {
		t.Fatal(a)
	}
	if slices.ContainsFunc(r.Exposures, func(x Exposure) bool { return x.Entry == Physical && x.Asset == "desk" && x.State != "contained" }) {
		t.Fatal("mirror granted network access", r.Exposures)
	}
	port.Enabled = false
	if slices.ContainsFunc(run().Actions, func(a Action) bool { return a.ID == "act:port-ext:"+sw+":2" }) {
		t.Fatal("disabled mirror exposed a monitor")
	}
}

// TestOutdoorFallbackAndLAG exercises network reachability through a fallback
// assignment separately from removable tags, the primary link and its members.
func TestOutdoorFallbackAndLAG(t *testing.T) {
	const sw = "00:00:5e:00:53:01"
	deny := allow("guest", "office")
	deny.Action = "BLOCK"
	s := &unifi.Snapshot{
		FirewallPolicies: []unifi.FirewallPolicy{deny, allow("fallback", "office")},
		Networks:         []unifi.Network{network("guest"), network("fallback"), network("office")},
		Clients:          []unifi.Client{client("desk", "192.0.2.20", "office")},
		SecuritySettings: &unifi.SiteSecuritySettings{Dot1XFallbackNetworkID: "fallback"},
		Devices: []unifi.Device{{MAC: sw, Name: "Garden", Ports: []unifi.SwitchPort{{PortIdx: 2, Enabled: true, Up: true,
			OpMode: "aggregate", NativeNetworkID: "guest", Dot1XCtrl: "auto", Forward: "native"}}}},
	}
	port := &s.Devices[0].Ports[0]
	run := func(zone string) Report {
		cfg := config.NetworkConfig{PhysicalPorts: []config.PhysicalPortRule{{Device: sw, Port: 2, Zone: zone}}}
		ports, _, _ := risk.AnalyzeSwitchPorts(s, cfg, nil, nil)
		return Evaluate(Input{Snapshot: s, SwitchPorts: ports})
	}
	for _, enabled := range []*bool{nil, new(false), new(true)} {
		s.SecuritySettings.Dot1XEnabled = enabled
		r := run("external")
		x := exposure(t, r, Physical, "desk", "network access")
		active := enabled != nil && *enabled
		a := action(t, r, "act:port-ext:"+sw+":2")
		want := "contained"
		if active {
			want = "no-known-path"
		}
		if x.State != want || strings.Contains(a.Reason, "fallback network") != active ||
			slices.ContainsFunc(r.Actions, func(a Action) bool { return a.ID == "act:port-tags:"+sw+":2" }) {
			t.Fatal(active, x, a)
		}
	}
	s.Visibility = &unifi.SiteVisibility{SettingsAvailable: false}
	a := action(t, run("external"), "act:port-ext:"+sw+":2")
	if strings.Contains(a.Reason, "Per-device") || !strings.Contains(a.Reason, "fallback network") {
		t.Fatalf("outage changed fallback exposure or credited stale authentication: %s", a.Reason)
	}
	s.Visibility = nil
	port.Dot1XCtrl = "multi_host"
	r := run("external")
	if x := exposure(t, r, Physical, "desk", "network access"); x.State != "no-known-path" || strings.Contains(action(t, r, "act:port-ext:"+sw+":2").Reason, "Per-device") {
		t.Fatal("multi-host fallback", x)
	}
	port.IsLAGMember = true
	r = run("external")
	if slices.ContainsFunc(r.Actions, func(a Action) bool { return a.ID == "act:port-ext:"+sw+":2" }) {
		t.Fatal("secondary member created an outdoor socket")
	}
	r = run("external_uplink")
	action(t, r, "act:port-ext:"+sw+":2")
	if x := exposure(t, r, Physical, "desk", "network access"); x.State != "no-known-path" {
		t.Fatal("missing feeder fallback path", x)
	}
	s.SecuritySettings.Dot1XFallbackNetworkID = "missing"
	action(t, run("external_uplink"), "act:verify:dot1x-fallback:"+sw+":2")
}

// TestWiFiEntryAssignments checks every seeded wireless position so a
// secondary VLAN or an idle broadcasting AP cannot disappear from Blast.
func TestWiFiEntryAssignments(t *testing.T) {
	const live, group, observed, other = "02:00:00:00:00:a1", "02:00:00:00:00:a2", "02:00:00:00:00:a3", "02:00:00:00:00:a4"
	shared := unifi.WLANConfig{ID: "w", Name: "Shared", Enabled: true, IsGuest: true, NetworkID: "a",
		PPSKEnabled: true, PPSKNetworkIDs: []string{"b"}, BroadcastAPMACs: []string{group}}
	s := &unifi.Snapshot{Networks: []unifi.Network{network("a"), network("b"), network("c")},
		WLANs: []unifi.WLANConfig{shared, {Name: "Enhanced", Security: "owe", NetworkID: "c", Enabled: true, BroadcastAPMACs: []string{group}},
			{Name: "Disabled", Security: "open", NetworkID: "c"}, {Name: "Staff", Security: "wpaeap", NetworkID: "c", Enabled: true}},
		Devices: []unifi.Device{{Type: "uap", MAC: live, BroadcastWLANIDs: []string{"w"}},
			{Type: "uap", MAC: group}, {Type: "uap", MAC: observed, BroadcastSSIDs: []string{"Other"}}, {Type: "uap", MAC: other, BroadcastSSIDs: []string{"Other"}}},
		Clients: []unifi.Client{{APMAC: observed, ESSID: "Shared", NetworkID: "b"}, {APMAC: other, ESSID: "Shared", NetworkID: "c"}}}
	positions := func() []string {
		b := builder{Input: Input{Snapshot: s}, graph: &graph{ids: map[fact]int{}}, positions: map[risk.Position]fact{}}
		b.entries()
		var result []string
		for p := range b.positions {
			result = append(result, p.NetworkID+"/"+p.SSID+"/"+p.APMAC)
		}
		slices.Sort(result)
		return result
	}
	want := []string{"a/Shared/" + live, "a/Shared/" + group, "a/Shared/" + observed, "b/Shared/" + live, "b/Shared/" + group, "b/Shared/" + observed, "c/Enhanced/" + group}
	if got := positions(); !slices.Equal(got, want) {
		t.Fatalf("Wi-Fi entry positions = %v, want %v", got, want)
	}
	s.Clients = nil
	s.WLANs = s.WLANs[:1]
	s.WLANs[0].BroadcastAPMACs = nil
	s.WLANs[0].PPSKEnabled = false
	s.Devices = []unifi.Device{{Type: "uap", MAC: live}, {Type: "uap", MAC: other}}
	if got := positions(); !slices.Equal(got, []string{"a/Shared/" + live, "a/Shared/" + other}) {
		t.Fatalf("unscoped APs = %v", got)
	}
	s.Devices[0].State, s.Devices[0].Adopted = "offline", new(true)
	s.Devices[0].BroadcastSSIDs = []string{}
	if got := positions(); !slices.Equal(got, []string{"a/Shared/" + live, "a/Shared/" + other}) {
		t.Fatal("offline adopted AP changed Wi-Fi entry points", got)
	}
	s.Devices[1].State = "pending"
	s.Clients = []unifi.Client{{APMAC: other, ESSID: "Shared", NetworkID: "a"}}
	if got := positions(); !slices.Equal(got, []string{"a/Shared/" + live}) {
		t.Fatal("stale association on pending AP", got)
	}
	s.Clients = nil
	s.Devices = nil
	if got := positions(); !slices.Equal(got, []string{"a/Shared/"}) {
		t.Fatalf("unknown attachment = %v", got)
	}
}

// TestWirelessProtection checks the confidentiality explanation for clients
// using a secondary PPSK network and rejects unrelated WLANs of the same name.
func TestWirelessProtection(t *testing.T) {
	for _, tc := range []struct {
		w    unifi.WLANConfig
		want string
	}{
		{unifi.WLANConfig{Security: "owe"}, "opportunistically"},
		{unifi.WLANConfig{Security: "owe_transition"}, "unencrypted fallback"},
		{unifi.WLANConfig{Security: "open"}, "no wireless link encryption"},
		{unifi.WLANConfig{Security: "wep"}, "WEP"},
		{unifi.WLANConfig{Security: "wpapsk", WPAEnc: "tkip"}, "TKIP"},
		{unifi.WLANConfig{Security: "wpapsk"}, "WPA2-PSK"},
		{unifi.WLANConfig{Security: "wpapsk", WPA3Support: true}, "WPA3-SAE"},
		{unifi.WLANConfig{Security: "wpapsk", WPA3Support: true, WPA3Transition: true}, "WPA2 fallback"},
		{unifi.WLANConfig{Security: "wpaeap"}, "WPA2 Enterprise"},
		{unifi.WLANConfig{Security: "wpaeap", WPA3Support: true, WPA3Transition: true}, "WPA2/WPA3 Enterprise"},
		{unifi.WLANConfig{Security: "wpaeap", WPA3Enhanced192: true}, "WPA3 Enterprise"},
	} {
		w := tc.w
		w.Enabled, w.NetworkID, w.Name, w.PPSKEnabled, w.PPSKNetworkIDs = true, "office", "Shared", true, []string{"sensors"}
		wrong := unifi.WLANConfig{Name: "Shared", Enabled: true, Security: "open", NetworkID: "other"}
		got := wirelessProtection([]unifi.WLANConfig{wrong, w}, unifi.Client{ESSID: "Shared", NetworkID: "sensors"})
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: %s", w.EffectiveSecurityClass(), got)
		}
		if w.EffectiveSecurityClass() == "wpa2-psk" || w.EffectiveSecurityClass() == "wpa2-wpa3-psk" {
			if !strings.Contains(got, "Each key has its own passphrase") || !strings.Contains(got, "Only clients sharing the same key") {
				t.Error(got)
			}
			w.PPSKEnabled = false
			plain := wirelessProtection([]unifi.WLANConfig{w}, unifi.Client{ESSID: w.Name, NetworkID: w.NetworkID})
			if strings.Contains(plain, "private pre-shared keys") || !strings.Contains(plain, "shared passphrase") {
				t.Error(plain)
			}
		}
	}
}

// TestWiFiEntryCrossSSID checks the end-to-end remedy for a guest broadcast
// that shares a secondary VLAN and AP with an isolated staff SSID.
func TestWiFiEntryCrossSSID(t *testing.T) {
	const ap = "02:00:00:00:00:0a"
	cl := client("service", "192.0.2.10", "office")
	cl.APMAC, cl.ESSID = ap, "Staff"
	s := &unifi.Snapshot{Networks: []unifi.Network{network("guest"), network("office")}, Clients: []unifi.Client{cl},
		Devices: []unifi.Device{{Type: "uap", MAC: ap, BroadcastSSIDs: []string{"Lobby", "Staff"}}},
		WLANs: []unifi.WLANConfig{
			{Name: "Lobby", Enabled: true, IsGuest: true, L2Isolation: true, NetworkID: "guest", PPSKEnabled: true, PPSKNetworkIDs: []string{"office"}},
			{Name: "Staff", Enabled: true, L2Isolation: true, NetworkID: "office", Security: "wpaeap"},
		}}
	in := Input{Snapshot: s, Assets: map[string]classify.AssetProfile{cl.ID: {Tier: classify.TierCrown}}}
	observed(&in, cl, 443, checks.GrantControl)
	r := Evaluate(in)
	if x := exposure(t, r, WiFi, cl.ID, "control"); x.State != "unknown" {
		t.Fatalf("unverified cross-SSID access: %+v", x)
	}
	if a := action(t, r, "act:verify:cross-ssid:office"); a.Lane != LaneVerify || !strings.Contains(a.Reason, "cross-SSID blocking") {
		t.Fatal(a)
	}
	s.WLANs[0].L2Isolation = false
	r = Evaluate(in)
	if x := exposure(t, r, WiFi, cl.ID, "control"); x.State != "exposed" {
		t.Fatal(x)
	}
	a := action(t, r, "act:l2-peers:office:cross-ssid")
	if !strings.Contains(a.Reason, "separate VLANs") {
		t.Fatalf("incorrect cross-SSID remedy: %+v", a)
	}
	s.WLANs[0].PPSKEnabled = false
	if x := exposure(t, Evaluate(in), WiFi, cl.ID, "control"); x.State == "exposed" {
		t.Fatalf("inactive PPSK still grants access: %+v", x)
	}
}

// TestWiFiHiddenPPSKAssignments requests verification only for active wireless entry points.
func TestWiFiHiddenPPSKAssignments(t *testing.T) {
	s := &unifi.Snapshot{Networks: []unifi.Network{network("guest")}, WLANs: []unifi.WLANConfig{{ID: "w", Name: "Lobby", NetworkID: "guest", Security: "wpapsk", PPSKEnabled: true, PPSKNetworksUnknown: true}}}
	for _, tc := range []struct{ enabled, guest, want bool }{{true, true, true}, {true, false, false}, {false, true, false}} {
		s.WLANs[0].Enabled, s.WLANs[0].IsGuest = tc.enabled, tc.guest
		got := slices.ContainsFunc(Evaluate(Input{Snapshot: s}).Actions, func(a Action) bool {
			return a.ID == "act:verify:ppsk-networks:w" && a.Lane == LaneVerify && strings.Contains(a.Title, "Lobby")
		})
		if got != tc.want {
			t.Errorf("enabled=%v guest=%v: verification=%v", tc.enabled, tc.guest, got)
		}
	}
}

// TestMultiAPServiceCache verifies a single routed decision for all anonymous AP
// positions, while local peer attachments and concrete source selectors remain distinct.
func TestMultiAPServiceCache(t *testing.T) {
	dst := client("service", "192.0.2.10", "office")
	rule := allow("guest", "office")
	snap := &unifi.Snapshot{Networks: []unifi.Network{network("guest"), network("office")}, FirewallPolicies: []unifi.FirewallPolicy{rule}, Clients: []unifi.Client{dst}}
	o := risk.NewOracle(snap, config.NetworkConfig{})
	cache := routedServiceCache{}
	calls := 0
	query := func(p risk.Position, dst unifi.Client, proto string, port int, family string) risk.IsolationCell {
		calls++
		return o.Service(p, dst, proto, port, family)
	}
	s := socket{dst.ID, dst.IP, "tcp", 443}
	for i := 1; i <= 8; i++ {
		p := risk.Position{NetworkID: "guest", APMAC: fmt.Sprintf("02:00:00:00:00:%02x", i), SSID: "Lobby"}
		cell := cache.service(query, p, "guest", false, dst, s, "ipv4")
		if cell.Effective != "allow" || calls != 1 {
			t.Fatalf("AP %d: %+v, %d oracle queries", i, cell, calls)
		}
	}
	for _, p := range []risk.Position{{NetworkID: "office", SSID: "Office"}, {NetworkID: "guest", IP: "192.0.2.99"}, {NetworkID: "guest", Zone: "External"}} {
		want := o.Service(p, pin(dst, s.ip), s.proto, s.port, "ipv4")
		got := cache.service(query, p, p.NetworkID, p.NetworkID == "office", dst, s, "ipv4")
		if got.Effective != want.Effective || got.PathKind != want.PathKind || got.SourceIP != want.SourceIP || len(cache) != 1 {
			t.Fatalf("source %+v: %+v, want %+v", p, got, want)
		}
	}
	// Unpinned gateway management queries must keep IPv4 and IPv6 decisions independent.
	gateway := socket{host: "gateway", proto: "tcp", port: 443}
	p := risk.Position{NetworkID: "guest"}
	before := calls
	for _, fam := range []string{"ipv4", "ipv6", "ipv4", "ipv6"} {
		cell := cache.service(query, p, "guest", false, dst, gateway, fam)
		if cell.IPFamily != fam {
			t.Fatalf("wrong gateway family: %+v", cell)
		}
	}
	if calls != before+2 {
		t.Fatalf("queried gateway management %d times", calls-before)
	}
}

// TestCustomNATAndLeaseScope verifies independent rule cuts and scopes unknown Internet edges to applicable hosts.
func TestCustomNATAndLeaseScope(t *testing.T) {
	a, b := client("office", "192.0.2.9", "off"), client("guest", "198.51.100.9", "on")
	s := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true},
		Networks: []unifi.Network{{ID: "off", Name: "off", ZoneName: "Internal", UPnPLanEnabled: new(false)}, {ID: "on", Name: "on", ZoneName: "Internal", UPnPLanEnabled: new(true)}},
		Clients:  []unifi.Client{a, b}, SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabled: true, UPnPSecureMode: true}}
	in := Input{Snapshot: s, Profiles: []probe.HostProfile{{Client: a, ProbeIP: a.IP, OpenPorts: []int{443}}, {Client: b, ProbeIP: b.IP, OpenPorts: []int{443}}}}
	r := Evaluate(in)
	if slices.ContainsFunc(r.Exposures, func(x Exposure) bool { return x.Entry == Internet && x.Asset == a.ID && x.State == "unknown" }) {
		t.Fatalf("disabled VLAN inherited lease uncertainty: %+v", r.Exposures)
	}
	if x := exposure(t, r, Internet, b.ID, "network access"); x.State != "unknown" {
		t.Fatal(x)
	}
	v := action(t, r, "act:verify:upnp-leases:site")
	if !v.targetAssets[b.ID] || v.targetAssets[a.ID] {
		t.Fatal(v)
	}
	s.SecuritySettings.UPnPSecureMode = false
	r = Evaluate(in)
	v = action(t, r, v.ID)
	if !v.targetAssets[a.ID] || !v.targetAssets[b.ID] {
		t.Fatal(v)
	}
	if x := exposure(t, r, Internet, a.ID, "network access"); x.State != "unknown" {
		t.Fatal(x)
	}
	s.Networks[1].UPnPLanEnabled = new(false)
	r = Evaluate(in)
	if slices.ContainsFunc(r.Exposures, func(x Exposure) bool { return x.Entry == Internet && x.State == "unknown" }) || slices.ContainsFunc(r.Actions, func(a Action) bool { return a.ID == v.ID }) {
		t.Fatal("UPnP verification survived last VLAN opt-out")
	}
	s.NATRules = []unifi.NATRule{{Type: "DNAT", PortForward: unifi.PortForward{ID: "host", Name: "Server", Enabled: true, AllPorts: true, Proto: "all", FwdIP: a.IP, FwdPort: "1-65535", DstPort: "1-65535"}}}
	r = Evaluate(in)
	action(t, r, "act:wan-pf:dnat:host")
	if x := exposure(t, r, Internet, a.ID, "public access to tcp/443"); x.State != "exposed" {
		t.Fatal(x)
	}
	s.NATRules[0].Name = "Firewall Router UI"
	s.NATRules[0].TargetUnknown = true
	for _, target := range []string{"::ffff:" + a.IP, "", "invalid"} {
		s.NATRules[0].FwdIP = target
		r = Evaluate(in)
		v = action(t, r, "act:verify:wan-nat:site")
		if !v.targetAssets[a.ID] || v.targetAssets[b.ID] != (target != "::ffff:"+a.IP) {
			t.Fatal(target, v)
		}
		if x := exposure(t, r, Internet, a.ID, "network access"); x.State != "unknown" {
			t.Fatal(x)
		}
		if unrelated := slices.ContainsFunc(r.Exposures, func(x Exposure) bool { return x.Entry == Internet && x.Asset == b.ID && x.State == "unknown" }); unrelated != v.targetAssets[b.ID] {
			t.Fatal(r.Exposures)
		}
		if slices.ContainsFunc(r.Actions, func(a Action) bool { return a.ID == "act:verify:firewall:site" || a.ID == "act:verify:router:site" }) {
			t.Fatal(r.Actions)
		}
	}
	s.Visibility.NATRulesAvailable, s.NATRules = false, nil
	r = Evaluate(in)
	for _, cl := range s.Clients {
		if x := exposure(t, r, Internet, cl.ID, "network access"); x.State != "unknown" {
			t.Fatal(x)
		}
	}
}

// TestDownstreamContainmentUnknown extends uncertainty past an unverified route only when
// the route carries a possible control grant that the mode permits. Uncertain targets
// never count as reached or threatened, and cutting the route clears them.
func TestDownstreamContainmentUnknown(t *testing.T) {
	s := Simulation{Nodes: []SimNode{{ID: "root"}, {ID: "middle"}, {ID: "storage", Tier: "crown"}, {ID: "leaf"}},
		Edges: []SimEdge{{From: "root", To: "middle", CutIDs: []string{"boundary"}},
			{From: "middle", To: "storage", Tier: "takeover"}, {From: "storage", To: "middle", Tier: "takeover"},
			{From: "storage", To: "leaf", Tier: "takeover"}}}
	for _, tc := range []struct {
		tier        string
		mode        SimulationMode
		unknown, l2 int
	}{
		{"unknown-takeover", ModeProven, 3, 0}, {"unknown-likely", ModeRealistic, 3, 0}, {"unknown-likely", ModeProven, 0, 0},
		{"unknown-worst", ModeWorstCase, 3, 0}, {"unknown-worst", ModeRealistic, 0, 0},
		{"unknown", ModeWorstCase, 1, 0}, {"l2", ModeWorstCase, 0, 1},
	} {
		s.Edges[0].Tier = tc.tier
		got, _ := s.SimulateHost("root", tc.mode, nil)
		if got.TotalReach != tc.l2 || got.L2Exposed != tc.l2 || len(got.Paths) != tc.l2 || len(got.CriticalThreatened) != 0 || len(got.UnknownTargets) != tc.unknown {
			t.Errorf("%s/%s: got %d reached, %d L2, %d critical and %d uncertain", tc.tier, tc.mode, got.TotalReach, got.L2Exposed, len(got.CriticalThreatened), len(got.UnknownTargets))
		}
		cut, _ := s.SimulateHost("root", tc.mode, []string{"boundary"})
		if cut.TotalReach != 0 || len(cut.UnknownTargets) != 0 {
			t.Errorf("cut %s: got %d reached and %d uncertain", tc.tier, cut.TotalReach, len(cut.UnknownTargets))
		}
	}
}

// TestSourceAddressUncertainty leaves an IPv6 path unverified when policy allows the
// source network's IPv6 prefix but the source has no recorded IPv6 address. A recorded
// address makes the same path reachable.
func TestSourceAddressUncertainty(t *testing.T) {
	in, src, dst := routedSimulation()
	in.Snapshot.Networks[0].IPv6Subnet = "2001:db8:1::/64"
	in.Snapshot.Networks[1].IPv6Subnet = "2001:db8:2::/64"
	dst.IPv6 = []string{"2001:db8:2::2"}
	in.Snapshot.Clients[1] = dst
	block4 := allow("guest", "lan")
	block4.ID, block4.Action, block4.IPVersion = "block4", "BLOCK", "ipv4"
	allow6 := allow("guest", "lan")
	allow6.ID, allow6.IPVersion = "allow6", "ipv6"
	in.Snapshot.FirewallPolicies = []unifi.FirewallPolicy{block4, allow6}
	observed(&in, dst, 8000, checks.GrantControl)
	in.Findings[0].ObservedIPs = []string{dst.IPv6[0]}
	for _, tc := range []struct {
		ip, action          string
		worstUnknown, reach int
	}{
		{"", "ALLOW", 1, 0}, {"2001:db8:1::1", "ALLOW", 0, 1}, {"", "BLOCK", 0, 0},
	} {
		in.Snapshot.Clients[0].IPv6 = nil
		if tc.ip != "" {
			in.Snapshot.Clients[0].IPv6 = []string{tc.ip}
		}
		in.Snapshot.FirewallPolicies[1].Action = tc.action
		s := Evaluate(in).Simulation
		if tc.worstUnknown == 1 && !slices.ContainsFunc(s.Edges, func(e SimEdge) bool {
			return e.From == src.ID && e.To == dst.ID && e.Tier == "unknown-worst" && slices.Contains(e.CutIDs, "act:check:control-service:service:8000")
		}) {
			t.Errorf("missing source-address evidence: %v", s.Edges)
		}
		for _, mode := range []SimulationMode{ModeProven, ModeRealistic, ModeWorstCase} {
			got, _ := s.SimulateHost(src.ID, mode, nil)
			want := 0
			if mode == ModeWorstCase {
				want = tc.worstUnknown
			}
			if got.TotalReach != tc.reach || len(got.UnknownTargets) != want {
				t.Errorf("%s source %q policy %s: got %d reached and %d unknown", mode, tc.ip, tc.action, got.TotalReach, len(got.UnknownTargets))
			}
		}
	}
}

// TestLocalListenerMissingSourceAddress keeps a same-network IPv6 listener unverified
// without a recorded IPv6 source address. Client isolation still blocks the path.
func TestLocalListenerMissingSourceAddress(t *testing.T) {
	in, src, dst := routedSimulation()
	dst.NetworkID, dst.NetworkName = src.NetworkID, src.NetworkName
	dst.IP, dst.IPv6 = "", []string{"2001:db8:1::2"}
	src.APMAC, src.ESSID = "02:00:00:00:00:01", "Visitors"
	dst.APMAC, dst.ESSID = src.APMAC, src.ESSID
	in.Snapshot.Clients = []unifi.Client{src, dst}
	in.Snapshot.WLANs = []unifi.WLANConfig{{Name: src.ESSID, NetworkID: src.NetworkID, Enabled: true}}
	observed(&in, dst, 8000, checks.GrantControl)
	in.Findings[0].ObservedIPs = dst.IPv6
	for _, isolated := range []bool{false, true} {
		in.Snapshot.WLANs[0].L2Isolation = isolated
		sim := Evaluate(in).Simulation
		for _, mode := range []SimulationMode{ModeProven, ModeRealistic, ModeWorstCase} {
			r, ok := sim.SimulateHost(src.ID, mode, nil)
			possible := slices.ContainsFunc(r.UnknownTargets, func(n SimNode) bool { return n.ID == dst.ID })
			if !ok || possible != (mode == ModeWorstCase && !isolated) || r.TotalReach != 0 {
				t.Errorf("%s isolated=%t: reached %d, listener unverified %t", mode, isolated, r.TotalReach, possible)
			}
		}
	}
}

// TestUnverifiedWANEntry marks a host's entry as WAN unverified while ingress telemetry
// is missing, without adding a WAN route. The mark applies to local entry and to a known
// WAN route, and it survives cutting that route.
func TestUnverifiedWANEntry(t *testing.T) {
	in, _, dst := routedSimulation()
	in.Snapshot.Visibility = &unifi.SiteVisibility{GatewayPoliciesAvailable: true, NATRulesAvailable: true}
	observed(&in, dst, 8000, checks.GrantControl)
	for _, complete := range []bool{false, true} {
		in.Snapshot.Visibility.PortForwardsAvailable = complete
		s := Evaluate(in).Simulation
		host, _ := s.SimulateHost(dst.ID, ModeProven, nil)
		entry := "Local LAN (WAN unverified)"
		if complete {
			entry = "Local LAN"
		}
		if host.Host.WANEntryUnknown == complete || host.Host.LocalExposure != "Local LAN" || host.Host.EntryExposure != entry || slices.ContainsFunc(s.Edges, func(e SimEdge) bool { return e.Tier == "wan" && e.To == dst.ID }) {
			t.Errorf("complete=%t: node=%+v edges=%v", complete, host.Host, s.Edges)
		}
	}
	// Missing NAT telemetry keeps the mark on a port-forwarded host before and after the cut
	in.Snapshot.Visibility.NATRulesAvailable = false
	in.Snapshot.PortForwards = []unifi.PortForward{{ID: "web", Enabled: true, Proto: "tcp", DstPort: "8000", FwdIP: dst.IP, FwdPort: "8000"}}
	s := Evaluate(in).Simulation
	before, _ := s.SimulateHost(dst.ID, ModeRealistic, nil)
	after, _ := s.SimulateHost(dst.ID, ModeRealistic, []string{"act:wan-pf:web"})
	if !before.Host.WANEntryUnknown || before.Host.EntryExposure != "WAN TCP/8000 (WAN unverified)" || !after.Host.WANEntryUnknown || after.Host.EntryExposure != "Local LAN (WAN unverified)" {
		t.Errorf("known route and telemetry gap: before=%+v after=%+v", before.Host, after.Host)
	}
}

// TestQuietAttachmentIngress decides containment of a multi-homed host from every
// attachment, including one without a listener.
func TestQuietAttachmentIngress(t *testing.T) {
	quiet := client("dual", "192.0.2.10", "aux")
	busy := client("dual", "198.51.100.10", "lan")
	quiet.MAC, busy.MAC = "02:00:00:00:00:10", "02:00:00:00:00:10"
	for _, want := range []string{"unknown", "exposed", "contained"} {
		t.Run(want, func(t *testing.T) {
			aux := network("aux")
			policy := allow("External", "aux")
			switch want {
			case "unknown":
				aux.Purpose = "vlan-only"
			case "contained":
				policy.Action = "BLOCK"
			}
			in := Input{Snapshot: &unifi.Snapshot{Clients: []unifi.Client{quiet, busy}, Networks: []unifi.Network{aux, network("lan")},
				FirewallPolicies: []unifi.FirewallPolicy{policy}, Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true}},
				Profiles: []probe.HostProfile{{Client: busy, ProbeIP: busy.IP, OpenPorts: []int{8000}}}}
			r := Evaluate(in)
			host, ok := r.Simulation.SimulateHost(quiet.MAC, ModeProven, nil)
			wan := slices.ContainsFunc(r.Simulation.Edges, func(e SimEdge) bool { return e.To == quiet.MAC && e.Tier == "wan" })
			if !ok || host.Host.LocalExposure != "Local LAN" || host.Host.WANEntryUnknown != (want == "unknown") || wan != (want == "exposed") {
				t.Errorf("entry=%q unverified=%t WAN edge=%t", host.Host.EntryExposure, host.Host.WANEntryUnknown, wan)
			}
			if want == "unknown" && host.Host.EntryExposure != "Local LAN (WAN unverified)" {
				t.Errorf("entry label = %q", host.Host.EntryExposure)
			}
			if !slices.ContainsFunc(r.Exposures, func(x Exposure) bool {
				return x.Entry == Internet && x.Asset == quiet.MAC && x.State == want && (want == "exposed" || x.Consequence == "network access")
			}) {
				t.Errorf("missing %s WAN exposure: %v", want, r.Exposures)
			}
			for _, x := range r.Exposures {
				if x.Entry == Internet && x.Asset == quiet.MAC && x.State == "contained" && want != "contained" {
					t.Errorf("conflicting containment: %+v", x)
				}
			}
		})
	}
}

// TestUncertainWorstCaseListeners marks a managed host uncertain only in Worst-Case mode
// and only when the unverified route to its manager ends at a pivot or worst-case
// listener. Neither host counts as reached or threatened.
func TestUncertainWorstCaseListeners(t *testing.T) {
	for _, kind := range []string{"pivot", "worst", "quiet"} {
		t.Run(kind, func(t *testing.T) {
			in, src, dst := routedSimulation()
			leaf := client("managed", "203.0.113.8", "storage")
			in.Snapshot.Clients = append(in.Snapshot.Clients, leaf)
			in.Snapshot.Networks = append(in.Snapshot.Networks, network("storage"))
			in.Assets = map[string]classify.AssetProfile{dst.ID: {Manages: []string{leaf.ID}}, leaf.ID: {Tier: classify.TierCrown}}
			in.Snapshot.FirewallPolicies[0].UnsupportedReason = "Source selector unresolved"
			switch kind {
			case "pivot":
				in.Profiles = []probe.HostProfile{{Client: dst, ProbeIP: dst.IP, OpenPorts: []int{22}}}
			case "worst":
				in.CVEMatches = []cve.Match{{Confidence: cve.ConfidencePotential,
					Product: cve.Product{HostIP: dst.IP, Label: "Service", Ports: []cve.EndpointPort{{Port: 8000}}},
					Record: cve.Record{ID: "CVE-example", AttackVector: "N", Severity: checks.SeverityCritical,
						CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"}}}
			}
			s := Evaluate(in).Simulation
			qualified := slices.ContainsFunc(s.Edges, func(e SimEdge) bool { return e.From == src.ID && e.To == dst.ID && e.Tier == "unknown-worst" })
			if qualified != (kind != "quiet") {
				t.Errorf("qualified uncertain listener = %t", qualified)
			}
			for _, mode := range []SimulationMode{ModeProven, ModeRealistic, ModeWorstCase} {
				r, _ := s.SimulateHost(src.ID, mode, nil)
				middle := slices.ContainsFunc(r.UnknownTargets, func(n SimNode) bool { return n.ID == dst.ID })
				downstream := slices.ContainsFunc(r.UnknownTargets, func(n SimNode) bool { return n.ID == leaf.ID })
				if middle != (mode == ModeWorstCase) || downstream != (mode == ModeWorstCase && kind != "quiet") || r.TotalReach != 0 || len(r.CriticalThreatened) != 0 {
					t.Errorf("%s: uncertain listener=%t downstream=%t reached=%d critical=%d", mode, middle, downstream, r.TotalReach, len(r.CriticalThreatened))
				}
			}
		})
	}
}

// TestLinkLocalSourcePolicy denies routed traffic from a recorded link-local IPv6 source.
// The path stays possible in Worst-Case mode when policy allows the source MAC with some
// address in the source network's prefix.
func TestLinkLocalSourcePolicy(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	for _, tc := range []struct {
		name, mac, ip, action string
		possible              bool
	}{
		{"allow", "", "", "ALLOW", true}, {"deny", "", "", "BLOCK", false},
		{"own MAC", mac, "", "ALLOW", true}, {"other MAC", "02:00:00:00:00:02", "", "ALLOW", false},
		{"blocked MAC", mac, "", "BLOCK", false}, {"other MAC blocked", "02:00:00:00:00:02", "", "BLOCK", true},
		{"configured address", "", "2001:db8:1::42", "ALLOW", true}, {"off subnet", "", "2001:db8:7::42", "ALLOW", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, _, dst := routedSimulation()
			src := &in.Snapshot.Clients[0]
			src.MAC, src.IPv6 = mac, []string{"fe80::1"}
			in.Snapshot.Networks[0].IPv6Subnet = "2001:db8:1::/64"
			in.Snapshot.Networks[1].IPv6Subnet = "2001:db8:2::/64"
			dst.IPv6 = []string{"2001:db8:2::2"}
			in.Snapshot.Clients[1] = dst
			policy := &in.Snapshot.FirewallPolicies[0]
			policy.IPVersion, policy.Action = "ipv6", tc.action
			if tc.mac != "" {
				policy.Source.AnyTarget, policy.Source.MACs = false, []string{tc.mac}
			}
			if tc.ip != "" {
				policy.Source.AnyTarget, policy.Source.IPs = false, []string{tc.ip}
			}
			if tc.action == "BLOCK" {
				fallback := allow("guest", "lan")
				fallback.ID, fallback.IPVersion, fallback.Index = "fallback", "ipv6", policy.Index+1
				in.Snapshot.FirewallPolicies = append(in.Snapshot.FirewallPolicies, fallback)
			}
			observed(&in, dst, 8000, checks.GrantControl)
			in.Findings[0].ObservedIPs = dst.IPv6
			in.Oracle = risk.NewOracle(in.Snapshot, in.NetCfg)
			pos := risk.PositionForClient(*src)
			pos.IP = src.IPv6[0]
			if cell := in.Oracle.Service(pos, dst, "tcp", 8000, "ipv6"); cell.Effective != "deny" {
				t.Errorf("recorded link-local source gives %q", cell.Effective)
			}
			s := Evaluate(in).Simulation
			if tc.possible && !slices.ContainsFunc(s.Edges, func(e SimEdge) bool {
				return e.From == mac && e.To == dst.ID && e.Tier == "unknown-worst" && slices.Contains(e.CutIDs, "act:check:control-service:service:8000")
			}) {
				t.Error("missing unverified source-address edge")
			}
			for _, mode := range []SimulationMode{ModeProven, ModeRealistic, ModeWorstCase} {
				r, ok := s.SimulateHost(mac, mode, nil)
				possible := slices.ContainsFunc(r.UnknownTargets, func(n SimNode) bool { return n.ID == dst.ID })
				if !ok || r.TotalReach != 0 || possible != (mode == ModeWorstCase && tc.possible) {
					t.Errorf("%s: reached=%d uncertain=%t", mode, r.TotalReach, possible)
				}
			}
		})
	}
}
