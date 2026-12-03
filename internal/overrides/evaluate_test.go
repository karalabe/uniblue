// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package overrides

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/karalabe/uniblue/internal/blast"
	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/cve"
	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/unifi"
)

func TestRiskDispositions(t *testing.T) {
	const id = "act:check:UB-2026-0063:tv:8060"
	for _, d := range []Disposition{DispositionAccept, DispositionFalsePositive} {
		t.Run(string(d), func(t *testing.T) {
			rep := blast.Report{
				Actions: []blast.Action{{ID: id, ExposureScope: "guest"}},
				Simulation: &blast.Simulation{
					Nodes: []blast.SimNode{
						{ID: "guest", LocalExposure: "Guest network"},
						{ID: "tv", LocalExposure: "Local LAN", EntryExposure: "WAN TCP/8060"},
					},
					Edges: []blast.SimEdge{
						{From: "guest", To: "tv", Tier: "likely", RiskIDs: []string{id}},
						{From: "internet", To: "tv", Tier: "wan", Label: "WAN TCP/8060", CutIDs: []string{id}},
					},
				},
			}
			e := ApplyRisks(&rep, nil, EvaluateInput{Merged: Merged{Risks: []RiskOverride{{ID: id, Source: SourceUI, Disposition: d, Reason: "reviewed"}}}})
			if len(rep.Actions) != 0 || len(rep.SuppressedActions) != 1 || rep.SuppressedActions[0].Reason != "reviewed" || e.Rules[0].Observed.ExposureScope != "wan" {
				t.Fatalf("queue and evidence: %+v %+v", rep, e.Rules[0])
			}
			raw, err := json.Marshal(e.Rules[0])
			if err != nil || !bytes.Contains(raw, []byte(`"observed_baseline":`)) {
				t.Fatalf("missing observed baseline: %s (%v)", raw, err)
			}
			host, _ := rep.Simulation.SimulateHost("guest", blast.ModeRealistic, nil)
			if d == DispositionAccept {
				if host.TotalReach != 1 || host.Paths[0].OverrideState != "accepted" || !slices.Equal(host.Paths[0].OverrideIDs, []string{id}) || slices.Contains(host.RelevantFixes, id) {
					t.Fatalf("accepted conditional path: %+v", host)
				}
				if rep.Simulation.Nodes[1].EntryExposure != "WAN TCP/8060" {
					t.Fatalf("accepted WAN entry dropped: %+v", rep.Simulation.Nodes[1])
				}
			} else {
				if host.TotalReach != 0 || len(rep.Simulation.Edges) != 0 || rep.Simulation.ExcludedFalsePositiveCount != 2 {
					t.Fatalf("false positive route survived: %+v", host)
				}
				// Removing the only WAN edge refreshes the node's top-level EntryExposure directly.
				if rep.Simulation.Nodes[1].EntryExposure != "Local LAN" {
					t.Fatalf("stale WAN EntryExposure survived false-positive: %+v", rep.Simulation.Nodes[1])
				}
			}
		})
	}
	// Drifted rules re-enter rep.Actions with OverrideID and DriftReasons populated.
	rep := blast.Report{Actions: []blast.Action{{ID: id, HighestTierReduced: blast.P1, ExposureScope: "wan"}}}
	base := DriftBaseline{Priority: "P3", ExposureScope: "lan"}
	ApplyRisks(&rep, nil, EvaluateInput{Merged: Merged{Risks: []RiskOverride{{ID: id, Source: SourceUI, Disposition: DispositionAccept, Baseline: &base}}}})
	if len(rep.Actions) != 1 || rep.Actions[0].OverrideID != id || len(rep.Actions[0].DriftReasons) < 2 {
		t.Fatalf("drifted action missing attribution: %+v", rep.Actions)
	}
}

func TestDetectDrift(t *testing.T) {
	required, optional := true, false
	base := DriftBaseline{Priority: "P3", Severity: "medium", ExposureScope: "lan", MTLSEnforced: &required, Version: "1", CVEIDs: []string{"CVE-A"}, MemberIDs: []string{"original"}, Targets: []string{"192.0.2.10:tcp/443"}}
	cur := DriftBaseline{Priority: "P2", Severity: "high", ExposureScope: "guest", MTLSEnforced: &optional, Version: "2", CVEIDs: []string{"cve-b", "cve-a", "CVE-C"}, MemberIDs: []string{"original", "act:patch:CVE-B:host", "other"}, Targets: []string{"192.0.2.10:tcp/443", "192.0.2.20:tcp/22"}}
	want := []string{
		"Priority escalated from P3 to P2",
		"Severity increased from medium to high",
		"Exposure widened from lan to guest",
		"Client certificate authentication (mTLS) is no longer enforced",
		"New CVE detected: CVE-B, CVE-C",
		"Observed software version changed from 1 to 2",
		"Published target changed: 192.0.2.20:tcp/22",
		"Bundle gained new item: other",
	}
	if got := DetectDrift("act:patch-product:app:host", base, cur); !slices.Equal(got, want) {
		t.Fatalf("drift %v, want %v", got, want)
	}
	if got := DetectDrift("act:check-service:host:tcp/443", cur, base); len(got) != 0 {
		t.Fatalf("improvements drifted: %v", got)
	}
	// Narrowing a published protocol or port range is an improvement, never drift.
	wide := DriftBaseline{Targets: []string{"zone:gateway:all/any", "192.0.2.10:tcp/8000-8100"}}
	narrow := DriftBaseline{Targets: []string{"zone:gateway:tcp/22", "192.0.2.10:tcp/8000-8010"}}
	if got := DetectDrift("act:gateway-local:gw", wide, narrow); len(got) != 0 {
		t.Fatalf("narrowed published targets drifted: %v", got)
	}
	if got := DetectDrift("act:wan-pf:range", narrow, wide); len(got) == 0 {
		t.Fatal("widened published targets did not drift")
	}
	// Protocol changes, lower-bound expansion, and negated targets still drift.
	for _, tc := range [][2]string{
		{"192.0.2.10:tcp/8000-8100", "192.0.2.10:udp/8000-8010"},
		{"192.0.2.10:tcp/8000-8100", "192.0.2.10:tcp/7999-8010"},
		{"zone:gateway:!tcp/22", "zone:gateway:tcp/22"},
	} {
		if coversTarget(tc[0], tc[1]) {
			t.Fatalf("coversTarget(%q, %q) = true, want false", tc[0], tc[1])
		}
	}
}

func TestBundleDecisions(t *testing.T) {
	const bundle = "act:check-service:host:tcp/80"
	const a, b = "act:check:A:host:tcp/80", "act:check:B:host:tcp/80"
	rep := blast.Report{Actions: []blast.Action{{ID: bundle, BundledActions: []string{b, a}, HighestTierReduced: blast.P3}}}
	in := EvaluateInput{Blast: rep, Merged: Merged{Risks: []RiskOverride{{ID: bundle, Disposition: DispositionAccept, Source: SourceConfig}}}}
	e := EvaluateRisks(in)
	in.PrevBaselines = e.NextBaselines
	if got := e.NextBaselines[bundle].MemberIDs; !slices.Equal(got, []string{RiskKey(a), RiskKey(b)}) {
		t.Fatal(got)
	}
	in.Blast = blast.Report{Actions: []blast.Action{{ID: b, HighestTierReduced: blast.P4}}}
	e = EvaluateRisks(in)
	e.ApplyToBlast(&in.Blast)
	if e.AcceptedCount != 1 || len(in.Blast.Actions) != 0 || len(in.Blast.SuppressedActions) != 1 || in.Blast.SuppressedActions[0].OverrideID != bundle ||
		!slices.Equal(e.Rules[0].Observed.MemberIDs, []string{RiskKey(b)}) {
		t.Fatalf("shrunk bundle: %+v", e)
	}

	first := RiskOverride{ID: a, Disposition: DispositionFalsePositive, Source: SourceUI}
	second := RiskOverride{ID: b, Disposition: DispositionAccept, Source: SourceConfig}
	for _, rules := range [][]RiskOverride{{first}, {first, second}} {
		in.Blast = blast.Report{Actions: slices.Clone(rep.Actions)}
		in.Merged.Risks = rules
		e = EvaluateRisks(in)
		e.ApplyToBlast(&in.Blast)
		if len(rules) == 1 {
			if len(in.Blast.Actions) != 1 || len(in.Blast.SuppressedActions) != 0 {
				t.Fatal("partially covered bundle suppressed")
			}
		} else if len(in.Blast.Actions) != 0 || len(in.Blast.SuppressedActions) != 1 || in.Blast.SuppressedActions[0].Disposition != "accept" || in.Blast.SuppressedActions[0].Source != "config.yaml" {
			t.Fatalf("fully covered bundle: %+v", in.Blast)
		}
	}
	in.Blast = rep
	in.Merged.Risks = []RiskOverride{first, {ID: bundle, Disposition: DispositionAccept, Source: SourceConfig}}
	e = EvaluateRisks(in)
	if d, id, _ := e.ActiveDisposition(a); d != DispositionFalsePositive || id != a {
		t.Fatal("bundle displaced direct member decision", d, id)
	}
}

func TestPublicationBaselineLifecycle(t *testing.T) {
	const id = "act:wan-pf:web"
	const ip = "192.0.2.10"
	pf := unifi.PortForward{ID: "web", Enabled: true, Proto: "tcp", FwdIP: ip, FwdPort: "443", Src: "203.0.113.1"}
	snap := &unifi.Snapshot{PortForwards: []unifi.PortForward{pf}}
	hpMTLS := probe.HostProfile{Client: unifi.Client{IP: ip}, ProbeIP: ip, HTTP: map[int]probe.HTTPBanner{443: {Scheme: "https", TLSClientAuth: "required"}}}
	for _, source := range []Source{SourceConfig, SourceUI} {
		in := EvaluateInput{Merged: Merged{Risks: []RiskOverride{{ID: id, Disposition: DispositionAccept, Source: source}}}, Snapshot: snap, Profiles: []probe.HostProfile{hpMTLS}}
		e := EvaluateRisks(in)
		base := e.NextBaselines[id]
		if base.ExposureScope != "wan-restricted" || base.MTLSEnforced == nil || !*base.MTLSEnforced || !slices.Equal(base.Targets, []string{ip + ":tcp/443"}) {
			t.Fatal(base)
		}
		// Unprobed or offline host must NOT flap mTLS while the forward stays restricted.
		in.PrevBaselines, in.Profiles = e.NextBaselines, nil
		if offline := EvaluateRisks(in); offline.DriftedCount != 0 || offline.AcceptedCount != 1 {
			t.Fatalf("offline probe flapped mTLS: %+v", offline.Rules[0])
		}
		// Absent publication preserves the seeded baseline while marking the rule inactive.
		in.Snapshot = nil
		inactive := EvaluateRisks(in)
		if inactive.InactiveCount != 1 || !reflect.DeepEqual(inactive.NextBaselines[id], base) {
			t.Fatal(inactive)
		}
		// Widening source AND dropping mTLS to plaintext HTTP triggers both drift reasons.
		public := pf
		public.Src = "any"
		hpPlain := probe.HostProfile{Client: unifi.Client{IP: ip}, ProbeIP: ip, HTTP: map[int]probe.HTTPBanner{443: {Scheme: "http"}}}
		in.PrevBaselines, in.Snapshot, in.Profiles = inactive.NextBaselines, &unifi.Snapshot{PortForwards: []unifi.PortForward{public}}, []probe.HostProfile{hpPlain}
		e = EvaluateRisks(in)
		want := []string{"Exposure widened from wan-restricted to wan", "Client certificate authentication (mTLS) is no longer enforced"}
		if e.DriftedCount != 1 || !slices.Equal(e.Rules[0].DriftReasons, want) || !reflect.DeepEqual(e.NextBaselines[id], base) {
			t.Fatalf("got %+v, want %v", e.Rules[0], want)
		}
	}
	// Multi-endpoint mTLS aggregation: if any observed endpoint lacks mTLS, the bundle is not mTLS-enforced.
	hpMixed := probe.HostProfile{
		Client: unifi.Client{MAC: "02:00:00:00:00:10", IP: ip}, ProbeIP: ip,
		HTTP: map[int]probe.HTTPBanner{
			443:  {Scheme: "https", TLSClientAuth: "required"},
			8443: {Scheme: "https", TLSClientAuth: "none"},
		},
	}
	mixID := "act:patch-product:nginx:02:00:00:00:00:10"
	mix := EvaluateRisks(EvaluateInput{
		Merged:   Merged{Risks: []RiskOverride{{ID: mixID, Disposition: DispositionAccept, Source: SourceConfig}}},
		Snapshot: &unifi.Snapshot{Clients: []unifi.Client{hpMixed.Client}},
		Profiles: []probe.HostProfile{hpMixed},
		CVEMatches: []cve.Match{{
			Product: cve.Product{HostIP: ip, Label: "Nginx", Ports: []cve.EndpointPort{{Port: 443}, {Port: 8443}}},
			Record:  cve.Record{ID: "CVE-2026-0001", Severity: checks.SeverityHigh},
		}},
	})
	if b := mix.NextBaselines[mixID]; b.MTLSEnforced == nil || *b.MTLSEnforced {
		t.Fatalf("mixed TLS endpoints reported mTLS enforced: %+v", b)
	}
}

// TestWANServiceScopingAndRetarget verifies through real blast.Evaluate that
// wan-service bundles survive shrinking (2 -> 1), never absorb retargeted,
// widened, or dual-protocol forwards, and that direct WAN edits drift.
func TestWANServiceScopingAndRetarget(t *testing.T) {
	web := unifi.Client{MAC: "02:00:00:00:00:10", IP: "10.0.10.10", IPv6: []string{"2001:db8::10"}, Hostname: "web", NetworkID: "lan", NetworkName: "LAN"}
	nas := unifi.Client{MAC: "02:00:00:00:00:20", IP: "10.0.10.20", Hostname: "nas", NetworkID: "lan", NetworkName: "LAN"}
	nets := []unifi.Network{{ID: "lan", Name: "LAN", Purpose: "corporate", ZoneName: "Internal", Subnet: "10.0.10.0/24"}}
	vis := &unifi.SiteVisibility{GatewayPoliciesAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true, WLANsAvailable: true}
	nonVerify := func(actions []blast.Action) []blast.Action {
		var out []blast.Action
		for _, a := range actions {
			if a.Lane != blast.LaneVerify {
				out = append(out, a)
			}
		}
		return out
	}
	run := func(pfs []unifi.PortForward, rules []RiskOverride, prev *risk.State) (blast.Report, *RiskEvaluation, *unifi.Snapshot) {
		snap := &unifi.Snapshot{Site: "default", Networks: nets, Clients: []unifi.Client{web, nas}, PortForwards: pfs, Visibility: vis}
		profiles := []probe.HostProfile{
			{Client: web, OpenPorts: []int{8443, 22, 53}, Services: []probe.Service{
				{Port: 8443, Transport: "tcp", Protocol: "https", State: probe.ServiceStateObservedProtocol},
				{Port: 22, Transport: "tcp", Protocol: "ssh", State: probe.ServiceStateObservedProtocol},
				{Port: 53, Transport: "tcp", Protocol: "dns", State: probe.ServiceStateObservedProtocol},
				{Port: 53, Transport: "udp", Protocol: "dns", State: probe.ServiceStateObservedProtocol},
			}},
			{Client: nas, OpenPorts: []int{22}, Services: []probe.Service{{Port: 22, Transport: "tcp", Protocol: "ssh", State: probe.ServiceStateObservedProtocol}}},
		}
		rep := blast.Evaluate(blast.Input{Snapshot: snap, Profiles: profiles})
		ev := ApplyRisks(&rep, prev, EvaluateInput{Merged: Merged{Risks: rules}, Snapshot: snap, Profiles: profiles})
		return rep, ev, snap
	}

	pfV4 := unifi.PortForward{ID: "v4", Name: "web-v4", Enabled: true, Proto: "tcp", DstPort: "8443", FwdIP: web.IP, FwdPort: "8443"}
	pfV6 := unifi.PortForward{ID: "v6", Name: "web-v6", Enabled: true, Proto: "tcp", DstPort: "8443", FwdIP: web.IPv6[0], FwdPort: "8443"}
	bundleID := "act:wan-service:" + web.MAC + ":tcp/8443"
	rules := []RiskOverride{{ID: bundleID, Disposition: DispositionAccept, Source: SourceConfig}}

	rep1, ev1, _ := run([]unifi.PortForward{pfV4, pfV6}, rules, nil)
	if ev1.AcceptedCount != 1 || len(nonVerify(rep1.Actions)) != 0 {
		t.Fatalf("cycle 1 expected bundle accepted: actions=%+v eval=%+v", nonVerify(rep1.Actions), ev1.Rules)
	}
	prev := &risk.State{RiskOverrideBaselines: ev1.NextBaselines}

	// Shrink 2 -> 1 (delete v6): surviving v4 still serves only web:tcp/8443 and stays covered.
	repShrink, evShrink, _ := run([]unifi.PortForward{pfV4}, rules, prev)
	if evShrink.AcceptedCount != 1 || len(nonVerify(repShrink.Actions)) != 0 {
		t.Fatalf("shrunk wan-service lapsed: actions=%+v eval=%+v", nonVerify(repShrink.Actions), evShrink.Rules)
	}

	// Offline backend: remembered KnownClientIPs keeps the MAC-keyed wan-service
	// bundle covering both unchanged forwards while web is offline or missing IPv6.
	prevWithOwners := &risk.State{
		RiskOverrideBaselines: ev1.NextBaselines,
		KnownClientIPs:        map[string]string{web.IP: web.MAC, web.IPv6[0]: web.MAC},
	}
	for _, offlineClients := range [][]unifi.Client{{nas}, {{MAC: web.MAC, IP: web.IP, Hostname: "web", NetworkID: "lan", NetworkName: "LAN"}, nas}} {
		snapOff := &unifi.Snapshot{Site: "default", Networks: nets, Clients: offlineClients, PortForwards: []unifi.PortForward{pfV4, pfV6}, Visibility: vis}
		repOff := blast.Evaluate(blast.Input{Snapshot: snapOff})
		evOff := ApplyRisks(&repOff, prevWithOwners, EvaluateInput{Merged: Merged{Risks: rules}, Snapshot: snapOff})
		if evOff.AcceptedCount != 1 || len(nonVerify(repOff.Actions)) != 0 || !evOff.IsPortForwardSuppressed(snapOff, pfV4) || !evOff.IsPortForwardSuppressed(snapOff, pfV6) {
			t.Fatalf("offline backend lapsed wan-service: actions=%+v eval=%+v", nonVerify(repOff.Actions), evOff.Rules)
		}
		var diff risk.Diff
		diff.NewPortForwards = []unifi.PortForward{pfV4}
		stOff := risk.BuildState(snapOff, risk.Report{}, config.NetworkConfig{})
		evOff.SuppressDiff(&diff, stOff, snapOff)
		if len(diff.NewPortForwards) != 0 || len(stOff.PortForwards) != 0 {
			t.Fatalf("offline remembered owner failed SuppressDiff: diff=%+v state=%+v", diff, stOff.PortForwards)
		}
	}
	// If another live client now holds web's old IP, live ownership takes precedence
	// over remembered KnownClientIPs so the new host does not inherit web's override.
	reassigned := unifi.Client{MAC: "02:00:00:00:00:99", IP: web.IP, Hostname: "new-host", NetworkID: "lan", NetworkName: "LAN"}
	snapReassigned := &unifi.Snapshot{Site: "default", Networks: nets, Clients: []unifi.Client{reassigned}, PortForwards: []unifi.PortForward{pfV4}, Visibility: vis}
	repReassigned := blast.Evaluate(blast.Input{Snapshot: snapReassigned})
	evReassigned := ApplyRisks(&repReassigned, prevWithOwners, EvaluateInput{Merged: Merged{Risks: rules}, Snapshot: snapReassigned})
	if evReassigned.IsPortForwardSuppressed(snapReassigned, pfV4) || !slices.ContainsFunc(nonVerify(repReassigned.Actions), func(a blast.Action) bool { return a.ID == "act:wan-pf:v4" }) {
		t.Fatalf("reassigned IP inherited old host's override: actions=%+v", nonVerify(repReassigned.Actions))
	}

	// Retarget v4 from web:8443 to nas:22: bundle must NOT suppress nas SSH.
	retargeted := pfV4
	retargeted.FwdIP, retargeted.FwdPort, retargeted.DstPort = nas.IP, "22", "22"
	repRetarget, evRetarget, snapRetarget := run([]unifi.PortForward{retargeted}, rules, prev)
	if !slices.ContainsFunc(nonVerify(repRetarget.Actions), func(a blast.Action) bool { return a.ID == "act:wan-pf:v4" }) {
		t.Fatalf("retargeted forward suppressed: %+v", nonVerify(repRetarget.Actions))
	}
	if evRetarget.IsPortForwardSuppressed(snapRetarget, retargeted) {
		t.Fatal("retargeted forward suppressed in diff")
	}

	// Widen v4 to "8443,22", a range "8443-8450", or mixed "8443,9000-9010": bundle must NOT suppress v4.
	for _, spec := range []string{"8443,22", "8443-8450", "8443,9000-9010"} {
		widened := pfV4
		widened.FwdPort, widened.DstPort = spec, spec
		repWide, evWide, snapWide := run([]unifi.PortForward{widened}, rules, prev)
		if !slices.ContainsFunc(repWide.Actions, func(a blast.Action) bool { return a.ID == "act:wan-pf:v4" }) {
			t.Fatalf("widened forward %q suppressed: %+v", spec, repWide.Actions)
		}
		if evWide.IsPortForwardSuppressed(snapWide, widened) {
			t.Fatalf("widened forward %q suppressed in diff", spec)
		}
		if evWide.IsFindingSuppressed(snapWide, checks.Finding{CheckID: "UB-UNIFI-PORTFWD", Property: "portfwd:v4", Client: web, Port: 8443}) {
			t.Fatalf("widened forward %q finding suppressed", spec)
		}
	}

	// Dual-protocol tcp_udp DNS forward: false-positive on udp/53 must leave tcp/53 routes & finding intact.
	dnsBoth := unifi.PortForward{ID: "dns-both", Name: "dns-both", Enabled: true, Proto: "tcp_udp", DstPort: "53", FwdIP: web.IP, FwdPort: "53"}
	dnsUDP := unifi.PortForward{ID: "dns-udp", Name: "dns-udp", Enabled: true, Proto: "udp", DstPort: "53", FwdIP: web.IPv6[0], FwdPort: "53"}
	udpRule := []RiskOverride{{ID: "act:wan-service:" + web.MAC + ":udp/53", Disposition: DispositionFalsePositive, Source: SourceUI, Reason: "udp filtered upstream"}}
	repDNS, evDNS, snapDNS := run([]unifi.PortForward{dnsBoth, dnsUDP}, udpRule, nil)
	hasTCP := slices.ContainsFunc(repDNS.Simulation.Edges, func(e blast.SimEdge) bool {
		return e.Tier == "wan" && slices.Contains(e.CutIDs, "act:wan-pf:dns-both")
	})
	if !hasTCP {
		t.Fatalf("false-positive on udp/53 erased tcp/53 WAN route: %+v", repDNS.Simulation.Edges)
	}
	if evDNS.IsFindingSuppressed(snapDNS, checks.Finding{CheckID: "UB-UNIFI-PORTFWD", Property: "portfwd:dns-both", Client: web, Port: 53}) {
		t.Fatal("false-positive on udp/53 suppressed dual-protocol UB-UNIFI-PORTFWD")
	}

	// Direct act:wan-pf:<id> retarget AND act:gateway-local:<id> port-widen both trigger Published target changed drift.
	directRule := []RiskOverride{{ID: "act:wan-pf:v4", Disposition: DispositionAccept, Source: SourceConfig}}
	_, evDirect1, _ := run([]unifi.PortForward{pfV4}, directRule, nil)
	_, evDirect2, _ := run([]unifi.PortForward{retargeted}, directRule, &risk.State{RiskOverrideBaselines: evDirect1.NextBaselines})
	if evDirect2.DriftedCount != 1 || !slices.Contains(evDirect2.Rules[0].DriftReasons, "Published target changed: 10.0.10.20:tcp/22") {
		t.Fatalf("direct forward retarget did not drift: %+v", evDirect2.Rules[0])
	}

	gw1 := unifi.FirewallPolicy{ID: "gw-ssh", Enabled: true, Action: "allow", Protocol: "tcp_udp",
		Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true},
		Destination: unifi.PolicyEndpoint{ZoneName: "Gateway", Ports: []int{22}}}
	gwNarrow := gw1
	gwNarrow.Protocol = "tcp"
	gwWide := gw1
	gwWide.Destination.Ports = []int{22, 443}
	gwRetarget := gw1
	gwRetarget.Destination.IPs = []string{"10.0.10.20"}
	gwRules := []RiskOverride{{ID: "act:gateway-local:gw-ssh", Disposition: DispositionAccept, Source: SourceConfig}}
	evGW1 := EvaluateRisks(EvaluateInput{Merged: Merged{Risks: gwRules}, Snapshot: &unifi.Snapshot{FirewallPolicies: []unifi.FirewallPolicy{gw1}}})
	if evGWNarrow := EvaluateRisks(EvaluateInput{Merged: Merged{Risks: gwRules}, Snapshot: &unifi.Snapshot{FirewallPolicies: []unifi.FirewallPolicy{gwNarrow}}, PrevBaselines: evGW1.NextBaselines}); evGWNarrow.DriftedCount != 0 {
		t.Fatalf("narrowing gateway policy tcp_udp -> tcp drifted: %+v", evGWNarrow.Rules[0])
	}
	evGW2 := EvaluateRisks(EvaluateInput{Merged: Merged{Risks: gwRules}, Snapshot: &unifi.Snapshot{FirewallPolicies: []unifi.FirewallPolicy{gwWide}}, PrevBaselines: evGW1.NextBaselines})
	if evGW2.DriftedCount != 1 || !slices.Contains(evGW2.Rules[0].DriftReasons, "Published target changed: zone:gateway:tcp/443, zone:gateway:udp/443") {
		t.Fatalf("gateway policy port widen did not drift: %+v", evGW2.Rules[0])
	}
	if evGWHost := EvaluateRisks(EvaluateInput{Merged: Merged{Risks: gwRules}, Snapshot: &unifi.Snapshot{FirewallPolicies: []unifi.FirewallPolicy{gwRetarget}}, PrevBaselines: evGW1.NextBaselines}); evGWHost.DriftedCount != 1 {
		t.Fatalf("gateway policy destination IP change did not drift: %+v", evGWHost.Rules[0])
	}
}

func TestExposureScopePolicyStability(t *testing.T) {
	if got := reasonScope("Swann NVR exposed on local network"); got != "" {
		t.Fatalf("vendor substring 'Swann' matched scope %q", got)
	}
	if got := reasonScope("Reachable from WAN (restricted)"); got != "wan-restricted" {
		t.Fatalf("restricted WAN scope = %q", got)
	}
	// Neither an appliance waking on an ordinary corporate LAN nor a guest phone
	// joining/leaving an allowed guest VLAN may flap exposure scope or drift.
	// Both corporate hosts sit on the same AP and SSID so the vacuum genuinely
	// reaches the workstation when online (confirming policy scope skips ephemeral starts).
	srv := unifi.Client{MAC: "02:00:00:00:00:30", IP: "10.0.10.30", Hostname: "workstation", NetworkID: "lan", NetworkName: "LAN", APMAC: "aa:00:00:00:00:01", ESSID: "Home"}
	vacuum := unifi.Client{MAC: "02:00:00:00:00:32", IP: "10.0.10.32", Hostname: "roborock-vacuum", OUI: "Espressif", NetworkID: "lan", NetworkName: "LAN", APMAC: "aa:00:00:00:00:01", ESSID: "Home"}
	iotPrinter := unifi.Client{MAC: "02:00:00:00:00:33", IP: "10.0.30.33", Hostname: "iot-printer", NetworkID: "iot", NetworkName: "IoT"}
	phone := unifi.Client{MAC: "02:00:00:00:00:31", IP: "10.0.20.50", Hostname: "guest-phone", NetworkID: "guest", NetworkName: "Guest", ESSID: "GuestWiFi"}
	nets := []unifi.Network{
		{ID: "lan", Name: "LAN", Purpose: "corporate", ZoneName: "Internal", Subnet: "10.0.10.0/24"},
		{ID: "iot", Name: "IoT", Purpose: "corporate", ZoneName: "IoT", Subnet: "10.0.30.0/24", IsolationEnabled: true},
		{ID: "guest", Name: "Guest", Purpose: "guest", ZoneName: "Hotspot", Subnet: "10.0.20.0/24"},
	}
	wlans := []unifi.WLANConfig{
		{Name: "GuestWiFi", Enabled: true, IsGuest: true, NetworkID: "guest", NetworkName: "Guest"},
		{Name: "Home", Enabled: true, NetworkID: "lan", NetworkName: "LAN", Security: "wpapsk"},
	}
	pol := func(id, src, action string) unifi.FirewallPolicy {
		return unifi.FirewallPolicy{ID: id, Enabled: true, Action: action, Protocol: "all", IPVersion: "both",
			Source:      unifi.PolicyEndpoint{ZoneName: src, AnyTarget: true, AnyPort: true},
			Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true}}
	}
	checkSpec := &checks.Check{ID: "UB-2026-0063", Grants: []checks.GrantSpec{{Effect: checks.GrantControl, Basis: checks.BasisImplied}}}
	finding := checks.Finding{CheckID: "UB-2026-0063", Title: "Roku ECP", Client: srv, Port: 8060, Transport: "tcp", ObservedIPs: []string{srv.IP}, EffectiveSeverity: checks.SeverityMedium}
	actionID := "act:check:UB-2026-0063:" + srv.MAC + ":8060"
	rules := []RiskOverride{{ID: actionID, Disposition: DispositionAccept, Source: SourceConfig}}

	evalCycle := func(clients []unifi.Client, policies []unifi.FirewallPolicy, prev map[string]risk.OverrideBaseline) *RiskEvaluation {
		snap := &unifi.Snapshot{Site: "default", Networks: nets, WLANs: wlans, Clients: clients, FirewallPolicies: policies}
		profiles := []probe.HostProfile{{Client: srv, OpenPorts: []int{8060}}}
		rep := blast.Evaluate(blast.Input{Snapshot: snap, Profiles: profiles, Checks: []*checks.Check{checkSpec}, Findings: []checks.Finding{finding}})
		return EvaluateRisks(EvaluateInput{Merged: Merged{Risks: rules}, Snapshot: snap, Profiles: profiles, Findings: []checks.Finding{finding}, Blast: rep, PrevBaselines: prev})
	}
	blocked := []unifi.FirewallPolicy{pol("drop-guest", "Hotspot", "BLOCK"), pol("drop-iot", "IoT", "BLOCK")}
	e1 := evalCycle([]unifi.Client{srv}, blocked, nil)
	if e1.Rules[0].Observed.ExposureScope != "lan" {
		t.Fatalf("expected initial scope lan, got %+v", e1.Rules[0].Observed)
	}
	// Appliance joining/leaving the corporate LAN must NOT widen scope from lan to iot.
	for _, clients := range [][]unifi.Client{{srv, vacuum}, {srv}, {srv, vacuum}} {
		e := evalCycle(clients, blocked, e1.NextBaselines)
		if e.DriftedCount != 0 || e.Rules[0].Observed.ExposureScope != "lan" {
			t.Fatalf("same-LAN appliance presence flapped scope/drift: %+v", e.Rules[0])
		}
	}
	// Opening the IoT VLAN policy (with zero IoT clients online) DOES widen lan -> iot and drift.
	allowIoT := []unifi.FirewallPolicy{pol("drop-guest", "Hotspot", "BLOCK"), pol("allow-iot", "IoT", "ALLOW")}
	eIoT := evalCycle([]unifi.Client{srv}, allowIoT, e1.NextBaselines)
	if eIoT.DriftedCount != 1 || !slices.Contains(eIoT.Rules[0].DriftReasons, "Exposure widened from lan to iot") {
		t.Fatalf("IoT VLAN policy opening did not drift: %+v", eIoT.Rules[0])
	}
	// A source-IP exception on an otherwise blocked IoT VLAN must not flap scope
	// when the excepted IoT device sleeps and wakes up.
	allowOneIoT := []unifi.FirewallPolicy{
		pol("drop-guest", "Hotspot", "BLOCK"),
		{ID: "allow-printer", Enabled: true, Action: "ALLOW", Protocol: "all", IPVersion: "both",
			Source:      unifi.PolicyEndpoint{ZoneName: "IoT", IPs: []string{iotPrinter.IP}, AnyPort: true},
			Destination: unifi.PolicyEndpoint{ZoneName: "Internal", AnyTarget: true, AnyPort: true}},
		pol("drop-iot", "IoT", "BLOCK"),
	}
	eExc0 := evalCycle([]unifi.Client{srv}, allowOneIoT, nil)
	for _, clients := range [][]unifi.Client{{srv, iotPrinter}, {srv}, {srv, iotPrinter}} {
		e := evalCycle(clients, allowOneIoT, eExc0.NextBaselines)
		if e.DriftedCount != 0 || e.Rules[0].Observed.ExposureScope != eExc0.Rules[0].Observed.ExposureScope {
			t.Fatalf("excepted IoT device presence flapped scope: base=%+v cur=%+v", eExc0.Rules[0], e.Rules[0])
		}
	}
	// Guest VLAN allowed without a Guest WLAN: guest phone joining/leaving adds/removes
	// lateral "Guest network" SimEdges, yet policy scope stays stable at "iot" (never flaps to "guest").
	allowGuest := []unifi.FirewallPolicy{pol("allow-guest", "Hotspot", "ALLOW"), pol("drop-iot", "IoT", "BLOCK")}
	evalNoWLAN := func(clients []unifi.Client, prev map[string]risk.OverrideBaseline) *RiskEvaluation {
		snap := &unifi.Snapshot{Site: "default", Networks: nets, Clients: clients, FirewallPolicies: allowGuest}
		profiles := []probe.HostProfile{{Client: srv, OpenPorts: []int{8060}}}
		rep := blast.Evaluate(blast.Input{Snapshot: snap, Profiles: profiles, Checks: []*checks.Check{checkSpec}, Findings: []checks.Finding{finding}})
		return EvaluateRisks(EvaluateInput{Merged: Merged{Risks: rules}, Snapshot: snap, Profiles: profiles, Findings: []checks.Finding{finding}, Blast: rep, PrevBaselines: prev})
	}
	eGuest0 := evalNoWLAN([]unifi.Client{srv}, nil)
	eGuest1 := evalNoWLAN([]unifi.Client{srv, phone}, eGuest0.NextBaselines)
	if eGuest0.Rules[0].Observed.ExposureScope != "iot" || eGuest1.DriftedCount != 0 || eGuest1.Rules[0].Observed.ExposureScope != "iot" {
		t.Fatalf("guest phone lateral SimEdge flapped policy scope: base=%+v cur=%+v", eGuest0.Rules[0], eGuest1.Rules[0])
	}
	// With Guest Wi-Fi enabled AND allowed, scope is "guest" even with zero guest clients online.
	eGuestWiFi := evalCycle([]unifi.Client{srv}, allowGuest, e1.NextBaselines)
	if eGuestWiFi.DriftedCount != 1 || !slices.Contains(eGuestWiFi.Rules[0].DriftReasons, "Exposure widened from lan to guest") {
		t.Fatalf("Guest Wi-Fi policy widening did not drift: %+v", eGuestWiFi.Rules[0])
	}
}

func TestSeverityMonotonicOnFindingRemoval(t *testing.T) {
	const id = "act:check:UB-0001:host:22"
	cl := unifi.Client{MAC: "host", IP: "10.0.0.5"}
	// Cycle 1: P1 action backed by a high finding records severity >= critical (P1's inherent severity).
	in := EvaluateInput{
		Merged:   Merged{Risks: []RiskOverride{{ID: id, Disposition: DispositionAccept, Source: SourceConfig}}},
		Blast:    blast.Report{Actions: []blast.Action{{ID: id, HighestTierReduced: blast.P1}}},
		Findings: []checks.Finding{{CheckID: "UB-0001", Client: cl, Port: 22, EffectiveSeverity: checks.SeverityHigh}},
	}
	e1 := EvaluateRisks(in)
	// Cycle 2: finding disappears while P1 stays unchanged -> must NOT drift upward.
	in.Findings = nil
	in.PrevBaselines = e1.NextBaselines
	if e2 := EvaluateRisks(in); e2.DriftedCount != 0 {
		t.Fatalf("finding removal at unchanged P1 drifted: %+v", e2.Rules[0])
	}
}

func TestBaselinePrecedence(t *testing.T) {
	const id = "act:patch:CVE-A:host"
	cfg := &config.Config{}
	cfg.Overrides.Risks = []config.RiskOverrideConfig{{ID: id, Disposition: "accept"}}
	ui := File{Risks: []RiskOverride{{ID: id, Disposition: DispositionAccept, Baseline: &DriftBaseline{Priority: "P3", CVEIDs: []string{"CVE-A"}}}}}
	in := EvaluateInput{Merged: Merge(cfg, ui, Aliases{}), Blast: blast.Report{Actions: []blast.Action{{ID: id, HighestTierReduced: blast.P2}}}}
	ui.Risks[0].Baseline.CVEIDs[0] = "changed"
	e := EvaluateRisks(in)
	if e.DriftedCount != 1 || !slices.Equal(e.Rules[0].Effective.CVEIDs, []string{"CVE-A"}) {
		t.Fatal(e)
	}
	in.PrevBaselines = map[string]risk.OverrideBaseline{RiskKey(id): {Priority: "P1", CVEIDs: []string{"CVE-A"}}}
	if e = EvaluateRisks(in); e.AcceptedCount != 1 || e.Rules[0].Effective.Priority != "P1" {
		t.Fatal(e)
	}
	in.Merged = Merge(nil, ui, Aliases{})
	if e = EvaluateRisks(in); e.DriftedCount != 1 || e.Rules[0].Effective.Priority != "P3" || len(e.NextBaselines) != 0 {
		t.Fatal(e)
	}
}

func TestProductEvidence(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:01", IP: "192.0.2.4"}
	id := "act:patch-product:service:" + cl.MAC
	product := cve.Product{HostIP: cl.IP, Label: "Service", Ports: []cve.EndpointPort{{Port: 443}}}
	in := EvaluateInput{Merged: Merged{Risks: []RiskOverride{{ID: id, Disposition: DispositionAccept, Source: SourceConfig}}},
		Snapshot:   &unifi.Snapshot{Clients: []unifi.Client{cl}},
		Profiles:   []probe.HostProfile{{Client: cl, Services: []probe.Service{{Port: 443, Protocol: "https", Version: "1.2"}}}},
		CVEMatches: []cve.Match{{Product: product, Record: cve.Record{ID: "cve-a", Severity: checks.SeverityHigh}}},
	}
	captured := CaptureBaseline(id, in)
	if captured == nil || captured.Version != "1.2" || !slices.Equal(captured.CVEIDs, []string{"CVE-A"}) {
		t.Fatalf("CaptureBaseline = %+v", captured)
	}
	e := EvaluateRisks(in)
	if b := e.NextBaselines[id]; b.Version != "1.2" || b.Severity != "high" || b.MTLSEnforced == nil || *b.MTLSEnforced || !slices.Equal(b.CVEIDs, []string{"CVE-A"}) {
		t.Fatal(b)
	}
	in.PrevBaselines = e.NextBaselines
	product.Version = "1.3"
	in.CVEMatches = append(in.CVEMatches, cve.Match{Product: product, Record: cve.Record{ID: "CVE-B", KEV: true}})
	e = EvaluateRisks(in)
	if e.DriftedCount != 1 || !slices.Equal(e.Rules[0].DriftReasons, []string{"Severity increased from high to critical", "New CVE detected: CVE-B", "Observed software version changed from 1.2 to 1.2, 1.3"}) {
		t.Fatal(e)
	}
}

// TestSilentStateSuppression covers data that was already present when an operator
// added a rule. Such keys do not appear in the diff that prepares the next baseline.
func TestSilentStateSuppression(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:01", IP: "192.0.2.1"}
	pf := unifi.PortForward{ID: "web", Enabled: true, Proto: "tcp", FwdIP: cl.IP, FwdPort: "443", DstPort: "8443"}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl}, PortForwards: []unifi.PortForward{pf}}
	report := risk.Report{Findings: []checks.Finding{
		{CheckID: "UB-UNIFI-PORTFWD", Property: "portfwd:web", Client: cl, Port: 443},
		{CheckID: "UB-UNIFI-PORT-EXT-UPLINK", Client: cl, Port: 7},
		{CheckID: "UB-UNIFI-PORT-VLAN-HOP", Client: cl, Port: 7},
		{CheckID: "UB-UNIFI-PORT-UNAUTHORIZED-MAC", Client: cl, Port: 7},
		{CheckID: "UB-UNIFI-PORT-STP-BLOCKED", Client: cl, Port: 7},
	}}
	match := cve.Match{Confidence: cve.ConfidenceExact, Record: cve.Record{ID: "CVE-2026-1234"},
		Product: cve.Product{Label: "Web", Version: "2", HostIP: cl.IP}}
	var rules []RiskOverride
	for _, id := range []string{"act:port-ext:" + cl.MAC + ":7", "act:wan-service:" + cl.MAC + ":tcp/443", "act:patch:CVE-2026-1234:" + cl.IP} {
		rules = append(rules, RiskOverride{ID: id, Source: SourceConfig, Disposition: DispositionAccept})
	}
	e := EvaluateRisks(EvaluateInput{Merged: Merged{Risks: rules}, Snapshot: snap, Report: report, CVEMatches: []cve.Match{match}})
	if !e.IsFindingSuppressed(snap, report.Findings[0]) || e.IsFindingSuppressed(snap, report.Findings[3]) ||
		!e.IsPortForwardSuppressed(snap, pf) ||
		!e.IsCVEAlertSuppressed(snap, risk.CVEAlert{HostIP: cl.IP, Product: "Web", Version: "2", CVEID: match.Record.ID}) {
		t.Fatal("suppression helpers disagreed with evaluation")
	}
	st := risk.BuildState(snap, report, config.NetworkConfig{})
	st.ExactCVEs = map[string]string{cl.MAC + "|web|2|CVE-2026-1234": "high", cl.MAC + "|web|2|CVE-2026-2345": "high"}
	var diff risk.Diff
	e.SuppressDiff(&diff, st, snap)
	if len(st.Findings) != 2 || len(st.FindingLastSeen) != 2 || len(st.PortForwards) != 0 || len(st.ExactCVEs) != 1 || st.ExactCVEs[cl.MAC+"|web|2|CVE-2026-2345"] != "high" {
		t.Fatalf("suppressed state: %+v", st)
	}
	for _, f := range report.Findings[3:] {
		if _, ok := st.Findings[f.Key()]; !ok {
			t.Fatalf("lost independent security event %s", f.CheckID)
		}
	}
	diff.NewFindings = slices.Clone(report.Findings)
	diff.EscalatedFindings = slices.Clone(report.Findings)
	diff.NewPortForwards = []unifi.PortForward{pf}
	diff.NewCVEs = []risk.CVEAlert{{HostIP: cl.IP, Product: "Web", Version: "2", CVEID: match.Record.ID}}
	e.SuppressDiff(&diff, st, snap)
	if len(diff.NewFindings) != 2 || len(diff.EscalatedFindings) != 2 || len(diff.NewPortForwards) != 0 || len(diff.NewCVEs) != 0 {
		t.Fatalf("suppressed diff: %+v", diff)
	}
}

// TestFindingAndSocketActionIDs checks that assessing a listener from its check drawer
// captures the same priority and suppresses the same remedy as the Blast queue.
func TestFindingAndSocketActionIDs(t *testing.T) {
	f := checks.Finding{CheckID: "UB-test", Client: unifi.Client{ID: "client-A"}, Port: 5353, Transport: "udp"}
	id := FindingActionID(f, nil)
	socketID := "act:check:UB-test:client-A:udp/5353"
	report := blast.Report{Actions: []blast.Action{{ID: socketID, HighestTierReduced: "P2"}}}
	in := EvaluateInput{Merged: Merge(nil, File{Risks: []RiskOverride{{ID: id}}}, Aliases{}), Findings: []checks.Finding{f}, Blast: report}
	b := CaptureBaseline(id, in)
	if b == nil || b.Priority != "P2" {
		t.Fatalf("baseline for %s: %+v", id, b)
	}
	eval := EvaluateRisks(in)
	eval.ApplyToBlast(&report)
	if len(report.Actions) != 0 || len(report.SuppressedActions) != 1 || report.SuppressedActions[0].OverrideID != id {
		t.Fatal("socket action remained in queue")
	}
}

// TestSwitchFindingActions verifies that accepting a switch control from the
// drawer suppresses the matching finding and any corresponding Blast remedy.
func TestSwitchFindingActions(t *testing.T) {
	const socket = "00:00:5e:00:53:01:2"
	for _, tc := range []struct{ check, action string }{
		{"PORT-MIRROR", "act:port-ext:" + socket}, {"PORT-VOICE-VLAN", "act:port-tags:" + socket},
		{"PORT-STP-DISABLED", "act:port-stp:" + socket}, {"PORT-MAC-MISMATCH", "act:port-mac:" + socket},
		{"SWITCH-DOT1X-FALLBACK", "act:switch-config:dot1x-fallback"}, {"SWITCH-STP-DISABLED", "act:switch-config:stp"},
	} {
		f := checks.Finding{CheckID: "UB-UNIFI-" + tc.check, Client: unifi.Client{MAC: "00:00:5e:00:53:01"}}
		if strings.HasPrefix(tc.check, "PORT-") {
			f.Port = 2
		}
		id := FindingActionID(f, nil)
		if id != tc.action {
			t.Fatalf("%s action = %q, want %q", tc.check, id, tc.action)
		}
		in := EvaluateInput{Merged: Merge(nil, File{Risks: []RiskOverride{{ID: id}}}, Aliases{}), Findings: []checks.Finding{f}}
		if tc.check == "PORT-MIRROR" || tc.check == "PORT-VOICE-VLAN" {
			in.Blast.Actions = []blast.Action{{ID: tc.action}}
		}
		ev := EvaluateRisks(in)
		if !ev.IsFindingSuppressed(nil, f) {
			t.Fatalf("%s remained actionable", tc.check)
		}
		if len(in.Blast.Actions) != 0 {
			ev.ApplyToBlast(&in.Blast)
			if len(in.Blast.Actions) != 0 || len(in.Blast.SuppressedActions) != 1 {
				t.Fatalf("%s remained in Blast", tc.action)
			}
		}
	}
}

// TestWirelessFindingOverride checks that one SSID's encryption decision
// reaches its finding while another SSID and isolation findings stay independent.
func TestWirelessFindingOverride(t *testing.T) {
	for checkID, kind := range map[string]string{"UB-UNIFI-WIFI-OPEN": "open", "UB-UNIFI-WIFI-WEAK-CIPHER": "weak-cipher"} {
		f := checks.Finding{CheckID: checkID, Property: "wlan:office", BaseSeverity: checks.SeverityHigh, EffectiveSeverity: checks.SeverityHigh}
		other, iso, sibling := f, f, f
		sibling.CheckID = "UB-UNIFI-WIFI-OPEN"
		if checkID == sibling.CheckID {
			sibling.CheckID = "UB-UNIFI-WIFI-WEAK-CIPHER"
		}
		other.Property = "wlan:visitors"
		iso.CheckID = "UB-UNIFI-WIFI-NO-L2-ISOLATION"
		id := FindingActionID(f, nil)
		if id != "act:wifi-security:"+kind+":office" {
			t.Fatalf("action ID = %q", id)
		}
		e := EvaluateRisks(EvaluateInput{Findings: []checks.Finding{f, other, iso, sibling}, Merged: Merged{Risks: []RiskOverride{{ID: id, Source: SourceConfig, Disposition: DispositionAccept}}}})
		if _, ok := e.FindingRule(f.Key()); !ok {
			t.Fatalf("decision missing for %s", checkID)
		}
		for _, unrelated := range []checks.Finding{other, iso, sibling} {
			if _, ok := e.FindingRule(unrelated.Key()); ok {
				t.Fatalf("decision leaked to %s", unrelated.Key())
			}
		}
	}
}

// TestGuestPreAuthTargets keeps allowances independently addressable, including the IPv6 default route.
func TestGuestPreAuthTargets(t *testing.T) {
	for _, target := range []string{"192.0.2.1", "192.0.2.0/24", "::/0", "2001:db8::1"} {
		property := "guest-preauth:" + target
		f := checks.Finding{CheckID: "UB-UNIFI-GUEST-PREAUTH-BROAD", Property: property}
		if id := FindingActionID(f, nil); id != "act:"+property {
			t.Errorf("%s: %q", target, id)
		}
	}
	for _, target := range []string{"*", "portal.example", "192.0.2.1/48", ""} {
		if config.ValidRiskActionID("act:guest-preauth:" + target) {
			t.Error("accepted invalid subnet", target)
		}
	}
}

// TestSNMPFindingOverride checks that accepting the site setting applies to its finding alone.
func TestSNMPFindingOverride(t *testing.T) {
	f := checks.Finding{CheckID: "UB-UNIFI-SNMP-V1V2", Property: "site-setting:snmp-v1v2", BaseSeverity: checks.SeverityHigh, EffectiveSeverity: checks.SeverityHigh}
	ssh := checks.Finding{CheckID: "UB-UNIFI-SSH-PASSWORD"}
	id := FindingActionID(f, nil)
	if id != "act:site-setting:snmp-v1v2" {
		t.Fatal(id)
	}
	e := EvaluateRisks(EvaluateInput{Findings: []checks.Finding{f, ssh}, Merged: Merged{Risks: []RiskOverride{{ID: id, Source: SourceConfig, Disposition: DispositionAccept}}}})
	if _, ok := e.FindingRule(f.Key()); !ok {
		t.Fatal("missing SNMP decision")
	}
	if _, ok := e.FindingRule(ssh.Key()); ok {
		t.Fatal("SNMP override also accepted SSH")
	}
}

// TestVPNFindingOverride keeps each VPN server independently addressable.
func TestVPNFindingOverride(t *testing.T) {
	f := checks.Finding{CheckID: "UB-UNIFI-VPN-WEAK-L2TP", Property: "vpn:branch", EffectiveSeverity: checks.SeverityHigh}
	other := f
	other.Property = "vpn:office"
	id := FindingActionID(f, nil)
	if id != "act:vpn-security:branch" || config.ValidRiskActionID("act:vpn-security:*") {
		t.Fatal(id)
	}
	e := EvaluateRisks(EvaluateInput{Findings: []checks.Finding{f, other}, Merged: Merged{Risks: []RiskOverride{{ID: id, Source: SourceConfig, Disposition: DispositionAccept}}}})
	if _, ok := e.FindingRule(f.Key()); !ok {
		t.Fatal("missing VPN decision")
	}
	if _, ok := e.FindingRule(other.Key()); ok {
		t.Fatal("decision affected another server")
	}
}
