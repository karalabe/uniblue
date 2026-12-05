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
			rule := RiskOverride{ID: id, Source: SourceUI, Disposition: d, Reason: "reviewed", Baseline: CaptureBaseline(id, EvaluateInput{Blast: rep})}
			e := ApplyRisks(&rep, nil, EvaluateInput{Merged: Merged{Risks: []RiskOverride{rule}}})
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

	first := RiskOverride{ID: a, Disposition: DispositionFalsePositive, Source: SourceUI, Baseline: CaptureBaseline(a, EvaluateInput{Blast: rep})}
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

// TestGatewayPublicationCoverage widens and narrows one WAN rule against a declaration's saved
// evidence. Only newly allowed traffic or an unresolved selector returns the action to the
// queue, and evaluation never rewrites the saved evidence.
func TestGatewayPublicationCoverage(t *testing.T) {
	const id = "act:gateway-local:gw"
	policy := unifi.FirewallPolicy{ID: "gw", Action: "ALLOW", Enabled: true, Protocol: "tcp", IPVersion: "ipv4",
		Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true},
		Destination: unifi.PolicyEndpoint{ZoneName: "Gateway", AnyTarget: true, Ports: []int{8443}}}
	ports := func(negated bool, numbers []int, ranges ...unifi.PortRange) func(*unifi.FirewallPolicy) {
		return func(p *unifi.FirewallPolicy) {
			p.Destination.Ports, p.Destination.PortRanges, p.Destination.NegatePort = numbers, ranges, negated
		}
	}
	sources := func(negated bool, ips ...string) func(*unifi.FirewallPolicy) {
		return func(p *unifi.FirewallPolicy) {
			p.IPVersion = "both"
			p.Source.AnyTarget, p.Source.NegateTarget, p.Source.IPs = false, negated, ips
		}
	}
	networks := func(negated bool, ids ...string) func(*unifi.FirewallPolicy) {
		return func(p *unifi.FirewallPolicy) {
			p.Source.AnyTarget, p.Source.NegateTarget, p.Source.NetworkIDs = false, negated, ids
		}
	}
	sourcePorts := func(numbers ...int) func(*unifi.FirewallPolicy) {
		return func(p *unifi.FirewallPolicy) { p.Source.AnyPort, p.Source.Ports = len(numbers) == 0, numbers }
	}
	destinations := func(negated bool, ips ...string) func(*unifi.FirewallPolicy) {
		return func(p *unifi.FirewallPolicy) {
			p.Destination.AnyTarget, p.Destination.NegateTarget, p.Destination.IPs = false, negated, ips
		}
	}
	unknownPorts := func(p *unifi.FirewallPolicy) {
		p.Destination.Ports, p.Destination.UnsupportedSelector = nil, `reference portFilter ("PORTS")`
	}
	unknownRegion := func(p *unifi.FirewallPolicy) {
		p.Source.AnyTarget, p.Source.UnsupportedSelector = false, `traffic filter type "REGION"`
	}
	boundIP := func(p *unifi.FirewallPolicy) {
		destinations(false, "192.0.2.8")(p)
		p.Destination.MACs = []string{"02:00:00:00:00:08"}
	}
	family := func(s string) func(*unifi.FirewallPolicy) { return func(p *unifi.FirewallPolicy) { p.IPVersion = s } }
	for _, tc := range []struct {
		name          string
		before, after func(*unifi.FirewallPolicy)
		reason        string
	}{
		{"any address no longer restricts source port", sourcePorts(49152), sourcePorts(), "Published source changed:"},
		{"source ports narrow", sourcePorts(), sourcePorts(49152), ""},
		{"unresolved destination port group becomes explicit", unknownPorts, ports(false, []int{443}), "Gateway rule coverage could not be verified"},
		{"unresolved current port group", ports(false, []int{443}), unknownPorts, "Gateway rule coverage could not be verified"},
		{"different regions share one unsupported label", unknownRegion, unknownRegion, "Gateway rule coverage could not be verified"},
		{"narrow explicit destination prefix", destinations(false, "0.0.0.0/0"), destinations(false, "192.0.2.0/24"), ""},
		{"unchanged destination MAC binding", boundIP, boundIP, ""},
		{"remove destination MAC binding", boundIP, destinations(false, "192.0.2.8"), "Published target changed:"},
		{"exclude destinations from any", family("ipv4"), destinations(true, "192.0.2.1"), ""},
		{"remove excluded destination", destinations(true, "192.0.2.1", "192.0.2.2"), destinations(true, "192.0.2.1"), "Published target changed:"},
		{"add excluded destination", destinations(true, "192.0.2.1"), destinations(true, "192.0.2.2", "192.0.2.1"), ""},
		{"select excluded destination", destinations(true, "192.0.2.0/24"), destinations(false, "192.0.2.1"), "Published target changed:"},
		{"remove port exclusion", ports(true, []int{22, 443}), ports(true, []int{443}), "Published target changed:"},
		{"add port exclusion", ports(true, []int{443}), ports(true, []int{22, 443}), ""},
		{"select excluded port", ports(true, []int{22}), ports(false, []int{22}), "Published target changed:"},
		{"equivalent range union", ports(false, []int{80, 81}, unifi.PortRange{Start: 82, End: 90}), ports(false, nil, unifi.PortRange{Start: 80, End: 90}), ""},
		{"empty allowed set gains port", ports(true, nil, unifi.PortRange{Start: 1, End: 65535}), ports(false, []int{22}), "Published target changed:"},
		{"restricted source expands", sources(false, "203.0.113.7/32"), sources(false, "203.0.113.0/24"), "Published source changed:"},
		{"negate source", sources(false, "203.0.113.7"), sources(true, "203.0.113.7"), "Published source changed:"},
		{"equivalent source union", sources(false, "203.0.113.128/25", "203.0.113.0/25"), sources(false, "203.0.113.0-203.0.113.255"), ""},
		{"negative source narrows", sources(true, "203.0.113.0/25"), sources(true, "203.0.113.0/24"), ""},
		{"mapped IPv4 prefix expands", sources(false, "::ffff:203.0.113.0/128"), sources(false, "::ffff:203.0.113.0/120"), "Published source changed:"},
		{"IPv6 range narrows", sources(false, "2001:db8::/112"), sources(false, "2001:db8::1-2001:db8::ffff"), ""},
		{"remove excluded network", networks(true, "office", "guest"), networks(true, "office"), "Published source changed:"},
		{"select allowed network", networks(true, "office"), networks(false, "guest"), ""},
		{"add IP family", family("ipv4"), family("both"), "Published IP family changed:"},
		{"remove IP family", family("both"), family("ipv6"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, after := policy, policy
			tc.before(&before)
			tc.after(&after)
			in := EvaluateInput{Merged: Merged{Risks: []RiskOverride{{ID: id, Source: SourceConfig, Disposition: DispositionFalsePositive}}},
				Snapshot: &unifi.Snapshot{FirewallPolicies: []unifi.FirewallPolicy{before}}}
			first := EvaluateRisks(in)
			data, err := json.Marshal(first.NextBaselines)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(data, &in.PrevBaselines); err != nil {
				t.Fatal(err)
			}
			in.Snapshot.FirewallPolicies[0] = after
			in.Blast.Actions = []blast.Action{{ID: id}}
			next := EvaluateRisks(in)
			next.ApplyToBlast(&in.Blast)
			if tc.reason == "" {
				if next.Rules[0].Status != RiskStatusActive || len(in.Blast.SuppressedActions) != 1 {
					t.Fatalf("unchanged or narrower publication: %+v", next.Rules[0])
				}
			} else if next.Rules[0].Status != RiskStatusDrifted || len(in.Blast.Actions) != 1 || !slices.ContainsFunc(in.Blast.Actions[0].DriftReasons, func(s string) bool { return strings.HasPrefix(s, tc.reason) }) {
				t.Fatalf("widening needs %q in the open queue: %+v", tc.reason, next.Rules[0])
			}
			if !reflect.DeepEqual(first.NextBaselines, next.NextBaselines) {
				t.Fatal("evaluation replaced the original decision evidence")
			}
		})
	}
}

// TestGatewayPublicationWitnesses checks that each source and family stays attached to its own
// destination when two policies share a name-based action ID. A legacy baseline whose exclusions
// match the rule acquires the missing evidence.
func TestGatewayPublicationWitnesses(t *testing.T) {
	const id = "act:gateway-routed:web"
	web := unifi.FirewallPolicy{Name: "web", Action: "ALLOW", Enabled: true, Protocol: "tcp", IPVersion: "ipv4",
		Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyPort: true, IPs: []string{"192.0.2.1"}},
		Destination: unifi.PolicyEndpoint{ZoneName: "Internal", NegateTarget: true, IPs: []string{"192.0.2.10", "2001:db8::10"}, Ports: []int{443}}}
	in := EvaluateInput{Merged: Merged{Risks: []RiskOverride{{ID: id, Source: SourceUI, Disposition: DispositionAccept}}},
		Snapshot: &unifi.Snapshot{FirewallPolicies: []unifi.FirewallPolicy{web, web}}}
	a, b := &in.Snapshot.FirewallPolicies[0], &in.Snapshot.FirewallPolicies[1]
	b.Source.IPs, b.Destination.Ports = []string{"192.0.2.2"}, []int{80}
	in.Merged.Risks[0].Baseline = CaptureBaseline(id, in)
	a.Source.IPs, b.Source.IPs = b.Source.IPs, a.Source.IPs
	if v := EvaluateRisks(in).Rules[0]; v.Status != RiskStatusDrifted || !slices.ContainsFunc(v.DriftReasons, func(s string) bool { return strings.HasPrefix(s, "Published source changed:") }) {
		t.Fatalf("swapping the allowed sources on two ports needs reassessment: %+v", v)
	}
	a.Source.AnyTarget, b.Source.AnyTarget, b.IPVersion = true, true, "ipv6"
	in.Merged.Risks[0].Baseline = CaptureBaseline(id, in)
	a.IPVersion, b.IPVersion = b.IPVersion, a.IPVersion
	if v := EvaluateRisks(in).Rules[0]; v.Status != RiskStatusDrifted || !slices.ContainsFunc(v.DriftReasons, func(s string) bool { return strings.HasPrefix(s, "Published IP family changed:") }) {
		t.Fatalf("swapping IP families on two ports needs reassessment: %+v", v)
	}

	// A legacy baseline whose exclusions match the rule acquires its sources and family
	a.Destination.AnyTarget, a.Destination.NegateTarget, a.Destination.IPs = true, false, nil
	a.Destination.NegatePort, a.Destination.Ports = true, []int{22, 443}
	in.Snapshot.FirewallPolicies = in.Snapshot.FirewallPolicies[:1]
	var legacy DriftBaseline
	if err := json.Unmarshal([]byte(`{"targets":["zone:internal:tcp/!22","zone:internal:tcp/!443"],"exposure_scope":"wan"}`), &legacy); err != nil {
		t.Fatal(err)
	}
	in.Merged.Risks[0].Baseline = &legacy
	if v := EvaluateRisks(in).Rules[0]; v.Status != RiskStatusActive || len(v.Effective.GatewayPublications) == 0 {
		t.Fatalf("matching saved exclusions did not acquire family evidence: %+v", v)
	}
}

// TestGatewayFamilyExclusion checks that removing one family's destination exclusion reports a
// changed target rather than a changed family.
func TestGatewayFamilyExclusion(t *testing.T) {
	const id = "act:gateway-routed:web"
	p := unifi.FirewallPolicy{ID: "web", Action: "ALLOW", Enabled: true, Protocol: "tcp", IPVersion: "both",
		Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true},
		Destination: unifi.PolicyEndpoint{ZoneName: "Internal", IPs: []string{"192.0.2.1", "2001:db8::1"}, NegateTarget: true, Ports: []int{443}}}
	in := EvaluateInput{Snapshot: &unifi.Snapshot{FirewallPolicies: []unifi.FirewallPolicy{p}}, Merged: Merged{Risks: []RiskOverride{{ID: id, Source: SourceConfig, Disposition: DispositionAccept}}}}
	in.PrevBaselines = EvaluateRisks(in).NextBaselines
	in.Snapshot.FirewallPolicies[0].Destination.IPs = []string{"192.0.2.1"}
	v := EvaluateRisks(in).Rules[0]
	if v.Status != RiskStatusDrifted || len(v.DriftReasons) != 1 || !strings.HasPrefix(v.DriftReasons[0], "Published target changed:") {
		t.Errorf("destination exclusion removed: %v", v.DriftReasons)
	}
}

// TestPublicationOwners checks that offline hosts keep their decisions while conflicting or
// replacement owners cause drift. A legacy decision waits for offline owners before migrating,
// and a forward accepted without a target drifts once the target resolves.
func TestPublicationOwners(t *testing.T) {
	const backend, proxy = "192.0.2.10", "192.0.2.11"
	p := unifi.PortForward{ID: "web", Enabled: true, Proto: "tcp", FwdIP: backend, FwdPort: "443"}
	unnamed := p
	unnamed.ID = ""
	snap := &unifi.Snapshot{PortForwards: []unifi.PortForward{p, unnamed},
		ProxyRoutes:      []unifi.ProxyRoute{{ProxyIP: proxy, Hostname: "web.example", BackendIP: backend, BackendPort: 443, PublicExposed: true}},
		PublishedTunnels: []unifi.PublishedTunnel{{Provider: "demo", Hostname: "web.example", BackendIP: backend, BackendPort: 443}},
		FirewallPolicies: []unifi.FirewallPolicy{{ID: "web", Action: "ALLOW", Enabled: true, IPVersion: "ipv4", Protocol: "tcp", Source: unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true}, Destination: unifi.PolicyEndpoint{ZoneName: "Internal", IPs: []string{backend}, Ports: []int{443}}}}}
	for _, id := range []string{"act:wan-pf:web", "act:wan-pf:" + backend + ":tcp/443", "act:proxy-route:" + proxy + ":web.example", "act:published-tunnel:demo:web.example", "act:gateway-routed:web"} {
		site := *snap
		if id == "act:gateway-routed:web" {
			site.PortForwards, site.ProxyRoutes, site.PublishedTunnels = nil, nil, nil
		}
		clients := []unifi.Client{{IP: backend, MAC: "00:00:5e:00:53:01"}, {IP: proxy, MAC: "00:00:5e:00:53:02"}}
		site.Clients = clients
		in := EvaluateInput{Snapshot: &site, Merged: Merged{Risks: []RiskOverride{{ID: id, Source: SourceUI, Disposition: DispositionAccept}}}}
		in.Merged.Risks[0].Baseline = CaptureBaseline(id, in)
		if got := EvaluateRisks(in).Rules[0].Status; got != RiskStatusActive {
			t.Fatalf("%s unchanged: %s", id, got)
		}
		state := risk.BuildState(&site, risk.Report{}, config.NetworkConfig{})
		site.Clients = nil
		for range 2 {
			in.KnownOwners = state.KnownClientIPs
			if v := EvaluateRisks(in).Rules[0]; v.Status != RiskStatusActive {
				t.Errorf("%s unchanged publication with host offline: %v", id, v.DriftReasons)
			}
			state = risk.BuildStateWithPrev(state, &site, risk.Report{}, config.NetworkConfig{}, nil)
		}
		site.Clients = clients
		site.Clients[0].MAC = "00:00:5e:00:53:03"
		if v := EvaluateRisks(in).Rules[0]; v.Status != RiskStatusDrifted || !slices.Contains(v.DriftReasons, "Device at this IP address changed or could not be verified") {
			t.Errorf("%s backend replaced: %v", id, v.DriftReasons)
		}
	}
	t.Run("upgrade while offline", func(t *testing.T) {
		const gateway = "act:gateway-routed:web"
		legacy := DriftBaseline{ExposureScope: "wan", Targets: []string{backend + ":tcp/443"}}
		in := EvaluateInput{Snapshot: snap, PrevBaselines: map[string]risk.OverrideBaseline{gateway: legacy}, Merged: Merged{Risks: []RiskOverride{
			{ID: gateway, Source: SourceConfig, Disposition: DispositionAccept},
			{ID: "act:proxy-route:" + proxy + ":web.example", Source: SourceUI, Disposition: DispositionAccept, Baseline: &legacy},
		}}}
		clients := []unifi.Client{{IP: backend, MAC: "00:00:5e:00:53:01"}, {IP: proxy, MAC: "00:00:5e:00:53:02"}}
		wantOwnerDrift := func(step string) {
			t.Helper()
			for _, v := range EvaluateRisks(in).Rules {
				if v.Status != RiskStatusDrifted || !slices.Contains(v.DriftReasons, "Device at this IP address changed or could not be verified") {
					t.Errorf("%s %s: %v", v.Rule.ID, step, v.DriftReasons)
				}
			}
		}
		snap.Clients = []unifi.Client{clients[0], {IP: backend, MAC: "00:00:5e:00:53:03"}}
		wantOwnerDrift("conflicting claims during migration")
		for _, online := range [][]unifi.Client{clients[1:], clients[:1], clients} {
			snap.Clients = online
			e := EvaluateRisks(in)
			if e.AcceptedCount != 2 {
				t.Errorf("unchanged hosts, %d online: %v, %v", len(online), e.Rules[0].DriftReasons, e.Rules[1].DriftReasons)
			}
			in.PrevBaselines = e.NextBaselines
		}
		snap.Clients[0].MAC = "00:00:5e:00:53:03"
		wantOwnerDrift("replacement after migration")
	})
	p.FwdIP, p.TargetUnknown = "", true
	in := EvaluateInput{Snapshot: &unifi.Snapshot{PortForwards: []unifi.PortForward{p}}, Merged: Merged{Risks: []RiskOverride{{ID: "act:wan-pf:web", Source: SourceConfig, Disposition: DispositionAccept}}}}
	in.PrevBaselines = EvaluateRisks(in).NextBaselines
	in.Snapshot.PortForwards[0].FwdIP, in.Snapshot.PortForwards[0].TargetUnknown = backend, false
	if v := EvaluateRisks(in).Rules[0]; v.Status != RiskStatusDrifted || !slices.Contains(v.DriftReasons, "Published target changed: "+backend+":tcp/443") {
		t.Errorf("forward gained a target: %v", v.DriftReasons)
	}
}

// TestUnusedJackDecision checks that an accepted unused jack drifts once a device links on it.
func TestUnusedJackDecision(t *testing.T) {
	const mac = "00:00:5e:00:53:01"
	in := EvaluateInput{Merged: Merged{Risks: []RiskOverride{{ID: "act:port-ext:" + mac + ":2", Source: SourceConfig, Disposition: DispositionAccept}}},
		Report: risk.Report{SwitchPorts: []risk.SwitchDeviceView{{MAC: mac, Ports: []risk.SwitchPortView{{PortIdx: 2, Zone: "unused", State: "inactive_enabled"}}}},
			Findings: []checks.Finding{{CheckID: "UB-UNIFI-PORT-EXT-UNUSED-OPEN", AffectedSwitchPorts: []checks.SwitchPortRef{{SwitchMAC: "00-00-5e-00-53-01", PortIdx: 2}}, EffectiveSeverity: checks.SeverityHigh}}}}
	in.PrevBaselines = EvaluateRisks(in).NextBaselines
	if v := EvaluateRisks(in).Rules[0]; v.Status != RiskStatusActive {
		t.Fatal(v.Status)
	}
	p := &in.Report.SwitchPorts[0].Ports[0]
	p.Up, p.State = true, "active"
	if v := EvaluateRisks(in).Rules[0]; v.Status != RiskStatusDrifted || !slices.Contains(v.DriftReasons, "Port marked unused now has an active link") {
		t.Errorf("newly active jack: %v", v.DriftReasons)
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
		if source == SourceUI {
			in.Merged.Risks[0].Baseline = CaptureBaseline(id, in)
		}
		e := EvaluateRisks(in)
		base := *e.Rules[0].Effective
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
		if inactive.InactiveCount != 1 || !reflect.DeepEqual(inactive.Rules[0].Effective, &base) {
			t.Fatal(inactive)
		}
		// Widening source AND dropping mTLS to plaintext HTTP triggers both drift reasons.
		public := pf
		public.Src = "any"
		hpPlain := probe.HostProfile{Client: unifi.Client{IP: ip}, ProbeIP: ip, HTTP: map[int]probe.HTTPBanner{443: {Scheme: "http"}}}
		in.PrevBaselines, in.Snapshot, in.Profiles = inactive.NextBaselines, &unifi.Snapshot{PortForwards: []unifi.PortForward{public}}, []probe.HostProfile{hpPlain}
		e = EvaluateRisks(in)
		want := []string{"Exposure widened from wan-restricted to wan", "Client certificate authentication (mTLS) is no longer enforced"}
		if e.DriftedCount != 1 || !slices.Equal(e.Rules[0].DriftReasons, want) || !reflect.DeepEqual(e.Rules[0].Effective, &base) {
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
	conflict := unifi.Client{MAC: "00:00:5e:00:53:02", IP: ip}
	snap.Clients = []unifi.Client{hpMixed.Client, conflict}
	hpMTLS.Client = hpMixed.Client
	if b := CaptureBaseline(id, EvaluateInput{Snapshot: snap, Profiles: []probe.HostProfile{hpMTLS}}); b == nil || b.MTLSEnforced != nil {
		t.Errorf("shared backend address inherited a claimant's certificate evidence: %+v", b)
	}
	snap.Clients = []unifi.Client{conflict}
	snap.PortForwards[0].TargetUnknown = true
	if b := CaptureBaseline(id, EvaluateInput{Snapshot: snap}); b == nil || b.BackendOwners[ip] != conflict.MAC || len(b.Targets) != 0 {
		t.Errorf("unknown socket on known backend: %+v", b)
	}
}

// TestSavedDecisionMigration checks that a failed migration reports the changed exposure or
// target. Migrated owners and sources survive state-file round trips, and removing a declaration
// restores the dashboard's evidence even when the declaration uses another spelling of the ID.
func TestSavedDecisionMigration(t *testing.T) {
	const ip = "192.0.2.24"
	const check, gw = "act:check:ub-0003:" + ip + ":502", "act:gateway-routed:web"
	const socket = "act:check:ub-0003:" + ip + ":tcp/502"
	for _, tc := range []struct {
		source Source
		id     string
	}{{SourceConfig, check}, {SourceConfig, socket}, {SourceUI, check}} {
		t.Run(string(tc.source)+"/"+tc.id, func(t *testing.T) {
			old := map[string]risk.OverrideBaseline{tc.id: {ExposureScope: "lan", Severity: "high"}, gw: {ExposureScope: "wan-restricted", Targets: []string{"net:office:tcp/443"}}}
			in := EvaluateInput{Snapshot: &unifi.Snapshot{Clients: []unifi.Client{{IP: ip, MAC: "00:00:5e:00:53:01"}}, FirewallPolicies: []unifi.FirewallPolicy{{
				ID: "web", Action: "ALLOW", Enabled: true, Protocol: "tcp", IPVersion: "ipv4",
				Source:      unifi.PolicyEndpoint{ZoneName: "External", IPs: []string{"203.0.113.9"}, AnyPort: true},
				Destination: unifi.PolicyEndpoint{ZoneName: "Internal", NetworkIDs: []string{"other"}, Ports: []int{443}},
			}}}, Blast: blast.Report{Actions: []blast.Action{{ID: socket, ExposureScope: "wan"}}}}
			for _, id := range []string{tc.id, gw} {
				r := RiskOverride{ID: id, Source: tc.source, Disposition: DispositionAccept}
				if tc.source == SourceUI {
					b := old[id]
					r.Baseline = &b
				} else {
					in.PrevBaselines = old
					if id == tc.id {
						// The declaration already shadows a dashboard decision at upgrade
						b := old[id]
						b.Severity = "medium"
						r.Baseline = &b
					}
				}
				in.Merged.Risks = append(in.Merged.Risks, r)
			}
			poll := func() *RiskEvaluation {
				e := EvaluateRisks(in)
				data, err := json.Marshal(e.NextBaselines)
				if err != nil {
					t.Fatal(err)
				}
				in.PrevBaselines = nil
				if err := json.Unmarshal(data, &in.PrevBaselines); err != nil {
					t.Fatal(err)
				}
				return e
			}
			if e := poll(); e.DriftedCount != 2 {
				t.Fatalf("changed exposure or destination was adopted: %+v", e.Rules)
			} else {
				if !slices.Equal(e.Rules[0].DriftReasons, []string{"Exposure widened from lan to wan"}) {
					t.Errorf("legacy IP decision with only an exposure change: %v", e.Rules[0].DriftReasons)
				}
				if !slices.Contains(e.Rules[1].DriftReasons, "Published target changed: net:other:tcp/443") {
					t.Errorf("legacy gateway decision lost the changed target: %v", e.Rules[1].DriftReasons)
				}
			}
			in.Blast.Actions[0].ExposureScope = "lan"
			in.Snapshot.FirewallPolicies[0].Destination.NetworkIDs = []string{"office"}
			for range 2 {
				if e := poll(); e.AcceptedCount != 2 || e.Rules[0].Effective.Severity != "high" {
					t.Fatalf("matching legacy assessment: %+v", e.Rules)
				}
			}
			in.Snapshot.Clients[0].MAC = "00:00:5e:00:53:02"
			in.Snapshot.FirewallPolicies[0].Source.IPs = []string{"203.0.113.0/24"}
			if tc.source == SourceUI {
				// A config declaration temporarily shadows the saved dashboard decision
				in.Merged.Risks[0].Source = SourceConfig
				if e := poll(); e.Rules[0].Status != RiskStatusDrifted {
					t.Fatalf("shadowing declaration lost the assessed owner: %+v", e.Rules[0])
				}
				in.Merged.Risks[0].Source = SourceUI
			}
			if tc.source == SourceConfig {
				in.Merged.Risks[0].Source, in.Merged.Risks[0].ID = SourceUI, check
				if e := poll(); e.Rules[0].Status != RiskStatusDrifted || e.Rules[0].Effective.Severity != "medium" {
					t.Errorf("removing the declaration lost the dashboard assessment: %+v", e.Rules[0])
				}
			}
			for range 2 {
				if e := poll(); e.DriftedCount != 2 || !slices.Contains(e.Rules[0].DriftReasons, "Device at this IP address changed or could not be verified") || !strings.HasPrefix(strings.Join(e.Rules[1].DriftReasons, ", "), "Published source changed:") {
					t.Fatalf("owner and source changed after migration: %+v", e.Rules)
				}
			}
		})
	}
}

// TestWANServiceGatewayScope checks drift on a dedicated gateway rule and excludes mixed rules.
func TestWANServiceGatewayScope(t *testing.T) {
	const ip, mac = "192.0.2.2", "00:00:5e:00:53:02"
	const id, gateway = "act:wan-service:" + mac + ":tcp/443", "act:gateway-routed:web"
	snap := &unifi.Snapshot{
		Clients:      []unifi.Client{{IP: ip, MAC: mac}},
		PortForwards: []unifi.PortForward{{ID: "web", Enabled: true, Proto: "tcp", FwdIP: ip, DstPort: "80,443"}},
		FirewallPolicies: []unifi.FirewallPolicy{{ID: "web", Enabled: true, Protocol: "tcp", IPVersion: "ipv6", Action: "ALLOW",
			Source: unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true}, Destination: unifi.PolicyEndpoint{ZoneName: "lan", AnyTarget: true, Ports: []int{80, 443}}}},
	}
	in := EvaluateInput{Snapshot: snap, Merged: Merged{Risks: []RiskOverride{{ID: id, Disposition: DispositionAccept, Source: SourceConfig}}}}
	in.Blast.Actions = []blast.Action{{ID: id, BundledActions: []string{gateway, "act:wan-pf:web"}}}
	in.PrevBaselines = EvaluateRisks(in).NextBaselines
	snap.PortForwards[0].DstPort = "8080,443"
	snap.FirewallPolicies[0].Destination.Ports = []int{8080, 443}
	r := EvaluateRisks(in).Rules[0]
	if r.Status != RiskStatusActive || !slices.Equal(r.MatchedIDs, []string{id}) || len(r.Observed.GatewayPublications) != 0 {
		t.Fatalf("unchanged service inherited a whole publication: %s %v %v", r.Status, r.MatchedIDs, r.DriftReasons)
	}
	const v6 = "2001:db8::2"
	snap.Clients[0].IPv6 = []string{v6}
	snap.PortForwards[0].DstPort = "443"
	p := &snap.FirewallPolicies[0]
	p.Destination = unifi.PolicyEndpoint{ZoneName: "lan", IPs: []string{v6}, Ports: []int{443}}
	p.Source = unifi.PolicyEndpoint{ZoneName: "External", IPs: []string{"2001:db8:1::1"}, AnyPort: true}
	in.PrevBaselines = nil
	in.PrevBaselines = EvaluateRisks(in).NextBaselines
	p.Source.IPs = []string{"2001:db8:1::/64"}
	r = EvaluateRisks(in).Rules[0]
	if r.Status != RiskStatusDrifted || !slices.ContainsFunc(r.DriftReasons, func(s string) bool { return strings.HasPrefix(s, "Published source changed:") }) {
		t.Fatalf("wider gateway source for dedicated listener: %s %v", r.Status, r.DriftReasons)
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

	t.Run("legacy-unmeasured-members", func(t *testing.T) {
		prev := &risk.State{RiskOverrideBaselines: map[string]risk.OverrideBaseline{bundleID: {Targets: []string{web.IP + ":tcp/8443"}}}}
		for range 2 {
			_, e, snap := run([]unifi.PortForward{pfV4}, rules, prev)
			if e.DriftedCount != 1 || e.IsPortForwardSuppressed(snap, pfV4) {
				t.Errorf("legacy decision with unknown membership: %s", e.Rules[0].Status)
			}
			prev.RiskOverrideBaselines = e.NextBaselines
		}
	})

	t.Run("first-dedicated-forward", func(t *testing.T) {
		mixed := pfV4
		mixed.ID, mixed.FwdPort, mixed.DstPort = "mixed", "8443,22", "8443,22"
		_, first, _ := run([]unifi.PortForward{mixed}, rules, nil)
		if first.AcceptedCount != 1 || len(first.Rules[0].Effective.MemberIDs) != 0 {
			t.Fatal("expected a service with no dedicated forward")
		}
		_, added, snap := run([]unifi.PortForward{pfV4}, rules, &risk.State{RiskOverrideBaselines: first.NextBaselines})
		if added.DriftedCount != 1 || !slices.Contains(added.Rules[0].DriftReasons, "Bundle gained new item: act:wan-pf:v4") || added.IsPortForwardSuppressed(snap, pfV4) {
			t.Fatalf("first dedicated forward inherited the decision: %+v", added.Rules[0])
		}
	})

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
	udpRule := []RiskOverride{{ID: "act:wan-service:" + web.MAC + ":udp/53", Disposition: DispositionFalsePositive, Source: SourceConfig, Reason: "udp filtered upstream"}}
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
		Source:      unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true},
		Destination: unifi.PolicyEndpoint{ZoneName: "Gateway", AnyTarget: true, Ports: []int{22}}}
	gwNarrow := gw1
	gwNarrow.Protocol = "tcp"
	gwWide := gw1
	gwWide.Destination.Ports = []int{22, 443}
	gwRetarget := gw1
	gwRetarget.Destination.AnyTarget, gwRetarget.Destination.IPs = false, []string{"10.0.10.20"}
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

// TestUnverifiedWANDecision checks that a saved listener decision widens only
// when a forward establishes reachability, not when its destination is unresolved.
func TestUnverifiedWANDecision(t *testing.T) {
	const ip, id = "192.0.2.7", "act:check:UB-TEST:192.0.2.7:9443"
	cl := unifi.Client{IP: ip}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl}}
	f := checks.Finding{CheckID: "UB-TEST", Client: cl, Transport: "tcp", Port: 9443, BaseSeverity: checks.SeverityCritical}
	in := EvaluateInput{Snapshot: snap, Merged: Merged{Risks: []RiskOverride{{ID: id, Disposition: DispositionAccept, Source: SourceConfig}}}}
	in.Report = risk.Evaluate(snap, []checks.Finding{f}, config.NetworkConfig{})
	in.PrevBaselines = EvaluateRisks(in).NextBaselines
	if base := in.PrevBaselines[RiskKey(id)]; base.ExposureScope != "lan" {
		t.Fatalf("saved baseline: %+v", base)
	}
	pf := unifi.PortForward{ID: "translation", Name: "previously unverified", Enabled: true, Proto: "tcp", FwdIP: ip, FwdPort: "9443", TargetUnknown: true}
	snap.NATRules = []unifi.NATRule{{Type: "DNAT", ExternalNetwork: true, PortForward: pf}}
	in.Report = risk.Evaluate(snap, []checks.Finding{f}, config.NetworkConfig{})
	if got := EvaluateRisks(in); got.AcceptedCount != 1 || got.Rules[0].Observed.ExposureScope != "lan" {
		t.Errorf("unresolved publication: %+v", got.Rules[0])
	}
	// A separate verified forward widens scope even while the uncertain one remains
	pf.ID, pf.TargetUnknown, pf.DstPort = "verified", false, "443"
	snap.PortForwards = []unifi.PortForward{pf}
	in.Report = risk.Evaluate(snap, []checks.Finding{f}, config.NetworkConfig{})
	if got := EvaluateRisks(in); got.DriftedCount != 1 || !slices.Contains(got.Rules[0].DriftReasons, "Exposure widened from lan to wan") {
		t.Errorf("verified publication: %+v", got.Rules[0])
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

// TestUnobservedDashboardDecision checks that a dashboard decision saved while its publication
// was absent stays drifted, even with a state-file baseline, until the operator saves it again.
func TestUnobservedDashboardDecision(t *testing.T) {
	const id = "act:wan-pf:web"
	in := EvaluateInput{Merged: Merged{Risks: []RiskOverride{{ID: id, Source: SourceUI, Disposition: DispositionAccept}}}}
	if baseline := CaptureBaseline(id, in); baseline != nil {
		t.Fatal(baseline)
	}
	pf := unifi.PortForward{ID: "web", Enabled: true, Proto: "tcp", FwdIP: "192.0.2.15", FwdPort: "443"}
	in.Snapshot = &unifi.Snapshot{PortForwards: []unifi.PortForward{pf}}
	for _, saved := range []map[string]risk.OverrideBaseline{nil, {id: {ExposureScope: "wan"}}} {
		in.PrevBaselines = saved
		e := EvaluateRisks(in)
		if e.DriftedCount != 1 || e.Rules[0].Effective != nil || e.IsPortForwardSuppressed(in.Snapshot, pf) {
			t.Fatalf("unassessed publication: %+v", e.Rules[0])
		}
	}
	in.Merged.Risks[0].Baseline = CaptureBaseline(id, in)
	if e := EvaluateRisks(in); !e.IsPortForwardSuppressed(in.Snapshot, pf) {
		t.Fatalf("confirmed publication: %+v", e.Rules[0])
	}
}

// TestAddressScopedDecision checks that a decision naming an IP address drifts when the address
// gains, changes, or shares an owner. A dynamic mapping binds the address its ID names.
func TestAddressScopedDecision(t *testing.T) {
	const ip = "2001:db8::56"
	const id = "act:patch:CVE-2026-1234:" + ip
	owner := unifi.Client{MAC: "02:00:00:00:00:01", IPv6: []string{ip}}
	other := unifi.Client{MAC: "02:00:00:00:00:02", IPv6: []string{ip}}
	in := EvaluateInput{Merged: Merged{Risks: []RiskOverride{{ID: id, Source: SourceUI, Disposition: DispositionAccept}}},
		Snapshot: &unifi.Snapshot{}, CVEMatches: []cve.Match{{Product: cve.Product{HostIP: ip}, Record: cve.Record{ID: "CVE-2026-1234", Severity: checks.SeverityHigh}}}}
	for _, tc := range []struct {
		before, after []unifi.Client
		status        RiskStatus
	}{
		{nil, nil, RiskStatusActive},
		{nil, []unifi.Client{owner}, RiskStatusDrifted},
		{[]unifi.Client{owner}, []unifi.Client{owner}, RiskStatusActive},
		{[]unifi.Client{owner}, []unifi.Client{other}, RiskStatusDrifted},
		{[]unifi.Client{owner}, []unifi.Client{owner, other}, RiskStatusDrifted},
		{nil, []unifi.Client{owner, other}, RiskStatusDrifted},
		{[]unifi.Client{owner, other}, []unifi.Client{owner, other}, RiskStatusDrifted},
	} {
		in.Snapshot.Clients = tc.before
		in.Merged.Risks[0].Baseline = CaptureBaseline(id, in)
		in.Snapshot.Clients = tc.after
		if got := EvaluateRisks(in).Rules[0].Status; got != tc.status {
			t.Errorf("owner transition %v to %v: got %s, want %s", tc.before, tc.after, got, tc.status)
		}
	}
	in.Snapshot.DynamicMappings = []unifi.DynamicPortMapping{{Protocol: "UPnP", Transport: "tcp", ExtPort: 8443, InternalIP: ip, IntPort: 443}}
	mapping := &in.Merged.Risks[0]
	mapping.ID = "act:dynamic-mapping:upnp:tcp:8443:" + ip + ":443:"
	in.Snapshot.Clients = []unifi.Client{owner}
	mapping.Baseline = CaptureBaseline(mapping.ID, in)
	in.Snapshot.Clients = []unifi.Client{other}
	if got := EvaluateRisks(in).Rules[0].Status; got != RiskStatusDrifted {
		t.Errorf("mapping changed owners: %s", got)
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
	in.Merged.Risks[0].Baseline = b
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
		in.Merged.Risks[0].Baseline = CaptureBaseline(id, in)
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
