// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package overrides

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/karalabe/uniblue/internal/blast"
	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/unifi"
)

var entryScopes = map[blast.Entry]string{blast.Internet: "wan", blast.InternetSource: "wan-restricted", blast.Physical: "physical", blast.WiFi: "guest", blast.AssumeBreach: "iot", blast.TrustedLAN: "lan"}

var scopeRanks = map[string]int{"lan": 1, "iot": 2, "physical": 3, "guest": 4, "wan-restricted": 5, "wan": 6}

func wider(a, b string) string {
	if scopeRanks[b] > scopeRanks[a] {
		return b
	}
	return a
}

func wanScope(restricted bool) string {
	if restricted {
		return "wan-restricted"
	}
	return "wan"
}

// hasWord reports whether s contains word bounded by non-alphanumeric characters
// so substrings inside vendor names (such as "Swann") do not false-match "wan".
func hasWord(s, word string) bool {
	isAlnum := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
	}
	for offset := 0; offset < len(s); {
		i := strings.Index(s[offset:], word)
		if i < 0 {
			return false
		}
		start := offset + i
		end := start + len(word)
		leftOK := start == 0 || !isAlnum(s[start-1])
		rightOK := end == len(s) || !isAlnum(s[end])
		if leftOK && rightOK {
			return true
		}
		offset = start + 1
	}
	return false
}

// reasonScope interprets scored finding evidence when policy roots did not
// provide a more specific exposure scope.
func reasonScope(reason string) string {
	s := strings.ToLower(reason)
	switch {
	case strings.Contains(s, "unknown"):
		return ""
	case hasWord(s, "wan") || hasWord(s, "internet"):
		return wanScope(strings.Contains(s, "restricted") && !strings.Contains(s, "unrestricted"))
	case hasWord(s, "guest"):
		return "guest"
	case hasWord(s, "external") || hasWord(s, "outdoor"):
		return "physical"
	case hasWord(s, "iot"):
		return "iot"
	}
	return ""
}

func severity(s string) checks.Severity {
	value, _ := checks.ParseSeverity(s)
	return value
}

// evidence accumulates independent witnesses before sorting and reducing them once.
type evidence struct {
	DriftBaseline
	// addressKey identifies the proxy or dynamic mapping address whose owner the decision
	// records separately from its backend evidence.
	addressKey string
	// policies keeps the WAN rules behind a gateway action so migration can compare them with
	// a legacy destination-only baseline.
	policies      []unifi.FirewallPolicy
	versions      []string
	actionScope   string
	fallbackScope string
	edgeScope     string
	// sockets lists, for each backend a public route reaches, the wan-service
	// bundle IDs naming that exact backend (or an empty slice for a port range).
	sockets [][]string
}

// add combines evidence conservatively. Every observed TLS/HTTP endpoint must
// require client certificates for the covered service or bundle to count as enforcing mTLS.
func (e *evidence) add(b DriftBaseline) {
	if risk.ActionPriorityRank(b.Priority) > risk.ActionPriorityRank(e.Priority) {
		e.Priority = b.Priority
	}
	if e.Severity == "" || severity(b.Severity) > severity(e.Severity) {
		e.Severity = b.Severity
	}
	e.ExposureScope = wider(e.ExposureScope, b.ExposureScope)
	if b.MTLSEnforced != nil && (e.MTLSEnforced == nil || !*b.MTLSEnforced) {
		e.MTLSEnforced = b.MTLSEnforced
	}
	if b.Version != "" {
		e.versions = append(e.versions, b.Version)
	}
	e.CVEIDs = append(e.CVEIDs, b.CVEIDs...)
	e.Targets = append(e.Targets, b.Targets...)
	if len(b.BackendOwners) > 0 {
		if e.BackendOwners == nil {
			e.BackendOwners = make(map[string]string)
		}
		maps.Copy(e.BackendOwners, b.BackendOwners)
	}
	e.AddressConflict = e.AddressConflict || b.AddressConflict
	e.LinkedUnusedPorts = append(e.LinkedUnusedPorts, b.LinkedUnusedPorts...)
	e.GatewayPublications = append(e.GatewayPublications, b.GatewayPublications...)
}

func sortedUnique(values []string) []string {
	slices.Sort(values)
	return slices.Compact(values)
}

type observations map[string]*evidence

// observe records presence even when the action has no ranked benefit or measured severity.
func (o observations) observe(id string) *evidence {
	key := RiskKey(id)
	if o[key] == nil {
		o[key] = &evidence{}
	}
	return o[key]
}

// serves reports whether a bundle member stays strictly within the bundle's scope.
// Because a WAN forward or firewall policy can publish multiple ports or be
// retargeted, an act:wan-service:* decision covers a member only while every
// backend socket that member exposes belongs to that exact service.
func (o observations) serves(member, bundle string) bool {
	if !strings.HasPrefix(bundle, "act:wan-service:") {
		return true
	}
	e := o[member]
	if e != nil && len(e.policies) > 0 && len(e.Targets) == 1 {
		host, socket := splitTarget(strings.TrimPrefix(bundle, "act:wan-service:"))
		target, service := splitTarget(e.Targets[0])
		owner, single := e.BackendOwners[target]
		return single && socket == service && (host == target || host == owner)
	}
	if e == nil || len(e.sockets) == 0 {
		return false
	}
	for _, aliases := range e.sockets {
		if !slices.Contains(aliases, bundle) {
			return false
		}
	}
	return true
}

// patchCVE extracts the advisory without splitting colons inside a host identifier.
func patchCVE(id string) string {
	if rest, ok := strings.CutPrefix(RiskKey(id), "act:patch:"); ok {
		v, _, _ := strings.Cut(rest, ":")
		return strings.ToUpper(v)
	}
	return ""
}

// serviceListener decodes the host and socket from a service or check action.
// The host can itself be an IPv6 address or a colon-separated MAC.
func serviceListener(id string) (listener, bool) {
	kind, tail, _ := strings.Cut(strings.TrimPrefix(RiskKey(id), "act:"), ":")
	switch kind {
	case "check":
		_, tail, _ = strings.Cut(tail, ":")
	case "service", "check-service", "wan-service":
	default:
		return listener{}, false
	}
	proto := "tcp"
	i := strings.LastIndexByte(tail, ':')
	if i >= 0 && (tail[i+1:] == "udp" || tail[i+1:] == "tcp") {
		proto, tail = tail[i+1:], tail[:i]
		i = strings.LastIndexByte(tail, ':')
	}
	if i <= 0 {
		return listener{}, false
	}
	service := tail[i+1:]
	if p, n, ok := strings.Cut(service, "/"); ok {
		proto, service = p, n
	}
	port, err := strconv.Atoi(service)
	return listener{tail[:i], proto, port}, err == nil && port > 0
}

// serviceEvidence indexes observed TLS/HTTP client-certificate and software
// version facts by both asset and IP so publications select their exact backend.
func serviceEvidence(profiles []probe.HostProfile) map[listener]*evidence {
	out := make(map[listener]*evidence)
	for _, hp := range profiles {
		add := func(ip, proto string, port int, isTLS, isHTTP bool, auth, version string) {
			b := DriftBaseline{Version: version}
			if proto == "tcp" && (isTLS || isHTTP || auth != "") {
				required := isTLS && strings.EqualFold(auth, "required")
				b.MTLSEnforced = &required
			}
			for _, host := range []string{ip, clientID(hp.Client)} {
				if host == "" {
					continue
				}
				l := listener{RiskKey(host), proto, port}
				if out[l] == nil {
					out[l] = &evidence{}
				}
				out[l].add(b)
			}
		}
		for _, svc := range hp.Services {
			if svc.State != "" && svc.State != probe.ServiceStateObservedProtocol && svc.State != probe.ServiceStateTLSUnknownApp {
				continue
			}
			protocol := strings.ToLower(svc.Protocol)
			isTLS := svc.TLS || protocol == "https" || protocol == "tls" || protocol == "ssl"
			add(hp.ServiceIP(svc), cmp.Or(strings.ToLower(svc.Transport), "tcp"), svc.Port,
				isTLS, protocol == "http", svc.TLSClientAuth, svc.Version)
		}
		for port, banner := range hp.HTTP {
			isTLS := strings.EqualFold(banner.Scheme, "https") || banner.TLSVersion != ""
			add(hp.EffectiveProbeIP(), "tcp", port, isTLS, strings.EqualFold(banner.Scheme, "http"), banner.TLSClientAuth, "")
		}
	}
	return out
}

// collectObservations indexes the raw scan before any decisions change the graph
// or remove actions. Exposure scopes come strictly from policy reachability and
// WAN rules so transient client arrivals or departures never trigger false drift.
func collectObservations(in EvaluateInput, t targets) observations {
	o := make(observations)
	services := serviceEvidence(in.Profiles)
	published := make(map[listener]string)
	if in.Snapshot != nil {
		o.publications(in.Snapshot, t, services, published)
	}
	scopes := make(map[string]string)
	for _, x := range in.Blast.Exposures {
		// Skip AssumeBreach here because Blast exposures include ephemeral
		// same-LAN appliance starts; policy-backed IoT VLAN reach arrives via
		// each action's policy-solved ExposureScope below.
		if x.Entry == blast.AssumeBreach || (x.State != "" && x.State != "exposed" && x.State != "needs-verification") {
			continue
		}
		scope := entryScopes[x.Entry]
		scopes[x.Asset] = wider(scopes[x.Asset], scope)
	}
	for _, a := range in.Blast.Actions {
		e := o.observe(a.ID)
		e.add(DriftBaseline{Priority: string(a.HighestTierReduced)})
		e.actionScope = wider(e.actionScope, a.ExposureScope)
		for _, id := range a.BundledActions {
			m := o.observe(id)
			m.actionScope = wider(m.actionScope, a.ExposureScope)
			if !o.serves(RiskKey(id), RiskKey(a.ID)) {
				continue
			}
			e.MemberIDs = append(e.MemberIDs, RiskKey(id))
		}
		for asset, scope := range scopes {
			if a.TargetsAsset(asset) {
				e.fallbackScope = wider(e.fallbackScope, scope)
			}
		}
	}
	if sim := in.Blast.Simulation; sim != nil {
		for _, edge := range sim.Edges {
			// Only WAN edges reflect controller publication rules; lateral edges
			// depend on which peer clients happen to be online right now.
			if edge.Tier != "wan" {
				continue
			}
			scope := wanScope(strings.Contains(edge.Label, "(restricted)"))
			for _, ids := range [][]string{edge.CutIDs, edge.RiskIDs} {
				for _, id := range ids {
					e := o.observe(id)
					e.edgeScope = wider(e.edgeScope, scope)
				}
			}
		}
	}
	for _, findings := range [][]checks.Finding{in.Findings, in.Report.Findings} {
		for _, f := range findings {
			scope := scopes[clientID(f.Client)]
			for _, reason := range f.RiskReasons {
				scope = wider(scope, reasonScope(reason))
			}
			for _, id := range t.findingIDs(f) {
				e := o.observe(id)
				e.add(DriftBaseline{Severity: f.EffectiveSeverity.String()})
				e.fallbackScope = wider(e.fallbackScope, scope)
			}
		}
	}
	// A link on an unused jack keeps the same finding, so the jack's evidence records the link
	for _, sw := range in.Report.SwitchPorts {
		for _, p := range sw.Ports {
			if p.Zone == "unused" && p.State == "active" {
				id := "act:port-ext:" + config.CanonicalMAC(sw.MAC) + ":" + strconv.Itoa(p.PortIdx)
				if e := o[id]; e != nil {
					e.LinkedUnusedPorts = append(e.LinkedUnusedPorts, id)
				}
			}
		}
	}
	for _, m := range in.CVEMatches {
		p := m.Product
		b := DriftBaseline{Severity: m.Record.Severity.String(), CVEIDs: []string{strings.ToUpper(m.Record.ID)}, Version: p.Version}
		if m.Record.KEV {
			b.Severity = "critical"
		}
		for _, id := range t.patchIDs(p.HostIP, p.Label, m.Record.ID) {
			e := o.observe(id)
			e.add(b)
			for _, host := range t.hosts(p.HostIP) {
				e.fallbackScope = wider(e.fallbackScope, scopes[host])
			}
			for _, ep := range p.Ports {
				l := listener{address(p.HostIP), cmp.Or(strings.ToLower(ep.Transport), "tcp"), ep.Port}
				e.ExposureScope = wider(e.ExposureScope, published[l])
				if service := services[l]; service != nil {
					e.add(DriftBaseline{MTLSEnforced: service.MTLSEnforced})
					if p.Version == "" {
						e.versions = append(e.versions, service.versions...)
					}
				}
			}
		}
	}
	for id, e := range o {
		e.ExposureScope = wider(e.ExposureScope, cmp.Or(e.edgeScope, e.actionScope, e.fallbackScope, "lan"))
		if strings.HasPrefix(id, "act:port-ext:") || strings.HasPrefix(id, "act:port-tags:") || strings.HasPrefix(id, "act:port-mac:") || strings.HasPrefix(id, "act:port-stp:") {
			e.ExposureScope = wider(e.ExposureScope, "physical")
		}
		if l, ok := serviceListener(id); ok {
			if service := services[l]; service != nil {
				e.add(DriftBaseline{MTLSEnforced: service.MTLSEnforced})
			}
			e.ExposureScope = wider(e.ExposureScope, published[l])
		}
		if cve := patchCVE(id); cve != "" {
			e.CVEIDs = append(e.CVEIDs, cve)
		}
		e.MemberIDs = sortedUnique(e.MemberIDs)
		e.Targets = sortedUnique(e.Targets)
	}
	// Blast names a hardening check by its socket (tcp/22), while its individual
	// finding uses the port (22 or 22:udp). Both refer to the same observation.
	for id, e := range o {
		if alias := riskIdentity(id); alias != id {
			if f := o[alias]; f != nil {
				e.add(f.DriftBaseline)
				e.versions = append(e.versions, f.versions...)
			}
			o[alias] = e
		}
	}
	return o
}

// publications retains evidence from enabled WAN rules even when their backends
// are offline or fall outside the simulation's inventory limit.
func (o observations) publications(snap *unifi.Snapshot, t targets, services map[listener]*evidence, published map[listener]string) {
	// Bind a backend to its current owner, or its last known owner while offline
	bindBackend := func(b *DriftBaseline, host string) {
		if ip, err := netip.ParseAddr(host); err == nil {
			addr := ip.Unmap().String()
			owner, claimed := t.owners[addr]
			b.AddressConflict = claimed && owner == ""
			if owner == addr {
				owner = ""
			}
			b.BackendOwners = map[string]string{addr: owner}
		}
	}
	record := func(id string, l listener, portSpec, scope string) {
		var aliases []string
		isRange := strings.Contains(portSpec, "-")
		if !isRange && l.port > 0 {
			for _, host := range t.hosts(l.host) {
				socket := listener{RiskKey(host), l.proto, l.port}
				published[socket] = wider(published[socket], scope)
				aliases = append(aliases, RiskKey("act:wan-service:"+(listener{host, l.proto, l.port}).suffix()))
			}
		}
		b := DriftBaseline{ExposureScope: scope}
		bindBackend(&b, l.host)
		if l.host != "" && l.proto != "" && portSpec != "" {
			b.Targets = append(b.Targets, l.host+":"+l.proto+"/"+portSpec)
		} else if l.host != "" && l.proto != "" && l.port > 0 {
			b.Targets = append(b.Targets, l.suffix())
		}
		owner, claimed := t.owners[l.host]
		if service := services[l]; service != nil && !isRange && (!claimed || owner != "") {
			b.MTLSEnforced = service.MTLSEnforced
		}
		e := o.observe(id)
		e.add(b)
		if !strings.HasPrefix(RiskKey(id), "act:wan-service:") {
			if isRange {
				// A port range never fits inside a single-port wan-service bundle.
				e.sockets = append(e.sockets, nil)
			} else if len(aliases) > 0 {
				e.sockets = append(e.sockets, aliases)
			}
		}
	}
	for _, pf := range snap.AllWANForwards() {
		scope := wanScope(pf.IsSourceRestricted())
		t.forwardTargets(pf, func(id string, l listener, portSpec string) {
			record(id, l, portSpec, scope)
		})
	}
	add := func(id string, l listener, scope string) {
		record(id, l, strconv.Itoa(l.port), scope)
		for _, host := range t.hosts(l.host) {
			record("act:wan-service:"+(listener{host, l.proto, l.port}).suffix(), l, strconv.Itoa(l.port), scope)
		}
	}
	for _, route := range snap.ProxyRoutes {
		if route.PublicExposed {
			id := "act:proxy-route:" + route.ProxyIP + ":" + route.Hostname
			add(id, listener{address(route.BackendIP), "tcp", route.BackendPort}, "wan")
			o.observe(id).addressKey = route.ProxyIP
		}
	}
	for _, tunnel := range snap.PublishedTunnels {
		add("act:published-tunnel:"+tunnel.Provider+":"+tunnel.Hostname, listener{address(tunnel.BackendIP), "tcp", tunnel.BackendPort}, "wan")
	}
	for _, m := range snap.DynamicMappings {
		if m.ExpiresAt != nil && !snap.CollectedAt.IsZero() && !m.ExpiresAt.After(snap.CollectedAt) {
			continue
		}
		l := listener{address(m.InternalIP), strings.ToLower(m.Transport), m.IntPort}
		id := fmt.Sprintf("act:dynamic-mapping:%s:%s:%d:%s:%d:%s", strings.ToLower(m.Protocol), l.proto, m.ExtPort, l.host, l.port, m.Source)
		add(id, l, wanScope((unifi.PortForward{Src: m.Source}).IsSourceRestricted()))
		o.observe(id).addressKey = l.host
	}
	for _, p := range snap.FirewallPolicies {
		if !p.Enabled || !strings.EqualFold(p.Action, "allow") || !strings.EqualFold(p.Source.ZoneName, "External") {
			continue
		}
		kind := "gateway-routed"
		if strings.EqualFold(p.Destination.ZoneName, "Gateway") {
			kind = "gateway-local"
		}
		id := RiskKey("act:" + kind + ":" + cmp.Or(p.ID, p.Name))
		b := gatewayBaseline(id, p)
		// Use the same single-address selector as the state that retains offline owners
		if len(b.Targets) > 0 {
			bindBackend(&b, risk.SinglePolicyHost(p.Destination))
		}
		e := o.observe(id)
		e.add(b)
		e.policies = append(e.policies, p)
	}
	// A publication belongs to a service only when every backend serves that socket
	for member, e := range o {
		if len(e.sockets) == 0 {
			continue
		}
		for _, bundle := range e.sockets[0] {
			if o.serves(member, bundle) {
				o[bundle].MemberIDs = append(o[bundle].MemberIDs, member)
			}
		}
	}
}
