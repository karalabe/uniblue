// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package overrides

import (
	"cmp"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/karalabe/uniblue/internal/blast"
	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/unifi"
)

// targets resolves observations to the same asset and publication IDs used by Blast.
type targets struct {
	owners   map[string]string
	forwards map[string]unifi.PortForward
	names    map[string]int
	routes   []publishedRoute
	routeIDs map[routeFinding]string
}

// address normalizes equivalent IPv4 and IPv6 spellings while retaining opaque host IDs.
func address(s string) string {
	s = strings.TrimSpace(s)
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Unmap().String()
	}
	return s
}

func clientID(cl unifi.Client) string {
	return cmp.Or(config.CanonicalMAC(cl.MAC), cl.ID, address(cl.PrimaryIP()))
}

// scanTargets indexes all attachments. It uses the last known owners of published proxy and
// backend addresses only when no live attachment claims them. A shared IP has no unique owner.
func scanTargets(snap *unifi.Snapshot, known map[string]string) targets {
	t := targets{owners: make(map[string]string), forwards: make(map[string]unifi.PortForward), names: make(map[string]int)}
	defer func() {
		for ip, mac := range known {
			ip = address(ip)
			mac = config.CanonicalMAC(mac)
			if ip == "" || mac == "" {
				continue
			}
			if _, claimed := t.owners[ip]; !claimed {
				t.owners[ip] = mac
			}
		}
	}()
	if snap == nil {
		return t
	}
	record := func(ip, host string) {
		ip = address(ip)
		if prev, ok := t.owners[ip]; ok && prev != host {
			host = ""
		}
		t.owners[ip] = host
	}
	for _, cl := range snap.Clients {
		for _, ip := range cl.AllIPs() {
			record(ip, clientID(cl))
		}
	}
	for _, d := range snap.Devices {
		record(d.IP, cmp.Or(config.CanonicalMAC(d.MAC), d.ID, address(d.IP)))
	}
	for _, pf := range snap.AllWANForwards() {
		if pf.Enabled {
			key := RiskKey(pf.FindingID())
			if _, seen := t.forwards[key]; seen {
				// Two ID-less rules can share a backend tuple but admit different WAN
				// sources, so their shared key identifies neither rule
				t.forwards[key] = unifi.PortForward{}
			} else {
				t.forwards[key] = pf
			}
			t.names[RiskKey(pf.Name)]++
		}
	}
	t.indexRoutes(snap)
	return t
}

// hosts includes the literal address for decisions made before inventory resolved its owner.
func (t targets) hosts(ip string) []string {
	ip = address(ip)
	if ip == "" {
		return nil
	}
	if host := t.owners[ip]; host != "" && host != ip {
		return []string{host, ip}
	}
	return []string{ip}
}

type listener struct {
	host, proto string
	port        int
}

func (l listener) suffix() string { return l.host + ":" + l.proto + "/" + strconv.Itoa(l.port) }

// routeFinding identifies the finding of a public route by its check, property and backend.
type routeFinding struct {
	check, property string
	backend         listener
}

// publishedRoute ties a public route to its finding, its Blast action, the address whose
// owner its decisions record, and its exposure scope.
type publishedRoute struct {
	finding               routeFinding
	id, addressKey, scope string
}

// indexRoutes records each public proxy route, tunnel and unexpired dynamic mapping. A
// finding maps to an action only when its check, property and backend select one route
// whose valid action ID no other route shares.
func (t *targets) indexRoutes(snap *unifi.Snapshot) {
	if snap == nil || len(snap.ProxyRoutes)+len(snap.PublishedTunnels)+len(snap.DynamicMappings) == 0 {
		return
	}
	counts := make(map[string]int)
	add := func(f routeFinding, id, owner, scope string) {
		t.routes = append(t.routes, publishedRoute{f, id, owner, scope})
		counts[RiskKey(id)]++
	}
	for _, r := range snap.ProxyRoutes {
		if r.PublicExposed {
			key := routeFinding{"UB-UNIFI-PROXY-ADMIN-PUBLIC", "proxy-admin-" + r.Hostname, listener{address(r.BackendIP), "tcp", r.BackendPort}}
			add(key, "act:proxy-route:"+r.ProxyIP+":"+r.Hostname, r.ProxyIP, "wan")
		}
	}
	for _, r := range snap.PublishedTunnels {
		key := routeFinding{"UB-UNIFI-TUNNEL-ADMIN-PUBLIC", "tunnel-admin-" + r.Hostname, listener{address(r.BackendIP), "tcp", r.BackendPort}}
		add(key, "act:published-tunnel:"+r.Provider+":"+r.Hostname, "", "wan")
	}
	for _, m := range snap.DynamicMappings {
		if m.ExpiresAt != nil && !snap.CollectedAt.IsZero() && !m.ExpiresAt.After(snap.CollectedAt) {
			continue
		}
		l := listener{address(m.InternalIP), strings.ToLower(m.Transport), m.IntPort}
		key := routeFinding{"UB-UNIFI-DYNAMIC-NAT-MAPPING", fmt.Sprintf("dynamic-nat-%s-%d", m.Transport, m.ExtPort), l}
		id := fmt.Sprintf("act:dynamic-mapping:%s:%s:%d:%s:%d:%s", strings.ToLower(m.Protocol), l.proto, m.ExtPort, l.host, l.port, m.Source)
		add(key, id, l.host, wanScope((unifi.PortForward{Src: m.Source}).IsSourceRestricted()))
	}
	t.routeIDs = make(map[routeFinding]string, len(t.routes))
	for _, r := range t.routes {
		id := r.id
		if _, seen := t.routeIDs[r.finding]; seen || counts[RiskKey(id)] != 1 || !config.ValidRiskActionID(id) {
			id = ""
		}
		t.routeIDs[r.finding] = id
	}
}

// normalizedPortTokens returns trimmed non-empty comma-separated port or range
// tokens from raw (e.g., "80, 443" -> ["80", "443"], "8443-8450" -> ["8443-8450"]).
// A single-port degenerate range like "443-443" collapses to "443".
func normalizedPortTokens(raw string) []string {
	var out []string
	for token := range strings.SplitSeq(raw, ",") {
		t := strings.TrimSpace(token)
		if t == "" {
			continue
		}
		if lo, hi, ok := strings.Cut(t, "-"); ok {
			lo, hi = strings.TrimSpace(lo), strings.TrimSpace(hi)
			if lo != "" && lo == hi {
				t = lo
			} else if lo != "" && hi != "" {
				t = lo + "-" + hi
			}
		}
		out = append(out, t)
	}
	return out
}

// forwardTargets pairs each route ID with its backend socket and raw port spec.
// Multi-port ranges keep their full range token in portSpec while matching the
// first port as the representative Blast socket.
func (t targets) forwardTargets(pf unifi.PortForward, visit func(id string, l listener, portSpec string)) {
	if !pf.Enabled {
		return
	}
	id := pf.ID
	if id == "" && t.names[RiskKey(pf.Name)] <= 1 {
		id = pf.Name
	}
	if pf.TargetUnknown {
		if id != "" {
			visit("act:wan-pf:"+id, listener{host: address(pf.FwdIP)}, "")
		}
		return
	}
	tokens := normalizedPortTokens(cmp.Or(pf.FwdPort, pf.DstPort))
	if len(tokens) == 0 {
		tokens = []string{""}
	}
	for _, proto := range []string{"tcp", "udp"} {
		if !pf.MatchesTransport(proto) {
			continue
		}
		for _, tok := range tokens {
			first, _, _ := strings.Cut(tok, "-")
			port, _ := strconv.Atoi(strings.TrimSpace(first))
			l := listener{address(pf.FwdIP), proto, port}
			if id != "" {
				visit("act:wan-pf:"+id, l, tok)
			} else if pf.Name == "" && port > 0 {
				visit("act:wan-pf:"+l.suffix(), l, tok)
			}
			if port > 0 && !strings.Contains(tok, "-") {
				for _, host := range t.hosts(pf.FwdIP) {
					visit("act:wan-service:"+(listener{host, proto, port}).suffix(), l, tok)
				}
			}
		}
	}
}

// findingIDs maps only findings addressed by the remedy. Other physical security events
// on the same jack have independent notification lifecycles. A public route finding maps
// only to the route it uniquely identifies.
func (t targets) findingIDs(f checks.Finding) []string {
	switch check := strings.ToUpper(f.CheckID); check {
	case "UB-UNIFI-DYNAMIC-NAT-MAPPING", "UB-UNIFI-PROXY-ADMIN-PUBLIC", "UB-UNIFI-TUNNEL-ADMIN-PUBLIC":
		l := listener{address(f.Client.IP), f.EffectiveTransport(), f.Port}
		if id := t.routeIDs[routeFinding{check, f.Property, l}]; l.host != "" && l.port > 0 && id != "" {
			return []string{id}
		}
		return nil
	}
	return t.findingEvidenceIDs(f)
}

// findingEvidenceIDs lists the actions whose decision baselines record the finding's
// severity. Public route findings list none, since a route's baseline records the route.
func (t targets) findingEvidenceIDs(f checks.Finding) []string {
	host := clientID(f.Client)
	port := strconv.Itoa(f.Port)
	switch strings.ToUpper(f.CheckID) {
	case "UB-UNIFI-VPN-WEAK-L2TP":
		if id, ok := strings.CutPrefix(f.Property, "vpn:"); ok && id != "" {
			return []string{"act:vpn-security:" + id}
		}
		return nil
	case "UB-UNIFI-SNMP-V1V2":
		return []string{"act:site-setting:snmp-v1v2"}
	case "UB-UNIFI-GUEST-PREAUTH-BROAD":
		if strings.HasPrefix(f.Property, "guest-preauth:") {
			return []string{"act:" + f.Property}
		}
		return nil
	case "UB-UNIFI-WIFI-OPEN", "UB-UNIFI-WIFI-WEAK-CIPHER":
		if id, ok := strings.CutPrefix(f.Property, "wlan:"); ok && id != "" {
			kind := "open"
			if strings.EqualFold(f.CheckID, "UB-UNIFI-WIFI-WEAK-CIPHER") {
				kind = "weak-cipher"
			}
			return []string{"act:wifi-security:" + kind + ":" + id}
		}
		return nil
	case "UB-UNIFI-PORTFWD":
		prefix, id, _ := strings.Cut(strings.TrimSpace(f.Property), ":")
		if !strings.EqualFold(prefix, "portfwd") || id == "" {
			return nil
		}
		if pf, ok := t.forwards[RiskKey(id)]; ok {
			var ids []string
			t.forwardTargets(pf, func(id string, l listener, _ string) {
				if f.Port == 0 || f.Port == l.port {
					ids = append(ids, id)
				}
			})
			return ids
		}
		return []string{"act:wan-pf:" + id}
	case "UB-UNIFI-FW-WAN-GW", "UB-UNIFI-FW-WAN-LAN":
		if prefix, id, _ := strings.Cut(strings.TrimSpace(f.Client.MAC), ":"); strings.EqualFold(prefix, "fw") && id != "" {
			if strings.EqualFold(f.CheckID, "UB-UNIFI-FW-WAN-GW") {
				return []string{"act:gateway-local:" + id}
			}
			return []string{"act:gateway-routed:" + id}
		}
		return nil
	case "UB-UNIFI-PORT-VLAN-HOP", "UB-UNIFI-PORT-VOICE-VLAN":
		return []string{"act:port-tags:" + host + ":" + port, "act:port-ext:" + host + ":" + port}
	case "UB-UNIFI-PORT-STP-DISABLED":
		return []string{"act:port-stp:" + host + ":" + port}
	case "UB-UNIFI-PORT-MAC-MISMATCH":
		return []string{"act:port-mac:" + host + ":" + port}
	case "UB-UNIFI-SWITCH-DOT1X-FALLBACK":
		return []string{"act:switch-config:dot1x-fallback"}
	case "UB-UNIFI-SWITCH-STP-DISABLED":
		return []string{"act:switch-config:stp"}
	case "UB-UNIFI-PORT-EXT-UNUSED-OPEN":
		if len(f.AffectedSwitchPorts) != 0 {
			var ids []string
			for _, p := range f.AffectedSwitchPorts {
				ids = append(ids, "act:port-ext:"+config.CanonicalMAC(p.SwitchMAC)+":"+strconv.Itoa(p.PortIdx))
			}
			return ids
		}
		fallthrough
	case "UB-UNIFI-PORT-MIRROR", "UB-UNIFI-PORT-EXT-UNRESTRICTED", "UB-UNIFI-PORT-EXT-UPLINK", "UB-UNIFI-PORT-EXT-MULTI-MAC":
		return []string{"act:port-ext:" + host + ":" + port}
	}
	if host == "" || f.Port <= 0 || strings.HasPrefix(strings.ToUpper(f.CheckID), "UB-UNIFI-") {
		return nil
	}
	proto := f.EffectiveTransport()
	id := "act:check:" + f.CheckID + ":" + host + ":" + port
	if proto != "tcp" {
		id += ":" + proto
	}
	suffix := (listener{host, proto, f.Port}).suffix()
	return []string{id, "act:check:" + f.CheckID + ":" + suffix, "act:service:" + suffix}
}

// FindingActionID identifies the individual dashboard remedy for a finding.
// A physical finding needs a specific jack before it can be assessed individually.
func FindingActionID(f checks.Finding, snap *unifi.Snapshot) string {
	return FindingActionLookup(snap)(f)
}

// FindingActionLookup returns FindingActionID for one snapshot and indexes its targets once.
func FindingActionLookup(snap *unifi.Snapshot) func(checks.Finding) string {
	return scanTargets(snap, nil).findingActionID
}

// findingActionID resolves FindingActionID against indexed targets.
func (t targets) findingActionID(f checks.Finding) string {
	if strings.HasPrefix(f.CheckID, "UB-UNIFI-PORT-") && f.Port <= 0 {
		return ""
	}
	// A dashboard decision covers the finding's own jack, even when an aggregate
	// finding lists several
	f.AffectedSwitchPorts = nil
	ids := t.findingIDs(f)
	if len(ids) == 0 || !config.ValidRiskActionID(ids[0]) {
		return ""
	}
	// A service shared by several forwards cannot individually identify this rule.
	if f.CheckID == "UB-UNIFI-PORTFWD" && !strings.HasPrefix(ids[0], "act:wan-pf:") {
		return ""
	}
	return ids[0]
}

// patchIDs also relates single-CVE findings to product decisions after a bundle shrinks.
func (t targets) patchIDs(ip, product, cveID string) []string {
	var ids []string
	for _, host := range t.hosts(ip) {
		ids = append(ids, "act:patch:"+cveID+":"+host)
		if slug := blast.ProductSlug(product); slug != "" {
			ids = append(ids, "act:patch-product:"+slug+":"+host)
		}
	}
	return ids
}
