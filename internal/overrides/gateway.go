// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package overrides

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/unifi"
)

// gatewayProtocols lists the transports a policy selects. It splits tcp_udp into both
// transports and keeps a negated protocol as one entry.
func gatewayProtocols(p unifi.FirewallPolicy) []string {
	proto := cmp.Or(strings.ToLower(strings.TrimSpace(p.Protocol)), "all")
	if p.ProtocolNegated {
		return []string{"!" + proto}
	}
	if proto == "tcp_udp" || proto == "both" {
		return []string{"tcp", "udp"}
	}
	return []string{proto}
}

// legacyGatewayTargets renders a policy in the destination-only format of baselines saved before
// gateway publications, so migration can compare the two.
func legacyGatewayTargets(p unifi.FirewallPolicy) []string {
	dst := p.Destination
	var hosts, ports, targets []string
	for _, ip := range dst.IPs {
		hosts = append(hosts, address(ip))
	}
	for _, id := range dst.NetworkIDs {
		hosts = append(hosts, "net:"+strings.ToLower(strings.TrimSpace(id)))
	}
	for _, mac := range dst.MACs {
		hosts = append(hosts, strings.ToLower(strings.TrimSpace(mac)))
	}
	if dst.AnyTarget || len(hosts) == 0 {
		hosts = []string{"zone:" + strings.ToLower(strings.TrimSpace(cmp.Or(dst.ZoneName, dst.ZoneID, "any")))}
	} else if dst.NegateTarget {
		for i := range hosts {
			hosts[i] = "!" + hosts[i]
		}
	}
	for _, port := range dst.Ports {
		ports = append(ports, strconv.Itoa(port))
	}
	for _, r := range dst.PortRanges {
		port := strconv.Itoa(r.Start)
		if r.Start != r.End {
			port += "-" + strconv.Itoa(r.End)
		}
		ports = append(ports, port)
	}
	if dst.AnyPort || len(ports) == 0 {
		ports = []string{"any"}
	} else if dst.NegatePort {
		for i := range ports {
			ports[i] = "!" + ports[i]
		}
	}
	for _, proto := range gatewayProtocols(p) {
		for _, port := range ports {
			for _, host := range hosts {
				targets = append(targets, host+":"+proto+"/"+port)
			}
		}
	}
	return targets
}

// gatewayBaseline captures effective source addresses and destination ports together so a wider
// rule cannot borrow an accepted source or family from a different destination. A selector it
// cannot resolve yields one publication without a destination zone.
func gatewayBaseline(id string, p unifi.FirewallPolicy) DriftBaseline {
	src, dst := p.Source, p.Destination
	sourcePorts, sourceKnown := risk.PolicyPortRanges(src)
	destPorts, destKnown := risk.PolicyPortRanges(dst)
	zone := strings.ToLower(strings.TrimSpace(cmp.Or(dst.ZoneID, dst.ZoneName)))
	unverified := DriftBaseline{ExposureScope: wanScope(!src.AnyTarget), GatewayPublications: []risk.GatewayPublication{{RuleID: id}}}
	if !sourceKnown || !destKnown || zone == "" || src.UnsupportedSelector != "" || dst.UnsupportedSelector != "" || p.UnsupportedReason != "" ||
		src.NegateTarget && src.HasCompoundTarget() || dst.NegateTarget && dst.HasCompoundTarget() {
		return unverified
	}
	families := []string{strings.ToLower(strings.TrimSpace(p.IPVersion))}
	switch families[0] {
	case "", "both", "ipv4_and_ipv6":
		families = []string{"ipv4", "ipv6"}
	case "ipv4", "ipv6":
	default:
		return unverified
	}
	if src.AnyTarget {
		src = unifi.PolicyEndpoint{}
	} else if len(src.IPs)+len(src.NetworkIDs)+len(src.MACs) == 0 {
		return unverified
	}
	names := func(values []string) []string {
		out := slices.Clone(values)
		for i, s := range out {
			out[i] = strings.ToLower(strings.TrimSpace(s))
		}
		return sortedUnique(out)
	}
	macs, networks := names(src.MACs), names(src.NetworkIDs)
	zoneHost := "zone:" + strings.ToLower(strings.TrimSpace(cmp.Or(dst.ZoneName, dst.ZoneID)))
	destMACs, destNetworks := names(dst.MACs), names(dst.NetworkIDs)
	protocols := gatewayProtocols(p)
	var sockets []string
	for _, pr := range destPorts {
		port := strconv.Itoa(pr.Start)
		if pr.Start == 1 && pr.End == 65535 {
			port = "any"
		} else if pr.Start != pr.End {
			port += "-" + strconv.Itoa(pr.End)
		}
		for _, protocol := range protocols {
			sockets = append(sockets, ":"+protocol+"/"+port)
		}
	}
	b := DriftBaseline{ExposureScope: "wan-restricted"}
	for _, family := range families {
		all := [2]netip.Addr{netip.IPv4Unspecified(), netip.AddrFrom4([4]byte{255, 255, 255, 255})}
		if family == "ipv6" {
			all = [2]netip.Addr{netip.IPv6Unspecified(), netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")}
		}
		pub := risk.GatewayPublication{RuleID: id, Family: family, DestinationZone: zone, SourcePorts: sourcePorts, SourceMACs: macs, SourceNetworks: networks,
			ExcludeIdentities: src.NegateTarget && (len(macs) > 0 || len(networks) > 0), DestinationNegated: dst.NegateTarget && !dst.AnyTarget,
			DestinationMACs: destMACs, DestinationNetworks: destNetworks}
		ips, known := gatewayIPRanges(src.IPs, src.NegateTarget, all)
		if !known {
			return unverified
		}
		pub.SourceIPs = ips
		var hosts []string
		switch {
		case dst.AnyTarget:
			hosts = []string{zoneHost}
		case len(dst.IPs) > 0:
			addresses, ok := gatewayIPRanges(dst.IPs, dst.NegateTarget, all)
			if !ok {
				return unverified
			}
			for _, r := range addresses {
				host := r[0].String()
				if r[0] != r[1] {
					host += "-" + r[1].String()
				}
				hosts = append(hosts, host)
			}
		case len(destMACs)+len(destNetworks) == 0:
			return unverified
		default:
			hosts = []string{zoneHost}
		}
		if len(ips) > 0 && len(sourcePorts) > 0 {
			for _, host := range hosts {
				for _, socket := range sockets {
					pub.Targets = append(pub.Targets, host+socket)
				}
			}
			pub.Targets = sortedUnique(pub.Targets)
			b.Targets = append(b.Targets, pub.Targets...)
		}
		if len(pub.Targets) > 0 && len(ips) == 1 && ips[0] == all && len(macs)+len(networks) == 0 {
			b.ExposureScope = "wan"
		}
		b.GatewayPublications = append(b.GatewayPublications, pub)
	}
	return b
}

// gatewayIPRanges returns the sorted disjoint ranges one family allows, complementing a negated
// selector. An empty list allows every address, and an unparsable selector reports false.
func gatewayIPRanges(selectors []string, negate bool, all [2]netip.Addr) ([][2]netip.Addr, bool) {
	if len(selectors) == 0 {
		return [][2]netip.Addr{all}, true
	}
	var ranges [][2]netip.Addr
	for _, s := range selectors {
		r, ok := risk.IPSelectorBounds(s)
		if !ok {
			return nil, false
		}
		if r[0].Is4() == all[0].Is4() {
			ranges = append(ranges, r)
		}
	}
	slices.SortFunc(ranges, func(a, b [2]netip.Addr) int { return a[0].Compare(b[0]) })
	merged := ranges[:0]
	for _, r := range ranges {
		if n := len(merged); n > 0 && (!merged[n-1][1].Less(r[0]) || merged[n-1][1].Next() == r[0]) {
			if merged[n-1][1].Less(r[1]) {
				merged[n-1][1] = r[1]
			}
		} else {
			merged = append(merged, r)
		}
	}
	if !negate {
		return merged, true
	}
	var allowed [][2]netip.Addr
	next := all[0]
	for _, r := range merged {
		if next.Less(r[0]) {
			allowed = append(allowed, [2]netip.Addr{next, r[0].Prev()})
		}
		next = r[1].Next()
	}
	if next.IsValid() {
		allowed = append(allowed, [2]netip.Addr{next, all[1]})
	}
	return allowed, true
}

// coversNames reports whether an old sorted MAC or network selector allows every identity the
// current one allows. An empty old list allows all, and old exclusions must stay excluded.
func coversNames(old, now []string, oldNeg, nowNeg bool) bool {
	if len(old) == 0 {
		return true
	}
	if len(now) == 0 || !oldNeg && nowNeg {
		return false
	}
	if oldNeg && nowNeg {
		old, now = now, old
	}
	for _, name := range now {
		_, present := slices.BinarySearch(old, name)
		if present != (!oldNeg || nowNeg) {
			return false
		}
	}
	return true
}

// coversRanges reports whether each range in now lies inside one range in old, where both
// lists are sorted and disjoint.
func coversRanges[T any](old, now []T, before, contains func(T, T) bool) bool {
	i := 0
	for _, r := range now {
		for i < len(old) && before(old[i], r) {
			i++
		}
		if i == len(old) || !contains(old[i], r) {
			return false
		}
	}
	return true
}

// containsIPRange reports whether address range b lies inside range a.
func containsIPRange(a, b [2]netip.Addr) bool { return !b[0].Less(a[0]) && !a[1].Less(b[1]) }
