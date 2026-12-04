// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package checks

import (
	"slices"
	"sort"
	"strings"

	"github.com/karalabe/uniblue/internal/unifi"
)

// PlanGlobalPorts combines configured baseline ports with ports from active TCP
// checks that do not require client identity, mDNS, UPnP, or WS-Discovery and
// are not marked discovery_only.
func PlanGlobalPorts(basePorts []int, list []*Check) []int {
	seen := make(map[int]struct{}, len(basePorts))
	merged := make([]int, 0, len(basePorts))
	add := func(p int) {
		if p < 1 || p > 65535 {
			return
		}
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			merged = append(merged, p)
		}
	}
	for _, p := range basePorts {
		add(p)
	}

	for _, chk := range list {
		if !isGlobalBaselineCheck(chk) {
			continue
		}
		for _, p := range chk.Preconditions.PortsAny {
			add(p)
		}
		for _, p := range chk.Preconditions.PortsAll {
			add(p)
		}
	}
	sort.Ints(merged)
	return merged
}

// PlanHostPorts combines baseHints with ports from active TCP checks whose
// MAC prefix, hostname, and OUI vendor selectors match the client.
func PlanHostPorts(clients []unifi.Client, list []*Check, baseHints map[string][]int) map[string][]int {
	out := make(map[string][]int, len(baseHints))
	sets := make(map[string]map[int]struct{}, len(baseHints))
	add := func(ip string, p int) {
		if ip == "" || p < 1 || p > 65535 {
			return
		}
		if sets[ip] == nil {
			sets[ip] = make(map[int]struct{})
		}
		sets[ip][p] = struct{}{}
	}
	for ip, ports := range baseHints {
		for _, p := range ports {
			add(ip, p)
		}
	}

	for _, chk := range list {
		if chk == nil || chk.Preconditions.DiscoveryOnly || !chk.Preconditions.hasClientIdentity() || isNonTCPProbe(chk.Probe.Type) {
			continue
		}
		for _, cl := range clients {
			targetIP := cl.PrimaryIP()
			if targetIP == "" {
				continue
			}
			if !matchesClientIdentity(chk, cl) {
				continue
			}
			for _, p := range chk.Preconditions.PortsAny {
				add(targetIP, p)
			}
			for _, p := range chk.Preconditions.PortsAll {
				add(targetIP, p)
			}
		}
	}

	for ip, s := range sets {
		ports := make([]int, 0, len(s))
		for p := range s {
			ports = append(ports, p)
		}
		sort.Ints(ports)
		out[ip] = ports
	}
	return out
}

// isGlobalBaselineCheck reports whether chk is an ungated active TCP check
// eligible to contribute its precondition ports to the global baseline sweep.
func isGlobalBaselineCheck(chk *Check) bool {
	if chk == nil || chk.Preconditions.DiscoveryOnly {
		return false
	}
	if isNonTCPProbe(chk.Probe.Type) {
		return false
	}
	p := chk.Preconditions
	if len(p.MDNSTypeAny) > 0 || p.UPnPDeviceRegex != "" || p.UPnPServiceRegex != "" || p.WSTypeRegex != "" {
		return false
	}
	return !p.hasClientIdentity()
}

// hasClientIdentity reports whether a check selects clients by MAC, name, or vendor.
func (p *Preconditions) hasClientIdentity() bool {
	return len(p.MACPrefix) > 0 || p.HostnameRegex != "" || len(p.OUIContains) > 0
}

// isNonTCPProbe reports whether probeType is passive ("observe") or UDP-only so
// its ports are excluded from TCP sweeping and allowed to match UDP observations.
func isNonTCPProbe(probeType string) bool {
	switch strings.ToLower(probeType) {
	case "observe", "snmp", "coap", "natpmp", "ipmi",
		"lifx", "nbns", "pcp", "dns-recursion", "ntp", "stun":
		return true
	default:
		return false
	}
}

// matchesClientIdentity requires a configured OUI selector to match the vendor.
// A MAC prefix or a hostname match satisfies the separate MAC and name gate.
func matchesClientIdentity(chk *Check, cl unifi.Client) bool {
	if len(chk.Preconditions.OUIContains) > 0 {
		vendor := strings.ToLower(cl.OUI)
		if !slices.ContainsFunc(chk.Preconditions.OUIContains, func(s string) bool {
			return strings.Contains(vendor, strings.ToLower(s))
		}) {
			return false
		}
	}
	if len(chk.Preconditions.MACPrefix) == 0 && chk.Preconditions.HostnameRegex == "" {
		return true
	}
	if len(chk.Preconditions.MACPrefix) > 0 && cl.MAC != "" {
		macLower := strings.ToLower(cl.MAC)
		for _, pfx := range chk.Preconditions.MACPrefix {
			if strings.HasPrefix(macLower, strings.ToLower(strings.TrimSpace(pfx))) {
				return true
			}
		}
	}
	return chk.compiled.hostname != nil && (chk.compiled.hostname.MatchString(cl.Hostname) || chk.compiled.hostname.MatchString(cl.Name))
}
