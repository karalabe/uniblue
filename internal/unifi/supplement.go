// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package unifi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// SiteSupplement captures optional owner-provided telemetry that the UniFi
// controller API does not expose directly (switch ACL tables, active dynamic
// NAT mappings, reverse proxy routes, outbound tunnels, and backup status).
type SiteSupplement struct {
	// SwitchACLs supplies L2/L3 switch ACL rules exported outside the controller API.
	SwitchACLs []SwitchACL `json:"switch_acls,omitempty" yaml:"switch_acls,omitempty"`

	// SwitchACLCoverage declares the coverage of the supplemental rows. It applies only
	// when the live table is incomplete, and a complete claim still requires every
	// merged row to be supported.
	SwitchACLCoverage *SwitchACLCoverage `json:"switch_acl_coverage,omitempty" yaml:"switch_acl_coverage,omitempty"`

	// DynamicMappings supplies active UPnP, NAT-PMP, or PCP port-mapping leases.
	DynamicMappings []DynamicPortMapping `json:"dynamic_mappings,omitempty" yaml:"dynamic_mappings,omitempty"`

	// PublishedTunnels lists owner-declared outbound publishing tunnels (e.g., Cloudflare Tunnel, Tailscale Funnel).
	PublishedTunnels []PublishedTunnel `json:"published_tunnels,omitempty" yaml:"published_tunnels,omitempty"`

	// ProxyRoutes lists owner-declared reverse proxy virtual hosts and origin backends.
	ProxyRoutes []ProxyRoute `json:"proxy_routes,omitempty" yaml:"proxy_routes,omitempty"`

	// BackupStatus records console backup freshness and last verified restore test.
	BackupStatus *BackupStatus `json:"backup_status,omitempty" yaml:"backup_status,omitempty"`
}

// ApplySiteSupplement merges an optional YAML or JSON file into snap and records
// read or parse errors in MissingFeeds. Supplemental ACLs fill only an incomplete
// custom table. A matching export can fill unreadable selectors and an unsupported
// live action. Its action must be supported and its readable selectors must agree
// with the controller. Unmatched live rows stay as read. An extra exported rule
// or an unreadable live row leaves coverage partial.
func ApplySiteSupplement(snap *Snapshot, path string) error {
	if snap == nil || strings.TrimSpace(path) == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		recordMissingFeed(snap, fmt.Sprintf("site-supplement (%s: %v)", path, err))
		return fmt.Errorf("read site supplement %q: %w", path, err)
	}
	var sup SiteSupplement
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		if err := json.Unmarshal(trimmed, &sup); err != nil {
			recordMissingFeed(snap, fmt.Sprintf("site-supplement (%s: parse error)", path))
			return fmt.Errorf("parse site supplement %q: %w", path, err)
		}
	} else if err := yaml.Unmarshal(raw, &sup); err != nil {
		recordMissingFeed(snap, fmt.Sprintf("site-supplement (%s: parse error)", path))
		return fmt.Errorf("parse site supplement %q: %w", path, err)
	}
	cov := snap.SwitchACLCoverage
	liveComplete := cov != nil && (strings.EqualFold(cov.Status, "complete") || cov.CustomTableComplete) &&
		(snap.Visibility == nil || !snap.Visibility.SwitchACLsSupplemented)
	if !liveComplete && (sup.SwitchACLs != nil || sup.SwitchACLCoverage != nil) {
		if cov != nil && strings.EqualFold(cov.Status, "partial") && (snap.Visibility == nil || !snap.Visibility.SwitchACLsSupplemented) {
			snap.partialLiveACLs = slices.DeleteFunc(slices.Clone(snap.SwitchACLs), IsGlobalSwitchACL)
		}
		snap.SwitchACLCoverage = sup.SwitchACLCoverage
		if sup.SwitchACLs != nil {
			snap.SwitchACLs = slices.DeleteFunc(sup.SwitchACLs, IsGlobalSwitchACL)
		} else if snap.partialLiveACLs != nil {
			snap.SwitchACLs = slices.Clone(snap.partialLiveACLs)
		}
		if sup.SwitchACLs != nil && len(snap.partialLiveACLs) > 0 {
			byID := make(map[string]int, len(snap.SwitchACLs))
			for i, row := range snap.SwitchACLs {
				byID[row.ID] = i
			}
			for _, row := range snap.partialLiveACLs {
				if i, ok := byID[row.ID]; ok && row.ID != "" {
					snap.SwitchACLs[i] = supplementACL(row, snap.SwitchACLs[i])
					delete(byID, row.ID)
				} else {
					snap.SwitchACLs = append(snap.SwitchACLs, row)
				}
			}
			if len(byID) != 0 {
				// Discard exported rules the controller no longer lists and leave coverage partial
				snap.SwitchACLs = slices.DeleteFunc(snap.SwitchACLs, func(row SwitchACL) bool {
					_, extra := byID[row.ID]
					return extra && row.ID != ""
				})
				snap.SwitchACLCoverage = &SwitchACLCoverage{Status: "partial", Reason: "site supplement lists a switch ACL the controller does not report"}
			}
		}
		if snap.SwitchACLCoverage == nil || strings.EqualFold(snap.SwitchACLCoverage.Status, "complete") || snap.SwitchACLCoverage.CustomTableComplete {
			snap.SwitchACLCoverage = aclCoverage(snap.SwitchACLs, nil)
		}
		if snap.Visibility == nil {
			snap.Visibility = new(SiteVisibility)
		}
		snap.Visibility.SwitchACLsSupplemented = true
		snap.Visibility.SwitchACLsAvailable = strings.EqualFold(snap.SwitchACLCoverage.Status, "complete")
		if snap.Visibility.SwitchACLsAvailable {
			snap.Visibility.MissingFeeds = slices.DeleteFunc(snap.Visibility.MissingFeeds, func(f string) bool {
				name, _, _ := strings.Cut(f, " (")
				return strings.EqualFold(name, "switch-acls")
			})
		}
		SyncGlobalSwitchACLs(snap)
	}
	if len(sup.DynamicMappings) > 0 {
		snap.DynamicMappings = append([]DynamicPortMapping(nil), sup.DynamicMappings...)
	}
	if len(sup.PublishedTunnels) > 0 {
		snap.PublishedTunnels = append([]PublishedTunnel(nil), sup.PublishedTunnels...)
	}
	if len(sup.ProxyRoutes) > 0 {
		snap.ProxyRoutes = append([]ProxyRoute(nil), sup.ProxyRoutes...)
	}
	if sup.BackupStatus != nil {
		cp := *sup.BackupStatus
		snap.BackupStatus = &cp
	}
	return nil
}

// supplementACL fills unreadable fields only when the export agrees with the live rule.
func supplementACL(live, export SwitchACL) SwitchACL {
	if live.unmergeable || live.Source.UnsupportedSelector == "" && live.Destination.UnsupportedSelector == "" {
		return live
	}
	action := strings.ToUpper(export.Action)
	if !supportedPolicyAction(action) || supportedPolicyAction(strings.ToUpper(live.Action)) && !strings.EqualFold(action, live.Action) ||
		export.RuleType != "" && !strings.EqualFold(export.RuleType, live.RuleType) ||
		export.IPVersion != "" && !strings.EqualFold(export.IPVersion, live.IPVersion) {
		return live
	}
	merged := live
	merged.Action = action
	a, b := live.SortedSelectors(), export.SortedSelectors()
	var ok bool
	if merged.Source, ok = supplementEndpoint(a.Source, b.Source, live.gaps.source, live.RuleType); !ok {
		return live
	}
	if merged.Destination, ok = supplementEndpoint(a.Destination, b.Destination, live.gaps.destination, live.RuleType); !ok {
		return live
	}
	if live.gaps.protocol {
		merged.Protocol = export.Protocol
	}
	scopeAgrees := func(known, supplied []string, partial bool) bool {
		if !partial {
			return slices.Equal(known, supplied)
		}
		// A partially resolved scope still restricts the rule to specific enforcers or networks
		return len(supplied) > 0 && coversMembers(known, inSortedList(supplied), nil)
	}
	if NormalizeProtocol(merged.Protocol) != NormalizeProtocol(b.Protocol) || !scopeAgrees(a.DeviceMACs, b.DeviceMACs, live.gaps.devices) ||
		!scopeAgrees(a.NetworkIDs, b.NetworkIDs, live.gaps.networks) {
		return live
	}
	if live.gaps.devices {
		merged.DeviceMACs = b.DeviceMACs
	}
	if live.gaps.networks {
		merged.NetworkIDs = b.NetworkIDs
	}
	return merged
}

// supplementEndpoint compares sorted filters and fills gaps without erasing a known restriction.
func supplementEndpoint(ep, export PolicyEndpoint, gaps aclEndpointGaps, class string) (PolicyEndpoint, bool) {
	if gaps.absent {
		return export, export.UnsupportedSelector == ""
	}
	if reflect.DeepEqual(export, PolicyEndpoint{}) && ep.AnyTarget && ep.AnyPort {
		export.AnyTarget, export.AnyPort = true, true
	}
	if gaps.target {
		if export.AnyTarget || len(export.IPs)+len(export.NetworkIDs)+len(export.MACs) == 0 || ep.NegateTarget && !ep.AnyPort ||
			!coversMembers(ep.NetworkIDs, inSortedList(export.NetworkIDs), nil) ||
			!coversMembers(ep.IPs, inSortedList(export.IPs), func(ip string) bool { return validACLIPSelector(ip, class) }) ||
			!coversMembers(ep.MACs, inSortedList(export.MACs), func(mac string) bool { return canonicalMAC(mac) != "" }) {
			return ep, false
		}
		ep.AnyTarget, ep.IPs, ep.MACs, ep.NetworkIDs = export.AnyTarget, export.IPs, export.MACs, export.NetworkIDs
	}
	if gaps.ports {
		if export.AnyPort || len(export.Ports)+len(export.PortRanges) == 0 ||
			!coversMembers(ep.Ports, export.MatchesPort, func(p int) bool { return p > 0 && p <= 65535 }) ||
			!coversMembers(ep.PortRanges, func(r PortRange) bool { return slices.Contains(export.PortRanges, r) }, nil) {
			return ep, false
		}
		ep.AnyPort, ep.Ports, ep.PortRanges = export.AnyPort, export.Ports, export.PortRanges
	}
	ep.UnsupportedSelector = ""
	return ep, reflect.DeepEqual(ep, export)
}

// coversMembers checks that the export covers each readable member of a live selector.
func coversMembers[T any](live []T, contains, valid func(T) bool) bool {
	for _, v := range live {
		if (valid == nil || valid(v)) && !contains(v) {
			return false
		}
	}
	return true
}

// inSortedList tests membership in a canonical ACL selector list.
func inSortedList(v []string) func(string) bool {
	return func(member string) bool {
		_, found := slices.BinarySearch(v, member)
		return found
	}
}

// RecordMissingFeed appends a human-readable unavailable telemetry note to
// snap.Visibility.MissingFeeds (deduplicated).
func RecordMissingFeed(snap *Snapshot, feed string) {
	recordMissingFeed(snap, feed)
}

func recordMissingFeed(snap *Snapshot, feed string) {
	if snap == nil || strings.TrimSpace(feed) == "" {
		return
	}
	if snap.Visibility == nil {
		snap.Visibility = &SiteVisibility{}
	}
	for _, existing := range snap.Visibility.MissingFeeds {
		if existing == feed {
			return
		}
	}
	snap.Visibility.MissingFeeds = append(snap.Visibility.MissingFeeds, feed)
}
