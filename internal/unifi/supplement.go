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

// ApplySiteSupplement reads an optional owner-provided YAML/JSON supplement
// file and merges its telemetry into snap. Missing or unreadable files return
// an error AND record the failure in snap.Visibility.MissingFeeds so operators
// never receive silent empty results. Supplemental switch ACLs fill only an
// incomplete live table. Supported live rows win over exported rows with the
// same ID, and live rows missing from the export stay.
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
			snap.SwitchACLs = slices.Clone(sup.SwitchACLs)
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
					exported := snap.SwitchACLs[i]
					compatible := !row.unreadableHeader && (exported.RuleType == "" || strings.EqualFold(exported.RuleType, row.RuleType)) &&
						(exported.IPVersion == "" || strings.EqualFold(exported.IPVersion, row.IPVersion))
					if compatible && (row.Source.UnsupportedSelector != "" || row.Destination.UnsupportedSelector != "") {
						row.Source, row.Destination = exported.Source, exported.Destination
						row.Protocol, row.Action = exported.Protocol, exported.Action
						row.DeviceMACs, row.NetworkIDs = exported.DeviceMACs, exported.NetworkIDs
					}
					snap.SwitchACLs[i] = row
					delete(byID, row.ID)
				} else {
					snap.SwitchACLs = append(snap.SwitchACLs, row)
				}
			}
			if len(byID) != 0 {
				// A partial controller table still lists the rules installed on the switch
				snap.SwitchACLs = slices.DeleteFunc(snap.SwitchACLs, func(row SwitchACL) bool {
					_, extra := byID[row.ID]
					return extra && row.ID != ""
				})
				snap.SwitchACLCoverage = &SwitchACLCoverage{Status: "partial", Reason: "Supplement contains an ACL not in the live table"}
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
