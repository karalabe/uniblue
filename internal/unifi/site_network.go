// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package unifi

import (
	"cmp"
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// globalNetworkConfig carries the independent v2 network settings so a fresh
// selection can take precedence even when rest/setting must be restored.
type globalNetworkConfig struct {
	// MDNS selects the networks participating in mDNS reflection.
	MDNS string `json:"mdns_enabled_for"`
	// MDNSIDs scopes selective reflection.
	MDNSIDs []string `json:"mdns_enabled_for_network_ids"`
	// IGMP selects the networks participating in IGMP snooping.
	IGMP string `json:"igmp_snooping_for"`
	// IGMPIDs scopes selective snooping.
	IGMPIDs []string `json:"igmp_snooping_for_network_ids"`
	// Posture is the controller's default security posture for networks.
	Posture string `json:"default_security_posture"`
}

// startSiteConfig schedules optional requests after the core inventory. The
// returned join applies results only once the network aliases are available.
func (c *Controller) startSiteConfig(ctx context.Context, prefix, site string) func(*Snapshot, aliases) {
	type sysinfo struct {
		// Version identifies the running Network application.
		Version string `json:"version"`
	}
	site = url.PathEscape(site)
	info := asyncFeed(func() ([]sysinfo, error) {
		return getLegacyRows[sysinfo](ctx, c, prefix+"/api/s/"+site+"/stat/sysinfo")
	})
	var global globalNetworkConfig
	done := make(chan error, 1)
	go func() {
		done <- c.getJSON(ctx, prefix+"/v2/api/site/"+site+"/global/config/network", &global)
	}()
	return func(s *Snapshot, ids aliases) {
		r := <-info
		if r.err == nil && len(r.items) > 0 {
			s.Visibility.ControllerVersion = strings.TrimSpace(r.items[0].Version)
		}
		s.Visibility.MissingFeeds = appendFeedError(s.Visibility.MissingFeeds, "sysinfo", optionalSiteError(r.err))
		if err := optionalSiteError(<-done); err != nil {
			s.globalNetworkUnavailable = true
			s.Visibility.SiteSettingsIncomplete = true
			s.Visibility.MissingFeeds = appendFeedError(s.Visibility.MissingFeeds, "global-network", err)
		} else if networkScope(global.MDNS) != "" || networkScope(global.IGMP) != "" || global.Posture != "" {
			s.globalNetwork = &global
		}
		s.Visibility.networkIDs = ids
		SyncSiteNetworkSettings(s)
	}
}

// optionalSiteError ignores only direct denials from the optional endpoint.
// A failed relogin wraps both the login failure and the original feed error.
func optionalSiteError(err error) error {
	switch e := err.(type) {
	case *httpStatusError:
		if isLoginRequired(e.apiMsg) {
			return err
		}
		switch e.status {
		case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented, http.StatusUnauthorized, http.StatusForbidden:
			return nil
		}
	case *apiEnvelopeError:
		if isPermissionDeniedMsg(e.msg) {
			return nil
		}
	}
	return err
}

// networkScope leaves per-network evidence intact when a new scope is unrecognized.
func networkScope(raw string) string {
	switch mode := strings.ToLower(strings.TrimSpace(raw)); mode {
	case "all", "some", "none":
		return mode
	}
	return ""
}

// settingsNetworkID keeps deleted network IDs stable across polls. A missing
// alias during an enrichment outage can resolve differently after recovery.
func (a aliases) settingsNetworkID(raw string, vis *SiteVisibility) string {
	id := strings.TrimSpace(raw)
	resolved, known := a[id]
	if id != "" && resolved == "" && vis != nil && vis.NetworkEnrichmentOutage {
		vis.SiteSettingsIncomplete = true
	}
	if known {
		return resolved
	}
	return id
}

// SyncSiteNetworkSettings resolves controller references and applies the site's
// multicast selections to LANs. A missing scope preserves per-network evidence.
func SyncSiteNetworkSettings(s *Snapshot) {
	if s.SecuritySettings == nil && s.globalNetwork == nil {
		return
	}
	if s.SecuritySettings == nil {
		s.SecuritySettings = &SiteSecuritySettings{GlobalNetworkOnly: true}
	}
	settings := s.SecuritySettings
	var networkIDs aliases
	if s.Visibility != nil {
		networkIDs = s.Visibility.networkIDs
	}
	if g := s.globalNetwork; g != nil {
		if mode := networkScope(g.MDNS); mode != "" {
			settings.MDNSEnabledFor, settings.MDNSNetworkIDs = mode, g.MDNSIDs
		}
		if mode := networkScope(g.IGMP); mode != "" {
			settings.IGMPSnoopingFor, settings.IGMPSnoopingNetworkIDs = mode, g.IGMPIDs
		}
		if g.Posture != "" {
			settings.DefaultSecurityPosture = g.Posture
		}
	}
	resolve := func(raw []string) []string {
		var ids []string
		for _, id := range raw {
			ids = append(ids, networkIDs.settingsNetworkID(id, s.Visibility))
		}
		return sortedNonempty(ids)
	}
	settings.IPSEnabledNetworkIDs = resolve(settings.IPSEnabledNetworkIDs)
	settings.HoneypotNetworkIDs = resolve(settings.HoneypotNetworkIDs)
	// A restored snapshot can share its slices with the previous poll. Resolve
	// into a fresh list before sorting and merging equivalent network aliases.
	var allowlist []IPSAllowlistEntry
	for _, entry := range settings.IPSAllowlist {
		if entry.Mode == "network" {
			entry.Value = networkIDs.settingsNetworkID(entry.Value, s.Visibility)
			if entry.Value == "" {
				continue
			}
		}
		allowlist = append(allowlist, entry)
	}
	slices.SortFunc(allowlist, func(a, b IPSAllowlistEntry) int {
		return cmp.Or(cmp.Compare(a.Mode, b.Mode), cmp.Compare(a.Value, b.Value), cmp.Compare(a.Direction, b.Direction))
	})
	settings.IPSAllowlist = slices.Compact(allowlist)
	settings.MDNSNetworkIDs = resolve(settings.MDNSNetworkIDs)
	settings.IGMPSnoopingNetworkIDs = resolve(settings.IGMPSnoopingNetworkIDs)
	for i := range s.Networks {
		n := &s.Networks[i]
		if !n.IsLAN() {
			continue
		}
		if mode := settings.MDNSEnabledFor; mode != "" {
			n.MDNSReflectorEnabled = new(mode == "all" || mode == "some" && slices.Contains(settings.MDNSNetworkIDs, n.ID))
			if s.Visibility != nil {
				s.Visibility.MDNSReflectorKnown = true
			}
		}
		if mode := settings.IGMPSnoopingFor; mode != "" {
			n.IGMPSnooping = new(mode == "all" || mode == "some" && slices.Contains(settings.IGMPSnoopingNetworkIDs, n.ID))
		}
	}
}

// HoneypotSettingsAvailable reports whether this poll established the probe exclusions.
// Cached settings can describe the site but cannot authorize active probes.
func (s *Snapshot) HoneypotSettingsAvailable() bool {
	return s != nil && s.Visibility != nil && s.Visibility.SettingsAvailable &&
		s.SecuritySettings != nil && s.SecuritySettings.HoneypotExclusionsKnown
}

// ActiveHoneypotIPs returns the canonical addresses that active probes must skip.
func (s *Snapshot) ActiveHoneypotIPs() []string {
	if s == nil || s.SecuritySettings == nil || !s.SecuritySettings.HoneypotEnabled {
		return nil
	}
	var ips []string
	for _, raw := range s.SecuritySettings.HoneypotIPs {
		if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
			ips = append(ips, addr.Unmap().String())
		}
	}
	return sortedNonempty(ips)
}

// ReflectorIPs reports gateway addresses that can originate reflected mDNS on
// participating LANs. Older controllers may omit the per-network setting.
func (s *Snapshot) ReflectorIPs() []string {
	if s == nil {
		return nil
	}
	var ips []string
	eligible := false
	disabled := make(map[netip.Addr]bool)
	for _, n := range s.Networks {
		if !n.IsLAN() || n.Disabled {
			continue
		}
		on := n.MDNSReflectorEnabled == nil || *n.MDNSReflectorEnabled
		eligible = eligible || on
		if p, err := netip.ParsePrefix(strings.TrimSpace(n.Subnet)); err == nil && p.Addr() != p.Masked().Addr() {
			if on {
				ips = append(ips, p.Addr().Unmap().String())
			} else {
				disabled[p.Addr().Unmap()] = true
			}
		}
	}
	if eligible {
		for _, d := range s.Devices {
			if d.IsGateway() && !d.IsUnadopted() {
				if ip, err := netip.ParseAddr(strings.TrimSpace(d.IP)); err == nil && !disabled[ip.Unmap()] {
					ips = append(ips, ip.Unmap().String())
				}
			}
		}
	}
	return sortedNonempty(ips)
}
