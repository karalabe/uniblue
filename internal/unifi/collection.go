// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package unifi

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/karalabe/uniblue/internal/config"
)

// feed keeps successful empty collections distinct from unavailable data.
type feed[T any] struct {
	items []T
	err   error
}

// asyncFeed starts independent requests without blocking a sender on early snapshot failure.
func asyncFeed[T any](fetch func() ([]T, error)) <-chan feed[T] {
	ch := make(chan feed[T], 1)
	go func() { items, err := fetch(); ch <- feed[T]{items, err} }()
	return ch
}

// readControllerBody reads one sentinel byte to distinguish oversized JSON from malformed JSON.
func readControllerBody(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxControllerBodyBytes+1))
	if len(b) > maxControllerBodyBytes {
		return nil, errors.New("controller response exceeds size limit")
	}
	return b, err
}

// getJSONArray requires a bare JSON array, including for a successfully empty table.
func getJSONArray[T any](ctx context.Context, c *Controller, path string) ([]T, error) {
	var rows []T
	if err := c.getJSON(ctx, path, &rows); err != nil {
		return nil, err
	}
	if rows == nil {
		return nil, fmt.Errorf("%s: expected an array", path)
	}
	return rows, nil
}

// getLegacyRows checks the data envelope even for optional inventory.
func getLegacyRows[T any](ctx context.Context, c *Controller, path string) ([]T, error) {
	var env apiEnvelope[T]
	err := c.getJSON(ctx, path, &env)
	return env.Data, err
}

// UnmarshalJSON requires a non-nil legacy data array so missing or malformed
// envelopes fail cleanly; meta.rc errors are checked by the HTTP transport.
func (env *apiEnvelope[T]) UnmarshalJSON(raw []byte) error {
	type plain apiEnvelope[T]
	var value plain
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	if value.Data == nil {
		return errors.New("expected controller data array")
	}
	*env = apiEnvelope[T](value)
	return nil
}

// finishSessionLogin resolves the site's internal routing reference via
// /api/self/sites using a single GET (avoiding recursive loginMu acquisition),
// tolerates permission/404 denials on restricted accounts, and commits the
// active session state and authEpoch under authMu.
func (c *Controller) finishSessionLogin(ctx context.Context, prefix, kind string) error {
	_, wanted := c.sessionPrefixAndSite()
	var env apiEnvelope[struct {
		ID          string `json:"_id"`
		ExternalID  string `json:"external_id"`
		Name        string `json:"name"`
		Description string `json:"desc"`
	}]
	ref := wanted
	err := c.queryJSONOnce(ctx, http.MethodGet, prefix+"/api/self/sites", nil, &env, nil)
	if err == nil && len(env.Data) > 0 {
		var sites []integrationSite
		for _, r := range env.Data {
			id := firstNonEmpty(r.ExternalID, r.ID)
			if wanted != "" && wanted == r.ID {
				wanted = id
			}
			sites = append(sites, integrationSite{ID: id, Name: r.Description, InternalReference: r.Name})
		}
		s, err := resolveIntegrationSite(sites, wanted)
		if err != nil {
			return err
		}
		ref = s.InternalReference
		if ref == "" {
			return errors.New("site listing omitted routing reference")
		}
	} else if err != nil {
		var status *httpStatusError
		var envelope *apiEnvelopeError
		denied := errors.As(err, &status) && !isLoginRequired(status.apiMsg) &&
			(status.status == http.StatusForbidden || status.status == http.StatusUnauthorized && isPermissionDeniedMsg(status.apiMsg) || status.status == http.StatusNotFound || status.status == http.StatusMethodNotAllowed)
		if !denied && !(errors.As(err, &envelope) && isPermissionDeniedMsg(envelope.msg)) {
			return fmt.Errorf("resolve session site: %w", err)
		}
	}
	// Restricted accounts and older controllers may only expose site-scoped reads.
	c.authMu.Lock()
	c.apiPrefix, c.controllerType, c.site = prefix, kind, ref
	c.authEpoch = c.csrfEpoch
	c.authMu.Unlock()
	return nil
}

// fetchLogPages retains earlier pages on failure and bounds work for busy controllers.
func fetchLogPages[T any](ctx context.Context, c *Controller, path string, from, to int64) ([]T, error) {
	const pageSize = 50
	const maxPages = 10
	var items []T
	for n := 0; n < maxPages; n++ {
		req := map[string]any{"timestampFrom": from, "timestampTo": to, "pageNumber": n, "pageSize": pageSize}
		var page struct {
			Data   []T  `json:"data"`
			Number *int `json:"page_number"`
			Pages  *int `json:"total_page_count"`
		}
		if err := c.postJSON(ctx, path, req, &page); err != nil {
			return items, err
		}
		if page.Data == nil || (page.Number != nil && *page.Number != n) {
			return items, fmt.Errorf("%s: invalid log page", path)
		}
		items = append(items, page.Data...)
		if page.Pages != nil {
			if *page.Pages < 0 || *page.Pages == 0 && len(page.Data) > 0 {
				return items, fmt.Errorf("%s: invalid log page count", path)
			}
			if n+1 >= *page.Pages {
				return items, nil
			}
		} else if len(page.Data) < pageSize {
			return items, nil
		}
		if len(page.Data) == 0 {
			return items, fmt.Errorf("%s: empty intermediate log page", path)
		}
	}
	return items, nil
}

// signalDBM supports both modern signed signal and older signed RSSI readings.
func signalDBM(signal, rssi int) int {
	for _, v := range []int{signal, rssi} {
		if v >= -127 && v < 0 {
			return v
		}
	}
	return 0
}

// networkAliases maps legacy network _id and external_id references to
// canonical network IDs within the current site, falling back to unambiguous
// name/VLAN matches only when external_id is absent and the hints agree.
func networkAliases(networks []Network, legacy []rawNetwork) aliases {
	a, names, vlans := make(aliases), make(aliases), make(aliases)
	tags := make(map[string]string, len(networks))
	for _, n := range networks {
		a.add(n.ID, n.ID)
		names.add(n.ID, strings.ToLower(n.Name))
		vlans.add(n.ID, n.VLAN)
		tags[n.ID] = n.VLAN
	}
	for _, r := range legacy {
		id := firstNonEmpty(a[r.ExternalID], a[r.ID])
		if id == "" && r.ExternalID == "" {
			// Older Network versions omit external_id. Only join compatible,
			// unique inventory fields; conflicting evidence cannot identify a VLAN.
			name, byName := names[strings.ToLower(r.Name)]
			vlan, byVLAN := vlans[string(r.VLAN)]
			switch {
			case byName && byVLAN && name == vlan:
				id = name
			case byName && !byVLAN && (r.VLAN == "" || tags[name] == "" || string(r.VLAN) == tags[name]):
				id = name
			case byVLAN && !byName:
				id = vlan
			}
		}
		a.add(id, r.ID, r.ExternalID)
	}
	return a
}

// deviceAliases resolves controller device references to physical MAC addresses.
func deviceAliases(devices []integrationDevice, legacy []rawDevice) aliases {
	a := make(aliases)
	for _, d := range devices {
		m := canonicalMAC(d.MACAddress)
		a.add(m, m, d.ID)
	}
	for _, d := range legacy {
		m := canonicalMAC(d.MAC)
		a.add(m, m, d.ID, d.ExternalID, d.DeviceID)
	}
	return a
}

// applyGlobalSwitchACLs resolves the settings even when custom ACL collection
// failed. A built-in block can only settle a path after all earlier rules are known.
func applyGlobalSwitchACLs(snap *Snapshot, gs *rawGlobalSwitch, netIDs, devMACByID aliases) {
	if gs != nil {
		if snap.SecuritySettings == nil {
			snap.SecuritySettings = new(SiteSecuritySettings)
		}
		gs.resolve(snap, netIDs, devMACByID)
		for _, n := range snap.Networks {
			if n.ID != "" && n.ID == snap.SecuritySettings.Dot1XFallbackNetworkID {
				snap.SecuritySettings.Dot1XFallbackNetworkName = n.Name
				break
			}
		}
	}
	SyncGlobalSwitchACLs(snap)
}

// resolve joins controller references to site inventory before settings are
// persisted, so later refreshes can rebuild ACLs from a normalized snapshot.
func (gs *rawGlobalSwitch) resolve(snap *Snapshot, netIDs, devMACByID aliases) {
	settings := snap.SecuritySettings
	networkID := func(raw string) string {
		return netIDs.settingsNetworkID(raw, snap.Visibility)
	}
	resolve := func(ids []string, lookup func(string) string) []string {
		seen := make(map[string]bool)
		for _, raw := range ids {
			if id := lookup(raw); id != "" {
				seen[id] = true
			}
		}
		return slices.Sorted(maps.Keys(seen))
	}
	settings.Dot1XEnabled = gs.Dot1XEnabled
	settings.Dot1XFallbackNetworkID = networkID(gs.Dot1XFallbackNetworkID)
	settings.Dot1XFallbackNetworkName = ""
	settings.DHCPSnooping = gs.DHCPSnooping
	settings.STPVersion = strings.ToLower(strings.TrimSpace(gs.STPVersion))
	settings.DeviceIsolationNetworkIDs = resolve(gs.DeviceIsolation, networkID)
	settings.SwitchACLExclusions = resolve(gs.SwitchExclusions, func(raw string) string {
		id := strings.TrimSpace(raw)
		resolved, known := devMACByID[id]
		mac := canonicalMAC(firstNonEmpty(resolved, id))
		if id != "" && (known && resolved == "" || mac == "" && snap.Visibility.MissingFeed("switch-ports")) {
			if len(gs.DeviceIsolation)+len(gs.L3Isolation) > 0 {
				settings.SwitchIsolationUnavailable = "the switch inventory does not identify every excluded switch"
			}
			if snap.Visibility != nil {
				snap.Visibility.SiteSettingsIncomplete = true
			}
			return ""
		}
		return mac
	})
	// Multiple rows for one source describe a single directed block with a
	// union of destinations, regardless of controller response order.
	bySource := make(map[string][]string)
	for _, row := range gs.L3Isolation {
		if src := networkID(row.SourceNetwork); src != "" {
			bySource[src] = append(bySource[src], row.DestinationNetworks...)
		}
	}
	settings.L3Isolation = nil
	for _, src := range slices.Sorted(maps.Keys(bySource)) {
		if dest := resolve(bySource[src], networkID); len(dest) > 0 {
			settings.L3Isolation = append(settings.L3Isolation, L3IsolationRule{SourceNetworkID: src, DestinationNetworkIDs: dest})
		}
	}
}

const globalSwitchACLPrefix = "global-switch:"

// IsGlobalSwitchACL reports whether a rule represents a built-in global switch setting.
func IsGlobalSwitchACL(acl SwitchACL) bool {
	return strings.HasPrefix(acl.ID, globalSwitchACLPrefix)
}

// SyncGlobalSwitchACLs rebuilds built-in rules from the current settings and
// hardware scope. A trailing block is meaningful only with complete ACL coverage.
func SyncGlobalSwitchACLs(snap *Snapshot) {
	// Refreshes can share a custom rule slice with the previous snapshot.
	// Keep its order, indices, and backing array intact.
	snap.SwitchACLs = slices.DeleteFunc(slices.Clone(snap.SwitchACLs), IsGlobalSwitchACL)
	if cov := snap.SwitchACLCoverage; cov != nil && cov.CustomTableComplete {
		snap.SwitchACLCoverage = &SwitchACLCoverage{Status: "complete"}
	}
	settings := snap.SecuritySettings
	if settings == nil {
		return
	}
	complete := snap.SwitchACLCoverage != nil && strings.EqualFold(snap.SwitchACLCoverage.Status, "complete")
	gap := settings.SwitchIsolationUnavailable
	if settings.GlobalSwitchSettingsUnknown {
		// Supplements can restore the custom table, but cannot supply global settings.
		recordMissingFeed(snap, malformedGlobalSwitchFeed)
		gap = malformedGlobalSwitchFeed
	}
	if gap != "" {
		if complete {
			snap.SwitchACLCoverage = &SwitchACLCoverage{Status: "partial", Reason: gap, CustomTableComplete: true}
		}
		return
	}
	if !complete || len(settings.DeviceIsolationNetworkIDs)+len(settings.L3Isolation) == 0 {
		return
	}
	var global, l3 []string
	for _, dev := range snap.Devices {
		mac := canonicalMAC(strings.TrimSpace(dev.MAC))
		if dev.SupportsGlobalACLs == nil || !*dev.SupportsGlobalACLs || mac == "" || slices.Contains(settings.SwitchACLExclusions, mac) {
			continue
		}
		global = append(global, mac)
		if dev.SupportsL3Routing != nil && *dev.SupportsL3Routing {
			l3 = append(l3, mac)
		}
	}
	slices.Sort(global)
	global = slices.Compact(global)
	slices.Sort(l3)
	l3 = slices.Compact(l3)
	if (len(global) == 0 || len(settings.DeviceIsolationNetworkIDs) == 0) && (len(l3) == 0 || len(settings.L3Isolation) == 0) {
		return
	}
	index := trailingACLIndex(snap.SwitchACLs)
	if len(global) > 0 {
		for _, id := range settings.DeviceIsolationNetworkIDs {
			snap.SwitchACLs = append(snap.SwitchACLs, SwitchACL{
				ID: globalSwitchACLPrefix + "device-isolation:" + id, Name: "Device Isolation (ACL)",
				Enabled: true, RuleType: "MAC", Index: index, Action: "BLOCK", IPVersion: "both", Protocol: "all",
				Source:      PolicyEndpoint{NetworkIDs: []string{id}, AnyPort: true},
				Destination: PolicyEndpoint{NetworkIDs: []string{id}, AnyPort: true},
				DeviceMACs:  slices.Clone(global), NetworkIDs: []string{id},
			})
		}
	}
	if len(l3) > 0 {
		for _, rule := range settings.L3Isolation {
			snap.SwitchACLs = append(snap.SwitchACLs, SwitchACL{
				ID: globalSwitchACLPrefix + "l3-isolation:" + rule.SourceNetworkID, Name: "L3 Network Isolation (ACL)",
				Enabled: true, RuleType: "IPV4", Index: index, Action: "BLOCK", IPVersion: "ipv4", Protocol: "all",
				Source:      PolicyEndpoint{NetworkIDs: []string{rule.SourceNetworkID}, AnyPort: true},
				Destination: PolicyEndpoint{NetworkIDs: slices.Clone(rule.DestinationNetworkIDs), AnyPort: true},
				DeviceMACs:  slices.Clone(l3),
			})
		}
	}
}

// trailingACLIndex uses a single priority above the maximum across all classes.
func trailingACLIndex(acls []SwitchACL) int {
	last := -1
	for _, acl := range acls {
		last = max(last, acl.Index)
	}
	if last < math.MaxInt {
		return last + 1
	}
	// If a custom rule already occupies MaxInt, shift only the contiguous
	// priorities at the top down one slot. Their relative order and ties survive.
	used := make(map[int]bool, len(acls))
	for _, acl := range acls {
		used[acl.Index] = true
	}
	gap := last
	for used[gap] {
		gap--
	}
	for i := range acls {
		if acls[i].Index > gap {
			acls[i].Index--
		}
	}
	return last
}

// fixedAliases prefers active DHCP reservations (use_fixedip=true) and falls
// back to an unambiguous historical fixed_ip claim only when no active
// reservation claims that address (even if the active reservation has no name).
func fixedAliases(users []rawHistoricalUser) aliases {
	active := make(aliases)
	activeClaimed := make(map[string]bool)
	fallback := make(aliases)
	for _, u := range users {
		name := strings.TrimSpace(u.Name)
		ip := strings.TrimSpace(u.FixedIP)
		if ip == "" {
			continue
		}
		if u.UseFixedIP {
			activeClaimed[ip] = true
			active.add(name, ip)
		} else if name != "" {
			fallback.add(name, ip)
		}
	}
	for ip, name := range fallback {
		if name == "" || activeClaimed[ip] {
			continue
		}
		active[ip] = name
	}
	return active
}

// wired reports a confirmed Ethernet attachment on a legacy station.
func (r rawClient) wired() bool { return r.IsWired != nil && *r.IsWired }

// applyClientNetwork resolves the configured override in the same ID namespace as
// the attachment. An observed network takes precedence during a reassignment.
func (r rawClient) applyClientNetwork(c *Client, ids aliases, nets []Network) {
	c.IsGuest, c.Authorized, c.Blocked = r.IsGuest, r.Authorized, r.Blocked
	if c.ClientType == "" {
		switch {
		case c.IsWired:
			c.ClientType = "wired"
		case r.IsWired != nil || c.ESSID != "" || c.APMAC != "":
			c.ClientType = "wireless"
		}
	}
	id := r.NetworkID
	if override := strings.TrimSpace(r.VirtualNetworkOverrideID); r.VirtualNetworkOverrideEnabled && override != "" {
		c.VirtualNetworkOverrideID = firstNonEmpty(ids[override], override)
		if id == "" && ids[override] != "" {
			id = override
		}
	}
	assignClientNetwork(c, id, r.Network, ids, nets)
}

// assignClientNetwork resolves a controller ID first. A unique name can identify
// the network when either side lacks an ID. Clients without an attachment ID
// can also match the unique longest prefix containing one of their addresses.
func assignClientNetwork(c *Client, id, name string, ids aliases, nets []Network) {
	set := func(n Network) { c.NetworkID, c.NetworkName, c.VLAN = n.ID, n.Name, n.VLAN }
	ref := ids[id]
	var names []Network
	for _, n := range nets {
		if ref != "" && n.ID == ref {
			set(n)
			return
		}
		if (id == "" || n.ID == "") && name != "" && strings.EqualFold(n.Name, name) {
			names = append(names, n)
		}
	}
	if len(names) == 1 {
		set(names[0])
		return
	}
	if id != "" {
		// A reused name or overlapping subnet cannot override a known attachment ID.
		c.NetworkID, c.NetworkName = id, name
		return
	}
	for _, v := range c.AllIPs() {
		addr, err := netip.ParseAddr(v)
		if err != nil {
			continue
		}
		best, bits, tied := -1, -1, false
		for i, n := range nets {
			for _, p := range n.Prefixes() {
				if !p.Contains(addr) {
					continue
				}
				if p.Bits() > bits {
					best, bits, tied = i, p.Bits(), false
				} else if p.Bits() == bits && best != i {
					tied = true
				}
			}
		}
		if best >= 0 && !tied {
			set(nets[best])
			return
		}
	}
}

// aclCoverage summarizes switch ACL completeness as "unavailable", "partial",
// or "complete". Unsupported selectors and duplicate IDs downgrade coverage
// even on disabled rows, while duplicate (RuleType, Index) priorities are
// checked across enabled rules.
func aclCoverage(rows []SwitchACL, err error) *SwitchACLCoverage {
	if err != nil {
		return &SwitchACLCoverage{Status: "unavailable", Reason: shortFetchErr(err)}
	}
	seen := make(map[string]bool)
	type priority struct {
		class string
		index int
	}
	orders := make(map[priority]bool)
	for _, r := range rows {
		if field := firstNonEmpty(r.Source.UnsupportedSelector, r.Destination.UnsupportedSelector); field != "" {
			return &SwitchACLCoverage{Status: "partial", Reason: field}
		}
		if seen[r.ID] {
			return &SwitchACLCoverage{Status: "partial", Reason: "duplicate ACL ID"}
		}
		seen[r.ID] = true
		if r.Enabled {
			order := priority{r.RuleType, r.Index}
			if orders[order] {
				return &SwitchACLCoverage{Status: "partial", Reason: "ambiguous ACL priority"}
			}
			orders[order] = true
		}
	}
	return &SwitchACLCoverage{Status: "complete"}
}

// sessionPolicyFeeds holds concurrent results until network and device inventory is available.
type sessionPolicyFeeds struct {
	zones          <-chan feed[v2Zone]
	policies, acls <-chan feed[json.RawMessage]
	groups         <-chan feed[firewallGroup]
}

// startSessionPolicies queries each capability independently on the detected Network mount.
func startSessionPolicies(ctx context.Context, c *Controller, base, legacy string) sessionPolicyFeeds {
	return sessionPolicyFeeds{
		zones: asyncFeed(func() ([]v2Zone, error) { return getJSONArray[v2Zone](ctx, c, base+"firewall/zone") }),
		policies: asyncFeed(func() ([]json.RawMessage, error) {
			return getJSONArray[json.RawMessage](ctx, c, base+"firewall-policies")
		}),
		acls: asyncFeed(func() ([]json.RawMessage, error) { return getJSONArray[json.RawMessage](ctx, c, base+"acl-rules") }),
		groups: asyncFeed(func() ([]firewallGroup, error) {
			return getLegacyRows[firewallGroup](ctx, c, legacy+"rest/firewallgroup")
		}),
	}
}

// apply resolves policies only after the matching site inventories have been assembled.
func (feeds sessionPolicyFeeds) apply(s *Snapshot, raw []rawNetwork, devices aliases) (groupIndex, error) {
	zr, pr, ar, gr := <-feeds.zones, <-feeds.policies, <-feeds.acls, <-feeds.groups
	nets := networkAliases(s.Networks, raw)
	groups := indexGroups(gr.items)
	zoneIDs := make(aliases)
	zones := make(map[string]FirewallZone)
	byNet := make(aliases)
	for _, z := range zr.items {
		zoneIDs.add(z.ID, z.ID, z.ExternalID)
		f := FirewallZone{ID: z.ID, Name: z.Name, Origin: "USER_DEFINED"}
		if z.Default {
			f.Origin = "SYSTEM_DEFINED"
		}
		for _, n := range z.NetworkIDs {
			if id := nets[n]; id != "" {
				byNet.add(z.ID, id)
				f.NetworkIDs = append(f.NetworkIDs, id)
			}
		}
		s.Zones = append(s.Zones, f)
		zones[z.ID] = f
	}
	for alias, id := range zoneIDs {
		zones[alias] = zones[id]
	}
	for i, n := range raw {
		id := zoneIDs[n.ZoneID]
		if n.ZoneID == "" {
			id = byNet[n.ID]
		} else if member, ok := byNet[n.ID]; ok && member != id {
			// Clear the zone assignment when rest/networkconf and the v2 zone
			// membership list disagree so isolation evaluation reports unknown
			// rather than guessing which zone owns the network.
			id = ""
		}
		s.Networks[i].ZoneID, s.Networks[i].ZoneName = id, zones[id].Name
		if !s.Networks[i].IsLAN() {
			s.Networks[i].UPnPLanEnabled = nil
			s.Networks[i].IGMPSnooping = nil
		}
	}
	for _, row := range pr.items {
		var w v2Policy
		// Retain the zone pair and order of a well-shaped policy even when a
		// new predicate is opaque. An unreadable row invalidates the chain.
		if err := json.Unmarshal(row, &w); err != nil {
			pr.err = err
			s.FirewallPolicies = nil
			break
		}
		fieldErr := checkWireFields(row, reflect.TypeFor[v2Policy](), "policy")
		if w.Enabled == nil || w.Index == nil || *w.Index < 0 || w.ID == "" {
			pr.err = errors.New("missing firewall policy identity, enabled or index")
			s.FirewallPolicies = nil
			break
		}
		policy := w.policy(zones, nets, groups)
		if fieldErr != nil {
			policy.UnsupportedReason = fieldErr.Error()
		}
		s.FirewallPolicies = append(s.FirewallPolicies, policy)
	}
	for _, row := range ar.items {
		s.SwitchACLs = append(s.SwitchACLs, decodeV2ACL(row, nets, devices))
	}
	s.SwitchACLCoverage = aclCoverage(s.SwitchACLs, ar.err)
	s.Visibility.SwitchACLsAvailable = ar.err == nil
	if s.SwitchACLCoverage.Status != "complete" {
		recordMissingFeed(s, "switch-acls ("+s.SwitchACLCoverage.Reason+")")
	}
	s.Visibility.GatewayPoliciesAvailable = zr.err == nil && pr.err == nil
	for _, f := range []struct {
		name string
		err  error
	}{{"firewall-zones", zr.err}, {"firewall-policies", pr.err}, {"firewall-groups", gr.err}} {
		if f.err != nil {
			recordMissingFeed(s, fmt.Sprintf("%s (%s)", f.name, shortFetchErr(f.err)))
		}
	}
	return groups, gr.err
}

// normalizeNetworkRefs marks unresolved filters and retains known ACL members for supplementation.
func normalizeNetworkRefs(ep *PolicyEndpoint, nets aliases, gaps *aclEndpointGaps) {
	if len(ep.NetworkIDs) == 0 {
		return
	}
	ids, ok := nets.resolveIDs(ep.NetworkIDs)
	ep.NetworkIDs = ids
	if !ok {
		ep.UnsupportedSelector = "unresolved networkIds"
		if gaps == nil {
			ep.NetworkIDs = nil
		} else {
			gaps.target = true
		}
	}
}

// joinByUniqueField indexes legacy rest/networkconf rows by _id and builds
// unambiguous lowercase-name and VLAN-tag fallback lookup maps only for rows
// that omit external_id.
func joinByUniqueField(legacy []rawNetwork) (map[string]rawNetwork, aliases, aliases) {
	rows := make(map[string]rawNetwork)
	names, vlans := make(aliases), make(aliases)
	for _, r := range legacy {
		rows[r.ID] = r
		if r.ExternalID == "" {
			names.add(r.ID, strings.ToLower(r.Name))
			vlans.add(r.ID, string(r.VLAN))
		}
	}
	return rows, names, vlans
}

// normalizedScope returns a canonical list or an error marker for scoped ACL rules.
func normalizedScope(ids []string, nets aliases) ([]string, string) {
	if len(ids) == 0 {
		return nil, ""
	}
	res, ok := nets.resolveIDs(ids)
	if !ok {
		return res, "unresolved ACL network scope"
	}
	return res, ""
}

// appendFeedError records optional feed failures without suppressing core inventory.
func appendFeedError(feeds []string, name string, err error) []string {
	if err != nil {
		return append(feeds, fmt.Sprintf("%s (%s)", name, shortFetchErr(err)))
	}
	return feeds
}

// policyActivation is the entire projection needed for routes and object policies.
type policyActivation struct {
	// Enabled indicates whether the rule currently takes effect.
	Enabled *bool `json:"enabled"`
}

// inventoryRule adds ownership metadata for tables that mix user and system rules.
type inventoryRule struct {
	policyActivation
	// Action distinguishes permit rules from Traffic Rules that only restrict access.
	Action json.RawMessage `json:"action"`
	// Predefined marks controller-supplied rules.
	Predefined bool `json:"predefined"`
	// System marks system rules on legacy controllers.
	System bool `json:"system"`
	// PredefinedID identifies the template behind a built-in rule.
	PredefinedID string `json:"predefined_id"`
	// Origin identifies ownership on controllers that omit origin_type.
	Origin json.RawMessage `json:"origin"`
	// OriginType identifies rules generated by the controller.
	OriginType json.RawMessage `json:"origin_type"`
	// Permanent marks built-in legacy firewall rules that cannot be removed.
	Permanent bool `json:"attr_no_delete"`
}

// policyInventory keeps each optional result independent so one outage cannot mask another table.
type policyInventory []policyInventoryFeed

// policyInventoryFeed pairs an optional table name with its pending response.
type policyInventoryFeed struct {
	name string
	rows <-chan feed[json.RawMessage]
}

// errPolicyInventoryDenied distinguishes a restricted role from an empty optional table.
var errPolicyInventoryDenied = errors.New("optional policy inventory permission denied")

// startPolicyInventory requests the same site-local tables for either authentication mode.
func (c *Controller) startPolicyInventory(ctx context.Context) policyInventory {
	prefix, site := c.sessionPrefixAndSite()
	base := prefix + "/v2/api/site/" + url.PathEscape(site) + "/"
	legacy := prefix + "/api/s/" + url.PathEscape(site) + "/rest/firewallrule"
	var inventory policyInventory
	for _, name := range []string{"trafficrules", "trafficroutes", "object-oriented-network-configs", "firewallrule"} {
		rows := asyncFeed(func() ([]json.RawMessage, error) {
			var rows []json.RawMessage
			var err error
			path := base + name
			if name == "firewallrule" {
				path = legacy
				rows, err = getLegacyRows[json.RawMessage](ctx, c, path)
			} else {
				rows, err = getJSONArray[json.RawMessage](ctx, c, path)
			}
			var status *httpStatusError
			if errors.As(err, &status) && status.path == path {
				switch status.status {
				case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
					return nil, nil
				case http.StatusUnauthorized, http.StatusForbidden:
					return nil, errPolicyInventoryDenied
				}
			}
			var envelope *apiEnvelopeError
			if errors.As(err, &envelope) && envelope.path == path && isPermissionDeniedMsg(envelope.msg) {
				return nil, errPolicyInventoryDenied
			}
			return rows, err
		})
		inventory = append(inventory, policyInventoryFeed{name, rows})
	}
	return inventory
}

// policyCounts decodes only the fields used by the selected engine. Other tables
// can use the same field names for unrelated, structured configuration.
func policyCounts(name string, rows []json.RawMessage) (active, allows int) {
	for _, raw := range rows {
		var rule inventoryRule
		var projection any = &rule.policyActivation
		if name == "trafficrules" || name == "firewallrule" {
			projection = &rule
		}
		// An unreadable row may permit traffic. Keep counting its siblings.
		if err := json.Unmarshal(raw, projection); err != nil {
			rule = inventoryRule{}
		}
		if rule.Enabled != nil && !*rule.Enabled || rule.Predefined || rule.PredefinedID != "" || rule.System ||
			strings.EqualFold(inventoryString(rule.Origin), "SYSTEM_DEFINED") || strings.EqualFold(inventoryString(rule.OriginType), "SYSTEM_DEFINED") ||
			name == "firewallrule" && rule.Permanent {
			continue
		}
		active++
		if name == "trafficrules" {
			switch strings.ToUpper(inventoryString(rule.Action)) {
			case "BLOCK", "DROP", "REJECT":
				if rule.Enabled != nil {
					continue
				}
			}
			allows++
		}
	}
	return active, allows
}

// inventoryString leaves unfamiliar JSON shapes unclassified so a new schema cannot hide an active rule.
func inventoryString(raw json.RawMessage) string {
	if len(raw) == 0 || raw[0] != '"' {
		return ""
	}
	var value string
	_ = json.Unmarshal(raw, &value)
	return value
}

// apply commits each count only after its full table has been read.
func (feeds policyInventory) apply(vis *SiteVisibility) {
	for _, f := range feeds {
		res := <-f.rows
		if errors.Is(res.err, errPolicyInventoryDenied) {
			vis.DeniedPolicyFeeds = append(vis.DeniedPolicyFeeds, f.name)
			continue
		}
		if res.err != nil {
			vis.MissingFeeds = appendFeedError(vis.MissingFeeds, f.name, res.err)
			continue
		}
		active, allows := policyCounts(f.name, res.items)
		switch f.name {
		case "trafficrules":
			vis.ActiveTrafficRules, vis.ActiveTrafficAllowRules = active, allows
		case "trafficroutes":
			vis.ActiveTrafficRoutes = active
		case "object-oriented-network-configs":
			vis.ActiveObjectPolicies = active
		case "firewallrule":
			vis.ActiveLegacyFirewallRules = active
		}
	}
}

// NetworkEnrichmentUnavailable reports whether legacy network aliases were
// unavailable when joining Integration inventory to site settings and WLANs.
func (v *SiteVisibility) NetworkEnrichmentUnavailable() bool {
	return v.MissingFeed("network-enrichment")
}

// PolicyInventoryUnavailable reports whether the named policy table failed or was
// denied on this poll.
func (v *SiteVisibility) PolicyInventoryUnavailable(name string) bool {
	return v.MissingFeed(name) || slices.Contains(v.DeniedPolicyFeeds, name)
}

// EvilTwinCoverageAvailable reports whether the poll returned both inputs of evil-twin
// detection, the site's WLAN configuration and the neighboring radio scan.
func (v *SiteVisibility) EvilTwinCoverageAvailable() bool {
	return v != nil && v.WLANsAvailable && !v.MissingFeed("rogue-aps") && !v.MissingFeed("wlan-config")
}

// MissingFeed reports whether the named feed is missing, whatever error follows the name.
func (v *SiteVisibility) MissingFeed(name string) bool {
	return v != nil && slices.ContainsFunc(v.MissingFeeds, func(feed string) bool {
		return FeedName(feed) == name
	})
}

// FeedName returns the name of a MissingFeeds entry without its error, so one feed
// compares equal across polls that report different errors.
func FeedName(feed string) string {
	name, _, _ := strings.Cut(feed, " (")
	return name
}

// PreserveUnavailablePolicySettings carries controller identity, site settings and policy
// counts through partial polls. One polling interval plus 15m after the last settings
// read, guest rules and switch isolation are unverified. Guest posture keeps the last
// observation so the outage does not resolve a finding.
func (s *Snapshot) PreserveUnavailablePolicySettings(prev *Snapshot, interval time.Duration) {
	if prev == nil || s.Visibility == nil {
		return
	}
	if prev.Visibility != nil {
		if s.Visibility.ControllerVersion == "" {
			s.Visibility.ControllerVersion = prev.Visibility.ControllerVersion
		}
		if s.Visibility.networkIDs != nil && s.Visibility.NetworkEnrichmentUnavailable() {
			// A policy can still refer to a legacy ID while only Integration
			// inventory is reachable. Keep aliases whose network still exists.
			for alias, canonical := range prev.Visibility.networkIDs {
				_, known := s.Visibility.networkIDs[alias]
				if !known && canonical != "" && s.Visibility.networkIDs[canonical] == canonical {
					s.Visibility.networkIDs[alias] = canonical
				}
			}
			SyncSiteNetworkSettings(s)
		}
	}
	if !s.Visibility.SettingsAvailable && (s.SecuritySettings == nil || s.globalNetwork != nil) && prev.SecuritySettings != nil {
		settings := *prev.SecuritySettings
		if prev.Visibility == nil || prev.Visibility.SettingsAvailable {
			settings.policySettingsObservedAt = prev.CollectedAt
		}
		now := cmp.Or(s.CollectedAt, time.Now())
		if settings.policySettingsObservedAt.IsZero() || !now.Before(settings.policySettingsObservedAt.Add(max(interval, 0)).Add(15*time.Minute)) {
			if len(settings.DeviceIsolationNetworkIDs)+len(settings.L3Isolation) > 0 {
				settings.DeviceIsolationNetworkIDs, settings.L3Isolation, settings.SwitchACLExclusions = nil, nil, nil
				settings.SwitchIsolationUnavailable = "switch isolation settings are no longer current"
			}
			settings.guestAccessExpired = settings.GuestAccessPresent
		}
		s.SecuritySettings = &settings
		SyncSiteNetworkSettings(s)
		SyncGlobalSwitchACLs(s)
		SyncGuestAccessPolicies(s)
	} else if s.globalNetworkUnavailable && s.SecuritySettings != nil && prev.SecuritySettings != nil {
		// Prefer a current rest/setting scope. Some controllers only expose
		// one or both selections via v2, so retain those until it responds.
		current, old := s.SecuritySettings, prev.SecuritySettings
		if current.MDNSEnabledFor == "" {
			current.MDNSEnabledFor, current.MDNSNetworkIDs = old.MDNSEnabledFor, old.MDNSNetworkIDs
		}
		if current.IGMPSnoopingFor == "" {
			current.IGMPSnoopingFor, current.IGMPSnoopingNetworkIDs = old.IGMPSnoopingFor, old.IGMPSnoopingNetworkIDs
		}
		if current.DefaultSecurityPosture == "" {
			current.DefaultSecurityPosture = old.DefaultSecurityPosture
		}
		SyncSiteNetworkSettings(s)
	}
	s.Visibility.preservePolicyCounts(prev.Visibility)
}

// preservePolicyCounts carries forward only tables that failed on this poll.
// Empty successful responses and unsupported endpoints retire earlier counts.
func (vis *SiteVisibility) preservePolicyCounts(prev *SiteVisibility) {
	if prev == nil {
		return
	}
	for _, missing := range slices.Concat(vis.MissingFeeds, vis.DeniedPolicyFeeds) {
		name, _, _ := strings.Cut(missing, " (")
		switch name {
		case "trafficrules":
			vis.ActiveTrafficRules, vis.ActiveTrafficAllowRules = prev.ActiveTrafficRules, prev.ActiveTrafficAllowRules
		case "trafficroutes":
			vis.ActiveTrafficRoutes = prev.ActiveTrafficRoutes
		case "object-oriented-network-configs":
			vis.ActiveObjectPolicies = prev.ActiveObjectPolicies
		case "firewallrule":
			vis.ActiveLegacyFirewallRules = prev.ActiveLegacyFirewallRules
		}
	}
}

// NetworkConfigAvailable reports whether current network rows can be compared
// with a full observation, including legacy-only networks and Integration details.
func (s *Snapshot) NetworkConfigAvailable() bool {
	return s.Visibility == nil || !s.Visibility.NetworkEnrichmentOutage && !slices.ContainsFunc(s.Visibility.MissingFeeds, func(feed string) bool {
		name, _, _ := strings.Cut(feed, " (")
		return name == "networks" || name == "network-details"
	})
}

// PreserveUnavailableNetworks keeps the last complete configuration through a
// missed poll, while reporting current lease counts. A zero result means the
// snapshot has no usable configuration baseline.
func (s *Snapshot) PreserveUnavailableNetworks(prev *Snapshot, lastOK, now time.Time, interval time.Duration) time.Time {
	if s.NetworkConfigAvailable() {
		return cmp.Or(s.CollectedAt, now)
	}
	if prev == nil || lastOK.IsZero() || !now.Before(lastOK.Add(max(interval, 0)).Add(15*time.Minute)) {
		return time.Time{}
	}
	leases := make(map[string]int, len(s.Networks))
	for _, n := range s.Networks {
		leases[n.ID] = n.ActiveLeases
	}
	s.Networks = slices.Clone(prev.Networks)
	for i, n := range s.Networks {
		s.Networks[i].ActiveLeases = leases[n.ID]
	}
	return lastOK
}

// inventoryLookup prefers a physical address because the two APIs can assign
// different IDs to the same station. An ID can still identify a row without a MAC.
func inventoryLookup[T any](rows []T, identity func(*T) (string, string)) func(mac, id string) *T {
	byMAC, byID := make(map[string]*T, len(rows)), make(map[string]*T, len(rows))
	for i := range rows {
		row := &rows[i]
		mac, id := identity(row)
		if key, ok := config.ParseCanonicalMAC(mac); ok {
			byMAC[key] = row
		}
		if id != "" {
			byID[id] = row
		}
	}
	return func(mac, id string) *T {
		key, _ := config.ParseCanonicalMAC(mac)
		return cmp.Or(byMAC[key], byID[id])
	}
}

// PreserveUnavailableDeviceEnrichment keeps the last observed switch ports, AP
// broadcasts and hardware capabilities through a missed stat/device poll.
func (s *Snapshot) PreserveUnavailableDeviceEnrichment(prev *Snapshot, lastOK, now time.Time, interval time.Duration) time.Time {
	if !s.Visibility.MissingFeed("switch-ports") {
		return cmp.Or(s.CollectedAt, now)
	}
	if prev == nil || lastOK.IsZero() || !now.Before(lastOK.Add(max(interval, 0)).Add(15*time.Minute)) {
		return time.Time{}
	}
	lookup := inventoryLookup(prev.Devices, func(d *Device) (string, string) { return d.MAC, d.ID })
	for i := range s.Devices {
		dev := &s.Devices[i]
		old := lookup(dev.MAC, dev.ID)
		if old == nil {
			continue
		}
		// The model alone cannot distinguish an Express gateway from an adopted AP.
		dev.Type = cmp.Or(old.Type, dev.Type)
		dev.Adopted = cmp.Or(dev.Adopted, old.Adopted)
		dev.SupportsGlobalACLs = cmp.Or(dev.SupportsGlobalACLs, old.SupportsGlobalACLs)
		dev.SupportsCustomMACACLs = cmp.Or(dev.SupportsCustomMACACLs, old.SupportsCustomMACACLs)
		dev.SupportsCustomIPACLs = cmp.Or(dev.SupportsCustomIPACLs, old.SupportsCustomIPACLs)
		dev.SupportsL3Routing = cmp.Or(dev.SupportsL3Routing, old.SupportsL3Routing)
		if dev.UplinkMAC == "" && old.UplinkMAC != "" {
			dev.UplinkMAC, dev.UplinkName, dev.UplinkPort, dev.UplinkType = old.UplinkMAC, old.UplinkName, old.UplinkPort, old.UplinkType
		}
		if len(dev.Ports) == 0 && len(old.Ports) > 0 {
			dev.Ports = slices.Clone(old.Ports)
		}
		if len(dev.BSSIDs) == 0 && len(old.BSSIDs) > 0 {
			dev.BSSIDs = slices.Clone(old.BSSIDs)
		}
		if dev.BroadcastSSIDs == nil && len(dev.BroadcastWLANIDs) == 0 && (old.BroadcastSSIDs != nil || len(old.BroadcastWLANIDs) > 0) {
			dev.BroadcastSSIDs = slices.Clone(old.BroadcastSSIDs)
			dev.BroadcastWLANIDs = slices.Clone(old.BroadcastWLANIDs)
		}
	}
	SyncGlobalSwitchACLs(s)
	return lastOK
}

// PreserveUnavailableClientEnrichment keeps station identity and attachment
// details through a missed stat/sta poll. Missing clients can supply the last
// known attachment for stations that slept through the previous poll.
func (s *Snapshot) PreserveUnavailableClientEnrichment(prev *Snapshot, lastOK, now time.Time, interval time.Duration, missing ...Client) time.Time {
	if !s.Visibility.MissingFeed("client-enrichment") {
		return cmp.Or(s.CollectedAt, now)
	}
	if prev == nil || lastOK.IsZero() || !now.Before(lastOK.Add(max(interval, 0)).Add(15*time.Minute)) {
		return time.Time{}
	}
	previous := prev.Clients
	if len(missing) > 0 {
		// Index the latest poll last so its observations take precedence.
		previous = slices.Concat(missing, previous)
	}
	lookup := inventoryLookup(previous, func(cl *Client) (string, string) { return cl.MAC, cl.ID })
	for i := range s.Clients {
		cl := &s.Clients[i]
		old := lookup(cl.MAC, cl.ID)
		if old == nil {
			continue
		}
		cl.ID = cmp.Or(old.ID, cl.ID)
		cl.Authorized = cmp.Or(cl.Authorized, old.Authorized)
		cl.IsGuest = cl.IsGuest || old.IsGuest
		cl.Blocked = cl.Blocked || old.Blocked
		cl.VirtualNetworkOverrideID = cmp.Or(cl.VirtualNetworkOverrideID, old.VirtualNetworkOverrideID)
		cl.ESSID = cmp.Or(cl.ESSID, old.ESSID)
		cl.APMAC = cmp.Or(cl.APMAC, old.APMAC)
		// A port number from another switch would place a moved client on the wrong link.
		if cl.SwitchPort == 0 && old.SwitchPort > 0 && (cl.SwitchMAC == "" || strings.EqualFold(cl.SwitchMAC, old.SwitchMAC)) {
			cl.SwitchMAC, cl.SwitchPort = old.SwitchMAC, old.SwitchPort
		}
		if cl.NetworkID == "" && old.NetworkID != "" {
			cl.NetworkID, cl.NetworkName, cl.VLAN = old.NetworkID, old.NetworkName, old.VLAN
		}
		cl.Hostname = cmp.Or(old.Hostname, cl.Hostname)
		cl.OUI = cmp.Or(cl.OUI, old.OUI)
		if len(cl.IPv6) == 0 && len(old.IPv6) > 0 {
			cl.IPv6 = slices.Clone(old.IPv6)
		}
		if cl.FirstSeen == 0 && old.FirstSeen > 0 {
			cl.FirstSeen = old.FirstSeen
		}
		if cl.LastSeen == 0 && old.LastSeen > 0 {
			cl.LastSeen = old.LastSeen
		}
	}
	return lastOK
}

// SwitchACLTableAvailable recognizes an observed table even when some selectors
// are unsupported. Older snapshots can contain rules without coverage metadata.
func (s *Snapshot) SwitchACLTableAvailable() bool {
	return s.SwitchACLCoverage == nil || s.SwitchACLCoverage.Status == "complete" || s.SwitchACLCoverage.Status == "partial"
}

// PreserveUnavailableSwitchACLs keeps custom rules through a missed poll.
// Built-in rules reflect the currently observed settings and switch capabilities.
func (s *Snapshot) PreserveUnavailableSwitchACLs(prev *Snapshot, lastOK, now time.Time, interval time.Duration) time.Time {
	if s.SwitchACLTableAvailable() {
		return cmp.Or(s.CollectedAt, now)
	}
	if prev == nil || lastOK.IsZero() || !now.Before(lastOK.Add(max(interval, 0)).Add(15*time.Minute)) {
		return time.Time{}
	}
	s.SwitchACLs = slices.Clone(prev.SwitchACLs)
	s.SwitchACLCoverage = prev.SwitchACLCoverage
	if s.Visibility != nil {
		s.Visibility.SwitchACLsAvailable = prev.Visibility == nil || prev.Visibility.SwitchACLsAvailable
	}
	SyncGlobalSwitchACLs(s)
	return lastOK
}

// IsGatewayPolicyFeed identifies missing zone and policy tables used for WAN evaluation.
func IsGatewayPolicyFeed(feed string) bool {
	name, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(feed)), " (")
	return name == "firewall-policies" || name == "firewall-zones" || name == "gateway-policies"
}

// PolicySelectorsAvailable reports whether the policy table can be compared with its
// baseline. A missing network, traffic matching list, or legacy firewall group
// inventory matters only when a policy selector references it.
func (s *Snapshot) PolicySelectorsAvailable() bool {
	v := s.Visibility
	if v == nil {
		return true
	}
	networksMissing := v.MissingFeed("networks") || v.NetworkEnrichmentUnavailable()
	listsMissing := v.MissingFeed("traffic-matching-lists")
	groupsMissing := v.APIMode != controllerIntegrationV1 && v.MissingFeed("firewall-groups")
	if !networksMissing && !listsMissing && !groupsMissing {
		return true
	}
	return !slices.ContainsFunc(s.FirewallPolicies, func(p FirewallPolicy) bool {
		for _, reason := range [...]string{p.Source.UnsupportedSelector, p.Destination.UnsupportedSelector} {
			if networksMissing && reason == "unresolved networkIds" || listsMissing && reason == "unresolved traffic matching list" || groupsMissing && reason == "unresolved firewall group" {
				return true
			}
		}
		return false
	})
}

// PreserveUnavailableGatewayPolicies keeps a complete zone and policy observation usable for a short outage.
func (s *Snapshot) PreserveUnavailableGatewayPolicies(prev *Snapshot, lastPolicyOK, now time.Time) time.Time {
	return s.PreserveUnavailableGatewayPoliciesForInterval(prev, lastPolicyOK, now, 0)
}

// PreserveUnavailableGatewayPoliciesForInterval gives the next scheduled watch poll a full grace window.
// Reusing a table never advances the time of its last successful collection.
func (s *Snapshot) PreserveUnavailableGatewayPoliciesForInterval(prev *Snapshot, lastPolicyOK, now time.Time, interval time.Duration) time.Time {
	if s.Visibility == nil {
		return lastPolicyOK
	}
	if s.Visibility.GatewayPoliciesAvailable {
		return cmp.Or(s.CollectedAt, now)
	}
	if prev == nil || prev.Visibility == nil || !prev.Visibility.GatewayPoliciesAvailable || lastPolicyOK.IsZero() ||
		!now.Before(lastPolicyOK.Add(max(interval, 0)).Add(15*time.Minute)) {
		return lastPolicyOK
	}
	s.Zones = slices.Clone(prev.Zones)
	s.FirewallPolicies = prev.FirewallPolicies
	SyncGuestAccessPolicies(s)
	// Both collectors resolve network membership while decoding the zone table.
	// Restore that join by controller ID without replacing current network settings.
	byID := make(map[string]Network, len(prev.Networks))
	for _, n := range prev.Networks {
		if n.ID != "" {
			byID[n.ID] = n
		}
	}
	s.Networks = slices.Clone(s.Networks)
	for i, n := range s.Networks {
		if old, ok := byID[n.ID]; ok {
			s.Networks[i].ZoneID, s.Networks[i].ZoneName = old.ZoneID, old.ZoneName
		}
	}
	s.Visibility.GatewayPoliciesAvailable = true
	return lastPolicyOK
}
