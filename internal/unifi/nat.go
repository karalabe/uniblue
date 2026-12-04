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
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// NATRule retains the direction and normalized filters of a custom translation.
type NATRule struct {
	// PortForward holds the source, destination and translation in gateway coordinates.
	PortForward
	// Type distinguishes destination NAT from outbound and masquerade rules.
	Type string `json:"type"`
	// Exclude identifies exceptions to NAT.
	Exclude bool `json:"exclude,omitempty"`
	// ExternalNetwork records a binding to a WAN network that may be absent from Integration inventory.
	ExternalNetwork bool `json:"external_network,omitempty"`
	// WANIngress records whether the collected binding needs WAN assessment,
	// including unresolved interfaces. Older snapshots omit this decision.
	WANIngress *bool `json:"wan_ingress,omitempty"`
}

// natPort accepts the numeric and string forms used by the NAT editor.
// Malformed port fields must not collapse into an unrestricted translation.
type natPort string

// UnmarshalJSON rejects unsupported shapes before a rule enters the snapshot.
func (p *natPort) UnmarshalJSON(raw []byte) error {
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		var n int
		if err := json.Unmarshal(raw, &n); err != nil {
			return err
		}
		text = strconv.Itoa(n)
	}
	*p = natPort(text)
	return nil
}

type rawNATRule struct {
	// ID identifies the rule in the v2 API.
	ID string `json:"id"`
	// LegacyID holds the alternate controller rule ID.
	LegacyID string `json:"_id"`
	// Name is the configured rule name.
	Name string `json:"name"`
	// Description provides a label when the rule has no name.
	Description string `json:"description"`
	// Enabled reports whether the rule is active.
	Enabled bool `json:"enabled"`
	// Exclude marks an exception to translation.
	Exclude bool `json:"exclude"`
	// Type selects the translation direction.
	Type string `json:"type"`
	// Protocol selects the IP transport.
	Protocol string `json:"protocol"`
	// IPVersion selects the address family.
	IPVersion string `json:"ip_version"`
	// InInterface restricts the incoming interface.
	InInterface string `json:"in_interface"`
	// OutInterface restricts the outgoing interface.
	OutInterface string `json:"out_interface"`
	// IPAddress is the translated address.
	IPAddress string `json:"ip_address"`
	// TranslatedIP is the alternate translated address field.
	TranslatedIP string `json:"translated_ip"`
	// Port is the translated port specification.
	Port natPort `json:"port"`
	// TranslatedPort is the alternate translated port field.
	TranslatedPort natPort `json:"translated_port"`
	// Source selects the original source.
	Source rawNATFilter `json:"source_filter"`
	// Destination selects the original destination.
	Destination rawNATFilter `json:"destination_filter"`
}

type rawNATFilter struct {
	// Type selects the active filter representation.
	Type string `json:"filter_type"`
	// Address is an inline IP selector.
	Address string `json:"address"`
	// Port is an inline port selector.
	Port natPort `json:"port"`
	// InvertAddress negates the address match.
	InvertAddress bool `json:"invert_address"`
	// InvertPort negates the port match.
	InvertPort bool `json:"invert_port"`
	// GroupIDs references classic firewall groups.
	GroupIDs []string `json:"firewall_group_ids"`
	// AddressGroup selects an address group by ID.
	AddressGroup string `json:"ip_address_group_id"`
	// PortGroup selects a port group by ID.
	PortGroup string `json:"port_group_id"`
	// NetworkID selects a network configuration by ID.
	NetworkID string `json:"network_conf_id"`
}

// fetchNATRules distinguishes a controller without the custom NAT endpoint from
// an unreadable table. Only the former is evidence that no rules exist.
func fetchNATRules(ctx context.Context, c *Controller, path string) ([]rawNATRule, error) {
	rows, err := getJSONArray[rawNATRule](ctx, c, path)
	var status *httpStatusError
	if errors.As(err, &status) && status.path == path {
		switch status.status {
		case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
			return []rawNATRule{}, nil
		}
	}
	return rows, err
}

// groupIDs returns the configured objects in a stable order across controller polls.
func (f rawNATFilter) groupIDs() []string {
	ids := slices.Clone(f.GroupIDs)
	for _, id := range []string{f.AddressGroup, f.PortGroup} {
		if id != "" {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// sourceRef identifies the configured source independently of current object members.
func (f rawNATFilter) sourceRef() string {
	switch strings.ToUpper(f.Type) {
	case "FIREWALL_GROUPS":
		return "group:" + strings.Join(f.groupIDs(), ",")
	case "NETWORK_CONF":
		return "net:" + f.NetworkID
	case "ADDRESS_AND_PORT":
		return inlineSourceRef(f.Address)
	case "", "NONE":
		return "any"
	default:
		return strings.ToLower(f.Type)
	}
}

// inlineSourceRef canonicalizes address selectors for the persisted forwarding baseline.
func inlineSourceRef(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.Unmap().String()
	}
	if prefix, err := netip.ParsePrefix(raw); err == nil {
		return prefix.Masked().String()
	}
	if lo, hi, ok := strings.Cut(raw, "-"); ok {
		a, errA := netip.ParseAddr(lo)
		b, errB := netip.ParseAddr(hi)
		if errA == nil && errB == nil {
			return a.Unmap().String() + "-" + b.Unmap().String()
		}
	}
	return cmp.Or(raw, "any")
}

// resolve preserves the distinction between an unrestricted filter and an
// unresolved object. A partial group must never become an allowlist.
func (f rawNATFilter) resolve(groups groupIndex, networks map[string]Network, family string) (addr, port string, known bool) {
	switch strings.ToUpper(f.Type) {
	case "", "NONE":
		return "", "", !f.InvertPort
	case "ADDRESS_AND_PORT":
		addr, port = strings.TrimSpace(f.Address), strings.TrimSpace(string(f.Port))
		known = addr == "" || validIPSelector(addr)
	case "NETWORK_CONF":
		var prefixes []string
		for _, p := range networks[f.NetworkID].Prefixes() {
			if (family == "ipv4" && !p.Addr().Is4()) || (family == "ipv6" && !p.Addr().Is6()) {
				continue
			}
			prefixes = append(prefixes, p.Masked().String())
		}
		slices.Sort(prefixes)
		addr, known = strings.Join(prefixes, ","), len(prefixes) > 0
	case "FIREWALL_GROUPS":
		ids := f.groupIDs()
		var addresses, ports []string
		known = len(ids) > 0
		for _, id := range ids {
			g := groups.lookup(id)
			if g.Type == "port-group" && len(g.Members) > 0 && !slices.Contains(g.Members, "") && id != f.AddressGroup {
				ports = append(ports, g.Members...)
			} else if members, ok := g.addresses(); ok && id != f.PortGroup {
				addresses = append(addresses, members...)
			} else {
				known = false
			}
		}
		slices.Sort(addresses)
		slices.Sort(ports)
		addr, port = strings.Join(addresses, ","), strings.Join(ports, ",")
	}
	if port != "" || f.InvertPort {
		ports, ranges, invalid := parsePolicyPortSpec(port)
		known = known && !invalid
		if known && f.InvertPort {
			for _, n := range ports {
				ranges = append(ranges, PortRange{Start: n, End: n})
			}
			slices.SortFunc(ranges, func(a, b PortRange) int { return cmp.Compare(a.Start, b.Start) })
			var gaps []string
			next := 1
			for _, r := range append(ranges, PortRange{Start: 65536}) {
				if next < r.Start {
					gap := strconv.Itoa(next)
					if next < r.Start-1 {
						gap += "-" + strconv.Itoa(r.Start-1)
					}
					gaps = append(gaps, gap)
				}
				next = max(next, r.End+1)
			}
			port = strings.Join(gaps, ",")
		}
	}
	return addr, port, known
}

// applyNAT resolves legacy object IDs while both inventory namespaces are available.
func (s *Snapshot) applyNAT(table feed[rawNATRule], groups groupIndex, ids aliases, legacy []rawNetwork, legacyNetErr, groupsErr error) {
	s.Visibility.NATRulesAvailable = table.err == nil
	s.Visibility.MissingFeeds = appendFeedError(s.Visibility.MissingFeeds, "nat-rules", table.err)
	if table.err != nil {
		s.NATRules = nil
		return
	}
	s.NATRules = make([]NATRule, 0, len(table.items))
	networks := make(map[string]Network)
	for _, n := range s.Networks {
		networks[n.ID] = n
	}
	for alias, id := range ids {
		if n, ok := networks[id]; ok {
			networks[alias] = n
		}
	}
	// The Integration network list can omit internet connections. Keep their
	// legacy references so a WAN-bound rule survives that difference in scope.
	wanRefs, lanRefs := make(aliases), make(aliases)
	if s.Health != nil {
		for _, w := range s.Health.WANInterfaces {
			wanRefs.add(w.Name, strings.ToLower(w.NetworkID), strings.ToLower(w.IfName), strings.ToLower(w.DisplayName))
		}
	}
	for _, n := range legacy {
		// Some configurations exist only in the legacy inventory. Their
		// prefixes can still resolve a network filter in the NAT editor.
		for _, id := range []string{n.ID, n.ExternalID} {
			if _, ok := networks[id]; !ok && id != "" {
				networks[id] = Network{ID: id, Name: n.Name, Purpose: n.Purpose, Subnet: n.IPSubnet, IPv6Subnets: n.ipv6Prefixes()}
			}
		}
		ref := firstNonEmpty(ids[n.ID], n.ExternalID, n.ID, n.Name)
		refs := lanRefs
		if (Network{Purpose: n.Purpose}).isWAN() {
			refs = wanRefs
			ref = firstNonEmpty(n.WANNetworkGroup, wanRefs[strings.ToLower(ref)], ref)
		}
		refs.add(strings.ToLower(ref), strings.ToLower(n.ID), strings.ToLower(n.ExternalID), strings.ToLower(n.Name))
	}
	for _, r := range table.items {
		kind := strings.ToUpper(r.Type)
		id := firstNonEmpty(r.ID, r.LegacyID)
		ipVer := strings.ToLower(strings.TrimSpace(r.IPVersion))
		rawIf := strings.ToLower(strings.TrimSpace(r.InInterface))
		iface := strings.ToLower(firstNonEmpty(wanRefs[rawIf], ids[r.InInterface], lanRefs[rawIf], rawIf))
		if staticWANInterface(rawIf) {
			iface = rawIf
		}
		wan := wanRefs[rawIf] != "" || s.isWANInterface(iface)
		lan := !wan && (lanRefs[rawIf] != "" || s.isInternalInterface(iface))
		src, srcPort, srcOK := r.Source.resolve(groups, networks, ipVer)
		dst, dstPort, dstOK := r.Destination.resolve(groups, networks, ipVer)
		if strings.EqualFold(r.Destination.Type, "NETWORK_CONF") {
			ref := r.Destination.NetworkID
			if slot := wanRefs[strings.ToLower(ref)]; slot != "" || networks[ref].isWAN() {
				dst, dstOK = "", !r.Destination.InvertPort
				if !r.Destination.InvertAddress && (iface == "" || iface == "all" || iface == "both") {
					iface = strings.ToLower(firstNonEmpty(slot, ref))
				}
			}
		}
		if r.Enabled && !r.Exclude && (kind == "DNAT" || kind == "DESTINATION") {
			missingNetwork := !wan && !lan ||
				strings.EqualFold(r.Source.Type, "NETWORK_CONF") && !srcOK ||
				strings.EqualFold(r.Destination.Type, "NETWORK_CONF") && !dstOK
			if legacyNetErr != nil && missingNetwork {
				recordMissingFeed(s, "nat-rules (requires network-enrichment)")
				s.Visibility.NATRulesAvailable = false
			}
			if groupsErr != nil && (strings.EqualFold(r.Source.Type, "FIREWALL_GROUPS") || strings.EqualFold(r.Destination.Type, "FIREWALL_GROUPS")) {
				recordMissingFeed(s, "nat-rules (requires firewall-groups)")
				s.Visibility.NATRulesAvailable = false
			}
		}
		emptyPortSet := srcOK && r.Source.InvertPort && srcPort == "" || dstOK && r.Destination.InvertPort && dstPort == ""
		srcOK = srcOK && !r.Source.InvertAddress
		dstOK = dstOK && !r.Destination.InvertAddress
		f := PortForward{
			ID:            id,
			Name:          firstNonEmpty(r.Name, r.Description, id),
			Enabled:       r.Enabled,
			Interface:     iface,
			Proto:         strings.ToLower(firstNonEmpty(r.Protocol, "all")),
			IPVersion:     ipVer,
			Src:           cmp.Or(src, "any"),
			SrcRef:        r.Source.sourceRef(),
			SrcPort:       srcPort,
			OutInterface:  strings.ToLower(strings.TrimSpace(r.OutInterface)),
			SourceUnknown: !srcOK,
			DestinationIP: dst,
			DstPort:       dstPort,
			FwdIP:         firstNonEmpty(r.IPAddress, r.TranslatedIP),
			FwdPort:       firstNonEmpty(string(r.Port), string(r.TranslatedPort)),
			TargetUnknown: !dstOK || (!wan && !lan),
		}
		if f.SourceUnknown {
			f.Src = "unresolved"
		}
		if ip, err := netip.ParseAddr(f.FwdIP); err != nil {
			f.TargetUnknown = true
		} else {
			f.FwdIP = ip.Unmap().String()
		}
		switch {
		case f.FwdPort != "":
			_, _, invalid := parsePolicyPortSpec(f.FwdPort)
			if invalid {
				f.TargetUnknown, f.FwdPort = true, ""
			}
		case dstOK && f.DstPort != "":
			f.FwdPort = f.DstPort
		case !emptyPortSet && (dstOK || (strings.EqualFold(r.Destination.Type, "ADDRESS_AND_PORT") && r.Destination.Port == "" && !r.Destination.InvertPort)):
			f.AllPorts, f.DstPort, f.FwdPort = true, "1-65535", "1-65535"
		}
		s.NATRules = append(s.NATRules, NATRule{PortForward: f, Type: kind, Exclude: r.Exclude,
			ExternalNetwork: wan, WANIngress: new(!lan && !emptyPortSet)})
	}
	if !s.Visibility.NATRulesAvailable {
		s.NATRules = nil
	}
}

const natPreserveWindow = 15 * time.Minute

// NATInventoryComplete reports whether the current poll establishes the custom NAT rules.
func (v *SiteVisibility) NATInventoryComplete() bool {
	return v != nil && v.NATRulesAvailable && !v.missingFeed("nat-rules")
}

// WANForwardInventoryComplete reports whether the current poll establishes the contents
// of both forwarding tables. A controller without custom NAT has an empty NAT table.
func (v *SiteVisibility) WANForwardInventoryComplete() bool {
	return v.NATInventoryComplete() && v.PortForwardsAvailable
}

// PreserveUnavailablePortForwards retains the last known classic rules on a failed
// read without marking the feed available or replacing custom NAT rules.
func (s *Snapshot) PreserveUnavailablePortForwards(prev *Snapshot) {
	if prev != nil && s.Visibility != nil && !s.Visibility.PortForwardsAvailable {
		s.PortForwards = slices.Clone(prev.PortForwards)
	}
}

// PreserveUnavailableNAT returns the time of the last clean NAT observation.
// Known forwards remain actionable throughout an outage, but a cached table
// can certify the absence of other rules only during the grace window.
func (s *Snapshot) PreserveUnavailableNAT(prev *Snapshot, lastNATOK, now time.Time) time.Time {
	return s.PreserveUnavailableNATForInterval(prev, lastNATOK, now, 0)
}

// PreserveUnavailableNATForInterval gives the next scheduled watch poll the
// full grace window before an outage makes the cached NAT table uncertain.
func (s *Snapshot) PreserveUnavailableNATForInterval(prev *Snapshot, lastNATOK, now time.Time, interval time.Duration) time.Time {
	if s.Visibility == nil {
		return lastNATOK
	}
	if s.Visibility.NATRulesAvailable {
		if !s.CollectedAt.IsZero() {
			return s.CollectedAt
		}
		return now
	}
	if prev != nil {
		s.NATRules = slices.Clone(prev.NATRules)
		expires := lastNATOK.Add(max(interval, 0)).Add(natPreserveWindow)
		s.Visibility.NATRulesAvailable = !lastNATOK.IsZero() && now.Before(expires)
	}
	return lastNATOK
}

// AllWANForwards combines classic forwards with enabled inbound destination NAT.
// Rule IDs are scoped to their originating table.
func (s *Snapshot) AllWANForwards() []PortForward {
	if len(s.NATRules) == 0 {
		return s.PortForwards
	}
	out := slices.Clip(s.PortForwards)
	for _, r := range s.NATRules {
		if !r.Enabled || r.Exclude || (r.Type != "DNAT" && r.Type != "DESTINATION") {
			continue
		}
		f := r.PortForward
		if r.WANIngress != nil {
			if !*r.WANIngress {
				continue
			}
		} else if !r.ExternalNetwork && !s.isWANInterface(r.Interface) {
			if s.isInternalInterface(r.Interface) {
				continue
			}
			f.TargetUnknown = true
		}
		f.Kind, f.Name = "dnat", cmp.Or(r.Name, r.ID)
		if r.ID != "" {
			f.ID = "dnat:" + r.ID
		}
		out = append(out, f)
	}
	return out
}

// staticWANInterface recognizes slot names even when interface inventory is missing.
func staticWANInterface(ref string) bool {
	switch strings.ToLower(ref) {
	case "", "wan", "wan2", "both", "all":
		return true
	}
	return false
}

// isWANInterface accepts the gateway aliases and references to external networks.
func (s *Snapshot) isWANInterface(ref string) bool {
	if staticWANInterface(ref) {
		return true
	}
	for _, n := range s.Networks {
		if n.isWAN() && (strings.EqualFold(ref, n.ID) || strings.EqualFold(ref, n.Name)) {
			return true
		}
	}
	if s.Health != nil {
		return slices.ContainsFunc(s.Health.WANInterfaces, func(w WANInterface) bool { return w.matches(ref) })
	}
	return false
}

// isInternalInterface identifies non-WAN bindings even in older saved snapshots.
func (s *Snapshot) isInternalInterface(ref string) bool {
	return ref != "" && slices.ContainsFunc(s.Networks, func(n Network) bool {
		return !n.isWAN() && (strings.EqualFold(ref, n.ID) || strings.EqualFold(ref, n.Name))
	})
}

// Label identifies the kind of translation in operator-facing evidence.
func (p PortForward) Label() string {
	if p.AllPorts {
		return "1:1 NAT"
	}
	if p.Kind == "dnat" {
		return "DNAT"
	}
	return "Port forward"
}
