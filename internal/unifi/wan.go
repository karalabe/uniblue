// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package unifi

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	"github.com/karalabe/uniblue/internal/config"
)

// WANInterface describes one gateway internet connection.
type WANInterface struct {
	// Name is the stable gateway slot, either wan or wan2.
	Name string `json:"name"`
	// DisplayName is the controller's configured internet connection name.
	DisplayName string `json:"display_name,omitempty"`
	// IP is the address assigned by the upstream network.
	IP string `json:"ip,omitempty"`
	// Up reports whether the uplink is active.
	Up bool `json:"up"`
	// IfName identifies the physical gateway interface.
	IfName string `json:"ifname,omitempty"`
	// PortIdx is the gateway's physical port number.
	PortIdx int `json:"port_idx,omitempty"`
	// NetworkID identifies the WAN configuration in controller inventory.
	NetworkID string `json:"network_id,omitempty"`
}

// matches recognizes either the gateway slot or a controller network reference.
func (w WANInterface) matches(ref string) bool {
	return ref != "" && (strings.EqualFold(ref, w.Name) || strings.EqualFold(ref, w.DisplayName) || strings.EqualFold(ref, w.NetworkID) || strings.EqualFold(ref, w.IfName))
}

// IsBehindCGNAT reports upstream addresses without direct public reachability.
func (w WANInterface) IsBehindCGNAT() bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(w.IP))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || netip.MustParsePrefix("100.64.0.0/10").Contains(addr)
}

// ForwardWANInterfaces identifies the uplinks carrying a forward. A concrete WAN
// destination takes precedence, but one of the other address family carries nothing,
// and neither does an interface name that matches no slot. A slot keeps an empty IP
// when its address cannot establish the forward's scope, such as IPv4 for IPv6.
func (s *Snapshot) ForwardWANInterfaces(p PortForward) []WANInterface {
	var wans []WANInterface
	if s != nil && s.Health != nil {
		wans = s.Health.WANInterfaces
		if len(wans) == 0 && s.Health.WANIP != "" {
			wans = []WANInterface{{Name: "wan", IP: s.Health.WANIP, Up: true}}
		}
	}
	backend, _ := netip.ParseAddr(strings.TrimSpace(p.FwdIP))
	family := strings.ToLower(strings.TrimSpace(p.IPVersion))
	wantV6 := backend.Unmap().Is6() || family == "ipv6"
	both := !backend.IsValid() && (family == "both" || family == "ipv4_and_ipv6")
	if ip, err := netip.ParseAddr(strings.TrimSpace(p.DestinationIP)); err == nil && !ip.Unmap().IsUnspecified() {
		if ip.IsMulticast() || ip.Unmap().Is6() != wantV6 && (backend.IsValid() || family == "ipv4" || family == "ipv6") {
			return nil
		}
		for _, w := range wans {
			if addr, err := netip.ParseAddr(w.IP); err == nil && addr.Unmap() == ip.Unmap() {
				return []WANInterface{w}
			}
		}
		return []WANInterface{{Name: p.Interface, IP: ip.String(), Up: true}}
	}
	var active []WANInterface
	for _, w := range wans {
		addr, err := netip.ParseAddr(strings.TrimSpace(w.IP))
		if err != nil || addr.Unmap().IsUnspecified() || addr.IsMulticast() || addr.Unmap().Is6() != wantV6 || both {
			w.IP = ""
		}
		if w.matches(p.Interface) {
			return []WANInterface{w}
		}
		if w.Up {
			active = append(active, w)
		}
	}
	switch strings.ToLower(strings.TrimSpace(p.Interface)) {
	case "", "all", "both":
		return active
	default:
		return nil
	}
}

// ForwardWANAddressScope reports whether every uplink carrying the forward has a
// nonpublic address. One public address settles the scope as public, but does not
// prove reachability. Otherwise an uplink without a usable address leaves it unknown.
func (s *Snapshot) ForwardWANAddressScope(p PortForward) (nonpublic, known bool) {
	wans := s.ForwardWANInterfaces(p)
	known = len(wans) > 0
	for _, w := range wans {
		if w.IP == "" {
			known = false
		} else if !w.IsBehindCGNAT() {
			return false, true
		}
	}
	return known, known
}

type integrationWAN struct {
	// ID identifies the WAN configuration.
	ID string `json:"id"`
	// Name is the operator-assigned connection name.
	Name string `json:"name"`
}

// applyWANInterfaces joins uplink slots to their configurations by network group and
// ID. Integration list order can change independently of the slots. Pending and
// unadopted gateways carry no site traffic, so their uplinks stay out.
func (s *Snapshot) applyWANInterfaces(devices []rawDevice, configs []rawNetwork, wans []integrationWAN) {
	pending := make(map[string]bool)
	for _, d := range s.Devices {
		if mac := config.CanonicalMAC(d.MAC); mac != "" && d.IsUnadopted() {
			pending[mac] = true
		}
	}
	for _, d := range devices {
		if (Device{Adopted: d.Adopted, State: d.deviceState()}).IsUnadopted() || pending[config.CanonicalMAC(d.MAC)] {
			continue
		}
		for _, uplink := range []struct {
			slot, defaultName string
			port              *rawWANPort
		}{{"wan", "Internet 1", d.WAN1}, {"wan2", "Internet 2", d.WAN2}} {
			p := uplink.port
			if p == nil {
				continue
			}
			w := WANInterface{Name: uplink.slot, IP: p.IP, Up: p.Up, IfName: cmp.Or(p.IfName, p.Name), PortIdx: p.PortIdx}
			idx := slices.IndexFunc(configs, func(n rawNetwork) bool {
				return strings.EqualFold(w.Name, n.WANNetworkGroup) && (Network{Purpose: n.Purpose}).isWAN()
			})
			if idx < 0 {
				idx = slices.IndexFunc(configs, func(n rawNetwork) bool {
					return n.WANNetworkGroup == "" && (Network{Purpose: n.Purpose}).isWAN() && (strings.EqualFold(w.Name, n.Name) || strings.EqualFold(uplink.defaultName, n.Name))
				})
			}
			if idx >= 0 {
				n := configs[idx]
				w.DisplayName, w.NetworkID = n.Name, cmp.Or(n.ExternalID, n.ID)
			}
			idx = slices.IndexFunc(wans, func(row integrationWAN) bool { return row.ID != "" && strings.EqualFold(row.ID, w.NetworkID) })
			if idx < 0 {
				idx = slices.IndexFunc(wans, func(row integrationWAN) bool {
					return w.matches(row.Name) || (w.DisplayName == "" && strings.EqualFold(row.Name, uplink.defaultName))
				})
			}
			if idx >= 0 {
				w.DisplayName, w.NetworkID = wans[idx].Name, wans[idx].ID
			}
			if s.Health == nil {
				s.Health = new(SystemHealth)
			}
			s.Health.WANInterfaces = append(s.Health.WANInterfaces, w)
		}
	}
	if s.Health != nil {
		s.Health.WANInterfaces = UniqueWANInterfaces(s.Health.WANInterfaces)
		for _, w := range s.Health.WANInterfaces {
			if s.Health.WANIP == "" && w.IP != "" && (w.Name == "wan" || w.Up) {
				s.Health.WANIP = w.IP
			}
		}
	}
}

// UniqueWANInterfaces selects one observation per slot across redundant gateways.
// Active links with an address take precedence. Sorting ties by IP keeps the
// choice stable when the controller returns gateways in a different order.
func UniqueWANInterfaces(rows []WANInterface) []WANInterface {
	if len(rows) < 2 {
		return rows
	}
	rank := func(w WANInterface) int {
		switch {
		case w.Up && w.IP != "":
			return 0
		case w.IP != "":
			return 1
		case w.Up:
			return 2
		default:
			return 3
		}
	}
	rows = slices.Clone(rows)
	slices.SortFunc(rows, func(a, b WANInterface) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(rank(a), rank(b)), cmp.Compare(a.IP, b.IP))
	})
	return slices.CompactFunc(rows, func(a, b WANInterface) bool { return a.Name == b.Name })
}

// isWAN recognizes both classic WAN purposes and zone-based external networks.
func (n Network) isWAN() bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(n.Purpose)), "wan") || strings.EqualFold(strings.TrimSpace(n.ZoneName), "External")
}

// IsVPN identifies tunnel networks by their purpose or firewall zone.
func (n Network) IsVPN() bool {
	return strings.Contains(strings.ToLower(n.Purpose), "vpn") || strings.EqualFold(strings.TrimSpace(n.ZoneName), "VPN")
}

// IsThirdPartyGateway reports whether routing belongs to a router outside UniFi.
func (n Network) IsThirdPartyGateway() bool {
	switch strings.ToLower(strings.TrimSpace(n.Purpose)) {
	case "vlan-only", "third-party", "third_party", "third_party_gateway", "unmanaged":
		return true
	}
	return false
}

// IsLAN reports whether the network can participate in LAN-side UPnP configuration.
func (n Network) IsLAN() bool {
	return !n.isWAN() && !n.IsVPN() && !strings.EqualFold(strings.TrimSpace(n.ZoneName), "Gateway")
}

// lanUPnP interprets a missing LAN checkbox only on an actual legacy configuration row.
func (r rawNetwork) lanUPnP() *bool {
	if !(Network{Purpose: r.Purpose}).IsLAN() {
		return nil
	}
	return new(r.UPnPLanEnabled != nil && *r.UPnPLanEnabled)
}

// UPnPAppliesToNetwork reports whether a client could receive an automatic WAN
// mapping. Secure mode restricts a requesting client to mapping its own address.
func (s *Snapshot) UPnPAppliesToNetwork(n Network) bool {
	if s.SecuritySettings == nil || !s.SecuritySettings.UPnPEnabled {
		return false
	}
	if len(s.Networks) > 0 && !slices.ContainsFunc(s.Networks, func(lan Network) bool {
		return lan.IsLAN() && (lan.UPnPLanEnabled == nil || *lan.UPnPLanEnabled)
	}) {
		return false
	}
	return !s.SecuritySettings.UPnPSecureMode || n.UPnPLanEnabled == nil || *n.UPnPLanEnabled
}

// PreserveUnavailableUPnP restores LAN settings omitted by a failed network
// enrichment poll. Network IDs keep a renamed VLAN associated with its setting.
func (s *Snapshot) PreserveUnavailableUPnP(prev *Snapshot) {
	if prev == nil || s.Visibility == nil || !slices.ContainsFunc(s.Visibility.MissingFeeds, func(f string) bool {
		name, _, _ := strings.Cut(f, " ")
		return name == "network-enrichment"
	}) {
		return
	}
	byID := make(map[string]bool)
	for _, n := range prev.Networks {
		if n.ID != "" && n.UPnPLanEnabled != nil {
			byID[n.ID] = *n.UPnPLanEnabled
		}
	}
	for i, n := range s.Networks {
		if enabled, ok := byID[n.ID]; ok && n.UPnPLanEnabled == nil {
			s.Networks[i].UPnPLanEnabled = new(enabled)
		}
	}
}
