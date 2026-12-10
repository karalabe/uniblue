// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package unifi implements a minimal, read-only client for fetching topology,
// active clients, UniFi infrastructure inventory, port-forwarding and custom
// DNAT/1:1 NAT rules, Zone-Based Firewall policies, switch ACLs, Wi-Fi/PPSK
// configs, and site security telemetry across UniFi's Integration API v1,
// UniFi OS consoles (e.g., UDM/UCG/UDR/UX/EFG), and classic Network
// controllers (e.g., older Cloud Key Gen2 deployments).
package unifi

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/karalabe/uniblue/internal/config"
)

// Snapshot is a point-in-time inventory collected from a single UniFi site.
type Snapshot struct {
	// globalNetwork holds the independent v2 observation during a rest/setting outage.
	globalNetwork *globalNetworkConfig
	// globalNetworkUnavailable allows a previous v2 configuration to survive a transient outage.
	globalNetworkUnavailable bool

	// CollectedAt records when the snapshot was fetched from the controller.
	CollectedAt time.Time `json:"collected_at"`
	// ControllerTime is the first valid HTTP Date of this poll, so log cutoffs follow the
	// controller's clock. It stays zero when no response carried one.
	ControllerTime time.Time `json:"-"`

	// Site is the UniFi site name queried (typically "default").
	Site string `json:"site"`

	// ControllerType records which API flavor responded ("integration-v1", "unifi-os", or "classic").
	ControllerType string `json:"controller_type"`

	// Clients holds all currently active hosts reported by the controller.
	Clients []Client `json:"clients"`

	// Devices holds UniFi infrastructure gear (gateways, switches, access points, controllers, NVRs).
	Devices []Device `json:"devices"`

	// Networks holds the configured LANs and VLANs on the site.
	Networks []Network `json:"networks"`

	// PortForwards holds WAN-to-LAN port-forwarding rules configured on the gateway.
	PortForwards []PortForward `json:"port_forwards"`
	// NATRules holds custom gateway translations from the v2 NAT inventory.
	NATRules []NATRule `json:"nat_rules,omitempty"`

	// Zones holds UniFi Zone-Based Firewall zones when supported by the console.
	Zones []FirewallZone `json:"zones,omitempty"`

	// FirewallPolicies holds UniFi Zone-Based Firewall policies when supported
	// by the console.
	FirewallPolicies []FirewallPolicy `json:"firewall_policies,omitempty"`

	// WLANs holds configured Wi-Fi SSIDs and their security/isolation posture.
	WLANs []WLANConfig `json:"wlans,omitempty"`

	// RogueAPs holds neighboring/foreign BSSIDs observed by UniFi APs.
	RogueAPs []RogueAP `json:"rogue_aps,omitempty"`

	// SecuritySettings summarizes gateway, switch, and site security controls
	// (SSH, SNMP, UPnP, IDS/IPS, Honeypot, DNS Shield, Teleport, Guest Access,
	// and global switch/multicast settings) without retaining credentials.
	SecuritySettings *SiteSecuritySettings `json:"security_settings,omitempty"`

	// Health summarizes WAN status, active public IP, and live VPN sessions.
	Health *SystemHealth `json:"health,omitempty"`

	// KnownClients holds historical client records from rest/user for dormant
	// wakeup and wired/wireless medium-swap anomaly detection.
	KnownClients []HistoricalClient `json:"known_clients,omitempty"`

	// ScannerIPs lists the canonical addresses assigned to the scanner when this snapshot was collected.
	ScannerIPs []string `json:"scanner_ips,omitempty"`

	// RecentLogs holds recent security and admin activity events from the console.
	RecentLogs []ControllerLogEvent `json:"recent_logs,omitempty"`

	// SwitchACLs holds L2/L3 switch access control lists when exposed by the controller.
	SwitchACLs []SwitchACL `json:"switch_acls,omitempty"`
	// partialLiveACLs keeps the live custom rows of a partial table, so applying the
	// site supplement again merges with the controller's rows rather than its own.
	partialLiveACLs []SwitchACL

	// SwitchACLCoverage reports whether switch ACL telemetry is complete, partial,
	// unavailable from the controller API, or unsupported by a switch model.
	SwitchACLCoverage *SwitchACLCoverage `json:"switch_acl_coverage,omitempty"`

	// Visibility records which controller and site telemetry feeds were available
	// during this snapshot so isolation verdicts clearly distinguish "denied" from "unknown".
	Visibility *SiteVisibility `json:"visibility,omitempty"`

	// DynamicMappings holds active UPnP / NAT-PMP / PCP dynamic leases when available.
	DynamicMappings []DynamicPortMapping `json:"dynamic_mappings,omitempty"`

	// PublishedTunnels holds owner-declared outbound publishing tunnels (e.g., Cloudflare Tunnel, Tailscale Funnel).
	PublishedTunnels []PublishedTunnel `json:"published_tunnels,omitempty"`

	// ProxyRoutes holds owner-declared reverse proxy frontends and backend origins.
	ProxyRoutes []ProxyRoute `json:"proxy_routes,omitempty"`

	// BackupStatus holds owner-provided network backup freshness and last verified restore test.
	BackupStatus *BackupStatus `json:"backup_status,omitempty"`
}

// SwitchACL describes one L2/L3 switch access control rule enforced on a UniFi switch.
type SwitchACL struct {
	// unmergeable marks a malformed header or live selectors an export cannot reconcile.
	unmergeable bool

	// gaps identifies unreadable selectors independently of the reported coverage reason.
	gaps aclSelectorGaps

	// RuleType preserves the hardware ACL class ("MAC", "IPV4", or "IPV6") for MAC-before-IP evaluation.
	RuleType string `json:"rule_type,omitempty" yaml:"rule_type,omitempty"`

	// ID is the unique ACL rule identifier on the controller.
	ID string `json:"id" yaml:"id"`

	// Name is the human-readable ACL rule label.
	Name string `json:"name" yaml:"name"`

	// Enabled reports whether the ACL rule is actively enforced.
	Enabled bool `json:"enabled" yaml:"enabled"`

	// Index records the rule priority order within its hardware ACL class (lower evaluates first).
	Index int `json:"index" yaml:"index"`

	// Action is the rule verdict ("ALLOW", "BLOCK", "DROP", or "REJECT").
	Action string `json:"action" yaml:"action"`

	// IPVersion records the matched address family ("ipv4", "ipv6", or "both").
	IPVersion string `json:"ip_version,omitempty" yaml:"ip_version,omitempty"`

	// Protocol is the matched IP protocol ("all", "tcp", "udp", "tcp_udp", "icmp", or "icmpv6").
	Protocol string `json:"protocol,omitempty" yaml:"protocol,omitempty"`

	// Source constrains the initiating MAC, IP, network, or port selector.
	Source PolicyEndpoint `json:"source" yaml:"source"`

	// Destination constrains the target MAC, IP, network, or port selector.
	Destination PolicyEndpoint `json:"destination" yaml:"destination"`

	// DeviceMACs restricts enforcement to specific switch MAC addresses; empty applies to all switches.
	DeviceMACs []string `json:"device_macs,omitempty" yaml:"device_macs,omitempty"`

	// NetworkIDs scopes a MAC ACL to specific UniFi network IDs; empty applies across networks.
	NetworkIDs []string `json:"network_ids,omitempty" yaml:"network_ids,omitempty"`
}

// aclSelectorGaps records which live filters a matching export can supply.
type aclSelectorGaps struct {
	source, destination         aclEndpointGaps
	protocol, devices, networks bool
}

// aclEndpointGaps distinguishes an unreadable target from an unreadable port filter.
type aclEndpointGaps struct{ target, ports, absent bool }

// SortedSelectors returns a rule with canonical MAC addresses and ordered selector lists.
func (a SwitchACL) SortedSelectors() SwitchACL {
	sorted := func(v []string) []string { return slices.Sorted(slices.Values(v)) }
	macs := func(v []string) []string {
		v = slices.Clone(v)
		for i := range v {
			v[i] = config.CanonicalMAC(v[i])
		}
		slices.Sort(v)
		return v
	}
	for _, ep := range []*PolicyEndpoint{&a.Source, &a.Destination} {
		ep.IPs, ep.NetworkIDs, ep.MACs = sorted(ep.IPs), sorted(ep.NetworkIDs), macs(ep.MACs)
		ep.GroupNames = sorted(ep.GroupNames)
		ep.GroupMembers = maps.Clone(ep.GroupMembers)
		for group, members := range ep.GroupMembers {
			ep.GroupMembers[group] = sorted(members)
		}
		ep.Ports = slices.Sorted(slices.Values(ep.Ports))
		ep.PortRanges = slices.SortedFunc(slices.Values(ep.PortRanges), func(a, b PortRange) int {
			return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.End, b.End))
		})
	}
	a.DeviceMACs, a.NetworkIDs = macs(a.DeviceMACs), sorted(a.NetworkIDs)
	return a
}

// SwitchACLCoverage records whether switch ACL evidence was collected for a site.
type SwitchACLCoverage struct {
	// Status reports collection completeness ("complete", "partial", "unavailable", or "unsupported-model").
	Status string `json:"status" yaml:"status"`

	// Reason explains why switch ACL coverage is not complete, when applicable.
	Reason string `json:"reason,omitempty" yaml:"reason,omitempty"`
	// CustomTableComplete marks partial coverage whose custom rules are complete, so
	// only the built-in isolation rules are unverified.
	CustomTableComplete bool `json:"custom_table_complete,omitempty" yaml:"custom_table_complete,omitempty"`
}

// SiteVisibility tracks per-site telemetry completeness across controller feeds.
type SiteVisibility struct {
	// networkIDs preserves site-local aliases when legacy enrichment is temporarily unavailable.
	networkIDs aliases
	// DeniedPolicyFeeds lists optional policy tables the controller refused to disclose.
	DeniedPolicyFeeds []string `json:"denied_policy_feeds,omitempty" yaml:"denied_policy_feeds,omitempty"`
	// ActiveTrafficRules counts enabled user Traffic Rules.
	ActiveTrafficRules int `json:"active_traffic_rules,omitempty" yaml:"active_traffic_rules,omitempty"`
	// ActiveTrafficAllowRules counts Traffic Rules that can permit traffic.
	ActiveTrafficAllowRules int `json:"active_traffic_allow_rules,omitempty" yaml:"active_traffic_allow_rules,omitempty"`
	// ActiveTrafficRoutes counts enabled policy-based routes.
	ActiveTrafficRoutes int `json:"active_traffic_routes,omitempty" yaml:"active_traffic_routes,omitempty"`
	// ActiveObjectPolicies counts enabled Object-Oriented Network policies.
	ActiveObjectPolicies int `json:"active_object_policies,omitempty" yaml:"active_object_policies,omitempty"`
	// ActiveLegacyFirewallRules counts enabled user-defined legacy firewall rules.
	ActiveLegacyFirewallRules int `json:"active_legacy_firewall_rules,omitempty" yaml:"active_legacy_firewall_rules,omitempty"`

	// ControllerVersion records the reported UniFi Network controller version, if known.
	ControllerVersion string `json:"controller_version,omitempty" yaml:"controller_version,omitempty"`

	// APIMode records the active controller API flavor ("integration-v1", "unifi-os", or "classic").
	APIMode string `json:"api_mode,omitempty" yaml:"api_mode,omitempty"`

	// GatewayPoliciesAvailable reports whether a complete zone and policy observation is available within the grace window.
	GatewayPoliciesAvailable bool `json:"gateway_policies_available" yaml:"gateway_policies_available"`

	// SwitchACLsAvailable reports whether switch ACL visibility was obtained from
	// the controller endpoint without error or from a complete site supplement.
	SwitchACLsAvailable bool `json:"switch_acls_available" yaml:"switch_acls_available"`
	// SwitchACLsSupplemented reports that the site supplement supplied ACL rows or coverage.
	SwitchACLsSupplemented bool `json:"switch_acls_supplemented,omitempty" yaml:"switch_acls_supplemented,omitempty"`

	// WLANsAvailable reports whether Wi-Fi SSID configuration was retrieved cleanly.
	WLANsAvailable bool `json:"wlans_available" yaml:"wlans_available"`

	// SettingsAvailable reports whether site security settings (/rest/setting) were retrieved.
	SettingsAvailable bool `json:"settings_available" yaml:"settings_available"`

	// SettingsFetchOutage distinguishes a failed request from denied or missing settings.
	SettingsFetchOutage bool `json:"-" yaml:"-"`

	// NetworkEnrichmentOutage reports a transient failure to retrieve legacy network aliases.
	NetworkEnrichmentOutage bool `json:"-" yaml:"-"`

	// SiteSettingsIncomplete reports a transient failure to fetch global network settings
	// or to resolve a settings reference using legacy network aliases.
	SiteSettingsIncomplete bool `json:"site_settings_incomplete,omitempty" yaml:"site_settings_incomplete,omitempty"`

	// HealthAvailable reports whether the controller supplied site health telemetry.
	HealthAvailable bool `json:"health_available" yaml:"health_available"`

	// VPNAvailable reports whether live VPN connection telemetry was retrieved cleanly.
	VPNAvailable bool `json:"vpn_available" yaml:"vpn_available"`

	// PortForwardsAvailable reports whether static WAN port-forward rules were retrieved cleanly.
	PortForwardsAvailable bool `json:"port_forwards_available" yaml:"port_forwards_available"`
	// NATRulesAvailable reports whether custom translations are known, including unsupported controllers.
	NATRulesAvailable bool `json:"nat_rules_available" yaml:"nat_rules_available"`

	// PortProfilesAvailable reports whether switch port profiles (/rest/portconf) were retrieved cleanly.
	PortProfilesAvailable bool `json:"port_profiles_available" yaml:"port_profiles_available"`

	// DHCPAvailable reports whether at least one network exposed DHCP pool bounds.
	DHCPAvailable bool `json:"dhcp_available" yaml:"dhcp_available"`

	// MDNSReflectorKnown reports whether at least one network exposed its mDNS reflection setting.
	MDNSReflectorKnown bool `json:"mdns_reflector_known" yaml:"mdns_reflector_known"`

	// MissingFeeds lists human-readable descriptions of every unavailable or partial telemetry feed.
	MissingFeeds []string `json:"missing_feeds,omitempty" yaml:"missing_feeds,omitempty"`
}

// DynamicPortMapping captures one live UPnP / NAT-PMP / PCP dynamic NAT lease.
type DynamicPortMapping struct {
	// Protocol identifies the dynamic mapping protocol ("upnp", "natpmp", or "pcp").
	Protocol string `json:"protocol" yaml:"protocol"`

	// Transport specifies the forwarded L4 transport ("tcp" or "udp").
	Transport string `json:"transport" yaml:"transport"`

	// ExtPort is the external WAN port opened by the dynamic lease.
	ExtPort int `json:"ext_port" yaml:"ext_port"`

	// InternalIP is the internal LAN destination IP address receiving mapped traffic.
	InternalIP string `json:"internal_ip" yaml:"internal_ip"`

	// IntPort is the internal LAN destination port receiving mapped traffic.
	IntPort int `json:"int_port" yaml:"int_port"`

	// OwnerIP is the LAN client IP that requested the mapping, if known.
	OwnerIP string `json:"owner_ip,omitempty" yaml:"owner_ip,omitempty"`

	// Source optionally restricts the allowed remote WAN source address for the lease.
	Source string `json:"source,omitempty" yaml:"source,omitempty"`

	// Approved marks an operator-approved dynamic lease (such as a game console) to skip alerting.
	Approved bool `json:"approved,omitempty" yaml:"approved,omitempty"`

	// ExpiresAt records when the dynamic lease expires (UTC), if bounded.
	ExpiresAt *time.Time `json:"expires_at,omitempty" yaml:"expires_at,omitempty"`
}

// PublishedTunnel captures one owner-declared outbound publishing tunnel route.
type PublishedTunnel struct {
	// Provider names the tunnel service (e.g., "cloudflare-tunnel", "tailscale-funnel", "ngrok").
	Provider string `json:"provider" yaml:"provider"`

	// Hostname is the public DNS hostname exposed by the tunnel.
	Hostname string `json:"hostname" yaml:"hostname"`

	// BackendIP is the internal LAN origin IP address reached through the tunnel.
	BackendIP string `json:"backend_ip" yaml:"backend_ip"`

	// BackendPort is the internal TCP port reached through the tunnel.
	BackendPort int `json:"backend_port" yaml:"backend_port"`

	// BackendRole optionally describes the origin service role (e.g., "admin", "web").
	BackendRole string `json:"backend_role,omitempty" yaml:"backend_role,omitempty"`

	// AccessPolicy records upstream tunnel access enforcement ("authenticated", "public", "none", or "" for unknown).
	AccessPolicy string `json:"access_policy,omitempty" yaml:"access_policy,omitempty"`

	// AdminEndpoint marks whether the published backend exposes an administrative interface.
	AdminEndpoint bool `json:"admin_endpoint,omitempty" yaml:"admin_endpoint,omitempty"`
}

// ProxyRoute captures one owner-declared reverse proxy virtual host and origin backend.
// FrontendAuth and BackendAuth are pointers so omitted fields remain unknown rather
// than being treated as unauthenticated.
type ProxyRoute struct {
	// ProxyIP is the LAN IP address of the reverse proxy server terminating the route.
	ProxyIP string `json:"proxy_ip" yaml:"proxy_ip"`

	// Hostname is the virtual host DNS name served by the reverse proxy.
	Hostname string `json:"hostname" yaml:"hostname"`

	// PublicExposed reports whether the reverse proxy route is reachable from the public internet.
	PublicExposed bool `json:"public_exposed" yaml:"public_exposed"`

	// FrontendAuth reports whether the reverse proxy enforces authentication before forwarding (nil means unknown).
	FrontendAuth *bool `json:"frontend_auth,omitempty" yaml:"frontend_auth,omitempty"`

	// BackendIP is the internal origin IP address receiving proxied traffic.
	BackendIP string `json:"backend_ip" yaml:"backend_ip"`

	// BackendPort is the internal TCP port of the origin service.
	BackendPort int `json:"backend_port" yaml:"backend_port"`

	// BackendAuth reports whether the origin backend enforces its own authentication (nil means unknown).
	BackendAuth *bool `json:"backend_auth,omitempty" yaml:"backend_auth,omitempty"`

	// AdminVHost marks whether this virtual host exposes an internal administrative console.
	AdminVHost bool `json:"admin_vhost,omitempty" yaml:"admin_vhost,omitempty"`
}

// BackupStatus records owner-supplied controller backup and restore-test freshness.
type BackupStatus struct {
	// LastBackupAt records when the most recent controller configuration backup completed.
	LastBackupAt *time.Time `json:"last_backup_at,omitempty" yaml:"last_backup_at,omitempty"`

	// LastRestoreTestAt records when a backup restore was last verified.
	LastRestoreTestAt *time.Time `json:"last_restore_test_at,omitempty" yaml:"last_restore_test_at,omitempty"`

	// Scope optionally labels what the backup covers (e.g., "console", "network").
	Scope string `json:"scope,omitempty" yaml:"scope,omitempty"`

	// BackupHealthy reports whether the automated backup job is currently succeeding.
	BackupHealthy bool `json:"backup_healthy" yaml:"backup_healthy"`
}

// PortHintsByIP collects concrete destination TCP ports explicitly referenced
// for specific internal IPs by UniFi port forwards and ALLOW firewall policies.
// Wide ranges (>16 ports) are ignored so catch-all rules never trigger bulky scans.
func (s *Snapshot) PortHintsByIP() map[string][]int {
	if s == nil {
		return nil
	}
	const maxHintRange = 16
	byIP := make(map[string]map[int]struct{})
	add := func(ip string, port int) {
		ip = strings.TrimSpace(ip)
		if ip == "" || port < 1 || port > 65535 {
			return
		}
		if byIP[ip] == nil {
			byIP[ip] = make(map[int]struct{})
		}
		byIP[ip][port] = struct{}{}
	}

	for _, pf := range s.AllWANForwards() {
		if !pf.Enabled || pf.TargetUnknown || pf.FwdIP == "" {
			continue
		}
		// Only seed ports that include TCP (skip pure UDP forwards such as WireGuard).
		if pf.Proto != "" && strings.EqualFold(pf.Proto, "udp") {
			continue
		}
		for _, p := range pf.ExpandFwdPorts(maxHintRange) {
			add(pf.FwdIP, p)
		}
	}

	for _, pol := range s.FirewallPolicies {
		if !pol.Enabled || !strings.EqualFold(pol.Action, "ALLOW") {
			continue
		}
		if strings.EqualFold(pol.Protocol, "udp") || strings.EqualFold(pol.Protocol, "icmp") {
			continue
		}
		if len(pol.Destination.IPs) == 0 || len(pol.Destination.Ports) == 0 {
			continue
		}
		for _, ip := range pol.Destination.IPs {
			for _, p := range pol.Destination.Ports {
				add(ip, p)
			}
		}
	}

	if len(byIP) == 0 {
		return nil
	}
	out := make(map[string][]int, len(byIP))
	for ip, set := range byIP {
		ports := make([]int, 0, len(set))
		for p := range set {
			ports = append(ports, p)
		}
		out[ip] = ports
	}
	return out
}

// UniquePortForwardName reports whether a name identifies exactly one enabled rule.
func (s *Snapshot) UniquePortForwardName(name string) bool {
	var matches int
	for _, pf := range s.AllWANForwards() {
		if pf.Enabled && strings.EqualFold(pf.Name, name) {
			matches++
		}
	}
	return matches == 1
}

// expandPortSpec expands a UniFi port spec ("443", "80,443", "9000-9002") into
// concrete port numbers, skipping ranges wider than maxRange.
func expandPortSpec(spec string, maxRange int) []int {
	var ports []int
	for _, token := range strings.Split(spec, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if startStr, endStr, ok := strings.Cut(token, "-"); ok {
			start, err1 := strconv.Atoi(strings.TrimSpace(startStr))
			end, err2 := strconv.Atoi(strings.TrimSpace(endStr))
			if err1 == nil && err2 == nil && start >= 1 && end <= 65535 && end >= start && (end-start+1) <= maxRange {
				for p := start; p <= end; p++ {
					ports = append(ports, p)
				}
			}
			continue
		}
		if single, err := strconv.Atoi(token); err == nil && single >= 1 && single <= 65535 {
			ports = append(ports, single)
		}
	}
	return ports
}

// Client represents a connected endpoint on the local network as observed by
// UniFi (laptops, servers, IoT appliances, cameras, etc.).
type Client struct {
	// drawerSuffix distinguishes records that share a MAC-less drawer address.
	drawerSuffix string

	// ID is the controller's inventory identifier when available.
	ID string `json:"id,omitempty"`

	// MAC is the normalized lowercase hardware address of the client.
	MAC string `json:"mac"`

	// IP is the client's current IPv4 address on the LAN.
	IP string `json:"ip"`

	// IPv6 holds any IPv6 addresses reported for this client by UniFi or local discovery.
	IPv6 []string `json:"ipv6,omitempty"`

	// Hostname is the DHCP or DNS hostname reported by the client.
	Hostname string `json:"hostname"`

	// Name is the user-assigned alias in UniFi, if any.
	Name string `json:"name"`

	// OUI is the hardware vendor inferred by UniFi from the MAC prefix.
	OUI string `json:"oui"`

	// NetworkID links the client back to its Network entry in the snapshot.
	NetworkID string `json:"network_id"`

	// NetworkName is the human-readable VLAN/network name resolved from Networks.
	NetworkName string `json:"network_name"`

	// VLAN is the numeric 802.1Q VLAN tag (empty or "0" for the untagged default LAN).
	VLAN string `json:"vlan"`

	// ClientType identifies the wired, wireless, VPN, or Teleport attachment.
	ClientType string `json:"client_type,omitempty"`
	// IsGuest reports whether the controller marks this station as a guest.
	IsGuest bool `json:"is_guest,omitempty"`
	// Authorized records guest authorization when the controller reports it.
	Authorized *bool `json:"authorized,omitempty"`
	// Blocked reports whether the controller blocks the client.
	Blocked bool `json:"blocked,omitempty"`
	// VirtualNetworkOverrideID identifies the network selected by an enabled client override.
	VirtualNetworkOverrideID string `json:"virtual_network_override_id,omitempty"`

	// IsWired reports whether the client is connected over Ethernet rather than Wi-Fi.
	IsWired bool `json:"is_wired"`

	// ESSID is the Wi-Fi network SSID for wireless clients, when reported.
	ESSID string `json:"essid,omitempty"`

	// SwitchMAC is the MAC address of the parent UniFi switch for wired clients.
	SwitchMAC string `json:"switch_mac,omitempty"`

	// SwitchPort is the physical switch port index for wired clients.
	SwitchPort int `json:"switch_port,omitempty"`

	// APMAC is the MAC address of the parent UniFi access point for wireless clients.
	APMAC string `json:"ap_mac,omitempty"`

	// TxBytes is total bytes transmitted by the client (wired or wireless).
	TxBytes int64 `json:"tx_bytes,omitempty"`

	// RxBytes is total bytes received by the client (wired or wireless).
	RxBytes int64 `json:"rx_bytes,omitempty"`

	// FirstSeen is the Unix timestamp (seconds) when UniFi first observed this MAC.
	FirstSeen int64 `json:"first_seen,omitempty"`

	// LastSeen is the Unix timestamp (seconds) when UniFi last observed this MAC.
	LastSeen int64 `json:"last_seen,omitempty"`
}

// AssociatedAPs identifies radios confirmed active by a current wireless station.
func (s *Snapshot) AssociatedAPs() map[string]bool {
	aps := make(map[string]bool)
	for _, cl := range s.Clients {
		if !cl.IsWired && !cl.IsVPNClient() && cl.APMAC != "" {
			aps[config.CanonicalMAC(cl.APMAC)] = true
		}
	}
	return aps
}

// SitePostureAnchor returns the adopted gateway or the first adopted device that can
// own site-wide settings in the dashboard and finding history.
func (s *Snapshot) SitePostureAnchor() Device {
	first := Device{Name: "UniFi Gateway"}
	for _, d := range s.Devices {
		if d.IsGateway() && !d.IsUnadopted() {
			return d
		}
		if first.MAC == "" && d.MAC != "" && !d.IsUnadopted() {
			first = d
		}
	}
	return first
}

// IsVPNClient reports whether the client connects through a VPN tunnel.
func (c Client) IsVPNClient() bool {
	return c.ClientType == "vpn" || c.ClientType == "teleport"
}

// HostEntityID identifies the client's dashboard drawer.
func (c Client) HostEntityID() string {
	if mac := strings.ToLower(strings.TrimSpace(c.MAC)); mac != "" {
		return "host:" + mac
	}
	return "host:ip/" + c.PrimaryIP() + c.drawerSuffix
}

// AssignHostDrawers qualifies colliding address-based IDs with the controller ID.
// Rows without a unique controller ID use their position within the collision.
func AssignHostDrawers(clients []Client) {
	groups := make(map[string][]*Client)
	for i := range clients {
		c := &clients[i]
		if strings.TrimSpace(c.MAC) == "" {
			c.drawerSuffix = ""
			ip := strings.ToLower(c.PrimaryIP())
			groups[ip] = append(groups[ip], c)
		}
	}
	for _, group := range groups {
		if len(group) < 2 {
			continue
		}
		counts := make(map[string]int)
		for _, c := range group {
			counts[strings.ToLower(c.ID)]++
		}
		for i, c := range group {
			if c.ID != "" && counts[strings.ToLower(c.ID)] == 1 {
				c.drawerSuffix = "/" + url.PathEscape(c.ID)
			} else {
				c.drawerSuffix = "/row/" + strconv.Itoa(i+1)
			}
		}
	}
}

// DisplayName returns the most readable identifier available for a client,
// preferring the user-assigned UniFi name over hostname, IP, and finally MAC.
func (c Client) DisplayName() string {
	switch {
	case c.Name != "":
		return c.Name
	case c.Hostname != "":
		return c.Hostname
	case c.IP != "":
		return c.IP
	case len(c.IPv6) > 0 && strings.TrimSpace(c.IPv6[0]) != "":
		return strings.TrimSpace(c.IPv6[0])
	default:
		return c.MAC
	}
}

// PrimaryIP returns the preferred routable IP address for probing and lookup:
// IPv4 when present, otherwise the first non-link-local IPv6 address, falling
// back to any non-empty IPv6 address.
func (c Client) PrimaryIP() string {
	if ip := strings.TrimSpace(c.IP); ip != "" {
		return ip
	}
	fallback := ""
	for _, raw := range c.IPv6 {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if fallback == "" {
			fallback = ip
		}
		if !strings.HasPrefix(strings.ToLower(ip), "fe80:") {
			return ip
		}
	}
	return fallback
}

// AllIPs returns every deduplicated non-empty IPv4 and IPv6 address known for
// the client, with IPv4 first when present.
func (c Client) AllIPs() []string {
	var out []string
	seen := make(map[string]struct{}, 1+len(c.IPv6))
	add := func(raw string) {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			return
		}
		key := strings.ToLower(ip)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, ip)
	}
	add(c.IP)
	for _, ip6 := range c.IPv6 {
		add(ip6)
	}
	return out
}

// Device represents a piece of Ubiquiti infrastructure managed by the site
// (gateway, switch, AP, Network controller, or video recorder).
type Device struct {
	// ID is the controller's inventory identifier when available.
	ID string `json:"id,omitempty"`

	// MAC is the device's hardware address.
	MAC string `json:"mac"`

	// IP is the management IP address of the UniFi device.
	IP string `json:"ip"`

	// Name is the friendly name configured in UniFi.
	Name string `json:"name"`

	// Model is the UniFi hardware model code (e.g., "UDMPRO", "U6-Pro").
	Model string `json:"model"`

	// Type categorizes the device (e.g., "udm", "usw", "uap").
	Type string `json:"type"`

	// State is the normalized device connection or adoption state.
	State string `json:"state,omitempty"`
	// Adopted records whether the controller has adopted the device, when reported.
	Adopted *bool `json:"adopted,omitempty"`

	// Version is the currently installed firmware version string.
	Version string `json:"version"`

	// Upgradable reports whether the controller knows of a newer firmware release.
	Upgradable bool `json:"upgradable"`
	// FirmwareStatusKnown reports whether the controller supplied its update status.
	FirmwareStatusKnown bool `json:"firmware_status_known,omitempty"`

	// SupportsGlobalACLs reports hardware support for the built-in switch ACLs.
	// A nil value means the controller omitted switch capabilities.
	SupportsGlobalACLs *bool `json:"supports_global_acls,omitempty"`

	// SupportsCustomMACACLs reports hardware support for custom MAC ACLs when known.
	SupportsCustomMACACLs *bool `json:"supports_custom_mac_acls,omitempty"`

	// SupportsCustomIPACLs reports hardware support for custom IPv4 and IPv6 ACLs when known.
	SupportsCustomIPACLs *bool `json:"supports_custom_ip_acls,omitempty"`

	// SupportsL3Routing reports hardware support for routed interfaces when known.
	SupportsL3Routing *bool `json:"supports_l3_routing,omitempty"`

	// UplinkMAC is the parent UniFi device MAC discovered via LLDP, if any.
	UplinkMAC string `json:"uplink_mac,omitempty"`

	// UplinkType records the controller's wired or wireless uplink medium.
	UplinkType string `json:"uplink_type,omitempty"`

	// UplinkName is the parent UniFi device display name, if reported.
	UplinkName string `json:"uplink_name,omitempty"`

	// UplinkPort is the remote port number on the parent switch/gateway.
	UplinkPort int `json:"uplink_port,omitempty"`

	// Ports holds the physical Ethernet/SFP port table (merged with port_overrides)
	// for UniFi switches, gateways, and In-Wall APs.
	Ports []SwitchPort `json:"ports,omitempty"`

	// BSSIDs holds the exact wireless radio BSSIDs advertised by this UniFi AP
	// (extracted from stat/device vap_table) for exact evil-twin matching.
	BSSIDs []string `json:"bssids,omitempty"`

	// BroadcastSSIDs lists active client-facing SSIDs. Nil means broadcast names were unavailable.
	BroadcastSSIDs []string `json:"broadcast_ssids,omitzero"`
	// BroadcastWLANIDs identifies the WLAN configurations behind those SSIDs.
	BroadcastWLANIDs []string `json:"broadcast_wlan_ids,omitempty"`
}

// gatewayFamily distinguishes integrated consoles from standalone routers.
func gatewayFamily(kind string) string {
	switch kind {
	case "udm", "udr", "udr7", "udw", "ucg", "ux", "ux7", "efg":
		return "console"
	case "uxg", "ugw", "usg":
		return "standalone"
	case "gateway", "router":
		return "gateway"
	}
	return ""
}

// deviceType resolves the role assigned by the controller. Express hardware
// can serve as either a gateway or an AP, depending on how it was adopted.
func deviceType(kind, model string) string {
	kind = strings.ToLower(strings.TrimSpace(kind))
	switch kind {
	case "uck":
		// Legacy controllers also use the Cloud Key type for Protect recorders.
		if inferDeviceTypeFromModel(model) == "nvr" {
			return "nvr"
		}
		return "uck"
	case "controller", "console", "cloud key":
		return "uck"
	case "usw", "switch", "core switch", "core-switch", "edge switch", "edge-switch":
		return "usw"
	case "uap", "ap", "access point", "access-point":
		return "uap"
	case "unvr", "envr", "nvr":
		return "nvr"
	}
	if gatewayFamily(kind) != "" {
		return kind
	}
	return firstNonEmpty(inferDeviceTypeFromModel(model), kind)
}

// IsGateway reports whether the device serves as a UniFi router.
func (d Device) IsGateway() bool {
	return gatewayFamily(deviceType(d.Type, d.Model)) != ""
}

// HostsNetworkController reports whether the device can host Network in its assigned role.
func (d Device) HostsNetworkController() bool {
	kind := deviceType(d.Type, d.Model)
	return kind == "uck" || gatewayFamily(kind) == "console"
}

// InfraRole identifies the infrastructure function of this device.
func (d Device) InfraRole() string {
	kind := deviceType(d.Type, d.Model)
	switch kind {
	case "usw":
		return "Switch"
	case "uap":
		return "AP"
	case "uck":
		return "Controller"
	case "nvr":
		return "NVR"
	}
	if gatewayFamily(kind) != "" {
		return "Gateway"
	}
	return ""
}

// IsOffline reports an explicit disconnect or adoption failure.
func (d Device) IsOffline() bool {
	return d.State == "offline" || d.State == "adoption_failed"
}

// IsUnadopted reports whether inventory explicitly excludes the device from managed service.
func (d Device) IsUnadopted() bool {
	return d.Adopted != nil && !*d.Adopted || d.State == "pending" || d.State == "adopting" || d.State == "adoption_failed"
}

// SwitchPort describes one physical Ethernet or SFP port on a UniFi switch,
// gateway, or In-Wall AP, combining live link telemetry with configured VLAN,
// PoE, isolation, and MAC port-security settings.
type SwitchPort struct {
	// A reported enable flag remains authoritative during a profile feed outage.
	enableOverride *bool
	// profiles retains the read-only controller definitions shared by this snapshot.
	profiles map[string]rawPortConf
	// An unresolved port can apply a cached profile to its current device settings.
	unresolved *unresolvedSwitchPort
	// PortIdx is the 1-based physical port number.
	PortIdx int `json:"port_idx"`

	// Name is the user-assigned or default port label (e.g., "Port 1", "SFP+ 2").
	Name string `json:"name"`

	// Enabled reports whether the port is administratively enabled (not disabled/off).
	Enabled bool `json:"enabled"`

	// Up reports whether a physical Ethernet/SFP link is currently active.
	Up bool `json:"up"`

	// Speed is the negotiated link rate in Mbps (0 when link is down).
	Speed int `json:"speed"`
	// MaxSpeedMbps is the rated port speed when the controller reports it.
	MaxSpeedMbps int `json:"max_speed_mbps,omitempty"`

	// Media is the physical port type (e.g., "GE", "2.5GE", "SFP", "SFP+").
	Media string `json:"media,omitempty"`

	// IsUplink reports whether UniFi marks this port as the device's upstream link.
	IsUplink bool `json:"is_uplink,omitempty"`

	// IsWAN reports whether this port serves a WAN internet interface.
	IsWAN bool `json:"is_wan,omitempty"`

	// OpMode is the UniFi port operation mode ("switch", "off", "mirror", "aggregate").
	OpMode string `json:"op_mode,omitempty"`

	// Dot1XCtrl is the configured port authentication mode.
	Dot1XCtrl string `json:"dot1x_ctrl,omitempty"`
	// Dot1XStatus is the live authentication state reported by the switch.
	Dot1XStatus string `json:"dot1x_status,omitempty"`
	// VoiceNetworkID identifies the tagged voice network advertised to phones.
	VoiceNetworkID string `json:"voice_network_id,omitempty"`
	// VoiceNetworkName is the resolved voice network name.
	VoiceNetworkName string `json:"voice_network_name,omitempty"`
	// STPPortMode reports whether STP is enabled when the controller supplies a setting.
	STPPortMode *bool `json:"stp_port_mode,omitempty"`
	// MirrorPortIdx identifies the source copied to this mirror destination.
	MirrorPortIdx int `json:"mirror_port_idx,omitempty"`
	// AggregateNumPorts counts the links configured on the primary aggregate port.
	AggregateNumPorts int `json:"aggregate_num_ports,omitempty"`
	// AggregatedBy identifies the primary port when the switch supplies its number.
	AggregatedBy int `json:"aggregated_by,omitempty"`
	// IsLAGMember identifies a secondary link even when its primary port number is unknown.
	IsLAGMember bool `json:"is_lag_member,omitempty"`

	// Forward is the UniFi VLAN forwarding mode ("all", "native", "customize", "disabled").
	Forward string `json:"forward,omitempty"`

	// TaggedVLANMgmt is UniFi's explicit tagged-VLAN mode ("auto", "block_all", "custom").
	TaggedVLANMgmt string `json:"tagged_vlan_mgmt,omitempty"`

	// TaggedVLANUnknown reports that the effective tagged VLAN set was unavailable.
	TaggedVLANUnknown bool `json:"tagged_vlan_unknown,omitempty"`

	// TaggedNetworkIDs lists networks included in a custom tagged VLAN list.
	TaggedNetworkIDs []string `json:"-"`

	// ExcludedNetworkIDs lists networks excluded from a tagged trunk.
	ExcludedNetworkIDs []string `json:"-"`

	// NativeNetworkID is the configured native/untagged network ID (empty = default LAN).
	NativeNetworkID string `json:"native_network_id,omitempty"`

	// NativeNetworkName is the resolved human-readable native VLAN/network name.
	NativeNetworkName string `json:"native_network_name,omitempty"`

	// PortConfID is the UniFi switch port profile ID assigned to this port, if any.
	PortConfID string `json:"port_conf_id,omitempty"`

	// ProfileManaged reports whether this port's VLAN, forwarding, PoE, isolation,
	// or port-security settings are governed by its referenced port profile rather
	// than manual per-port overrides.
	ProfileManaged bool `json:"profile_managed,omitempty"`

	// ProfileAuto reports that the assigned profile takes precedence over port settings.
	ProfileAuto bool `json:"profile_auto,omitempty"`

	// PoEEnabled reports whether PoE power is currently being delivered on this port.
	PoEEnabled bool `json:"poe_enabled,omitempty"`

	// PoEMode is the configured PoE mode ("auto", "off", "passthrough", etc.).
	PoEMode string `json:"poe_mode,omitempty"`

	// PoEPower is the live power draw in watts when PoE is active.
	PoEPower string `json:"poe_power,omitempty"`

	// PoEPowerWatts is the numeric PoE draw in watts parsed from PoEPower.
	PoEPowerWatts float64 `json:"poe_power_watts,omitempty"`

	// PortSecurityEnabled reports whether MAC address allowlisting is enforced.
	PortSecurityEnabled bool `json:"port_security_enabled,omitempty"`

	// PortSecurityUnknown reports that the controller did not confirm the MAC restriction setting.
	PortSecurityUnknown bool `json:"port_security_unknown,omitempty"`

	// PortSecurityMACs lists explicitly allowed MAC addresses when port security is enabled.
	PortSecurityMACs []string `json:"port_security_macs,omitempty"`

	// TrustedPortMAC is the canonical MAC address bound by UniFi Device Lock.
	TrustedPortMAC string `json:"trusted_port_mac,omitempty"`

	// TrustedPortStatus is the switch's lowercase runtime status for the bound device.
	TrustedPortStatus string `json:"trusted_port_status,omitempty"`

	// Isolation reports whether L2 port isolation is enabled on this port.
	Isolation bool `json:"isolation,omitempty"`

	// IsolationUnknown reports that the port inherits its settings from a port
	// profile whose definition was missing from the snapshot, so the effective
	// L2 isolation setting could not be determined.
	IsolationUnknown bool `json:"isolation_unknown,omitempty"`

	// MACTableCount is the number of active MAC addresses learned on this port.
	MACTableCount int `json:"mac_table_count,omitempty"`

	// STPState is the Spanning Tree state ("forwarding", "discarding", "blocking", "disabled").
	STPState string `json:"stp_state,omitempty"`

	// STPStateChanges counts STP topology transitions on this port.
	STPStateChanges int `json:"stp_state_changes,omitempty"`

	// RXErrors counts receive frame errors on this port.
	RXErrors int64 `json:"rx_errors,omitempty"`

	// TXErrors counts transmit frame errors on this port.
	TXErrors int64 `json:"tx_errors,omitempty"`

	// RXDropped counts dropped inbound packets on this port.
	RXDropped int64 `json:"rx_dropped,omitempty"`

	// TXDropped counts dropped outbound packets on this port.
	TXDropped int64 `json:"tx_dropped,omitempty"`
}

// RestorePortProfile restores effective settings when the port profile feed is
// unavailable. Link telemetry and directly reported device bindings stay live.
func (p *SwitchPort) RestorePortProfile(old SwitchPort) {
	if !p.ProfileManaged || !old.ProfileManaged || p.PortConfID != old.PortConfID || p.profiles != nil || old.unresolved != nil {
		return
	}
	if current := p.unresolved; current != nil {
		if pc, ok := old.profiles[p.PortConfID]; ok {
			// Replay the profile with this refresh's port table and network aliases.
			// The previous port's effective settings may have included direct overrides.
			*p = resolveSwitchPort(current.port, pc, true, current.wanPortIdx, current.networks, current.defaultNetwork)
			p.profiles = old.profiles
		}
		return
	}
	// Normalized snapshots without controller records can only fill from the
	// previous effective settings. Direct bindings always belong to this refresh.
	auto := p.ProfileAuto
	// A port returned to switching no longer has its former monitor source or aggregate width.
	staleRole := p.OpMode == "switch" && (old.OpMode == "mirror" || old.OpMode == "aggregate")
	if !staleRole {
		profileRole := auto && profileGovernsRole(p.OpMode, old.OpMode)
		p.OpMode = portProfileSetting(p.OpMode, old.OpMode, profileRole && old.OpMode != "")
		p.MirrorPortIdx = portProfileSetting(p.MirrorPortIdx, old.MirrorPortIdx, profileRole)
		p.AggregateNumPorts = portProfileSetting(p.AggregateNumPorts, old.AggregateNumPorts, profileRole)
	}
	p.Forward = portProfileSetting(p.Forward, old.Forward, auto)
	if auto {
		p.Enabled = old.Enabled
	}
	if p.enableOverride != nil {
		p.Enabled = *p.enableOverride
	}
	p.Enabled = p.Enabled && p.OpMode != "off" && p.Forward != "disabled"
	if auto || p.TaggedVLANMgmt == "" || p.TaggedVLANMgmt == "unknown" {
		p.TaggedVLANMgmt, p.TaggedVLANUnknown = old.TaggedVLANMgmt, old.TaggedVLANUnknown
	} else {
		// A direct policy takes precedence once the missing profile can supply its VLAN list.
		p.TaggedVLANUnknown = false
	}
	if auto || (p.TaggedNetworkIDs == nil && p.ExcludedNetworkIDs == nil) {
		p.TaggedNetworkIDs = slices.Clone(old.TaggedNetworkIDs)
		p.ExcludedNetworkIDs = slices.Clone(old.ExcludedNetworkIDs)
	}
	if (auto && old.NativeNetworkID != "") || (p.NativeNetworkID == "" && p.NativeNetworkName == "") {
		p.NativeNetworkID, p.NativeNetworkName = old.NativeNetworkID, old.NativeNetworkName
	}
	if auto || (p.VoiceNetworkID == "" && p.VoiceNetworkName == "") {
		p.VoiceNetworkID, p.VoiceNetworkName = old.VoiceNetworkID, old.VoiceNetworkName
	}
	p.PoEMode = portProfileSetting(p.PoEMode, old.PoEMode, auto && old.PoEMode != "")
	p.Dot1XCtrl = portProfileSetting(p.Dot1XCtrl, old.Dot1XCtrl, auto)
	p.STPPortMode = portProfileSetting(p.STPPortMode, old.STPPortMode, auto)
	if auto || p.IsolationUnknown {
		p.Isolation, p.IsolationUnknown = old.Isolation, old.IsolationUnknown
	}
	if auto || p.PortSecurityUnknown {
		p.PortSecurityEnabled, p.PortSecurityUnknown = old.PortSecurityEnabled, old.PortSecurityUnknown
	}
	if auto || p.PortSecurityMACs == nil {
		p.PortSecurityMACs = slices.Clone(old.PortSecurityMACs)
	}
}

// IsMirror reports whether the port receives a copy of traffic from another port.
func (p SwitchPort) IsMirror() bool { return strings.EqualFold(p.OpMode, "mirror") }

// IsAggregated reports whether the port belongs to a link aggregation group.
func (p SwitchPort) IsAggregated() bool {
	return strings.EqualFold(p.OpMode, "aggregate") || p.IsLAGMember || (p.OpMode == "" && p.AggregateNumPorts > 1)
}

// Dot1XLocked reports whether the port's configured mode authenticates each device.
func (p SwitchPort) Dot1XLocked() bool {
	return strings.EqualFold(p.Dot1XCtrl, "auto") || strings.EqualFold(p.Dot1XCtrl, "mac_based")
}

// Uses8021X reports whether a port authenticates a device before assigning a network.
// Multi-host mode can admit additional peers after the first device authenticates.
func (p SwitchPort) Uses8021X() bool {
	return p.Dot1XLocked() || strings.EqualFold(p.Dot1XCtrl, "multi_host")
}

// DeviceLocked reports whether a MAC restriction or UniFi Device Lock binds the port.
func (p SwitchPort) DeviceLocked() bool {
	return p.PortSecurityEnabled || p.TrustedPortMAC != ""
}

// TaggedPolicy returns the port's normalized tagged-VLAN forwarding policy:
// "disabled", "block_all", "custom", "all", or "unknown". An administratively
// disabled port always returns "disabled" first; on an enabled port, it returns
// "unknown" whenever TaggedVLANUnknown is set, the mode is unrecognized, or
// custom mode carries neither an inclusion nor an exclusion list.
func (sp SwitchPort) TaggedPolicy() string {
	if !sp.Enabled {
		return "disabled"
	}
	if sp.TaggedVLANUnknown {
		return "unknown"
	}
	mode := strings.ToLower(sp.TaggedVLANMgmt)
	if mode == "" {
		mode = strings.ToLower(sp.Forward)
	}
	switch mode {
	case "block_all", "native":
		return "block_all"
	case "custom", "customize":
		if sp.TaggedNetworkIDs != nil || sp.ExcludedNetworkIDs != nil {
			return "custom"
		}
	case "disabled":
		return "disabled"
	case "auto", "all":
		if strings.EqualFold(sp.Forward, "native") {
			return "block_all"
		}
		return "all"
	}
	return "unknown"
}

// WLANConfig represents one UniFi Wi-Fi SSID and its encryption/isolation settings.
type WLANConfig struct {
	// ID is the controller's WLAN configuration identifier.
	ID string `json:"id"`

	// Name is the broadcast Wi-Fi SSID name.
	Name string `json:"name"`

	// Enabled reports whether this SSID is currently active.
	Enabled bool `json:"enabled"`

	// Security is the authentication/encryption mode ("wpapsk", "open", "owe", "owe_transition", "wep", "wpaeap").
	Security string `json:"security"`

	// WPAMode is the configured WPA protocol generation ("wpa2", "wpa3", "wpa1", "auto", or "owe");
	// WPA3 transition is reported by WPA3Support and WPA3Transition.
	WPAMode string `json:"wpa_mode"`

	// WPA3Support reports whether WPA3 transition or WPA3-only mode is enabled.
	WPA3Support bool `json:"wpa3_support"`

	// PMFMode is the Protected Management Frames setting ("disabled", "optional", "required").
	PMFMode string `json:"pmf_mode"`

	// L2Isolation reports whether same-AP wireless client device isolation is enabled.
	L2Isolation bool `json:"l2_isolation"`

	// IsGuest reports whether guest policies or captive portal enforcement apply to this SSID.
	IsGuest bool `json:"is_guest"`

	// NetworkID links the SSID to its backing UniFi Network ID, if resolved.
	NetworkID string `json:"network_id,omitempty"`

	// NetworkName is the resolved human-readable VLAN/network name for this SSID.
	NetworkName string `json:"network_name,omitempty"`
	// WPAEnc identifies the ciphers allowed by the WLAN.
	WPAEnc string `json:"wpa_enc,omitempty"`
	// WPA3Transition allows WPA2 clients to join a WPA3-capable SSID.
	WPA3Transition bool `json:"wpa3_transition,omitempty"`
	// WPA3Enhanced192 enables the 192-bit WPA3 Enterprise security mode.
	WPA3Enhanced192 bool `json:"wpa3_enhanced_192,omitempty"`
	// OWE indicates opportunistic per-client encryption on an open SSID.
	OWE bool `json:"owe,omitempty"`
	// PPSKEnabled allows individual pre-shared keys to select different VLANs.
	PPSKEnabled bool `json:"ppsk_enabled,omitempty"`
	// PPSKNetworksUnknown indicates the controller omitted per-key VLAN assignments.
	PPSKNetworksUnknown bool `json:"ppsk_networks_unknown,omitempty"`
	// PPSKNetworkIDs lists the network IDs assigned through private keys.
	PPSKNetworkIDs []string `json:"ppsk_network_ids,omitempty"`
	// PPSKNetworkNames lists the resolved names of networks assigned through private keys.
	PPSKNetworkNames []string `json:"ppsk_network_names,omitempty"`
	// APGroupIDs identifies the configured groups of broadcasting APs.
	APGroupIDs []string `json:"ap_group_ids,omitempty"`
	// APGroupMode selects all APs or a custom set of AP groups.
	APGroupMode string `json:"ap_group_mode,omitempty"`
	// BroadcastAPMACs lists the APs in a resolved custom scope. Nil allows any AP when the WLAN is unscoped or group membership is unknown.
	BroadcastAPMACs []string `json:"broadcast_ap_macs,omitzero"`
}

// ServesNetwork reports whether the primary assignment or an enabled PPSK maps to the network.
func (w WLANConfig) ServesNetwork(netID, netName string) bool {
	if (Network{ID: w.NetworkID, Name: w.NetworkName}).MatchesIdentity(netID, netName) {
		return true
	}
	if !w.PPSKEnabled {
		return false
	}
	if netID != "" && len(w.PPSKNetworkIDs) > 0 {
		return slices.Contains(w.PPSKNetworkIDs, netID)
	}
	return netName != "" && slices.ContainsFunc(w.PPSKNetworkNames, func(name string) bool { return strings.EqualFold(name, netName) })
}

// AllNetworkNames returns the distinct resolved network names served by this WLAN.
func (w WLANConfig) AllNetworkNames() []string {
	names := []string{w.NetworkName}
	if w.PPSKEnabled {
		names = append(names, w.PPSKNetworkNames...)
	}
	return sortedNonempty(names)
}

// sortedNonempty canonicalizes a collected list in place for stable snapshots.
func sortedNonempty(values []string) []string {
	slices.Sort(values)
	return slices.Compact(slices.DeleteFunc(values, func(s string) bool { return s == "" }))
}

// MayBroadcastOn reports whether radio or AP group evidence includes the AP.
// Without either source of scope, the AP remains a possible attachment.
func (w WLANConfig) MayBroadcastOn(d Device, wlans []WLANConfig) bool {
	if w.ID != "" && slices.Contains(d.BroadcastWLANIDs, w.ID) {
		return true
	}
	// Disconnected and restarting APs can report an empty VAP table. Use
	// the configured AP group until the radio reports its broadcasts again.
	if len(d.BroadcastWLANIDs) == 0 && len(d.BroadcastSSIDs) == 0 && !d.IsUnadopted() && d.State != "" && !strings.EqualFold(d.State, "online") {
		d.BroadcastSSIDs = nil
	}
	if d.BroadcastSSIDs != nil || len(d.BroadcastWLANIDs) > 0 {
		if !slices.Contains(d.BroadcastSSIDs, w.Name) {
			return false
		}
		// Different WLANs can reuse an SSID on disjoint APs. Prefer a known
		// radio ID over the name, but allow name matches across API namespaces.
		if w.ID != "" && slices.ContainsFunc(wlans, func(other WLANConfig) bool {
			return other.Name == w.Name && other.ID != "" && slices.Contains(d.BroadcastWLANIDs, other.ID)
		}) {
			return false
		}
		if !slices.ContainsFunc(wlans, func(other WLANConfig) bool { return other.Name == w.Name && other.ID != w.ID }) {
			return true
		}
		// A radio name alone cannot distinguish WLANs that reuse it. Their AP
		// groups may still resolve which configuration applies on this AP.
	}
	if w.BroadcastAPMACs != nil {
		return slices.Contains(w.BroadcastAPMACs, canonicalMAC(d.MAC))
	}
	return true
}

// EffectiveSecurityClass identifies the weakest configured Wi-Fi mode a client can use.
func (w WLANConfig) EffectiveSecurityClass() string {
	sec, mode := strings.ToLower(w.Security), strings.ToLower(w.WPAMode)
	switch {
	case w.OWE || sec == "owe" || sec == "owe_transition" || mode == "owe":
		return "owe"
	case sec == "open" || sec == "wep":
		return sec
	case mode == "wpa1" || mode == "auto":
		return "wpa1"
	}
	var auth string
	switch sec {
	case "wpapsk":
		auth = "psk"
	case "wpaeap":
		auth = "eap"
	}
	// WPA3-only associations require AES even when a migrated WLAN retains an old WPA2 cipher setting.
	wpa3 := mode == "wpa3" || w.WPA3Support || w.WPA3Enhanced192 && auth == "eap"
	switch {
	case auth != "" && wpa3 && !w.WPA3Transition:
		return "wpa3-" + auth
	case strings.EqualFold(w.WPAEnc, "tkip") || strings.EqualFold(w.WPAEnc, "auto"):
		return "wpa2-tkip"
	case auth == "":
		return "unknown"
	case wpa3:
		return "wpa2-wpa3-" + auth
	default:
		return "wpa2-" + auth
	}
}

// RogueAP represents a neighboring or foreign wireless BSSID observed by UniFi APs.
type RogueAP struct {
	// BSSID is the normalized lowercase radio MAC address of the observed AP.
	BSSID string `json:"bssid"`

	// ESSID is the advertised wireless network name, if broadcast.
	ESSID string `json:"essid"`

	// APMAC is the MAC address of the UniFi AP that observed this radio.
	APMAC string `json:"ap_mac,omitempty"`

	// Channel is the Wi-Fi radio channel on which the BSSID was seen.
	Channel int `json:"channel,omitempty"`

	// Band identifies the observed wireless band (e.g., "2g", "5g", "6g").
	Band string `json:"band,omitempty"`

	// Security describes the advertised wireless encryption scheme.
	Security string `json:"security,omitempty"`

	// OUI is the hardware vendor inferred from the BSSID prefix.
	OUI string `json:"oui,omitempty"`

	// RSSI is the signed receive signal strength in dBm (0 if unreported).
	RSSI int `json:"rssi,omitempty"`

	// IsRogue reports whether the controller flagged this BSSID as rogue.
	IsRogue bool `json:"is_rogue,omitempty"`

	// IsUBNT reports whether the controller detected a Ubiquiti radio signature.
	IsUBNT bool `json:"is_ubnt,omitempty"`

	// IsAdhoc reports whether the radio is operating in IBSS/ad-hoc mode.
	IsAdhoc bool `json:"is_adhoc,omitempty"`

	// LastSeen is the Unix timestamp (seconds) when the radio was last observed.
	LastSeen int64 `json:"last_seen,omitempty"`
}

// L3IsolationRule describes the directed IPv4 block between switch-routed networks.
type L3IsolationRule struct {
	// SourceNetworkID identifies the network originating the isolated traffic.
	SourceNetworkID string `json:"source_network_id"`
	// DestinationNetworkIDs lists the networks blocked from the source.
	DestinationNetworkIDs []string `json:"destination_network_ids,omitempty"`
}

// IPSAllowlistEntry identifies traffic that the gateway exempts from IDS/IPS inspection.
type IPSAllowlistEntry struct {
	// Direction selects the source, destination, or both ("src", "dest", or "both").
	Direction string `json:"direction"`
	// Mode selects an address, subnet, or network ("ip", "subnet", or "network").
	Mode string `json:"mode"`
	// Value is the canonical address, CIDR, or network ID selected by Mode.
	Value string `json:"value"`
}

// SiteSecuritySettings summarizes non-secret controller, gateway, and switch
// security settings collected from /rest/setting and /v2/api/site/{site}/global/config/network.
type SiteSecuritySettings struct {
	// GlobalNetworkOnly indicates that only v2 network settings were available on this poll.
	GlobalNetworkOnly bool `json:"global_network_only,omitempty"`
	// SNMPv1v2Enabled reports whether community-based SNMP is enabled.
	SNMPv1v2Enabled bool `json:"snmp_v1v2_enabled,omitempty"`
	// SNMPv3Enabled reports whether SNMPv3 is enabled.
	SNMPv3Enabled bool `json:"snmp_v3_enabled,omitempty"`
	// SNMPDefaultCommunity reports whether the configured community is a factory default.
	SNMPDefaultCommunity bool `json:"snmp_default_community,omitempty"`
	// IPSEnabledNetworksPresent distinguishes an empty IDS/IPS scope from an unreported one.
	IPSEnabledNetworksPresent bool `json:"ips_enabled_networks_present,omitempty"`
	// IPSEnabledNetworkIDs lists networks selected for IDS/IPS inspection.
	IPSEnabledNetworkIDs []string `json:"ips_enabled_network_ids,omitempty"`
	// IPSSuppressionKnown distinguishes an empty allow list from unreported settings.
	IPSSuppressionKnown bool `json:"ips_suppression_known,omitempty"`
	// IPSSuppressedAlerts counts configured IDS/IPS alert suppressions.
	IPSSuppressedAlerts int `json:"ips_suppressed_alerts,omitempty"`
	// IPSAllowlistedEntries counts all entries in the controller's raw allow list.
	IPSAllowlistedEntries int `json:"ips_allowlisted_entries,omitempty"`
	// IPSAllowlist lists the distinct, recognized IDS/IPS exceptions for addresses and networks.
	IPSAllowlist []IPSAllowlistEntry `json:"ips_allowlist,omitempty"`
	// WirelessMeshingEnabled reports whether APs can use wireless uplinks.
	WirelessMeshingEnabled bool `json:"wireless_meshing_enabled,omitempty"`
	// ElementAdoptEnabled reports whether the hidden auto-adoption SSID is enabled.
	ElementAdoptEnabled bool `json:"element_adopt_enabled,omitempty"`
	// EnabledConntrackALGs lists the gateway's enabled connection tracking helpers.
	EnabledConntrackALGs []string `json:"enabled_conntrack_algs,omitempty"`
	// ReceiveRedirects reports whether the gateway accepts ICMP redirects.
	ReceiveRedirects *bool `json:"receive_redirects,omitempty"`
	// SynCookies reports whether the gateway uses TCP SYN cookies.
	SynCookies *bool `json:"syn_cookies,omitempty"`
	// BroadcastPing reports whether the gateway responds to broadcast pings.
	BroadcastPing *bool `json:"broadcast_ping,omitempty"`
	// SiteMagicEnabled reports whether Site Magic VPN is enabled.
	SiteMagicEnabled bool `json:"site_magic_enabled,omitempty"`
	// AutoUpgradeEnabled reports whether automatic device upgrades are enabled.
	AutoUpgradeEnabled *bool `json:"auto_upgrade_enabled,omitempty"`
	// MDNSEnabledFor records the site mDNS scope (none, all, or some).
	MDNSEnabledFor string `json:"mdns_enabled_for,omitempty"`
	// MDNSNetworkIDs lists networks selected for mDNS reflection.
	MDNSNetworkIDs []string `json:"mdns_network_ids,omitempty"`
	// IGMPSnoopingFor records the site IGMP snooping scope (none, all, or some).
	IGMPSnoopingFor string `json:"igmp_snooping_for,omitempty"`
	// IGMPSnoopingNetworkIDs lists networks selected for IGMP snooping.
	IGMPSnoopingNetworkIDs []string `json:"igmp_snooping_network_ids,omitempty"`
	// DefaultSecurityPosture records the controller's default network security posture.
	DefaultSecurityPosture string `json:"default_security_posture,omitempty"`

	// GuestAccessPresent records receipt of the guest_access settings section.
	GuestAccessPresent bool `json:"guest_access_present,omitempty"`
	// GuestPortalEnabled reports whether the captive portal is enabled.
	GuestPortalEnabled bool `json:"guest_portal_enabled,omitempty"`
	// GuestPortalAuth names the primary captive portal authentication mode.
	GuestPortalAuth string `json:"guest_portal_auth,omitempty"`
	// GuestPortalHasAltAuth reports whether an alternative portal authentication method is enabled.
	GuestPortalHasAltAuth bool `json:"guest_portal_has_alt_auth,omitempty"`
	// GuestPreAuthSubnets lists addresses and subnets reachable before portal authorization.
	GuestPreAuthSubnets []string `json:"guest_pre_auth_subnets,omitempty"`
	// GuestPreAuthDomains lists domain allowances that cannot be evaluated as IP selectors.
	GuestPreAuthDomains []string `json:"guest_pre_auth_domains,omitempty"`
	// GuestPreAuthInvalid marks an unreadable pre-authorization allowance.
	GuestPreAuthInvalid bool `json:"guest_pre_auth_invalid,omitempty"`
	// GuestRestrictedSubnets lists post-authorization destination restrictions.
	GuestRestrictedSubnets []string `json:"guest_restricted_subnets,omitempty"`
	// GuestRestrictionsInvalid marks an unreadable post-authorization restriction.
	GuestRestrictionsInvalid bool `json:"guest_restrictions_invalid,omitempty"`

	// UPnPWANInterface identifies the internet interface used for automatic mappings.
	UPnPWANInterface string `json:"upnp_wan_interface,omitempty"`
	// Dot1XEnabled reports whether the site enforces port authentication. Nil means the setting was unavailable.
	Dot1XEnabled *bool `json:"dot1x_enabled,omitempty"`
	// Dot1XFallbackNetworkID identifies the VLAN assigned on authentication fallback.
	Dot1XFallbackNetworkID string `json:"dot1x_fallback_network_id,omitempty"`
	// Dot1XFallbackNetworkName is the resolved fallback network name.
	Dot1XFallbackNetworkName string `json:"dot1x_fallback_network_name,omitempty"`
	// DHCPSnooping reports the site setting when the controller supplies it.
	DHCPSnooping *bool `json:"dhcp_snooping,omitempty"`
	// STPVersion is the configured spanning tree mode, such as rstp or disabled.
	STPVersion string `json:"stp_version,omitempty"`
	// GlobalSwitchSettingsUnknown marks an unreadable global_switch row so a
	// supplement or a later settings outage cannot turn it into verified coverage.
	GlobalSwitchSettingsUnknown bool `json:"global_switch_settings_unknown,omitempty"`
	// SwitchIsolationUnavailable explains why the configured switch isolation cannot be verified.
	SwitchIsolationUnavailable string `json:"switch_isolation_unavailable,omitempty"`
	// policySettingsObservedAt records the last successful settings read, which starts
	// the grace window for the carried guest and switch isolation settings.
	policySettingsObservedAt time.Time
	// guestAccessExpired marks carried settings that still describe guest posture but
	// can no longer establish which guest policies apply.
	guestAccessExpired bool
	// DeviceIsolationNetworkIDs lists networks with built-in switch peer isolation.
	DeviceIsolationNetworkIDs []string `json:"device_isolation_network_ids,omitempty"`
	// SwitchACLExclusions lists the canonical MACs excluded from Global Switch Settings.
	SwitchACLExclusions []string `json:"switch_acl_exclusions,omitempty"`
	// L3Isolation lists the configured network isolation rules in source network order.
	L3Isolation []L3IsolationRule `json:"l3_isolation,omitempty"`

	// SSHEnabled reports whether UniFi Device SSH is enabled site-wide.
	SSHEnabled bool `json:"ssh_enabled"`

	// SSHEnabledKnown distinguishes an explicit Device SSH setting from missing telemetry.
	SSHEnabledKnown bool `json:"ssh_enabled_known,omitempty"`

	// SSHPasswordAuth reports whether password authentication is enabled for Device SSH.
	SSHPasswordAuth bool `json:"ssh_password_auth"`

	// SSHPasswordAuthKnown distinguishes an explicit password setting from missing telemetry.
	SSHPasswordAuthKnown bool `json:"ssh_password_auth_known,omitempty"`

	// SSHKeyCount is the number of SSH public keys configured for Device Authentication.
	SSHKeyCount int `json:"ssh_key_count"`

	// SSHKeyCountKnown tracks whether the settings poll included the key list for drift comparison.
	SSHKeyCountKnown bool `json:"-"`

	// UPnPEnabled reports whether gateway UPnP automatic port forwarding is enabled.
	UPnPEnabled bool `json:"upnp_enabled"`

	// UPnPEnabledKnown distinguishes an explicit gateway UPnP setting from missing telemetry.
	UPnPEnabledKnown bool `json:"upnp_enabled_known,omitempty"`

	// UPnPNATPMPEnabled reports whether NAT-PMP support is enabled alongside UPnP.
	UPnPNATPMPEnabled bool `json:"upnp_nat_pmp_enabled"`

	// UPnPSecureMode reports whether UPnP restricts mappings to the requesting host IP.
	UPnPSecureMode bool `json:"upnp_secure_mode"`

	// IPSMode records the gateway intrusion detection/prevention mode ("ips", "ids", "disabled").
	IPSMode string `json:"ips_mode,omitempty"`

	// HoneypotEnabled reports whether UniFi's internal LAN honeypot is enabled.
	HoneypotEnabled bool `json:"honeypot_enabled"`

	// HoneypotExclusionsKnown reports whether a single IPS row disables the honeypot
	// or enables it with a usable address for every assignment. Feed availability
	// is not part of the serialized configuration drift signature.
	HoneypotExclusionsKnown bool `json:"-" yaml:"-"`

	// HoneypotIPs lists sorted internal IP addresses assigned to the UniFi honeypot.
	HoneypotIPs []string `json:"honeypot_ips,omitempty"`

	// HoneypotNetworkIDs lists the networks selected for an IPv4 UniFi honeypot.
	HoneypotNetworkIDs []string `json:"honeypot_network_ids,omitempty"`

	// DNSFiltering reports whether gateway content/DNS filtering is enabled.
	DNSFiltering bool `json:"dns_filtering"`

	// DoHState records the DNS Shield (DNS-over-HTTPS) mode ("off", "auto", "custom").
	DoHState string `json:"doh_state,omitempty"`

	// TeleportEnabled reports whether UniFi Teleport remote-access VPN is enabled.
	TeleportEnabled bool `json:"teleport_enabled"`
}

// ReportsUPnP reports whether the settings state the gateway UPnP mode. Snapshots
// that predate UPnPEnabledKnown count only when UPnP is enabled.
func (s *SiteSecuritySettings) ReportsUPnP() bool {
	return s != nil && (s.UPnPEnabledKnown || s.UPnPEnabled)
}

// GuestAccessExpired reports whether guest access policies have outlived their settings grace window.
func (s *SiteSecuritySettings) GuestAccessExpired() bool {
	return s != nil && s.guestAccessExpired
}

// ReportsSSH recognizes explicit settings and enabled Device SSH in older snapshots.
func (s *SiteSecuritySettings) ReportsSSH() bool {
	return s != nil && (s.SSHEnabledKnown || s.SSHEnabled)
}

// PortAuthenticationEnabled reports whether the controller confirmed site-wide 802.1X.
func (s *SiteSecuritySettings) PortAuthenticationEnabled() bool {
	return s != nil && s.Dot1XEnabled != nil && *s.Dot1XEnabled
}

// HasDeviceIsolation reports whether the built-in peer ACL is enabled for a network.
func (s *SiteSecuritySettings) HasDeviceIsolation(networkID string) bool {
	return s != nil && networkID != "" && slices.Contains(s.DeviceIsolationNetworkIDs, networkID)
}

// ExcludesSwitch reports whether Global Switch Settings exempt this device.
func (s *SiteSecuritySettings) ExcludesSwitch(mac string) bool {
	if s == nil || len(s.SwitchACLExclusions) == 0 {
		return false
	}
	mac = canonicalMAC(strings.TrimSpace(mac))
	return mac != "" && slices.Contains(s.SwitchACLExclusions, mac)
}

// VPNConnection describes one currently active remote-access VPN session.
type VPNConnection struct {
	// ID is the controller session or connection identifier.
	ID string `json:"id,omitempty"`

	// Name is the VPN server or tunnel display name.
	Name string `json:"name,omitempty"`

	// User is the authenticated VPN username, when reported.
	User string `json:"user,omitempty"`

	// Type identifies the VPN protocol or product (e.g., "wireguard", "teleport", "l2tp").
	Type string `json:"type,omitempty"`

	// RemoteIP is the remote client's public IP address.
	RemoteIP string `json:"remote_ip,omitempty"`

	// LocalIP is the tunnel or LAN IP address assigned to the VPN client.
	LocalIP string `json:"local_ip,omitempty"`
}

// SystemHealth summarizes gateway WAN health and active VPN sessions.
type SystemHealth struct {
	// WANInterfaces describes the individual gateway uplinks reported by device telemetry.
	WANInterfaces []WANInterface `json:"wan_interfaces,omitempty"`
	// WANStatus is the gateway WAN subsystem status string (e.g., "ok").
	WANStatus string `json:"wan_status,omitempty"`

	// WANIP is the primary public or upstream IP address reported on the WAN interface.
	WANIP string `json:"wan_ip,omitempty"`

	// ActiveVPNUsers is the count of currently connected remote-access VPN users.
	ActiveVPNUsers int `json:"active_vpn_users"`

	// VPNConnections holds individual active VPN session records when available.
	VPNConnections []VPNConnection `json:"vpn_connections,omitempty"`
}

// HistoricalClient records a known client MAC from /rest/user for dormant
// reappearance and wired/Wi-Fi medium-swap detection.
type HistoricalClient struct {
	// MAC is the normalized lowercase hardware address of the known client.
	MAC string `json:"mac"`

	// Name is the user-assigned UniFi alias, if any.
	Name string `json:"name,omitempty"`

	// Hostname is the last observed DHCP or DNS hostname.
	Hostname string `json:"hostname,omitempty"`

	// IsWired reports whether the client was last observed on Ethernet rather than Wi-Fi.
	IsWired bool `json:"is_wired"`

	// FirstSeen is the Unix timestamp (seconds) when the client first connected.
	FirstSeen int64 `json:"first_seen,omitempty"`

	// LastSeen is the Unix timestamp (seconds) of the client's most recent activity or disconnect.
	LastSeen int64 `json:"last_seen,omitempty"`

	// LastNetworkName is the resolved VLAN/network name from the client's last connection.
	LastNetworkName string `json:"last_network_name,omitempty"`
}

// ControllerLogEvent represents a normalized security or admin activity event
// collected from UniFi's v2 System Log (system-log/all and system-log/admin-activity).
type ControllerLogEvent struct {
	// ID uniquely identifies the event (or carries a deterministic hash fallback when omitted).
	ID string `json:"id"`

	// Timestamp records when the controller logged the event (UTC).
	Timestamp time.Time `json:"timestamp"`

	// Category is the uppercase log category ("SECURITY", "ADMIN", "NETWORK", "CLIENT_DEVICES", etc.).
	Category string `json:"category"`

	// SubCategory identifies the controller subsystem that produced the event.
	SubCategory string `json:"subcategory,omitempty"`

	// Policy names the firewall policy or traffic rule reported by the controller.
	Policy string `json:"policy,omitempty"`

	// Kind records the classification returned by LogKind for dashboard consumers.
	Kind string `json:"kind,omitempty"`

	// Event is the uppercase event type or activity key (e.g., "THREAT_BLOCKED", "ADMIN_ACCESS").
	Event string `json:"event"`

	// Type is an additional controller event identifier when it differs from Event.
	Type string `json:"type,omitempty"`

	// Key is the raw controller event key string, if present.
	Key string `json:"key,omitempty"`

	// Severity is the normalized severity level ("critical", "high", "medium", "low", or "info").
	Severity string `json:"severity"`

	// Title is the interpolated short event headline, if present.
	Title string `json:"title,omitempty"`

	// Message is the interpolated human-readable event description.
	Message string `json:"message"`

	// SrcIP is the source IP address associated with the event, if reported.
	SrcIP string `json:"src_ip,omitempty"`

	// SrcHost names the source client when a firewall log identifies it by name.
	SrcHost string `json:"src_host,omitempty"`

	// DstIP is the destination IP address associated with the event, if reported.
	DstIP string `json:"dst_ip,omitempty"`

	// Admin names the administrator account responsible for an admin-activity event.
	Admin string `json:"admin,omitempty"`

	// Device names the UniFi console or infrastructure device associated with the event.
	Device string `json:"device,omitempty"`
}

// Network describes a UniFi LAN or VLAN segment along with its structural
// isolation and firewall-zone placement reported by the controller.
type Network struct {
	// Disabled reports whether the controller explicitly disabled this network.
	Disabled bool `json:"disabled,omitempty"`
	// UPnPLanEnabled reports whether clients on this network can request mappings. Nil means unknown.
	UPnPLanEnabled *bool `json:"upnp_lan_enabled,omitempty"`
	// RouterUnresolved reports a switch-managed network whose router is missing from inventory.
	RouterUnresolved bool `json:"router_unresolved,omitempty"`
	// ID is the internal controller identifier referenced by clients and zones.
	ID string `json:"id"`

	// Name is the user-facing network name.
	Name string `json:"name"`

	// Purpose describes how UniFi uses the network (e.g., "corporate", "guest", "wan").
	Purpose string `json:"purpose"`

	// VPNType identifies the VPN protocol and whether this network hosts a server.
	VPNType string `json:"vpn_type,omitempty"`
	// L2TPAllowWeakCiphers reports whether the L2TP server permits legacy ciphers.
	L2TPAllowWeakCiphers bool `json:"l2tp_allow_weak_ciphers,omitempty"`

	// VLAN is the numeric VLAN tag assigned to the network, if VLAN tagging is enabled.
	VLAN string `json:"vlan"`

	// Subnet is the CIDR range configured on the gateway (e.g., "192.168.1.1/24").
	Subnet string `json:"subnet"`

	// IsolationEnabled reports whether UniFi's explicit Network Isolation flag
	// is enabled on this network.
	IsolationEnabled bool `json:"isolation_enabled,omitempty"`

	// InternetAccessEnabled reports UniFi's per-network "Allow Internet Access"
	// toggle when exposed by the controller (nil means omitted/unknown).
	InternetAccessEnabled *bool `json:"internet_access_enabled,omitempty"`

	// DomainName records the optional local DHCP domain configured on this
	// network (e.g., "iot", "guest", "localdomain").
	DomainName string `json:"domain_name,omitempty"`

	// ZoneID is the UniFi Zone-Based Firewall zone UUID containing this network.
	ZoneID string `json:"zone_id,omitempty"`

	// ZoneName is the resolved firewall zone name (e.g., "Internal", "Hotspot", "Dmz").
	ZoneName string `json:"zone_name,omitempty"`

	// IPv6Subnet holds the first known IPv6 prefix for single-prefix consumers.
	IPv6Subnet string `json:"ipv6_subnet,omitempty"`

	// IPv6Subnets lists the configured and live IPv6 prefixes on this network.
	IPv6Subnets []string `json:"ipv6_subnets,omitempty"`

	// RouterDeviceMAC identifies the L3 switch MAC when inter-VLAN routing for
	// this VLAN is owned by an L3 switch rather than the gateway. Empty means
	// the site's primary UniFi gateway routes this VLAN.
	RouterDeviceMAC string `json:"router_device_mac,omitempty"`

	// DHCPGuardEnabled reports whether switch DHCP snooping/guard is enabled.
	DHCPGuardEnabled *bool `json:"dhcp_guard_enabled,omitempty"`

	// DHCPGuardServers lists the trusted DHCP servers configured for this VLAN.
	DHCPGuardServers []string `json:"dhcp_guard_servers,omitempty"`

	// MDNSReflectorEnabled reports whether mDNS reflection/proxy is active on this VLAN.
	MDNSReflectorEnabled *bool `json:"mdns_reflector_enabled,omitempty"`

	// IGMPSnooping reports whether IGMP snooping is enabled on this VLAN.
	IGMPSnooping *bool `json:"igmp_snooping,omitempty"`

	// DNSServers lists DHCP-assigned DNS resolvers for this VLAN.
	DNSServers []string `json:"dns_servers,omitempty"`

	// DHCPStart is the first IPv4 address in the network's configured DHCP pool.
	DHCPStart string `json:"dhcp_start,omitempty"`

	// DHCPEnd is the last IPv4 address in the network's configured DHCP pool.
	DHCPEnd string `json:"dhcp_end,omitempty"`

	// ActiveLeases is the count of active clients currently holding IPv4 addresses inside [DHCPStart, DHCPEnd].
	ActiveLeases int `json:"active_leases,omitempty"`
}

// MatchesIdentity reports whether an inventory reference identifies this network.
// Display names can identify a VLAN only when at least one side lacks an ID.
func (n Network) MatchesIdentity(id, name string) bool {
	if n.ID != "" && id != "" {
		return n.ID == id
	}
	return n.Name != "" && strings.EqualFold(n.Name, name)
}

var (
	ipv6LinkLocal = netip.MustParsePrefix("fe80::/10")
	ipv6Multicast = netip.MustParsePrefix("ff00::/8")
)

// Prefixes returns the network's distinct IPv4 and unicast IPv6 prefixes.
// It preserves interface addresses in CIDRs and accepts older single-prefix snapshots.
func (n Network) Prefixes() []netip.Prefix {
	var prefixes []netip.Prefix
	if p, err := netip.ParsePrefix(strings.TrimSpace(n.Subnet)); err == nil && p.Addr().Is4() {
		prefixes = append(prefixes, p)
	}
	addIPv6 := func(raw string) {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || !p.Masked().Addr().IsGlobalUnicast() ||
			p.Overlaps(ipv6LinkLocal) || p.Overlaps(ipv6Multicast) {
			return
		}
		masked := p.Masked()
		for i, other := range prefixes {
			if other.Masked() == masked {
				// A bare delegated prefix can arrive before its interface address.
				if other == masked {
					prefixes[i] = p
				}
				return
			}
		}
		prefixes = append(prefixes, p)
	}
	addIPv6(n.IPv6Subnet)
	for _, raw := range n.IPv6Subnets {
		addIPv6(raw)
	}
	return prefixes
}

// FirewallZone represents a UniFi Zone-Based Firewall zone grouping one or more
// networks under shared inter-zone traffic policies.
type FirewallZone struct {
	// ID is the zone UUID assigned by UniFi.
	ID string `json:"id"`

	// Name is the zone display name (e.g., "Internal", "External", "Hotspot", "Dmz", "Gateway").
	Name string `json:"name"`

	// Origin indicates whether UniFi created the zone ("SYSTEM_DEFINED") or the
	// operator created a custom zone ("USER_DEFINED").
	Origin string `json:"origin,omitempty"`

	// NetworkIDs lists the network UUIDs assigned to this zone.
	NetworkIDs []string `json:"network_ids,omitempty"`
}

// FirewallPolicy represents a single UniFi Zone-Based Firewall rule governing
// traffic between a source and destination zone.
type FirewallPolicy struct {
	// GuestRuleEnabled preserves the controller enable flag while guest settings supply the effective rule.
	GuestRuleEnabled *bool `json:"guest_rule_enabled,omitempty"`

	// ID is the unique rule identifier on the console.
	ID string `json:"id"`

	// Name is the human-readable policy label.
	Name string `json:"name"`

	// Enabled reports whether the firewall policy is actively enforced.
	Enabled bool `json:"enabled"`

	// Action is the rule verdict ("ALLOW", "BLOCK", "DROP", or "REJECT").
	Action string `json:"action"`

	// Origin distinguishes built-in rules ("SYSTEM_DEFINED") from operator rules ("USER_DEFINED").
	Origin string `json:"origin,omitempty"`

	// Index records the explicit rule evaluation order (lower evaluates first).
	Index int `json:"index,omitempty"`

	// IPVersion records the address family ("ipv4", "ipv6", or "both").
	// Empty defaults to "both" for backward compatibility with legacy fixtures.
	IPVersion string `json:"ip_version,omitempty"`

	// Protocol is the matched IP protocol ("all", "tcp", "udp", "tcp_udp", "icmp", "icmpv6", etc.).
	Protocol string `json:"protocol,omitempty"`

	// ProtocolUnknown marks a selector whose protocol coverage is ambiguous.
	ProtocolUnknown bool `json:"protocol_unknown,omitempty"`

	// ProtocolNegated is true when protocolFilter.matchOpposite inverts the
	// protocol match (e.g., all protocols except UDP).
	ProtocolNegated bool `json:"protocol_negated,omitempty"`

	// ConnectionStates restricts matching to specific conntrack states
	// ("new", "established", "related", "invalid"). Empty matches all states.
	ConnectionStates []string `json:"connection_states,omitempty"`

	// MatchReturnTraffic is true when the rule automatically allows established
	// return packets for sessions permitted in the forward direction.
	MatchReturnTraffic bool `json:"match_return_traffic,omitempty"`

	// Schedule optionally names an active time schedule on this rule.
	Schedule string `json:"schedule,omitempty"`

	// UnsupportedReason records any top-level policy construct UniBlue cannot
	// evaluate deterministically (e.g., an unrecognized protocol filter).
	UnsupportedReason string `json:"unsupported_reason,omitempty"`

	// Source describes the traffic origin zone and optional IP/port filters.
	Source PolicyEndpoint `json:"source"`

	// Destination describes the traffic target zone and optional IP/port filters.
	Destination PolicyEndpoint `json:"destination"`

	// LoggingEnabled reports whether matches are logged to syslog/system log.
	LoggingEnabled bool `json:"logging_enabled,omitempty"`
}

// IsAutoPortForward identifies the companion firewall rule managed by a port forward.
func (p FirewallPolicy) IsAutoPortForward() bool {
	return strings.EqualFold(p.Origin, "SYSTEM_DEFINED") && strings.HasPrefix(strings.ToLower(strings.TrimSpace(p.Name)), "allow port forward")
}

// NormalizeProtocol returns the common spelling of a policy or ACL protocol for comparison.
func NormalizeProtocol(proto string) string {
	switch proto = strings.ToLower(strings.TrimSpace(proto)); proto {
	case "", "any":
		return "all"
	case "tcp/udp":
		return "tcp_udp"
	case "ipv6-icmp":
		return "icmpv6"
	}
	return proto
}

// PortRange represents an inclusive TCP/UDP port range [Start, End] in 1..65535.
type PortRange struct {
	// Start is the inclusive lower port bound (1..65535).
	Start int `json:"start" yaml:"start"`

	// End is the inclusive upper port bound (Start..65535).
	End int `json:"end" yaml:"end"`
}

// PolicyEndpoint captures the zone and optional IP/port constraints on one side
// of a UniFi FirewallPolicy.
type PolicyEndpoint struct {
	// ZoneID is the UniFi firewall zone UUID.
	ZoneID string `json:"zone_id" yaml:"zone_id"`

	// ZoneName is the resolved firewall zone display name.
	ZoneName string `json:"zone_name,omitempty" yaml:"zone_name,omitempty"`

	// IPs holds explicit IPv4/IPv6 addresses or CIDRs targeted by this endpoint, if filtered.
	IPs []string `json:"ips,omitempty" yaml:"ips,omitempty"`

	// GroupNames identifies the named address or MAC groups resolved on this endpoint.
	GroupNames []string `json:"group_names,omitempty" yaml:"group_names,omitempty"`

	// GroupMembers retains individual source scopes when a rule selects multiple groups.
	GroupMembers map[string][]string `json:"group_members,omitempty" yaml:"group_members,omitempty"`

	// NetworkIDs holds explicit UniFi network IDs or names matched by this endpoint.
	NetworkIDs []string `json:"network_ids,omitempty" yaml:"network_ids,omitempty"`

	// MACs holds explicit MAC addresses matched by this endpoint.
	MACs []string `json:"macs,omitempty" yaml:"macs,omitempty"`

	// Ports holds explicit port numbers matched by this endpoint, if filtered.
	Ports []int `json:"ports,omitempty" yaml:"ports,omitempty"`

	// PortRanges holds inclusive port ranges (including ranges wider than 16 ports)
	// matched by this endpoint so wide ranges are never silently dropped.
	PortRanges []PortRange `json:"port_ranges,omitempty" yaml:"port_ranges,omitempty"`

	// AnyTarget is true when no IP/network/MAC target filter narrows the zone.
	AnyTarget bool `json:"any_target" yaml:"any_target"`

	// AnyPort is true when no port filter narrows the matched ports.
	AnyPort bool `json:"any_port" yaml:"any_port"`

	// NegateTarget is true when matchOpposite inverts the target selector.
	NegateTarget bool `json:"negate_target,omitempty" yaml:"negate_target,omitempty"`

	// NegatePort is true when matchOpposite inverts the port selector.
	NegatePort bool `json:"negate_port,omitempty" yaml:"negate_port,omitempty"`

	// UnsupportedSelector records any opaque controller selector (e.g., dynamic
	// region/app/schedule group) that UniBlue cannot evaluate deterministically.
	UnsupportedSelector string `json:"unsupported_selector,omitempty" yaml:"unsupported_selector,omitempty"`
}

// HasCompoundTarget reports whether ep combines two or more independent target
// dimensions (MACs, IPs, and NetworkIDs). When NegateTarget is also true, a
// single boolean flag cannot specify which dimension is negated, so evaluators
// treat negated compound targets as unknown.
func (ep PolicyEndpoint) HasCompoundTarget() bool {
	return len(ep.MACs) > 0 && (len(ep.IPs) > 0 || len(ep.NetworkIDs) > 0) || len(ep.IPs) > 0 && len(ep.NetworkIDs) > 0
}

// MatchesPort reports whether port matches either Ports or PortRanges (ignoring NegatePort).
func (ep PolicyEndpoint) MatchesPort(port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	for _, p := range ep.Ports {
		if p == port {
			return true
		}
	}
	for _, r := range ep.PortRanges {
		if port >= r.Start && port <= r.End {
			return true
		}
	}
	return false
}

// OnlyPort reports whether a positive port selector is confined to the supplied ports.
func (ep PolicyEndpoint) OnlyPort(ports ...int) bool {
	if ep.AnyPort || ep.NegatePort || !ep.HasPortConstraint() {
		return false
	}
	for _, p := range ep.Ports {
		if !slices.Contains(ports, p) {
			return false
		}
	}
	for _, r := range ep.PortRanges {
		if !rangeWithinPorts(r.Start, r.End, ports) {
			return false
		}
	}
	return true
}

// HasPortConstraint reports whether this endpoint carries any concrete port or port range.
func (ep PolicyEndpoint) HasPortConstraint() bool {
	return len(ep.Ports) > 0 || len(ep.PortRanges) > 0
}

// CoversAllPorts reports whether this endpoint matches all ports 1..65535.
func (ep PolicyEndpoint) CoversAllPorts() bool {
	if ep.AnyPort || (!ep.HasPortConstraint() && !ep.NegatePort) {
		return true
	}
	if !ep.NegatePort {
		for _, r := range ep.PortRanges {
			if r.Start <= 1 && r.End >= 65535 {
				return true
			}
		}
	}
	return false
}

// PortForward represents a gateway NAT rule exposing an internal host and port
// to the public internet.
type PortForward struct {
	// Kind identifies custom DNAT rules. Classic port forwards leave it empty.
	Kind string `json:"kind,omitempty"`
	// AllPorts reports a translation preserving every destination port.
	AllPorts bool `json:"all_ports,omitempty"`
	// TargetUnknown reports an unresolved destination filter or translation target.
	TargetUnknown bool `json:"target_unknown,omitempty"`
	// DestinationIP selects the external address on which the rule listens.
	DestinationIP string `json:"destination_ip,omitempty"`
	// SourceUnknown reports an active source filter that could not be resolved.
	SourceUnknown bool `json:"source_unknown,omitempty"`
	// ID is the internal rule identifier on the controller.
	ID string `json:"id"`

	// Name is the human-readable label for the forwarding rule.
	Name string `json:"name"`

	// Enabled indicates whether the rule is actively forwarding traffic.
	Enabled bool `json:"enabled"`

	// Proto specifies the forwarded transport protocol ("tcp", "udp", or "tcp_udp").
	Proto string `json:"proto"`

	// DstPort is the external WAN port or port range (e.g., "443" or "8000-8010").
	DstPort string `json:"dst_port"`

	// FwdIP is the internal LAN destination IP address receiving forwarded traffic.
	FwdIP string `json:"fwd_ip"`

	// FwdPort is the internal LAN destination port or port range.
	FwdPort string `json:"fwd_port"`

	// Src restricts allowed source IPs on WAN ("any" means open to the whole internet).
	Src string `json:"src"`

	// SrcRef identifies the configured source independently of resolved addresses.
	SrcRef string `json:"src_ref,omitempty"`

	// SrcPort limits the remote transport port without narrowing the set of source IPs.
	SrcPort string `json:"src_port,omitempty"`

	// OutInterface identifies a custom translation's egress interface when configured.
	OutInterface string `json:"out_interface,omitempty"`

	// Interface optionally names the external WAN interface (e.g., "wan", "wan2", "both").
	Interface string `json:"interface,omitempty"`

	// IPVersion optionally specifies "ipv4", "ipv6", or "both" (defaults to "ipv4").
	IPVersion string `json:"ip_version,omitempty"`
}

// FindingID identifies the rule in findings, keeping ID-less DNAT tuples separate
// from classic rules on the same socket.
func (p PortForward) FindingID() string {
	if p.ID != "" {
		return p.ID
	}
	id := strings.Join([]string{p.Proto, p.DstPort, p.FwdIP, p.FwdPort}, "-")
	if p.Kind == "dnat" {
		return "dnat:" + id
	}
	return id
}

// ExposesPort reports whether an enabled port-forwarding rule forwards traffic
// to the given internal port (supporting single ports and "start-end" ranges).
func (p PortForward) ExposesPort(port int) bool {
	if !p.Enabled || p.TargetUnknown || port <= 0 || port > 65535 {
		return false
	}
	return p.AllPorts || portMatchesSpec(p.backendPorts(), port)
}

// backendPorts returns the translated port selector, or the WAN selector if ports are unchanged.
func (p PortForward) backendPorts() string {
	if backend := strings.TrimSpace(p.FwdPort); backend != "" {
		return backend
	}
	return strings.TrimSpace(p.DstPort)
}

// SingleBackendPort returns the translated listener when both sides specify a single port.
func (p PortForward) SingleBackendPort() (int, bool) {
	if p.AllPorts || p.TargetUnknown {
		return 0, false
	}
	port, err := strconv.Atoi(p.backendPorts())
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	if wan := strings.TrimSpace(p.DstPort); wan != "" {
		n, err := strconv.Atoi(wan)
		if err != nil || n < 1 || n > 65535 {
			return 0, false
		}
	}
	return port, true
}

// OnlyBackendPort reports whether every internal backend port targeted by the
// forward is contained in ports, falling back to DstPort when FwdPort is blank
// (untranslated port forwards).
func (p PortForward) OnlyBackendPort(ports ...int) bool {
	if p.AllPorts || p.TargetUnknown {
		return false
	}
	return onlyListedPorts(p.backendPorts(), ports)
}

// OnlyPorts reports whether the WAN and backend port lists both stay within ports.
func (p PortForward) OnlyPorts(ports ...int) bool {
	return p.OnlyBackendPort(ports...) && (p.DstPort == "" || onlyListedPorts(p.DstPort, ports))
}

// onlyListedPorts checks every token so a range cannot be classified by its first port.
func onlyListedPorts(spec string, ports []int) bool {
	for token := range strings.SplitSeq(spec, ",") {
		lo, hi, ranged := strings.Cut(token, "-")
		first, err := strconv.Atoi(strings.TrimSpace(lo))
		if err != nil || !slices.Contains(ports, first) {
			return false
		}
		if ranged {
			last, err := strconv.Atoi(strings.TrimSpace(hi))
			if err != nil || !rangeWithinPorts(first, last, ports) {
				return false
			}
		}
	}
	return true
}

// rangeWithinPorts rejects wide ranges before checking their individual members.
func rangeWithinPorts(first, last int, ports []int) bool {
	if first < 1 || last > 65535 || last < first || last-first >= len(ports) {
		return false
	}
	for port := first; port <= last; port++ {
		if !slices.Contains(ports, port) {
			return false
		}
	}
	return true
}

// MatchesTransport reports whether this port-forward's transport protocol covers
// transport ("tcp" or "udp"). A UDP-only forward never matches TCP, and a
// TCP-only forward never matches UDP.
func (p PortForward) MatchesTransport(transport string) bool {
	t := strings.ToLower(strings.TrimSpace(transport))
	if t == "" {
		t = "tcp"
	}
	proto := strings.ToLower(strings.TrimSpace(p.Proto))
	if proto == "" || proto == "both" || proto == "all" || proto == "tcp_udp" || proto == "tcp/udp" {
		return t == "tcp" || t == "udp"
	}
	return proto == t
}

// ExposesEndpoint reports whether an enabled port-forwarding rule forwards
// traffic of the specified L4 transport ("tcp" or "udp") to internal port.
func (p PortForward) ExposesEndpoint(port int, transport string) bool {
	if !p.ExposesPort(port) {
		return false
	}
	return p.MatchesTransport(transport)
}

// MayTargetEndpoint reports whether an unresolved forward could reach the given socket.
// Port zero tests the transport without selecting a port.
func (p PortForward) MayTargetEndpoint(port int, transport string) bool {
	return p.Enabled && p.TargetUnknown && p.MatchesTransport(transport) &&
		(port == 0 || p.FwdPort == "" || portMatchesSpec(p.FwdPort, port))
}

// IPSelectorBounds returns the inclusive bounds of a controller address, prefix, or range. An
// IPv4-mapped prefix reports IPv4 bounds, and one shorter than /96 is rejected.
func IPSelectorBounds(selector string) ([2]netip.Addr, bool) {
	s := strings.TrimSpace(selector)
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return [2]netip.Addr{}, false
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		lo := p.Masked().Addr()
		upper := lo.AsSlice()
		for bit := p.Bits(); bit < lo.BitLen(); bit++ {
			upper[bit/8] |= 1 << (7 - bit%8)
		}
		hi, _ := netip.AddrFromSlice(upper)
		return [2]netip.Addr{lo, hi}, true
	}
	first, last, ranged := strings.Cut(s, "-")
	lo, err := netip.ParseAddr(strings.TrimSpace(first))
	if err != nil {
		return [2]netip.Addr{}, false
	}
	lo = lo.Unmap()
	if !ranged {
		return [2]netip.Addr{lo, lo}, true
	}
	hi, err := netip.ParseAddr(strings.TrimSpace(last))
	hi = hi.Unmap()
	return [2]netip.Addr{lo, hi}, err == nil && hi.BitLen() == lo.BitLen() && !hi.Less(lo)
}

// IPSelectorRanges returns the disjoint address ranges covered by a union of selectors.
func IPSelectorRanges(selectors []string) ([][2]netip.Addr, bool) {
	var ranges [][2]netip.Addr
	for _, selector := range selectors {
		r, ok := IPSelectorBounds(selector)
		if !ok {
			return nil, false
		}
		ranges = append(ranges, r)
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
	return merged, true
}

// IsSourceRestricted reports a positive WAN allowlist with a gap in each address family.
func (p PortForward) IsSourceRestricted() bool {
	if p.SourceUnknown {
		return false
	}
	ranges, ok := IPSelectorRanges(strings.Split(p.Src, ","))
	return ok && !slices.ContainsFunc(ranges, func(r [2]netip.Addr) bool { return r[0].IsUnspecified() && !r[1].Next().IsValid() })
}

// ExpandFwdPorts expands translated or unchanged backend ports, skipping ranges wider
// than maxRange. An unresolved destination has no known backend ports.
func (p PortForward) ExpandFwdPorts(maxRange int) []int {
	if p.TargetUnknown {
		return nil
	}
	if maxRange <= 0 {
		maxRange = 64
	}
	return expandPortSpec(p.backendPorts(), maxRange)
}

// ExpandDstPorts expands the rule's external WAN port spec into concrete port
// numbers (skipping ranges wider than maxRange).
func (p PortForward) ExpandDstPorts(maxRange int) []int {
	if maxRange <= 0 {
		maxRange = 64
	}
	return expandPortSpec(p.DstPort, maxRange)
}

// portMatchesSpec checks whether port falls inside a UniFi port specification
// such as "443", "8080-8090", or a comma-separated list like "80,443".
func portMatchesSpec(spec string, port int) bool {
	for _, token := range strings.Split(spec, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if startStr, endStr, ok := strings.Cut(token, "-"); ok {
			start, err1 := strconv.Atoi(strings.TrimSpace(startStr))
			end, err2 := strconv.Atoi(strings.TrimSpace(endStr))
			if err1 == nil && err2 == nil && port >= start && port <= end {
				return true
			}
			continue
		}
		if single, err := strconv.Atoi(token); err == nil && single == port {
			return true
		}
	}
	return false
}

// flexString unmarshals JSON values that UniFi controllers inconsistently emit
// as either strings or numbers (for example, VLAN tags and port numbers).
type flexString string

// UnmarshalJSON accepts a JSON string, number, or null and converts it to a
// plain string without failing on controller version differences.
func (f *flexString) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*f = flexString(s)
		return nil
	}
	var num json.Number
	if err := json.Unmarshal(data, &num); err == nil {
		*f = flexString(num.String())
		return nil
	}
	return nil
}

// apiEnvelope matches the standard {"meta": ..., "data": [...]} wrapper used
// across UniFi Network REST endpoints.
type apiEnvelope[T any] struct {
	Meta struct {
		RC  string `json:"rc"`
		Msg string `json:"msg"`
	} `json:"meta"`
	Data []T `json:"data"`
}

// rawClient maps the wire fields returned by /api/s/<site>/stat/sta.
type rawClient struct {
	// IsGuest reports whether the controller marks this station as a guest.
	IsGuest bool `json:"is_guest,omitempty"`
	// Authorized records guest authorization when the controller reports it.
	Authorized *bool `json:"authorized,omitempty"`
	// Blocked reports whether the controller blocks the client.
	Blocked bool `json:"blocked,omitempty"`
	// VirtualNetworkOverrideID identifies the network selected by an enabled client override.
	VirtualNetworkOverrideID string `json:"virtual_network_override_id,omitempty"`
	// VirtualNetworkOverrideEnabled distinguishes a current assignment from a saved ID.
	VirtualNetworkOverrideEnabled bool `json:"virtual_network_override_enabled"`
	// ID is the local station record identifier.
	ID string `json:"_id"`
	// UserID identifies the known client across station sessions.
	UserID        string     `json:"user_id"`
	MAC           string     `json:"mac"`
	IP            string     `json:"ip"`
	IPv6Addresses []string   `json:"ipv6_addresses"`
	Hostname      string     `json:"hostname"`
	Name          string     `json:"name"`
	OUI           string     `json:"oui"`
	NetworkID     string     `json:"network_id"`
	Network       string     `json:"network"`
	VLAN          flexString `json:"vlan"`
	IsWired       *bool      `json:"is_wired"`
	ESSID         string     `json:"essid"`
	SwMAC         string     `json:"sw_mac"`
	SwPort        int        `json:"sw_port"`
	APMAC         string     `json:"ap_mac"`
	TxBytes       int64      `json:"tx_bytes"`
	RxBytes       int64      `json:"rx_bytes"`
	WiredTxBytes  int64      `json:"wired-tx_bytes"`
	WiredRxBytes  int64      `json:"wired-rx_bytes"`
	FirstSeen     int64      `json:"first_seen"`
	LastSeen      int64      `json:"last_seen"`
}

// rawDevice maps the wire fields returned by /api/s/<site>/stat/device.
type rawDevice struct {
	// State is the legacy numeric adoption or connection state.
	State *int `json:"state,omitempty"`
	// Adopted records whether the controller has adopted the device, when reported.
	Adopted *bool `json:"adopted,omitempty"`
	// WAN1 identifies the first internet port independently of its display name.
	WAN1 *rawWANPort `json:"wan1"`
	// WAN2 identifies the second internet port independently of its display name.
	WAN2 *rawWANPort `json:"wan2"`
	// SwitchCaps is absent when the controller omits hardware capacity information.
	SwitchCaps *rawSwitchCaps `json:"switch_caps"`
	// ID is the local inventory identifier.
	ID string `json:"_id"`
	// ExternalID is the integration inventory identifier.
	ExternalID string `json:"external_id"`
	// DeviceID is an alternate controller device reference.
	DeviceID string `json:"device_id"`
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	Name     string `json:"name"`
	Model    string `json:"model"`
	Type     string `json:"type"`
	Version  string `json:"version"`
	// Upgradable distinguishes an explicit false from an unreported update status.
	Upgradable *bool `json:"upgradable"`
	Uplink     *struct {
		// Type identifies the reported uplink medium.
		Type             string `json:"type"`
		UplinkMAC        string `json:"uplink_mac"`
		UplinkDeviceName string `json:"uplink_device_name"`
		UplinkRemotePort int    `json:"uplink_remote_port"`
	} `json:"uplink"`
	PortTable     []rawPort `json:"port_table"`
	PortOverrides []rawPort `json:"port_overrides"`
	VAPTable      []struct {
		BSSID string `json:"bssid"`
		// ESSID identifies the broadcast name. Older BSSID-only rows omit it.
		ESSID *string `json:"essid"`
		// WLANConfID identifies the configured WLAN even when names are reused.
		WLANConfID string `json:"wlanconf_id"`
		// Up is absent on older controllers.
		Up *bool `json:"up"`
		// Usage distinguishes client-facing radios from wireless uplinks.
		Usage string `json:"usage"`
	} `json:"vap_table"`
	// NetworkTable reports the prefixes currently installed on gateway interfaces.
	NetworkTable []rawNetworkTableEntry `json:"network_table"`
}

// rawWANPort describes a gateway's physical WAN interface.
type rawWANPort struct {
	// IP is the address currently assigned to this uplink.
	IP string `json:"ip"`
	// Up reports whether the uplink is active.
	Up bool `json:"up"`
	// IfName identifies the physical gateway interface.
	IfName string `json:"ifname"`
	// Name is the interface name on firmware that omits ifname.
	Name string `json:"name"`
	// PortIdx is the physical port number.
	PortIdx int `json:"port_idx"`
}

// rawSwitchCaps records the switch hardware limits advertised by the controller.
type rawSwitchCaps struct {
	// MaxGlobalACLs counts available built-in ACL entries.
	MaxGlobalACLs flexInt `json:"max_global_acls"`
	// MaxCustomMACACLs counts available custom MAC ACL entries.
	MaxCustomMACACLs flexInt `json:"max_custom_mac_acls"`
	// MaxCustomIPACLs counts available custom IP ACL entries.
	MaxCustomIPACLs flexInt `json:"max_custom_ip_acls"`
	// MaxL3Intf counts available routed interfaces.
	MaxL3Intf flexInt `json:"max_l3_intf"`
}

// flexInt accepts integer limits from firmware that also reports them as strings.
type flexInt int

// UnmarshalJSON treats unrecognized limits as zero so one optional capability
// cannot invalidate the device inventory or imply hardware support.
func (v *flexInt) UnmarshalJSON(raw []byte) error {
	var value flexString
	_ = value.UnmarshalJSON(raw)
	n, err := strconv.Atoi(strings.TrimSpace(string(value)))
	if err != nil {
		n = 0
	}
	*v = flexInt(n)
	return nil
}

// rawNetworkTableEntry identifies a network in the gateway's live interface inventory.
type rawNetworkTableEntry struct {
	// ID references the legacy network configuration.
	ID string `json:"_id"`
	// ExternalID references the same network in the Integration API.
	ExternalID string `json:"external_id"`
	// Name identifies the network when firmware omits the IDs.
	Name string `json:"name"`
	// IPv6Subnets includes active prefixes obtained through prefix delegation.
	IPv6Subnets []string `json:"ipv6_subnets"`
	// IPv6Subnet is the single prefix reported by older firmware.
	IPv6Subnet string `json:"ipv6_subnet"`
	// IPv6StaticSubnet records the statically assigned IPv6 prefix.
	IPv6StaticSubnet string `json:"ipv6_static_subnet"`
}

// flexSTPCount unmarshals UniFi's stp_state_change_count, which modern switch
// firmware emits as an array of {mst, change_count} objects while older
// firmware may emit a plain integer.
type flexSTPCount int

// UnmarshalJSON decodes stp_state_change_count from either a plain integer or
// a list of {change_count} entries, summing all entries and defaulting to 0 on
// null or unrecognized shapes.
func (f *flexSTPCount) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = 0
		return nil
	}
	var n int
	if err := json.Unmarshal(data, &n); err == nil {
		*f = flexSTPCount(n)
		return nil
	}
	var entries []struct {
		ChangeCount int `json:"change_count"`
	}
	if err := json.Unmarshal(data, &entries); err == nil {
		total := 0
		for _, e := range entries {
			total += e.ChangeCount
		}
		*f = flexSTPCount(total)
		return nil
	}
	*f = 0
	return nil
}

// flexAggregatedBy preserves membership on firmware that omits the primary port index.
type flexAggregatedBy struct {
	portIdx int
	member  bool
}

// UnmarshalJSON accepts either a membership flag or a positive primary port index.
func (a *flexAggregatedBy) UnmarshalJSON(data []byte) error {
	*a = flexAggregatedBy{}
	if string(data) == "true" {
		a.member = true
	} else {
		var idx flexInt
		_ = idx.UnmarshalJSON(data)
		if idx > 0 {
			a.portIdx, a.member = int(idx), true
		}
	}
	return nil
}

// rawPort maps a single port entry in UniFi's port_table or port_overrides array.
type rawPort struct {
	// Dot1XCtrl selects the port authentication mode.
	Dot1XCtrl string `json:"dot1x_ctrl"`
	// VoiceNetworkConfID references the tagged voice VLAN.
	VoiceNetworkConfID string `json:"voice_networkconf_id"`
	// STPPortMode distinguishes disabled STP from an omitted setting.
	STPPortMode *bool `json:"stp_port_mode"`
	// MirrorPortIdx identifies the port whose traffic is copied.
	MirrorPortIdx int `json:"mirror_port_idx"`
	// AggregateNumPorts counts the configured links in the aggregate.
	AggregateNumPorts int `json:"aggregate_num_ports"`
	// Dot1XStatus is the operational authentication state from port_table.
	Dot1XStatus string `json:"dot1x_status"`
	// AggregatedBy identifies a secondary link in the switch's live port table.
	AggregatedBy flexAggregatedBy `json:"aggregated_by"`
	// IncludedNetworkIDs is the alternate controller spelling for the inclusion list.
	IncludedNetworkIDs []string `json:"included_networkconf_ids"`
	// TaggedNetworkIDs holds the controller IDs included on this trunk.
	TaggedNetworkIDs []string `json:"tagged_networkconf_ids"`
	// ExcludedNetworkIDs holds the controller IDs omitted from this trunk.
	ExcludedNetworkIDs  []string     `json:"excluded_networkconf_ids"`
	PortIdx             int          `json:"port_idx"`
	Name                string       `json:"name"`
	Enable              *bool        `json:"enable"`
	Up                  bool         `json:"up"`
	Speed               int          `json:"speed"`
	Media               string       `json:"media"`
	IsUplink            bool         `json:"is_uplink"`
	NetworkName         string       `json:"network_name"`
	OpMode              string       `json:"op_mode"`
	Forward             string       `json:"forward"`
	TaggedVLANMgmt      string       `json:"tagged_vlan_mgmt"`
	NativeNetworkConfID string       `json:"native_networkconf_id"`
	PortConfID          string       `json:"portconf_id"`
	SettingPreference   string       `json:"setting_preference"`
	PoEEnable           bool         `json:"poe_enable"`
	PoEMode             string       `json:"poe_mode"`
	PoEPower            flexString   `json:"poe_power"`
	PortSecurityEnabled *bool        `json:"port_security_enabled"`
	PortSecurityMACs    []string     `json:"port_security_mac_address"`
	Isolation           *bool        `json:"isolation"`
	MACTableCount       int          `json:"mac_table_count"`
	STPState            string       `json:"stp_state"`
	STPStateChangeCount flexSTPCount `json:"stp_state_change_count"`
	RXErrors            int64        `json:"rx_errors"`
	TXErrors            int64        `json:"tx_errors"`
	RXDropped           int64        `json:"rx_dropped"`
	TXDropped           int64        `json:"tx_dropped"`
	// TrustedPortMAC distinguishes an omitted binding from an explicit unlock.
	TrustedPortMAC *string `json:"trusted_port_mac"`
	// TrustedPortStatus is the operational device-lock state reported by the switch.
	TrustedPortStatus string `json:"trusted_port_status"`
}

// rawPortConf maps a UniFi switch port profile from /api/s/<site>/rest/portconf.
type rawPortConf struct {
	// Dot1XCtrl selects the port authentication mode.
	Dot1XCtrl string `json:"dot1x_ctrl"`
	// VoiceNetworkConfID references the tagged voice VLAN.
	VoiceNetworkConfID string `json:"voice_networkconf_id"`
	// STPPortMode distinguishes disabled STP from an omitted setting.
	STPPortMode *bool `json:"stp_port_mode"`
	// MirrorPortIdx identifies the port whose traffic is copied.
	MirrorPortIdx int `json:"mirror_port_idx"`
	// AggregateNumPorts counts the configured links in the aggregate.
	AggregateNumPorts int `json:"aggregate_num_ports"`
	// IncludedNetworkIDs is the alternate controller spelling for the inclusion list.
	IncludedNetworkIDs []string `json:"included_networkconf_ids"`
	// TaggedNetworkIDs holds the controller IDs included on this trunk.
	TaggedNetworkIDs []string `json:"tagged_networkconf_ids"`
	// ExcludedNetworkIDs holds the controller IDs omitted from this trunk.
	ExcludedNetworkIDs  []string `json:"excluded_networkconf_ids"`
	ID                  string   `json:"_id"`
	Name                string   `json:"name"`
	OpMode              string   `json:"op_mode"`
	Forward             string   `json:"forward"`
	TaggedVLANMgmt      string   `json:"tagged_vlan_mgmt"`
	NativeNetworkConfID string   `json:"native_networkconf_id"`
	PoEMode             string   `json:"poe_mode"`
	PortSecurityEnabled *bool    `json:"port_security_enabled"`
	PortSecurityMACs    []string `json:"port_security_mac_address"`
	Isolation           *bool    `json:"isolation"`
}

// rawNetwork maps the wire fields returned by /api/s/<site>/rest/networkconf.
type rawNetwork struct {
	// VPNType identifies the VPN protocol and whether this network hosts a server.
	VPNType string `json:"vpn_type,omitempty"`
	// L2TPAllowWeakCiphers reports whether the L2TP server permits legacy ciphers.
	L2TPAllowWeakCiphers bool `json:"l2tp_allow_weak_ciphers,omitempty"`
	// Enabled distinguishes disabled networks from firmware that omits the switch.
	Enabled *bool `json:"enabled"`
	// UPnPLanEnabled is omitted on newer LANs with automatic mapping disabled.
	UPnPLanEnabled *bool `json:"upnp_lan_enabled"`
	// WANNetworkGroup associates the WAN configuration with a physical uplink.
	WANNetworkGroup string `json:"wan_networkgroup"`
	// ExternalID is the integration network identifier.
	ExternalID string `json:"external_id"`
	// IPv6Subnets lists additional configured prefixes on this VLAN.
	IPv6Subnets []string `json:"ipv6_subnets"`
	// IPv6StaticSubnet records the statically assigned prefix.
	IPv6StaticSubnet string `json:"ipv6_static_subnet"`
	// ZoneID references the local Network firewall zone.
	ZoneID                  string     `json:"firewall_zone_id"`
	ID                      string     `json:"_id"`
	Name                    string     `json:"name"`
	Purpose                 string     `json:"purpose"`
	VLAN                    flexString `json:"vlan"`
	IPSubnet                string     `json:"ip_subnet"`
	IPv6Subnet              string     `json:"ipv6_subnet"`
	NetworkIsolationEnabled bool       `json:"network_isolation_enabled"`
	InternetAccessEnabled   *bool      `json:"internet_access_enabled"`
	DomainName              string     `json:"domain_name"`
	GatewayType             string     `json:"gateway_type"`
	GatewayDevice           string     `json:"gateway_device"`
	DHCPDEnabled            *bool      `json:"dhcpd_enabled"`
	DHCPDStart              string     `json:"dhcpd_start"`
	DHCPDStop               string     `json:"dhcpd_stop"`
	// DHCPDIP1 is the first trusted DHCP server on a legacy network.
	DHCPDIP1 string `json:"dhcpd_ip_1"`
	// DHCPDIP2 is the second trusted DHCP server.
	DHCPDIP2 string `json:"dhcpd_ip_2"`
	// DHCPDIP3 is the third trusted DHCP server.
	DHCPDIP3 string `json:"dhcpd_ip_3"`
	// DHCPGuardIP1 is the alternate name for the first trusted server slot.
	DHCPGuardIP1 string `json:"dhcpguard_ip_1"`
	// DHCPGuardIP2 is the second trusted DHCP server.
	DHCPGuardIP2 string `json:"dhcpguard_ip_2"`
	// DHCPGuardIP3 is the third trusted DHCP server.
	DHCPGuardIP3 string `json:"dhcpguard_ip_3"`
	// DHCPDDNSEnabled distinguishes active DNS overrides from retained form values.
	DHCPDDNSEnabled  *bool  `json:"dhcpd_dns_enabled"`
	DHCPGuardEnabled *bool  `json:"dhcpguard_enabled"`
	MDNSEnabled      *bool  `json:"mdns_enabled"`
	IGMPSnooping     *bool  `json:"igmp_snooping"`
	DHCPDDNS1        string `json:"dhcpd_dns_1"`
	DHCPDDNS2        string `json:"dhcpd_dns_2"`
}

// rawPortForward maps the wire fields returned by /api/s/<site>/rest/portforward.
type rawPortForward struct {
	// SrcLimitingEnabled controls the active source restriction.
	SrcLimitingEnabled *bool `json:"src_limiting_enabled"`
	// SrcLimitingType selects an inline IP or firewall group.
	SrcLimitingType string `json:"src_limiting_type"`
	// SrcGroupID references the source address group.
	SrcGroupID string `json:"src_firewall_group_id"`
	// DestinationIP selects the external listening address.
	DestinationIP string     `json:"destination_ip"`
	ID            string     `json:"_id"`
	Name          string     `json:"name"`
	Enabled       bool       `json:"enabled"`
	Proto         string     `json:"proto"`
	DstPort       flexString `json:"dst_port"`
	Fwd           string     `json:"fwd"`
	FwdPort       flexString `json:"fwd_port"`
	Src           string     `json:"src"`
	PfwdInterface string     `json:"pfwd_interface"`
	IPVersion     string     `json:"ip_version"`
}

// integrationPage matches the standard pagination envelope returned by all
// list endpoints in the official UniFi Network Integration API v1.
type integrationPage struct {
	Offset     int  `json:"offset"`
	Limit      int  `json:"limit"`
	Count      int  `json:"count"`
	TotalCount *int `json:"totalCount"`
	// Data keeps one extra row to detect overflow without allocating for every row.
	Data *[integrationPageLimit + 1]json.RawMessage `json:"data"`
}

// integrationSite maps a site entry returned by GET /integration/v1/sites.
type integrationSite struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	InternalReference string `json:"internalReference"`
}

// integrationClient maps a client entry returned by GET /integration/v1/sites/{id}/clients.
type integrationClient struct {
	// UplinkDeviceID identifies the serving AP or switch.
	UplinkDeviceID string   `json:"uplinkDeviceId"`
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Type           string   `json:"type"`
	MACAddress     string   `json:"macAddress"`
	IPAddress      string   `json:"ipAddress"`
	IPv6Addresses  []string `json:"ipv6Addresses"`
}

// integrationDevice maps a device entry returned by GET /integration/v1/sites/{id}/devices.
type integrationDevice struct {
	// Type identifies the adopted role when the controller includes it in the device list.
	Type string `json:"type"`

	ID              string `json:"id"`
	MACAddress      string `json:"macAddress"`
	IPAddress       string `json:"ipAddress"`
	Name            string `json:"name"`
	Model           string `json:"model"`
	State           string `json:"state"`
	FirmwareVersion string `json:"firmwareVersion"`
	// FirmwareUpdatable is nil when the controller omits the update status.
	FirmwareUpdatable *bool `json:"firmwareUpdatable"`
}

// wifiNetworkRef identifies either a specific VLAN or the site's native network.
type wifiNetworkRef struct {
	// Type distinguishes SPECIFIC and NATIVE references.
	Type string `json:"type"`
	// NetworkID identifies a specific network.
	NetworkID string `json:"networkId"`
}

// UnmarshalJSON accepts both the typed network reference and older string IDs.
func (ref *wifiNetworkRef) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		var id string
		if err := json.Unmarshal(data, &id); err != nil {
			return err
		}
		*ref = wifiNetworkRef{Type: "SPECIFIC", NetworkID: id}
		return nil
	}
	type object wifiNetworkRef
	var decoded object
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*ref = wifiNetworkRef(decoded)
	return nil
}

// integrationBroadcast contains only the inventory fields needed from Wi-Fi list and detail responses.
type integrationBroadcast struct {
	// ID is the Integration broadcast identifier.
	ID string `json:"id"`
	// Name is the advertised SSID.
	Name string `json:"name"`
	// Enabled distinguishes disabled broadcasts from incomplete responses.
	Enabled *bool `json:"enabled"`
	// ClientIsolationEnabled is available on broadcast details.
	ClientIsolationEnabled *bool `json:"clientIsolationEnabled"`
	// Network identifies a specific backing network or the native network.
	Network wifiNetworkRef `json:"network"`
	// BroadcastingDeviceFilter can scope the broadcast to individual adopted APs.
	BroadcastingDeviceFilter struct {
		// Type distinguishes device lists from tag-based filters.
		Type string `json:"type"`
		// DeviceIDs identifies the members of a DEVICES filter.
		DeviceIDs []string `json:"deviceIds"`
	} `json:"broadcastingDeviceFilter"`
	// SecurityConfiguration decodes security metadata without key material.
	SecurityConfiguration struct {
		// Type identifies the WPA generation and authentication mechanism.
		Type string `json:"type"`
		// Encryption distinguishes Enhanced Open variants from plain open Wi-Fi.
		Encryption string `json:"encryption"`
		// PMFMode identifies the management frame protection policy.
		PMFMode string `json:"pmfMode"`
		// SecurityMode identifies the 192-bit Enterprise suite.
		SecurityMode string `json:"securityMode"`
		// PresharedKeysEnabled can identify private keys even if their assignments are hidden.
		PresharedKeysEnabled bool `json:"presharedKeysEnabled"`
		// PPSKNetworks lists per-key network assignments on the overview.
		PPSKNetworks []wifiNetworkRef `json:"presharedKeyNetworkIds"`
		// PresharedKeys decodes only network references from the detail response.
		PresharedKeys []struct {
			// Network selects the VLAN assigned to this key.
			Network wifiNetworkRef `json:"network"`
		} `json:"presharedKeys"`
	} `json:"securityConfiguration"`
	// HotspotConfiguration is present for captive portals and Passpoint broadcasts.
	HotspotConfiguration *struct{} `json:"hotspotConfiguration"`
}

// integrationDeviceDetail provides physical links when legacy switch settings are unavailable.
type integrationDeviceDetail struct {
	// ID identifies the device that owns the interfaces.
	ID string `json:"id"`
	// Uplink identifies the parent through the Integration inventory.
	Uplink struct {
		// Type identifies the reported uplink medium.
		Type string `json:"type"`
		// DeviceID refers to the upstream adopted device.
		DeviceID string `json:"deviceId"`
	} `json:"uplink"`
	// Interfaces contains the reported physical ports.
	Interfaces struct {
		// Ports lists link telemetry for Ethernet and optical interfaces.
		Ports []struct {
			// Idx is the physical port number.
			Idx int `json:"idx"`
			// State is the current link state.
			State string `json:"state"`
			// MaxSpeedMbps is the rated speed of the interface.
			MaxSpeedMbps int `json:"maxSpeedMbps"`
			// SpeedMbps is the negotiated speed when supplied.
			SpeedMbps int `json:"speedMbps"`
			// Connector identifies the physical media.
			Connector string `json:"connector"`
		} `json:"ports"`
	} `json:"interfaces"`
}

// integrationNetwork maps a network/VLAN entry returned by GET /integration/v1/sites/{id}/networks.
type integrationNetwork struct {
	// VPN settings come from the matching legacy network configuration.
	vpnType              string
	l2tpAllowWeakCiphers bool
	// Enabled distinguishes disabled networks from firmware that omits the switch.
	Enabled *bool `json:"enabled"`
	// upnpLanEnabled comes exclusively from a matching legacy configuration.
	upnpLanEnabled *bool
	// collectedIPv6 holds the prefixes gathered from list, detail, and legacy records.
	collectedIPv6 []string
	// DeviceID identifies the routing switch for a switch-managed network.
	DeviceID string `json:"deviceId"`
	// MDNSForwardingEnabled reports mDNS reflection on Network 11.
	MDNSForwardingEnabled *bool `json:"mdnsForwardingEnabled"`
	// guardServers holds the trusted servers from the best available inventory.
	guardServers []string
	// DHCPGuarding is present when DHCP guarding is configured.
	DHCPGuarding *struct {
		Trusted []string `json:"trustedDhcpServerIpAddresses"`
	} `json:"dhcpGuarding"`
	ID                    string     `json:"id"`
	Name                  string     `json:"name"`
	Purpose               string     `json:"purpose"`
	Management            string     `json:"management"`
	VLANID                flexString `json:"vlanId"`
	Subnet                string     `json:"subnet"`
	IPv6Subnet            string     `json:"ipv6Subnet"`
	IsolationEnabled      bool       `json:"isolationEnabled"`
	InternetAccessEnabled *bool      `json:"internetAccessEnabled"`
	ZoneID                string     `json:"zoneId"`
	RouterDeviceMAC       string     `json:"routerDeviceMac"`
	GatewayDevice         string     `json:"gatewayDevice"`
	DHCPStart             string     `json:"dhcpStart"`
	DHCPEnd               string     `json:"dhcpEnd"`
	DomainName            string     `json:"domainName"`
	DHCPGuardEnabled      *bool      `json:"dhcpGuardEnabled"`
	MDNSEnabled           *bool      `json:"mdnsEnabled"`
	IGMPSnooping          *bool      `json:"igmpSnooping"`
	DNSServers            []string   `json:"dnsServers"`
	IPv4Configuration     *struct {
		HostIPAddress     string `json:"hostIpAddress"`
		PrefixLength      int    `json:"prefixLength"`
		DHCPConfiguration *struct {
			Mode           string `json:"mode"`
			Enabled        *bool  `json:"enabled"`
			DomainName     string `json:"domainName"`
			IPAddressRange *struct {
				Start string `json:"start"`
				Stop  string `json:"stop"`
			} `json:"ipAddressRange"`
			// DNSOverride contains explicit DNS server overrides.
			DNSOverride          []string `json:"dnsServerIpAddressesOverride"`
			DNSServerIPAddresses []string `json:"dnsServerIpAddresses"`
		} `json:"dhcpConfiguration"`
	} `json:"ipv4Configuration"`
	IPv6Configuration *struct {
		Subnet        string `json:"subnet"`
		Prefix        string `json:"prefix"`
		HostIPAddress string `json:"hostIpAddress"`
		PrefixLength  int    `json:"prefixLength"`
	} `json:"ipv6Configuration"`
}

// integrationFirewallZone maps a zone entry returned by GET /integration/v1/sites/{id}/firewall/zones.
type integrationFirewallZone struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	NetworkIDs []string `json:"networkIds"`
	Metadata   *struct {
		Origin string `json:"origin"`
	} `json:"metadata"`
}

// integrationFirewallPolicy maps a policy entry returned by GET /integration/v1/sites/{id}/firewall/policies.
type integrationFirewallPolicy struct {
	// IPSecFilter constrains IPsec traffic when present.
	IPSecFilter string `json:"ipsecFilter"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	Index       *int   `json:"index"`
	Action      struct {
		Type               string `json:"type"`
		AllowReturnTraffic bool   `json:"allowReturnTraffic"`
	} `json:"action"`
	Source                integrationPolicyEndpoint `json:"source"`
	Destination           integrationPolicyEndpoint `json:"destination"`
	ConnectionStateFilter []string                  `json:"connectionStateFilter"`
	MatchReturnTraffic    bool                      `json:"matchReturnTraffic"`
	Schedule              *struct {
		Mode string `json:"mode"`
		Name string `json:"name"`
	} `json:"schedule"`
	IPProtocolScope *struct {
		IPVersion      string `json:"ipVersion"`
		ProtocolFilter *struct {
			Type          string          `json:"type"`
			MatchOpposite bool            `json:"matchOpposite"`
			Protocol      json.RawMessage `json:"protocol"`
			NamedProtocol string          `json:"namedProtocol"`
			Preset        json.RawMessage `json:"preset"`
			PresetName    string          `json:"presetName"`
		} `json:"protocolFilter"`
	} `json:"ipProtocolScope"`
	LoggingEnabled bool `json:"loggingEnabled"`
	Metadata       *struct {
		Origin string `json:"origin"`
	} `json:"metadata"`
}

// integrationPolicyEndpoint maps the source or destination filter block of an
// Integration v1 firewall policy.
type integrationPolicyEndpoint struct {
	ZoneID        string                    `json:"zoneId"`
	TrafficFilter *integrationTrafficFilter `json:"trafficFilter"`
}

type integrationTrafficFilter struct {
	Type             string                      `json:"type"`
	IPAddressFilter  *integrationIPAddressFilter `json:"ipAddressFilter"`
	PortFilter       *integrationPortFilter      `json:"portFilter"`
	NetworkFilter    *integrationNetworkFilter   `json:"networkFilter"`
	MACAddressFilter *flexMACFilter              `json:"macAddressFilter"`
}

type integrationIPAddressFilter struct {
	Type                  string                   `json:"type"`
	MatchOpposite         bool                     `json:"matchOpposite"`
	TrafficMatchingListID string                   `json:"trafficMatchingListId"`
	Items                 []integrationFilterValue `json:"items"`
}

type integrationFilterValue struct {
	// Start is the first IP in a range.
	Start string `json:"start"`
	// Stop is the last IP in a range.
	Stop  string     `json:"stop"`
	Type  string     `json:"type"`
	Value flexString `json:"value"`
}

type integrationPortFilter struct {
	Type                  string                      `json:"type"`
	MatchOpposite         bool                        `json:"matchOpposite"`
	TrafficMatchingListID string                      `json:"trafficMatchingListId"`
	Items                 []integrationPortFilterItem `json:"items"`
}

type integrationPortFilterItem struct {
	// Stop is the inclusive end used by integration v1.
	Stop  int        `json:"stop"`
	Type  string     `json:"type"`
	Value flexString `json:"value"`
	Start int        `json:"start"`
	End   int        `json:"end"`
}

type integrationNetworkFilter struct {
	MatchOpposite bool     `json:"matchOpposite"`
	NetworkIDs    []string `json:"networkIds"`
}

// flexMACFilter decodes UniFi Integration API v1's macAddressFilter, which may
// be emitted either as a single MAC string ("aa:bb:cc:dd:ee:ff") or as a
// structured object ({macAddresses: [...], matchOpposite: bool}).
type flexMACFilter struct {
	// TrafficMatchingListID references a named MAC address list.
	TrafficMatchingListID string   `json:"trafficMatchingListId"`
	MatchOpposite         bool     `json:"matchOpposite"`
	MACAddresses          []string `json:"macAddresses"`
}

// UnmarshalJSON decodes macAddressFilter from either a single MAC address
// string or a structured {macAddresses, matchOpposite} JSON object.
func (f *flexMACFilter) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		if norm := strings.TrimSpace(single); norm != "" {
			f.MACAddresses = []string{norm}
		}
		return nil
	}
	type alias flexMACFilter
	var obj alias
	if err := json.Unmarshal(data, &obj); err != nil {
		return err
	}
	*f = flexMACFilter(obj)
	return nil
}

// integrationACLRule maps a switch ACL rule returned by GET /integration/v1/sites/{id}/acl-rules.
type integrationACLRule struct {
	// wireError records any strict schema validation error encountered while
	// decoding this rule so coverage is marked partial even when disabled.
	wireError string
	// Description is descriptive metadata.
	Description string `json:"description"`
	// Metadata records provenance without selector semantics.
	Metadata              json.RawMessage         `json:"metadata"`
	ID                    string                  `json:"id"`
	Type                  string                  `json:"type"` // "IPV4" | "IPV6" | "MAC"
	Name                  string                  `json:"name"`
	Enabled               *bool                   `json:"enabled"`
	Index                 *int                    `json:"index"`
	Action                string                  `json:"action"` // "ALLOW" | "BLOCK" | "DROP" | "REJECT"
	ProtocolFilter        []string                `json:"protocolFilter"`
	NetworkIDFilter       string                  `json:"networkIdFilter"`
	NetworkIDs            []string                `json:"networkIds"`
	EnforcingDeviceFilter *integrationDeviceRef   `json:"enforcingDeviceFilter"`
	SourceFilter          *integrationACLEndpoint `json:"sourceFilter"`
	DestinationFilter     *integrationACLEndpoint `json:"destinationFilter"`
}

// integrationDeviceRef maps an enforcingDeviceFilter on an Integration v1 ACL rule.
type integrationDeviceRef struct {
	Type      string   `json:"type"`
	DeviceIDs []string `json:"deviceIds"`
}

// integrationACLEndpoint maps the sourceFilter or destinationFilter object on a
// UniFi Integration v1 switch ACL rule across UniFi Network 10.x and 11.x schemas.
type integrationACLEndpoint struct {
	Type                 string   `json:"type"`
	MatchOpposite        bool     `json:"matchOpposite"`
	NetworkIDs           []string `json:"networkIds"`
	IPAddressesOrSubnets []string `json:"ipAddressesOrSubnets"`
	IPAddresses          []string `json:"ipAddresses"`
	IPs                  []string `json:"ips"`
	MACAddresses         []string `json:"macAddresses"`
	PrefixLength         *int     `json:"prefixLength"`
	Ports                []int    `json:"ports"`
	PortFilter           []int    `json:"portFilter"`
	Items                []struct {
		Type  string          `json:"type"`
		Value flexString      `json:"value"`
		Start json.RawMessage `json:"start"`
		Stop  json.RawMessage `json:"stop"`
		End   int             `json:"end"`
	} `json:"items"`
}

// integrationTrafficMatchingList maps a Network List (Port List or IP List)
// returned by GET /integration/v1/sites/{id}/traffic-matching-lists.
type integrationTrafficMatchingList struct {
	ID    string `json:"id"`
	Type  string `json:"type"` // "PORTS" | "IPV4_ADDRESSES" | "IPV6_ADDRESSES"
	Name  string `json:"name"`
	Items []struct {
		Type  string     `json:"type"`
		Value flexString `json:"value"`
		Start flexString `json:"start"`
		Stop  flexString `json:"stop"`
		End   int        `json:"end"`
	} `json:"items"`
}

// UnmarshalJSON preserves malformed ACLs as evidence of partial table coverage.
func (r *integrationACLRule) UnmarshalJSON(raw []byte) error {
	type plain integrationACLRule
	var v plain
	err := decodeWireRow(raw, "acl", &v)
	*r = integrationACLRule(v)
	if err != nil {
		r.wireError = err.Error()
	}
	return nil
}
