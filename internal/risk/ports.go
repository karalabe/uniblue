// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package risk

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/unifi"
)

// externalNamePattern infers physically exposed outdoor/perimeter switches or
// port drops when the operator has not explicitly pinned them in config.yaml.
var externalNamePattern = regexp.MustCompile(`(?i)\b(garage|outdoor|exterior|external|outside|garden|gate|gatehouse|shed|barn|driveway|patio|porch|terrace|yard|balcony|street|perimeter|intercom|doorbell|front\s*door|back\s*door|carport)\b`)

// cameraPeerPattern flags ports directly powering IP cameras or doorbells that
// are frequently mounted outside the physical building perimeter.
var cameraPeerPattern = regexp.MustCompile(`(?i)\b(cam|camera|doorbell|intercom|g3|g4|g5|protect|hikvision|dahua|reolink|axis)\b`)

// PortPeer represents a wired client or downstream UniFi device attached to one
// physical switch port.
type PortPeer struct {
	// Name is the display name of the connected host or downstream switch/AP.
	Name string `json:"name"`

	// MAC is the normalized lowercase hardware address.
	MAC string `json:"mac"`

	// IP is the connected host's IPv4 address, if known.
	IP string `json:"ip,omitempty"`

	// Kind distinguishes "client" from downstream UniFi "device".
	Kind string `json:"kind"`

	// VLAN is the client's resolved network name, if known.
	VLAN string `json:"vlan,omitempty"`
}

// SwitchPortView merges live link state, VLAN/MAC configuration, physical
// perimeter zoning, connected peers, and security status for one switch port.
type SwitchPortView struct {
	// Overrides lists the active decisions covering findings on this jack. Other findings
	// on the jack can remain open.
	Overrides []Decision `json:"overrides,omitempty"`
	// PortIdx is the 1-based physical port number on the switch.
	PortIdx int `json:"port_idx"`

	// Name is the controller-configured or default port label.
	Name string `json:"name"`

	// Label is an operator-defined or inferred perimeter description for the port.
	Label string `json:"label,omitempty"`

	// Zone classifies the port's physical perimeter role ("external",
	// "external_uplink", "internal", "uplink", "wan", or "unused").
	Zone string `json:"zone"`

	// ZoneSource records how Zone was determined ("config", "auto", "parent_link", or "default").
	ZoneSource string `json:"zone_source"`

	// State summarizes link and admin status ("active", "inactive_enabled", or "disabled").
	State string `json:"state"`

	// Enabled reports whether the port is administratively enabled.
	Enabled bool `json:"enabled"`

	// Up reports whether a physical Ethernet or SFP link is currently active.
	Up bool `json:"up"`

	// Speed is the negotiated link rate in Mbps (0 when down).
	Speed int `json:"speed"`

	// Media is the physical port media type (e.g., "GE", "2.5GE", "SFP", "SFP+").
	Media string `json:"media,omitempty"`

	// PoEEnabled reports whether PoE power is actively delivered on this port.
	PoEEnabled bool `json:"poe_enabled,omitempty"`

	// PoEMode is the configured PoE operating mode ("auto", "off", "passthrough", etc.).
	PoEMode string `json:"poe_mode,omitempty"`

	// PoEPower is the raw live PoE draw string reported by the controller.
	PoEPower string `json:"poe_power,omitempty"`

	// PoEPowerWatts is the parsed numeric PoE power draw in watts.
	PoEPowerWatts float64 `json:"poe_power_watts,omitempty"`

	// NativeVLAN is the resolved native/untagged VLAN display name.
	NativeVLAN string `json:"native_vlan,omitempty"`

	// VoiceVLAN identifies the separate tagged VLAN advertised to phones.
	VoiceVLAN string `json:"voice_vlan,omitempty"`
	// Dot1XCtrl is the configured authentication mode.
	Dot1XCtrl string `json:"dot1x_ctrl,omitempty"`
	// Dot1XStatus is the live authentication state.
	Dot1XStatus string `json:"dot1x_status,omitempty"`
	// Dot1XSiteEnabled reports that the controller confirmed site-wide authentication.
	Dot1XSiteEnabled bool `json:"dot1x_site_enabled,omitempty"`
	// Dot1XFallbackVLAN names the network assigned if authentication fails.
	Dot1XFallbackVLAN string `json:"dot1x_fallback_vlan,omitempty"`
	// Dot1XSiteDisabled reports that site settings disable the configured port mode.
	Dot1XSiteDisabled bool `json:"dot1x_site_disabled,omitempty"`
	// OpMode identifies the port's effective role, including secondary aggregate links.
	OpMode string `json:"op_mode,omitempty"`
	// MirrorPortIdx identifies the source copied to a mirror destination.
	MirrorPortIdx int `json:"mirror_port_idx,omitempty"`
	// AggregatedBy identifies the primary port of a secondary aggregate link.
	AggregatedBy int `json:"aggregated_by,omitempty"`
	// IsLAGMember identifies secondary links even when their primary index is absent.
	IsLAGMember bool `json:"is_lag_member,omitempty"`
	// STPDisabled reports an explicit per-port spanning tree disable.
	STPDisabled bool `json:"stp_disabled,omitempty"`

	// TaggedPolicy is the effective tagged-VLAN forwarding policy
	// ("all", "block_all", "custom", "disabled", or "unknown").
	TaggedPolicy string `json:"tagged_policy"`

	// VLANCoverageUnknown reports that an enabled exterior port references a native, voice,
	// or custom tagged network missing from the site inventory.
	VLANCoverageUnknown bool `json:"vlan_coverage_unknown,omitempty"`

	// PortSecurity reports whether MAC restriction, Device Lock or per-device 802.1X is effective.
	PortSecurity bool `json:"port_security"`

	// MACRestriction reports whether the port enforces a MAC allowlist independently of 802.1X.
	MACRestriction bool `json:"mac_restriction,omitempty"`

	// PortSecurityUnknown reports when the controller omitted the effective setting.
	PortSecurityUnknown bool `json:"port_security_unknown,omitempty"`

	// PortSecurityMACs lists explicitly permitted MAC addresses when PortSecurity is enabled.
	PortSecurityMACs []string `json:"port_security_macs,omitempty"`

	// TrustedPortMAC identifies the device bound to this port by UniFi Device Lock.
	TrustedPortMAC string `json:"trusted_port_mac,omitempty"`

	// TrustedPortStatus is the switch's runtime status for the bound device.
	TrustedPortStatus string `json:"trusted_port_status,omitempty"`

	// Isolation reports whether L2 Switch Port Isolation is enabled on this port.
	Isolation bool `json:"isolation,omitempty"`

	// IsolationUnknown reports when the effective port isolation setting could not be resolved.
	IsolationUnknown bool `json:"isolation_unknown,omitempty"`

	// MACTableCount is the number of active MAC addresses learned on this port.
	MACTableCount int `json:"mac_table_count,omitempty"`

	// STPState is the Spanning Tree port state ("forwarding", "discarding", "blocking", "disabled").
	STPState string `json:"stp_state,omitempty"`

	// RXErrors counts receive frame errors on this port.
	RXErrors int64 `json:"rx_errors,omitempty"`

	// TXErrors counts transmit frame errors on this port.
	TXErrors int64 `json:"tx_errors,omitempty"`

	// Peers lists wired clients and downstream UniFi devices connected to this port.
	Peers []PortPeer `json:"peers,omitempty"`

	// Status summarizes the port's evaluated security health ("ok", "warn", or "critical").
	Status string `json:"status"`

	// Issues lists human-readable security or link warnings identified on this port.
	Issues []string `json:"issues,omitempty"`
}

// EnabledUnusedJack reports whether the aggregate unused-port finding lists this jack, so the
// house view and the finding name the same jacks.
func (p *SwitchPortView) EnabledUnusedJack() bool {
	return p.Zone == "unused" && (p.State == "active" || p.State == "inactive_enabled") ||
		p.Zone == "external" && p.State == "inactive_enabled" && !p.IsLAGMember && p.OpMode != "mirror"
}

// SwitchDeviceView summarizes physical port allocation and perimeter security
// for one UniFi switch, gateway, or In-Wall AP.
type SwitchDeviceView struct {
	// Name is the friendly UniFi device name.
	Name string `json:"name"`

	// MAC is the normalized lowercase hardware address of the device.
	MAC string `json:"mac"`

	// IP is the management IP address of the device.
	IP string `json:"ip"`

	// Model is the UniFi hardware model code.
	Model string `json:"model"`

	// Type is the normalized controller device type (e.g., "usw", "udm", "uap").
	Type string `json:"type"`

	// ExternalDevice reports whether the entire device sits outside the secured building perimeter.
	ExternalDevice bool `json:"external_device"`

	// ZoneSource records an explicit placement ("config") or a name-based inference ("auto").
	ZoneSource string `json:"zone_source,omitempty"`

	// UplinkName is the parent UniFi device display name reported via LLDP, if any.
	UplinkName string `json:"uplink_name,omitempty"`

	// UplinkPort is the remote port number on the parent switch or gateway.
	UplinkPort int `json:"uplink_port,omitempty"`

	// TotalPorts is the total number of physical ports reported on this device.
	TotalPorts int `json:"total_ports"`

	// ActivePorts counts enabled ports with an active physical link up.
	ActivePorts int `json:"active_ports"`

	// InactiveEnabledPorts counts administratively enabled ports with no link up.
	InactiveEnabledPorts int `json:"inactive_enabled_ports"`

	// DisabledPorts counts administratively disabled ports.
	DisabledPorts int `json:"disabled_ports"`

	// ExternalPorts counts ports classified as "external" or "external_uplink".
	ExternalPorts int `json:"external_ports"`

	// AtRiskPorts counts distinct ports with physical security or STP issues.
	// Advisory notes about indoor trunks or link errors alone do not count.
	AtRiskPorts int `json:"at_risk_ports"`

	// Ports holds the per-port security and link views sorted by port index.
	Ports []SwitchPortView `json:"ports"`
}

// ClassifyDevicePerimeter reports whether a device is outside the secured
// perimeter. The source is "config" for an explicit placement, "auto" for an
// inferred exterior device, or empty for a device assumed to be indoors.
func ClassifyDevicePerimeter(dev unifi.Device, netCfg config.NetworkConfig) (external bool, source string) {
	mac, _ := config.ParseCanonicalMAC(dev.MAC)
	name := strings.TrimSpace(dev.Name)
	matches := func(selectors []string) bool {
		for _, raw := range selectors {
			selector := strings.TrimSpace(raw)
			if selector != "" && (strings.EqualFold(selector, name) || mac != "" && config.CanonicalMAC(selector) == mac) {
				return true
			}
		}
		return false
	}
	switch {
	case matches(netCfg.ExternalDevices):
		return true, "config"
	case matches(netCfg.InternalDevices):
		return false, "config"
	case externalNamePattern.MatchString(dev.Name):
		return true, "auto"
	default:
		return false, ""
	}
}

// AnalyzeSwitchPorts inspects every UniFi device's physical Ethernet/SFP ports,
// resolves explicit and auto-inferred physical perimeter zones (including
// tracing LLDP uplinks from external switches back to indoor parent feeder
// ports), maps connected peers, and emits high-signal physical-layer security
// findings and per-switch posture notes.
func AnalyzeSwitchPorts(
	snap *unifi.Snapshot,
	netCfg config.NetworkConfig,
	trustedSet, isolatedSet map[string]struct{},
) ([]SwitchDeviceView, []checks.Finding, []PostureNote) {
	if snap == nil || len(snap.Devices) == 0 {
		return nil, nil, nil
	}

	portRuleByKey := make(map[string]config.PhysicalPortRule, len(netCfg.PhysicalPorts))
	for _, r := range netCfg.PhysicalPorts {
		key := fmt.Sprintf("%s|%d", config.CanonicalMAC(r.Device), r.Port)
		portRuleByKey[key] = r
	}

	// Index connected wired clients and downstream UniFi devices by (parentMAC, portIdx).
	peersByPort := make(map[string][]PortPeer)
	for _, cl := range snap.Clients {
		if cl.SwitchMAC == "" || cl.SwitchPort <= 0 {
			continue
		}
		k := fmt.Sprintf("%s|%d", config.CanonicalMAC(cl.SwitchMAC), cl.SwitchPort)
		peersByPort[k] = append(peersByPort[k], PortPeer{
			Name: cl.DisplayName(),
			MAC:  strings.ToLower(cl.MAC),
			IP:   cl.IP,
			Kind: "client",
			VLAN: cl.NetworkName,
		})
	}
	// Include portless devices here because an outdoor AP can expose its
	// parent's feeder cable even when it reports no switch ports of its own.
	var notes []PostureNote
	type perimeter struct {
		external bool
		source   string
	}
	placements := make([]perimeter, len(snap.Devices))
	extFeederPorts := make(map[string]string)
	for i, d := range snap.Devices {
		external, source := ClassifyDevicePerimeter(d, netCfg)
		placements[i] = perimeter{external, source}
		if !external && source == "config" && externalNamePattern.MatchString(d.Name) {
			notes = append(notes, PostureNote{
				Severity: checks.SeverityInfo,
				Title:    fmt.Sprintf("Physical location override: %s treated as indoor", d.Name),
				Detail:   "Outdoor physical-access checks are relaxed because this device is explicitly marked indoor.",
			})
		}
		if d.UplinkMAC != "" && d.UplinkPort > 0 {
			k := fmt.Sprintf("%s|%d", config.CanonicalMAC(d.UplinkMAC), d.UplinkPort)
			peersByPort[k] = append(peersByPort[k], PortPeer{
				Name: d.Name,
				MAC:  strings.ToLower(d.MAC),
				IP:   d.IP,
				Kind: "device",
			})
			if external {
				extFeederPorts[k] = d.Name
			}
		}
	}

	var views []SwitchDeviceView
	var findings []checks.Finding
	site := snap.SecuritySettings
	// Cached settings preserve known exposures. Lock credit requires a current observation.
	dot1xEnabled := site.PortAuthenticationEnabled()
	dot1xKnown := site != nil && site.Dot1XEnabled != nil && (snap.Visibility == nil || snap.Visibility.SettingsAvailable)
	cachedOff := site != nil && site.Dot1XEnabled != nil && !*site.Dot1XEnabled
	var fallback unifi.Network
	var fallbackIsolated bool
	if dot1xEnabled && site.Dot1XFallbackNetworkID != "" {
		fallback = configuredNetwork(snap, site.Dot1XFallbackNetworkID, site.Dot1XFallbackNetworkName)
		// Live port events also use this evaluator without precomputed VLAN tiers.
		tier := isolatedSet
		if tier == nil {
			_, tier = resolveVLANTiers(snap, netCfg)
		}
		fallbackIsolated = networkInTier(fallback, tier)
	}
	fallbackName := cmp.Or(fallback.Name, fallback.ID)

	networksByID := make(map[string]*unifi.Network, len(snap.Networks))
	for i := range snap.Networks {
		n := &snap.Networks[i]
		if n.ID != "" {
			networksByID[n.ID] = n
		}
	}
	for i, dev := range snap.Devices {
		if len(dev.Ports) == 0 {
			continue
		}
		devMAC := strings.ToLower(dev.MAC)
		macKey, nameKey := config.CanonicalMAC(dev.MAC), config.CanonicalMAC(dev.Name)
		extSource, devExternal := placements[i].source, placements[i].external

		dv := SwitchDeviceView{
			Name:           dev.Name,
			MAC:            devMAC,
			IP:             dev.IP,
			Model:          dev.Model,
			Type:           dev.Type,
			ExternalDevice: devExternal,
			ZoneSource:     extSource,
			UplinkName:     dev.UplinkName,
			UplinkPort:     dev.UplinkPort,
			TotalPorts:     len(dev.Ports),
			Ports:          make([]SwitchPortView, 0, len(dev.Ports)),
		}

		var extUnusedPorts []int
		var indoorUnusedPorts []int
		var indoorTrunkAccessPorts []int

		for _, sp := range dev.Ports {
			portKey := fmt.Sprintf("%s|%d", macKey, sp.PortIdx)
			peers := peersByPort[portKey]
			sort.Slice(peers, func(i, j int) bool { return peers[i].Name < peers[j].Name })

			// Look up any explicit physical_ports rule by MAC or device name.
			rule, hasRule := portRuleByKey[portKey]
			if !hasRule {
				rule, hasRule = portRuleByKey[fmt.Sprintf("%s|%d", nameKey, sp.PortIdx)]
			}

			state := "inactive_enabled"
			if !sp.Enabled {
				state = "disabled"
				dv.DisabledPorts++
			} else if sp.Up {
				state = "active"
				dv.ActivePorts++
			} else {
				dv.InactiveEnabledPorts++
			}

			taggedPolicy := sp.TaggedPolicy()

			// Resolve physical zone with clear precedence:
			// 1. Explicit config physical_ports rule
			// 2. WAN interface
			// 3. Parent feeder cable to an external switch/AP (external_uplink)
			// 4. Whole device marked external (config or auto)
			// 5. Device uplink / downstream indoor UniFi device link
			// 6. Auto-inferred outdoor/camera port name or camera peer
			// 7. Default indoor/internal
			zone := "internal"
			zoneSrc := "default"
			label := ""
			if hasRule {
				zone = strings.ToLower(strings.TrimSpace(rule.Zone))
				zoneSrc = "config"
				label = rule.Label
			} else if sp.IsWAN {
				zone = "wan"
				zoneSrc = "auto"
			} else if extChild, isFeeder := extFeederPorts[portKey]; isFeeder && !devExternal {
				zone = "external_uplink"
				zoneSrc = "parent_link"
				label = "Feeds external " + extChild
			} else if devExternal {
				if sp.IsUplink || hasUniFiDevicePeer(peers) {
					zone = "uplink"
					zoneSrc = extSource
					if sp.IsUplink {
						label = "External device uplink"
					} else {
						label = "External device UniFi downlink"
					}
				} else {
					zone = "external"
					zoneSrc = extSource
				}
			} else if sp.IsUplink || hasUniFiDevicePeer(peers) {
				zone = "uplink"
				zoneSrc = "auto"
			} else if externalNamePattern.MatchString(sp.Name) || hasCameraPeer(peers) {
				zone = "external"
				zoneSrc = "auto"
			}

			external := zone == "external" || zone == "external_uplink"
			if external {
				dv.ExternalPorts++
			}

			native := configuredNetwork(snap, sp.NativeNetworkID, sp.NativeNetworkName)
			nativeIsTrusted := networkInTier(native, trustedSet)
			nativeIsIsolated := networkInTier(native, isolatedSet)
			isTrunkAll := taggedPolicy == "all"
			portAuth := dot1xEnabled && sp.Uses8021X()
			fallbackExposed := external && portAuth && fallbackName != "" && !fallbackIsolated
			locked := sp.DeviceLocked() || (dot1xKnown && dot1xEnabled && sp.Dot1XLocked() && !fallbackExposed)
			authUnknown := !dot1xKnown && !cachedOff && sp.Dot1XLocked()
			voice := configuredNetwork(snap, sp.VoiceNetworkID, sp.VoiceNetworkName)

			pv := SwitchPortView{
				PortIdx:             sp.PortIdx,
				Name:                sp.Name,
				Label:               label,
				Zone:                zone,
				ZoneSource:          zoneSrc,
				State:               state,
				Enabled:             sp.Enabled,
				Up:                  sp.Up,
				Speed:               sp.Speed,
				Media:               sp.Media,
				PoEEnabled:          sp.PoEEnabled,
				PoEMode:             sp.PoEMode,
				PoEPower:            sp.PoEPower,
				PoEPowerWatts:       sp.PoEPowerWatts,
				NativeVLAN:          sp.NativeNetworkName,
				TaggedPolicy:        taggedPolicy,
				PortSecurity:        locked,
				PortSecurityUnknown: !locked && (sp.PortSecurityUnknown || authUnknown),
				VoiceVLAN:           cmp.Or(voice.Name, voice.ID),
				Dot1XCtrl:           sp.Dot1XCtrl,
				Dot1XStatus:         sp.Dot1XStatus,
				Dot1XSiteDisabled:   sp.Dot1XCtrl != "" && cachedOff,
				Dot1XSiteEnabled:    sp.Dot1XCtrl != "" && dot1xKnown && dot1xEnabled,
				MACRestriction:      sp.PortSecurityEnabled,
				OpMode:              strings.ToLower(sp.OpMode),
				MirrorPortIdx:       sp.MirrorPortIdx,
				AggregatedBy:        sp.AggregatedBy,
				IsLAGMember:         sp.IsLAGMember,
				STPDisabled:         sp.STPPortMode != nil && !*sp.STPPortMode,
				PortSecurityMACs:    sp.PortSecurityMACs,
				TrustedPortMAC:      sp.TrustedPortMAC,
				TrustedPortStatus:   sp.TrustedPortStatus,
				Isolation:           sp.Isolation,
				IsolationUnknown:    sp.IsolationUnknown,
				MACTableCount:       sp.MACTableCount,
				STPState:            sp.STPState,
				RXErrors:            sp.RXErrors,
				TXErrors:            sp.TXErrors,
				Peers:               peers,
				Status:              "ok",
			}

			if portAuth {
				pv.Dot1XFallbackVLAN = fallbackName
			}
			atRisk := false
			accessZone := zone
			if sp.IsAggregated() && !sp.IsMirror() {
				pv.OpMode = "aggregate"
			}
			// A monitor destination or secondary aggregate link is not an independent access jack.
			if (sp.IsLAGMember && (zone == "internal" || zone == "external")) || (sp.IsMirror() && zone != "unused") {
				accessZone = ""
			}
			externalAccess := accessZone == "external" || accessZone == "external_uplink"
			voiceIsTrusted := networkInTier(voice, trustedSet)
			var customTagIssues []string
			if sp.Enabled && externalAccess {
				// A network ID missing from the inventory leaves its VLAN unknown, even when the
				// port's network name matches a trusted network
				if sp.NativeNetworkID != "" && networksByID[sp.NativeNetworkID] == nil {
					nativeIsTrusted = false
					pv.VLANCoverageUnknown = true
					pv.Issues = append(pv.Issues, fmt.Sprintf("Native VLAN unknown (network ID %q is missing from the site inventory)", sp.NativeNetworkID))
				}
				if sp.VoiceNetworkID != "" && networksByID[sp.VoiceNetworkID] == nil {
					voiceIsTrusted = false
					pv.VLANCoverageUnknown = true
					pv.Issues = append(pv.Issues, fmt.Sprintf("Voice VLAN unknown (network ID %q is missing from the site inventory)", sp.VoiceNetworkID))
				}
				if taggedPolicy == "custom" {
					carried := make(map[string]*unifi.Network, len(sp.TaggedNetworkIDs))
					unknown := false
					if sp.TaggedNetworkIDs == nil {
						maps.Copy(carried, networksByID)
					} else {
						for _, id := range sp.TaggedNetworkIDs {
							carried[id] = networksByID[id]
							unknown = unknown || carried[id] == nil
						}
					}
					unresolved := make(map[string]bool)
					for _, id := range sp.ExcludedNetworkIDs {
						if networksByID[id] == nil {
							unknown, unresolved[id] = true, true
						}
						delete(carried, id)
					}
					for _, n := range carried {
						if n != nil && n.IsLAN() && !n.MatchesIdentity(sp.NativeNetworkID, sp.NativeNetworkName) && networkInTier(*n, trustedSet) {
							customTagIssues = append(customTagIssues, fmt.Sprintf("Custom tagged VLAN %q is Trusted/Internal", cmp.Or(n.Name, n.ID)))
						}
					}
					// An unresolved exclusion may remove any one network from an "all except"
					// list. Exposure then needs more trusted VLANs than unresolved IDs, and the
					// evidence names none of them. A resolved inclusion cannot be an
					// unresolved ID, so it stays exposed.
					if sp.TaggedNetworkIDs == nil && len(unresolved) > 0 {
						if len(customTagIssues) > len(unresolved) {
							customTagIssues = []string{"At least one Trusted/Internal VLAN remains tagged"}
						} else {
							customTagIssues = nil
						}
					}
					slices.Sort(customTagIssues)
					customTagIssues = slices.Compact(customTagIssues)
					if unknown {
						pv.VLANCoverageUnknown = true
						pv.Issues = append(pv.Issues, "Tagged VLAN membership unknown (the site inventory does not identify every network in the custom list)")
					}
				}
				if pv.VLANCoverageUnknown {
					pv.Status, atRisk = "warn", true
				}
			}
			vlanExposed := isTrunkAll || nativeIsTrusted || len(customTagIssues) != 0
			fallbackIssue := ""
			if fallbackExposed {
				fallbackIssue = fmt.Sprintf("Unauthenticated devices are assigned to 802.1X fallback VLAN %q, which is not identified as isolated", fallbackName)
			}
			unknownLockIssue := "Device lock setting unknown (verify port profile)"
			if authUnknown {
				unknownLockIssue = "Site 802.1X setting unknown (verify port authentication in Global Switch Settings)"
			}
			switch accessZone {
			case "external_uplink":
				if sp.Enabled && (vlanExposed || fallbackExposed && sp.Up) {
					pv.Status = "critical"
					problems := customTagIssues
					if isTrunkAll {
						problems = append(problems, "Tagged VLANs = All (full trunk leaving building)")
					}
					if nativeIsTrusted {
						problems = append(problems, fmt.Sprintf("Native VLAN %q is Trusted/Internal", sp.NativeNetworkName))
					}
					if fallbackExposed {
						problems = append(problems, fallbackIssue)
					}
					pv.Issues = append(pv.Issues, problems...)
					atRisk = true
					threat := "Unplugging the outdoor switch grants direct Ethernet access to everything forwarded on this cable. Enable MAC restriction where supported."
					if locked {
						threat = "Even with the device lock, a compromised outdoor switch can reach the networks forwarded on this cable."
					}
					if fallbackExposed {
						threat += " Assign an isolated 802.1X fallback VLAN in Global Switch Settings."
					}
					findings = append(findings, checks.Finding{
						CheckID:           "UB-UNIFI-PORT-EXT-UPLINK",
						Title:             fmt.Sprintf("Unrestricted Feeder Cable to External Equipment (%s Port %d)", dev.Name, sp.PortIdx),
						Category:          "physical-port",
						BaseSeverity:      checks.SeverityCritical,
						EffectiveSeverity: checks.SeverityCritical,
						RiskReasons:       []string{fmt.Sprintf("indoor port feeds external device (%s)", label)},
						Client: unifi.Client{
							MAC:         devMAC,
							IP:          dev.IP,
							Name:        fmt.Sprintf("%s Port %d", dev.Name, sp.PortIdx),
							NetworkName: sp.NativeNetworkName,
						},
						Port:     sp.PortIdx,
						Evidence: fmt.Sprintf("%s Port %d (%s): %s", dev.Name, sp.PortIdx, label, strings.Join(problems, "; ")),
						Remediation: checks.Remediation{
							Summary: fmt.Sprintf(
								"This indoor switch port feeds physical equipment outside the secured perimeter (%s). %s Use an isolated native VLAN. In Tagged VLAN Management, select Block All or use Custom to allow only the isolated VLANs needed outside.",
								label, threat,
							),
							UniFiActions: []string{
								"restrict_tagged_vlans_on_external_uplink",
								"move_native_vlan_to_isolated",
								"enable_port_security_mac_restrict",
							},
						},
					})
				} else if sp.Enabled && (taggedPolicy == "unknown" || pv.PortSecurityUnknown) {
					pv.Status = "warn"
					if taggedPolicy == "unknown" {
						pv.Issues = append(pv.Issues, "Tagged VLAN membership unknown (verify port profile)")
					}
					if pv.PortSecurityUnknown {
						pv.Issues = append(pv.Issues, unknownLockIssue)
					}
					atRisk = true
				}

			case "external":
				if !sp.Enabled {
					// Properly disabled external port.
				} else if !sp.Up {
					// Unused port on an external switch or exterior drop is still enabled.
					pv.Status = "warn"
					pv.Issues = append(pv.Issues, "Unused external port is still administratively enabled")
					if isTrunkAll {
						pv.Issues = append(pv.Issues, "Carries All tagged VLANs")
					}
					pv.Issues = append(pv.Issues, customTagIssues...)
					atRisk = true
				} else {
					// Active external port: verify VLAN isolation, trunking, and MAC lock.
					problems := customTagIssues
					if isTrunkAll {
						problems = append(problems, "Tagged VLANs = All (VLAN-hopping trunk)")
					}
					if nativeIsTrusted {
						problems = append(problems, fmt.Sprintf("Native VLAN %q is Trusted/Internal", sp.NativeNetworkName))
					}
					if fallbackExposed {
						problems = append(problems, fallbackIssue)
					} else if !pv.PortSecurityUnknown && !locked {
						problems = append(problems, "Device lock disabled")
					}
					if dot1xEnabled && strings.EqualFold(sp.Dot1XCtrl, "multi_host") {
						problems = append(problems, "802.1X multi-host mode allows unauthenticated peers behind one authenticated device")
					}
					if len(problems) > 0 {
						sev := checks.SeverityHigh
						pv.Status = "warn"
						if vlanExposed {
							sev = checks.SeverityCritical
							pv.Status = "critical"
						}
						pv.Issues = append(pv.Issues, problems...)
						atRisk = true
						peerDesc := formatPeers(peers)
						summary := "A cable extending outside the secured physical perimeter is plugged into an unrestricted port. Assign this port to an isolated VLAN, set Tagged VLAN Management to Block All, and bind the authorized device using Lock Port to UniFi Device or MAC Address Restriction (Port Security)."
						if fallbackExposed {
							summary += " In Global Switch Settings, remove the 802.1X fallback network or assign an isolated fallback VLAN."
						}
						findings = append(findings, checks.Finding{
							CheckID:           "UB-UNIFI-PORT-EXT-UNRESTRICTED",
							Title:             fmt.Sprintf("Unrestricted External Physical Port (%s Port %d)", dev.Name, sp.PortIdx),
							Category:          "physical-port",
							BaseSeverity:      sev,
							EffectiveSeverity: sev,
							RiskReasons:       []string{fmt.Sprintf("physical port classified as external (%s)", zoneSrc)},
							Client: unifi.Client{
								MAC:         devMAC,
								IP:          dev.IP,
								Name:        fmt.Sprintf("%s Port %d", dev.Name, sp.PortIdx),
								NetworkName: sp.NativeNetworkName,
							},
							Port:     sp.PortIdx,
							Evidence: fmt.Sprintf("%s Port %d (peer: %s): %s", dev.Name, sp.PortIdx, peerDesc, strings.Join(problems, "; ")),
							Remediation: checks.Remediation{
								Summary: summary,
								UniFiActions: []string{
									"assign_isolated_native_vlan",
									"set_tagged_vlan_mgmt_block_all",
									"enable_port_security_mac_restrict",
								},
							},
						})
					} else if taggedPolicy == "unknown" || pv.PortSecurityUnknown {
						pv.Status = "warn"
						if taggedPolicy == "unknown" {
							pv.Issues = append(pv.Issues, "Tagged VLAN membership unknown (verify port profile)")
						}
						if pv.PortSecurityUnknown {
							pv.Issues = append(pv.Issues, unknownLockIssue)
						}
						atRisk = true
					}
				}

			case "unused":
				if sp.Enabled {
					pv.Status = "warn"
					pv.Issues = append(pv.Issues, "Port marked unused in policy is still enabled")
					atRisk = true
				}

			case "internal":
				if sp.Enabled && !sp.Up {
					indoorUnusedPorts = append(indoorUnusedPorts, sp.PortIdx)
					if isTrunkAll {
						pv.Issues = append(pv.Issues, "Inactive port left enabled with All VLANs")
					}
				} else if sp.Enabled && sp.Up {
					// Active client access port on an isolated VLAN that still allows all tagged VLANs.
					if nativeIsIsolated && isTrunkAll {
						pv.Status = "critical"
						pv.Issues = append(pv.Issues, "Isolated-VLAN access port still allows All tagged VLANs (VLAN-hopping risk)")
						atRisk = true
						findings = append(findings, checks.Finding{
							CheckID:           "UB-UNIFI-PORT-VLAN-HOP",
							Title:             fmt.Sprintf("Isolated Access Port Allows All Tagged VLANs (%s Port %d)", dev.Name, sp.PortIdx),
							Category:          "physical-port",
							BaseSeverity:      checks.SeverityHigh,
							EffectiveSeverity: checks.SeverityHigh,
							Client: unifi.Client{
								MAC:         devMAC,
								IP:          dev.IP,
								Name:        fmt.Sprintf("%s Port %d", dev.Name, sp.PortIdx),
								NetworkName: sp.NativeNetworkName,
							},
							Port:     sp.PortIdx,
							Evidence: fmt.Sprintf("%s Port %d (peer: %s) has isolated Native VLAN %q but Tagged VLAN Management is still %q", dev.Name, sp.PortIdx, formatPeers(peers), sp.NativeNetworkName, taggedPolicy),
							Remediation: checks.Remediation{
								Summary: "Setting an isolated Native VLAN while leaving Tagged VLAN Management on Allow All lets a compromised host send 802.1Q tagged frames to reach Trusted/Internal VLANs. Set Tagged VLAN Management to Block All on this access port.",
								UniFiActions: []string{
									"set_tagged_vlan_mgmt_block_all",
								},
							},
						})
					} else if isTrunkAll && len(peers) > 0 {
						// Active indoor client port with default Allow All VLANs.
						pv.Status = "warn"
						pv.Issues = append(pv.Issues, "Access port carries All tagged VLANs (consider Block All)")
						indoorTrunkAccessPorts = append(indoorTrunkAccessPorts, sp.PortIdx)
					}
				}
			}

			// Keep distinct control failures on the same port without counting the jack twice.
			report := func(id, title, issue, fix string, severity checks.Severity) {
				pv.Issues = append(pv.Issues, issue)
				if severity == checks.SeverityCritical {
					pv.Status = "critical"
				} else if pv.Status == "ok" {
					pv.Status = "warn"
				}
				atRisk = true
				findings = append(findings, checks.Finding{
					CheckID: id, Title: fmt.Sprintf("%s (%s Port %d)", title, dev.Name, sp.PortIdx),
					BaseSeverity: severity, EffectiveSeverity: severity, Category: "physical-port", Port: sp.PortIdx,
					Client:   unifi.Client{MAC: devMAC, IP: dev.IP, Name: fmt.Sprintf("%s Port %d", dev.Name, sp.PortIdx), NetworkName: sp.NativeNetworkName},
					Evidence: issue, Remediation: checks.Remediation{Summary: fix},
				})
			}
			if sp.Enabled && sp.IsMirror() {
				issue := "Mirror destination passively copies traffic from the monitored ports"
				if sp.MirrorPortIdx > 0 {
					issue = fmt.Sprintf("Mirror destination passively copies traffic from port #%d", sp.MirrorPortIdx)
				}
				sev := checks.SeverityMedium
				if external {
					sev = checks.SeverityHigh
				}
				report("UB-UNIFI-PORT-MIRROR", "Switch Port Mirrors Network Traffic", issue, "Disable port mirroring when monitoring is complete, or physically secure the monitor connection.", sev)
			}
			if sp.Enabled && taggedPolicy != "all" && (externalAccess || accessZone == "internal" && nativeIsIsolated) && voiceIsTrusted {
				sev := checks.SeverityHigh
				if externalAccess {
					sev = checks.SeverityCritical
				}
				report("UB-UNIFI-PORT-VOICE-VLAN", "Port Carries a Trusted Voice VLAN", fmt.Sprintf("Voice VLAN %q carries a Trusted/Internal tagged VLAN", pv.VoiceVLAN),
					"Remove the voice VLAN from this port or assign an isolated voice network.", sev)
			}
			if state == "active" && accessZone == "external" {
				if issue := peerRestrictionMismatch(sp, peers); issue != "" {
					report("UB-UNIFI-PORT-MAC-MISMATCH", "Connected Client Conflicts with Port MAC Restriction", issue,
						"Verify the connected client and the expected MAC address in Port Manager.", checks.SeverityHigh)
				}
			}
			customTrunk := taggedPolicy == "custom" && (sp.TaggedNetworkIDs == nil || len(sp.TaggedNetworkIDs) > 0)
			activeTrunk := sp.Up && accessZone != "" && accessZone != "wan" && (sp.IsUplink || accessZone == "uplink" || isTrunkAll || customTrunk)
			if sp.Enabled && pv.STPDisabled && (externalAccess || activeTrunk) {
				const issue = "Spanning Tree (STP) disabled on port (L2 loop risk)"
				if externalAccess {
					report("UB-UNIFI-PORT-STP-DISABLED", "Spanning Tree Disabled on External Port", issue, "Enable spanning tree on this port.", checks.SeverityMedium)
				} else {
					pv.Issues = append(pv.Issues, issue)
					if pv.Status == "ok" {
						pv.Status = "warn"
					}
					atRisk = true
					notes = append(notes, PostureNote{Severity: checks.SeverityLow, Title: fmt.Sprintf("Spanning Tree disabled on %s Port %d", dev.Name, sp.PortIdx), Detail: issue})
				}
			}

			// Detect inline hubs / rogue mini-switches / MITM taps on external access ports
			// (multiple MAC addresses learned behind a single exterior cable drop).
			// Never flag ports feeding adopted downstream UniFi devices (APs/switches).
			if accessZone == "external" && sp.Enabled && sp.Up && !hasUniFiDevicePeer(peers) && (sp.MACTableCount > 1 || len(peers) > 1) {
				macCount := sp.MACTableCount
				if len(peers) > macCount {
					macCount = len(peers)
				}
				pv.Status = "critical"
				pv.Issues = append(pv.Issues, fmt.Sprintf("Multiple MACs (%d) detected on external access port (possible inline hub/tap)", macCount))
				atRisk = true
				findings = append(findings, checks.Finding{
					CheckID:           "UB-UNIFI-PORT-EXT-MULTI-MAC",
					Title:             fmt.Sprintf("Multiple MACs on External Access Port (%s Port %d)", dev.Name, sp.PortIdx),
					Category:          "physical-port",
					BaseSeverity:      checks.SeverityCritical,
					EffectiveSeverity: checks.SeverityCritical,
					Client: unifi.Client{
						MAC:         devMAC,
						IP:          dev.IP,
						Name:        fmt.Sprintf("%s Port %d", dev.Name, sp.PortIdx),
						NetworkName: sp.NativeNetworkName,
					},
					Port:     sp.PortIdx,
					Evidence: fmt.Sprintf("%s Port %d (zone=external) has %d learned MACs (%s); single-device exterior cable drop should only present 1 MAC", dev.Name, sp.PortIdx, macCount, formatPeers(peers)),
					Remediation: checks.Remediation{
						Summary: "An exterior single-device cable drop is presenting multiple MAC addresses, which can indicate an unauthorized mini-switch, travel router, or inline hardware tap. Inspect the physical run and verify the attached device, then use Lock Port to UniFi Device or MAC Address Restriction (Port Security).",
						UniFiActions: []string{
							"inspect_physical_cable_run",
							"enable_port_security_mac_restrict",
						},
					},
				})
			}

			// Detect Spanning Tree (STP) loop blocking or high frame error counters.
			if sp.Enabled && (sp.STPState == "discarding" || sp.STPState == "blocking") {
				if pv.Status != "critical" {
					pv.Status = "warn"
				}
				pv.Issues = append(pv.Issues, fmt.Sprintf("STP state=%s (L2 loop blocked)", sp.STPState))
				atRisk = true
				findings = append(findings, checks.Finding{
					CheckID:           "UB-UNIFI-PORT-STP-BLOCKED",
					Title:             fmt.Sprintf("Switch Port Blocked by Spanning Tree (%s Port %d)", dev.Name, sp.PortIdx),
					Category:          "physical-port",
					BaseSeverity:      checks.SeverityHigh,
					EffectiveSeverity: checks.SeverityHigh,
					Client: unifi.Client{
						MAC:         devMAC,
						IP:          dev.IP,
						Name:        fmt.Sprintf("%s Port %d", dev.Name, sp.PortIdx),
						NetworkName: sp.NativeNetworkName,
					},
					Port:     sp.PortIdx,
					Evidence: fmt.Sprintf("%s Port %d STP state is %q (transitions=%d, peer=%s)", dev.Name, sp.PortIdx, sp.STPState, sp.STPStateChanges, formatPeers(peers)),
					Remediation: checks.Remediation{
						Summary: "Spanning Tree Protocol blocked this port due to a detected Layer-2 loop or rogue bridge BPDU. Check connected cabling and downstream devices for accidental loops or unauthorized switches.",
						UniFiActions: []string{
							"inspect_l2_loop_and_stp",
						},
					},
				})
			}
			if sp.Enabled && sp.Up && (sp.RXErrors+sp.TXErrors) >= 1000 {
				if pv.Status == "ok" {
					pv.Status = "warn"
				}
				pv.Issues = append(pv.Issues, fmt.Sprintf("High port errors (rx=%d, tx=%d)", sp.RXErrors, sp.TXErrors))
				notes = append(notes, PostureNote{
					Severity: checks.SeverityLow,
					Title:    fmt.Sprintf("High Ethernet error counters on %s Port %d", dev.Name, sp.PortIdx),
					Detail:   fmt.Sprintf("Port #%d (%s) reports %d RX errors and %d TX errors. Inspect cable termination, duplex negotiation, or PoE noise.", sp.PortIdx, formatPeers(peers), sp.RXErrors, sp.TXErrors),
				})
			}

			// Enforce explicit allowed_macs policy if configured for this port.
			if hasRule && len(rule.AllowedMACs) > 0 && len(peers) > 0 {
				allowSet := make(map[string]struct{}, len(rule.AllowedMACs))
				for _, m := range rule.AllowedMACs {
					allowSet[config.CanonicalMAC(m)] = struct{}{}
				}
				for _, peer := range peers {
					if _, ok := allowSet[config.CanonicalMAC(peer.MAC)]; !ok {
						pv.Status = "critical"
						pv.Issues = append(pv.Issues, fmt.Sprintf("Unauthorized MAC %s (%s)", peer.MAC, peer.Name))
						atRisk = true
						findings = append(findings, checks.Finding{
							CheckID:           "UB-UNIFI-PORT-UNAUTHORIZED-MAC",
							Title:             fmt.Sprintf("Unauthorized Device Connected to %s Port %d", dev.Name, sp.PortIdx),
							Category:          "physical-port",
							Property:          fmt.Sprintf("port:%s/%d", devMAC, sp.PortIdx),
							BaseSeverity:      checks.SeverityCritical,
							EffectiveSeverity: checks.SeverityCritical,
							Client: unifi.Client{
								MAC:         peer.MAC,
								IP:          peer.IP,
								Name:        peer.Name,
								NetworkName: sp.NativeNetworkName,
								SwitchMAC:   devMAC,
								SwitchPort:  sp.PortIdx,
							},
							Port:     sp.PortIdx,
							Evidence: fmt.Sprintf("MAC %s (%s) connected on %s Port %d is not in configured allowed_macs %v", peer.MAC, peer.Name, dev.Name, sp.PortIdx, rule.AllowedMACs),
							Remediation: checks.Remediation{
								Summary: "An unexpected physical device is plugged into a restricted switch port. Verify the physical cable drop immediately and bind the authorized device using Lock Port to UniFi Device or MAC Address Restriction (Port Security).",
								UniFiActions: []string{
									"verify_physical_cable_drop",
									"enable_port_security_mac_restrict",
								},
							},
						})
					}
				}
			}

			if state == "active" && sp.TrustedPortMAC != "" && sp.TrustedPortStatus != "" && sp.TrustedPortStatus != "trusted" {
				issue := fmt.Sprintf("UniFi Device Lock reports %q (expected %s)", sp.TrustedPortStatus, sp.TrustedPortMAC)
				pv.Status = "critical"
				pv.Issues = append(pv.Issues, issue)
				atRisk = true
				findings = append(findings, checks.Finding{
					CheckID:           "UB-UNIFI-PORT-UNTRUSTED-DEVICE",
					Title:             fmt.Sprintf("UniFi Device Lock Reports an Untrusted Device (%s Port %d)", dev.Name, sp.PortIdx),
					Category:          "physical-port",
					BaseSeverity:      checks.SeverityCritical,
					EffectiveSeverity: checks.SeverityCritical,
					Client: unifi.Client{
						MAC:         devMAC,
						IP:          dev.IP,
						Name:        fmt.Sprintf("%s Port %d", dev.Name, sp.PortIdx),
						NetworkName: sp.NativeNetworkName,
					},
					Port:     sp.PortIdx,
					Evidence: issue,
					Remediation: checks.Remediation{
						Summary:      "Inspect the cable and verify the connected device against the MAC address in Port Manager. Reconnect the expected device, or update Lock Port to UniFi Device after verifying an authorized replacement.",
						UniFiActions: []string{"verify_physical_cable_drop"},
					},
				})
			}
			if atRisk {
				dv.AtRiskPorts++
			}
			if pv.EnabledUnusedJack() {
				extUnusedPorts = append(extUnusedPorts, sp.PortIdx)
			}
			dv.Ports = append(dv.Ports, pv)
		}

		// Emit one crisp aggregated HIGH finding per switch for unused enabled
		// external (or policy-unused) ports so operators get clean actionable signal.
		if len(extUnusedPorts) > 0 {
			var refs []checks.SwitchPortRef
			for _, idx := range extUnusedPorts {
				refs = append(refs, checks.SwitchPortRef{SwitchMAC: devMAC, PortIdx: idx})
			}
			findings = append(findings, checks.Finding{
				CheckID:             "UB-UNIFI-PORT-EXT-UNUSED-OPEN",
				AffectedSwitchPorts: refs,
				Title:               fmt.Sprintf("Unused External Switch Ports Left Enabled (%s: %d port(s))", dev.Name, len(extUnusedPorts)),
				Category:            "physical-port",
				BaseSeverity:        checks.SeverityHigh,
				EffectiveSeverity:   checks.SeverityHigh,
				Client: unifi.Client{
					MAC:  devMAC,
					IP:   dev.IP,
					Name: dev.Name,
				},
				Port:     extUnusedPorts[0],
				Evidence: fmt.Sprintf("%s has %d unused external/restricted port(s) still administratively enabled: %s", dev.Name, len(extUnusedPorts), formatPortList(extUnusedPorts)),
				Remediation: checks.Remediation{
					Summary: "Unused Ethernet ports on physically external switches (or wall drops) remain live and will grant immediate LAN access if someone plugs in a cable. Disable unused ports in UniFi Port Manager (Operation = Disabled).",
					UniFiActions: []string{
						"disable_unused_external_ports",
					},
				},
			})
		}

		// Summarize indoor unused-enabled and default-trunk access ports cleanly
		// in Posture Notes to keep Findings razor-focused while preserving visibility.
		if len(indoorUnusedPorts) > 0 {
			notes = append(notes, PostureNote{
				Severity: checks.SeverityLow,
				Title:    fmt.Sprintf("%s has %d unused indoor port(s) left enabled", dev.Name, len(indoorUnusedPorts)),
				Detail:   fmt.Sprintf("Ports %s have no link up but remain administratively enabled. Disable unused ports (especially on accessible In-Wall APs) in UniFi Port Manager.", formatPortList(indoorUnusedPorts)),
			})
		}
		if len(indoorTrunkAccessPorts) > 0 {
			notes = append(notes, PostureNote{
				Severity: checks.SeverityInfo,
				Title:    fmt.Sprintf("%s has %d active access port(s) carrying All tagged VLANs", dev.Name, len(indoorTrunkAccessPorts)),
				Detail:   fmt.Sprintf("Ports %s connect end-user/IoT clients with Tagged VLAN Management = All. Set non-uplink access ports to Block All to prevent 802.1Q VLAN hopping.", formatPortList(indoorTrunkAccessPorts)),
			})
		}

		views = append(views, dv)
	}

	sort.Slice(views, func(i, j int) bool {
		if views[i].ExternalDevice != views[j].ExternalDevice {
			return views[i].ExternalDevice
		}
		return views[i].Name < views[j].Name
	})
	return views, findings, notes
}

// configuredNetwork resolves a port or site setting against the snapshot for tier lookup.
func configuredNetwork(snap *unifi.Snapshot, id, name string) unifi.Network {
	if id != "" || name != "" {
		for _, n := range snap.Networks {
			if n.MatchesIdentity(id, name) {
				return n
			}
		}
	}
	return unifi.Network{ID: id, Name: name}
}

// networkInTier accepts the name and VLAN-number selectors used by site policy.
func networkInTier(n unifi.Network, tier map[string]struct{}) bool {
	return isNetworkInSet(n.Name, tier) || isNetworkInSet(n.VLAN, tier) || isNetworkInSet(n.ID, tier)
}

// peerRestrictionMismatch compares a single observed client to an explicit binding.
// A switch's own trust verdict takes precedence over inferring one from inventory.
func peerRestrictionMismatch(p unifi.SwitchPort, peers []PortPeer) string {
	if len(peers) != 1 || peers[0].Kind != "client" {
		return ""
	}
	mac, ok := config.ParseCanonicalMAC(peers[0].MAC)
	if !ok {
		return ""
	}
	if p.TrustedPortMAC != "" && p.TrustedPortStatus == "" && config.CanonicalMAC(p.TrustedPortMAC) != mac {
		return fmt.Sprintf("Observed client %s differs from UniFi Device Lock binding %s", mac, p.TrustedPortMAC)
	}
	if p.PortSecurityEnabled && !p.PortSecurityUnknown && len(p.PortSecurityMACs) > 0 && !slices.ContainsFunc(p.PortSecurityMACs, func(allowed string) bool {
		return config.CanonicalMAC(allowed) == mac
	}) {
		return fmt.Sprintf("Observed client %s is missing from the MAC Address Restriction allowlist", mac)
	}
	return ""
}

func hasUniFiDevicePeer(peers []PortPeer) bool {
	for _, p := range peers {
		if p.Kind == "device" {
			return true
		}
	}
	return false
}

func hasCameraPeer(peers []PortPeer) bool {
	for _, p := range peers {
		if cameraPeerPattern.MatchString(p.Name) {
			return true
		}
	}
	return false
}

func isNetworkInSet(name string, set map[string]struct{}) bool {
	if name == "" || len(set) == 0 {
		return false
	}
	_, ok := set[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

func formatPeers(peers []PortPeer) string {
	if len(peers) == 0 {
		return "unidentified active link"
	}
	parts := make([]string, 0, len(peers))
	for _, p := range peers {
		if p.IP != "" {
			parts = append(parts, fmt.Sprintf("%s (%s)", p.Name, p.IP))
		} else {
			parts = append(parts, p.Name)
		}
	}
	return strings.Join(parts, ", ")
}

func formatPortList(ports []int) string {
	sort.Ints(ports)
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, fmt.Sprintf("#%d", p))
	}
	return strings.Join(parts, ", ")
}
