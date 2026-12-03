// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package risk

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/unifi"
)

// isolatedSSIDPattern identifies SSID names whose operators almost certainly
// intend them to be segmented off the Trusted/Internal LAN.
var isolatedSSIDPattern = regexp.MustCompile(`(?i)\b(iot|guest|visitor|smart|camera|cam|things|untrusted|dmz|kids|external)\b`)

// bmcIdentityPattern identifies out-of-band server management consoles (BMCs)
// from their UniFi alias or hostname so UniBlue can flag shared-VLAN placement
// even before active IPMI/Redfish probing runs.
var bmcIdentityPattern = regexp.MustCompile(`(?i)(^|[-_.\s(])(ipmi|idrac|ilo[0-9]?|ikvm|bmc|asmb[0-9]?|megarac|mgmt[-_]?console|management\s+console|openbmc)($|[-_.\s)])`)

// oobVLANPattern matches dedicated out-of-band management VLAN names.
var oobVLANPattern = regexp.MustCompile(`(?i)\b(oob|mgmt|management|bmc|ipmi|idrac|ilo)\b`)

// UniFiPostureSummary packages site-wide UniFi controller security settings,
// Wi-Fi SSID inventory, neighboring AP counts, WAN/VPN health, and recent
// controller security/admin log highlights for JSON reports and the Web UI.
type UniFiPostureSummary struct {
	// Settings holds non-secret site-wide security controls (SSH, SNMP, UPnP, IDS/IPS, Honeypot, DoH, Teleport, Guest Access, and global switch/multicast settings).
	Settings *unifi.SiteSecuritySettings `json:"settings,omitempty"`

	// Health holds gateway WAN status, per-WAN interfaces/IPs, and active VPN session details.
	Health *unifi.SystemHealth `json:"health,omitempty"`

	// WLANs lists configured Wi-Fi SSIDs and their encryption and isolation settings.
	WLANs []unifi.WLANConfig `json:"wlans,omitempty"`

	// NeighborAPs is the total count of neighboring/foreign BSSIDs observed in stat/rogueap.
	NeighborAPs int `json:"neighbor_aps"`

	// EvilTwinCount counts unique foreign BSSIDs advertising one of the site's enabled SSIDs.
	EvilTwinCount int `json:"evil_twin_count"`

	// RecentLogs holds recent security and admin activity events collected from the controller.
	RecentLogs []unifi.ControllerLogEvent `json:"recent_logs,omitempty"`
}

// PostureLogCounts holds the controller event totals used in posture notes and findings.
type PostureLogCounts struct {
	// Threats counts IDS/IPS detections in the controller's reporting window.
	Threats int
	// HoneypotHits counts attempts to access the gateway's internal honeypot.
	HoneypotHits int
	// AdminActivity counts administrator access and configuration events.
	AdminActivity int
}

// CountPostureLogs lets polling detect changes to posture even when an alert ages out.
func CountPostureLogs(logs []unifi.ControllerLogEvent) PostureLogCounts {
	var counts PostureLogCounts
	for _, ev := range logs {
		switch ev.LogKind() {
		case "honeypot_hit":
			counts.HoneypotHits++
		case "ids_threat":
			counts.Threats++
		case "admin_activity":
			counts.AdminActivity++
		}
	}
	return counts
}

// AnalyzeUniFiPosture audits Wi-Fi security (WLAN/PPSK/OWE configs + Evil-Twin/Rogue APs),
// weak L2TP VPN ciphers, SNMPv1/v2c, guest pre-auth allowances and captive portals,
// global 802.1X/STP switch settings, UniFi device SSH, per-VLAN UPnP, IDS/IPS
// coverage, Honeypot, DNS Shield, DHCP guarding, cross-VLAN mDNS reflection,
// separate policy engine visibility, and recent controller security logs, emitting
// high-signal findings and clean posture notes.
func AnalyzeUniFiPosture(
	snap *unifi.Snapshot,
	trustedSet, isolatedSet map[string]struct{},
	mgmtVLANs ...string,
) (*UniFiPostureSummary, []checks.Finding, []PostureNote) {
	if snap == nil {
		return nil, nil, nil
	}

	summary := &UniFiPostureSummary{
		Settings:    snap.SecuritySettings,
		Health:      snap.Health,
		WLANs:       snap.WLANs,
		NeighborAPs: len(snap.RogueAPs),
		RecentLogs:  snap.SiteLogs(),
	}

	var findings []checks.Finding
	var notes []PostureNote

	if v := snap.Visibility; v != nil {
		for _, engine := range []struct {
			name  string
			count int
		}{
			{"UniFi Traffic Rules", v.ActiveTrafficRules}, {"UniFi Traffic Routes", v.ActiveTrafficRoutes},
			{"Object-Oriented Network policies", v.ActiveObjectPolicies}, {"Legacy firewall rules", v.ActiveLegacyFirewallRules},
		} {
			if engine.count > 0 {
				notes = append(notes, PostureNote{Severity: checks.SeverityInfo, Title: fmt.Sprintf("%s: %d active", engine.name, engine.count),
					Detail: "This policy engine is configured separately from the Zone-Based Firewall."})
			}
		}
	}

	site := snap.SitePostureAnchor()
	hasGateway := site.IsGateway()
	gw := site
	if !hasGateway {
		gw = unifi.Device{Name: "UniFi Gateway"}
	}

	for _, d := range snap.Devices {
		if d.InfraRole() == "" || !d.IsOffline() || d.State == "offline" && d.IsUnadopted() {
			continue
		}
		title := "UniFi device is offline"
		if d.State == "adoption_failed" {
			title = "UniFi device adoption failed"
		}
		notes = append(notes, PostureNote{checks.SeverityInfo, title,
			fmt.Sprintf("Check the connection and adoption status of %s in the device inventory.", firstNonEmptyStr(d.Name, d.Model, d.MAC))})
	}
	for _, n := range snap.Networks {
		if n.Disabled || !strings.EqualFold(n.VPNType, "l2tp-server") {
			continue
		}
		if !n.L2TPAllowWeakCiphers {
			notes = append(notes, PostureNote{checks.SeverityLow, "Legacy L2TP/IPsec VPN server",
				fmt.Sprintf("Plan a migration from L2TP/IPsec to WireGuard for %s.", n.Name)})
			continue
		}
		findings = append(findings, checks.Finding{
			CheckID: "UB-UNIFI-VPN-WEAK-L2TP", Title: "L2TP VPN allows weak ciphers (" + n.Name + ")",
			Category: "unifi-config", Property: "vpn:" + firstNonEmptyStr(n.ID, strings.ToLower(strings.TrimSpace(n.Name))),
			Client:       unifi.Client{MAC: gw.MAC, IP: gw.IP, Name: gw.Name, NetworkID: n.ID, NetworkName: n.Name},
			BaseSeverity: checks.SeverityHigh, EffectiveSeverity: checks.SeverityHigh,
			Evidence:    "The enabled L2TP/IPsec server permits clients to negotiate weak encryption.",
			Remediation: checks.Remediation{Summary: "Disable weak ciphers on this VPN server and migrate clients to WireGuard."},
		})
	}

	// 1. Audit configured Wi-Fi SSIDs (encryption, PMF, L2 isolation, VLAN placement).
	enabledSSIDs := make(map[string]unifi.WLANConfig)
	var wpa2OnlySSIDs []string
	var noPMFSSIDs []string

	for _, w := range snap.WLANs {
		if !w.Enabled {
			continue
		}
		if w.Name != "" {
			enabledSSIDs[strings.ToLower(w.Name)] = w
		}

		wlanProp := "wlan:" + firstNonEmptyStr(w.ID, strings.ToLower(strings.TrimSpace(w.Name)))
		var trusted, isolated []string
		names := w.AllNetworkNames()
		for _, name := range names {
			if isNetworkInSet(name, trustedSet) {
				trusted = append(trusted, name)
			}
			if isNetworkInSet(name, isolatedSet) {
				isolated = append(isolated, name)
			}
		}
		// Owner-configured tiers can identify a VLAN by tag or ID even when
		// the WLAN record contains only its network assignment.
		for _, n := range snap.Networks {
			if !w.ServesNetwork(n.ID, n.Name) {
				continue
			}
			names = append(names, n.Name)
			if networkInTier(n, trustedSet) {
				trusted = append(trusted, n.Name)
			}
			if networkInTier(n, isolatedSet) {
				isolated = append(isolated, n.Name)
			}
		}
		trusted = dedupeSortedStrings(trusted)
		isolated = dedupeSortedStrings(isolated)
		networkNames := strings.Join(dedupeSortedStrings(names), ", ")
		if w.PPSKNetworksUnknown {
			notes = append(notes, PostureNote{Severity: checks.SeverityInfo,
				Title:  fmt.Sprintf("PPSK VLAN assignments unavailable (%s)", w.Name),
				Detail: "The controller did not report all VLAN assignments for this SSID's private pre-shared keys."})
		}
		class := w.EffectiveSecurityClass()
		switch class {
		case "open", "wep", "owe":
			transition := strings.EqualFold(w.Security, "owe_transition")
			if class == "owe" && w.IsGuest && !transition {
				break
			}
			affected := w.NetworkName
			if len(trusted) > 0 {
				affected = trusted[0]
			} else if len(isolated) > 0 {
				affected = isolated[0]
			}
			sev := checks.SeverityCritical
			if w.IsGuest {
				sev = checks.SeverityHigh
			}
			title := "Unencrypted or Weak Wi-Fi Network"
			evidence := fmt.Sprintf("SSID %q is enabled with security=%q on %q (is_guest=%v).", w.Name, w.Security, networkNames, w.IsGuest)
			fix := "Enable WPA2/WPA3 authentication and encryption on this SSID."
			switch {
			case transition:
				title = "OWE Transition offers an unencrypted open fallback"
				evidence = fmt.Sprintf("SSID %q offers an unencrypted open fallback on %q. Nearby devices can join without credentials and their fallback sessions have no wireless encryption.", w.Name, networkNames)
				fix = "Disable the unencrypted open fallback. Use WPA2/WPA3 authentication for private networks or pure Enhanced Open on a guest VLAN."
			case class == "owe":
				sev = checks.SeverityMedium
				if len(trusted) > 0 {
					sev = checks.SeverityHigh
				}
				title = "Unauthenticated Enhanced Open access on a non-guest network"
				evidence = fmt.Sprintf("SSID %q encrypts wireless traffic with OWE. Anyone in radio range can join the non-guest network %q without credentials.", w.Name, affected)
				fix = "Require WPA2/WPA3 authentication or move this SSID to a guest VLAN."
			}
			findings = append(findings, checks.Finding{
				CheckID: "UB-UNIFI-WIFI-OPEN", Title: fmt.Sprintf("%s (%s)", title, w.Name),
				Category: "wifi-security", Property: wlanProp, BaseSeverity: sev, EffectiveSeverity: sev,
				Client:   unifi.Client{MAC: site.MAC, IP: site.IP, Name: "Wi-Fi: " + w.Name, NetworkName: affected},
				Evidence: evidence, Remediation: checks.Remediation{Summary: fix, UniFiActions: []string{"enable_wpa2_wpa3_on_ssid"}},
			})
		case "unknown":
			notes = append(notes, PostureNote{Severity: checks.SeverityInfo,
				Title:  fmt.Sprintf("Wi-Fi encryption mode could not be determined (%s)", w.Name),
				Detail: "The controller did not report a recognized security mode for this SSID."})
		case "wpa1", "wpa2-tkip":
			sev := checks.SeverityMedium
			affected := w.NetworkName
			if len(trusted) > 0 {
				sev = checks.SeverityHigh
				affected = trusted[0]
			}
			findings = append(findings, checks.Finding{
				CheckID:  "UB-UNIFI-WIFI-WEAK-CIPHER",
				Title:    fmt.Sprintf("Legacy WPA1 or TKIP Wi-Fi Encryption Enabled (%s)", w.Name),
				Category: "wifi-security", Property: wlanProp, BaseSeverity: sev, EffectiveSeverity: sev,
				Client:   unifi.Client{MAC: site.MAC, IP: site.IP, Name: "Wi-Fi: " + w.Name, NetworkName: affected},
				Evidence: fmt.Sprintf("SSID %q allows %s (WPA mode %q, cipher %q) on %s.", w.Name, class, w.WPAMode, w.WPAEnc, firstNonEmptyStr(networkNames, "an unresolved network")),
				Remediation: checks.Remediation{Summary: "Disable WPA1 and TKIP. Use WPA2-AES (CCMP) or WPA2/WPA3 Transition with AES.",
					UniFiActions: []string{"enable_wpa2_wpa3_on_ssid"}},
			})
		}
		if class == "wpa2-psk" || class == "wpa2-eap" || class == "wpa2-tkip" && !w.WPA3Transition {
			wpa2OnlySSIDs = append(wpa2OnlySSIDs, w.Name)
		}
		if strings.HasPrefix(class, "wpa") && w.PMFMode == "disabled" {
			noPMFSSIDs = append(noPMFSSIDs, w.Name)
		}

		// Guest / IoT SSID accidentally mapped onto a Trusted/Internal VLAN.
		isolatedName := isolatedSSIDPattern.MatchString(w.Name)
		mixedPPSK := w.PPSKEnabled && len(isolated) > 0 && len(trusted) > 0
		if len(trusted) > 0 && (w.IsGuest || isolatedName && !mixedPPSK) {
			trustedNames := strings.Join(trusted, ", ")
			findings = append(findings, checks.Finding{
				CheckID:           "UB-UNIFI-WIFI-IOT-ON-TRUSTED",
				Title:             fmt.Sprintf("Guest/IoT Wi-Fi SSID Mapped to Trusted VLAN (%s -> %s)", w.Name, trustedNames),
				Category:          "wifi-security",
				Property:          wlanProp,
				BaseSeverity:      checks.SeverityHigh,
				EffectiveSeverity: checks.SeverityHigh,
				Client: unifi.Client{
					MAC:         site.MAC,
					IP:          site.IP,
					Name:        "Wi-Fi: " + w.Name,
					NetworkName: trusted[0],
				},
				Evidence: fmt.Sprintf("SSID %q (is_guest=%v) is bridged directly onto trusted/internal VLAN %q", w.Name, w.IsGuest, trustedNames),
				Remediation: checks.Remediation{
					Summary: "Assign Guest and IoT SSIDs to an isolated VLAN with Zone-Based Firewall isolation rather than your primary Trusted LAN.",
					UniFiActions: []string{
						"reassign_ssid_to_isolated_vlan",
					},
				},
			})
		}

		// Guest or IoT SSID missing Layer-2 Client Device Isolation (also applies to
		// any SSID mapped onto an isolated VLAN even if the SSID name itself is generic).
		if (w.IsGuest || isolatedName || len(isolated) > 0) && !w.L2Isolation {
			affected := w.NetworkName
			if len(isolated) > 0 {
				affected = firstNonEmptyStr(isolated[0], w.NetworkName)
			}
			fix := "Enable Client Device Isolation on Guest and untrusted IoT SSIDs so a compromised device cannot laterally scan other wireless clients."
			if w.PPSKEnabled && len(trusted) > 0 {
				fix = "Move the isolated VLANs to a dedicated isolated SSID or enable Client Device Isolation on this shared SSID."
			}
			findings = append(findings, checks.Finding{
				CheckID:           "UB-UNIFI-WIFI-NO-L2-ISOLATION",
				Title:             fmt.Sprintf("Guest/IoT Wi-Fi Missing Client Device Isolation (%s)", w.Name),
				Category:          "wifi-security",
				Property:          wlanProp,
				BaseSeverity:      checks.SeverityMedium,
				EffectiveSeverity: checks.SeverityMedium,
				Client: unifi.Client{
					MAC:         site.MAC,
					IP:          site.IP,
					Name:        "Wi-Fi: " + w.Name,
					NetworkName: affected,
				},
				Evidence: fmt.Sprintf("SSID %q (network=%q, is_guest=%v) has l2_isolation=false, allowing wireless clients to talk directly peer-to-peer", w.Name, networkNames, w.IsGuest),
				Remediation: checks.Remediation{
					Summary: fix,
					UniFiActions: []string{
						"enable_wifi_client_isolation",
					},
				},
			})
		}
	}

	if len(wpa2OnlySSIDs) > 0 {
		sort.Strings(wpa2OnlySSIDs)
		notes = append(notes, PostureNote{
			Severity: checks.SeverityInfo,
			Title:    fmt.Sprintf("Wi-Fi SSID(s) running WPA2-only without WPA3 transition (%s)", strings.Join(wpa2OnlySSIDs, ", ")),
			Detail:   "WPA2/WPA3 transition mode lets compatible clients use WPA3 while older clients continue to use WPA2.",
		})
	} else if len(noPMFSSIDs) > 0 {
		sort.Strings(noPMFSSIDs)
		notes = append(notes, PostureNote{
			Severity: checks.SeverityInfo,
			Title:    fmt.Sprintf("Wi-Fi SSID(s) have Protected Management Frames (PMF) disabled (%s)", strings.Join(noPMFSSIDs, ", ")),
			Detail:   "Setting PMF to Optional or Required protects wireless clients against forged deauthentication floods.",
		})
	}

	// 2. Detect Evil-Twin SSID spoofing & Unauthorized APs plugged into our wired LAN.
	wiredClientsByPrefix := make(map[string]unifi.Client)
	for _, cl := range snap.Clients {
		if cl.IsWired && cl.MAC != "" {
			wiredClientsByPrefix[macStem(cl.MAC)] = cl
		}
	}

	seenEvil := make(map[string]struct{})
	seenRogueWired := make(map[string]struct{})
	for _, rap := range snap.RogueAPs {
		// Pass nil for knownOwnedVAPBSSIDs: stat/rogueap already excludes owned
		// radios and evil twins frequently spoof adopted AP BSSIDs, so never
		// suppress entries heuristically.
		if rap.BSSID == "" || isOwnedUniFiRadio(rap, nil) {
			continue
		}
		essidLower := strings.ToLower(strings.TrimSpace(rap.ESSID))
		if _, matchesOurs := enabledSSIDs[essidLower]; matchesOurs && essidLower != "" {
			if _, dup := seenEvil[rap.BSSID]; !dup {
				seenEvil[rap.BSSID] = struct{}{}
				summary.EvilTwinCount++
				findings = append(findings, checks.Finding{
					CheckID:           "UB-UNIFI-WIFI-EVIL-TWIN",
					Title:             fmt.Sprintf("Possible Evil-Twin Wi-Fi AP Broadcasting %q (%s)", rap.ESSID, rap.BSSID),
					Category:          "wifi-security",
					BaseSeverity:      checks.SeverityCritical,
					EffectiveSeverity: checks.SeverityCritical,
					Client: unifi.Client{
						MAC:  rap.BSSID,
						Name: fmt.Sprintf("Rogue AP (%s)", rap.ESSID),
						OUI:  rap.OUI,
					},
					Evidence: fmt.Sprintf("Foreign BSSID %s (vendor=%q, ch=%d, rssi=%d dBm, security=%q) is advertising your SSID %q", rap.BSSID, rap.OUI, rap.Channel, rap.RSSI, rap.Security, rap.ESSID),
					Remediation: checks.Remediation{
						Summary: "An unmanaged wireless radio is broadcasting your exact SSID. Verify whether this is an unadopted extender/hotspot or a rogue Evil-Twin AP attempting credential capture.",
						UniFiActions: []string{
							"investigate_evil_twin_bssid",
						},
					},
				})
			}
		}

		// Check whether a foreign BSSID shares the same hardware MAC stem as a wired LAN client
		// (e.g., someone plugged an unauthorized consumer router/AP into an Ethernet jack).
		if wiredCl, ok := wiredClientsByPrefix[macStem(rap.BSSID)]; ok {
			wiredKey := strings.ToLower(strings.TrimSpace(wiredCl.MAC))
			if _, dup := seenRogueWired[wiredKey]; dup {
				continue
			}
			seenRogueWired[wiredKey] = struct{}{}
			findings = append(findings, checks.Finding{
				CheckID:           "UB-UNIFI-WIFI-ROGUE-WIRED-AP",
				Title:             fmt.Sprintf("Unauthorized Wireless AP Connected to Wired LAN (%s)", wiredCl.DisplayName()),
				Category:          "wifi-security",
				BaseSeverity:      checks.SeverityHigh,
				EffectiveSeverity: checks.SeverityHigh,
				Client:            wiredCl,
				Evidence:          fmt.Sprintf("Foreign BSSID %s (SSID=%q, ch=%d) shares hardware MAC stem with wired LAN host %s (%s)", rap.BSSID, rap.ESSID, rap.Channel, wiredCl.DisplayName(), wiredCl.MAC),
				Remediation: checks.Remediation{
					Summary: "A wired client on your LAN appears to be broadcasting an unmanaged Wi-Fi network, which can bypass UniFi Wi-Fi security and VLAN isolation. Verify and disable unauthorized Wi-Fi radios.",
					UniFiActions: []string{
						"inspect_unauthorized_wired_ap",
					},
				},
			})
		}
	}

	notes = append(notes, networkSettingsNotes(snap, hasGateway, trustedSet, isolatedSet, toLowerSet(mgmtVLANs))...)

	// 3. Audit UniFi Site/Gateway Security Controls (SNMP, Guest Access, global 802.1X/STP, SSH, UPnP, IDS/IPS, Honeypot, DoH, Teleport).
	if s := snap.SecuritySettings; s != nil && !s.GlobalNetworkOnly {
		siteClient := unifi.Client{MAC: site.MAC, IP: site.IP, Name: site.Name}
		if s.SNMPv1v2Enabled {
			severity := checks.SeverityMedium
			evidence := "Community-based SNMP sends monitoring credentials in cleartext."
			if s.SNMPDefaultCommunity {
				severity = checks.SeverityHigh
				evidence += " The site uses a default community."
			}
			findings = append(findings, checks.Finding{
				CheckID: "UB-UNIFI-SNMP-V1V2", Title: "Community-based SNMP is enabled",
				Category: "unifi-config", Property: "site-setting:snmp-v1v2", Client: siteClient,
				BaseSeverity: severity, EffectiveSeverity: severity, Evidence: evidence,
				Remediation: checks.Remediation{Summary: "Disable SNMPv1/v2c. Configure SNMPv3 with authentication and encryption for monitoring."},
			})
		}
		if hasGateway && (s.IPSSuppressedAlerts > 0 || s.IPSAllowlistedEntries > 0) {
			notes = append(notes, PostureNote{checks.SeverityInfo, "IDS/IPS exceptions are configured",
				fmt.Sprintf("The site has %d alert suppressions and %d allowlist entries.", s.IPSSuppressedAlerts, s.IPSAllowlistedEntries)})
		}
		if s.WirelessMeshingEnabled && apsWithoutMesh(snap.Devices) {
			notes = append(notes, PostureNote{checks.SeverityInfo, "Wireless meshing is enabled",
				"No access point currently reports a wireless uplink or another access point as its parent."})
		}
		if s.ElementAdoptEnabled {
			notes = append(notes, PostureNote{checks.SeverityInfo, "Wireless auto-adoption is enabled",
				"UniFi uses a hidden SSID for wireless auto-adoption of new devices."})
		}
		if hasGateway {
			if s.ReceiveRedirects != nil && *s.ReceiveRedirects {
				notes = append(notes, PostureNote{checks.SeverityLow, "The gateway accepts ICMP redirects",
					"Received redirects can change the next hop the gateway uses for a destination."})
			}
			if s.SynCookies != nil && !*s.SynCookies {
				notes = append(notes, PostureNote{checks.SeverityLow, "TCP SYN cookies are disabled",
					"SYN cookies help the gateway handle large numbers of incomplete TCP connections."})
			}
			var legacy []string
			for _, alg := range s.EnabledConntrackALGs {
				switch alg {
				case "ftp", "h323", "pptp", "sip", "tftp":
					legacy = append(legacy, alg)
				}
			}
			if len(legacy) > 0 {
				notes = append(notes, PostureNote{checks.SeverityInfo, "Legacy connection tracking helpers are enabled",
					"The gateway tracks related connections for " + strings.Join(legacy, ", ") + "."})
			}
		}
		if s.GuestPortalEnabled && (s.GuestPortalAuth == "" || strings.EqualFold(s.GuestPortalAuth, "none")) && !s.GuestPortalHasAltAuth {
			notes = append(notes, PostureNote{Severity: checks.SeverityLow, Title: "Guest captive portal is enabled with no authentication",
				Detail: "Guests can complete the portal without presenting credentials."})
		}
		if s.GuestPortalEnabled || slices.ContainsFunc(snap.WLANs, func(w unifi.WLANConfig) bool { return w.Enabled && w.IsGuest }) ||
			slices.ContainsFunc(snap.Networks, func(n unifi.Network) bool {
				return !n.Disabled && (strings.EqualFold(n.Purpose, "guest") || strings.EqualFold(n.ZoneName, "Hotspot"))
			}) {
			management := toLowerSet(mgmtVLANs)
			for _, subnet := range s.GuestPreAuthSubnets {
				severity, reason := guestAllowanceScope(subnet, snap.Networks, trustedSet, management)
				if reason != "" {
					findings = append(findings, checks.Finding{
						CheckID: "UB-UNIFI-GUEST-PREAUTH-BROAD", Title: "Broad guest pre-authorization allowance (" + subnet + ")",
						Category: "unifi-config", Property: "guest-preauth:" + subnet, BaseSeverity: severity, EffectiveSeverity: severity, Client: siteClient,
						Evidence:    fmt.Sprintf("Before portal authorization, the allowance for %s covers %s.", subnet, reason),
						Remediation: checks.Remediation{Summary: "In Guest Access, limit pre-authorization allowances to the hosts needed to sign in."},
					})
				}
			}
		}
		if s.PortAuthenticationEnabled() && s.Dot1XFallbackNetworkID != "" {
			n := configuredNetwork(snap, s.Dot1XFallbackNetworkID, s.Dot1XFallbackNetworkName)
			if networkInTier(n, trustedSet) {
				findings = append(findings, checks.Finding{
					CheckID: "UB-UNIFI-SWITCH-DOT1X-FALLBACK", Title: "802.1X Fallback VLAN Points to Trusted Network",
					Category: "unifi-config", BaseSeverity: checks.SeverityHigh, EffectiveSeverity: checks.SeverityHigh, Client: siteClient,
					Evidence:    fmt.Sprintf("The 802.1X fallback network %q is trusted.", firstNonEmptyStr(n.Name, n.ID)),
					Remediation: checks.Remediation{Summary: "Assign an isolated fallback VLAN for clients that cannot authenticate."},
				})
			}
		}
		if strings.EqualFold(s.STPVersion, "disabled") {
			findings = append(findings, checks.Finding{
				CheckID: "UB-UNIFI-SWITCH-STP-DISABLED", Title: "Global Switch Spanning Tree (STP) Disabled",
				Category: "unifi-config", BaseSeverity: checks.SeverityMedium, EffectiveSeverity: checks.SeverityMedium, Client: siteClient,
				Evidence:    "Global Switch Settings disable spanning tree, leaving redundant Layer 2 paths vulnerable to loops.",
				Remediation: checks.Remediation{Summary: "Enable RSTP or STP in Global Switch Settings."},
			})
		}
		if s.DHCPSnooping != nil && !*s.DHCPSnooping {
			notes = append(notes, PostureNote{Severity: checks.SeverityInfo, Title: "Global switch DHCP Snooping is disabled",
				Detail: "Review DHCP snooping and trusted DHCP server ports on managed switches."})
		}
		if s.SSHEnabled && s.SSHPasswordAuthKnown && s.SSHPasswordAuth {
			sev := checks.SeverityHigh
			detail := "password authentication enabled"
			if s.SSHKeyCount == 0 {
				detail = "password authentication enabled with 0 SSH public keys configured"
			}
			findings = append(findings, checks.Finding{
				CheckID:           "UB-UNIFI-SSH-PASSWORD",
				Title:             "UniFi Device SSH Enabled with Password Authentication",
				Category:          "unifi-config",
				BaseSeverity:      sev,
				EffectiveSeverity: sev,
				Client:            siteClient,
				Port:              22,
				Evidence:          fmt.Sprintf("Site Device Authentication has x_ssh_enabled=true and x_ssh_auth_password_enabled=true (%s)", detail),
				Remediation: checks.Remediation{
					Summary: "Device SSH is enabled across all adopted UniFi switches and APs using a shared site password. Disable Device SSH in UniFi Settings -> System -> Advanced when not actively debugging, or switch strictly to SSH public-key authentication.",
					UniFiActions: []string{
						"disable_unifi_device_ssh_or_enforce_keys",
					},
				},
			})
		} else if s.SSHEnabled {
			mode := "auth mode unknown"
			if s.SSHPasswordAuthKnown {
				mode = "key-only"
			}
			notes = append(notes, PostureNote{
				Severity: checks.SeverityLow,
				Title:    fmt.Sprintf("UniFi Device SSH is enabled (%s, %d SSH key(s))", mode, s.SSHKeyCount),
				Detail:   "Disable Device SSH when not actively troubleshooting to minimize the management attack surface on switches and APs.",
			})
		}

		if s.UPnPEnabled {
			severity, evidence := upnpPosture(s, snap.Networks)
			findings = append(findings, checks.Finding{
				CheckID:           "UB-UNIFI-UPNP-ENABLED",
				Title:             "Gateway UPnP Enabled",
				Category:          "unifi-config",
				BaseSeverity:      severity,
				EffectiveSeverity: severity,
				Client: unifi.Client{
					MAC:  gw.MAC,
					IP:   gw.IP,
					Name: gw.Name,
				},
				Evidence: evidence,
				Remediation: checks.Remediation{
					Summary: "Disable UPnP where automatic port mappings are unnecessary. Review active mappings on enabled VLANs.",
					UniFiActions: []string{
						"disable_gateway_upnp",
					},
				},
			})
		}

		if hasGateway && (s.IPSMode == "disabled" || s.IPSMode == "off") {
			notes = append(notes, PostureNote{
				Severity: checks.SeverityMedium,
				Title:    "UniFi Intrusion Detection/Prevention (IDS/IPS) is disabled",
				Detail:   "Enabling Intrusion Prevention (Suricata) on the gateway provides signature-based detection and blocking for malware C2, exploit attempts, and port scans.",
			})
		}
		if !s.HoneypotEnabled {
			notes = append(notes, PostureNote{
				Severity: checks.SeverityLow,
				Title:    "UniFi Internal Honeypot is disabled",
				Detail:   "Enabling UniFi's internal Honeypot IP on internal VLANs provides zero-false-positive alerts if a compromised host begins horizontal LAN port scanning.",
			})
		}
		if s.DoHState == "off" {
			notes = append(notes, PostureNote{
				Severity: checks.SeverityInfo,
				Title:    "UniFi DNS Shield (DNS-over-HTTPS) is disabled",
				Detail:   "Enabling DNS Shield encrypts upstream DNS queries leaving your gateway against ISP/upstream tampering and snooping.",
			})
		}
		if s.TeleportEnabled {
			notes = append(notes, PostureNote{
				Severity: checks.SeverityInfo,
				Title:    "UniFi Teleport VPN remote access is enabled",
				Detail:   "Periodically audit active Teleport invitations and monitor live VPN session events in the Activity feed.",
			})
		}
	}

	// 4. Summarize recent 24h IDS/IPS threat & admin highlights cleanly in Posture Notes.
	counts := CountPostureLogs(summary.RecentLogs)
	if counts.HoneypotHits > 0 {
		findings = append(findings, checks.Finding{
			CheckID:           "UB-UNIFI-HONEYPOT-HIT",
			Title:             fmt.Sprintf("UniFi Internal Honeypot Triggered (%d hit(s) in 24h)", counts.HoneypotHits),
			Category:          "intrusion",
			BaseSeverity:      checks.SeverityCritical,
			EffectiveSeverity: checks.SeverityCritical,
			Client: unifi.Client{
				MAC:  gw.MAC,
				IP:   gw.IP,
				Name: gw.Name,
			},
			Evidence: fmt.Sprintf("Gateway reported %d internal honeypot hit(s) in the last 24 hours (indicates active horizontal LAN scanning)", counts.HoneypotHits),
			Remediation: checks.Remediation{
				Summary: "Investigate the source IP in UniFi System Log immediately. Internal honeypot hits indicate an unexpected host scanning private LAN addresses.",
				UniFiActions: []string{
					"investigate_honeypot_source_ip",
				},
			},
		})
	}
	if counts.Threats > 0 {
		notes = append(notes, PostureNote{
			Severity: checks.SeverityInfo,
			Title:    fmt.Sprintf("Gateway IDS/IPS blocked %d intrusion attempt(s) in the last 24h", counts.Threats),
			Detail:   "Inspect individual source/destination IPs in the Activity feed or UniFi Security Detections.",
		})
	}
	if counts.AdminActivity > 0 {
		notes = append(notes, PostureNote{
			Severity: checks.SeverityInfo,
			Title:    fmt.Sprintf("%d UniFi admin console access event(s) in the last 24h", counts.AdminActivity),
			Detail:   "Live admin logins and configuration edits are tracked in the Activity feed.",
		})
	}

	// 5. Audit Out-of-Band Server Management Consoles (BMCs) placed on shared VLANs.
	for _, cl := range snap.Clients {
		if !bmcIdentityPattern.MatchString(cl.Name) && !bmcIdentityPattern.MatchString(cl.Hostname) {
			continue
		}
		if oobVLANPattern.MatchString(cl.NetworkName) ||
			containsFold(mgmtVLANs, cl.NetworkName) ||
			(cl.VLAN != "" && containsFold(mgmtVLANs, cl.VLAN)) {
			continue
		}
		findings = append(findings, checks.Finding{
			CheckID:           "UB-UNIFI-BMC-SHARED-VLAN",
			Title:             fmt.Sprintf("Server Management Console (BMC) on Shared VLAN (%s)", cl.DisplayName()),
			Category:          "oob-bmc",
			BaseSeverity:      checks.SeverityHigh,
			EffectiveSeverity: checks.SeverityHigh,
			RiskReasons:       []string{fmt.Sprintf("ring-(-3) bare-metal BMC shares VLAN %q with regular hosts", cl.NetworkName)},
			Client:            cl,
			Evidence:          fmt.Sprintf("Out-of-band server management interface %s (%s) is attached to shared network %q instead of an isolated OOB Management VLAN", cl.DisplayName(), cl.IP, cl.NetworkName),
			Remediation: checks.Remediation{
				Summary: "Server BMCs (IPMI/iDRAC/iLO/ASMB/MegaRAC) run long-lived embedded firmware with bare-metal power, BIOS, virtual-USB boot, and KVM control. Place BMCs on a dedicated, firewall-isolated Out-of-Band Management VLAN reachable only from administrator IPs/VPN, and audit BMC firmware updates.",
				UniFiActions: []string{
					"move_bmc_to_dedicated_oob_mgmt_vlan",
					"restrict_bmc_access_to_admin_ips",
					"update_bmc_firmware",
				},
			},
		})
	}

	return summary, findings, notes
}

// apsWithoutMesh checks both uplink observations because some APs report only their parent.
func apsWithoutMesh(devices []unifi.Device) bool {
	var aps []unifi.Device
	for _, d := range devices {
		if strings.EqualFold(d.Type, "uap") {
			switch strings.ToLower(d.UplinkType) {
			case "wireless", "wlan":
				return false
			}
			aps = append(aps, d)
		}
	}
	for i, d := range aps {
		for j, parent := range aps {
			if i != j && (d.UplinkMAC != "" && strings.EqualFold(d.UplinkMAC, parent.MAC) ||
				d.UplinkName != "" && strings.EqualFold(d.UplinkName, parent.Name)) {
				return false
			}
		}
	}
	return len(aps) > 0
}

// networkSettingsNotes groups VLANs by their effective controls so a site with
// many networks sees a single observation for each configuration choice.
func networkSettingsNotes(snap *unifi.Snapshot, hasGateway bool, trusted, isolated, management map[string]struct{}) []PostureNote {
	var uncovered, unguarded, emptyGuard, trustedMDNS, isolatedMDNS []string
	s := snap.SecuritySettings
	scopedIPS := hasGateway && s != nil && s.IPSEnabledNetworksPresent && (s.IPSMode == "ids" || s.IPSMode == "ips")
	for _, n := range snap.Networks {
		if n.Disabled || !n.IsLAN() {
			continue
		}
		name := firstNonEmptyStr(n.Name, n.ID)
		if scopedIPS && !n.IsThirdPartyGateway() &&
			n.RouterDeviceMAC == "" && !n.RouterUnresolved && !slices.Contains(s.IPSEnabledNetworkIDs, n.ID) {
			uncovered = append(uncovered, name)
		}
		isolatedLAN := n.IsolationEnabled || networkInTier(n, isolated) || strings.EqualFold(n.Purpose, "guest") || strings.EqualFold(n.ZoneName, "Hotspot")
		if n.DHCPGuardEnabled != nil {
			if *n.DHCPGuardEnabled && len(n.DHCPGuardServers) == 0 {
				emptyGuard = append(emptyGuard, name)
			} else if !*n.DHCPGuardEnabled && isolatedLAN {
				unguarded = append(unguarded, name)
			}
		}
		if n.MDNSReflectorEnabled != nil && *n.MDNSReflectorEnabled {
			switch {
			case isolatedLAN:
				isolatedMDNS = append(isolatedMDNS, name)
			case networkInTier(n, trusted) || networkInTier(n, management):
				trustedMDNS = append(trustedMDNS, name)
			}
		}
	}
	names := func(list []string) string { return strings.Join(dedupeSortedStrings(list), ", ") }
	var notes []PostureNote
	if len(uncovered) > 0 {
		notes = append(notes, PostureNote{checks.SeverityLow, "IDS/IPS coverage excludes some LANs",
			"IDS/IPS inspection excludes " + names(uncovered) + "."})
	}
	if len(unguarded) > 0 {
		notes = append(notes, PostureNote{checks.SeverityInfo, "DHCP guarding is disabled on isolated or guest LANs",
			"DHCP offers are unrestricted by DHCP guarding on " + names(unguarded) + "."})
	}
	if len(emptyGuard) > 0 {
		notes = append(notes, PostureNote{checks.SeverityLow, "DHCP guarding has no trusted servers",
			"The trusted DHCP server list is empty on " + names(emptyGuard) + "."})
	}
	if len(trustedMDNS) > 0 && len(isolatedMDNS) > 0 {
		notes = append(notes, PostureNote{checks.SeverityLow, "mDNS reflection bridges service discovery across VLANs",
			"mDNS reflection enables service discovery between " + names(trustedMDNS) + " and " + names(isolatedMDNS) + "."})
	}
	return notes
}

// guestAllowanceScope identifies destinations exposed before a guest completes the portal.
func guestAllowanceScope(subnet string, networks []unifi.Network, trusted, management map[string]struct{}) (checks.Severity, string) {
	p, err := netip.ParsePrefix(subnet)
	if err != nil {
		addr, err := netip.ParseAddr(subnet)
		if err != nil {
			return 0, ""
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	if p.Bits() == 0 {
		return checks.SeverityHigh, "the default route"
	}
	for _, n := range networks {
		if networkInTier(n, trusted) || networkInTier(n, management) {
			for _, prefix := range n.Prefixes() {
				if p.Overlaps(prefix) {
					return checks.SeverityHigh, fmt.Sprintf("addresses on trusted or management VLAN %q (%s)", n.Name, prefix.Masked())
				}
			}
		}
	}
	for _, private := range []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")} {
		if p.Bits() <= 16 && p.Overlaps(private) {
			return checks.SeverityMedium, "a broad range of private addresses in " + private.String()
		}
	}
	if ula := netip.MustParsePrefix("fc00::/7"); p.Bits() <= ula.Bits() && p.Overlaps(ula) {
		return checks.SeverityMedium, "the IPv6 unique local address block " + ula.String()
	}
	return 0, ""
}

// isOwnedUniFiRadio reports whether a rogue-AP entry is known to belong to an
// authoritative owned VAP BSSID list. UniFi's stat/rogueap feed reports
// neighboring/unmanaged radios rather than the site's own adopted VAPs, and an
// evil twin routinely clones or near-clones an adopted AP's BSSID (exact MAC,
// locally-administered octet-0 flip, or last-octet tweak with Ubiquiti's OUI),
// even when is_rogue is false. Therefore, never suppress entries by MAC-prefix
// heuristics or base device MAC similarity; only an explicit, non-rogue exact
// match against an authoritative known VAP BSSID list may suppress an entry.
func isOwnedUniFiRadio(rap unifi.RogueAP, knownOwnedVAPBSSIDs []string) bool {
	if rap.IsRogue || len(knownOwnedVAPBSSIDs) == 0 {
		return false
	}
	bssid := strings.ToLower(strings.TrimSpace(rap.BSSID))
	if bssid == "" {
		return false
	}
	for _, known := range knownOwnedVAPBSSIDs {
		if strings.ToLower(strings.TrimSpace(known)) == bssid {
			return true
		}
	}
	return false
}

// macStem returns the middle/OUI+device prefix (first 5 octets) used to
// correlate a dual-interface device's wired MAC with its Wi-Fi radio BSSID.
func macStem(mac string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(mac)), ":")
	if len(parts) != 6 {
		return strings.ToLower(strings.TrimSpace(mac))
	}
	return strings.Join(parts[:5], ":")
}

// upnpPosture weighs the networks allowed to request mappings and whether a
// requester can expose another host.
func upnpPosture(s *unifi.SiteSecuritySettings, networks []unifi.Network) (checks.Severity, string) {
	var enabled, unknown []string
	var lans int
	for _, n := range networks {
		if !n.IsLAN() {
			continue
		}
		lans++
		name := firstNonEmptyStr(n.Name, n.ID, n.VLAN, "unnamed network")
		switch {
		case n.UPnPLanEnabled == nil:
			unknown = append(unknown, name)
		case *n.UPnPLanEnabled:
			enabled = append(enabled, name)
		}
	}
	evidence := fmt.Sprintf("Gateway UPnP is enabled globally (nat_pmp=%v, secure_mode=%v).", s.UPnPNATPMPEnabled, s.UPnPSecureMode)
	if s.UPnPWANInterface != "" {
		evidence += " WAN interface: " + s.UPnPWANInterface + "."
	}
	if lans > 0 && len(enabled)+len(unknown) == 0 {
		return checks.SeverityLow, evidence + " No LAN VLAN currently enables UPnP."
	}
	if len(enabled) > 0 {
		sort.Strings(enabled)
		evidence += " Enabled VLANs: " + strings.Join(enabled, ", ") + "."
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		evidence += " Unknown per-VLAN scope: " + strings.Join(unknown, ", ") + "."
	}
	if lans == 0 {
		evidence += " Per-VLAN scope is unknown."
	}
	if s.UPnPSecureMode {
		return checks.SeverityMedium, evidence + " Secure mode restricts mappings to the requesting host. A compromised host on an enabled VLAN can open inbound ports for itself."
	}
	return checks.SeverityHigh, evidence + " Secure mode is OFF. Hosts on enabled VLANs can create third-party port forwards to other internal hosts."
}
