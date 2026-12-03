// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package blast

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/karalabe/uniblue/internal/classify"
	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/unifi"
)

// position interns a concrete network attachment used for Oracle reachability queries.
func (b *builder) position(p risk.Position) fact {
	if f, ok := b.positions[p]; ok {
		return f
	}
	f := fact{position, "", strconv.Itoa(len(b.positions))}
	b.positions[p] = f
	return f
}

// appliance groups consumer and embedded device categories that are seeded as
// assumed-breach origins and evaluated for outbound cloud egress.
func appliance(c classify.Category) bool {
	switch c {
	case classify.CategoryIoT, classify.CategoryCamera, classify.CategoryPrinter, classify.CategoryMedia:
		return true
	}
	return false
}

func namesNetwork(names []string, n unifi.Network) bool {
	return slices.ContainsFunc(names, func(s string) bool { return s != "" && (strings.EqualFold(s, n.Name) || s == n.ID || s == n.VLAN) })
}

// entries seeds assumed compromises on guest and appliance clients, adds a VLAN
// entry point for empty guest/IoT/camera networks, and adds open/guest Wi-Fi
// and outdoor physical port entry points.
func (b *builder) entries() {
	// Derive network roles strictly from structural UniFi properties (Purpose,
	// IsolationEnabled) and explicit owner intent so renaming a VLAN never alters
	// priority tiers, cloud classification, or action ranking.
	roles := map[string]string{}
	policy := b.NetCfg.IsolationPolicy
	for _, n := range b.Snapshot.Networks {
		k := networkKey(n)
		switch {
		case namesNetwork(policy.GuestVLANs, n) || strings.EqualFold(n.Purpose, "guest") || strings.EqualFold(n.ZoneName, "Hotspot"):
			roles[k] = "guest"
		case namesNetwork(policy.IoTVLANs, n):
			roles[k] = "iot"
		case namesNetwork(policy.CameraVLANs, n):
			roles[k] = "camera"
		case n.IsolationEnabled || namesNetwork(b.NetCfg.IsolatedVLANs, n):
			roles[k] = "isolated"
		}
	}
	occupied := map[string]bool{}
	byHost := map[string][]probe.OutboundDependency{}
	for _, p := range b.Profiles {
		h := hostKey(p.Client)
		byHost[h] = append(byHost[h], p.OutboundDependencies...)
	}
	b.cloud = make([]ClientEgress, 0)
	cloud := map[string][]ClientEgress{}
	siteClients := map[string]bool{}
	for _, cl := range b.Snapshot.Clients {
		siteClients[hostKey(cl)] = true
	}
	compromised := map[string]bool{}
	for _, a := range b.clients {
		cl := a.client
		n := b.network(cl.NetworkID, cl.NetworkName)
		k := networkKey(n)
		role := roles[k]
		isAppliance := appliance(b.roles[a.host].Category) || role == "camera" || role == "iot"
		guest := cl.IsGuest || cl.ESSID != "" && slices.ContainsFunc(b.Snapshot.WLANs, func(w unifi.WLANConfig) bool {
			return w.Enabled && w.IsGuest && w.Name == cl.ESSID && w.ServesNetwork(n.ID, n.Name)
		})
		if role == "guest" || role == "isolated" || isAppliance || guest || namesNetwork(b.NetCfg.IsolatedVLANs, n) {
			occupied[k] = true
			compromised[a.host] = true
		}
		// b.clients also includes infrastructure devices and offline backend
		// placeholders; only site clients, appliances, or hosts with observed
		// vendor cloud traffic receive a cloud-egress assessment.
		if siteClients[a.host] || isAppliance || observedVendor(byHost[a.host]) {
			cloud[a.host] = append(cloud[a.host], b.egress(a, byHost[a.host], isAppliance, role))
		}
	}
	// A compromised device can originate traffic from every interface it owns.
	// Every concrete attachment is an ephemeralStart: it drives Blast reach,
	// while policy exposure scopes start from the VLAN-wide positions below.
	for _, a := range b.clients {
		if compromised[a.host] {
			b.link(root(AssumeBreach), b.position(risk.PositionForClient(a.client)), trivial, 0, 0).ephemeralStart = true
			// Only emit a control consequence when controlling this host cascades to
			// downstream assets (such as managed servers, VMs, or child devices).
			owner := fact{consequence, a.host, "control"}
			if i, ok := b.ids[owner]; ok && len(b.edges[i]) > 0 {
				b.link(root(AssumeBreach), owner, trivial, 0, 0).ephemeralStart = true
			}
		}
	}
	for _, h := range sortedKeys(cloud) {
		// Local-only requires every attachment of the client to be blocked.
		assessments := cloud[h]
		best := assessments[0]
		for _, e := range assessments[1:] {
			if cloudOrder(e.State) > cloudOrder(best.State) {
				best = e
			}
		}
		b.cloud = append(b.cloud, best)
	}
	for _, n := range b.Snapshot.Networks {
		k := networkKey(n)
		role := roles[k]
		// Untrusted VLANs always get a VLAN-wide start. When clients occupy the
		// VLAN it feeds policy exposure scopes only so concrete attachments keep
		// driving Blast reach and actions.
		if role == "iot" || role == "guest" || role == "camera" || role == "isolated" {
			rp := risk.Position{NetworkID: n.ID, NetworkName: n.Name}
			_, shared := b.positions[rp]
			pos := b.position(rp)
			b.link(root(AssumeBreach), pos, trivial, 0, 0).policyOnly = occupied[k]
			if occupied[k] && !shared {
				b.policyPositions[pos] = true
			}
		}
	}
	unadopted := make(map[string]bool)
	for _, d := range b.Snapshot.Devices {
		if d.IsUnadopted() {
			unadopted[canonicalMAC(d.MAC)] = true
		}
	}
	for _, w := range b.Snapshot.WLANs {
		if !wifiEntry(w) {
			continue
		}
		// Every AP serving this SSID offers the same configured VLAN assignments.
		aps := map[string]bool{}
		hasAP := false
		for _, d := range b.Snapshot.Devices {
			if d.InfraRole() == "AP" || len(d.BroadcastSSIDs) > 0 {
				hasAP = true
				mac := canonicalMAC(d.MAC)
				if !d.IsUnadopted() && w.MayBroadcastOn(d, b.Snapshot.WLANs) {
					aps[mac] = true
				}
			}
		}
		for _, cl := range b.Snapshot.Clients {
			if !cl.IsVPNClient() && !cl.IsWired && cl.APMAC != "" && !unadopted[canonicalMAC(cl.APMAC)] && cl.ESSID == w.Name && w.ServesNetwork(cl.NetworkID, cl.NetworkName) {
				aps[canonicalMAC(cl.APMAC)] = true
			}
		}
		if !hasAP {
			for _, mac := range w.BroadcastAPMACs {
				if !unadopted[canonicalMAC(mac)] {
					aps[canonicalMAC(mac)] = true
				}
			}
			if len(aps) == 0 && w.BroadcastAPMACs == nil {
				aps[""] = true
			}
		}
		for _, n := range b.Snapshot.Networks {
			if w.ServesNetwork(n.ID, n.Name) {
				for _, ap := range sortedKeys(aps) {
					b.link(root(WiFi), b.position(risk.Position{NetworkID: n.ID, NetworkName: n.Name, SSID: w.Name, APMAC: ap}), trivial, 0, 0)
				}
			}
		}
	}
	b.outdoor()
}

// wifiEntry includes guest access and unauthenticated associations, including
// Enhanced Open where encryption does not restrict who can join the network.
func wifiEntry(w unifi.WLANConfig) bool {
	class := w.EffectiveSecurityClass()
	return w.Enabled && (w.IsGuest || class == "open" || class == "owe")
}

const (
	localOnly      = "local-only (policy)"
	cloudCapable   = "cloud-capable (unverified)"
	cloudConnected = "cloud-connected (observed)"
)

// cloudOrder ranks client egress states so a higher value wins when merging
// multiple attachments of a multi-homed client into its most exposed state.
func cloudOrder(s string) int {
	switch s {
	case cloudConnected:
		return 4
	case cloudCapable:
		return 3
	case "internet access allowed (policy)":
		return 2
	case "unknown":
		return 1
	default:
		return 0
	}
}

// observedVendor reports whether outbound evidence directly attributes traffic
// to a vendor service rather than a static config, shared CDN, or opaque TLS.
func observedVendor(deps []probe.OutboundDependency) bool {
	for _, d := range deps {
		switch d.Category {
		case "vendor-control", "firmware-updates", "cloud-hub-relay":
		default:
			continue
		}
		switch d.AttributionLevel {
		case probe.AttributionConfiguredEgress, probe.AttributionHostingRangeOnly, probe.AttributionOpaqueEncrypted, probe.AttributionVendorFeed:
			continue
		}
		switch strings.ToLower(d.Source) {
		case "device-config", "owner-config", "owner-manifest", "vendor-feed":
			continue
		}
		return true
	}
	return false
}

// egress evaluates outbound internet reachability for one client attachment.
// Observed vendor traffic takes precedence over firewall policy alone.
func (b *builder) egress(a attachment, deps []probe.OutboundDependency, isAppliance bool, role string) ClientEgress {
	e, allowed, missing := b.assessEgress(a, deps, isAppliance)
	n := b.network(a.client.NetworkID, a.client.NetworkName)
	netName := cmp.Or(n.Name, "this network")
	// Appliances on a shared or trusted VLAN need to be moved to an isolated
	// VLAN (AssumeBreach), whereas devices already on a dedicated IoT, camera,
	// or isolated VLAN with allowed egress get an outbound-blocking action
	// (CloudEgress).
	dedicated := (role == "iot" || role == "camera" || role == "isolated") && !namesNetwork(b.NetCfg.TrustedVLANs, n)
	if isAppliance && !dedicated {
		id := b.action("act:move-iot:"+networkKey(n), "Move IoT devices off "+netName+" to an isolated IoT network", "A dedicated IoT network separates these appliances from other devices on "+netName+".", LaneReduceExposure, 2)
		b.link(root(AssumeBreach), fact{consequence, a.host, "shared network placement on " + netName}, low, id, 0)
	} else if allowed && dedicated && (isAppliance || e.State == cloudConnected) {
		actionID := "act:vlan-egress:" + networkKey(n) + "->internet"
		_, exists := b.actionIDs[actionID]
		id := b.action(actionID, "Limit internet access from "+netName, "Blocking outbound internet traffic stops these devices from contacting external servers. Confirm they do not need cloud access or updates first.", LaneReduceExposure, 2)
		b.link(root(CloudEgress), fact{consequence, a.host, "internet access"}, low, id, 0)
		if !exists {
			for _, ap := range b.NetCfg.IsolationPolicy.ApprovedPaths {
				if b.Oracle.AllowsApprovedEgress(n, ap) {
					b.approved(id, ap.Name)
				}
			}
		}
	}
	if !allowed && missing {
		b.verify(root(CloudEgress), "egress", cmp.Or(networkKey(n), a.host), "Check outbound internet rules for "+netName, "Not enough firewall or address data was available to verify whether devices on "+netName+" can reach the internet.", a.host)
	}
	return e
}

// assessEgress evaluates outbound internet reachability for one attachment,
// returning the client egress summary, whether policy permits egress on any
// address family, and whether any family lacked sufficient policy data.
// Observed vendor cloud traffic takes precedence over policy in egress.State.
func (b *builder) assessEgress(a attachment, deps []probe.OutboundDependency, isAppliance bool) (ClientEgress, bool, bool) {
	e := ClientEgress{Asset: a.host, Name: b.assets[a.host].name, State: localOnly, Reason: "Firewall policy blocks outbound internet access on every address family checked."}
	allowed, missing := false, false
	for _, fam := range b.Oracle.Families(a.client) {
		c := b.Oracle.InternetEgress(a.client, fam)
		switch c.Effective {
		case "allow":
			allowed = true
		case "deny":
		default:
			missing = true
		}
	}
	switch {
	case observedVendor(deps):
		e.State = cloudConnected
		e.Reason = "Traffic records show an outbound connection to a vendor cloud service."
	case allowed && isAppliance:
		e.State = cloudCapable
		e.Reason = "This device can reach the internet; vendor cloud traffic has not been observed yet."
	case allowed:
		e.State = "internet access allowed (policy)"
		e.Reason = "Firewall policy allows outbound internet connections from this device."
	case missing:
		e.State = "unknown"
		e.Reason = "Not enough firewall or address data to confirm whether this device can reach the internet."
	}
	return e, allowed, missing
}

// outdoorPortSubject extracts a short parenthetical identifying what an outdoor
// port feeds. It prefers an explicit or inferred port label (since a feeder can
// carry multiple MACs behind it), and otherwise uses the peer name only when a
// single distinct device is attached.
func outdoorPortSubject(p risk.SwitchPortView) string {
	if rest, ok := strings.CutPrefix(p.Label, "Feeds external "); ok {
		if name := strings.TrimSpace(rest); name != "" {
			return "feeds " + name
		}
	} else if label := strings.TrimSpace(p.Label); label != "" {
		return label
	}
	var singleMAC, singleName string
	seen := 0
	for _, peer := range p.Peers {
		mac := canonicalMAC(peer.MAC)
		name := strings.TrimSpace(peer.Name)
		if mac == "" && name == "" {
			continue
		}
		// Deduplicate a device that appears in both client and UniFi device tables.
		if mac != "" && singleMAC != "" && mac == singleMAC {
			if singleName == "" {
				singleName = name
			}
			continue
		}
		seen++
		if seen > 1 {
			return ""
		}
		singleMAC, singleName = mac, name
	}
	if singleName != "" {
		return "feeds " + singleName
	}
	return ""
}

// outdoorSocket includes each accessible jack and every feeder crossing the perimeter.
func outdoorSocket(p risk.SwitchPortView) bool {
	return (p.Zone == "external_uplink" || p.Zone == "external" && !p.IsLAGMember) &&
		p.State != "disabled" && (p.Enabled || p.State != "")
}

// outdoor models untagged and tagged VLAN access on outdoor sockets separately
// so removing trunk tags never earns credit for blocking native-VLAN traffic.
func (b *builder) outdoor() {
	raw := map[string]unifi.SwitchPort{}
	ref := func(mac string, port int) string { return fmt.Sprintf("%s:%d", canonicalMAC(mac), port) }
	for _, d := range b.Snapshot.Devices {
		for _, p := range d.Ports {
			raw[ref(d.MAC, p.PortIdx)] = p
		}
	}
	for _, sw := range b.SwitchPorts {
		outdoor := slices.DeleteFunc(slices.Clone(sw.Ports), func(p risk.SwitchPortView) bool {
			return !outdoorSocket(p)
		})
		bundle := 0
		if len(outdoor) > 1 {
			bundle = b.action("act:port-ext-switch:"+canonicalMAC(sw.MAC), "Lock down outdoor ports on "+cmp.Or(sw.Name, sw.MAC), "Secure every outdoor socket on this switch to close the remaining physical entry points.", LaneReduceExposure, 2)
		}
		for _, p := range outdoor {
			key := ref(sw.MAC, p.PortIdx)
			sp := raw[key]
			name := fmt.Sprintf("port %d on %s", p.PortIdx, cmp.Or(sw.Name, sw.MAC))
			title := name
			if subject := outdoorPortSubject(p); subject != "" {
				title += " (" + subject + ")"
			}
			if sp.IsMirror() || strings.EqualFold(p.OpMode, "mirror") {
				// A SPAN destination exposes copies of frames without granting routed access.
				source := "the monitored ports"
				if idx := cmp.Or(sp.MirrorPortIdx, p.MirrorPortIdx); idx > 0 {
					source = fmt.Sprintf("port #%d", idx)
				}
				reason := "This outdoor mirror destination exposes a passive copy of traffic from " + source + ". Disable mirroring or secure the monitor and cable."
				secure := b.action("act:port-ext:"+key, "Secure outdoor monitor "+title, reason, LaneReduceExposure, 3)
				if bundle != 0 {
					b.addBundleMember(bundle, secure)
				}
				b.link(root(Physical), fact{consequence, canonicalMAC(sw.MAC), fmt.Sprintf("mirrored traffic on port #%d", p.PortIdx)}, trivial, secure, bundle)
				continue
			}
			site := b.Snapshot.SecuritySettings
			portAuth := site.PortAuthenticationEnabled() && sp.Uses8021X()
			var fallback unifi.Network
			if portAuth && site.Dot1XFallbackNetworkID != "" {
				fallback = b.network(site.Dot1XFallbackNetworkID, site.Dot1XFallbackNetworkName)
			}
			reason := "Anyone who can unplug or tap this outdoor cable can reach the networks assigned to this port."
			if !p.PortSecurityUnknown && p.TrustedPortMAC != "" {
				reason += " UniFi Device Lock restricts casual swaps to " + p.TrustedPortMAC + ", but the outdoor cable still reaches these networks if the outdoor device is compromised or the lock is bypassed."
			} else if p.Dot1XSiteEnabled && sp.Dot1XLocked() {
				reason += " Per-device 802.1X restricts new connections, but a compromised authenticated device retains its assigned network access."
			} else if !p.PortSecurityUnknown && (p.PortSecurity || len(p.PortSecurityMACs) > 0) {
				reason += " MAC pinning is only a speed bump because the connected device's MAC address can be copied."
			}
			if fallback.Name != "" {
				reason += fmt.Sprintf(" Unauthenticated devices are assigned to the 802.1X fallback network %q.", fallback.Name)
			}
			targets := make([]string, 0, 1+len(p.Peers))
			targets = append(targets, canonicalMAC(sw.MAC))
			for _, peer := range p.Peers {
				if mac := canonicalMAC(peer.MAC); mac != "" {
					targets = append(targets, mac)
				}
			}
			secure := b.action("act:port-ext:"+key, "Secure outdoor "+title, reason, LaneReduceExposure, 3)
			if bundle != 0 {
				b.addBundleMember(bundle, secure)
			}
			native := b.network(sp.NativeNetworkID, cmp.Or(p.NativeVLAN, sp.NativeNetworkName))
			voice := b.network(sp.VoiceNetworkID, cmp.Or(sp.VoiceNetworkName, p.VoiceVLAN))
			missingVoice := voice.Name == "" && (sp.VoiceNetworkID != "" || sp.VoiceNetworkName != "" || p.VoiceVLAN != "")
			if portAuth && site.Dot1XFallbackNetworkID != "" && fallback.Name == "" {
				b.unknownPhysical = true
				b.verify(root(Physical), "dot1x-fallback", key, "Verify the 802.1X fallback network for "+title, "The configured fallback network is missing from the site inventory.", targets...)
			}
			if native.Name == "" || sp.IsolationUnknown {
				b.unknownPhysical = true
				b.verify(root(Physical), "port-profile", key, "Check the switch port profile for "+title, "The controller did not report which networks are assigned to this socket.", targets...)
			}
			// Treat custom tagged policies with missing or unresolved tagged VLAN IDs
			// as unknown rather than assuming the port blocks non-native VLANs (the
			// native VLAN is evaluated separately).
			unresolved := func(id string) bool { return b.network(id, "").Name == "" }
			missingMembers := slices.ContainsFunc(sp.TaggedNetworkIDs, unresolved) || slices.ContainsFunc(sp.ExcludedNetworkIDs, unresolved)
			customUnknown := sp.TaggedVLANUnknown || p.TaggedPolicy == "unknown" || missingMembers || (p.TaggedPolicy == "custom" && sp.TaggedNetworkIDs == nil && sp.ExcludedNetworkIDs == nil)
			if customUnknown || missingVoice {
				b.unknownPhysical = true
				b.verify(root(Physical), "tagged-vlans", key, "Check allowed VLANs on "+title, "The controller did not report the complete set of tagged VLANs on this port.", targets...)
			}
			var tagAction int
			for _, n := range b.Snapshot.Networks {
				if strings.EqualFold(n.ZoneName, "External") || strings.HasPrefix(strings.ToLower(n.Purpose), "wan") {
					continue
				}
				isNative := native.Name != "" && networkKey(n) == networkKey(native)
				tag := 0
				level := trivial
				// Unknown port isolation leaves even native-VLAN reachability unverified.
				if sp.IsolationUnknown {
					level = unknown
				}
				// Authentication fallback grants an untagged path even if this VLAN is
				// also in the tagged list. Removing tags cannot close that path.
				isFallback := fallback.Name != "" && networkKey(n) == networkKey(fallback)
				if !isNative && !isFallback {
					isVoice := voice.Name != "" && networkKey(n) == networkKey(voice)
					if !isVoice && p.TaggedPolicy != "all" && p.TaggedPolicy != "custom" && p.TaggedPolicy != "unknown" {
						continue
					}
					if !isVoice && p.TaggedPolicy == "custom" && (slices.Contains(sp.ExcludedNetworkIDs, n.ID) || (!missingMembers && sp.TaggedNetworkIDs != nil && !slices.Contains(sp.TaggedNetworkIDs, n.ID))) {
						continue
					}
					if customUnknown && !isVoice {
						level = unknown
					}
					// Attach tag removal only to non-native tagged VLANs so stripping trunk
					// tags earns credit for extra VLANs without claiming the native VLAN is closed.
					if tagAction == 0 {
						tagAction = b.action("act:port-tags:"+key, "Remove unused tagged VLANs from "+title, "Extra tagged VLANs on this outdoor port can be reached from outside. Review the voice VLAN and tagged membership and keep only the VLANs this device needs.", LaneReduceExposure, 1)
					}
					tag = tagAction
				}
				pos := risk.Position{NetworkID: n.ID, NetworkName: n.Name, SwitchMAC: sw.MAC, SwitchPort: p.PortIdx, IsWired: true}
				b.link(root(Physical), b.position(pos), level, secure, bundle).tagCut = tag
			}
			// Register both the switch and any attached peers so host-filtered
			// blast queries include the port's remediation actions.
			for _, id := range []int{secure, tagAction, bundle} {
				if id == 0 {
					continue
				}
				for _, target := range targets {
					b.actions[id].addTarget(target)
				}
			}
		}
	}
}
