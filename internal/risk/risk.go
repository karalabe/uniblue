// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package risk correlates raw device findings with UniFi network topology
// and WAN exposure, and tracks changes to findings and remediation priorities
// across scans.
package risk

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/unifi"
	"github.com/karalabe/uniblue/rules"
)

// offlineFindingTTL bounds how long findings for an offline client host are
// carried forward in persisted state before aging out as resolved.
const offlineFindingTTL = 7 * 24 * time.Hour

// FindingExpired reports whether a confirmation is older than offlineFindingTTL, so
// its finding is no longer carried forward.
func FindingExpired(confirmed, now time.Time) bool {
	return now.Sub(confirmed) > offlineFindingTTL
}

// transientPatchActionGrace keeps a single missed service version banner from
// immediately resolving a known patch action while genuinely patched hosts age
// out promptly once the grace window passes.
const transientPatchActionGrace = 2 * time.Hour

// CurrentScoringVersion identifies the baseline for finding scores and ranked action identities.
const CurrentScoringVersion = 6

// Decision is the published form of an operator decision, without its drift baseline.
type Decision struct {
	// ID is the action ID the decision names.
	ID string `json:"id"`
	// Disposition is accept or false-positive.
	Disposition string `json:"disposition"`
	// Source is ui for a dashboard decision or config.yaml for a declared one.
	Source string `json:"source"`
	// Reason explains the decision. A false positive always has one.
	Reason string `json:"reason"`
}

// SuppressedFinding is a finding that active decisions cover.
type SuppressedFinding struct {
	checks.Finding
	// Overrides lists every decision covering the finding.
	Overrides []Decision `json:"overrides"`
}

// Report holds the complete risk-scored output of a single UniBlue scan.
type Report struct {
	// SSHHostKeys holds the next pinned SSH host-key fingerprint baseline keyed
	// by host-and-port so callers can persist it into State.SSHHostKeys,
	// retaining prior fingerprints for missing observations and for hosts that
	// presented a changed key (excluded from serialized JSON reports).
	SSHHostKeys map[string]string `json:"-"`

	// InconclusiveKeys marks attempted checks that cannot resolve a stored finding.
	// These keys do not establish probe evidence or renew an observation timestamp.
	InconclusiveKeys InconclusiveEndpoints `json:"-"`

	// GeneratedAt records when the report was evaluated.
	GeneratedAt time.Time `json:"generated_at"`

	// Site is the UniFi site evaluated.
	Site string `json:"site"`

	// ClientCount is the number of active LAN clients observed in UniFi.
	ClientCount int `json:"client_count"`

	// CleanClients counts fully assessed clients without confirmed check findings.
	CleanClients int `json:"clean_clients"`

	// UniFiDeviceCount is the total number of UniFi infrastructure devices.
	UniFiDeviceCount int `json:"unifi_device_count"`

	// CleanUniFiDevices counts devices for which the controller explicitly reports no update.
	CleanUniFiDevices int `json:"clean_unifi_devices"`

	// UnknownFirmwareDevices counts devices for which the controller reports no update status.
	UnknownFirmwareDevices int `json:"unknown_firmware_devices"`

	// Findings holds actionable check and posture findings sorted from highest to
	// lowest effective severity. A published report moves the findings that active
	// decisions cover to SuppressedFindings.
	Findings []checks.Finding `json:"findings"`
	// SuppressedFindings holds the covered findings of a published report.
	SuppressedFindings []SuppressedFinding `json:"suppressed_findings,omitempty"`

	// WANSurface classifies every enabled WAN port forward into expected P2P/VPN,
	// public web entrypoints, or dangerous admin/RPC exposures.
	WANSurface []ExposureAssessment `json:"wan_surface,omitempty"`

	// PostureNotes captures network-wide architectural observations (such as an
	// unused isolated IoT VLAN or unnamed WAN-exposed hosts).
	PostureNotes []PostureNote `json:"posture_notes,omitempty"`

	// SwitchPorts holds physical Ethernet/SFP port allocation, perimeter zoning,
	// connected peers, and port-security status for every UniFi switch, gateway,
	// and In-Wall AP.
	SwitchPorts []SwitchDeviceView `json:"switch_ports,omitempty"`

	// UniFiPosture summarizes gateway security controls, Wi-Fi SSID posture,
	// neighboring AP/evil-twin counts, WAN/VPN health, and recent controller logs.
	UniFiPosture *UniFiPostureSummary `json:"unifi_posture,omitempty"`

	// Isolation holds the effective boundary evaluation matrix across zones,
	// IPv4/IPv6 families, gateway vs. L3-switch routing, and L2 Wi-Fi/wired paths.
	Isolation *IsolationMatrix `json:"isolation,omitempty"`
}

// OverrideBaseline preserves the evidence used to detect drift across scans and restarts.
type OverrideBaseline struct {
	// EvidenceVersion marks evidence that records owners, linked jacks, and gateway publications.
	// Zero marks a legacy baseline whose empty fields were never measured.
	EvidenceVersion int `json:"evidence_version,omitempty"`
	// Priority is the action priority at the time of assessment.
	Priority string `json:"priority,omitempty"`
	// Severity is the severity of the underlying finding.
	Severity string `json:"severity,omitempty"`
	// ExposureScope identifies who could reach the affected service.
	ExposureScope string `json:"exposure_scope,omitempty"`
	// AddressOwner identifies the host that claimed the decision's literal IP address.
	AddressOwner string `json:"address_owner,omitempty"`
	// AddressConflict reports that several hosts claimed the decision's address
	// or a backend address.
	AddressConflict bool `json:"address_conflict,omitempty"`
	// BackendOwners maps each published backend IP to the host that claimed it, or to an empty
	// string when no single host did.
	BackendOwners map[string]string `json:"backend_owners,omitempty"`
	// LinkedUnusedPorts lists covered jacks marked unused that have an active link.
	LinkedUnusedPorts []string `json:"linked_unused_ports,omitempty"`
	// CVEIDs lists vulnerabilities covered by the decision.
	CVEIDs []string `json:"cve_ids,omitempty"`
	// MTLSEnforced records whether client certificates were required, when known.
	MTLSEnforced *bool `json:"mtls_enforced,omitempty"`
	// Version is the observed software version.
	Version string `json:"version,omitempty"`
	// MemberIDs lists the individual actions covered by a bundle.
	MemberIDs []string `json:"member_ids,omitempty"`
	// Targets lists the canonical backend endpoints or firewall destinations
	// published by a WAN rule so retargeting or adding ports triggers drift.
	Targets []string `json:"targets,omitempty"`
	// GatewayPublications binds each destination to the rule, family and sources that allow it.
	GatewayPublications []GatewayPublication `json:"gateway_publications,omitempty"`
}

// GatewayPublication records the traffic allowed by one WAN firewall rule in one IP family.
type GatewayPublication struct {
	// RuleID identifies the gateway-local or gateway-routed action.
	RuleID string `json:"rule_id"`
	// Family is the address family, ipv4 or ipv6, of a resolved publication.
	Family string `json:"family"`
	// SourceIPs lists the allowed source addresses as sorted disjoint inclusive ranges.
	SourceIPs [][2]netip.Addr `json:"source_ips,omitempty"`
	// SourceMACs selects source devices, or excludes them when ExcludeIdentities is set.
	SourceMACs []string `json:"source_macs,omitempty"`
	// SourceNetworks selects source networks, or excludes them when ExcludeIdentities is set.
	SourceNetworks []string `json:"source_networks,omitempty"`
	// ExcludeIdentities reports that SourceMACs and SourceNetworks list exclusions.
	ExcludeIdentities bool `json:"exclude_identities,omitempty"`
	// SourcePorts lists the allowed source port ranges, sorted and disjoint.
	SourcePorts []unifi.PortRange `json:"source_ports,omitempty"`
	// DestinationZone identifies the destination zone. It is empty when a selector cannot be
	// resolved, so the publication cannot establish coverage.
	DestinationZone string `json:"destination_zone,omitempty"`
	// DestinationNegated reports that the destination selectors list exclusions from the zone.
	DestinationNegated bool `json:"destination_negated,omitempty"`
	// DestinationMACs selects destination devices in the zone, or excludes them when negated.
	DestinationMACs []string `json:"destination_macs,omitempty"`
	// DestinationNetworks selects destination networks in the zone, or excludes them when negated.
	DestinationNetworks []string `json:"destination_networks,omitempty"`
	// Targets lists each destination host with every allowed transport and port range.
	Targets []string `json:"targets,omitempty"`
}

// Clone returns an independent copy of the captured evidence.
func (b OverrideBaseline) Clone() OverrideBaseline {
	b.BackendOwners = maps.Clone(b.BackendOwners)
	b.LinkedUnusedPorts = slices.Clone(b.LinkedUnusedPorts)
	b.CVEIDs = slices.Clone(b.CVEIDs)
	b.MemberIDs = slices.Clone(b.MemberIDs)
	b.Targets = slices.Clone(b.Targets)
	b.GatewayPublications = slices.Clone(b.GatewayPublications)
	for i := range b.GatewayPublications {
		p := &b.GatewayPublications[i]
		p.SourceIPs = slices.Clone(p.SourceIPs)
		p.SourceMACs = slices.Clone(p.SourceMACs)
		p.SourceNetworks = slices.Clone(p.SourceNetworks)
		p.SourcePorts = slices.Clone(p.SourcePorts)
		p.DestinationMACs = slices.Clone(p.DestinationMACs)
		p.DestinationNetworks = slices.Clone(p.DestinationNetworks)
		p.Targets = slices.Clone(p.Targets)
	}
	if b.MTLSEnforced != nil {
		required := *b.MTLSEnforced
		b.MTLSEnforced = &required
	}
	return b
}

// State captures the minimal baseline persisted to disk between consecutive
// scans so `uniblue watch` only alerts on new issues or posture regressions.
type State struct {
	// RiskOverrideBaselines holds first-seen evidence for declarations and migrated evidence for
	// legacy dashboard baselines.
	RiskOverrideBaselines map[string]OverrideBaseline `json:"risk_override_baselines,omitempty"`

	// ScoringVersion identifies the scoring rules used to build this baseline.
	ScoringVersion int `json:"scoring_version,omitempty"`
	// PendingForwardUpgrade waits for the first complete classic table after a scoring upgrade.
	PendingForwardUpgrade bool `json:"pending_forward_upgrade,omitempty"`
	// PendingNATUpgrade waits for the first complete custom NAT table after a scoring upgrade.
	PendingNATUpgrade bool `json:"pending_nat_upgrade,omitempty"`

	// Actions maps stable action IDs to their retained priority. An empty map records a seeded site.
	Actions map[string]string `json:"actions"`

	// ActionSources records the finding keys or WAN feeds behind each action.
	ActionSources map[string][]string `json:"action_sources,omitempty"`

	// ActionLastSeen records the most recent observation at any priority.
	ActionLastSeen map[string]time.Time `json:"action_last_seen,omitempty"`

	// ActionPeakAt records the last observation at the retained priority.
	ActionPeakAt map[string]time.Time `json:"action_peak_at,omitempty"`

	// CarriedActions marks actions retained for online hosts awaiting a new probe.
	CarriedActions map[string]bool `json:"carried_actions,omitempty"`

	// ActionAssets maps each asset-tracked action ID to its per-host
	// last-observed UTC timestamps (keyed by normalized client MAC or IP) so
	// absent clients age out independently.
	ActionAssets map[string]map[string]time.Time `json:"action_assets,omitempty"`

	// UpgradeCarriedHosts records clients awaiting their first probe after a scoring upgrade.
	UpgradeCarriedHosts map[string]time.Time `json:"upgrade_carried_hosts,omitempty"`

	// KnownClientIPs maps published proxy and backend addresses to their last unambiguous
	// client MAC so actions and decisions retain their host identity across disconnects.
	KnownClientIPs map[string]string `json:"known_client_ips,omitempty"`

	// SSHHostKeys holds the last observed public host-key fingerprint for each device and port.
	SSHHostKeys map[string]string `json:"ssh_host_keys,omitempty"`

	// UpdatedAt records when the baseline was last saved.
	UpdatedAt time.Time `json:"updated_at"`

	// Findings maps persisted finding keys (Finding.Key() formatted as
	// "checkID|host|port[|property][|transport]", or
	// "UB-UNIFI-PORTFWD|portfwd:<id>|<port>" for port forwards) to their last
	// known effective severity.
	Findings map[string]checks.Severity `json:"findings"`

	// FindingLastSeen records when each finding key was last actively observed
	// (UTC). Carried-forward findings for offline or unprobed hosts age out
	// after offlineFindingTTL so permanently departed or excluded hosts do not
	// stay forever.
	FindingLastSeen map[string]time.Time `json:"finding_last_seen,omitempty"`

	// FindingEndpoints records the last observation and severity at each supporting address.
	FindingEndpoints map[string]map[string]findingEndpoint `json:"finding_endpoints,omitempty"`

	// CarriedFindings marks keys kept on online hosts without current evidence, so
	// ComputeDiff does not report them resolved while their observations are recent.
	CarriedFindings map[string]bool `json:"carried_findings,omitempty"`

	// pendingResolutions holds keys an undelivered diff resolved. They neither carry
	// forward nor suppress other findings while delivery retries.
	pendingResolutions map[string]bool

	// TrustedClients maps normalized MAC addresses previously seen on a trusted
	// VLAN to their display names.
	TrustedClients map[string]string `json:"trusted_clients"`

	// PortForwards maps enabled port-forward keys to a human-readable summary.
	PortForwards map[string]string `json:"port_forwards"`

	// ExactCVEs maps exact-version CVE alert keys ("host|product|version|cveID")
	// to their last known status ("high", "critical", "high|kev", etc.) so only
	// newly matched or newly KEV-promoted exact CVEs trigger outbound webhooks.
	// A nil map indicates the CVE baseline has not been seeded yet.
	ExactCVEs map[string]string `json:"exact_cves,omitzero"`

	// ExactCVELastSeen records when each exact-version CVE key was last actively
	// observed (UTC) so transient banner misses or offline hosts do not cause
	// flapping alerts while genuinely patched CVEs age out cleanly.
	ExactCVELastSeen map[string]time.Time `json:"exact_cve_last_seen,omitempty"`
}

// NeedsScoringRebaseline reports whether a saved baseline must be upgraded silently.
func (s *State) NeedsScoringRebaseline() bool {
	return s != nil && s.ScoringVersion < CurrentScoringVersion
}

// ActionAlert describes a remediation whose priority is new or has increased.
type ActionAlert struct {
	// Sources lists the finding keys or WAN feeds behind this action.
	Sources []string `json:"-"`
	// ID identifies the remediation independently of its wording or queue position.
	ID string `json:"id"`
	// Title describes the change the operator can make.
	Title string `json:"title"`
	// Reason explains why the change matters.
	Reason string `json:"reason,omitempty"`
	// Lane names the work queue that contains the action.
	Lane string `json:"lane"`
	// BundledActions identifies the individual remedies covered at this alert's severity.
	BundledActions []string `json:"bundled_actions,omitempty"`
	// Priority is the highest exposure tier reduced by the action.
	Priority string `json:"priority"`
	// Severity sets the notification threshold for the action.
	Severity checks.Severity `json:"severity"`
	// Previous is the prior priority when an action escalates.
	Previous string `json:"previous_priority,omitempty"`
	// Benefits names the devices that benefit most from the change.
	Benefits []string `json:"benefits,omitempty"`
	// AffectedAssets identifies the devices protected by the change.
	AffectedAssets []string `json:"affected_assets,omitempty"`
	// HighProfile indicates that the action protects a frequently targeted software stack.
	HighProfile bool `json:"high_profile,omitempty"`
}

type actionPriority struct {
	rank     int
	severity checks.Severity
	label    string
}

// lookupActionPriority keeps ordering, notification severity and display text in sync.
func lookupActionPriority(p string) actionPriority {
	switch strings.ToUpper(strings.TrimSpace(p)) {
	case "P1":
		return actionPriority{5, checks.SeverityCritical, "Urgent"}
	case "P2":
		return actionPriority{4, checks.SeverityHigh, "High"}
	case "P3":
		return actionPriority{3, checks.SeverityMedium, "Medium"}
	case "P4":
		return actionPriority{2, checks.SeverityLow, "Low"}
	case "P5":
		return actionPriority{1, checks.SeverityLow, "Low"}
	default:
		return actionPriority{0, checks.SeverityInfo, "Verify"}
	}
}

// ActionPriorityRank orders recognized priorities from P5 (1) to P1 (5).
func ActionPriorityRank(p string) int {
	return lookupActionPriority(p).rank
}

// ActionPrioritySeverity maps a remediation priority to its webhook severity.
func ActionPrioritySeverity(p string) checks.Severity {
	return lookupActionPriority(p).severity
}

// ActionPriorityLabel returns the plain-English urgency displayed to operators.
func ActionPriorityLabel(p string) string {
	return lookupActionPriority(p).label
}

// AlertEvent represents a high-signal live security event (admin activity,
// firewall or config drift, honeypot hit, edge physical tamper, evil-twin AP,
// or trusted-VLAN medium swap) forwarded via webhook alongside diff changes.
type AlertEvent struct {
	// Type classifies the security event category (e.g., "admin_access", "honeypot_hit").
	Type string `json:"type"`

	// Severity ranks the operational urgency of the event.
	Severity checks.Severity `json:"severity"`

	// Time records when the event occurred, if known.
	Time time.Time `json:"time,omitempty"`

	// Host is the display name of the affected client or infrastructure device, if applicable.
	Host string `json:"host,omitempty"`

	// IP is the relevant source or device IP address associated with the event, if any.
	IP string `json:"ip,omitempty"`

	// Summary is a concise human-readable description of the event.
	Summary string `json:"summary"`
}

// CVEAlert represents a newly matched or newly KEV-promoted exact-version CVE
// on a LAN host or UniFi infrastructure appliance.
type CVEAlert struct {
	// CVEID is the canonical CVE identifier (e.g., "CVE-2024-12345").
	CVEID string `json:"cve_id"`

	// HostName is the display name of the affected host or UniFi device.
	HostName string `json:"host_name"`

	// HostIP is the IP address of the affected host or device.
	HostIP string `json:"host_ip"`

	// VLAN is the resolved network/VLAN name where the affected host resides.
	VLAN string `json:"vlan,omitempty"`

	// Product is the normalized software or firmware product name matched by the CVE.
	Product string `json:"product"`

	// Version is the exact observed software or firmware version string, if known.
	Version string `json:"version,omitempty"`

	// Severity is the effective vulnerability severity for alerting.
	Severity checks.Severity `json:"severity"`

	// CVSS is the base score from the selected NVD CVSS metric for this CVE, when available.
	CVSS float64 `json:"cvss,omitempty"`

	// KEV reports whether the CVE appears in CISA's Known Exploited Vulnerabilities catalog.
	KEV bool `json:"kev,omitempty"`

	// WANExposed reports whether a matching enabled port forward exposes the affected host.
	WANExposed bool `json:"wan_exposed,omitempty"`

	// MinFixedVersion is the minimum fixed version from the product/version rollup
	// across exact CVE matches, which can exceed the fix boundary for this
	// individual CVE, if published.
	MinFixedVersion string `json:"min_fixed_version,omitempty"`
}

// Diff summarizes security-relevant changes between the previous persisted
// State and the current scan.
type Diff struct {
	// NewActions lists remediations newly available in the action queue.
	NewActions []ActionAlert `json:"new_actions,omitempty"`

	// EscalatedActions lists existing remediations that now reduce a higher exposure tier.
	EscalatedActions []ActionAlert `json:"escalated_actions,omitempty"`

	// ResolvedActionIDs identifies actions that are no longer needed.
	ResolvedActionIDs []string `json:"resolved_action_ids,omitempty"`

	// NewFindings lists findings that did not exist in the previous state.
	NewFindings []checks.Finding `json:"new_findings,omitempty"`

	// EscalatedFindings lists existing findings whose effective severity increased
	// (for example, when a vulnerable service becomes reachable from the internet).
	EscalatedFindings []checks.Finding `json:"escalated_findings,omitempty"`

	// ResolvedKeys lists finding keys that were previously active and are now gone.
	ResolvedKeys []string `json:"resolved_keys,omitempty"`

	// NewTrustedClients lists previously unseen devices that appeared on a trusted VLAN.
	NewTrustedClients []unifi.Client `json:"new_trusted_clients,omitempty"`

	// NewPortForwards lists newly enabled WAN port-forwarding and custom DNAT/1:1 NAT rules.
	NewPortForwards []unifi.PortForward `json:"new_port_forwards,omitempty"`

	// NewCVEs lists newly matched (or newly KEV-listed) exact-version CVEs.
	NewCVEs []CVEAlert `json:"new_cves,omitempty"`

	// Events lists high-signal live security events warranting operator or agent review.
	Events []AlertEvent `json:"events,omitempty"`
}

// HasAlerts reports whether Diff contains any notable event matching or
// exceeding minSeverity.
func (d Diff) HasAlerts(minSeverity checks.Severity) bool {
	meetsThreshold := func(a ActionAlert) bool { return a.Severity >= minSeverity }
	if slices.ContainsFunc(d.NewActions, meetsThreshold) || slices.ContainsFunc(d.EscalatedActions, meetsThreshold) {
		return true
	}
	for _, f := range d.NewFindings {
		if f.EffectiveSeverity >= minSeverity {
			return true
		}
	}
	for _, f := range d.EscalatedFindings {
		if f.EffectiveSeverity >= minSeverity {
			return true
		}
	}
	for _, c := range d.NewCVEs {
		if c.KEV || c.Severity >= minSeverity {
			return true
		}
	}
	for _, ev := range d.Events {
		if ev.Severity >= minSeverity {
			return true
		}
	}
	return len(d.NewTrustedClients) > 0 || len(d.NewPortForwards) > 0
}

// IsClientOnTrustedVLAN reports whether cl sits on a VLAN classified as trusted
// by UniBlue's VLAN tier resolution.
func IsClientOnTrustedVLAN(snap *unifi.Snapshot, cl unifi.Client, netCfg config.NetworkConfig) bool {
	trustedSet, _ := resolveVLANTiers(snap, netCfg)
	return matchesVLAN(cl, trustedSet)
}

// Evaluate applies UniFi blast-radius scoring to raw check findings and appends
// built-in UniFi posture findings (such as active WAN port forwards or
// upgradable UniFi infrastructure firmware).
func Evaluate(snap *unifi.Snapshot, rawFindings []checks.Finding, netCfg config.NetworkConfig, profiles ...probe.HostProfile) Report {
	trustedSet, isolatedSet := resolveVLANTiers(snap, netCfg)

	// Index enabled port forwards by destination IP for O(1) exposure lookups.
	forwards := snap.AllWANForwards()
	forwardsByIP := make(map[string][]unifi.PortForward)
	for _, pf := range forwards {
		if addr, err := netip.ParseAddr(strings.TrimSpace(pf.FwdIP)); pf.Enabled && err == nil {
			ip := addr.Unmap().String()
			forwardsByIP[ip] = append(forwardsByIP[ip], pf)
		}
	}

	classifier, _ := LoadExposureClassifier(rules.BuiltinFS)

	oracle := NewOracle(snap, netCfg)
	isoMatrix, isoFindings, isoNotes := oracle.evaluateIsolation(rawFindings, netCfg)
	scored := make([]checks.Finding, 0, len(rawFindings)+len(forwards))
	for _, f := range rawFindings {
		var forwards []unifi.PortForward
		for _, ip := range f.EndpointIPs() {
			forwards = append(forwards, forwardsByIP[canonicalIsolationIP(ip)]...)
		}
		scored = append(scored, scoreFinding(f, forwards, oracle))
	}

	// Classify every enabled WAN port forward using declarative exposure rules
	// (distinguishing expected Ethereum P2P / WireGuard listeners from risky web
	// proxies or critical RPC/RDP/database exposures).
	deviceClaims := make(map[string][]string)
	for _, d := range snap.Devices {
		if ip := canonicalIsolationIP(d.IP); ip != "" && len(forwardsByIP[ip]) > 0 {
			deviceClaims[ip] = append(deviceClaims[ip], cmp.Or(config.CanonicalMAC(d.MAC), d.ID, ip))
		}
	}
	var wanSurface []ExposureAssessment
	for _, pf := range forwards {
		if !pf.Enabled {
			continue
		}
		var cl unifi.Client
		var claims []string
		ip := canonicalIsolationIP(pf.FwdIP)
		owners := oracle.clientsByIP[ip]
		if len(owners)+len(deviceClaims[ip]) > 1 {
			claims = append(claims, deviceClaims[ip]...)
			for _, owner := range owners {
				claims = append(claims, profileIdentity(owner))
			}
			slices.Sort(claims)
			claims = slices.Compact(claims)
		}
		if len(owners) > 0 && len(claims) <= 1 {
			cl = owners[0]
		} else {
			cl = unifi.Client{IP: pf.FwdIP, Name: pf.Name}
			if net, match := lookupNetworkByIP(snap, pf.FwdIP); match == matchYes {
				cl.NetworkID = net.ID
				cl.NetworkName = net.Name
				cl.VLAN = net.VLAN
			}
		}
		observations := profiles
		if len(claims) > 1 {
			observations = nil
		}
		assessment := classifier.Classify(pf, cl, observations...)
		if pf.Kind == "dnat" && !pf.AllPorts {
			assessment.RuleName = "DNAT: " + assessment.RuleName
		}
		var reasons []string
		if len(claims) > 1 {
			assessment.BackendClaimants = claims
			if assessment.Class == "ssh-entrypoint" {
				for _, id := range claims {
					assessment.applySSHAccess(ObservedSSHAccess(profiles, unifi.Client{ID: id}, pf.FwdIP, 22))
				}
			}
			issue := fmt.Sprintf("Multiple devices claim the backend address %s: %s.", pf.FwdIP, strings.Join(claims, ", "))
			assessment.Summary += " " + issue
			reasons = append(reasons, issue)
		}
		if pf.TargetUnknown {
			reasons = append(reasons, "WAN translation target or destination filter unresolved")
		}
		if pf.SourceUnknown {
			reasons = append(reasons, "WAN source filter unresolved")
		} else if !pf.TargetUnknown && !pf.IsSourceRestricted() {
			reasons = append(reasons, "open to any source IP on WAN")
		}
		wanSurface = append(wanSurface, assessment)

		// Expected P2P/VPN listeners stay in WANSurface (INFO) without cluttering
		// actionable Findings or waking up watch alerts.
		if assessment.Severity < checks.SeverityMedium {
			continue
		}

		fwdProp := "portfwd:" + pf.FindingID()
		fwdPort := 0
		if expanded := pf.ExpandFwdPorts(1); len(expanded) > 0 {
			fwdPort = expanded[0]
		}
		pf.FwdPort = firstNonEmptyStr(pf.FwdPort, pf.DstPort)
		evidence := fmt.Sprintf("%s rule %q forwards %s WAN:%s to %s:%s (src=%s)", pf.Label(), pf.Name, pf.Proto, pf.DstPort, pf.FwdIP, pf.FwdPort, fallbackAny(pf.Src))
		title := fmt.Sprintf("%s (%s -> %s:%s)", assessment.RuleName, pf.DstPort, pf.FwdIP, pf.FwdPort)
		if pf.TargetUnknown {
			title = fmt.Sprintf("%s (%s)", assessment.RuleName, pf.Name)
			evidence = fmt.Sprintf("WAN reachability through rule %q is unverified. Check the destination filter and translated address.", pf.Name)
		} else if pf.SrcPort != "" {
			evidence += " with remote source port " + pf.SrcPort
		}
		scored = append(scored, checks.Finding{
			CheckID:           "UB-UNIFI-PORTFWD",
			Title:             title,
			Category:          assessment.Class,
			Property:          fwdProp,
			Port:              fwdPort,
			BaseSeverity:      assessment.Severity,
			EffectiveSeverity: assessment.Severity,
			RiskReasons:       reasons,
			Client:            cl,
			Evidence:          evidence,
			Remediation: checks.Remediation{
				Summary:      assessment.Summary,
				UniFiActions: assessment.Actions,
			},
		})
	}

	sort.Slice(wanSurface, func(i, j int) bool {
		if wanSurface[i].Severity != wanSurface[j].Severity {
			return wanSurface[i].Severity > wanSurface[j].Severity
		}
		return wanSurface[i].Forward.Name < wanSurface[j].Forward.Name
	})

	// Audit Zone-Based Firewall policies generically for overly permissive
	// WAN-to-Gateway, WAN-to-LAN, or isolated-to-trusted ALLOW rules.
	scored = append(scored, auditFirewallPolicies(snap, trustedSet, netCfg.IsolationPolicy.ManagementVLANs...)...)

	// Analyze physical switch/gateway/In-Wall AP port allocations and external
	// cable perimeter security (including LLDP parent feeder ports).
	switchPorts, portFindings, portNotes := AnalyzeSwitchPorts(snap, netCfg, trustedSet, isolatedSet)
	scored = append(scored, portFindings...)

	// Audit Wi-Fi SSIDs, Evil-Twin/Rogue APs, UniFi device SSH, UPnP, IDS/IPS,
	// Honeypot, DNS Shield, and recent controller security logs.
	unifiPosture, postureFindings, unifiNotes := AnalyzeUniFiPosture(snap, trustedSet, isolatedSet, netCfg.IsolationPolicy.ManagementVLANs...)
	scored = append(scored, postureFindings...)

	scored = append(scored, isoFindings...)
	extFindings, extNotes := AnalyzeExtendedNetworkChecks(snap, netCfg)
	scored = append(scored, extFindings...)

	// Emit a low-severity finding for each device the controller reports as upgradable. A device
	// without a reported update status counts as unknown rather than current.
	var cleanUniFi, unknownFirmware int
	for _, dev := range snap.Devices {
		if !dev.Upgradable {
			if dev.FirmwareStatusKnown {
				cleanUniFi++
			} else {
				unknownFirmware++
			}
			continue
		}
		scored = append(scored, checks.Finding{
			CheckID:           "UB-UNIFI-FIRMWARE",
			Title:             fmt.Sprintf("UniFi Device Firmware Update Available (%s)", dev.Model),
			Category:          "firmware",
			BaseSeverity:      checks.SeverityLow,
			EffectiveSeverity: checks.SeverityLow,
			Client: unifi.Client{
				MAC:  dev.MAC,
				IP:   dev.IP,
				Name: dev.Name,
				OUI:  "Ubiquiti",
			},
			Evidence: fmt.Sprintf("%s (%s) is running firmware %s with a newer release available", dev.Name, dev.Model, dev.Version),
			Remediation: checks.Remediation{
				Summary:      "Review Ubiquiti release notes and update device firmware to ensure security patches are applied.",
				UniFiActions: []string{"update_unifi_firmware"},
			},
		})
	}

	sort.Slice(scored, func(i, j int) bool {
		if scored[i].EffectiveSeverity != scored[j].EffectiveSeverity {
			return scored[i].EffectiveSeverity > scored[j].EffectiveSeverity
		}
		if scored[i].Client.IP != scored[j].Client.IP {
			return scored[i].Client.IP < scored[j].Client.IP
		}
		if scored[i].CheckID != scored[j].CheckID {
			return scored[i].CheckID < scored[j].CheckID
		}
		return scored[i].Port < scored[j].Port
	})

	affectedClientIPs := make(map[string]struct{})
	affectedClientMACs := make(map[string]struct{})
	for _, f := range scored {
		if f.IsInventoryOnly() {
			continue
		}
		for _, ip := range f.Client.AllIPs() {
			affectedClientIPs[canonicalIsolationIP(ip)] = struct{}{}
		}
		if m := strings.ToLower(strings.TrimSpace(f.Client.MAC)); m != "" && !strings.HasPrefix(m, "fw:") && !strings.HasPrefix(m, "gw:") {
			affectedClientMACs[m] = struct{}{}
		}
	}

	cleanClients := 0
	for _, hp := range profiles {
		if !hp.AssessmentComplete {
			continue
		}
		_, badMAC := affectedClientMACs[strings.ToLower(strings.TrimSpace(hp.Client.MAC))]
		if !badMAC && !slices.ContainsFunc(hp.Client.AllIPs(), func(ip string) bool {
			_, bad := affectedClientIPs[canonicalIsolationIP(ip)]
			return bad
		}) {
			cleanClients++
		}
	}

	postureNotes := AnalyzePosture(snap, scored, netCfg)
	postureNotes = append(postureNotes, portNotes...)
	postureNotes = append(postureNotes, unifiNotes...)
	postureNotes = append(postureNotes, isoNotes...)
	postureNotes = append(postureNotes, extNotes...)

	return Report{
		GeneratedAt:            time.Now().UTC(),
		Site:                   snap.Site,
		ClientCount:            len(snap.Clients),
		CleanClients:           cleanClients,
		UniFiDeviceCount:       len(snap.Devices),
		CleanUniFiDevices:      cleanUniFi,
		UnknownFirmwareDevices: unknownFirmware,
		Findings:               scored,
		WANSurface:             wanSurface,
		PostureNotes:           postureNotes,
		SwitchPorts:            switchPorts,
		UniFiPosture:           unifiPosture,
		Isolation:              isoMatrix,
	}
}

// scoreFinding adjusts a finding's EffectiveSeverity based on whether the
// vulnerable port is WAN-exposed (matching L4 transport, translated destination
// port, and WAN source restrictions).
// Pure inventory observations (asset-identity / service-advertised /
// service-observed at Info severity) are preserved as Info without escalation.
func scoreFinding(f checks.Finding, forwards []unifi.PortForward, oracle *Oracle) checks.Finding {
	f.EffectiveSeverity = f.BaseSeverity
	f.RiskReasons = nil

	if f.IsInventoryOnly() {
		return f
	}

	if f.CheckID == "UB-0010" && f.Port == 53 && len(f.EndpointIPs()) > 0 {
		local := PrivateResolver(f)
		unknown := false
		for _, ip := range f.EndpointIPs() {
			switch oracle.ListenerWAN(f.Client, ip, f.EffectiveTransport(), f.Port) {
			case "allow":
				f.EffectiveSeverity = checks.SeverityCritical
				f.RiskReasons = append(f.RiskReasons, "WAN traffic can reach the recursive DNS listener at "+ip)
				local = false
			case "unknown":
				f.RiskReasons = append(f.RiskReasons, "WAN reachability is unknown for the DNS listener at "+ip)
				local = false
				unknown = true
			}
		}
		if local {
			f.EffectiveSeverity, f.ClaimKind = checks.SeverityInfo, checks.ClaimServiceObserved
		}
		// Return immediately once WAN reachability is settled (either confirmed
		// critical allow or confirmed non-WAN). When ListenerWAN returned
		// "unknown" without already reaching Critical (for instance, due to a
		// port forward with an unresolved source filter), fall through to the
		// port-forward loop below so the standard severity bump and forward
		// evidence are still applied.
		if !unknown || f.EffectiveSeverity == checks.SeverityCritical {
			return f
		}
	}

	transport := f.EffectiveTransport()
	for _, m := range oracle.snap.DynamicMappings {
		if !oracle.mappingExposes(m, f.EndpointIPs(), transport, f.Port) {
			continue
		}
		if (unifi.PortForward{Src: m.Source}).IsSourceRestricted() {
			f.EffectiveSeverity = max(f.EffectiveSeverity, f.BaseSeverity.Bump(1))
			f.RiskReasons = append(f.RiskReasons, fmt.Sprintf("%s maps WAN %s port %d to %s:%d for source %s", m.Protocol, transport, m.ExtPort, m.InternalIP, m.IntPort, m.Source))
		} else {
			f.EffectiveSeverity = checks.SeverityCritical
			f.RiskReasons = append(f.RiskReasons, fmt.Sprintf("%s maps WAN %s port %d to %s:%d for any source", m.Protocol, transport, m.ExtPort, m.InternalIP, m.IntPort))
		}
	}
	// Check WAN exposure across ALL matching forwards (worst severity wins so an
	// earlier source-restricted forward never hides a later open src=any forward).
	for _, pf := range forwards {
		if pf.TargetUnknown {
			if f.Port > 0 && pf.MayTargetEndpoint(f.Port, transport) && matchesIPFamily(pf.IPVersion, selectorFamilyTri(pf.FwdIP)) {
				f.RiskReasons = append(f.RiskReasons, fmt.Sprintf("WAN reachability for this listener is unknown because rule %q has an unresolved destination.", pf.Name))
			}
			continue
		}
		if pf.FwdPort == "" {
			pf.FwdPort = pf.DstPort
		}
		if !pf.ExposesEndpoint(f.Port, transport) {
			continue
		}
		if pf.SourceUnknown {
			// An unresolved filter provides no evidence of stronger protection
			// than a known source restriction.
			f.EffectiveSeverity = max(f.EffectiveSeverity, f.BaseSeverity.Bump(1))
			f.RiskReasons = append(f.RiskReasons, fmt.Sprintf(
				"exposed via %s WAN forward %q with unresolved source filter (WAN:%s -> %s:%s)",
				strings.ToUpper(transport), pf.Name, pf.DstPort, pf.FwdIP, pf.FwdPort,
			))
			continue
		}
		if pf.IsSourceRestricted() {
			f.EffectiveSeverity = max(f.EffectiveSeverity, f.BaseSeverity.Bump(1))
			f.RiskReasons = append(f.RiskReasons, fmt.Sprintf(
				"exposed via source-restricted %s WAN forward %q (WAN:%s -> %s:%s, src=%s)",
				strings.ToUpper(transport), pf.Name, pf.DstPort, pf.FwdIP, pf.FwdPort, pf.Src,
			))
		} else {
			f.EffectiveSeverity = checks.SeverityCritical
			f.RiskReasons = append(f.RiskReasons, fmt.Sprintf(
				"exposed to WAN via %s port forward %q (WAN:%s -> %s:%s, src=any)",
				strings.ToUpper(transport), pf.Name, pf.DstPort, pf.FwdIP, pf.FwdPort,
			))
		}
	}
	return f
}

// PrivateResolver reports whether recursion was observed exclusively on private LAN addresses.
func PrivateResolver(f checks.Finding) bool {
	ips := f.EndpointIPs()
	if f.CheckID != "UB-0010" || f.Port != 53 || len(ips) == 0 {
		return false
	}
	for _, raw := range ips {
		ip, err := netip.ParseAddr(raw)
		if err != nil || !ip.Unmap().IsPrivate() {
			return false
		}
	}
	return true
}

// privateResolverWANFeedMissing reports whether incomplete WAN telemetry leaves a
// private resolver at its base severity without evidence of a matching forward.
func privateResolverWANFeedMissing(snap *unifi.Snapshot, f checks.Finding) bool {
	if snap == nil || snap.Visibility == nil || f.EffectiveSeverity != f.BaseSeverity {
		return false
	}
	v := snap.Visibility
	return (!v.PortForwardsAvailable || !v.NATRulesAvailable || !v.SettingsAvailable || !v.GatewayPoliciesAvailable) && PrivateResolver(f)
}

// CompareSSHHostKeys compares current observations with the last saved scan, if any.
func (s *State) CompareSSHHostKeys(profiles []probe.HostProfile) map[string]string {
	if s == nil {
		return probe.CompareSSHHostKeys(profiles, nil)
	}
	return probe.CompareSSHHostKeys(profiles, s.SSHHostKeys)
}

// BuildState extracts a compact baseline from a snapshot and report. Each
// finding key retains the highest severity among its current observations.
func BuildState(snap *unifi.Snapshot, report Report, netCfg config.NetworkConfig) *State {
	return BuildStateWithPrev(nil, snap, report, netCfg, nil)
}

// BuildStateWithPrev constructs the next persisted baseline while carrying
// forward known TrustedClients and findings belonging to hosts that are
// temporarily offline or not yet rescanned, preventing false "[NEW TRUSTED
// DEVICE]" and "[NEW ...]" alert storms across brief reconnects or restarts.
//
// Endpoint findings expire after offlineFindingTTL. A conclusive scan can resolve
// an endpoint only if it is newer than the latest report of the finding at that address.
// A scan elsewhere on the same online host can resolve it once the address departs
// and any flap window ends.
func BuildStateWithPrev(prev *State, snap *unifi.Snapshot, report Report, netCfg config.NetworkConfig, coverage *ProbeCoverage) *State {
	trustedSet, _ := resolveVLANTiers(snap, netCfg)
	now := time.Now().UTC()
	probedHostKeys := coverage.HostKeys()

	st := &State{
		ScoringVersion:  CurrentScoringVersion,
		SSHHostKeys:     report.SSHHostKeys,
		UpdatedAt:       now,
		Findings:        make(map[string]checks.Severity, len(report.Findings)),
		FindingLastSeen: make(map[string]time.Time, len(report.Findings)),
		TrustedClients:  make(map[string]string),
		PortForwards:    make(map[string]string),
	}
	activeHosts := activeClientHostSet(snap)

	// Carry forward previously known trusted clients so a household phone or
	// rebooting NAS is never re-alerted as a brand-new trusted device.
	if prev != nil {
		if snap != nil && snap.Visibility != nil {
			v := snap.Visibility
			st.PendingForwardUpgrade = (prev.NeedsScoringRebaseline() || prev.PendingForwardUpgrade) && !v.PortForwardsAvailable
			st.PendingNATUpgrade = (prev.NeedsScoringRebaseline() || prev.PendingNATUpgrade) && !v.NATInventoryComplete()
		}
		st.RiskOverrideBaselines = maps.Clone(prev.RiskOverrideBaselines)
		for id, baseline := range st.RiskOverrideBaselines {
			st.RiskOverrideBaselines[id] = baseline.Clone()
		}
		st.Actions = maps.Clone(prev.Actions)
		st.ActionSources = maps.Clone(prev.ActionSources)
		st.ActionLastSeen = maps.Clone(prev.ActionLastSeen)
		st.ActionPeakAt = maps.Clone(prev.ActionPeakAt)
		st.CarriedActions = maps.Clone(prev.CarriedActions)
		st.ActionAssets = maps.Clone(prev.ActionAssets)
		for id, assets := range prev.ActionAssets {
			st.ActionAssets[id] = maps.Clone(assets)
		}
		st.UpgradeCarriedHosts = maps.Clone(prev.UpgradeCarriedHosts)
		for host, seen := range st.UpgradeCarriedHosts {
			_, online := activeHosts[host]
			_, probed := probedHostKeys[host]
			if now.Sub(seen) > offlineFindingTTL || (online && probed) {
				delete(st.UpgradeCarriedHosts, host)
			}
		}
		if st.SSHHostKeys == nil {
			st.SSHHostKeys = prev.SSHHostKeys
		}
		for mac, name := range prev.TrustedClients {
			st.TrustedClients[mac] = name
		}
	}

	// Keep owners only for published proxy and backend addresses and active or carried WAN
	// service targets so stale DHCP leases do not accumulate in state
	onlineOwners := onlineIPOwners(snap)
	st.KnownClientIPs = wanBackendOwners(snap, knownClientIPs(prev, onlineOwners), onlineOwners, st.Actions)

	migratedLegacyKeys := make(map[string]struct{})
	heldResolvers := make(map[string]struct{})
	for _, f := range report.Findings {
		k := StateFindingKey(f)
		if privateResolverWANFeedMissing(snap, f) {
			holdFindingKeys(heldResolvers, k)
			continue
		}
		seen, ips := coverage.findingObservation(f, now, report.InconclusiveKeys)
		if seen.IsZero() {
			continue
		}
		for _, legacyKey := range legacyBaseFindingKeys(k) {
			migratedLegacyKeys[legacyKey] = struct{}{}
		}
		if prev != nil && f.ConfirmedAt.IsZero() && !f.RecheckInconclusive && classicForwardFeedMissing(snap, k) {
			seen = observationLastSeen(prev.FindingLastSeen[k], prev.UpdatedAt, now)
		}
		if seen.After(st.FindingLastSeen[k]) {
			st.FindingLastSeen[k] = seen
		}
		sev := f.EffectiveSeverity
		for ip, ep := range ips {
			st.recordFindingEndpoint(k, ip, ep)
		}
		if len(ips) > 0 {
			sev = checks.SeverityInfo // score the surviving endpoints after carry-forward
		}
		st.Findings[k] = max(st.Findings[k], sev)
	}

	// Keep a recent client key while its host is absent or unprobed or its check is
	// inconclusive, so a transient gap does not resolve the finding and alert again
	if prev != nil && snap != nil {
		confirmed := report.findingConfirmations()
		for k, sev := range prev.Findings {
			if _, migrated := migratedLegacyKeys[k]; migrated {
				continue
			}
			_, observed := st.Findings[k]
			if _, held := heldResolvers[k]; held {
				// Keep the last measured exposure and its observation dates through the outage
				st.Findings[k] = max(st.Findings[k], sev)
				if seen := observationLastSeen(prev.FindingLastSeen[k], prev.UpdatedAt, now); seen.After(st.FindingLastSeen[k]) {
					st.FindingLastSeen[k] = seen
				}
				for ip, ep := range prev.FindingEndpoints[k] {
					st.recordFindingEndpoint(k, ip, ep)
				}
				if !observed && prev.CarriedFindings[k] {
					if st.CarriedFindings == nil {
						st.CarriedFindings = make(map[string]bool)
					}
					st.CarriedFindings[k] = true
				}
				continue
			}
			if classicForwardFeedMissing(snap, k) {
				if !observed {
					st.Findings[k] = sev
					st.FindingLastSeen[k] = observationLastSeen(prev.FindingLastSeen[k], prev.UpdatedAt, now)
				}
				continue
			}
			hostLow, lastSeen := report.retainedFinding(prev, k, activeHosts, coverage, confirmed[k], now, st)
			if observed || lastSeen.IsZero() {
				continue
			}
			if len(prev.FindingEndpoints[k]) > 0 {
				sev = checks.SeverityInfo
			}
			_, isActive := activeHosts[hostLow]
			if isActive {
				if st.CarriedFindings == nil {
					st.CarriedFindings = make(map[string]bool)
				}
				st.CarriedFindings[k] = true
			}
			// Baselines saved under scoring version < 2 applied a one-tier
			// severity discount to isolated-VLAN findings; bump carried-forward
			// severities by one tier so they match un-discounted scoring.
			if prev.ScoringVersion < 2 {
				sev = sev.Bump(1)
			}
			if prev.NeedsScoringRebaseline() {
				st.recordUpgradeHost(hostLow, lastSeen)
			}
			st.Findings[k] = sev
			st.FindingLastSeen[k] = lastSeen
		}
		if prev.NeedsScoringRebaseline() {
			// A legacy client may have only a CVE or trusted-client entry.
			// Its first probe also establishes a fresh action baseline.
			infraHosts := activeInfraHostSet(snap)
			for k := range prev.ExactCVEs {
				host, _, _ := strings.Cut(k, "|")
				host = observationHostKey(host)
				_, active := activeHosts[host]
				_, probed := probedHostKeys[host]
				_, infra := infraHosts[host]
				seen := observationLastSeen(prev.ExactCVELastSeen[k], prev.UpdatedAt, now)
				if !infra && (!active || !probed) && now.Sub(seen) <= offlineFindingTTL {
					st.recordUpgradeHost(host, seen)
				}
			}
			if !prev.UpdatedAt.IsZero() && now.Sub(prev.UpdatedAt) <= offlineFindingTTL {
				for mac := range prev.TrustedClients {
					host := config.CanonicalMAC(mac)
					if _, active := activeHosts[host]; !active {
						st.recordUpgradeHost(host, prev.UpdatedAt)
					}
				}
			}
		}
	}
	for k, endpoints := range st.FindingEndpoints {
		for _, ep := range endpoints {
			st.Findings[k] = max(st.Findings[k], ep.Severity)
		}
	}

	if snap != nil {
		for _, cl := range snap.Clients {
			if cl.MAC != "" && matchesVLAN(cl, trustedSet) {
				st.TrustedClients[cl.MAC] = cl.DisplayName()
			}
		}
		if prev != nil && snap.Visibility != nil && !snap.Visibility.PortForwardsAvailable {
			for key, label := range prev.PortForwards {
				if !slices.Contains(strings.Split(key, "|"), "kind=dnat") {
					st.PortForwards[key] = label
				}
			}
		}
		for _, pf := range snap.AllWANForwards() {
			if pf.Enabled {
				st.PortForwards[PortForwardKey(pf)] = fmt.Sprintf("%s (%s:%s -> %s:%s)", pf.Name, pf.Proto, pf.DstPort, pf.FwdIP, pf.FwdPort)
			}
		}
	}
	if prev != nil && prev.ExactCVEs != nil {
		st.ExactCVEs = make(map[string]string, len(prev.ExactCVEs))
		for k, v := range prev.ExactCVEs {
			st.ExactCVEs[k] = v
		}
	}
	if prev != nil && prev.ExactCVELastSeen != nil {
		st.ExactCVELastSeen = make(map[string]time.Time, len(prev.ExactCVELastSeen))
		for k, v := range prev.ExactCVELastSeen {
			st.ExactCVELastSeen[k] = v
		}
	}
	return st
}

// findingEndpoint keeps the severity attributable to one dated observation.
type findingEndpoint struct {
	// Seen dates the observation rather than its publication.
	Seen time.Time `json:"seen"`
	// Severity is the effective severity at this address.
	Severity checks.Severity `json:"severity"`
	// RecheckedElsewhere dates the latest conclusive scan at another address since
	// the last report of the finding at this endpoint.
	RecheckedElsewhere time.Time `json:"-"`
}

// recordFindingEndpoint keeps the newest observation of an address supporting a finding.
func (st *State) recordFindingEndpoint(key, ip string, ep findingEndpoint) {
	if st.FindingEndpoints == nil {
		st.FindingEndpoints = make(map[string]map[string]findingEndpoint)
	}
	if st.FindingEndpoints[key] == nil {
		st.FindingEndpoints[key] = make(map[string]findingEndpoint)
	}
	prev := st.FindingEndpoints[key][ip]
	if ep.Seen.Equal(prev.Seen) {
		ep.Severity = max(ep.Severity, prev.Severity)
	}
	if !ep.Seen.Before(prev.Seen) {
		st.FindingEndpoints[key][ip] = ep
	}
	if ep.Seen.After(st.FindingLastSeen[key]) {
		st.FindingLastSeen[key] = ep.Seen
	}
}

// recordUpgradeHost dates the marker from the client's most recent legacy observation.
func (st *State) recordUpgradeHost(host string, seen time.Time) {
	if host == "" || !seen.After(st.UpgradeCarriedHosts[host]) {
		return
	}
	if st.UpgradeCarriedHosts == nil {
		st.UpgradeCarriedHosts = make(map[string]time.Time)
	}
	st.UpgradeCarriedHosts[host] = seen
}

// activeClientHostSet indexes the currently online clients by their finding and action keys.
func activeClientHostSet(snap *unifi.Snapshot) map[string]struct{} {
	if snap == nil {
		return nil
	}
	activeHosts := make(map[string]struct{}, len(snap.Clients)*2)
	for _, cl := range snap.Clients {
		AddClientHostKeys(activeHosts, cl)
	}
	return activeHosts
}

// ProbeCoverage distinguishes a scanned host from the specific addresses tested on it.
type ProbeCoverage struct {
	// hosts indexes identifiers used by host-scoped observations.
	hosts map[string]struct{}
	// scans dates the latest completed probe of each host and address.
	scans map[string]map[string]time.Time
	// addresses indexes the host's current inventory addresses before sibling projection.
	addresses map[string][]string
	// recent dates the end of the flap window for each recently held address.
	recent map[[2]string]time.Time
	// HoldDepartedUntil protects departed addresses while serve rebuilds its address history.
	HoldDepartedUntil time.Time
}

// InconclusiveEndpoints lists the probe addresses where each check lacked a verdict.
type InconclusiveEndpoints map[string][]string

// Add records one inconclusive check at its probe address.
func (m InconclusiveEndpoints) Add(key, ip string) {
	ip = canonicalIsolationIP(ip)
	if !slices.Contains(m[key], ip) {
		m[key] = append(m[key], ip)
	}
}

// profileHostKey matches Finding.Key's host when available. The fallback only
// correlates a profile with its findings and does not change the persisted key.
func profileHostKey(cl unifi.Client) string {
	return observationHostKey(cmp.Or(cl.MAC, cl.IP, cl.ID, cl.PrimaryIP()))
}

// ProbedHosts indexes inventory addresses separately from completed scans.
func ProbedHosts(clients []unifi.Client, profiles []probe.HostProfile) *ProbeCoverage {
	p := &ProbeCoverage{hosts: make(map[string]struct{}), scans: make(map[string]map[string]time.Time), addresses: make(map[string][]string)}
	for _, cl := range clients {
		host := profileHostKey(cl)
		ips := cl.AllIPs()
		for i, ip := range ips {
			ips[i] = canonicalIsolationIP(ip)
		}
		p.addresses[host] = append(p.addresses[host], ips...)
	}
	for _, hp := range profiles {
		ip, err := netip.ParseAddr(hp.ProbeIP)
		if err != nil || hp.ScannedAt.IsZero() || !hp.SweepComplete {
			continue
		}
		p.ObserveEndpoint(hp.Client, ip, hp.ScannedAt)
		cl := hp.Client
		cl.IP, cl.IPv6 = hp.ProbeIP, nil
		AddClientHostKeys(p.hosts, cl)
	}
	return p
}

// ObserveEndpoint dates the latest scan of an address without marking the whole host as tested.
func (p *ProbeCoverage) ObserveEndpoint(cl unifi.Client, ip netip.Addr, seen time.Time) {
	host, addr := profileHostKey(cl), ip.Unmap().String()
	if seen.After(p.scans[host][addr]) {
		if p.scans[host] == nil {
			p.scans[host] = make(map[string]time.Time)
		}
		p.scans[host][addr] = seen
	}
}

// HoldAddressUntil keeps scans of a different address from resolving this endpoint
// while it is still in the host's address history.
func (p *ProbeCoverage) HoldAddressUntil(cl unifi.Client, ip string, until time.Time) {
	if p.recent == nil {
		p.recent = make(map[[2]string]time.Time)
	}
	p.recent[[2]string{profileHostKey(cl), canonicalIsolationIP(ip)}] = until
}

// HostKeys returns the identities covered by a scan, or nil if coverage is unavailable.
func (p *ProbeCoverage) HostKeys() map[string]struct{} {
	if p == nil {
		return nil
	}
	return p.hosts
}

// findingObservation returns the unexpired endpoint evidence behind an actionable finding.
// The current report dates findings without a source profile.
func (p *ProbeCoverage) findingObservation(f checks.Finding, now time.Time, inconclusive InconclusiveEndpoints) (time.Time, map[string]findingEndpoint) {
	if f.IsInventoryOnly() {
		return time.Time{}, nil
	}
	seen := f.ConfirmedAt.UTC()
	if seen.IsZero() && !f.RecheckInconclusive {
		return now, nil
	}
	if FindingExpired(seen, now) {
		return time.Time{}, nil
	}
	if len(f.ObservedIPs) == 0 {
		return seen, nil
	}
	host := profileHostKey(f.Client)
	key := StateFindingKey(f)
	unresolved := inconclusive[key]
	var latest time.Time
	ips := make(map[string]findingEndpoint)
	for _, raw := range f.ObservedIPs {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		addr := ip.Unmap().String()
		at := cmp.Or(f.EndpointTimes[raw], seen).UTC()
		ep := findingEndpoint{Seen: at, Severity: f.EffectiveSeverity}
		if p.carryEndpoint(host, addr, &ep, seen, now, unresolved) {
			ips[addr] = ep
			if at.After(latest) {
				latest = at
			}
		}
	}
	return latest, ips
}

// carryEndpoint tests whether an observation still applies. It sets ep.RecheckedElsewhere
// on a newer conclusive scan of another address. The since cutoff excludes the scan
// that reports passive evidence, which can predate the scan itself.
func (p *ProbeCoverage) carryEndpoint(host, ip string, ep *findingEndpoint, since, now time.Time, inconclusive []string) bool {
	if FindingExpired(ep.Seen, now) {
		return false
	}
	if !ep.RecheckedElsewhere.After(since) {
		ep.RecheckedElsewhere = time.Time{}
	}
	if p == nil {
		return true
	}
	addresses, online := p.addresses[host]
	if !online {
		return true
	}
	held := slices.Contains(addresses, ip) || !now.After(p.recent[[2]string{host, ip}]) || !now.After(p.HoldDepartedUntil)
	for scannedIP, scannedAt := range p.scans[host] {
		if !scannedAt.After(ep.Seen) || !scannedAt.After(since) || slices.Contains(inconclusive, scannedIP) {
			continue
		}
		if scannedIP == ip {
			return false
		}
		if scannedAt.After(ep.RecheckedElsewhere) {
			ep.RecheckedElsewhere = scannedAt
		}
	}
	return held || ep.RecheckedElsewhere.IsZero()
}

// AddClientHostKeys indexes the host identifiers used in finding and action IDs.
func AddClientHostKeys(keys map[string]struct{}, cl unifi.Client) {
	if mac := strings.ToLower(strings.TrimSpace(cl.MAC)); mac != "" {
		keys[mac] = struct{}{}
		if cm := config.CanonicalMAC(mac); cm != "" {
			keys[cm] = struct{}{}
		}
	}
	if id := strings.ToLower(strings.TrimSpace(cl.ID)); id != "" {
		keys[id] = struct{}{}
	}
	for _, ip := range cl.AllIPs() {
		keys[strings.ToLower(ip)] = struct{}{}
		keys[canonicalIsolationIP(ip)] = struct{}{}
	}
}

// observationHostKey normalizes a finding or action host. An IP can also have
// twelve hex digits, so recognize addresses before parsing a possible MAC.
func observationHostKey(host string) string {
	host = strings.TrimSpace(host)
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String()
	}
	return config.CanonicalMAC(host)
}

// activeInfraHostSet indexes controller-managed devices whose posture is observed
// independently of the client probe schedule.
func activeInfraHostSet(snap *unifi.Snapshot) map[string]struct{} {
	hosts := make(map[string]struct{})
	if snap != nil {
		for _, d := range snap.Devices {
			for _, key := range []string{d.MAC, config.CanonicalMAC(d.MAC), d.ID, d.IP, canonicalIsolationIP(d.IP)} {
				if key = strings.ToLower(strings.TrimSpace(key)); key != "" {
					hosts[key] = struct{}{}
				}
			}
		}
	}
	return hosts
}

// onlineIPOwners leaves an empty owner for ambiguous or unidentified addresses
// so a reassigned address cannot inherit an unrelated client's action history.
func onlineIPOwners(snap *unifi.Snapshot) map[string]string {
	owners := make(map[string]string)
	if snap != nil {
		for _, cl := range snap.Clients {
			mac, _ := config.ParseCanonicalMAC(cl.MAC)
			for _, ip := range cl.AllIPs() {
				ip = canonicalIsolationIP(ip)
				if owner, ok := owners[ip]; ok && owner != mac {
					owners[ip] = ""
				} else {
					owners[ip] = mac
				}
			}
		}
	}
	return owners
}

// knownClientIPs gives a current claim precedence over the last known owner,
// including when multiple clients now claim a previously unambiguous address.
func knownClientIPs(prev *State, online map[string]string) map[string]string {
	known := maps.Clone(online)
	if prev != nil {
		for ip, mac := range prev.KnownClientIPs {
			ip = canonicalIsolationIP(ip)
			if _, claimed := online[ip]; !claimed {
				known[ip] = mac
			}
		}
	}
	return known
}

// StateFindingKey returns the persisted state key for f. For WAN port forwards,
// the key is anchored to the stable port-forward identifier rather than the
// target client's MAC/IP so an offline host never flips the key and re-alerts.
// Other findings use Finding.Key, which lacks a host component without a MAC or IPv4.
func StateFindingKey(f checks.Finding) string {
	if f.CheckID == "UB-UNIFI-PORTFWD" && strings.HasPrefix(f.Property, "portfwd:") {
		return fmt.Sprintf("%s|%s|%d", f.CheckID, f.Property, f.Port)
	}
	return f.Key()
}

// forwardFindingTable identifies the forwarding table for a persisted finding key.
func forwardFindingTable(key string) string {
	id, ok := strings.CutPrefix(key, "UB-UNIFI-PORTFWD|portfwd:")
	if !ok {
		return ""
	}
	if strings.HasPrefix(id, "dnat:") {
		return "dnat"
	}
	return "classic"
}

// classicForwardFeedMissing reports whether a finding's classic forwarding table is unavailable.
func classicForwardFeedMissing(snap *unifi.Snapshot, key string) bool {
	return snap != nil && snap.Visibility != nil && !snap.Visibility.PortForwardsAvailable && forwardFindingTable(key) == "classic"
}

// upgradingForwardFinding recognizes findings whose table still needs a scoring baseline.
func (s *State) upgradingForwardFinding(key string) bool {
	switch forwardFindingTable(key) {
	case "dnat":
		return s.PendingNATUpgrade
	case "classic":
		return s.PendingForwardUpgrade
	}
	return false
}

// isClientScopedFinding reports whether a state finding key belongs to an
// individual LAN client host (as opposed to site-wide, gateway, switch, VLAN,
// WLAN, or firewall-policy posture) and should be carried forward across brief
// host offline windows.
func isClientScopedFinding(checkID, hostID string) bool {
	if hostID == "" {
		return false
	}
	hostLow := strings.ToLower(strings.TrimSpace(hostID))
	for _, pfx := range []string{"fw:", "gw:", "iso:", "vlan:", "wlan:", "portfwd:"} {
		if strings.HasPrefix(hostLow, pfx) {
			return false
		}
	}
	if !strings.HasPrefix(checkID, "UB-UNIFI-") {
		return true
	}
	switch checkID {
	case "UB-UNIFI-ISO-BMC-PATH",
		"UB-UNIFI-ISO-BMC-IPV6",
		"UB-UNIFI-BMC-SHARED-VLAN",
		"UB-UNIFI-ISO-PRINTER-ADMIN",
		"UB-UNIFI-WIFI-ROGUE-WIRED-AP":
		return true
	default:
		return false
	}
}

// observationLastSeen uses the baseline timestamp when older state lacks a
// per-item observation time. A fresh seed starts its retention window today.
func observationLastSeen(seen, updatedAt, now time.Time) time.Time {
	if !seen.IsZero() {
		return seen
	}
	if !updatedAt.IsZero() {
		return updatedAt
	}
	return now
}

// WithPendingResolutions keeps the acknowledged baseline for notification retries.
// An inconclusive recheck cannot revive a finding resolved by the undelivered diff.
func (s *State) WithPendingResolutions(keys []string) *State {
	if s == nil || len(keys) == 0 && len(s.pendingResolutions) == 0 {
		return s
	}
	pending := *s
	pending.pendingResolutions = make(map[string]bool, len(keys))
	for _, key := range keys {
		pending.pendingResolutions[key] = true
	}
	return &pending
}

// FindingRecheck records a verdict that a scan reached at one endpoint before
// its publication.
type FindingRecheck struct {
	// Key identifies the finding.
	Key string
	// IP is the probed endpoint.
	IP string
	// At dates the verdict.
	At time.Time
	// Seen dates the observation behind a positive verdict and is zero for a
	// negative one.
	Seen time.Time
}

// WithRechecks applies unpublished verdicts to known findings without acknowledging
// new findings or severity changes. A poll can evict the scan before its ranking
// commits.
func (s *State) WithRechecks(rechecks []FindingRecheck) *State {
	if s == nil || len(rechecks) == 0 {
		return s
	}
	next := *s
	next.pendingResolutions = maps.Clone(s.pendingResolutions)
	next.FindingEndpoints = maps.Clone(s.FindingEndpoints)
	for _, r := range rechecks {
		if _, known := s.Findings[r.Key]; !known || !isClientScopedFinding(splitFindingKey(r.Key)) {
			continue
		}
		ip := canonicalIsolationIP(r.IP)
		endpoints := s.FindingEndpoints[r.Key]
		ep, known := endpoints[ip]
		if updated, ok := next.FindingEndpoints[r.Key][ip]; ok {
			ep = updated
		}
		seen := cmp.Or(ep.Seen, s.FindingLastSeen[r.Key], s.UpdatedAt)
		if ip == "" || len(endpoints) != 0 && !known || r.At.Before(seen) || r.Seen.IsZero() && r.At.Equal(seen) {
			continue
		}
		if known {
			remaining := maps.Clone(next.FindingEndpoints[r.Key])
			if r.Seen.IsZero() {
				delete(remaining, ip)
			} else {
				if r.Seen.After(ep.Seen) {
					ep.Seen = r.Seen
				}
				if !ep.RecheckedElsewhere.After(r.At) {
					ep.RecheckedElsewhere = time.Time{}
				}
				remaining[ip] = ep
			}
			next.FindingEndpoints[r.Key] = remaining
			if len(remaining) != 0 {
				delete(next.pendingResolutions, r.Key)
				continue
			}
		}
		if r.Seen.IsZero() {
			if next.pendingResolutions == nil {
				next.pendingResolutions = make(map[string]bool)
			}
			next.pendingResolutions[r.Key] = true
		} else {
			delete(next.pendingResolutions, r.Key)
		}
	}
	return &next
}

// RecentFindingKeys selects recent client findings at this probe address, except
// those resolved by an undelivered diff.
func (s *State) RecentFindingKeys(candidates []string, ip string, now time.Time) map[string]bool {
	var recent map[string]bool
	if s != nil {
		for _, key := range candidates {
			if !isClientScopedFinding(splitFindingKey(key)) || s.pendingResolutions[key] {
				continue
			}
			seen := observationLastSeen(s.FindingLastSeen[key], s.UpdatedAt, now)
			if endpoints := s.FindingEndpoints[key]; len(endpoints) > 0 {
				seen = endpoints[canonicalIsolationIP(ip)].Seen
			}
			if _, ok := s.Findings[key]; ok && !FindingExpired(seen, now) {
				if recent == nil {
					recent = make(map[string]bool)
				}
				recent[key] = true
			}
		}
	}
	return recent
}

// CheckPortHints returns recent TCP check ports by client identity. An old port can
// be checked for closure without its former advertisement or application probe.
func (s *State) CheckPortHints(list []*checks.Check, now time.Time) map[string][]int {
	if s == nil {
		return nil
	}
	tcp := make(map[string]*checks.Check)
	for _, chk := range list {
		if !chk.Preconditions.DiscoveryOnly && chk.Probe.Type != "observe" && chk.DefaultTransport() == "tcp" {
			tcp[chk.ID] = chk
		}
	}
	hints := make(map[string][]int)
	for key := range s.Findings {
		id, rest, _ := strings.Cut(key, "|")
		host, rest, ok := strings.Cut(rest, "|")
		chk := tcp[id]
		if !ok || chk == nil || !isClientScopedFinding(id, host) || s.pendingResolutions[key] || FindingExpired(observationLastSeen(s.FindingLastSeen[key], s.UpdatedAt, now), now) {
			continue
		}
		port, property, _ := strings.Cut(rest, "|")
		n, err := strconv.Atoi(port)
		if err == nil && n > 0 && n <= 65535 && property == chk.Property {
			hints[host] = append(hints[host], n)
		}
	}
	for host, ports := range hints {
		slices.Sort(ports)
		hints[host] = slices.Compact(ports)
	}
	return hints
}

// findingConfirmations indexes the latest scan reporting an actionable finding at each address.
func (r Report) findingConfirmations() map[string]map[string]time.Time {
	confirmed := make(map[string]map[string]time.Time, len(r.Findings))
	for _, f := range r.Findings {
		if f.IsInventoryOnly() {
			continue
		}
		key := StateFindingKey(f)
		for _, raw := range f.ObservedIPs {
			ip, err := netip.ParseAddr(raw)
			if err != nil {
				continue
			}
			addr := ip.Unmap().String()
			if f.ConfirmedAt.After(confirmed[key][addr]) {
				if confirmed[key] == nil {
					confirmed[key] = make(map[string]time.Time)
				}
				confirmed[key][addr] = f.ConfirmedAt
			}
		}
	}
	return confirmed
}

// retainedFinding returns the host and latest observation carried from prev, or a zero
// time when none survives. When next is supplied, it carries only missing endpoints.
func (r Report) retainedFinding(prev *State, oldKey string, activeHosts map[string]struct{}, coverage *ProbeCoverage, since map[string]time.Time, now time.Time, next *State) (string, time.Time) {
	checkID, hostID := splitFindingKey(oldKey)
	if !isClientScopedFinding(checkID, hostID) || prev.pendingResolutions[oldKey] {
		return "", time.Time{}
	}
	host := observationHostKey(hostID)
	if endpoints := prev.FindingEndpoints[oldKey]; len(endpoints) > 0 {
		var latest time.Time
		for ip, ep := range endpoints {
			// A current score supersedes the baseline even when both use the same scan
			if next != nil {
				if _, observed := next.FindingEndpoints[oldKey][ip]; observed {
					continue
				}
			}
			if coverage.carryEndpoint(host, ip, &ep, since[ip], now, r.InconclusiveKeys[oldKey]) {
				if next != nil {
					next.recordFindingEndpoint(oldKey, ip, ep)
				}
				if ep.Seen.After(latest) {
					latest = ep.Seen
				}
			}
		}
		return host, latest
	}
	seen := observationLastSeen(prev.FindingLastSeen[oldKey], prev.UpdatedAt, now)
	if len(r.InconclusiveKeys[oldKey]) != 0 && !FindingExpired(seen, now) {
		return host, seen
	}
	if carryHostObservation(host, seen, now, activeHosts, coverage.HostKeys(), next == nil && prev.CarriedFindings[oldKey]) {
		return host, seen
	}
	return "", time.Time{}
}

// carryHostObservation keeps recent evidence until the host returns and is probed.
func carryHostObservation(host string, lastSeen, now time.Time, activeHosts, probedHostKeys map[string]struct{}, previouslyCarried bool) bool {
	if FindingExpired(lastSeen, now) {
		return false
	}
	if _, isActive := activeHosts[host]; !isActive {
		return true
	}
	if probedHostKeys != nil {
		_, wasProbed := probedHostKeys[host]
		return !wasProbed
	}
	return previouslyCarried
}

// legacyBaseFindingKeys returns legacy finding key formats from older state
// files (the 3-part "<CheckID>|<host>|<port>" key and, for non-TCP transports,
// the 4-part "<CheckID>|<host>|<port>|<transport>" key without property).
func legacyBaseFindingKeys(key string) []string {
	parts := strings.Split(key, "|")
	if len(parts) <= 3 {
		return nil
	}
	base3 := parts[0] + "|" + parts[1] + "|" + parts[2]
	if len(parts) == 5 && parts[4] != "" && parts[4] != "tcp" {
		return []string{base3 + "|" + parts[4], base3}
	}
	return []string{base3}
}

// holdFindingKeys keeps the current and legacy forms of a finding available
// for comparison when incomplete telemetry prevents rescoring it.
func holdFindingKeys(held map[string]struct{}, key string) {
	held[key] = struct{}{}
	for _, legacy := range legacyBaseFindingKeys(key) {
		held[legacy] = struct{}{}
	}
}

// splitFindingKey extracts the CheckID and host identifier from a Finding.Key()
// formatted as "<CheckID>|<host>|<port>[|<property>]".
func splitFindingKey(key string) (checkID, host string) {
	parts := strings.Split(key, "|")
	if len(parts) < 2 {
		return key, ""
	}
	return parts[0], parts[1]
}

// ComputeDiff compares a previous baseline against the current scan and returns
// only newly introduced, escalated, or newly appearing high-trust items. When
// prev is nil (first run), all active findings are treated as new while device
// and port-forward baselines are initialized quietly.
func ComputeDiff(prev *State, snap *unifi.Snapshot, report Report, netCfg config.NetworkConfig) Diff {
	return ComputeDiffWithProbed(prev, snap, report, netCfg, nil)
}

// ComputeDiffWithProbed compares a previous baseline against the current scan
// while retaining recent findings on unprobed hosts or endpoints.
func ComputeDiffWithProbed(prev *State, snap *unifi.Snapshot, report Report, netCfg config.NetworkConfig, coverage *ProbeCoverage) Diff {
	if prev.NeedsScoringRebaseline() {
		return Diff{}
	}
	var diff Diff
	trustedSet, _ := resolveVLANTiers(snap, netCfg)
	now := time.Now().UTC()

	if prev == nil {
		for _, f := range report.Findings {
			if privateResolverWANFeedMissing(snap, f) {
				continue
			}
			if seen, _ := coverage.findingObservation(f, now, report.InconclusiveKeys); !seen.IsZero() {
				diff.NewFindings = append(diff.NewFindings, f)
			}
		}
		return diff
	}

	activeHosts := activeClientHostSet(snap)

	currentKeys := make(map[string]struct{}, len(report.Findings))
	matchedPrevKeys := make(map[string]struct{}, len(report.Findings))
	for _, f := range report.Findings {
		key := StateFindingKey(f)
		if privateResolverWANFeedMissing(snap, f) {
			holdFindingKeys(currentKeys, key)
			continue
		}
		if seen, _ := coverage.findingObservation(f, now, report.InconclusiveKeys); seen.IsZero() {
			continue
		}
		currentKeys[key] = struct{}{}
		if prev.upgradingForwardFinding(key) {
			continue
		}
		oldSev, existed := prev.Findings[key]
		if existed {
			matchedPrevKeys[key] = struct{}{}
		} else {
			for _, legacyKey := range legacyBaseFindingKeys(key) {
				if legacySev, legacyExisted := prev.Findings[legacyKey]; legacyExisted {
					oldSev = legacySev
					existed = true
					matchedPrevKeys[legacyKey] = struct{}{}
					break
				}
			}
		}
		if !existed {
			diff.NewFindings = append(diff.NewFindings, f)
		} else if f.EffectiveSeverity > oldSev {
			diff.EscalatedFindings = append(diff.EscalatedFindings, f)
		}
	}

	confirmed := report.findingConfirmations()
	for oldKey := range prev.Findings {
		if _, stillActive := currentKeys[oldKey]; stillActive {
			continue
		}
		if _, migrated := matchedPrevKeys[oldKey]; migrated {
			continue
		}
		if classicForwardFeedMissing(snap, oldKey) || prev.upgradingForwardFinding(oldKey) {
			continue
		}
		if snap != nil {
			if _, seen := report.retainedFinding(prev, oldKey, activeHosts, coverage, confirmed[oldKey], now, nil); !seen.IsZero() {
				continue
			}
		}
		diff.ResolvedKeys = append(diff.ResolvedKeys, oldKey)
	}
	sort.Strings(diff.ResolvedKeys)

	for _, cl := range snap.Clients {
		if cl.MAC == "" || !matchesVLAN(cl, trustedSet) {
			continue
		}
		if _, known := prev.TrustedClients[cl.MAC]; !known {
			diff.NewTrustedClients = append(diff.NewTrustedClients, cl)
		}
	}

	for _, pf := range snap.AllWANForwards() {
		if !pf.Enabled || pf.Kind == "dnat" && prev.PendingNATUpgrade || pf.Kind != "dnat" && prev.PendingForwardUpgrade {
			continue
		}
		if _, known := prev.PortForwards[PortForwardKey(pf)]; !known {
			diff.NewPortForwards = append(diff.NewPortForwards, pf)
		}
	}

	return diff
}

// ComputeActionDiff compares the current scan's ranked remediation actions
// against prev and produces both the alert diff and the updated action maps to
// persist in State.
//
// Inputs:
//   - prev: previous persisted State. A nil prev treats current actions as new
//     and emits them in newActions; an existing State needing a scoring
//     rebaseline or with a nil Actions map seeds the action maps silently
//     without emitting new or escalated alerts.
//   - snap: current UniFi snapshot used to resolve online hosts, infrastructure
//     devices, port forwards, and IP-to-MAC ownership.
//   - current: action alerts built for the current scan.
//   - probedHostKeys: hosts actively probed in this cycle (nil means probe
//     coverage is unavailable, so the previous carry-forward flag decides
//     retention for an online host).
//   - held: action IDs whose source evidence or measured benefit is unavailable.
//   - cveMatched: whether exact-version CVE matching ran in this cycle (when
//     false, patch actions are carried forward rather than resolved).
//
// Return values:
//   - newActions, escalatedActions: sorted alerts for newly introduced actions
//     and existing actions whose priority increased.
//   - resolvedIDs: sorted action IDs no longer active or eligible for carry-forward.
//   - nextActions, nextLastSeen, nextPeakAt: retained action priorities and UTC
//     timestamps (priority peaks are preserved for offlineFindingTTL even when
//     an absent protected host temporarily lowers measured benefit).
//   - nextCarried: actions currently retained only via online-unprobed carry-forward.
//   - nextAssets: per-action map of normalized protected client hosts to last-seen time.
//   - nextOwners: last known MACs for published proxy and backend addresses.
//
// Key invariants: IP-keyed WAN service actions are normalized to MAC-anchored
// IDs once a client MAC is known, duplicate fallback port-forward actions
// (act:wan-pf:*) are suppressed while a carried WAN service bundle covers them
// at equal or higher priority, and hosts awaiting their first probe after a
// scoring upgrade are suppressed from new-action alerts until probed.
func ComputeActionDiff(
	prev *State,
	snap *unifi.Snapshot,
	current []ActionAlert,
	probedHostKeys map[string]struct{},
	held map[string]bool,
	cveMatched bool,
) (newActions, escalatedActions []ActionAlert, resolvedIDs []string, nextActions map[string]string, nextLastSeen, nextPeakAt map[string]time.Time, nextCarried map[string]bool, nextAssets map[string]map[string]time.Time, nextOwners map[string]string) {
	now := time.Now().UTC()
	onlineOwners := onlineIPOwners(snap)
	knownOwners := knownClientIPs(prev, onlineOwners)
	byID := make(map[string]ActionAlert, len(current))
	nextActions = make(map[string]string, len(current))
	nextLastSeen = make(map[string]time.Time, len(current))
	nextPeakAt = make(map[string]time.Time, len(current))
	nextAssets = make(map[string]map[string]time.Time)
	nextCarried = make(map[string]bool)
	for _, a := range current {
		// The blast-radius action builder already resolves online hosts from
		// current inventory. Only substitute a remembered MAC when no online
		// client currently claims the address.
		a.ID = wanServiceMACID(a.ID, knownOwners, onlineOwners)
		if a.ID == "" || ActionPriorityRank(a.Priority) <= ActionPriorityRank(nextActions[a.ID]) {
			continue
		}
		if a.Severity == 0 {
			a.Severity = ActionPrioritySeverity(a.Priority)
		}
		byID[a.ID] = a
		nextActions[a.ID] = a.Priority
		nextLastSeen[a.ID] = now
		nextPeakAt[a.ID] = now
	}
	seed := prev != nil && (prev.NeedsScoringRebaseline() || prev.Actions == nil)
	if prev == nil || seed {
		prev = &State{}
	}
	activeHosts := activeClientHostSet(snap)
	infraHosts := activeInfraHostSet(snap)
	upgradeHosts := upgradeActionHosts(prev.UpgradeCarriedHosts, snap, now)
	pendingFeeds := map[string]bool{"port-forwards": prev.PendingForwardUpgrade, "nat-rules": prev.PendingNATUpgrade}
	aliases, migrated := previousWANServiceAliases(prev, byID, onlineOwners, now)
	for _, a := range byID {
		oldID := cmp.Or(aliases[a.ID], a.ID)
		lastSeen := observationLastSeen(prev.ActionLastSeen[oldID], prev.UpdatedAt, now)
		if assetTrackedAction(a.ID) {
			assets, _ := actionAssetObservations(prev, oldID, a.AffectedAssets, lastSeen, now, infraHosts, activeHosts, probedHostKeys)
			if len(assets) > 0 {
				nextAssets[a.ID] = assets
			}
		}
		// Seed only when every route behind the action needs its first clean table
		pending := len(a.Sources) > 0
		for _, source := range a.Sources {
			pending = pending && pendingFeeds[source]
		}
		if seed || pending {
			continue
		}
		old, exists := prev.Actions[oldID]
		if !exists {
			if _, marked := upgradeHosts[observationHostKey(ActionClientHost(a.ID))]; marked {
				continue
			}
			newActions = append(newActions, a)
			continue
		}
		switch cmp.Compare(ActionPriorityRank(a.Priority), ActionPriorityRank(old)) {
		case -1:
			// A temporarily absent protected host can lower the measured benefit.
			// Keep the last peak without extending its window on weaker evidence.
			peakAt := observationLastSeen(prev.ActionPeakAt[oldID], lastSeen, now)
			if now.Sub(peakAt) <= offlineFindingTTL {
				nextActions[a.ID], nextPeakAt[a.ID] = old, peakAt
			}
		case 1:
			a.Previous = old
			escalatedActions = append(escalatedActions, a)
		}
	}
	carriedBundles := make(map[wanService]int)
	var wanOracle *Oracle
	for id, priority := range prev.Actions {
		if _, observed := nextActions[id]; observed || migrated[id] {
			continue
		}
		lastSeen := observationLastSeen(prev.ActionLastSeen[id], prev.UpdatedAt, now)
		keep, unprobed, assets := carryMissingAction(id, prev, snap, lastSeen, now, cveMatched, infraHosts, activeHosts, probedHostKeys)
		if service, ok := parseWANService(id); keep && ok {
			if wanOracle == nil {
				wanOracle = NewOracle(snap, config.NetworkConfig{})
			}
			keep = service.mayHavePublicRoute(wanOracle, knownOwners)
			if keep {
				carriedBundles[service] = max(carriedBundles[service], ActionPriorityRank(priority))
			}
		}
		if !keep {
			if !held[id] {
				resolvedIDs = append(resolvedIDs, id)
				continue
			}
			assets = maps.Clone(prev.ActionAssets[id])
		}
		nextActions[id] = priority
		nextLastSeen[id] = lastSeen
		if peakAt := prev.ActionPeakAt[id]; !peakAt.IsZero() {
			nextPeakAt[id] = peakAt
		}
		if len(assets) > 0 {
			nextAssets[id] = assets
		}
		if unprobed {
			nextCarried[id] = true
		}
	}
	// While a WAN backend client is offline, its bundled act:wan-service action
	// is carried forward above, while the gateway still emits a raw
	// act:wan-pf:<id> action for the port forward alone. Suppress that fallback
	// duplicate unless the port-forward action now has strictly higher priority.
	if len(carriedBundles) > 0 {
		covered := make(map[string]int)
		for _, pf := range snap.AllWANForwards() {
			if pf.ID == "" && pf.Name != "" && !snap.UniquePortForwardName(pf.Name) {
				continue
			}
			for s, rank := range carriedBundles {
				if s.matchesForward(pf, knownOwners) {
					key := cmp.Or(pf.ID, pf.Name, canonicalIsolationIP(pf.FwdIP)+":"+s.proto+"/"+strconv.Itoa(s.port))
					id := "act:wan-pf:" + key
					covered[id] = max(covered[id], rank)
				}
			}
		}
		newActions = slices.DeleteFunc(newActions, func(a ActionAlert) bool {
			if ActionPriorityRank(a.Priority) > covered[a.ID] {
				return false
			}
			delete(nextActions, a.ID)
			delete(nextLastSeen, a.ID)
			delete(nextPeakAt, a.ID)
			return true
		})
	}
	order := func(a, b ActionAlert) int {
		return cmp.Or(cmp.Compare(ActionPriorityRank(b.Priority), ActionPriorityRank(a.Priority)), strings.Compare(a.ID, b.ID))
	}
	slices.SortFunc(newActions, order)
	slices.SortFunc(escalatedActions, order)
	slices.Sort(resolvedIDs)
	nextOwners = wanBackendOwners(snap, knownOwners, onlineOwners, nextActions)
	// Preserve the IP-to-MAC bridge for any current IP-keyed WAN service action
	// that was rewritten onto a remembered MAC and kept in nextActions so
	// subsequent offline cycles continue matching the same MAC-anchored ID.
	for _, a := range current {
		if s, ok := parseWANService(a.ID); ok && knownOwners[s.host] != "" && nextActions[wanServiceMACID(a.ID, knownOwners, onlineOwners)] != "" {
			nextOwners[s.host] = knownOwners[s.host]
		}
	}
	return
}

// upgradeActionHosts expands recent scoring-upgrade host markers to all
// identifiers (MAC, client ID, IPs) of matching online clients so the
// blast-radius action builder recognizes them after reconnects.
func upgradeActionHosts(markers map[string]time.Time, snap *unifi.Snapshot, now time.Time) map[string]struct{} {
	if len(markers) == 0 {
		return nil
	}
	recent := make(map[string]struct{})
	for host, seen := range markers {
		if host != "" && now.Sub(seen) <= offlineFindingTTL {
			recent[observationHostKey(host)] = struct{}{}
		}
	}
	hosts := maps.Clone(recent)
	if snap != nil {
		for _, cl := range snap.Clients {
			keys := make(map[string]struct{})
			AddClientHostKeys(keys, cl)
			for key := range keys {
				if _, marked := recent[key]; marked {
					maps.Copy(hosts, keys)
					break
				}
			}
		}
	}
	return hosts
}

// normalizeActionAssetHost strips the "managed:<host>" wrapper or the
// "child:" prefix and final colon-delimited component emitted by blast-radius
// analysis. For a child ID whose suffix contains additional colons,
// activeActionAssetHost completes parent resolution against inventory.
func normalizeActionAssetHost(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if rest, ok := strings.CutPrefix(s, "child:"); ok {
		if i := strings.LastIndexByte(rest, ':'); i >= 0 {
			return rest[:i]
		}
	}
	if rest, ok := strings.CutPrefix(s, "managed:"); ok {
		return rest
	}
	return s
}

// activeActionAssetHost resolves child IDs that contain colons by looking for
// the longest known parent. Infrastructure parents have their own observations.
func activeActionAssetHost(raw string, infraHosts, activeHosts map[string]struct{}) string {
	host := normalizeActionAssetHost(raw)
	child := strings.HasPrefix(strings.ToLower(strings.TrimSpace(raw)), "child:")
	for host != "" {
		key := observationHostKey(host)
		if _, infra := infraHosts[key]; infra {
			return ""
		}
		if _, active := activeHosts[key]; active {
			return key
		}
		i := strings.LastIndexByte(host, ':')
		if !child || i < 0 {
			break
		}
		host = host[:i]
	}
	return ""
}

// actionAssetObservations gives each absent host its own retention window so
// observing another host cannot extend it.
func actionAssetObservations(prev *State, id string, current []string, lastSeen, now time.Time, infraHosts, activeHosts, probedHostKeys map[string]struct{}) (map[string]time.Time, bool) {
	assets := make(map[string]time.Time, len(current))
	var onlineUnprobed bool
	for raw, seen := range prev.ActionAssets[id] {
		host := observationHostKey(raw)
		if strings.HasPrefix(host, "child:") || strings.HasPrefix(host, "managed:") {
			// Older baselines stored raw blast-radius asset IDs instead of
			// canonical client keys; resolve them to active non-infrastructure
			// clients before checking retention.
			host = activeActionAssetHost(host, infraHosts, activeHosts)
		}
		seen = observationLastSeen(seen, lastSeen, now)
		if _, infra := infraHosts[host]; host == "" || infra || !seen.After(assets[host]) {
			continue
		}
		if !carryHostObservation(host, seen, now, activeHosts, probedHostKeys, prev.CarriedActions[id]) {
			continue
		}
		assets[host] = seen
		if _, online := activeHosts[host]; online {
			onlineUnprobed = true
		}
	}
	for _, raw := range current {
		if host := activeActionAssetHost(raw, infraHosts, activeHosts); host != "" {
			assets[host] = now
		}
	}
	return assets, onlineUnprobed
}

// carryMissingAction decides whether a previously active action missing from
// the current scan should be carried forward (offline/unprobed client, skipped
// CVE matching, or transient version-banner miss) versus marked resolved.
func carryMissingAction(id string, prev *State, snap *unifi.Snapshot, lastSeen, now time.Time, cveMatched bool, infraHosts, activeHosts, probedHostKeys map[string]struct{}) (keep, onlineUnprobed bool, assets map[string]time.Time) {
	// Keep patch actions when CVE matching did not run in this scan or while
	// still inside transientPatchActionGrace after a missed version banner.
	if (strings.HasPrefix(id, "act:patch:") || strings.HasPrefix(id, "act:patch-product:")) && (!cveMatched || now.Sub(lastSeen) <= transientPatchActionGrace) {
		return true, prev.CarriedActions[id], nil
	}
	if snap == nil {
		return false, false, nil
	}
	// Resolve gateway-routed policy actions immediately once gateway policies
	// confirm the referenced ALLOW rule is disabled or deleted.
	if rule, routed := strings.CutPrefix(id, "act:gateway-routed:"); routed && snap.Visibility != nil && snap.Visibility.GatewayPoliciesAvailable {
		if !slices.ContainsFunc(snap.FirewallPolicies, func(p unifi.FirewallPolicy) bool {
			return p.Enabled && cmp.Or(p.ID, p.Name) == rule && strings.EqualFold(strings.TrimSpace(p.Action), "ALLOW")
		}) {
			return false, false, nil
		}
	}
	host := observationHostKey(ActionClientHost(id))
	if assetTrackedAction(id) {
		assets, onlineUnprobed = actionAssetObservations(prev, id, nil, lastSeen, now, infraHosts, activeHosts, probedHostKeys)
		// A WAN bundle action ID still names its backend even when blast-radius
		// analysis emitted no separate AffectedAssets; skip the fallback host
		// check only when that backend already has its own tracked window above.
		if _, tracked := prev.ActionAssets[id][host]; tracked {
			host = ""
		}
	}
	if _, infra := infraHosts[host]; host != "" && !infra && carryHostObservation(host, lastSeen, now, activeHosts, probedHostKeys, prev.CarriedActions[id]) {
		_, online := activeHosts[host]
		return true, onlineUnprobed || online, assets
	}
	return len(assets) > 0, onlineUnprobed, assets
}

// previousWANServiceAliases identifies IP-based actions from before the first
// client observation. When several addresses merge, inherit the highest
// priority and its most recent peak.
func previousWANServiceAliases(prev *State, current map[string]ActionAlert, onlineOwners map[string]string, now time.Time) (aliases map[string]string, migrated map[string]bool) {
	peakAt := func(id string) time.Time {
		seen := observationLastSeen(prev.ActionLastSeen[id], prev.UpdatedAt, now)
		return observationLastSeen(prev.ActionPeakAt[id], seen, now)
	}
	aliases, migrated = make(map[string]string), make(map[string]bool)
	for id, priority := range prev.Actions {
		macID := wanServiceMACID(id, onlineOwners, nil)
		if macID == id || current[macID].ID == "" || prev.Actions[macID] != "" {
			continue
		}
		migrated[id] = true
		other := aliases[macID]
		rank := cmp.Compare(ActionPriorityRank(priority), ActionPriorityRank(prev.Actions[other]))
		if other == "" || rank > 0 || (rank == 0 && peakAt(id).After(peakAt(other))) {
			aliases[macID] = id
		}
	}
	return aliases, migrated
}

// wanService identifies the backend socket shared by a bundle of public routes.
type wanService struct {
	host, proto string
	port        int
}

// parseWANService parses an "act:wan-service:<host>:<proto>/<port>" action ID,
// splitting at the last colon so colons inside IPv6 and MAC addresses stay
// intact, and returns the canonicalized backend host, transport, and port.
func parseWANService(id string) (wanService, bool) {
	tail, ok := strings.CutPrefix(id, "act:wan-service:")
	i := strings.LastIndexByte(tail, ':')
	if !ok || i <= 0 {
		return wanService{}, false
	}
	proto, portText, _ := strings.Cut(tail[i+1:], "/")
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || (proto != "tcp" && proto != "udp") {
		return wanService{}, false
	}
	return wanService{canonicalIsolationIP(tail[:i]), proto, port}, true
}

// wanServiceMACID gives an offline backend the identity used for its online action.
func wanServiceMACID(id string, owners, excludedIPs map[string]string) string {
	s, ok := parseWANService(id)
	if !ok {
		return id
	}
	mac := owners[s.host]
	if _, excluded := excludedIPs[s.host]; excluded || mac == "" {
		return id
	}
	return "act:wan-service:" + mac + ":" + s.proto + "/" + strconv.Itoa(s.port)
}

// wanBackendOwners retains owners for published proxies and backends, including single-host
// WAN rules and addresses targeted by active or carried WAN service actions.
func wanBackendOwners(snap *unifi.Snapshot, owners, online, actions map[string]string) map[string]string {
	retained := make(map[string]string)
	uncertain := snap == nil || !publicationCoverageComplete(snap)
	add := func(ip string) {
		ip = canonicalIsolationIP(ip)
		if mac := owners[ip]; mac != "" {
			retained[ip] = mac
		}
	}
	if snap != nil {
		for _, pf := range snap.AllWANForwards() {
			add(pf.FwdIP)
		}
		for _, m := range snap.DynamicMappings {
			add(m.InternalIP)
		}
		for _, r := range snap.ProxyRoutes {
			if r.PublicExposed {
				add(r.ProxyIP)
				add(r.BackendIP)
			}
		}
		for _, t := range snap.PublishedTunnels {
			add(t.BackendIP)
		}
		for _, p := range snap.FirewallPolicies {
			if WANPolicyActionID(p) != "" {
				if host := SinglePolicyHost(p.Destination); host != "" {
					add(host)
				}
			}
		}
	}
	onlineMACs := make(map[string]bool)
	for _, mac := range online {
		onlineMACs[mac] = true
	}
	for id := range actions {
		s, ok := parseWANService(id)
		if !ok {
			continue
		}
		add(s.host)
		// A sole address identifies the backend. With multiple addresses, retain possible
		// routes, or all candidates if an offline host's route inventory is incomplete.
		// Ignore old privacy addresses once the host returns.
		var candidate string
		var candidates int
		for ip, mac := range owners {
			if mac != s.host || (onlineMACs[mac] && online[ip] != mac) || isNonRoutableIP(ip) {
				continue
			}
			candidate, candidates = ip, candidates+1
			if (!onlineMACs[mac] && uncertain) || (snap != nil && s.mayRouteToAddress(snap, ip, mac)) {
				retained[ip] = mac
			}
		}
		if candidates == 1 {
			retained[candidate] = s.host
		}
	}
	return retained
}

// SinglePolicyHost returns the one address selected by a positive IP target, if any.
func SinglePolicyHost(ep unifi.PolicyEndpoint) string {
	if !ep.AnyTarget && !ep.NegateTarget && len(ep.IPs) == 1 {
		if r, ok := unifi.IPSelectorBounds(ep.IPs[0]); ok && r[0] == r[1] {
			return r[0].String()
		}
	}
	return ""
}

// WANPolicyActionID identifies an enabled external allow by ID or name. It omits
// automatic port-forward companions because the forward owns their service membership.
func WANPolicyActionID(p unifi.FirewallPolicy) string {
	if !p.Enabled || p.IsAutoPortForward() || !strings.EqualFold(p.Action, "allow") || !strings.EqualFold(p.Source.ZoneName, "External") {
		return ""
	}
	kind := "gateway-routed"
	if strings.EqualFold(p.Destination.ZoneName, "Gateway") {
		kind = "gateway-local"
	}
	return strings.ToLower(strings.TrimSpace("act:" + kind + ":" + cmp.Or(p.ID, p.Name)))
}

// GatewaySocket identifies a single backend selected by a WAN policy.
type GatewaySocket struct {
	// IP is the canonical destination address.
	IP string
	// Transport is tcp or udp.
	Transport string
	// Port is the destination port.
	Port int
}

// IndependentIngress returns the original non-gateway paths and distinct gateway decisions.
// It removes each decisive allow in turn so later allows count only if no earlier block
// prevents them. skipAllow can omit a companion rule from the result.
func (o *Oracle) IndependentIngress(cells []IsolationCell, query func(*Oracle) []IsolationCell, skipAllow func(IsolationCell) bool) []IsolationCell {
	var out []IsolationCell
	excluded := make(map[string]bool)
	seen := make(map[[4]string]bool)
	for step := 0; step <= len(o.sortedPolicies); step++ {
		before := len(excluded)
		for _, c := range cells {
			if c.PathKind != "gateway-routed" && c.PathKind != "gateway-local" {
				if step == 0 {
					out = append(out, c)
				}
				continue
			}
			if c.Effective == "allow" {
				if c.DecisiveRuleID != "" {
					excluded[c.DecisiveRuleID] = true
				}
				if skipAllow != nil && skipAllow(c) {
					continue
				}
			}
			key := [4]string{c.Effective, cmp.Or(c.DecisiveRuleID, c.DecisiveRuleName, c.MissingInput), c.DestIP, c.SourceNetwork}
			if !seen[key] {
				seen[key] = true
				out = append(out, c)
			}
		}
		if len(excluded) == before {
			break
		}
		cells = query(o.WithoutPolicies(excluded))
	}
	return out
}

// WANPolicySockets identifies gateway actions whose rules publish a single backend
// socket for new connections. Rules with the same action ID cannot be verified individually.
func WANPolicySockets(snap *unifi.Snapshot, owners map[string]string) map[string]GatewaySocket {
	type zonedSocket struct {
		socket GatewaySocket
		zone   string
	}
	candidates := make(map[string]zonedSocket)
	for _, p := range snap.FirewallPolicies {
		id := WANPolicyActionID(p)
		if id == "" {
			continue
		}
		host := SinglePolicyHost(p.Destination)
		proto := strings.ToLower(strings.TrimSpace(p.Protocol))
		ports, known := PolicyPortRanges(p.Destination)
		var socket GatewaySocket
		if host != "" && matchesConnState(p.ConnectionStates, "new") && (proto == "tcp" || proto == "udp") && !p.ProtocolNegated &&
			p.UnsupportedReason == "" && p.Source.UnsupportedSelector == "" && p.Destination.UnsupportedSelector == "" &&
			known && len(ports) == 1 && ports[0].Start == ports[0].End {
			socket = GatewaySocket{IP: host, Transport: proto, Port: ports[0].Start}
		}
		if _, duplicate := candidates[id]; duplicate {
			socket = GatewaySocket{}
		}
		candidates[id] = zonedSocket{socket, strings.ToLower(p.Destination.ZoneName)}
	}
	// A resolved network takes precedence. When only the owner is known, evaluate
	// the ordered firewall rules independently in each candidate zone.
	published := make(map[string]GatewaySocket)
	queried := make(map[zonedSocket]bool)
	var oracle *Oracle
	for _, candidate := range candidates {
		socket := candidate.socket
		owner, claimed := owners[socket.IP]
		if socket.IP == "" || candidate.zone == "" || queried[candidate] || claimed && owner == "" {
			continue
		}
		queried[candidate] = true
		if oracle == nil {
			oracle = NewOracle(snap, config.NetworkConfig{})
		}
		dst, network := oracle.approvedHostDestination(config.ApprovedPath{DestIP: socket.IP})
		if network.ZoneName == "" {
			if owner == "" || len(oracle.clientsByIP[socket.IP]) != 0 && config.CanonicalMAC(dst.MAC) != owner {
				continue
			}
			if _, match := lookupNetworkByIP(snap, socket.IP); match != matchNo {
				continue
			}
			network = unifi.Network{ZoneName: candidate.zone}
		} else if !strings.EqualFold(network.ZoneName, candidate.zone) {
			continue
		}
		dst.IP, dst.IPv6 = socket.IP, nil
		if dst.MAC == "" {
			dst.MAC, _ = config.ParseCanonicalMAC(owner)
		}
		family := selectorFamilyTri(socket.IP)
		query := func(o *Oracle) []IsolationCell {
			return o.firewallIngress(network, dst, socket.Transport, socket.Port, family)
		}
		for _, c := range oracle.IndependentIngress(query(oracle), query, nil) {
			id := strings.ToLower("act:" + c.PathKind + ":" + cmp.Or(c.DecisiveRuleID, c.DecisiveRuleName))
			if c.Effective == "allow" && (c.DestIP == "" || c.DestIP == socket.IP) && candidates[id] == candidate {
				published[id] = socket
			}
		}
	}
	return published
}

// targetsIP accepts both forms of a bundle's host identity.
func (s wanService) targetsIP(ip string, owners map[string]string) bool {
	ip = canonicalIsolationIP(ip)
	return s.host == ip || s.host == owners[ip]
}

// matchesForward reports whether a forward publishes the service's socket and backend host.
func (s wanService) matchesForward(pf unifi.PortForward, owners map[string]string) bool {
	return pf.ExposesEndpoint(s.port, s.proto) && s.targetsIP(pf.FwdIP, owners)
}

// publicationCoverageComplete requires current forwarding tables, UPnP settings,
// gateway policy feeds and a readable site supplement when configured.
func publicationCoverageComplete(s *unifi.Snapshot) bool {
	v := s.Visibility
	return v.WANForwardInventoryComplete() && !wanUPnPUnknown(s) && v.GatewayPoliciesAvailable && !slices.ContainsFunc(v.MissingFeeds, unifi.IsGatewayPolicyFeed) &&
		!v.PolicyInventoryUnavailable("site-supplement")
}

// mayHavePublicRoute retains a missing service action when publication is still
// possible or when the controller cannot verify that every path has closed.
func (s wanService) mayHavePublicRoute(o *Oracle, owners map[string]string) bool {
	snap := o.snap
	if !publicationCoverageComplete(snap) {
		return true
	}
	forwards := snap.AllWANForwards()
	for _, pf := range forwards {
		if s.matchesForward(pf, owners) {
			return true
		}
	}
	for _, m := range snap.DynamicMappings {
		if m.IntPort == s.port && strings.EqualFold(m.Transport, s.proto) && s.targetsIP(m.InternalIP, owners) &&
			(m.ExpiresAt == nil || m.ExpiresAt.After(snap.CollectedAt)) {
			return true
		}
	}
	if s.proto == "tcp" {
		for _, r := range snap.ProxyRoutes {
			if r.PublicExposed && r.BackendPort == s.port && s.targetsIP(r.BackendIP, owners) {
				return true
			}
		}
		for _, t := range snap.PublishedTunnels {
			if t.BackendPort == s.port && s.targetsIP(t.BackendIP, owners) {
				return true
			}
		}
	}
	possible := func(ip, mac string) bool {
		fam := selectorFamilyTri(ip)
		for _, pf := range forwards {
			if pf.MayTargetEndpoint(s.port, s.proto) && (ip != s.host || matchesIPFamily(pf.IPVersion, fam)) {
				if target, err := netip.ParseAddr(pf.FwdIP); err != nil || target.Unmap().String() == ip {
					return true
				}
			}
		}
		network, _ := lookupNetworkByIP(snap, ip)
		if ip == "" || network.ZoneName == "" {
			return s.mayRouteToAddress(snap, ip, mac)
		}
		if len(snap.DynamicMappings) == 0 && snap.UPnPAppliesToNetwork(network) {
			return true
		}
		return len(o.firewallIngress(network, unifi.Client{IP: ip, MAC: mac}, s.proto, s.port, fam)) > 0
	}
	if _, err := netip.ParseAddr(s.host); err == nil {
		return possible(s.host, owners[s.host])
	}
	var hasAddress bool
	for ip, mac := range owners {
		if mac != s.host {
			continue
		}
		hasAddress = true
		if possible(ip, mac) {
			return true
		}
	}
	return !hasAddress && possible("", s.host)
}

// mayRouteToAddress checks for a possible inbound allow, an unverified router,
// or a UPnP mapping the controller cannot enumerate. It does not decide policy order.
func (s wanService) mayRouteToAddress(snap *unifi.Snapshot, ip, mac string) bool {
	if isNonRoutableIP(ip) {
		return false
	}
	network, ownership := lookupNetworkByIP(snap, ip)
	if network.IsThirdPartyGateway() || len(snap.DynamicMappings) == 0 && snap.UPnPAppliesToNetwork(network) {
		return true
	}
	if v := snap.Visibility; ownership != matchYes && v != nil && (!snap.NetworkConfigAvailable() || v.PolicyInventoryUnavailable("networks") || v.NetworkEnrichmentUnavailable()) {
		return true
	}
	fam := "ipv4"
	if strings.Contains(ip, ":") {
		fam = "ipv6"
	}
	for _, p := range snap.FirewallPolicies {
		if !p.Enabled || !strings.EqualFold(p.Action, "ALLOW") || !strings.EqualFold(p.Source.ZoneName, "External") ||
			!matchesConnState(p.ConnectionStates, "new") || !policyMayMatchProtocol(p, s.proto) {
			continue
		}
		dst := p.Destination
		if strings.EqualFold(dst.ZoneName, "External") || strings.EqualFold(dst.ZoneName, "Gateway") ||
			(ip == "" && (len(dst.IPs) > 0 || len(dst.NetworkIDs) > 0)) {
			continue
		}
		if ip != "" && !matchesIPFamily(p.IPVersion, fam) {
			continue
		}
		zone := cmp.Or(network.ZoneName, dst.ZoneName)
		if match, _ := matchesEndpoint(snap.Networks, dst, zone, network.ID, network.Name, ip, mac, s.port, fam); match != matchNo {
			return true
		}
	}
	return false
}

// assetTrackedAction identifies controls whose measured benefit depends on
// which protected hosts were visible during the scan.
func assetTrackedAction(id string) bool {
	return strings.HasPrefix(id, "act:move-iot:") || strings.HasPrefix(id, "act:port-ext-switch:") || strings.HasPrefix(id, "act:vlan-") || strings.HasPrefix(id, "act:l2-") ||
		strings.HasPrefix(id, "act:wifi-iso:") || strings.HasPrefix(id, "act:port-ext:") || strings.HasPrefix(id, "act:port-tags:") ||
		strings.HasPrefix(id, "act:gateway-routed:") || strings.HasPrefix(id, "act:switch-routed:") || strings.HasPrefix(id, "act:wan-service:")
}

// ActionClientHost extracts the host identifier (MAC or IP) from client-scoped
// action IDs:
//   - "act:patch:<...>:<host>", "act:patch-product:<...>:<host>", "act:check-host:<...>:<host>"
//   - "act:check:<checkID>:<host>:<port>[:tcp|:udp]"
//   - "act:<service|wan-service|check-service>:<host>:<proto>/<port>"
//
// Splitting only on the known leading/trailing delimiters keeps colons inside
// MACs and IPv6 addresses intact. Network-level control IDs return "".
func ActionClientHost(id string) string {
	body, ok := strings.CutPrefix(id, "act:")
	if !ok {
		return ""
	}
	kind, tail, _ := strings.Cut(body, ":")
	switch kind {
	case "patch", "patch-product", "check-host":
		_, host, _ := strings.Cut(tail, ":")
		return host
	case "check":
		_, tail, _ = strings.Cut(tail, ":")
		tail = strings.TrimSuffix(strings.TrimSuffix(tail, ":tcp"), ":udp")
	case "service", "wan-service", "check-service":
	default:
		return ""
	}
	if i := strings.LastIndexByte(tail, ':'); i >= 0 {
		return tail[:i]
	}
	return ""
}

// LoadState reads a previously saved State from path. If the file does not
// exist yet, it returns (nil, nil) so callers treat the run as a first baseline.
func LoadState(path string) (*State, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read state %q: %w", path, err)
	}
	var st *State
	if err := json.Unmarshal(raw, &st); err != nil {
		// Older baselines stored host lists with a single timestamp per action.
		legacy := struct {
			*State
			Hosts map[string][]string `json:"action_assets"`
		}{State: st}
		if json.Unmarshal(raw, &legacy) != nil {
			return nil, fmt.Errorf("parse state %q: %w", path, err)
		}
		now := time.Now().UTC()
		st.ActionAssets = make(map[string]map[string]time.Time, len(legacy.Hosts))
		for id, hosts := range legacy.Hosts {
			seen := observationLastSeen(st.ActionLastSeen[id], st.UpdatedAt, now)
			assets := make(map[string]time.Time, len(hosts))
			for _, host := range hosts {
				assets[observationHostKey(host)] = seen
			}
			st.ActionAssets[id] = assets
		}
	}
	if st == nil {
		return nil, fmt.Errorf("parse state %q: expected a JSON object, got null", path)
	}
	return st, nil
}

// SaveState writes st atomically to path using a temp file + rename so an
// interrupted watch loop never leaves a half-written state file behind.
func SaveState(path string, st *State) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	if dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create state dir %q: %w", dir, err)
		}
	}

	tmpFile, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state in %q: %w", dir, err)
	}
	tmp := tmpFile.Name()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("chmod temp state %q: %w", tmp, err)
	}
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp state %q: %w", tmp, err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp state %q: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit state %q: %w", path, err)
	}
	return nil
}

// resolveVLANTiers merges any explicit user-configured trusted/isolated VLANs
// with factual topology metadata from UniFi itself: Firewall Zones (Internal vs
// Hotspot/Dmz or any user zone blocked from Internal), explicit Network
// Isolation flags, and UniFi's structural network purpose ("corporate" vs "guest").
// It never guesses trust tiers from user-chosen VLAN names.
func resolveVLANTiers(snap *unifi.Snapshot, netCfg config.NetworkConfig) (trusted, isolated map[string]struct{}) {
	return vlanTiers(snap, netCfg, isolatedZoneSet(snap))
}

// vlanTiers assigns trust and isolation after resolving the effective firewall zones.
func vlanTiers(snap *unifi.Snapshot, netCfg config.NetworkConfig, isoZones map[string]bool) (trusted, isolated map[string]struct{}) {
	trusted = toLowerSet(netCfg.TrustedVLANs)
	isolated = toLowerSet(netCfg.IsolatedVLANs)
	if snap == nil {
		return trusted, isolated
	}

	intendedIsoZones := intendedIsolatedZoneSet(snap)

	for _, n := range snap.Networks {
		nameLower := strings.ToLower(strings.TrimSpace(n.Name))
		vlanLower := strings.ToLower(strings.TrimSpace(n.VLAN))
		if nameLower == "" && vlanLower == "" {
			continue
		}

		// Skip non-LAN entries (WAN uplinks and remote-user VPN pools).
		purposeLower := strings.ToLower(strings.TrimSpace(n.Purpose))
		zoneLower := strings.ToLower(strings.TrimSpace(n.ZoneName))
		if !n.IsLAN() {
			continue
		}

		// Respect explicit user placement before applying UniFi structural metadata.
		if _, ok := trusted[nameLower]; ok {
			continue
		}
		if _, ok := isolated[nameLower]; ok {
			continue
		}
		if vlanLower != "" {
			if _, ok := trusted[vlanLower]; ok {
				continue
			}
			if _, ok := isolated[vlanLower]; ok {
				continue
			}
		}

		switch {
		case n.IsolationEnabled || purposeLower == "guest" || isoZones[zoneLower]:
			if nameLower != "" {
				isolated[nameLower] = struct{}{}
			}
			if vlanLower != "" {
				isolated[vlanLower] = struct{}{}
			}
		case intendedIsoZones[zoneLower]:
			// Custom zones with isolation intent (e.g., a shadowed, narrow, or
			// leaking BLOCK toward Internal) do NOT earn the isolated-VLAN
			// mitigation downgrade, but must also never fall through into
			// trustedSet (which would suppress leak auditing and trigger false
			// new-trusted-device alerts).
		case zoneLower == "internal" || purposeLower == "corporate" || vlanLower == "1":
			if nameLower != "" {
				trusted[nameLower] = struct{}{}
			}
			if vlanLower != "" {
				trusted[vlanLower] = struct{}{}
			}
		}
	}
	return trusted, isolated
}

// IsolatedZones returns the lowercase set of UniFi firewall zone names that
// effectively enforce isolation from Internal LANs. Shared by topology and risk
// so both packages agree on zone isolation semantics.
func IsolatedZones(snap *unifi.Snapshot) map[string]bool {
	return isolatedZoneSet(snap)
}

// zoneLANNetworks returns LANs assigned to a zone, or a zone-only placeholder
// when no LAN is listed.
func zoneLANNetworks(snap *unifi.Snapshot, zone string) []unifi.Network {
	var nets []unifi.Network
	for _, n := range snap.Networks {
		if !n.IsLAN() {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(n.ZoneName), zone) {
			nets = append(nets, n)
		}
	}
	if len(nets) == 0 {
		// With no inventory, only a zone-wide target proves coverage.
		return []unifi.Network{{ZoneName: zone}}
	}
	return nets
}

// endpointCoversNetwork reports whether ep unconditionally matches all ports
// and all hosts on n without target or port negation.
func endpointCoversNetwork(ep unifi.PolicyEndpoint, n unifi.Network) bool {
	return !ep.NegatePort && ep.CoversAllPorts() && !ep.NegateTarget &&
		endpointUnconditionallyMatchesNetwork(ep, n.ZoneName, n, false)
}

// blocksCoverNetworkPairs reports whether every (src, dst) network pair is
// unconditionally covered by at least one block policy in blocks.
func blocksCoverNetworkPairs(blocks []unifi.FirewallPolicy, srcNets, dstNets []unifi.Network) bool {
	for _, src := range srcNets {
		for _, dst := range dstNets {
			if !slices.ContainsFunc(blocks, func(block unifi.FirewallPolicy) bool {
				return endpointCoversNetwork(block.Source, src) && endpointCoversNetwork(block.Destination, dst)
			}) {
				return false
			}
		}
	}
	return true
}

// blanketBlockZones checks the union of unconditional blocks for every pair of
// source and Internal networks. A single broad but conditional policy can
// still express isolation intent for leak reporting.
func blanketBlockZones(snap *unifi.Snapshot, intent bool) map[string]string {
	zones := make(map[string]string)
	blocks := make(map[string][]unifi.FirewallPolicy)
	dstNets := zoneLANNetworks(snap, "Internal")
	for _, pol := range snap.FirewallPolicies {
		if !pol.Enabled || pol.UnsupportedReason != "" || !strings.EqualFold(strings.TrimSpace(pol.Destination.ZoneName), "Internal") {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(pol.Action)) {
		case "BLOCK", "REJECT", "DROP":
		default:
			continue
		}
		src := strings.ToLower(strings.TrimSpace(pol.Source.ZoneName))
		switch src {
		case "", "internal", "external", "gateway", "vpn":
			continue
		}
		if pol.Schedule == "" && matchesIPFamily(pol.IPVersion, "ipv4") && matchesConnState(pol.ConnectionStates, "new") &&
			matchesPolicyProtocol(pol.Protocol, pol.ProtocolNegated, "tcp") && matchesPolicyProtocol(pol.Protocol, pol.ProtocolNegated, "udp") {
			blocks[src] = append(blocks[src], pol)
		} else if intent && !pol.ProtocolNegated && matchesProtocol(pol.Protocol, "tcp") &&
			blocksCoverNetworkPairs([]unifi.FirewallPolicy{pol}, zoneLANNetworks(snap, src), dstNets) {
			zones[src] = strings.TrimSpace(pol.Source.ZoneName)
		}
	}
	for src, rules := range blocks {
		if blocksCoverNetworkPairs(rules, zoneLANNetworks(snap, src), dstNets) {
			zones[src] = strings.TrimSpace(rules[0].Source.ZoneName)
		}
	}
	return zones
}

// intendedIsolatedZoneSet includes built-in isolated zones and custom zones
// with blanket block intent, even if earlier allows defeat enforcement.
func intendedIsolatedZoneSet(snap *unifi.Snapshot) map[string]bool {
	zones := map[string]bool{"hotspot": true, "dmz": true}
	if snap != nil {
		for zone := range blanketBlockZones(snap, true) {
			zones[zone] = true
		}
	}
	return zones
}

// isolatedZoneSet returns the lowercase set of UniFi firewall zone names that
// genuinely enforce isolation from internal LANs: UniFi's built-in Hotspot and
// DMZ zones, plus any custom zone where enabled firewall policies actually block
// general new TCP and UDP transit into every Internal network across IPv4 and
// IPv6 (respecting policy ordering, protocol, source/destination selectors,
// connection states, and schedules while tolerating only single-host /32 or
// /128 narrow-port pinholes such as DNS 53 or NTP 123).
func isolatedZoneSet(snap *unifi.Snapshot) map[string]bool {
	return newPolicyOracle(snap).isolatedZones()
}

// isolatedZones checks the candidate zones against the same routing evidence used for isolation cells.
func (o *Oracle) isolatedZones() map[string]bool {
	snap := o.snap
	zones := map[string]bool{
		"hotspot": true,
		"dmz":     true,
	}
	if len(o.sortedPolicies) == 0 || !o.gwPoliciesAvailable {
		return zones
	}
	candidates := blanketBlockZones(snap, false)
	intNets := zoneLANNetworks(snap, "Internal")
	for srcLow, srcRaw := range candidates {
		srcNets := zoneLANNetworks(snap, srcRaw)
		pinholeIntent := config.IsolationIntent{
			ApprovedPaths: narrowPinholePathsForZone(o.sortedPolicies, srcRaw),
		}
		var pinholeIPs []string
		for _, ap := range pinholeIntent.ApprovedPaths {
			pinholeIPs = append(pinholeIPs, ap.DestIP)
		}

		hasV6Ctx := zoneHasIPv6Context(snap, srcLow)
		fullyIsolated := true

		for _, srcNet := range srcNets {
			for _, dstNet := range intNets {
				for _, fam := range []string{"ipv4", "ipv6"} {
					cell := o.evaluateBoundary(
						nil, pinholeIntent, srcNet, dstNet, srcRaw, "Internal", fam, "deny", nil,
					)
					if cell.Verdict != IsolationBlockedOK {
						fullyIsolated = false
						break
					}
					// Require explicit BLOCK/REJECT backing (not implicit zone
					// default alone) on IPv4, and on IPv6 whenever the zone or
					// Internal has IPv6 context.
					if fam == "ipv4" || hasV6Ctx {
						explicitBlock := cell.DecisiveRuleID != ""
						if srcNet.RouterDeviceMAC == "" && dstNet.RouterDeviceMAC == "" {
							explicitBlock = o.explicitTransitBlocks(srcNet, dstNet, fam, pinholeIPs)
						}
						if !explicitBlock {
							fullyIsolated = false
							break
						}
					}
				}
				if !fullyIsolated {
					break
				}
			}
			if !fullyIsolated {
				break
			}
		}
		if fullyIsolated {
			zones[srcLow] = true
		}
	}
	return zones
}

// explicitTransitBlocks requires a block rule for both baseline probes on every
// routed prefix pair. An implicit zone deny alone does not establish isolation.
func (o *Oracle) explicitTransitBlocks(src, dst unifi.Network, fam string, pinholes []string) bool {
	// Rules see an address only through their IP selectors, so one sample per
	// selector match pattern decides every observed address on the VLAN.
	var selectors []string
	for _, pol := range o.sortedPolicies {
		selectors = append(selectors, pol.Source.IPs...)
		selectors = append(selectors, pol.Destination.IPs...)
	}
	samples := func(n unifi.Network, excluded []string) []string {
		prefixes := networkPrefixesForFamily(n, fam)
		// Preserve nested prefix boundaries as well as exceptions for approved hosts.
		var borders []string
		for _, p := range prefixes {
			borders = append(borders, p.String())
		}
		var ips []string
		seen := make(map[string]bool)
		for _, iv := range partitionIPIntervals(n, o.snap, fam, borders, excluded, nil) {
			ip := representativeIPInInterval(iv, prefixes, netip.Addr{})
			if !ipMatchesNoSelector(ip, excluded) {
				continue
			}
			sig := make([]byte, len(selectors))
			for i, sel := range selectors {
				sig[i] = byte(ipMatchesSelectorTri(ip, sel, fam))
			}
			if !seen[string(sig)] {
				seen[string(sig)] = true
				ips = append(ips, ip)
			}
		}
		if len(ips) == 0 {
			return []string{""}
		}
		return ips
	}
	q := pathQuery{srcZone: src.ZoneName, srcNetID: src.ID, srcNetName: src.Name,
		dstZone: dst.ZoneName, dstNetID: dst.ID, dstNetName: dst.Name, ipFamily: fam, state: "new"}
	dstIPs := samples(dst, pinholes)
	for _, srcIP := range samples(src, nil) {
		for _, dstIP := range dstIPs {
			q.srcIP, q.dstIP = srcIP, dstIP
			for _, probe := range []pathQuery{{proto: "tcp", port: 443, srcPort: 49152}, {proto: "udp", port: 53}} {
				q.proto, q.port, q.srcPort = probe.proto, probe.port, probe.srcPort
				if dec := evaluateGatewayPolicies(o.snap.Networks, o.sortedPolicies, q); dec.action != "deny" || dec.ruleID == "" {
					return false
				}
			}
		}
	}
	return true
}

// lookupNetworkByIP resolves the longest matching LAN or VPN prefix. It returns
// matchUnknown when several networks share that prefix and matchNo when none claims it.
func lookupNetworkByIP(snap *unifi.Snapshot, rawIP string) (unifi.Network, triMatch) {
	if snap == nil {
		return unifi.Network{}, matchNo
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return unifi.Network{}, matchNo
	}
	addr = addr.Unmap()
	best, bits := -1, -1
	for i, n := range snap.Networks {
		if isWANNetwork(n) || strings.EqualFold(strings.TrimSpace(n.ZoneName), "Gateway") {
			continue
		}
		for _, pfx := range n.Prefixes() {
			if !pfx.Contains(addr) {
				continue
			}
			switch {
			case pfx.Bits() > bits:
				best, bits = i, pfx.Bits()
			case pfx.Bits() == bits && best != i:
				best = -1
			}
		}
	}
	if bits < 0 {
		return unifi.Network{}, matchNo
	}
	if best < 0 {
		return unifi.Network{}, matchUnknown
	}
	return snap.Networks[best], matchYes
}

// matchesVLAN reports whether a client's resolved network name or numeric VLAN
// tag appears in the configured lowercase set.
func matchesVLAN(cl unifi.Client, set map[string]struct{}) bool {
	return isNetworkInSet(cl.NetworkName, set) || isNetworkInSet(cl.VLAN, set)
}

// PortForwardKey creates a stable key for tracking enabled port-forward rules.
func PortForwardKey(pf unifi.PortForward) string {
	parts := []string{pf.Proto, pf.DstPort, pf.FwdIP, pf.FwdPort, strings.ToLower(pf.Interface), pf.DestinationIP, cmp.Or(pf.SrcRef, pf.Src)}
	if pf.Kind != "" {
		parts = append(parts, "kind="+pf.Kind)
	}
	if pf.IPVersion != "" && !strings.EqualFold(pf.IPVersion, "ipv4") {
		parts = append(parts, "family="+pf.IPVersion)
	}
	return strings.Join(parts, "|")
}

// toLowerSet normalizes a string slice into a trimmed, lowercase lookup map.
func toLowerSet(items []string) map[string]struct{} {
	set := make(map[string]struct{}, len(items))
	for _, s := range items {
		if norm := strings.ToLower(strings.TrimSpace(s)); norm != "" {
			set[norm] = struct{}{}
		}
	}
	return set
}

// fallbackAny returns "any" when a UniFi port-forward source restriction is empty.
func fallbackAny(src string) string {
	if strings.TrimSpace(src) == "" {
		return "any"
	}
	return src
}
