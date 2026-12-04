// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package overrides validates, persists, and merges declarative config.yaml
// overrides with dashboard-edited sidecar decisions.
package overrides

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/unifi"
	"gopkg.in/yaml.v3"
)

// Source identifies who owns an override.
type Source string

const (
	// SourceConfig identifies a declaration owned by the YAML configuration.
	SourceConfig Source = "config.yaml"
	// SourceUI identifies a dashboard decision persisted in the sidecar.
	SourceUI Source = "ui"
)

// Disposition describes the operator's assessment of a risk.
type Disposition string

const (
	// DispositionAccept records that the operator accepts the risk.
	DispositionAccept Disposition = "accept"
	// DispositionFalsePositive records that the finding does not apply.
	DispositionFalsePositive Disposition = "false-positive"
)

// DriftBaseline records the evidence available when the operator assessed a risk.
type DriftBaseline = risk.OverrideBaseline

// RiskOverride records the disposition of an individual remediation action.
type RiskOverride struct {
	// ID is the original action ID, including the case of its rule and target.
	ID string `json:"id"`
	// Disposition is the operator's assessment.
	Disposition Disposition `json:"disposition"`
	// Reason explains the assessment.
	Reason string `json:"reason,omitempty"`
	// Source identifies the owner of the decision.
	Source Source `json:"source"`
	// CreatedAt records when the dashboard decision was first saved.
	CreatedAt time.Time `json:"created_at,omitzero"`
	// Baseline preserves the evidence used to assess later changes.
	Baseline *DriftBaseline `json:"baseline,omitempty"`
	// DeviceName identifies the affected device in the audit history.
	DeviceName string `json:"device_name,omitempty"`
	// IP is the address displayed at the time of assessment.
	IP string `json:"ip,omitempty"`
	// PortLabel describes the affected port at the time of assessment.
	PortLabel string `json:"port_label,omitempty"`
	// RuleID identifies the rule that produced the finding.
	RuleID string `json:"rule_id,omitempty"`
	// Title preserves the action title for offline devices.
	Title string `json:"title,omitempty"`
}

// LocationOverride assigns physical exposure to a device or one of its ports.
type LocationOverride struct {
	// Device is a switch or AP name or MAC address.
	Device string `json:"device"`
	// Port identifies a cable drop, or zero for the whole device.
	Port int `json:"port,omitempty"`
	// Location is "indoor" or "outdoor".
	Location string `json:"location"`
	// Reason explains the assignment.
	Reason string `json:"reason,omitempty"`
	// Source identifies the owner of the assignment.
	Source Source `json:"source"`
	// CreatedAt records when the dashboard decision was first saved.
	CreatedAt time.Time `json:"created_at,omitzero"`
	// DeviceName preserves the device name for the audit history.
	DeviceName string `json:"device_name,omitempty"`
	// PortLabel preserves the controller's label for the port.
	PortLabel string `json:"port_label,omitempty"`
}

// ProbeOptOut limits active probing of one service.
type ProbeOptOut struct {
	// Host identifies a device by MAC, IP, or controller ID.
	Host string `json:"host"`
	// Transport is "tcp" or "udp".
	Transport string `json:"transport"`
	// Port is the service port.
	Port int `json:"port"`
	// Mode selects which probe to skip.
	Mode string `json:"mode"`
	// Reason explains the opt-out.
	Reason string `json:"reason,omitempty"`
	// Source identifies the owner of the opt-out.
	Source Source `json:"source"`
	// CreatedAt records when the dashboard decision was first saved.
	CreatedAt time.Time `json:"created_at,omitzero"`
	// DeviceName preserves the name of the host for the audit history.
	DeviceName string `json:"device_name,omitempty"`
	// IP preserves the observed service address.
	IP string `json:"ip,omitempty"`
	// PortLabel preserves the service label shown to the operator.
	PortLabel string `json:"port_label,omitempty"`
}

// AssetTierOverride assigns a value tier to an individual host.
type AssetTierOverride struct {
	// Host is a MAC address or case-sensitive controller ID.
	Host string `json:"host"`
	// Tier is the asset value tier.
	Tier string `json:"tier"`
	// Reason explains the assignment.
	Reason string `json:"reason,omitempty"`
	// Source identifies the owner of the assignment.
	Source Source `json:"source"`
	// CreatedAt records when the dashboard decision was first saved.
	CreatedAt time.Time `json:"created_at,omitzero"`
	// DeviceName preserves the name of the host for the audit history.
	DeviceName string `json:"device_name,omitempty"`
	// IP preserves the observed address of the host.
	IP string `json:"ip,omitempty"`
}

// RiskKey returns the case-insensitive key of an action ID.
func RiskKey(id string) string { return strings.ToLower(strings.TrimSpace(id)) }

// LocationKey returns the key of a device or physical port, accepting alternate MAC spellings.
func LocationKey(device string, port int) string {
	return locationKey(device, port, nil)
}

// locationKey resolves device names before including the port so aliases identify the same jack.
func locationKey(device string, port int, aliases map[string]string) string {
	key := config.CanonicalMAC(device)
	return cmp.Or(aliases[key], key) + "|" + strconv.Itoa(port)
}

// ProbeKey returns the key of an individual service.
func ProbeKey(host, transport string, port int) string {
	return ProbeOptOut{Host: host, Transport: transport, Port: port}.key(nil)
}

// TierKey returns a canonical host selector while preserving case-sensitive controller IDs.
func TierKey(host string) string {
	key, _ := config.CanonicalHostSelector(host)
	return key
}

// hostKey groups selectors for a known host while keeping unknown controller IDs case-sensitive.
func hostKey(host string, aliases map[string]string) string {
	key := TierKey(host)
	return cmp.Or(aliases[key], key)
}

// A rule's key identifies the persisted selector with nil aliases and the effective
// target with the alias map for its category.
type keyed interface {
	key(map[string]string) string
}

func (r RiskOverride) key(_ map[string]string) string { return riskIdentity(r.ID) }

// riskIdentity treats the socket (tcp/445) and port (445) spellings of a check
// action as one decision so ownership, merging, and edits cannot diverge.
func riskIdentity(id string) string {
	return config.CanonicalRiskActionKey(id)
}
func (r LocationOverride) key(aliases map[string]string) string {
	return locationKey(r.Device, r.Port, aliases)
}
func (r ProbeOptOut) key(aliases map[string]string) string {
	return hostKey(r.Host, aliases) + "|" + strings.ToLower(strings.TrimSpace(r.Transport)) + "|" + strconv.Itoa(r.Port)
}
func (r AssetTierOverride) key(aliases map[string]string) string { return hostKey(r.Host, aliases) }

const (
	// CurrentSchemaVersion identifies the supported sidecar format.
	CurrentSchemaVersion = 1
	// MaxRulesPerCategory bounds the number of dashboard decisions in each category.
	MaxRulesPerCategory = 1024
	// MaxAuditLabelLen bounds sidecar display metadata fields per rule.
	MaxAuditLabelLen = 256
	// maxSelectorLen bounds a persisted device or host selector in bytes.
	maxSelectorLen = 1024
)

// File is the on-disk representation of dashboard decisions.
type File struct {
	// Version identifies the sidecar schema.
	Version int `json:"version"`
	// Risks contains individual action dispositions.
	Risks []RiskOverride `json:"risks,omitempty"`
	// PhysicalLocations contains device and port assignments.
	PhysicalLocations []LocationOverride `json:"physical_locations,omitempty"`
	// ProbeOptOuts contains per-service exceptions.
	ProbeOptOuts []ProbeOptOut `json:"probe_opt_outs,omitempty"`
	// AssetTiers contains per-host value assignments.
	AssetTiers []AssetTierOverride `json:"asset_tiers,omitempty"`
}

// Validate checks the sidecar schema and normalizes rules using the YAML configuration policy.
func (f *File) Validate() error {
	if f.Version != 0 && f.Version != CurrentSchemaVersion {
		return fmt.Errorf("unsupported overrides version %d", f.Version)
	}
	if max(len(f.Risks), len(f.PhysicalLocations), len(f.ProbeOptOuts), len(f.AssetTiers)) > MaxRulesPerCategory {
		return fmt.Errorf("overrides exceed %d rules per category", MaxRulesPerCategory)
	}
	o := declarativeRules(f.Risks, f.PhysicalLocations, f.ProbeOptOuts, f.AssetTiers)
	if err := o.Validate(config.NetworkConfig{}); err != nil {
		return err
	}
	// Copy back normalized YAML fields while retaining bounded sidecar audit metadata.
	trimLabel := func(s *string) {
		v := strings.TrimSpace(*s)
		if len(v) > MaxAuditLabelLen {
			// Drop any rune split by the byte limit so the label stays valid UTF-8.
			v = strings.TrimSpace(strings.ToValidUTF8(v[:MaxAuditLabelLen], ""))
		}
		*s = v
	}
	for i, rule := range o.Risks {
		r := &f.Risks[i]
		r.ID = rule.ID
		r.Disposition = Disposition(rule.Disposition)
		r.Reason = rule.Reason
		r.Source = SourceUI
		trimLabel(&r.DeviceName)
		trimLabel(&r.IP)
		trimLabel(&r.PortLabel)
		trimLabel(&r.RuleID)
		trimLabel(&r.Title)
	}
	for i, rule := range o.PhysicalLocations {
		if len(rule.Device) > maxSelectorLen {
			return fmt.Errorf("device selector exceeds %d bytes", maxSelectorLen)
		}
		r := &f.PhysicalLocations[i]
		r.Device, r.Location = rule.Device, rule.Location
		r.Reason, r.Source = rule.Reason, SourceUI
		trimLabel(&r.DeviceName)
		trimLabel(&r.PortLabel)
	}
	for i, rule := range o.ProbeOptOuts {
		if len(rule.Host) > maxSelectorLen {
			return fmt.Errorf("host selector exceeds %d bytes", maxSelectorLen)
		}
		r := &f.ProbeOptOuts[i]
		r.Host, r.Transport, r.Mode = rule.Host, rule.Transport, rule.Mode
		r.Reason, r.Source = rule.Reason, SourceUI
		trimLabel(&r.DeviceName)
		trimLabel(&r.IP)
		trimLabel(&r.PortLabel)
	}
	for i, rule := range o.AssetTiers {
		if len(rule.Host) > maxSelectorLen {
			return fmt.Errorf("host selector exceeds %d bytes", maxSelectorLen)
		}
		r := &f.AssetTiers[i]
		r.Host, r.Tier = rule.Host, rule.Tier
		r.Reason, r.Source = rule.Reason, SourceUI
		trimLabel(&r.DeviceName)
		trimLabel(&r.IP)
	}
	f.Version = CurrentSchemaVersion
	return nil
}

// declarativeRules projects only fields accepted by the strict configuration decoder.
func declarativeRules(risks []RiskOverride, locations []LocationOverride, probes []ProbeOptOut, tiers []AssetTierOverride) config.OverridesConfig {
	var o config.OverridesConfig
	for _, r := range risks {
		o.Risks = append(o.Risks, config.RiskOverrideConfig{ID: r.ID, Disposition: string(r.Disposition), Reason: r.Reason})
	}
	for _, r := range locations {
		o.PhysicalLocations = append(o.PhysicalLocations, config.PhysicalLocationOverrideConfig{Device: r.Device, Port: r.Port, Location: r.Location, Reason: r.Reason})
	}
	for _, r := range probes {
		o.ProbeOptOuts = append(o.ProbeOptOuts, config.ProbeOptOutConfig{Host: r.Host, Transport: r.Transport, Port: r.Port, Mode: r.Mode, Reason: r.Reason})
	}
	for _, r := range tiers {
		o.AssetTiers = append(o.AssetTiers, config.AssetTierOverrideConfig{Host: r.Host, Tier: r.Tier, Reason: r.Reason})
	}
	return o
}

// Aliases maps alternate snapshot-derived device and host selectors to canonical
// hardware addresses so YAML and UI rules using different spellings collide reliably.
type Aliases struct {
	// DeviceByName maps lowercased unambiguous UniFi switch/AP names to canonical MACs.
	DeviceByName map[string]string
	// SharedDeviceNames maps lowercased names shared by multiple devices to their canonical MACs.
	// A YAML rule keyed by a shared name still claims ownership over each matching device.
	SharedDeviceNames map[string][]string
	// HostMACBySelector maps controller IDs and canonical IPs to canonical MACs.
	HostMACBySelector map[string]string
}

// Merged contains the effective rules in canonical key order.
type Merged struct {
	// Risks contains effective action dispositions.
	Risks []RiskOverride `json:"risks,omitempty"`
	// PhysicalLocations contains effective device and port assignments.
	PhysicalLocations []LocationOverride `json:"physical_locations,omitempty"`
	// ProbeOptOuts contains effective per-service exceptions.
	ProbeOptOuts []ProbeOptOut `json:"probe_opt_outs,omitempty"`
	// AssetTiers contains effective per-host value assignments.
	AssetTiers []AssetTierOverride `json:"asset_tiers,omitempty"`

	unusedPorts map[string]bool
	configJacks map[string]bool
	aliases     Aliases
	tierAliases map[string]string
}

// normalizeAliases returns a cloned, canonicalized copy of aliases so callers
// cannot break binary-search ordering with mixed-case names or uncanonical MACs/IPs.
func normalizeAliases(in Aliases) Aliases {
	out := Aliases{}
	if len(in.DeviceByName) > 0 {
		out.DeviceByName = make(map[string]string, len(in.DeviceByName))
		for name, mac := range in.DeviceByName {
			k := strings.ToLower(strings.TrimSpace(name))
			v := config.CanonicalMAC(mac)
			if k != "" && v != "" {
				out.DeviceByName[k] = v
			}
		}
	}
	if len(in.SharedDeviceNames) > 0 {
		out.SharedDeviceNames = make(map[string][]string, len(in.SharedDeviceNames))
		for name, macs := range in.SharedDeviceNames {
			if k := strings.ToLower(strings.TrimSpace(name)); k != "" {
				for _, mac := range macs {
					if v := config.CanonicalMAC(mac); v != "" {
						out.SharedDeviceNames[k] = append(out.SharedDeviceNames[k], v)
					}
				}
			}
		}
	}
	if len(in.HostMACBySelector) > 0 {
		out.HostMACBySelector = make(map[string]string, len(in.HostMACBySelector))
		for selector, mac := range in.HostMACBySelector {
			k, err := config.CanonicalHostSelector(selector)
			v := config.CanonicalMAC(mac)
			if err == nil && k != "" && v != "" {
				out.HostMACBySelector[k] = v
			}
		}
	}
	return out
}

// Merge combines validated inputs. Explicit YAML declarations take precedence over
// equivalent network declarations and both take precedence over dashboard decisions.
func Merge(cfg *config.Config, ui File, aliases Aliases) Merged {
	if cfg == nil {
		cfg = &config.Config{}
	}
	aliases = normalizeAliases(aliases)
	// Lookups must use the same aliases that determined the order of the merged slices.
	m := Merged{
		aliases:     aliases,
		unusedPorts: make(map[string]bool),
		configJacks: make(map[string]bool),
	}
	risks := make(map[string]RiskOverride)
	for _, r := range ui.Risks {
		r.Source = SourceUI
		r.Disposition = cmp.Or(normalizeEnum(r.Disposition), DispositionAccept)
		risks[r.key(nil)] = r.clone()
	}
	for _, c := range cfg.Overrides.Risks {
		r := RiskOverride{ID: c.ID, Disposition: cmp.Or(Disposition(c.Disposition), DispositionAccept), Reason: c.Reason, Source: SourceConfig}
		// A declaration can adopt the evidence from the original dashboard decision.
		r.Baseline = risks[r.key(nil)].Baseline
		risks[r.key(nil)] = r
	}
	m.Risks = sortedRules(risks)

	locations := make(map[string]LocationOverride)
	for _, r := range ui.PhysicalLocations {
		r.Source = SourceUI
		r.Location = normalizeEnum(r.Location)
		putUIRule(locations, r, aliases.DeviceByName)
	}
	// A YAML name shared by multiple devices applies to each of them, so it also
	// claims their MAC-keyed device/port entries from dashboard overrides.
	claimShared := func(device string, port int) {
		for _, mac := range aliases.SharedDeviceNames[config.CanonicalMAC(device)] {
			m.configJacks[mac+"|"+strconv.Itoa(port)] = true
		}
	}
	setLocation := func(device string, port int, location, reason string) {
		r := LocationOverride{Device: device, Port: port, Location: location, Reason: reason, Source: SourceConfig}
		if key := r.key(aliases.DeviceByName); strings.TrimSpace(device) != "" && !m.unusedPorts[key] {
			locations[key] = r
			claimShared(device, port)
		}
	}
	for _, device := range cfg.Network.InternalDevices {
		setLocation(device, 0, "indoor", "")
	}
	// When two network selectors resolve to the same device, the explicit
	// exterior assignment takes precedence just as it does in port analysis.
	for _, device := range cfg.Network.ExternalDevices {
		setLocation(device, 0, "outdoor", "")
	}
	for _, p := range cfg.Network.PhysicalPorts {
		key := locationKey(p.Device, p.Port, aliases.DeviceByName)
		if loc := p.Location(); loc != "" {
			delete(m.unusedPorts, key)
			setLocation(p.Device, p.Port, loc, "")
		} else {
			// A disabled jack is owned by YAML but has no indoor/outdoor assignment.
			delete(locations, key)
			m.unusedPorts[key] = true
			claimShared(p.Device, p.Port)
		}
	}
	for _, r := range cfg.Overrides.PhysicalLocations {
		setLocation(r.Device, r.Port, r.Location, r.Reason)
	}
	for key := range m.configJacks {
		if r, ok := locations[key]; ok && r.Source == SourceUI {
			delete(locations, key)
		}
	}
	m.PhysicalLocations = sortedRules(locations)

	probes := make(map[string]ProbeOptOut)
	for _, r := range ui.ProbeOptOuts {
		r.Source = SourceUI
		r.Transport, r.Mode = normalizeEnum(r.Transport), normalizeEnum(r.Mode)
		putUIRule(probes, r, aliases.HostMACBySelector)
	}
	for _, c := range cfg.Overrides.ProbeOptOuts {
		r := ProbeOptOut{Host: c.Host, Transport: c.Transport, Port: c.Port, Mode: c.Mode, Reason: c.Reason, Source: SourceConfig}
		probes[r.key(aliases.HostMACBySelector)] = r
	}
	m.ProbeOptOuts = sortedRules(probes)

	// Snapshot selectors supplement the ID-to-MAC pairs declared in network.assets.
	m.tierAliases = cfg.Network.AssetTierAliases()
	for selector, mac := range aliases.HostMACBySelector {
		if _, configured := m.tierAliases[selector]; !configured {
			m.tierAliases[selector] = mac
		}
	}
	m.AssetTiers = mergeTiers(cfg, ui.AssetTiers, m.tierAliases)
	return m
}

// normalizeEnum accepts the same UI spellings when merging an in-memory file as when loading one.
func normalizeEnum[T ~string](value T) T { return T(strings.ToLower(strings.TrimSpace(string(value)))) }

// mergeTiers groups rules by resolved host while preserving the winning selector for edits and export.
func mergeTiers(cfg *config.Config, ui []AssetTierOverride, aliases map[string]string) []AssetTierOverride {
	tiers := make(map[string]AssetTierOverride)
	for _, r := range ui {
		r.Host, r.Source = TierKey(r.Host), SourceUI
		r.Tier = normalizeEnum(r.Tier)
		putUIRule(tiers, r, aliases)
	}
	setTier := func(host, tier, reason string) {
		r := AssetTierOverride{Host: TierKey(host), Tier: tier, Reason: reason, Source: SourceConfig}
		tiers[r.key(aliases)] = r
	}
	for _, a := range cfg.Network.Assets {
		if a.Tier != "" {
			setTier(cmp.Or(a.MAC, a.ID), a.Tier, "")
		}
	}
	for _, c := range cfg.Overrides.AssetTiers {
		setTier(c.Host, c.Tier, c.Reason)
	}
	return sortedRules(tiers)
}

// putUIRule keeps the original selector for dashboard edits. When aliases collide,
// the MAC wins, followed by the first canonical selector in lexical order.
func putUIRule[T keyed](rules map[string]T, r T, aliases map[string]string) {
	key := r.key(aliases)
	if previous, ok := rules[key]; ok {
		oldKey, newKey := previous.key(nil), r.key(nil)
		if oldKey == key || (newKey != key && oldKey <= newKey) {
			return
		}
	}
	rules[key] = r
}

// clone isolates the mutable evidence captured for a dashboard decision.
func (r RiskOverride) clone() RiskOverride {
	if r.Baseline != nil {
		b := r.Baseline.Clone()
		r.Baseline = &b
	}
	return r
}

// sortedRules also establishes the ordering used by binary search in the lookups.
func sortedRules[T any](rules map[string]T) []T {
	var out []T
	for _, key := range slices.Sorted(maps.Keys(rules)) {
		out = append(out, rules[key])
	}
	return out
}

// findRule searches a merged category by its canonical key.
func findRule[T keyed](rules []T, query T, aliases map[string]string) (T, bool) {
	i, ok := slices.BinarySearchFunc(rules, query.key(aliases), func(r T, k string) int { return strings.Compare(r.key(aliases), k) })
	if !ok {
		var zero T
		return zero, false
	}
	return rules[i], true
}

// FindRisk looks up the disposition of an action.
func (m Merged) FindRisk(actionID string) (RiskOverride, bool) {
	return findRule(m.Risks, RiskOverride{ID: actionID}, nil)
}

// FindLocation looks up the exact device or port assignment.
func (m Merged) FindLocation(device string, port int) (LocationOverride, bool) {
	return findRule(m.PhysicalLocations, LocationOverride{Device: device, Port: port}, m.aliases.DeviceByName)
}

// FindProbeOptOut looks up the exact host, transport, and port.
func (m Merged) FindProbeOptOut(host, transport string, port int) (ProbeOptOut, bool) {
	return findRule(m.ProbeOptOuts, ProbeOptOut{Host: host, Transport: transport, Port: port}, m.aliases.HostMACBySelector)
}

// ProbeOptOutsForClient resolves per-port probe opt-outs across all inventory
// identities of cl (MAC, controller ID, and IPv4/IPv6 addresses). When cl has
// no MAC and an address is not mapped to a device in the snapshot aliases
// (such as `check test -target <ip>` or an unlisted SSDP responder), it also
// falls back to matching rules by their recorded last-seen IP.
func (m Merged) ProbeOptOutsForClient(cl unifi.Client) []ProbeOptOut {
	if len(m.ProbeOptOuts) == 0 {
		return nil
	}
	aliases := m.aliases.HostMACBySelector
	keys := make(map[string]bool)
	for _, s := range append(cl.AllIPs(), cl.MAC, cl.ID) {
		if strings.TrimSpace(s) != "" {
			keys[hostKey(s, aliases)] = true
		}
	}
	var fallbackIPs map[string]bool
	if strings.TrimSpace(cl.MAC) == "" {
		for _, raw := range cl.AllIPs() {
			if ip := hostKey(raw, nil); ip != "" && aliases[ip] == "" {
				if fallbackIPs == nil {
					fallbackIPs = make(map[string]bool)
				}
				fallbackIPs[ip] = true
			}
		}
	}
	type listener struct {
		transport string
		port      int
	}
	matches := make(map[listener]ProbeOptOut)
	for _, r := range m.ProbeOptOuts {
		if !keys[hostKey(r.Host, aliases)] && (r.IP == "" || !fallbackIPs[hostKey(r.IP, nil)]) {
			continue
		}
		r.Transport = cmp.Or(normalizeEnum(r.Transport), "tcp")
		key := listener{r.Transport, r.Port}
		// Same-key ownership was already resolved by Merge. When distinct keys
		// match the same listener (for example a shared-IP rule and a MAC rule),
		// keep the stricter opt-out mode, preferring config over UI on ties.
		if prev, ok := matches[key]; ok {
			prevStrict := prev.Mode == probe.ProbeOptOutSkipActiveProbe
			curStrict := r.Mode == probe.ProbeOptOutSkipActiveProbe
			if (prevStrict && !curStrict) || (prevStrict == curStrict && prev.Source == SourceConfig) {
				continue
			}
		}
		matches[key] = r
	}
	return slices.SortedFunc(maps.Values(matches), func(a, b ProbeOptOut) int {
		return cmp.Or(strings.Compare(a.Transport, b.Transport), cmp.Compare(a.Port, b.Port))
	})
}

// ProbeOptOutLookup adapts the merged probe opt-outs into a callback for
// probe.Fingerprinter.SetProbeOptOuts, returning nil when no opt-outs exist.
func (m Merged) ProbeOptOutLookup() probe.ProbeOptOutFunc {
	if len(m.ProbeOptOuts) == 0 {
		return nil
	}
	return func(cl unifi.Client) []probe.ProbeOptOut {
		rules := m.ProbeOptOutsForClient(cl)
		if len(rules) == 0 {
			return nil
		}
		out := make([]probe.ProbeOptOut, len(rules))
		for i, r := range rules {
			out[i] = probe.ProbeOptOut{Transport: r.Transport, Port: r.Port, Mode: r.Mode}
		}
		return out
	}
}

// ResolveTierHost returns the canonical asset selector for a tier edit.
func (m Merged) ResolveTierHost(host string) string { return hostKey(host, m.tierAliases) }

// FindAssetTier looks up a host's tier by MAC or controller ID.
func (m Merged) FindAssetTier(host string) (AssetTierOverride, bool) {
	return findRule(m.AssetTiers, AssetTierOverride{Host: host}, m.tierAliases)
}

// IsConfigRisk reports whether YAML owns the action disposition.
func (m Merged) IsConfigRisk(actionID string) bool {
	r, _ := m.FindRisk(actionID)
	return r.Source == SourceConfig
}

// IsConfigLocation reports whether YAML owns the device or port, including an
// unused jack or any device addressed by a shared switch name.
func (m Merged) IsConfigLocation(device string, port int) bool {
	owned := func(device string) bool {
		r, _ := m.FindLocation(device, port)
		key := locationKey(device, port, m.aliases.DeviceByName)
		return r.Source == SourceConfig || m.unusedPorts[key] || m.configJacks[key]
	}
	// Check each device behind a shared name directly. A shared name can spell
	// one of its members' MACs, so recursing would never terminate.
	return owned(device) || slices.ContainsFunc(m.aliases.SharedDeviceNames[config.CanonicalMAC(device)], owned)
}

// IsConfigProbe reports whether YAML owns the per-service opt-out.
func (m Merged) IsConfigProbe(host, transport string, port int) bool {
	r, _ := m.FindProbeOptOut(host, transport, port)
	return r.Source == SourceConfig
}

// IsConfigTier reports whether YAML owns the host's tier.
func (m Merged) IsConfigTier(host string) bool {
	r, _ := m.FindAssetTier(host)
	return r.Source == SourceConfig
}

// ExportYAML renders the declarative portion of the effective rules for use in config.yaml.
func ExportYAML(m Merged) (string, error) {
	o := declarativeRules(m.Risks, m.PhysicalLocations, m.ProbeOptOuts, m.AssetTiers)
	if err := o.Validate(config.NetworkConfig{}); err != nil {
		return "", err
	}
	raw, err := yaml.Marshal(struct {
		Overrides config.OverridesConfig `yaml:"overrides"`
	}{o})
	return string(raw), err
}

// ExportUIYAML renders only dashboard decisions, including those shadowed by configuration.
func ExportUIYAML(ui File) (string, error) {
	ui = ui.clone()
	if err := ui.Validate(); err != nil {
		return "", err
	}
	return ExportYAML(Merge(nil, ui, Aliases{}))
}

// EffectiveNetworkConfig returns an independent copy of base with the effective
// locations and tiers applied. Port allowlists and asset relationships stay attached
// to their original entries.
func EffectiveNetworkConfig(base config.NetworkConfig, merged Merged) config.NetworkConfig {
	n := base
	n.TrustedVLANs = slices.Clone(base.TrustedVLANs)
	n.IsolatedVLANs = slices.Clone(base.IsolatedVLANs)
	n.ExcludeIPs = slices.Clone(base.ExcludeIPs)
	n.BridgeInventories = slices.Clone(base.BridgeInventories)
	n.IsolationPolicy = cloneIsolation(base.IsolationPolicy)
	n.ExternalDevices = foldDevices(base.ExternalDevices, merged, "outdoor")
	n.InternalDevices = foldDevices(base.InternalDevices, merged, "indoor")

	n.PhysicalPorts = slices.Clone(base.PhysicalPorts)
	ports := make(map[string]int, len(n.PhysicalPorts))
	for i, p := range n.PhysicalPorts {
		n.PhysicalPorts[i].AllowedMACs = slices.Clone(p.AllowedMACs)
		ports[locationKey(p.Device, p.Port, merged.aliases.DeviceByName)] = i
	}
	for _, r := range merged.PhysicalLocations {
		if r.Port == 0 {
			continue
		}
		zone := "internal"
		if r.Location == "outdoor" {
			zone = "external"
		}
		if i, ok := ports[r.key(merged.aliases.DeviceByName)]; ok {
			if n.PhysicalPorts[i].Location() != "" {
				n.PhysicalPorts[i].Zone = zone
			}
		} else {
			n.PhysicalPorts = append(n.PhysicalPorts, config.PhysicalPortRule{Device: r.Device, Port: r.Port, Zone: zone})
		}
	}

	n.Assets = slices.Clone(base.Assets)
	assets := make(map[string]int, len(n.Assets))
	for i, a := range n.Assets {
		n.Assets[i].Consequences = slices.Clone(a.Consequences)
		n.Assets[i].Manages = slices.Clone(a.Manages)
		n.Assets[i].Hosts = slices.Clone(a.Hosts)
		for _, selector := range []string{a.MAC, a.ID} {
			if selector != "" {
				key := hostKey(selector, merged.tierAliases)
				if _, exists := assets[key]; !exists {
					// The classifier applies the first matching asset declaration.
					assets[key] = i
				}
			}
		}
	}
	for _, r := range merged.AssetTiers {
		if i, ok := assets[r.key(merged.tierAliases)]; ok {
			n.Assets[i].Tier = r.Tier
			continue
		}
		a := config.AssetOverride{Tier: r.Tier}
		if mac, ok := config.ParseCanonicalMAC(r.Host); ok && mac == r.Host {
			a.MAC = mac
		} else {
			a.ID = r.Host
		}
		n.Assets = append(n.Assets, a)
	}
	return n
}

// foldDevices retains the original device order and appends newly assigned devices in key order.
func foldDevices(base []string, m Merged, location string) []string {
	devices := slices.Clone(base)[:0]
	seen := make(map[string]bool)
	for _, name := range base {
		if r, ok := m.FindLocation(name, 0); ok && r.Location != location {
			continue
		}
		devices = append(devices, name)
		seen[locationKey(name, 0, m.aliases.DeviceByName)] = true
	}
	for _, r := range m.PhysicalLocations {
		if r.Port == 0 && r.Location == location && !seen[r.key(m.aliases.DeviceByName)] {
			devices = append(devices, r.Device)
		}
	}
	return devices
}

// cloneIsolation keeps edits to an effective network's VLAN lists and path selectors local to it.
func cloneIsolation(p config.IsolationIntent) config.IsolationIntent {
	p.ManagementVLANs = slices.Clone(p.ManagementVLANs)
	p.CameraVLANs = slices.Clone(p.CameraVLANs)
	p.GuestVLANs = slices.Clone(p.GuestVLANs)
	p.IoTVLANs = slices.Clone(p.IoTVLANs)
	p.NoInternetVLANs = slices.Clone(p.NoInternetVLANs)
	p.StrictInboundVLANs = slices.Clone(p.StrictInboundVLANs)
	p.RequireSameVLANIsolation = slices.Clone(p.RequireSameVLANIsolation)
	p.ApprovedPaths = slices.Clone(p.ApprovedPaths)
	for i, path := range p.ApprovedPaths {
		p.ApprovedPaths[i].SourceIPs = slices.Clone(path.SourceIPs)
		p.ApprovedPaths[i].SourceMACs = slices.Clone(path.SourceMACs)
	}
	return p
}
