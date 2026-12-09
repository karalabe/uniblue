// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package server

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/karalabe/uniblue/internal/blast"
	"github.com/karalabe/uniblue/internal/classify"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/cve"
	"github.com/karalabe/uniblue/internal/overrides"
	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/unifi"
)

// OverridesView contains the effective rules and their live dashboard context.
type OverridesView struct {
	// Writable reports whether this dashboard accepts edits.
	Writable bool `json:"writable"`
	// Counts rules by category, ownership and assessment.
	Counts OverridesCounts `json:"counts"`
	// Risks lists action dispositions.
	Risks []RiskOverrideView `json:"risks,omitempty"`
	// PhysicalLocations lists device and jack assignments.
	PhysicalLocations []LocationOverrideView `json:"physical_locations,omitempty"`
	// ProbeOptOuts lists per-listener probing restrictions.
	ProbeOptOuts []ProbeOptOutView `json:"probe_opt_outs,omitempty"`
	// AssetTiers lists host value assignments.
	AssetTiers []AssetTierOverrideView `json:"asset_tiers,omitempty"`
	// ExportYAML contains the effective declarative configuration.
	ExportYAML string `json:"export_yaml,omitempty"`
}

// OverridesCounts summarizes the effective decisions.
type OverridesCounts struct {
	// Total counts all effective overrides.
	Total int `json:"total"`
	// Risks counts action dispositions.
	Risks int `json:"risks"`
	// Accepted counts active accepted risks.
	Accepted int `json:"accepted"`
	// FalsePositive counts active false positives.
	FalsePositive int `json:"false_positive"`
	// Drifted counts risks with worsening evidence.
	Drifted int `json:"drifted"`
	// Inactive counts risks with no current evidence.
	Inactive int `json:"inactive"`
	// PhysicalLocations counts device and jack assignments.
	PhysicalLocations int `json:"physical_locations"`
	// ProbeOptOuts counts per-listener probing restrictions.
	ProbeOptOuts int `json:"probe_opt_outs"`
	// AssetTiers counts asset value assignments.
	AssetTiers int `json:"asset_tiers"`
	// FromUI counts dashboard-owned decisions.
	FromUI int `json:"from_ui"`
	// FromConfig counts configuration-owned decisions.
	FromConfig int `json:"from_config"`
}

// RiskOverrideView relates an action disposition to current and original evidence.
type RiskOverrideView struct {
	// ID identifies the assessed action.
	ID string `json:"id"`
	// Disposition records the operator's assessment.
	Disposition string `json:"disposition"`
	// Reason explains the assessment.
	Reason string `json:"reason,omitempty"`
	// Source identifies the owner of the decision.
	Source string `json:"source"`
	// CreatedAt records when the dashboard decision was first saved.
	CreatedAt time.Time `json:"created_at,omitzero"`
	// Status reports whether the decision is pending, active, drifted or inactive.
	Status string `json:"status"`
	// DriftReasons describes the observed regressions.
	DriftReasons []string `json:"drift_reasons,omitempty"`
	// EffectiveBaseline records the evidence used for comparison.
	EffectiveBaseline *overrides.DriftBaseline `json:"effective_baseline,omitempty"`
	// ObservedBaseline records the current evidence.
	ObservedBaseline *overrides.DriftBaseline `json:"observed_baseline,omitempty"`
	// MatchedIDs lists the observed action and bundle members.
	MatchedIDs []string `json:"matched_ids,omitempty"`
	// EntityID links to the current dashboard entity.
	EntityID string `json:"entity_id,omitempty"`
	// DeviceName identifies the affected device.
	DeviceName string `json:"device_name,omitempty"`
	// IP identifies the affected address.
	IP string `json:"ip,omitempty"`
	// PortLabel identifies the affected port.
	PortLabel string `json:"port_label,omitempty"`
	// RuleID identifies the check or advisory.
	RuleID string `json:"rule_id,omitempty"`
	// Title describes the assessed finding or remedy.
	Title string `json:"title,omitempty"`
}

// LocationOverrideView describes a physical assignment and its inferred placement.
type LocationOverrideView struct {
	// Device selects the device by MAC or name.
	Device string `json:"device"`
	// Port selects a jack or zero for the whole device.
	Port int `json:"port,omitempty"`
	// Location identifies the assigned indoor or outdoor location.
	Location string `json:"location"`
	// Reason explains the operator's decision.
	Reason string `json:"reason,omitempty"`
	// Source identifies the owner of the decision.
	Source string `json:"source"`
	// CreatedAt records when the dashboard decision was first saved.
	CreatedAt time.Time `json:"created_at,omitzero"`
	// EntityID links to the current dashboard entity.
	EntityID string `json:"entity_id,omitempty"`
	// DeviceName identifies the affected device.
	DeviceName string `json:"device_name,omitempty"`
	// PortLabel identifies the affected port.
	PortLabel string `json:"port_label,omitempty"`
	// AutoLocation identifies the inferred indoor or outdoor location.
	AutoLocation string `json:"auto_location,omitempty"`
}

// ProbeOptOutView describes the probing restriction for one listener.
type ProbeOptOutView struct {
	// Host selects the host by MAC, controller ID or IP.
	Host string `json:"host"`
	// Transport identifies the listener protocol.
	Transport string `json:"transport"`
	// Port identifies the listener port.
	Port int `json:"port"`
	// Mode selects the probing restriction.
	Mode string `json:"mode"`
	// Reason explains the operator's decision.
	Reason string `json:"reason,omitempty"`
	// Source identifies the owner of the decision.
	Source string `json:"source"`
	// CreatedAt records when the dashboard decision was first saved.
	CreatedAt time.Time `json:"created_at,omitzero"`
	// EntityID links to the current dashboard entity.
	EntityID string `json:"entity_id,omitempty"`
	// DeviceName identifies the affected device.
	DeviceName string `json:"device_name,omitempty"`
	// IP identifies the affected address.
	IP string `json:"ip,omitempty"`
	// PortLabel identifies the affected port.
	PortLabel string `json:"port_label,omitempty"`
}

// AssetTierOverrideView describes an asset value assignment and its inferred tier.
type AssetTierOverrideView struct {
	// Host selects the host by MAC or controller ID.
	Host string `json:"host"`
	// Tier identifies the assigned asset value.
	Tier string `json:"tier"`
	// Reason explains the operator's decision.
	Reason string `json:"reason,omitempty"`
	// Source identifies the owner of the decision.
	Source string `json:"source"`
	// CreatedAt records when the dashboard decision was first saved.
	CreatedAt time.Time `json:"created_at,omitzero"`
	// EntityID links to the current dashboard entity.
	EntityID string `json:"entity_id,omitempty"`
	// DeviceName identifies the affected device.
	DeviceName string `json:"device_name,omitempty"`
	// IP identifies the affected address.
	IP string `json:"ip,omitempty"`
	// AutoTier identifies the inferred asset value.
	AutoTier string `json:"auto_tier,omitempty"`
}

// RiskOverrideRef identifies an actionable risk and any covering decision.
type RiskOverrideRef struct {
	// ActionID identifies the individual or product remedy.
	ActionID string `json:"action_id"`
	// OverrideID identifies the covering decision.
	OverrideID string `json:"override_id,omitempty"`
	// Disposition records the assessment.
	Disposition string `json:"disposition,omitempty"`
	// Status reports whether the decision is active or drifted.
	Status string `json:"status,omitempty"`
	// Source identifies the owner of the decision.
	Source string `json:"source,omitempty"`
	// DriftReasons describes the regressions that reopened the risk.
	DriftReasons []string `json:"drift_reasons,omitempty"`
}

// overrideDisplay holds live labels used both in the view and when recording an audit entry.
type overrideDisplay struct {
	entityID, deviceName, ip, portLabel, ruleID, title string
}

// overrideTargets resolves selectors and action IDs against a single published view.
type overrideTargets struct {
	pm             *PresentationModel
	hosts, devices map[string]*Entity
	actions        map[string]overrideDisplay
}

// indexOverrideTargets preserves ambiguous selectors as unresolved. A managed device
// that is also a client uses its infrastructure drawer for host-level assignments.
func indexOverrideTargets(pm *PresentationModel, snap *unifi.Snapshot) overrideTargets {
	t := overrideTargets{pm: pm, hosts: make(map[string]*Entity), devices: make(map[string]*Entity), actions: make(map[string]overrideDisplay)}
	if pm == nil || snap == nil {
		return t
	}
	add := func(index map[string]*Entity, key string, ent *Entity) {
		if key == "" || ent == nil {
			return
		}
		if prev, ok := index[key]; ok && (prev == nil || prev.ID != ent.ID && (ent.MAC == "" || prev.MAC != ent.MAC)) {
			index[key] = nil
		} else {
			index[key] = ent
		}
	}
	for _, cl := range snap.Clients {
		ent := pm.Entities[hostEntityID(cl)]
		for _, selector := range append(cl.AllIPs(), cl.ID, cl.MAC) {
			add(t.hosts, overrides.TierKey(selector), ent)
		}
	}
	for _, d := range snap.Devices {
		ent := pm.Entities[devEntityID(d.MAC)]
		for _, selector := range []string{d.ID, d.IP, d.MAC} {
			add(t.hosts, overrides.TierKey(selector), ent)
		}
		add(t.devices, config.CanonicalMAC(d.Name), ent)
		add(t.devices, config.CanonicalMAC(d.MAC), ent)
	}
	for _, id := range slices.Sorted(maps.Keys(pm.Entities)) {
		ent := pm.Entities[id]
		// Product decisions can outlive a bundle shrinking to a single advisory.
		for _, summary := range ent.ExactCVEs {
			for _, host := range []string{cmp.Or(ent.MAC, ent.controllerID), summary.Product.HostIP} {
				if host == "" {
					continue
				}
				d := t.display(ent)
				d.title = summary.Product.Label
				t.actions[overrides.RiskKey("act:patch-product:"+blast.ProductSlug(summary.Product.Label)+":"+host)] = d
				for _, cveID := range summary.TopCVEs {
					d.ruleID = cveID
					t.actions[overrides.RiskKey("act:patch:"+cveID+":"+host)] = d
				}
			}
		}
		for _, r := range ent.Reasons {
			if r.ActionID == "" || r.Secondary && ent.Kind != "port" {
				continue
			}
			d := t.display(ent)
			d.ruleID, d.title = r.Ref, r.Title
			if r.Port > 0 && ent.Kind != "port" {
				d.portLabel = fmt.Sprintf("%s/%d", r.Transport, r.Port)
			}
			t.actions[overrides.RiskKey(r.ActionID)] = d
			if r.Kind == "check" {
				host := cmp.Or(ent.MAC, ent.controllerID, d.ip)
				t.actions[overrides.RiskKey("act:check:"+r.Ref+":"+host+":"+d.portLabel)] = d
			}
		}
	}
	if pm.Blast != nil {
		addAction := func(a blast.Action) {
			key := overrides.RiskKey(a.ID)
			d := t.actions[key]
			if d.entityID == "" {
				for _, member := range a.BundledActions {
					if md := t.actions[overrides.RiskKey(member)]; md.entityID != "" {
						d = md
						break
					}
				}
				if d.entityID == "" && len(a.AffectedAssets) == 1 {
					d = t.display(t.hosts[overrides.TierKey(a.AffectedAssets[0])])
				}
				d.title = a.Title
			}
			t.actions[key] = d
		}
		for _, a := range pm.Blast.Actions {
			addAction(a)
		}
		for _, row := range pm.Blast.SuppressedActions {
			addAction(row.Action)
		}
	}
	for _, flow := range pm.WANFlows {
		if flow.ActionID == "" {
			continue
		}
		key := overrides.RiskKey(flow.ActionID)
		d := t.actions[key]
		if d.entityID == "" {
			if ent := pm.Entities[flow.TargetID]; ent != nil {
				d = t.display(ent)
			} else if flow.TargetIP != "" {
				d = t.display(t.hosts[overrides.TierKey(flow.TargetIP)])
			}
			d.deviceName = cmp.Or(d.deviceName, flow.TargetName)
			d.ip = cmp.Or(d.ip, flow.TargetIP)
		}
		d.title = cmp.Or(d.title, flow.RuleName)
		d.portLabel = cmp.Or(d.portLabel, flow.Label)
		t.actions[key] = d
	}
	return t
}

// display uses the parent device name and controller label for a physical jack.
func (t overrideTargets) display(ent *Entity) overrideDisplay {
	if ent == nil {
		return overrideDisplay{}
	}
	d := overrideDisplay{entityID: ent.ID, deviceName: ent.Label, ip: ent.IP}
	if d.ip == "" && len(ent.IPv6) > 0 {
		d.ip = ent.IPv6[0]
	}
	if ent.Kind == "port" {
		d.portLabel = cmp.Or(ent.Subtitle, ent.Label)
		if parent := t.pm.Entities[ent.DeviceID]; parent != nil {
			d.deviceName, d.ip = parent.Label, parent.IP
		}
	}
	return d
}

// assessedTarget uses the observed backend when a publication has a single target.
// This also identifies offline backends and publications that have no ranked action.
func (t overrideTargets) assessedTarget(id string, observed *overrides.DriftBaseline) overrideDisplay {
	d := t.actions[overrides.RiskKey(id)]
	if observed == nil || len(observed.Targets) != 1 {
		return d
	}
	target := observed.Targets[0]
	i := strings.LastIndexByte(target, ':')
	if i < 0 {
		return d
	}
	ip, err := netip.ParseAddr(target[:i])
	if err != nil {
		return d
	}
	d.ip, d.portLabel = ip.String(), target[i+1:]
	if ent := t.hosts[ip.Unmap().String()]; ent != nil && d.entityID == "" {
		d.entityID, d.deviceName = ent.ID, ent.Label
	}
	return d
}

// location resolves the physical jack separately from its parent so offline jacks retain their audit label.
func (t overrideTargets) location(device string, port int) (*Entity, overrideDisplay) {
	ent := t.devices[config.CanonicalMAC(device)]
	if ent != nil && port > 0 {
		parent := ent
		ent = t.pm.Entities[portEntityID(parent.MAC, port)]
		if ent == nil {
			return nil, overrideDisplay{deviceName: parent.Label}
		}
	}
	return ent, t.display(ent)
}

// riskRef also resolves a member through the active or drifted decision on its bundle.
func riskRef(id string, merged overrides.Merged, eval *overrides.RiskEvaluation) RiskOverrideRef {
	ref := RiskOverrideRef{ActionID: id}
	if eval != nil && id != "" {
		if v, ok := eval.ActiveRule(id); ok {
			ref.setRule(v.Rule, v.Status, nil)
		} else if owner, reasons, ok := eval.DriftedInfo(id); ok {
			r, _ := merged.FindRisk(owner)
			ref.setRule(r, overrides.RiskStatusDrifted, reasons)
		}
	}
	return ref
}

// findingRiskRef also resolves findings covered through their underlying
// evidence, such as a forward whose every listener is covered independently.
func findingRiskRef(id, key string, merged overrides.Merged, eval *overrides.RiskEvaluation) RiskOverrideRef {
	ref := riskRef(id, merged, eval)
	if eval != nil && ref.Status == "" && key != "" {
		if v, covered := eval.FindingRule(key); covered {
			ref.Status = string(overrides.RiskStatusActive)
			if v != nil {
				ref.setRule(v.Rule, v.Status, v.DriftReasons)
			}
		}
	}
	return ref
}

func (ref *RiskOverrideRef) setRule(r overrides.RiskOverride, status overrides.RiskStatus, reasons []string) {
	ref.OverrideID, ref.Disposition, ref.Source = r.ID, string(r.Disposition), string(r.Source)
	ref.Status, ref.DriftReasons = string(status), reasons
}

// patchAction selects the individual advisory for a single match and the product remedy for a rollup.
func patchAction(s cve.ProductSummary, host string) string {
	if s.TotalCVEs == 1 && len(s.TopCVEs) == 1 {
		return "act:patch:" + s.TopCVEs[0] + ":" + host
	}
	return "act:patch-product:" + blast.ProductSlug(s.Product.Label) + ":" + host
}

// attachAssetOverrides resolves both tiers against identical observations and attaches
// per-listener decisions using the same host identities as the probe planner.
func attachAssetOverrides(pm *PresentationModel, snap *unifi.Snapshot, profiles []probe.HostProfile, base config.NetworkConfig, merged overrides.Merged) {
	auto, _ := classify.ResolveAssets(snap, profiles, nil)
	eff := auto
	if len(merged.AssetTiers) > 0 || len(base.Assets) > 0 {
		eff, _ = classify.ResolveAssets(snap, profiles, overrides.EffectiveNetworkConfig(base, merged).Assets)
	}
	attach := func(ent *Entity, cl unifi.Client) {
		if ent == nil {
			return
		}
		key := blastHostKey(cl)
		ent.AutoAssetTier = string(cmp.Or(auto[key].Tier, classify.TierMedium))
		ent.AssetTier = string(cmp.Or(eff[key].Tier, classify.TierMedium))
		ent.AssetTierSource = ""
		if r, ok := merged.FindAssetTier(key); ok && eff[key].Override && r.Tier == ent.AssetTier {
			ent.AssetTierSource = string(r.Source)
		}
		rules := merged.ProbeOptOutsForClient(cl)
		for i := range ent.Services {
			s := &ent.Services[i]
			s.ProbeOptOutMode, s.ProbeOptOutSource = "", ""
			for _, r := range rules {
				if r.Transport == s.Transport && r.Port == s.Port {
					s.ProbeOptOutMode, s.ProbeOptOutSource = r.Mode, string(r.Source)
					break
				}
			}
		}
	}
	for _, cl := range snap.Clients {
		attach(pm.Entities[hostEntityID(cl)], cl)
	}
	for _, d := range snap.Devices {
		attach(pm.Entities[devEntityID(d.MAC)], unifi.Client{ID: d.ID, MAC: d.MAC, IP: d.IP})
	}
}

// attachAutoSides evaluates the same perimeter rules as the physical blueprint,
// retaining disabled-jack declarations when removing location assignments.
func attachAutoSides(pm *PresentationModel, snap *unifi.Snapshot, base config.NetworkConfig, merged overrides.Merged) {
	base.ExternalDevices, base.InternalDevices = nil, nil
	base.PhysicalPorts = slices.DeleteFunc(slices.Clone(base.PhysicalPorts), func(p config.PhysicalPortRule) bool { return p.Location() != "" })
	setSide := func(ent *Entity, outside bool, mac, name string, port int) {
		if ent == nil {
			return
		}
		ent.AutoSide = "inside"
		if outside {
			ent.AutoSide = "outside"
		}
		r, ok := merged.FindLocation(mac, port)
		if !ok {
			r, _ = merged.FindLocation(name, port)
		}
		ent.LocationOverrideSource = string(r.Source)
		if r.Source == overrides.SourceUI {
			ent.ZoneSource = string(r.Source)
		} else if port > 0 && ent.ZoneSource == "config" && r.Source == "" && ent.PortZone != "unused" {
			// A configured zone with no jack assignment comes from the device.
			// An unused jack has its own YAML rule even though it has no location.
			if device := pm.Entities[ent.DeviceID]; device != nil && device.LocationOverrideSource == string(overrides.SourceUI) {
				ent.ZoneSource = device.LocationOverrideSource
			}
		}
	}
	for _, d := range snap.Devices {
		outside, _ := risk.ClassifyDevicePerimeter(d, base)
		setSide(pm.Entities[devEntityID(d.MAC)], outside, d.MAC, d.Name, 0)
	}
	for i := range pm.Physical {
		row := &pm.Physical[i]
		if ent := pm.Entities[row.DeviceID]; ent != nil {
			row.ZoneSource = ent.ZoneSource
		}
	}
	switches, _, _ := risk.AnalyzeSwitchPorts(snap, base, nil, nil)
	for _, sw := range switches {
		for _, p := range sw.Ports {
			setSide(pm.Entities[portEntityID(sw.MAC, p.PortIdx)], physicalPortSide(sw, p) == "outside", sw.MAC, sw.Name, p.PortIdx)
		}
	}
}

// exactCVEReason builds the host verdict reason for an exact product rollup.
func exactCVEReason(id string, s cve.ProductSummary) Reason {
	ver := strings.TrimSpace(s.Product.Label + " " + s.Product.Version)
	fix := "Upgrade to patched release"
	if s.MinFixedVersion != "" {
		fix = "Upgrade to >= " + s.MinFixedVersion
	}
	return Reason{ID: id, State: VerdictExposed, Kind: "cve", Ref: strings.Join(s.TopCVEs, ", "),
		Title: fmt.Sprintf("%s: %d exact CVE(s) (max CVSS %.1f)", ver, s.TotalCVEs, s.MaxCVSS), Severity: s.MaxSeverity.String(), Expected: fix, Observed: ver,
		Evidence: fmt.Sprintf("%s matched %d exact CVE(s)%s: %s", ver, s.TotalCVEs, formatKEV(s.KEVCount), strings.Join(s.TopCVEs, ", ")), Remediation: fix, Source: "nvd-cve"}
}

// attachRiskRefs relates exact product rollups and their reasons to the same patch
// decision, including an IP-keyed assessment made before its MAC was known. Advisory counts
// and the reason of a partly covered rollup include only open advisories.
func attachRiskRefs(ent *Entity, merged overrides.Merged, eval *overrides.RiskEvaluation) {
	ent.ExactCVECount = 0
	ent.PotCVECount = 0
	for _, s := range ent.PotentialCVEs {
		open, _ := eval.OpenProduct(s)
		ent.PotCVECount += open.TotalCVEs
	}
	cveReasons := make(map[string]RiskOverrideRef, len(ent.ExactCVEs))
	summaries := make(map[string]cve.ProductSummary, len(ent.ExactCVEs))
	for i, s := range ent.ExactCVEs {
		host := cmp.Or(ent.MAC, ent.controllerID, s.Product.HostIP)
		hostKeys := append([]string{host, s.Product.HostIP}, ent.exactCVEAliases[i]...)
		actionID := patchAction(s, host)
		ref := riskRef(actionID, merged, eval)
		if ref.Status == "" && eval != nil {
			productID := "act:patch-product:" + blast.ProductSlug(s.Product.Label) + ":"
			aliases := []string{productID + host}
			for _, ip := range hostKeys[1:] {
				if ip != "" {
					aliases = append(aliases, patchAction(s, ip), productID+ip)
				}
			}
			for _, id := range aliases {
				if alt := riskRef(id, merged, eval); alt.Status != "" {
					ref = alt
					ref.ActionID = actionID
					break
				}
			}
		}
		if ent.CVEOverrides == nil {
			ent.CVEOverrides = make(map[string]RiskOverrideRef)
		}
		open, rule := eval.OpenProduct(s, ent.exactCVEAliases[i]...)
		if rule != nil {
			ref.setRule(rule.Rule, rule.Status, nil)
		} else if ref.Status == string(overrides.RiskStatusActive) {
			ref = RiskOverrideRef{ActionID: actionID}
		}
		ent.ExactCVECount += open.TotalCVEs
		ent.CVEOverrides[s.Product.Label] = ref
		id := fmt.Sprintf("cve-exact:%s/%d", ent.ID, i)
		cveReasons[id] = ref
		if open.TotalCVEs != 0 {
			s = open
		}
		summaries[id] = s
	}
	for i := range ent.Reasons {
		r := &ent.Reasons[i]
		ref, ok := cveReasons[r.ID]
		if !ok {
			ref = findingRiskRef(r.ActionID, r.findingKey, merged, eval)
		} else {
			*r = exactCVEReason(r.ID, summaries[r.ID])
		}
		r.ActionID, r.OverrideID, r.OverrideDisposition = ref.ActionID, ref.OverrideID, ref.Disposition
		r.OverrideStatus, r.OverrideSource, r.DriftReasons = ref.Status, ref.Source, ref.DriftReasons
	}
}

// AttachOverrides enriches assessment drawers and publishes the effective override
// inventory. Static exports use the same evidence and labels as the live dashboard.
func AttachOverrides(pm *PresentationModel, snap *unifi.Snapshot, baseNetCfg config.NetworkConfig, profiles []probe.HostProfile, merged overrides.Merged, eval *overrides.RiskEvaluation, writable bool) {
	if pm == nil {
		return
	}
	if snap != nil {
		attachAssetOverrides(pm, snap, profiles, baseNetCfg, merged)
		attachAutoSides(pm, snap, baseNetCfg, merged)
	}
	for _, ent := range pm.Entities {
		attachRiskRefs(ent, merged, eval)
	}
	for i := range pm.WANFlows {
		flow := &pm.WANFlows[i]
		if flow.ActionID == "" && flow.findingKey == "" {
			continue
		}
		ref := findingRiskRef(flow.ActionID, flow.findingKey, merged, eval)
		flow.Override = &ref
		if !flow.Expected && flow.Kind != "coverage" {
			switch {
			case ref.Status == "active":
				flow.State = VerdictOK
			case flow.State == VerdictUnknown:
				// Inactive overrides leave incomplete WAN coverage visible.
				continue
			case flow.Kind == "firewall" || sevStrRank(flow.Severity) >= sevStrRank("high"):
				flow.State = VerdictExposed
			default:
				flow.State = VerdictReview
			}
		}
	}
	if snap != nil || len(pm.Entities) > 0 || len(pm.WANFlows) > 0 {
		pm.refreshPosture()
	}
	targets := indexOverrideTargets(pm, snap)
	v := &OverridesView{Writable: writable}
	v.ExportYAML, _ = overrides.ExportYAML(merged)
	c := &v.Counts
	c.Risks, c.PhysicalLocations, c.ProbeOptOuts, c.AssetTiers = len(merged.Risks), len(merged.PhysicalLocations), len(merged.ProbeOptOuts), len(merged.AssetTiers)
	c.Total = c.Risks + c.PhysicalLocations + c.ProbeOptOuts + c.AssetTiers
	evaluated := make(map[string]overrides.EvaluatedRisk)
	defaultStatus := "pending"
	if eval != nil {
		for _, r := range eval.Rules {
			evaluated[overrides.RiskKey(r.Rule.ID)] = r
		}
		c.Accepted, c.FalsePositive, c.Drifted = eval.AcceptedCount, eval.FalsePosCount, eval.DriftedCount
		c.Inactive = eval.InactiveCount
		defaultStatus = string(overrides.RiskStatusInactive)
	}
	count := func(source overrides.Source) {
		if source == overrides.SourceConfig {
			c.FromConfig++
		} else {
			c.FromUI++
		}
	}
	for _, r := range merged.Risks {
		count(r.Source)
		key := overrides.RiskKey(r.ID)
		ev := evaluated[key]
		d := targets.assessedTarget(r.ID, ev.Observed)
		v.Risks = append(v.Risks, RiskOverrideView{
			ID: r.ID, Disposition: string(r.Disposition), Reason: r.Reason, Source: string(r.Source), CreatedAt: r.CreatedAt,
			Status: cmp.Or(string(ev.Status), defaultStatus), EffectiveBaseline: cmp.Or(ev.Effective, r.Baseline),
			ObservedBaseline: ev.Observed, DriftReasons: ev.DriftReasons, MatchedIDs: ev.MatchedIDs,
			EntityID: d.entityID, DeviceName: cmp.Or(d.deviceName, r.DeviceName), IP: cmp.Or(d.ip, r.IP),
			PortLabel: cmp.Or(d.portLabel, r.PortLabel), RuleID: cmp.Or(d.ruleID, r.RuleID), Title: cmp.Or(d.title, r.Title),
		})
	}
	for _, r := range merged.PhysicalLocations {
		count(r.Source)
		ent, d := targets.location(r.Device, r.Port)
		loc := LocationOverrideView{Device: r.Device, Port: r.Port, Location: r.Location, Reason: r.Reason, Source: string(r.Source), CreatedAt: r.CreatedAt,
			EntityID: d.entityID, DeviceName: cmp.Or(d.deviceName, r.DeviceName), PortLabel: cmp.Or(d.portLabel, r.PortLabel)}
		if ent != nil {
			switch ent.AutoSide {
			case "inside":
				loc.AutoLocation = "indoor"
			case "outside":
				loc.AutoLocation = "outdoor"
			}
		}
		v.PhysicalLocations = append(v.PhysicalLocations, loc)
	}
	for _, r := range merged.ProbeOptOuts {
		count(r.Source)
		d := targets.display(targets.hosts[overrides.TierKey(r.Host)])
		v.ProbeOptOuts = append(v.ProbeOptOuts, ProbeOptOutView{
			Host: r.Host, Transport: r.Transport, Port: r.Port, Mode: r.Mode, Reason: r.Reason, Source: string(r.Source), CreatedAt: r.CreatedAt,
			EntityID: d.entityID, DeviceName: cmp.Or(d.deviceName, r.DeviceName), IP: cmp.Or(d.ip, r.IP), PortLabel: cmp.Or(r.PortLabel, fmt.Sprintf("%s/%d", r.Transport, r.Port)),
		})
	}
	for _, r := range merged.AssetTiers {
		count(r.Source)
		ent := targets.hosts[overrides.TierKey(r.Host)]
		d := targets.display(ent)
		tier := AssetTierOverrideView{Host: r.Host, Tier: r.Tier, Reason: r.Reason, Source: string(r.Source), CreatedAt: r.CreatedAt,
			EntityID: d.entityID, DeviceName: cmp.Or(d.deviceName, r.DeviceName), IP: cmp.Or(d.ip, r.IP)}
		if ent != nil {
			tier.AutoTier = ent.AutoAssetTier
		}
		v.AssetTiers = append(v.AssetTiers, tier)
	}
	pm.Overrides = v
}
