// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package overrides

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/karalabe/uniblue/internal/blast"
	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/cve"
	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/unifi"
)

// RiskStatus describes whether a decision still covers the observed risk.
type RiskStatus string

const (
	// RiskStatusActive indicates a live match within its original baseline.
	RiskStatusActive RiskStatus = "active"
	// RiskStatusDrifted indicates that worsening evidence requires another assessment.
	RiskStatusDrifted RiskStatus = "drifted"
	// RiskStatusInactive indicates that the target was absent from the scan.
	RiskStatusInactive RiskStatus = "inactive"
)

// EvaluatedRisk relates an operator decision to its original and current evidence.
type EvaluatedRisk struct {
	// Rule identifies the effective decision after merging both sources.
	Rule RiskOverride `json:"rule"`
	// Status determines whether the rule can silence alerts and graph edges.
	Status RiskStatus `json:"status"`
	// Observed holds the evidence from this scan, when present.
	Observed *DriftBaseline `json:"observed_baseline,omitempty"`
	// Effective holds the baseline against which this decision was evaluated.
	Effective *DriftBaseline `json:"effective_baseline,omitempty"`
	// DriftReasons explains each regression in a stable order.
	DriftReasons []string `json:"drift_reasons,omitempty"`
	// MatchedIDs identifies the action and individual members observed in this scan.
	MatchedIDs []string `json:"matched_ids,omitempty"`
}

// EvaluateInput collects evidence from a single scan before suppression.
type EvaluateInput struct {
	// Merged contains the resolved operator decisions.
	Merged Merged
	// Snapshot supplies host identities and configured public routes.
	Snapshot *unifi.Snapshot
	// Profiles supplies service versions and client certificate observations.
	Profiles []probe.HostProfile
	// Findings contains the underlying check evidence.
	Findings []checks.Finding
	// Report supplies scored findings and controller posture checks.
	Report risk.Report
	// Blast supplies ranked actions and route witnesses.
	Blast blast.Report
	// CVEMatches identifies vulnerabilities on observed products.
	CVEMatches []cve.Match
	// PrevBaselines preserves first-seen observations across cycles.
	PrevBaselines map[string]risk.OverrideBaseline
	// KnownOwners maps offline WAN backend addresses to their last known MAC.
	KnownOwners map[string]string
}

// RiskEvaluation is the shared decision for the action queue, traversal and alerts.
type RiskEvaluation struct {
	// Rules contains each decision in merged order, including offline targets.
	Rules []EvaluatedRisk `json:"rules"`
	// NextBaselines holds evidence that must survive a restart.
	NextBaselines map[string]risk.OverrideBaseline `json:"-"`
	// AcceptedCount counts active accept decisions.
	AcceptedCount int `json:"accepted_count"`
	// FalsePosCount counts active false positive decisions.
	FalsePosCount int `json:"false_positive_count"`
	// DriftedCount counts decisions whose evidence worsened.
	DriftedCount int `json:"drifted_count"`
	// InactiveCount counts decisions without live evidence.
	InactiveCount int `json:"inactive_count"`

	activeByAction     map[string]*EvaluatedRisk
	driftedByAction    map[string]*EvaluatedRisk
	suppressedFindings map[string]*EvaluatedRisk
	// Each covered advisory is present, with its individual patch decision if one exists.
	suppressedCVEs map[[3]string]map[string]*EvaluatedRisk
	knownOwners    map[string]string
}

// baselineFor gives a sidecar decision its own baseline and a declaration its
// persisted baseline. A shadowed sidecar decision can seed a new declaration.
func baselineFor(r RiskOverride, saved map[string]risk.OverrideBaseline) *DriftBaseline {
	if r.Source != SourceUI || r.Baseline == nil {
		if b, ok := saved[RiskKey(r.ID)]; ok {
			b = b.Clone()
			return &b
		}
	}
	return r.Baseline
}

// capture collects current evidence for id, including surviving bundle members
// that still serve id's scope when a bundle shrinks below the two-member threshold.
func (o observations) capture(id string, base *DriftBaseline) *DriftBaseline {
	key := RiskKey(id)
	var cur evidence
	if direct := o[key]; direct != nil {
		cur.add(direct.DriftBaseline)
		cur.versions = append(cur.versions, direct.versions...)
		cur.MemberIDs = slices.Clone(direct.MemberIDs)
	}
	if len(cur.MemberIDs) == 0 && base != nil {
		for _, member := range base.MemberIDs {
			if k := RiskKey(member); o[k] != nil && o.serves(k, key) {
				cur.MemberIDs = append(cur.MemberIDs, k)
			}
		}
		cur.MemberIDs = sortedUnique(cur.MemberIDs)
	}
	if o[key] == nil && len(cur.MemberIDs) == 0 {
		return nil
	}
	for _, member := range cur.MemberIDs {
		m := o[member]
		cur.add(m.DriftBaseline)
		cur.versions = append(cur.versions, m.versions...)
	}
	cur.CVEIDs = sortedUnique(cur.CVEIDs)
	cur.Targets = sortedUnique(cur.Targets)
	cur.Version = strings.Join(sortedUnique(cur.versions), ", ")
	// Keep severity at least as high as the priority's inherent severity so a
	// disappearing lower-severity finding never causes a spurious upward jump.
	if p := risk.ActionPrioritySeverity(cur.Priority); cur.Priority != "" && (cur.Severity == "" || p > severity(cur.Severity)) {
		cur.Severity = p.String()
	}
	return &cur.DriftBaseline
}

// CaptureBaseline collects the current evidence for a new or existing decision.
func CaptureBaseline(actionID string, in EvaluateInput) *DriftBaseline {
	r, _ := in.Merged.FindRisk(actionID)
	r.ID = actionID
	return collectObservations(in, scanTargets(in.Snapshot, in.KnownOwners)).capture(actionID, baselineFor(r, in.PrevBaselines))
}

// additions compares identifiers case-insensitively while retaining canonical output.
func additions(base, cur []string, normalize func(string) string) []string {
	known := make(map[string]bool, len(base))
	for _, v := range base {
		known[normalize(v)] = true
	}
	var added []string
	for _, v := range cur {
		k := normalize(v)
		if !known[k] {
			added = append(added, k)
			known[k] = true
		}
	}
	slices.Sort(added)
	return added
}

// coversTarget reports whether the baseline target descriptor ("host:proto/ports")
// already covers cur so tightening a protocol or port range is never treated as drift.
// Hosts and negated selectors only match exactly.
func coversTarget(base, cur string) bool {
	split := func(s string) (host, proto, ports string) {
		i := strings.LastIndexByte(s, ':')
		if i < 0 {
			return s, "", ""
		}
		proto, ports, _ = strings.Cut(s[i+1:], "/")
		return s[:i], proto, ports
	}
	span := func(s string) (int, int, bool) {
		if s == "any" {
			return 1, 65535, true
		}
		lo, hi, ranged := strings.Cut(s, "-")
		a, err1 := strconv.Atoi(lo)
		if !ranged {
			return a, a, err1 == nil && a > 0 && a <= 65535
		}
		b, err2 := strconv.Atoi(hi)
		return a, b, err1 == nil && err2 == nil && a > 0 && b >= a && b <= 65535
	}
	bh, bp, bports := split(strings.ToLower(base))
	ch, cp, cports := split(strings.ToLower(cur))
	if bh != ch || strings.HasPrefix(bp, "!") || strings.HasPrefix(cp, "!") || strings.HasPrefix(bports, "!") || strings.HasPrefix(cports, "!") {
		return false
	}
	if bp != cp && bp != "all" {
		return false
	}
	blo, bhi, ok1 := span(bports)
	clo, chi, ok2 := span(cports)
	return ok1 && ok2 && blo <= clo && chi <= bhi
}

// DetectDrift reports regressions against the evidence the operator originally assessed.
func DetectDrift(actionID string, base, cur DriftBaseline) []string {
	var reasons []string
	if base.Priority != "" && cur.Priority != "" && risk.ActionPriorityRank(cur.Priority) > risk.ActionPriorityRank(base.Priority) {
		reasons = append(reasons, fmt.Sprintf("Priority escalated from %s to %s", base.Priority, cur.Priority))
	}
	if base.Severity != "" && cur.Severity != "" && severity(cur.Severity) > severity(base.Severity) {
		reasons = append(reasons, fmt.Sprintf("Severity increased from %s to %s", base.Severity, cur.Severity))
	}
	if base.ExposureScope != "" && cur.ExposureScope != "" && scopeRanks[cur.ExposureScope] > scopeRanks[base.ExposureScope] {
		reasons = append(reasons, fmt.Sprintf("Exposure widened from %s to %s", base.ExposureScope, cur.ExposureScope))
	}
	if base.MTLSEnforced != nil && *base.MTLSEnforced && cur.MTLSEnforced != nil && !*cur.MTLSEnforced {
		reasons = append(reasons, "Client certificate authentication (mTLS) is no longer enforced")
	}
	cves := additions(base.CVEIDs, cur.CVEIDs, strings.ToUpper)
	if len(cves) > 0 {
		reasons = append(reasons, "New CVE detected: "+strings.Join(cves, ", "))
	}
	id := RiskKey(actionID)
	if (strings.HasPrefix(id, "act:patch:") || strings.HasPrefix(id, "act:patch-product:")) && base.Version != "" && cur.Version != "" && base.Version != cur.Version {
		reasons = append(reasons, fmt.Sprintf("Observed software version changed from %s to %s", base.Version, cur.Version))
	}
	if len(base.Targets) > 0 {
		var added []string
		for _, target := range additions(base.Targets, cur.Targets, strings.ToLower) {
			if !slices.ContainsFunc(base.Targets, func(b string) bool { return coversTarget(b, target) }) {
				added = append(added, target)
			}
		}
		if len(added) > 0 {
			reasons = append(reasons, "Published target changed: "+strings.Join(added, ", "))
		}
	}
	if len(base.MemberIDs) > 0 {
		for _, added := range additions(base.MemberIDs, cur.MemberIDs, RiskKey) {
			if !slices.Contains(cves, patchCVE(added)) {
				reasons = append(reasons, "Bundle gained new item: "+added)
			}
		}
	}
	return reasons
}

// EvaluateRisks evaluates the merged rules once against unsuppressed evidence.
func EvaluateRisks(in EvaluateInput) *RiskEvaluation {
	e := &RiskEvaluation{}
	if len(in.Merged.Risks) == 0 {
		return e
	}
	t := scanTargets(in.Snapshot, in.KnownOwners)
	e.knownOwners = in.KnownOwners
	obs := collectObservations(in, t)
	e.Rules = make([]EvaluatedRisk, len(in.Merged.Risks))
	e.activeByAction = make(map[string]*EvaluatedRisk)
	e.driftedByAction = make(map[string]*EvaluatedRisk)
	e.NextBaselines = make(map[string]risk.OverrideBaseline)
	direct := make(map[string]bool)
	for _, rule := range in.Merged.Risks {
		direct[RiskKey(rule.ID)] = true
	}
	for i, r := range in.Merged.Risks {
		key := RiskKey(r.ID)
		v := &e.Rules[i]
		v.Rule = r.clone()
		v.Effective = baselineFor(v.Rule, in.PrevBaselines)
		v.Observed = obs.capture(key, v.Effective)
		if v.Effective == nil && v.Observed != nil {
			b := v.Observed.Clone()
			v.Effective = &b
		}
		if v.Effective != nil && (r.Source == SourceConfig || r.Baseline == nil) {
			e.NextBaselines[key] = v.Effective.Clone()
		}
		if v.Observed == nil {
			v.Status = RiskStatusInactive
			e.InactiveCount++
			continue
		}
		v.MatchedIDs = slices.Clone(v.Observed.MemberIDs)
		for _, member := range v.Effective.MemberIDs {
			if k := RiskKey(member); obs[k] != nil && obs.serves(k, key) {
				v.MatchedIDs = append(v.MatchedIDs, k)
			}
		}
		if obs[key] != nil {
			v.MatchedIDs = append(v.MatchedIDs, key)
		}
		v.MatchedIDs = sortedUnique(v.MatchedIDs)
		v.DriftReasons = DetectDrift(key, *v.Effective, *v.Observed)
		covered := e.activeByAction
		if len(v.DriftReasons) > 0 {
			v.Status = RiskStatusDrifted
			e.DriftedCount++
			covered = e.driftedByAction
		} else {
			v.Status = RiskStatusActive
			if r.Disposition == DispositionFalsePositive {
				e.FalsePosCount++
			} else {
				e.AcceptedCount++
			}
		}
		covered[key] = v
		for _, member := range v.MatchedIDs {
			if member != key && !direct[member] && obs.serves(member, key) {
				covered[member] = v
			}
		}
	}
	// A check drawer and the Blast queue can address the same listener using
	// different ID forms. Preserve explicit decisions on either spelling.
	for id := range obs {
		alias := riskIdentity(id)
		if alias == id || direct[id] && direct[alias] {
			continue
		}
		// Prefer a direct assessment over inherited bundle membership.
		from, to := id, alias
		if direct[alias] || !direct[id] && e.activeByAction[id] == nil && e.driftedByAction[id] == nil {
			from, to = alias, id
		}
		for _, covered := range []map[string]*EvaluatedRisk{e.activeByAction, e.driftedByAction} {
			if r := covered[from]; r != nil {
				covered[to] = r
			} else {
				delete(covered, to)
			}
		}
	}
	// Findings already in the previous state need removal even on a silent diff.
	e.suppressedFindings = make(map[string]*EvaluatedRisk)
	for _, findings := range [][]checks.Finding{in.Findings, in.Report.Findings} {
		for _, f := range findings {
			if e.coversFinding(t, f) {
				// A finding covered by several independent rules has no single restore target.
				key := risk.StateFindingKey(f)
				if strings.EqualFold(f.CheckID, "UB-UNIFI-PORTFWD") {
					// The finding displays only the first port of a multi-port forward.
					f.Port = 0
				}
				var owner *EvaluatedRisk
				for _, id := range t.findingIDs(f) {
					if v, ok := e.ActiveRule(id); ok {
						if owner != nil && v != owner {
							owner = nil
							break
						}
						owner = v
					}
				}
				e.suppressedFindings[key] = owner
			}
		}
	}
	// Exact CVEs are persisted under the MAC even when the operator selected
	// an individual IP. Remember both identities while the match is available.
	e.suppressedCVEs = make(map[[3]string]map[string]*EvaluatedRisk)
	for _, m := range in.CVEMatches {
		p := m.Product
		if m.Confidence != cve.ConfidenceExact || !e.covers(t.patchIDs(p.HostIP, p.Label, m.Record.ID)) {
			continue
		}
		hosts := t.hosts(p.HostIP)
		var patch *EvaluatedRisk
		for _, host := range hosts {
			if rule, ok := e.ActiveRule("act:patch:" + m.Record.ID + ":" + host); ok {
				patch = rule
				break
			}
		}
		id := RiskKey(m.Record.ID)
		for _, host := range hosts {
			key := productKey(host, p.Label, p.Version)
			if e.suppressedCVEs[key] == nil {
				e.suppressedCVEs[key] = make(map[string]*EvaluatedRisk)
			}
			if prev := e.suppressedCVEs[key][id]; prev == nil || patch != nil && patch.Rule.ID < prev.Rule.ID {
				e.suppressedCVEs[key][id] = patch
			}
		}
	}
	return e
}

// productKey groups advisories for the same installed version across equivalent host spellings.
func productKey(host, label, version string) [3]string {
	return [3]string{RiskKey(TierKey(host)), RiskKey(label), RiskKey(version)}
}

// ProductCVECoverage counts distinct exact advisories covered by individual patch
// decisions. The lowest rule ID supplies stable display metadata across scans.
func (e *RiskEvaluation) ProductCVECoverage(hostKeys []string, label, version string) (int, *EvaluatedRisk) {
	seen := make(map[string]bool)
	var covering *EvaluatedRisk
	for _, host := range hostKeys {
		for id, rule := range e.suppressedCVEs[productKey(host, label, version)] {
			if rule == nil {
				continue
			}
			seen[id] = true
			if covering == nil || rule.Rule.ID < covering.Rule.ID {
				covering = rule
			}
		}
	}
	return len(seen), covering
}

// ActiveRule returns the active decision covering an action or a live bundle member.
func (e *RiskEvaluation) ActiveRule(actionID string) (*EvaluatedRisk, bool) {
	v, ok := e.activeByAction[RiskKey(actionID)]
	return v, ok
}

// FindingRule returns the active decision covering a state finding key. A suppressed
// finding covered by several independent decisions has no single owning rule.
func (e *RiskEvaluation) FindingRule(key string) (*EvaluatedRisk, bool) {
	r, ok := e.suppressedFindings[key]
	return r, ok
}

// ActiveDisposition returns the disposition and original ID of the covering rule.
func (e *RiskEvaluation) ActiveDisposition(actionID string) (Disposition, string, bool) {
	if v, ok := e.ActiveRule(actionID); ok {
		return v.Rule.Disposition, v.Rule.ID, true
	}
	return "", "", false
}

// DriftedInfo returns the decision and regressions that reactivated an action.
func (e *RiskEvaluation) DriftedInfo(actionID string) (string, []string, bool) {
	if v := e.driftedByAction[RiskKey(actionID)]; v != nil {
		return v.Rule.ID, slices.Clone(v.DriftReasons), true
	}
	return "", nil, false
}

// suppression requires every member to be covered before removing an implicit bundle.
func (e *RiskEvaluation) suppression(a blast.Action) (blast.SuppressedAction, bool) {
	if v, ok := e.ActiveRule(a.ID); ok {
		return blast.SuppressedAction{Action: a, OverrideID: v.Rule.ID, Disposition: string(v.Rule.Disposition), Source: string(v.Rule.Source), Reason: v.Rule.Reason}, true
	}
	if len(a.BundledActions) == 0 {
		return blast.SuppressedAction{}, false
	}
	row := blast.SuppressedAction{Action: a, Disposition: string(DispositionFalsePositive), Source: string(SourceUI)}
	var first *EvaluatedRisk
	for _, member := range a.BundledActions {
		v, ok := e.ActiveRule(member)
		if !ok {
			return blast.SuppressedAction{}, false
		}
		if v.Rule.Disposition == DispositionAccept {
			row.Disposition = string(DispositionAccept)
		}
		if v.Rule.Source == SourceConfig {
			row.Source = string(SourceConfig)
		}
		// Only expose a restorable ID when one decision covers the entire bundle.
		if first == nil {
			first = v
			row.OverrideID, row.Reason = v.Rule.ID, v.Rule.Reason
		} else if first != v {
			row.OverrideID, row.Reason = "", ""
		}
	}
	return row, true
}

// ApplyToBlast suppresses covered remedies and applies active dispositions to their routes.
func (e *RiskEvaluation) ApplyToBlast(rep *blast.Report) {
	if len(e.Rules) == 0 {
		return
	}
	actions := rep.Actions[:0]
	for _, a := range rep.Actions {
		if row, ok := e.suppression(a); ok {
			rep.SuppressedActions = append(rep.SuppressedActions, row)
			continue
		}
		a.OverrideID, a.DriftReasons, _ = e.DriftedInfo(a.ID)
		actions = append(actions, a)
	}
	clear(rep.Actions[len(actions):])
	rep.Actions = actions
	if rep.Simulation != nil {
		rep.Simulation.ApplyRiskDispositions(func(id string) (string, string) {
			d, rule, _ := e.ActiveDisposition(id)
			return string(d), rule
		})
	}
}

// ApplyRisks evaluates the unfiltered report against the previous scan and projects
// those decisions onto the action queue and simulation used by every consumer.
func ApplyRisks(rep *blast.Report, prev *risk.State, in EvaluateInput) *RiskEvaluation {
	in.Blast = *rep
	if prev != nil {
		in.PrevBaselines = prev.RiskOverrideBaselines
		in.KnownOwners = prev.KnownClientIPs
	}
	e := EvaluateRisks(in)
	e.ApplyToBlast(rep)
	return e
}
