// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package overrides

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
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
	// RiskStatusInactive indicates that the decision has no current match or drift.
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
	// KnownOwners maps published proxy and backend addresses to their last known MAC.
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
	// InactiveCount counts decisions without a current match or drift.
	InactiveCount int `json:"inactive_count"`

	activeByAction     map[string]*EvaluatedRisk
	driftedByAction    map[string]*EvaluatedRisk
	suppressedFindings map[string]*EvaluatedRisk
	// Each covered advisory is present, with its individual patch decision if one exists.
	suppressedCVEs map[[3]string]map[string]*EvaluatedRisk
	knownOwners    map[string]string
}

// needsMigration reports whether the saved decision predates owner evidence or lacks
// the target of an unresolved forward.
func needsMigration(id string, b *DriftBaseline) bool {
	return b.EvidenceVersion == 0 || len(b.Targets) == 0 && strings.HasPrefix(RiskKey(id), "act:wan-pf:")
}

// baselineFor prefers a declaration's saved evidence, then the migrated copy of a legacy
// dashboard baseline, then the dashboard baseline itself. It returns the legacy baseline's
// migration key even when a declaration shadows it.
func baselineFor(r RiskOverride, saved map[string]risk.OverrideBaseline) (*DriftBaseline, string) {
	var sidecar string
	if r.Baseline != nil && needsMigration(r.ID, r.Baseline) {
		data, _ := json.Marshal(r.Baseline)
		sidecar = fmt.Sprintf("ui:%s:%x", riskIdentity(r.ID), sha256.Sum256(data))
	}
	if r.Source != SourceUI {
		if b, ok := saved[RiskKey(r.ID)]; ok {
			b = b.Clone()
			return &b, sidecar
		}
	}
	if b, ok := saved[sidecar]; ok && sidecar != "" {
		b = b.Clone()
		return &b, sidecar
	}
	return r.Baseline, sidecar
}

// actionIP returns the literal IP whose owner the action tracks, if it names one.
func (o observations) actionIP(key string) netip.Addr {
	host := risk.ActionClientHost(key)
	if direct := o[key]; direct != nil && direct.addressKey != "" {
		host = direct.addressKey
	}
	ip, _ := netip.ParseAddr(host)
	return ip.Unmap()
}

// capture collects current evidence for id. Surviving bundle members contribute their
// evidence even when the bundle shrinks. Former gateway members contribute only drift evidence.
func (o observations) capture(id string, base *DriftBaseline, t targets) *DriftBaseline {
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
	// A gateway rule can outgrow its service. Keep comparing its publication while
	// it exists, even when the service has no remaining member to suppress.
	if base != nil && strings.HasPrefix(key, "act:wan-service:") {
		seen := make(map[string]bool)
		for _, pub := range base.GatewayPublications {
			ruleID := pub.RuleID
			e := o[ruleID]
			if e == nil || len(e.policies) == 0 {
				// Moving a rule to or from the gateway zone changes its action prefix
				if rule, ok := strings.CutPrefix(ruleID, "act:gateway-routed:"); ok {
					ruleID = "act:gateway-local:" + rule
				} else if rule, ok := strings.CutPrefix(ruleID, "act:gateway-local:"); ok {
					ruleID = "act:gateway-routed:" + rule
				}
				e = o[ruleID]
			}
			_, member := slices.BinarySearch(cur.MemberIDs, ruleID)
			if e != nil && !member && !seen[ruleID] {
				cur.add(DriftBaseline{GatewayPublications: e.GatewayPublications, BackendOwners: e.BackendOwners, AddressConflict: e.AddressConflict})
				seen[ruleID] = true
			}
		}
	}
	if o[key] == nil && len(cur.MemberIDs) == 0 && len(cur.GatewayPublications) == 0 {
		return nil
	}
	// Bind an address the action names to the device that claims it, so a new owner drifts
	if ip := o.actionIP(key); ip.IsValid() {
		addr := ip.String()
		if owner, claimed := t.owners[addr]; claimed && owner != addr {
			cur.AddressOwner = owner
			cur.AddressConflict = cur.AddressConflict || owner == ""
		}
	}
	for _, member := range cur.MemberIDs {
		m := o[member]
		cur.add(m.DriftBaseline)
		cur.versions = append(cur.versions, m.versions...)
	}
	cur.CVEIDs = sortedUnique(cur.CVEIDs)
	cur.EvidenceVersion = 1
	cur.LinkedUnusedPorts = sortedUnique(cur.LinkedUnusedPorts)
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
	t := scanTargets(in.Snapshot, in.KnownOwners)
	base, _ := baselineFor(r, in.PrevBaselines)
	if base != nil {
		// A fresh assessment covers only current members of the service
		base = &DriftBaseline{MemberIDs: base.MemberIDs}
	}
	return collectObservations(in, t).capture(actionID, base, t)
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

// splitTarget lowercases a target and splits it at the last colon, so IPv6 and
// MAC hosts stay whole.
func splitTarget(s string) (host, socket string) {
	s = strings.ToLower(s)
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

// coversTarget reports whether base allows every address, transport, and port of cur.
// Unresolved sockets and opaque host selectors require an exact match.
func coversTarget(base, cur string) bool {
	if strings.HasPrefix(cur, "unresolved:") || strings.HasPrefix(base, "unresolved:") {
		return base == cur
	}
	bh, bs := splitTarget(base)
	ch, cs := splitTarget(cur)
	if bh != ch {
		a, aOK := unifi.IPSelectorBounds(bh)
		b, bOK := unifi.IPSelectorBounds(ch)
		if !aOK || !bOK || !containsIPRange(a, b) {
			return false
		}
	}
	return coversSocket(bs, cs)
}

// coversSocket reports whether a base transport and port range include cur. The all transport
// includes every other, and a negated port list covers only an identical socket.
func coversSocket(base, cur string) bool {
	if base == cur {
		return true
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
	bp, bports, _ := strings.Cut(base, "/")
	cp, cports, _ := strings.Cut(cur, "/")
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
	if len(additions(base.LinkedUnusedPorts, cur.LinkedUnusedPorts, RiskKey)) > 0 {
		reasons = append(reasons, "Port marked unused now has an active link")
	}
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
	// A gateway target stays covered only while one accepted publication of its rule allows its
	// destination, family, and sources together. A negated destination publishes ranges per
	// family, so a socket that only another family published counts as a family change.
	var added, families, sources, configuredFamilies []string
	gatewayTargets := make(map[string]bool)
	// A rule with several destination hosts has no single backend owner to assess
	oldHostByRule := make(map[string]string)
	for _, p := range base.GatewayPublications {
		for _, t := range p.Targets {
			host, _ := splitTarget(t)
			if other, ok := oldHostByRule[p.RuleID]; ok && other != host {
				host = ""
			}
			oldHostByRule[p.RuleID] = host
		}
	}
	narrowedGatewayHosts := make(map[string]bool)
	var unverified bool
	for _, p := range cur.GatewayPublications {
		unverified = unverified || p.DestinationZone == ""
		// A dedicated rule can select another family even when its single address
		// supplies no target in that family
		if strings.HasPrefix(id, "act:wan-service:") && len(p.Targets) == 0 && p.Family != "" &&
			oldHostByRule[p.RuleID] != "" && slices.Contains(cur.MemberIDs, p.RuleID) &&
			!slices.ContainsFunc(base.GatewayPublications, func(old risk.GatewayPublication) bool { return old.RuleID == p.RuleID && old.Family == p.Family }) {
			configuredFamilies = append(configuredFamilies, p.Family)
		}
		for _, target := range p.Targets {
			gatewayTargets[strings.ToLower(target)] = true
			if len(base.GatewayPublications) == 0 {
				continue
			}
			var destination, family, source, missing bool
			var sameSocketFamily, otherSocketFamily bool
			host, socket := splitTarget(target)
			for _, old := range base.GatewayPublications {
				if old.RuleID != p.RuleID {
					continue
				}
				if old.DestinationZone == "" {
					missing = true
					continue
				}
				if old.DestinationZone != p.DestinationZone ||
					!coversNames(old.DestinationMACs, p.DestinationMACs, old.DestinationNegated, p.DestinationNegated) ||
					!coversNames(old.DestinationNetworks, p.DestinationNetworks, old.DestinationNegated, p.DestinationNegated) {
					continue
				}
				_, exact := slices.BinarySearch(old.Targets, target)
				if p.DestinationNegated && old.Family != p.Family {
					otherSocketFamily = otherSocketFamily || exact || slices.ContainsFunc(old.Targets, func(t string) bool {
						_, oldSocket := splitTarget(t)
						return coversSocket(oldSocket, socket)
					})
					continue
				}
				if !exact && !slices.ContainsFunc(old.Targets, func(t string) bool {
					oldHost, oldSocket := splitTarget(t)
					if !coversSocket(oldSocket, socket) {
						return false
					}
					sameSocketFamily = sameSocketFamily || old.Family == p.Family
					// Zone and identity constraints already match. A zone target allows
					// every address within those constraints, including a narrower IP.
					return coversTarget(t, target) || strings.HasPrefix(oldHost, "zone:") &&
						(!old.DestinationNegated || len(old.DestinationMACs)+len(old.DestinationNetworks) > 0)
				}) {
					continue
				}
				destination = true
				if old.Family == p.Family {
					family = true
					if coversNames(old.SourceMACs, p.SourceMACs, old.ExcludeIdentities, p.ExcludeIdentities) &&
						coversNames(old.SourceNetworks, p.SourceNetworks, old.ExcludeIdentities, p.ExcludeIdentities) &&
						coversRanges(old.SourceIPs, p.SourceIPs, func(a, b [2]netip.Addr) bool { return a[1].Less(b[0]) }, containsIPRange) &&
						coversRanges(old.SourcePorts, p.SourcePorts, func(a, b unifi.PortRange) bool { return a.End < b.Start }, func(a, b unifi.PortRange) bool { return a.Start <= b.Start && b.End <= a.End }) {
						source = true
						if oldHostByRule[p.RuleID] != host {
							narrowedGatewayHosts[host] = true
						}
						break
					}
				}
			}
			switch {
			case !source && missing:
				unverified = true
			case !destination && otherSocketFamily && !sameSocketFamily:
				families = append(families, p.Family+" on "+target)
			case !destination:
				added = append(added, target)
			case !family:
				families = append(families, p.Family+" on "+target)
			case !source:
				sources = append(sources, p.Family+" on "+target)
			}
		}
	}
	changedOwner := base.AddressOwner != cur.AddressOwner
	for ip, owner := range cur.BackendOwners {
		if accepted, ok := base.BackendOwners[ip]; ok {
			changedOwner = changedOwner || accepted != owner
		} else if !narrowedGatewayHosts[ip] {
			// A forward can move to another address on its assessed backend
			sameDevice := false
			if strings.HasPrefix(id, "act:wan-pf:") && owner != "" {
				for _, old := range base.BackendOwners {
					sameDevice = sameDevice || old == owner
				}
			}
			changedOwner = changedOwner || !sameDevice
		}
	}
	if base.AddressConflict || cur.AddressConflict || changedOwner {
		reasons = slices.Insert(reasons, 0, "Device at this IP address changed or could not be verified")
	}
	if len(base.GatewayPublications) == 0 && len(gatewayTargets) > 0 {
		reasons = append(reasons, "Saved without gateway source or IP family evidence; review the current rule")
	} else if unverified {
		reasons = append(reasons, "Gateway rule coverage could not be verified")
	}
	for _, target := range additions(base.Targets, cur.Targets, strings.ToLower) {
		// An unresolved forward can acquire its first target token while its recorded
		// backend addresses still match. Legacy baselines can also lack address evidence.
		if strings.HasPrefix(id, "act:wan-pf:") && len(base.Targets) == 0 && strings.HasPrefix(target, "unresolved:") {
			if base.EvidenceVersion == 0 && base.BackendOwners == nil || maps.EqualFunc(base.BackendOwners, cur.BackendOwners, func(_, _ string) bool { return true }) {
				continue
			}
		}
		if !gatewayTargets[target] && !slices.ContainsFunc(base.Targets, func(b string) bool { return coversTarget(b, target) }) {
			added = append(added, target)
		}
	}
	if len(added) > 0 {
		reasons = append(reasons, "Published target changed: "+strings.Join(sortedUnique(added), ", "))
	}
	if len(families) > 0 {
		reasons = append(reasons, "Published IP family changed: "+strings.Join(sortedUnique(families), ", "))
	}
	if len(configuredFamilies) > 0 {
		reasons = append(reasons, "Gateway rule IP family widened to include "+strings.Join(sortedUnique(configuredFamilies), ", "))
	}
	if len(sources) > 0 {
		reasons = append(reasons, "Published source changed: "+strings.Join(sortedUnique(sources), ", "))
	}
	if len(base.MemberIDs) > 0 || base.EvidenceVersion > 0 && strings.HasPrefix(id, "act:wan-service:") {
		for _, added := range additions(base.MemberIDs, cur.MemberIDs, RiskKey) {
			if !slices.Contains(cves, patchCVE(added)) {
				reasons = append(reasons, "Bundle gained new item: "+added)
			}
		}
	} else if strings.HasPrefix(id, "act:wan-service:") && len(cur.MemberIDs) > 0 {
		reasons = append(reasons, "Saved without service membership evidence; review the current rules")
	}
	return reasons
}

// migrateBaseline fills missing evidence from the scan and compares gateway targets in their
// saved format. On drift it returns the original baseline with reasons from the filled copy.
// When an owner is missing, it retains the measured forward target and retries the owner
// on the next scan.
func (o observations) migrateBaseline(key string, base, cur *DriftBaseline) (*DriftBaseline, []string) {
	b := base.Clone()
	if b.AddressOwner == "" {
		b.AddressOwner = cur.AddressOwner
	}
	if b.EvidenceVersion == 0 && b.BackendOwners == nil {
		b.BackendOwners = cur.BackendOwners
	}
	if b.LinkedUnusedPorts == nil {
		b.LinkedUnusedPorts = cur.LinkedUnusedPorts
	}
	if len(b.GatewayPublications) == 0 && len(cur.GatewayPublications) > 0 {
		var legacy []string
		for _, id := range append(slices.Clone(cur.MemberIDs), key) {
			if e := o[id]; e != nil {
				if len(e.policies) == 0 {
					legacy = append(legacy, e.Targets...)
				}
				for _, p := range e.policies {
					legacy = append(legacy, legacyGatewayTargets(p)...)
				}
			}
		}
		if !slices.Equal(sortedUnique(legacy), sortedUnique(slices.Clone(b.Targets))) {
			projected := *cur
			projected.Targets, projected.GatewayPublications = legacy, nil
			reasons := DetectDrift(key, b, projected)
			if len(reasons) == 0 {
				reasons = []string{"Saved without gateway source or IP family evidence; review the current rule"}
			}
			return base, reasons
		}
		b.Targets, b.GatewayPublications = cur.Targets, cur.GatewayPublications
	}
	if reasons := DetectDrift(key, b, *cur); len(reasons) != 0 {
		return base, reasons
	}
	if len(b.Targets) == 0 && strings.HasPrefix(key, "act:wan-pf:") {
		b.Targets = slices.Clone(cur.Targets)
	}
	// Retry when a later scan can identify the owner of each newly tracked address
	if b.AddressOwner == "" && o.actionIP(key).IsValid() {
		return base, nil
	}
	if base.BackendOwners == nil {
		for _, owner := range b.BackendOwners {
			if owner == "" {
				if len(base.Targets) == 0 && len(b.Targets) > 0 && strings.HasPrefix(key, "act:wan-pf:") {
					b.BackendOwners = nil
					return &b, nil
				}
				return base, nil
			}
		}
	}
	b.EvidenceVersion = cur.EvidenceVersion
	return &b, nil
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
		base, sidecar := baselineFor(v.Rule, in.PrevBaselines)
		v.Effective = base
		v.Observed = obs.capture(key, v.Effective, t)
		if r.Source != SourceUI && v.Effective == nil && v.Observed != nil {
			b := v.Observed.Clone()
			v.Effective = &b
		}
		if v.Effective != nil && v.Observed != nil {
			if needsMigration(key, v.Effective) {
				v.Effective, v.DriftReasons = obs.migrateBaseline(key, v.Effective, v.Observed)
			} else {
				v.DriftReasons = DetectDrift(key, *v.Effective, *v.Observed)
			}
		}
		if r.Source != SourceUI && v.Effective != nil {
			e.NextBaselines[key] = v.Effective.Clone()
		}
		// Keep the dashboard's migrated evidence in state even when a declaration supplies the
		// active baseline, so removing the declaration restores the dashboard's own assessment
		if sidecar != "" {
			b := v.Effective
			if r.Source != SourceUI {
				b = v.Rule.Baseline
				if saved, ok := in.PrevBaselines[sidecar]; ok {
					b = &saved
				}
				if needsMigration(key, b) {
					if cur := obs.capture(key, b, t); cur != nil {
						b, _ = obs.migrateBaseline(key, b, cur)
					}
				}
			}
			if b.EvidenceVersion != 0 || !slices.Equal(b.Targets, v.Rule.Baseline.Targets) {
				e.NextBaselines[sidecar] = b.Clone()
			}
		}
		if v.Observed == nil {
			v.Status = RiskStatusInactive
			e.InactiveCount++
			continue
		}
		// A dashboard decision saved without evidence cannot adopt whatever the scan now shows
		if v.Effective == nil {
			v.Status = RiskStatusDrifted
			v.DriftReasons = []string{"Saved without baseline evidence; review the current finding"}
			e.DriftedCount++
			e.driftedByAction[key] = v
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
		covered := e.activeByAction
		if len(v.DriftReasons) > 0 {
			v.Status = RiskStatusDrifted
			e.DriftedCount++
			covered = e.driftedByAction
		} else if len(v.MatchedIDs) == 0 {
			v.Status = RiskStatusInactive
			e.InactiveCount++
			continue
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
