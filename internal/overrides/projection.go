// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package overrides

import (
	"cmp"
	"slices"
	"strings"

	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/cve"
	"github.com/karalabe/uniblue/internal/risk"
)

// ruleSet holds the distinct decisions covering one item, sorted by rule ID.
type ruleSet []*EvaluatedRisk

// add inserts each decision missing from the set.
func (rs ruleSet) add(rules ...*EvaluatedRisk) ruleSet {
	for _, v := range rules {
		i, found := slices.BinarySearchFunc(rs, v.Rule.ID, func(a *EvaluatedRisk, b string) int { return cmp.Compare(a.Rule.ID, b) })
		if !found {
			rs = slices.Insert(rs, i, v)
		}
	}
	return rs
}

// decisions lists the set in its published form, without drift baselines.
func (rs ruleSet) decisions() []risk.Decision {
	var out []risk.Decision
	for _, v := range rs {
		r := v.Rule
		out = append(out, risk.Decision{ID: r.ID, Disposition: string(r.Disposition), Source: string(r.Source), Reason: r.Reason})
	}
	return out
}

// ProjectReport returns the published copy of a raw report. It moves findings covered by
// active decisions into SuppressedFindings, and marks each WAN forward and switch jack with
// the decisions covering it. It copies every slice it changes, so the raw report stays intact.
func (e *RiskEvaluation) ProjectReport(report risk.Report) risk.Report {
	if e == nil || len(e.activeByAction) == 0 {
		return report
	}
	jacks := make(map[checks.SwitchPortRef]ruleSet)
	all := report.Findings
	report.Findings = make([]checks.Finding, 0, len(all))
	for _, f := range all {
		rules := e.findingRules(e.targets, f)
		if len(rules) != 0 {
			report.SuppressedFindings = append(report.SuppressedFindings, risk.SuppressedFinding{Finding: f, Overrides: rules.decisions()})
		} else {
			report.Findings = append(report.Findings, f)
		}
		if !strings.HasPrefix(f.CheckID, "UB-UNIFI-PORT-") {
			continue
		}
		if len(f.AffectedSwitchPorts) == 0 && f.Port > 0 {
			jack := checks.SwitchPortRef{SwitchMAC: config.CanonicalMAC(f.Client.MAC), PortIdx: f.Port}
			jacks[jack] = jacks[jack].add(rules...)
		} else {
			// An aggregate finding marks each listed jack with that jack's own decision,
			// even while other jacks keep the finding open
			for _, jack := range f.AffectedSwitchPorts {
				jack.SwitchMAC = config.CanonicalMAC(jack.SwitchMAC)
				f.AffectedSwitchPorts = []checks.SwitchPortRef{jack}
				jacks[jack] = jacks[jack].add(e.findingRules(e.targets, f)...)
			}
		}
	}
	report.WANSurface = slices.Clone(report.WANSurface)
	for i, a := range report.WANSurface {
		report.WANSurface[i].Overrides = e.forwardRules(e.targets, a.Forward).decisions()
	}
	report.SwitchPorts = slices.Clone(report.SwitchPorts)
	for i, sw := range report.SwitchPorts {
		ports := slices.Clone(sw.Ports)
		for j, port := range ports {
			ports[j].Overrides = jacks[checks.SwitchPortRef{SwitchMAC: config.CanonicalMAC(sw.MAC), PortIdx: port.PortIdx}].decisions()
		}
		report.SwitchPorts[i].Ports = ports
	}
	return report
}

// SuppressedProduct is a product rollup of covered advisories.
type SuppressedProduct struct {
	cve.ProductSummary
	// Overrides lists every decision covering an advisory in the rollup.
	Overrides []risk.Decision `json:"overrides"`
}

// CVEProjection holds the published product rollups of one evaluation's advisories.
type CVEProjection struct {
	// Exact and Potential roll up the advisories that no decision covers.
	Exact, Potential []cve.ProductSummary
	// SuppressedExact and SuppressedPotential roll up the covered advisories.
	SuppressedExact, SuppressedPotential []SuppressedProduct
}

// summaryKey mirrors the grouping of cve.RollupMatches, so a raw product rollup can find
// its open and covered parts.
type summaryKey struct {
	ip, label, version string
	confidence         cve.Confidence
	clientOnly         bool
}

func groupKey(p cve.Product, confidence cve.Confidence, clientOnly bool) summaryKey {
	return summaryKey{p.HostIP, p.Label, p.Version, confidence, clientOnly}
}

// projectedGroup holds the open part of one product rollup and the decisions covering the rest.
type projectedGroup struct {
	open  cve.ProductSummary
	rules ruleSet
}

// OpenProduct returns the open part of a product rollup. When decisions cover every
// advisory in it, OpenProduct returns an empty rollup and the covering decision with the
// lowest ID. Aliases name other addresses of the host to try in order.
func (e *RiskEvaluation) OpenProduct(s cve.ProductSummary, aliases ...string) (cve.ProductSummary, *EvaluatedRisk) {
	if e != nil {
		key := groupKey(s.Product, s.Confidence, s.ClientOnly)
		for {
			if g, ok := e.groups[key]; ok {
				if g.open.TotalCVEs == 0 {
					return g.open, g.rules[0]
				}
				return g.open, nil
			}
			if len(aliases) == 0 {
				break
			}
			key.ip, aliases = aliases[0], aliases[1:]
		}
	}
	return s, nil
}

// ProjectCVEs returns the published rollups of the evaluated advisories. Exact and potential
// must roll up EvaluateInput.CVEMatches, and ProjectCVEs returns them unchanged when no
// decision covers an advisory.
func (e *RiskEvaluation) ProjectCVEs(exact, potential []cve.ProductSummary) CVEProjection {
	if e != nil && e.projectedCVEs != nil {
		return *e.projectedCVEs
	}
	return CVEProjection{Exact: exact, Potential: potential}
}

// advisoryRules returns the decisions covering one advisory on one product. Only a decision
// on the advisory or on that product counts. Coverage that an individual patch inherits from
// a product bundle is ignored, since the patch can also fix another product. A product
// decision does not cover an advisory for SSH client tools.
func (e *RiskEvaluation) advisoryRules(t targets, ip, label, version, id string, clientOnly bool) ruleSet {
	var rules ruleSet
	for _, target := range t.patchIDs(ip, label, id) {
		if v, ok := e.ActiveRule(target); ok && RiskKey(v.Rule.ID) == RiskKey(target) && (!clientOnly || patchCVE(target) != "") {
			rules = rules.add(v)
		}
	}
	for _, host := range t.hosts(ip) {
		for _, v := range e.suppressedCVEs[productKey(host, label, version)][RiskKey(id)] {
			if !clientOnly || patchCVE(v.Rule.ID) != "" {
				rules = rules.add(v)
			}
		}
	}
	return rules
}

// projectAdvisories partitions the evaluated advisories and derives coverage for Blast
// actions without a decision of their own. A check's Verify item takes the decision covering
// that check. A patch or advisory Verify item is covered only while decisions cover every
// advisory behind it. It runs after drift evaluation, so derived coverage never changes
// bundle membership or saved evidence.
func (e *RiskEvaluation) projectAdvisories(in EvaluateInput, direct map[string]bool) {
	// Alert state stores exact advisories under the host MAC even when a decision names
	// an IP, so index every spelling of the host while the match is available
	e.suppressedCVEs = make(map[[3]string]map[string]ruleSet)
	for _, m := range in.CVEMatches {
		if m.Confidence != cve.ConfidenceExact {
			continue
		}
		p := m.Product
		rules := e.advisoryRules(e.targets, p.HostIP, p.Label, p.Version, m.Record.ID, m.ClientOnly)
		if len(rules) == 0 {
			continue
		}
		for _, host := range e.targets.hosts(p.HostIP) {
			k, id := productKey(host, p.Label, p.Version), RiskKey(m.Record.ID)
			if e.suppressedCVEs[k] == nil {
				e.suppressedCVEs[k] = make(map[string]ruleSet)
			}
			e.suppressedCVEs[k][id] = e.suppressedCVEs[k][id].add(rules...)
		}
	}
	// Partition single matches before rolling up, so one product can be partly covered
	coverage := make([]ruleSet, len(in.CVEMatches))
	var open, covered []cve.Match
	e.groups = make(map[summaryKey]projectedGroup)
	for i, m := range in.CVEMatches {
		p := m.Product
		rules := e.advisoryRules(e.targets, p.HostIP, p.Label, p.Version, m.Record.ID, m.ClientOnly)
		coverage[i] = rules
		if len(rules) == 0 {
			open = append(open, m)
			continue
		}
		covered = append(covered, m)
		key := groupKey(p, m.Confidence, m.ClientOnly)
		g := e.groups[key]
		g.rules = g.rules.add(rules...)
		e.groups[key] = g
	}
	if len(covered) != 0 {
		out := &CVEProjection{}
		for _, s := range cve.RollupMatches(open) {
			if s.Confidence == cve.ConfidenceExact {
				out.Exact = append(out.Exact, s)
			} else {
				out.Potential = append(out.Potential, s)
			}
			key := groupKey(s.Product, s.Confidence, s.ClientOnly)
			g := e.groups[key]
			g.open = s
			e.groups[key] = g
		}
		for _, s := range cve.RollupMatches(covered) {
			row := SuppressedProduct{s, e.groups[groupKey(s.Product, s.Confidence, s.ClientOnly)].rules.decisions()}
			if s.Confidence == cve.ConfidenceExact {
				out.SuppressedExact = append(out.SuppressedExact, row)
			} else {
				out.SuppressedPotential = append(out.SuppressedPotential, row)
			}
		}
		e.projectedCVEs = out
	}
	e.derivedActions = make(map[string]ruleSet)
	for _, a := range in.Blast.Actions {
		// A decision on the action itself wins, even while it drifts
		id := RiskKey(a.ID)
		if direct[id] {
			continue
		}
		if v, ok := e.ActiveRule(a.CheckRemedy); a.CheckRemedy != "" && ok {
			e.derivedActions[id] = ruleSet{v}
		}
		if len(a.AdvisoryMatches) == 0 {
			continue
		}
		// An index from another evaluation's matches leaves the action open
		var rules ruleSet
		for _, i := range a.AdvisoryMatches {
			if i < 0 || i >= len(coverage) || len(coverage[i]) == 0 {
				rules = nil
				break
			}
			rules = rules.add(coverage[i]...)
		}
		e.derivedActions[id] = rules
	}
}
