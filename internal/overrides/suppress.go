// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package overrides

import (
	"slices"
	"strings"

	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/unifi"
)

// findingRules returns the active decisions covering f. A port-forward finding backed by a
// snapshot rule needs every backend of that forward covered, so a single-service decision
// cannot silence a multi-port or dual-protocol forward. The aggregate unused-jack finding
// needs a decision on every jack it lists.
func (e *RiskEvaluation) findingRules(t targets, f checks.Finding) ruleSet {
	if strings.EqualFold(f.CheckID, "UB-UNIFI-PORTFWD") {
		if key, ok := strings.CutPrefix(RiskKey(f.Property), "portfwd:"); ok && key != "" {
			if pf, exists := t.forwards[key]; exists {
				return e.forwardRules(t, pf)
			}
		}
	}
	var rules ruleSet
	for _, id := range t.findingIDs(f) {
		if v, ok := e.ActiveRule(id); ok {
			rules = rules.add(v)
		} else if f.CheckID == "UB-UNIFI-PORT-EXT-UNUSED-OPEN" {
			return nil
		}
	}
	return rules
}

// IsFindingSuppressed reports whether an active decision covers this finding.
func (e *RiskEvaluation) IsFindingSuppressed(snap *unifi.Snapshot, f checks.Finding) bool {
	return len(e.findingRules(scanTargets(snap, e.knownOwners), f)) != 0
}

// IsCVEAlertSuppressed reports whether a decision on the advisory or its product covers an
// exact vulnerability alert.
func (e *RiskEvaluation) IsCVEAlertSuppressed(snap *unifi.Snapshot, c risk.CVEAlert) bool {
	return len(e.advisoryRules(scanTargets(snap, e.knownOwners), c.HostIP, c.Product, c.Version, c.CVEID, false)) != 0
}

// forwardRules returns the active decisions covering pf, or nil unless they cover every
// backend socket or port range it exposes. A decision on the forward covers all of them,
// and a service decision covers its own socket.
func (e *RiskEvaluation) forwardRules(t targets, pf unifi.PortForward) ruleSet {
	type targetKey struct {
		host, proto, spec string
	}
	covered := make(map[targetKey]bool)
	var rules ruleSet
	t.forwardTargets(pf, func(id string, l listener, portSpec string) {
		k := targetKey{l.host, l.proto, portSpec}
		v, ok := e.ActiveRule(id)
		if ok {
			rules = rules.add(v)
		}
		covered[k] = covered[k] || ok
	})
	for _, ok := range covered {
		if !ok {
			return nil
		}
	}
	return rules
}

// IsPortForwardSuppressed reports whether an active decision covers this publication.
func (e *RiskEvaluation) IsPortForwardSuppressed(snap *unifi.Snapshot, pf unifi.PortForward) bool {
	return len(e.forwardRules(scanTargets(snap, e.knownOwners), pf)) != 0
}

// SuppressDiff removes covered notifications and their persisted observations so
// removing a rule or detecting drift makes the next observation new again.
func (e *RiskEvaluation) SuppressDiff(diff *risk.Diff, nextState *risk.State, snap *unifi.Snapshot) {
	if len(e.activeByAction) == 0 {
		return
	}
	t := scanTargets(snap, e.knownOwners)
	forget := func(key string) {
		delete(nextState.Findings, key)
		delete(nextState.FindingLastSeen, key)
		delete(nextState.FindingEndpoints, key)
		delete(nextState.CarriedFindings, key)
	}
	for key := range e.suppressedFindings {
		forget(key)
	}
	finding := func(f checks.Finding) bool {
		if len(e.findingRules(t, f)) == 0 {
			return false
		}
		forget(risk.StateFindingKey(f))
		return true
	}
	diff.NewFindings = slices.DeleteFunc(diff.NewFindings, finding)
	diff.EscalatedFindings = slices.DeleteFunc(diff.EscalatedFindings, finding)
	diff.NewCVEs = slices.DeleteFunc(diff.NewCVEs, func(c risk.CVEAlert) bool {
		if len(e.advisoryRules(t, c.HostIP, c.Product, c.Version, c.CVEID, false)) == 0 {
			return false
		}
		for _, host := range t.hosts(c.HostIP) {
			key := strings.Join([]string{RiskKey(host), RiskKey(c.Product), RiskKey(c.Version), c.CVEID}, "|")
			delete(nextState.ExactCVEs, key)
			delete(nextState.ExactCVELastSeen, key)
		}
		return true
	})
	for key := range nextState.ExactCVEs {
		fields := strings.SplitN(key, "|", 4)
		if len(fields) != 4 {
			continue
		}
		_, covered := e.suppressedCVEs[productKey(fields[0], fields[1], fields[2])][RiskKey(fields[3])]
		if covered || len(e.advisoryRules(t, config.CanonicalMAC(fields[0]), fields[1], fields[2], fields[3], false)) != 0 {
			delete(nextState.ExactCVEs, key)
			delete(nextState.ExactCVELastSeen, key)
		}
	}
	forward := func(pf unifi.PortForward) bool {
		if len(e.forwardRules(t, pf)) == 0 {
			return false
		}
		delete(nextState.PortForwards, risk.PortForwardKey(pf))
		return true
	}
	diff.NewPortForwards = slices.DeleteFunc(diff.NewPortForwards, forward)
	if snap != nil {
		for _, pf := range snap.AllWANForwards() {
			forward(pf)
		}
	}
}
