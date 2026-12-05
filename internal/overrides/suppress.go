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

func (e *RiskEvaluation) covers(ids []string) bool {
	return slices.ContainsFunc(ids, func(id string) bool { _, ok := e.ActiveRule(id); return ok })
}

// coversFinding reports whether an active decision covers f. For a port-forward
// finding backed by a snapshot rule, every backend exposed by that forward must
// be covered so a single-service override cannot silence a multi-port or
// dual-protocol forward.
func (e *RiskEvaluation) coversFinding(t targets, f checks.Finding) bool {
	if strings.EqualFold(f.CheckID, "UB-UNIFI-PORTFWD") {
		if key, ok := strings.CutPrefix(RiskKey(f.Property), "portfwd:"); ok && key != "" {
			if pf, exists := t.forwards[key]; exists {
				return e.coversForward(t, pf)
			}
		}
	}
	ids := t.findingIDs(f)
	// The aggregate unused-jack finding stays open until decisions cover every jack it lists
	if f.CheckID == "UB-UNIFI-PORT-EXT-UNUSED-OPEN" {
		return !slices.ContainsFunc(ids, func(id string) bool { _, ok := e.ActiveRule(id); return !ok })
	}
	return e.covers(ids)
}

// IsFindingSuppressed reports whether an active decision covers this finding.
func (e *RiskEvaluation) IsFindingSuppressed(snap *unifi.Snapshot, f checks.Finding) bool {
	return e.coversFinding(scanTargets(snap, e.knownOwners), f)
}

// IsCVEAlertSuppressed resolves an exact vulnerability to its individual and product actions.
func (e *RiskEvaluation) IsCVEAlertSuppressed(snap *unifi.Snapshot, c risk.CVEAlert) bool {
	return e.covers(scanTargets(snap, e.knownOwners).patchIDs(c.HostIP, c.Product, c.CVEID))
}

// coversForward reports whether every backend socket or port range exposed by pf
// is covered by an active decision (either the forward itself or every exposed service).
func (e *RiskEvaluation) coversForward(t targets, pf unifi.PortForward) bool {
	type targetKey struct {
		host, proto, spec string
	}
	covered := make(map[targetKey]bool)
	t.forwardTargets(pf, func(id string, l listener, portSpec string) {
		k := targetKey{l.host, l.proto, portSpec}
		_, ok := e.ActiveRule(id)
		covered[k] = covered[k] || ok
	})
	for _, ok := range covered {
		if !ok {
			return false
		}
	}
	return len(covered) > 0
}

// IsPortForwardSuppressed reports whether an active decision covers this publication.
func (e *RiskEvaluation) IsPortForwardSuppressed(snap *unifi.Snapshot, pf unifi.PortForward) bool {
	return e.coversForward(scanTargets(snap, e.knownOwners), pf)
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
		if !e.coversFinding(t, f) {
			return false
		}
		forget(risk.StateFindingKey(f))
		return true
	}
	diff.NewFindings = slices.DeleteFunc(diff.NewFindings, finding)
	diff.EscalatedFindings = slices.DeleteFunc(diff.EscalatedFindings, finding)
	diff.NewCVEs = slices.DeleteFunc(diff.NewCVEs, func(c risk.CVEAlert) bool {
		if !e.covers(t.patchIDs(c.HostIP, c.Product, c.CVEID)) {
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
		if covered || e.covers(t.patchIDs(config.CanonicalMAC(fields[0]), fields[1], fields[3])) {
			delete(nextState.ExactCVEs, key)
			delete(nextState.ExactCVELastSeen, key)
		}
	}
	forward := func(pf unifi.PortForward) bool {
		if !e.coversForward(t, pf) {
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
