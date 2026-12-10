// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/overrides"
)

var (
	errConfigOwned     = errors.New("override is owned by config.yaml")
	errOverrideMissing = errors.New("override not found")
)

// overrideCategories pairs each collection route with its name in the activity feed.
var overrideCategories = map[string]string{
	"risks":              "risk",
	"physical_locations": "physical location",
	"probe_opt_outs":     "probe opt-out",
	"asset_tiers":        "asset tier",
}

// currentOverrides exposes declarations even before the controller's first snapshot.
func (e *Engine) currentOverrides() *OverridesView {
	e.mu.RLock()
	view := e.current.View
	snap := e.snap
	e.mu.RUnlock()
	if view != nil && view.Overrides != nil {
		return view.Overrides
	}
	var ui overrides.File
	if e.overrides != nil {
		ui = e.overrides.Snapshot()
	}
	merged := overrides.Merge(e.cfg, ui, overrides.AliasesFromSnapshot(snap))
	pm := &PresentationModel{}
	AttachOverrides(pm, nil, config.NetworkConfig{}, nil, merged, nil, e.overrides != nil)
	return pm.Overrides
}

func (e *Engine) handleOverrides(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, e.currentOverrides())
}

// decodeOverride requires a single JSON object, including the body size limit
// on trailing whitespace. Audit ownership, timestamps and baselines are server-owned.
func decodeOverride[T any](w http.ResponseWriter, r *http.Request) (*T, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var req *T
	if err := dec.Decode(&req); err != nil {
		return nil, err
	}
	if req == nil || dec.Decode(new(json.RawMessage)) != io.EOF {
		return nil, errors.New("expected one JSON object")
	}
	return req, nil
}

// overrideEdit uses the same declarative schema as config plus the audit labels
// accepted for each category. Ownership and the scan baseline come from the server.
type overrideEdit struct {
	category string
	remove   bool
	risk     overrides.RiskOverride
	location overrides.LocationOverride
	probe    overrides.ProbeOptOut
	tier     overrides.AssetTierOverride
}

// readOverrideEdit decodes the category-specific payload before taking the mutation locks.
func readOverrideEdit(w http.ResponseWriter, r *http.Request, category string) (overrideEdit, error) {
	edit := overrideEdit{category: category, remove: r.Method == http.MethodDelete}
	if edit.remove {
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			return edit, err
		}
		id, host, device := strings.TrimSpace(q.Get("id")), strings.TrimSpace(q.Get("host")), strings.TrimSpace(q.Get("device"))
		transport := strings.ToLower(strings.TrimSpace(q.Get("transport")))
		port, err := strconv.Atoi(q.Get("port"))
		switch category {
		case "risks":
			edit.risk.ID = id
			if !config.ValidRiskActionID(strings.ToLower(id)) {
				return edit, errors.New("expected an individual action id")
			}
		case "physical_locations":
			if !q.Has("port") {
				port, err = 0, nil
			}
			if device == "" || err != nil || port < 0 {
				return edit, errors.New("expected a device and non-negative port")
			}
			edit.location.Device, edit.location.Port = device, port
		case "probe_opt_outs":
			if host == "" || (transport != "tcp" && transport != "udp") || err != nil || port < 1 || port > 65535 {
				return edit, errors.New("expected a host, tcp or udp transport and port in 1..65535")
			}
			edit.probe.Host, edit.probe.Transport, edit.probe.Port = host, transport, port
		case "asset_tiers":
			if host == "" {
				return edit, errors.New("missing host")
			}
			edit.tier.Host = host
		}
		return edit, nil
	}
	switch category {
	case "risks":
		req, err := decodeOverride[struct {
			config.RiskOverrideConfig
			DeviceName string `json:"device_name"`
			IP         string `json:"ip"`
			PortLabel  string `json:"port_label"`
			RuleID     string `json:"rule_id"`
			Title      string `json:"title"`
		}](w, r)
		if err != nil {
			return edit, err
		}
		edit.risk = overrides.RiskOverride{ID: req.ID, Disposition: overrides.Disposition(req.Disposition), Reason: req.Reason, DeviceName: req.DeviceName, IP: req.IP, PortLabel: req.PortLabel, RuleID: req.RuleID, Title: req.Title}
	case "physical_locations":
		req, err := decodeOverride[struct {
			config.PhysicalLocationOverrideConfig
			DeviceName string `json:"device_name"`
			PortLabel  string `json:"port_label"`
		}](w, r)
		if err != nil {
			return edit, err
		}
		edit.location = overrides.LocationOverride{Device: req.Device, Port: req.Port, Location: req.Location, Reason: req.Reason, DeviceName: req.DeviceName, PortLabel: req.PortLabel}
	case "probe_opt_outs":
		req, err := decodeOverride[struct {
			config.ProbeOptOutConfig
			DeviceName string `json:"device_name"`
			IP         string `json:"ip"`
			PortLabel  string `json:"port_label"`
		}](w, r)
		if err != nil {
			return edit, err
		}
		edit.probe = overrides.ProbeOptOut{Host: req.Host, Transport: req.Transport, Port: req.Port, Mode: req.Mode, Reason: req.Reason, DeviceName: req.DeviceName, IP: req.IP, PortLabel: req.PortLabel}
	case "asset_tiers":
		req, err := decodeOverride[struct {
			config.AssetTierOverrideConfig
			DeviceName string `json:"device_name"`
			IP         string `json:"ip"`
		}](w, r)
		if err != nil {
			return edit, err
		}
		edit.tier = overrides.AssetTierOverride{Host: req.Host, Tier: req.Tier, Reason: req.Reason, DeviceName: req.DeviceName, IP: req.IP}
	}
	return edit, nil
}

// validate applies the sidecar schema before ownership checks, including resolution
// of IP-keyed tier requests to the durable asset selector required by the classifier.
func (edit *overrideEdit) validate(m overrides.Merged) error {
	if edit.category == "asset_tiers" {
		edit.tier.Host = m.ResolveTierHost(edit.tier.Host)
	}
	if edit.remove {
		return nil
	}
	var f overrides.File
	switch edit.category {
	case "risks":
		f.Risks = []overrides.RiskOverride{edit.risk}
	case "physical_locations":
		f.PhysicalLocations = []overrides.LocationOverride{edit.location}
	case "probe_opt_outs":
		f.ProbeOptOuts = []overrides.ProbeOptOut{edit.probe}
	case "asset_tiers":
		f.AssetTiers = []overrides.AssetTierOverride{edit.tier}
	}
	if err := f.Validate(); err != nil {
		return fmt.Errorf("%w: %v", overrides.ErrInvalidRule, err)
	}
	// Apply and announce the normalized rule, including its bounded audit labels.
	switch edit.category {
	case "risks":
		edit.risk = f.Risks[0]
	case "physical_locations":
		edit.location = f.PhysicalLocations[0]
	case "probe_opt_outs":
		edit.probe = f.ProbeOptOuts[0]
	case "asset_tiers":
		edit.tier = f.AssetTiers[0]
	}
	return nil
}

// apply checks ownership through inventory aliases and commits the edit and
// its audit metadata in one store operation.
func (edit overrideEdit) apply(store *overrides.Store, in overrides.EvaluateInput, t overrideTargets) (subject, label string, err error) {
	m := in.Merged
	switch edit.category {
	case "risks":
		r := edit.risk
		if m.IsConfigRisk(r.ID) {
			return "", "", errConfigOwned
		}
		if !edit.remove {
			r.Baseline = overrides.CaptureBaseline(r.ID, in)
		}
		d := t.assessedTarget(r.ID, r.Baseline)
		previous, _ := m.FindRisk(r.ID)
		subject = d.entityID
		label = cmp.Or(d.deviceName, r.DeviceName, previous.DeviceName, r.ID)
		if edit.remove {
			ok, err := store.DeleteRisk(r.ID)
			return subject, label, deletionError(ok, err)
		}
		if r.Baseline == nil && previous.Source == overrides.SourceUI {
			// An offline target keeps the evidence the operator originally assessed.
			r.Baseline = previous.Baseline
		}
		r.DeviceName, r.IP = cmp.Or(r.DeviceName, d.deviceName, previous.DeviceName), cmp.Or(r.IP, d.ip, previous.IP)
		r.PortLabel, r.RuleID, r.Title = cmp.Or(r.PortLabel, d.portLabel, previous.PortLabel), cmp.Or(r.RuleID, d.ruleID, previous.RuleID), cmp.Or(r.Title, d.title, previous.Title)
		return subject, label, store.UpsertRisk(r)
	case "physical_locations":
		r := edit.location
		if m.IsConfigLocation(r.Device, r.Port) {
			return "", "", errConfigOwned
		}
		_, d := t.location(r.Device, r.Port)
		previous, _ := m.FindLocation(r.Device, r.Port)
		subject = d.entityID
		label = cmp.Or(d.deviceName, r.DeviceName, previous.DeviceName, r.Device)
		if edit.remove {
			ok, err := store.DeleteLocation(r.Device, r.Port)
			return subject, label, deletionError(ok, err)
		}
		r.DeviceName, r.PortLabel = cmp.Or(r.DeviceName, d.deviceName, previous.DeviceName), cmp.Or(r.PortLabel, d.portLabel, previous.PortLabel)
		return subject, label, store.UpsertLocation(r)
	case "probe_opt_outs":
		r := edit.probe
		if m.IsConfigProbe(r.Host, r.Transport, r.Port) {
			return "", "", errConfigOwned
		}
		d := t.display(t.hosts[overrides.TierKey(r.Host)])
		previous, _ := m.FindProbeOptOut(r.Host, r.Transport, r.Port)
		subject = d.entityID
		label = cmp.Or(d.deviceName, r.DeviceName, previous.DeviceName, r.Host)
		if edit.remove {
			ok, err := store.DeleteProbeOptOut(r.Host, r.Transport, r.Port)
			return subject, label, deletionError(ok, err)
		}
		r.DeviceName, r.IP = cmp.Or(r.DeviceName, d.deviceName, previous.DeviceName), cmp.Or(r.IP, d.ip, previous.IP)
		r.PortLabel = cmp.Or(r.PortLabel, previous.PortLabel, fmt.Sprintf("%s/%d", strings.ToLower(strings.TrimSpace(r.Transport)), r.Port))
		return subject, label, store.UpsertProbeOptOut(r)
	default:
		r := edit.tier
		if m.IsConfigTier(r.Host) {
			return "", "", errConfigOwned
		}
		d := t.display(t.hosts[r.Host])
		previous, _ := m.FindAssetTier(r.Host)
		subject = d.entityID
		label = cmp.Or(d.deviceName, r.DeviceName, previous.DeviceName, r.Host)
		if edit.remove {
			ok, err := store.DeleteAssetTier(r.Host)
			return subject, label, deletionError(ok, err)
		}
		r.DeviceName, r.IP = cmp.Or(r.DeviceName, d.deviceName, previous.DeviceName), cmp.Or(r.IP, d.ip, previous.IP)
		return subject, label, store.UpsertAssetTier(r)
	}
}

func deletionError(deleted bool, err error) error {
	if err == nil && !deleted {
		return errOverrideMissing
	}
	return err
}

// updateOverrides captures decisions against published ranked evidence. A concurrent
// scan can publish the edit if it ranks newer evidence with the updated policy.
func (e *Engine) updateOverrides(ctx context.Context, edit overrideEdit) (*OverridesView, error) {
	e.overrideMu.Lock()
	defer e.overrideMu.Unlock()
	e.recomputeMu.Lock()
	defer e.recomputeMu.Unlock()
	if e.stopping {
		return nil, context.Canceled
	}
	e.mu.RLock()
	scan, view := e.lastScan, e.current.View
	in := overrides.EvaluateInput{
		Merged: e.lastMerged, Profiles: e.lastBlastProfiles,
		Findings: e.lastRawFindings, Report: e.lastReport, Blast: e.lastRawBlast, CVEMatches: e.lastCVEMatches,
	}
	if e.prevRiskState != nil {
		in.PrevBaselines, in.KnownOwners = e.prevRiskState.RiskOverrideBaselines, e.prevRiskState.KnownClientIPs
	}
	e.mu.RUnlock()
	if scan != nil {
		in.Snapshot = scan.snapshot
	} else {
		_, in.Merged = e.effectiveNetworkConfig(in.Snapshot)
	}
	if err := edit.validate(in.Merged); err != nil {
		return nil, err
	}
	subject, label, err := edit.apply(e.overrides.WithTargets(in.Merged), in, indexOverrideTargets(view, in.Snapshot))
	if err != nil {
		return nil, err
	}
	verb := "Updated"
	if edit.remove {
		verb = "Removed"
	}
	cat := overrideCategories[edit.category]
	ev := LiveEvent{Type: "override_updated", Severity: "info", SubjectID: subject, Summary: fmt.Sprintf("%s %s override for %s", verb, cat, label)}
	// Apply the decision to pending observations only after binding it to the displayed host
	if e.published < e.requested || scan != nil && !scan.projectedUntil.IsZero() && time.Now().After(scan.projectedUntil) {
		scan = e.collectScanEvidence()
	}
	e.revision++
	e.requested++
	e.pendingEvents = append(e.pendingEvents, ev)
	e.publishAssessment(ctx, scan)
	if e.stopping {
		return nil, context.Canceled
	}
	return e.currentOverrides(), nil
}

func (e *Engine) handleOverrideEdit(ctx context.Context, w http.ResponseWriter, r *http.Request, category string) {
	if e.overrides == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "read_only", "override storage is unavailable")
		return
	}
	edit, err := readOverrideEdit(w, r, category)
	if err != nil {
		var tooLarge *http.MaxBytesError
		switch {
		case errors.As(err, &tooLarge):
			writeAPIError(w, http.StatusRequestEntityTooLarge, "payload_too_large", err.Error())
		case edit.remove:
			writeAPIError(w, http.StatusBadRequest, "invalid_parameter", err.Error())
		default:
			writeAPIError(w, http.StatusBadRequest, "invalid_json", err.Error())
		}
		return
	}
	view, err := e.updateOverrides(ctx, edit)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, view)
	case errors.Is(err, errConfigOwned):
		writeAPIError(w, http.StatusConflict, "config_owned", err.Error())
	case errors.Is(err, errOverrideMissing):
		writeAPIError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, overrides.ErrInvalidRule):
		detail := strings.TrimPrefix(err.Error(), overrides.ErrInvalidRule.Error()+": ")
		writeAPIError(w, http.StatusBadRequest, "invalid_override", strings.TrimPrefix(detail, "config: "))
	default:
		if e.logger != nil {
			e.logger.Error("failed to save override", "category", category, "err", err)
		}
		writeAPIError(w, http.StatusInternalServerError, "save_failed", "failed to save override")
	}
}
