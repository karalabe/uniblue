// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/karalabe/uniblue/internal/blast"
	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/cve"
	"github.com/karalabe/uniblue/internal/overrides"
	"github.com/karalabe/uniblue/internal/unifi"
)

// overrideRequest exercises the public API through the same auth and routing middleware as a browser.
func overrideRequest(t *testing.T, h http.Handler, method, path, body string, status int, dest any) {
	t.Helper()
	r := httptest.NewRequest(method, "http://localhost/api/v1/"+path, strings.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s %s returned %d, want %d: %.300s", method, path, w.Code, status, w.Body.String())
	}
	if dest != nil {
		if err := json.Unmarshal(w.Body.Bytes(), dest); err != nil {
			t.Fatal(err)
		}
	}
}

// riskByID returns the unique assessed rule matching id alongside any pre-seeded risks.
func riskByID(t *testing.T, view *OverridesView, id string) RiskOverrideView {
	t.Helper()
	var found RiskOverrideView
	matches := 0
	for _, rule := range view.Risks {
		if rule.ID == id {
			found = rule
			matches++
		}
	}
	if matches != 1 {
		t.Fatalf("found %d risk overrides for %q, want 1", matches, id)
	}
	return found
}

// TestOverrideRoundTrip checks the sidecar, state and SSE publisher after each edit.
func TestOverrideRoundTrip(t *testing.T) {
	e := NewDemoEngineForTest(t)
	e.demoMode = false
	e.cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	path := overrides.SidecarPath(e.cfg.State.Path)
	var err error
	e.overrides, err = overrides.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	e.recomputeAndPublish(t.Context(), false, nil)
	h := e.testHandler(t)
	events, unsubscribe := e.Subscribe()
	defer unsubscribe()
	state := func() *PresentationModel {
		t.Helper()
		var s struct {
			View struct {
				Overrides *OverridesView
				Entities  map[string]*Entity
				Blast     *blast.Report
			}
		}
		getBlastJSON(t, h, "state", "", 200, &s)
		return &PresentationModel{Overrides: s.View.Overrides, Entities: s.View.Entities, Blast: s.View.Blast}
	}
	edit := func(method, route, body string) *PresentationModel {
		t.Helper()
		var result, get OverridesView
		overrideRequest(t, h, method, "overrides/"+route, body, 200, &result)
		getBlastJSON(t, h, "overrides", "", 200, &get)
		pm := state()
		if !reflect.DeepEqual(result, get) || !reflect.DeepEqual(pm.Overrides, &result) {
			t.Fatal("edit, overrides and state disagree")
		}
		select {
		case ev := <-events:
			collection, _, _ := strings.Cut(route, "?")
			name := map[string]string{"risks": "risk", "physical_locations": "physical location", "probe_opt_outs": "probe opt-out", "asset_tiers": "asset tier"}[collection]
			if ev.Type != "override_updated" || ev.SubjectID == "" || ev.Severity != "info" || !strings.Contains(ev.Summary, " "+name+" override for ") {
				t.Fatalf("edit event: %+v", ev)
			}
		default:
			t.Fatal("edit returned before SSE publication")
		}
		for {
			select {
			case ev := <-events:
				if ev.Type != "finding_new" {
					t.Fatalf("unexpected trailing edit event: %+v", ev)
				}
			default:
				return pm
			}
		}
	}
	const mac = "02:11:22:00:01:45"
	const host = "host:" + mac
	const ip = "192.168.1.45"
	const sw = "02:aa:bb:00:00:02"
	const port = "port:" + sw + "/24"
	const check = "UB-2026-0063"
	const id = "act:check:" + check + ":" + mac + ":8060"
	initial := state()
	assessed := func(pm *PresentationModel) Reason {
		t.Helper()
		for _, r := range pm.Entities[host].Reasons {
			if r.Ref == check {
				return r
			}
		}
		t.Fatal("missing Roku check")
		return Reason{}
	}
	if r := assessed(initial); r.ActionID != id || r.Transport != "tcp" || r.OverrideID != "" {
		t.Fatalf("initial reason: %+v", r)
	}
	body := fmt.Sprintf(`{"id":%q,"disposition":"false-positive","reason":"Verified local integration"}`, id)
	pm := edit("PUT", "risks", body)
	r := assessed(pm)
	if r.OverrideID != id || r.OverrideDisposition != "false-positive" || r.OverrideSource != "ui" || r.OverrideStatus != "active" {
		t.Fatalf("assessed reason: %+v", r)
	}
	rule := riskByID(t, pm.Overrides, id)
	if rule.EffectiveBaseline == nil || rule.ObservedBaseline == nil || rule.EntityID != host || rule.IP != ip || rule.RuleID != check || rule.DeviceName == "" || rule.Title == "" || rule.PortLabel != "tcp/8060" {
		t.Fatalf("risk metadata: %+v", rule)
	}
	if !slices.ContainsFunc(pm.Blast.SuppressedActions, func(a blast.SuppressedAction) bool { return a.Action.ID == id }) || slices.ContainsFunc(pm.Blast.Actions, func(a blast.Action) bool { return a.ID == id }) || len(pm.Blast.Simulation.Edges) >= len(initial.Blast.Simulation.Edges) {
		t.Fatal("the false positive remained in the action queue or simulation")
	}
	disk, err := overrides.LoadFile(path)
	if err != nil || len(disk.Risks) != 1 || !reflect.DeepEqual(disk.Risks[0].Baseline, rule.EffectiveBaseline) || disk.Risks[0].Title != rule.Title {
		t.Fatalf("persisted risk: %+v, %v", disk, err)
	}
	if stat, err := os.Stat(path); err != nil || stat.Mode().Perm() != 0o600 {
		t.Fatalf("sidecar permissions: %v, %v", stat, err)
	}
	// An edit on an already removed edge must still see its original evidence.
	pm = edit("PUT", "risks", body)
	if !reflect.DeepEqual(rule.EffectiveBaseline, riskByID(t, pm.Overrides, id).EffectiveBaseline) {
		t.Fatal("reassessment used suppressed evidence")
	}
	e.findingsByMAC[mac][0].BaseSeverity = checks.SeverityCritical
	e.recomputeAndPublish(t.Context(), false, nil)
	select {
	case ev := <-events:
		if ev.Type != "finding_new" || ev.Severity != "critical" {
			t.Fatalf("unexpected drift event: %+v", ev)
		}
	default:
		t.Fatal("drift did not emit a live finding_new event")
	}
	if r := assessed(state()); r.OverrideStatus != "drifted" || len(r.DriftReasons) == 0 {
		t.Fatalf("expected drift: %+v", r)
	}
	pm = edit("PUT", "risks", body)
	if v := riskByID(t, pm.Overrides, id); v.Status != "active" || v.EffectiveBaseline.Severity != "critical" {
		t.Fatalf("reassessment after drift: %+v", v)
	}
	pm = edit("DELETE", "risks?id="+url.QueryEscape(id), "")
	if assessed(pm).OverrideID != "" || !slices.ContainsFunc(pm.Blast.Actions, func(a blast.Action) bool { return a.ID == id }) || len(pm.Blast.Simulation.Edges) != len(initial.Blast.Simulation.Edges) {
		t.Fatal("deletion did not restore the check and graph")
	}

	// The store may contain an offline name or IP from before inventory resolved the host.
	if err := e.overrides.UpsertLocation(overrides.LocationOverride{Device: "Office 24 PoE Switch", Port: 24, Location: "indoor"}); err != nil {
		t.Fatal(err)
	}
	if err := e.overrides.UpsertProbeOptOut(overrides.ProbeOptOut{Host: ip, Transport: "tcp", Port: 8060, Mode: "skip-active-probe"}); err != nil {
		t.Fatal(err)
	}
	pm = edit("PUT", "physical_locations", fmt.Sprintf(`{"device":%q,"port":24,"location":"outdoor"}`, sw))
	if ent := pm.Entities[port]; ent.Side != "outside" || ent.AutoSide != "inside" || ent.LocationOverrideSource != "ui" || ent.ZoneSource != "ui" || pm.Entities[host].Side != "outside" {
		t.Fatalf("physical placement: %+v", ent)
	}
	pm = edit("PUT", "probe_opt_outs", fmt.Sprintf(`{"host":%q,"transport":"tcp","port":8060,"mode":"skip-active-probe"}`, mac))
	service := func(pm *PresentationModel) ServiceView {
		for _, s := range pm.Entities[host].Services {
			if s.Port == 8060 && s.Transport == "tcp" {
				return s
			}
		}
		t.Fatal("missing service")
		return ServiceView{}
	}
	if s := service(pm); s.ProbeOptOutSource != "ui" || s.ProbeOptOutMode != "skip-active-probe" {
		t.Fatalf("probe metadata: %+v", s)
	}
	var detail struct {
		Services []map[string]any
	}
	getBlastJSON(t, h, "hosts/"+mac, "", 200, &detail)
	if !slices.ContainsFunc(detail.Services, func(s map[string]any) bool {
		return s["port"] == float64(8060) && s["transport"] == "tcp" && s["proto"] == nil
	}) {
		t.Fatal("host detail did not identify the TCP listener by transport")
	}
	pm = edit("PUT", "asset_tiers", fmt.Sprintf(`{"host":%q,"tier":"crown"}`, ip))
	if ent := pm.Entities[host]; ent.AssetTier != "crown" || ent.AutoAssetTier == "crown" || ent.AutoAssetTier == "" || ent.AssetTierSource != "ui" {
		t.Fatalf("tier metadata: %+v", ent)
	}
	disk, err = overrides.LoadFile(path)
	if err != nil || len(disk.PhysicalLocations) != 1 || disk.PhysicalLocations[0].Device != sw || disk.PhysicalLocations[0].DeviceName == "" || disk.PhysicalLocations[0].PortLabel == "" || len(disk.ProbeOptOuts) != 1 || disk.ProbeOptOuts[0].Host != mac || disk.ProbeOptOuts[0].IP != ip || len(disk.AssetTiers) != 1 || disk.AssetTiers[0].Host != mac {
		t.Fatalf("sidecar targets: %+v, %v", disk, err)
	}
	AttachOverrides(pm, e.lastScan.snapshot, e.cfg.Network, e.lastScan.profiles, e.lastMerged, e.lastRiskEval, false)
	if pm.Overrides.Writable || pm.Overrides.Counts.FromUI != 3 || !strings.Contains(pm.Overrides.ExportYAML, mac) || pm.Entities[host].AssetTierSource != "ui" {
		t.Fatal("static export lost override metadata")
	}
	pm = edit("DELETE", "physical_locations?device=Office+24+PoE+Switch&port=24", "")
	if ent := pm.Entities[port]; ent.Side != ent.AutoSide || ent.LocationOverrideSource != "" {
		t.Fatal("port placement was not restored")
	}
	pm = edit("DELETE", "probe_opt_outs?host="+ip+"&transport=tcp&port=8060", "")
	if service(pm).ProbeOptOutMode != "" {
		t.Fatal("probe opt-out survived deletion")
	}
	pm = edit("DELETE", "asset_tiers?host="+mac, "")
	if ent := pm.Entities[host]; ent.AssetTier != ent.AutoAssetTier || ent.AssetTierSource != "" || pm.Overrides.Counts.FromUI != 0 {
		t.Fatal("tier survived deletion")
	}
	disk, err = overrides.LoadFile(path)
	if err != nil || !reflect.DeepEqual(disk, overrides.File{Version: overrides.CurrentSchemaVersion}) {
		t.Fatalf("sidecar after deletion: %+v, %v", disk, err)
	}
}

// TestDemoOverrideAPI verifies edits to the synthetic CVE evidence remain entirely in memory.
func TestDemoOverrideAPI(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	e := NewDemoEngineForTest(t)
	h := e.testHandler(t)
	before := e.Snapshot()
	var inventory OverridesView
	getBlastJSON(t, h, "overrides", "", 200, &inventory)
	if !inventory.Writable {
		t.Fatal("demo is read-only")
	}
	const host = "host:02:11:22:00:10:05"
	var findings struct {
		Findings   []checks.Finding
		Suppressed []struct {
			checks.Finding
			Overrides []overrides.RiskOverride
		} `json:"suppressed_findings"`
	}
	getBlastJSON(t, h, "findings?host=02:11:22:00:10:12", "", 200, &findings)
	if len(findings.Suppressed) != 1 || findings.Suppressed[0].CheckID != "NERVA-SMB-V1-ENABLED" || len(findings.Suppressed[0].Overrides) != 1 || findings.Suppressed[0].Overrides[0].Source != overrides.SourceConfig || slices.ContainsFunc(findings.Findings, func(f checks.Finding) bool { return f.CheckID == "NERVA-SMB-V1-ENABLED" }) {
		t.Errorf("accepted SMB finding not separated: %+v", findings)
	}
	ref := before.View.Entities[host].CVEOverrides["OpenSSH"]
	if !config.ValidRiskActionID(ref.ActionID) {
		t.Fatalf("invalid patch target: %+v", ref)
	}
	overrideRequest(t, h, "PUT", "overrides/risks", fmt.Sprintf(`{"id":%q}`, ref.ActionID), 200, nil)
	after := e.Snapshot()
	var advisories struct {
		Exact, Potential []cve.ProductSummary
		Suppressed       []cve.ProductSummary `json:"suppressed_exact"`
	}
	getBlastJSON(t, h, "cves?host=02:11:22:00:10:05", "", 200, &advisories)
	if len(advisories.Exact) != 0 || len(advisories.Suppressed) != 1 || advisories.Suppressed[0].TotalCVEs != 2 || !slices.ContainsFunc(advisories.Potential, func(s cve.ProductSummary) bool { return s.ClientOnly && slices.Contains(s.TopCVEs, "CVE-2023-38408") }) {
		t.Errorf("server decision crossed component boundary or left server advisories open: %+v", advisories)
	}
	var queue blast.Report
	getBlastJSON(t, h, "blast?include_simulation=true", "", 200, &queue)
	const patch = "act:patch:CVE-2024-6387:02:11:22:00:10:05"
	for _, id := range []string{"act:verify:UB-2026-0063:02:11:22:00:01:45:tcp/8060", patch} {
		if !slices.ContainsFunc(queue.SuppressedActions, func(a blast.SuppressedAction) bool { return a.Action.ID == id }) {
			t.Errorf("missing covered remedy %s", id)
		}
	}
	var original, accepted int
	for _, edge := range before.View.Blast.Simulation.Edges {
		if slices.Contains(edge.CutIDs, patch) {
			original++
		}
	}
	for _, edge := range queue.Simulation.Edges {
		if slices.Contains(edge.CutIDs, patch) && edge.OverrideState == "accepted" && slices.Contains(edge.OverrideIDs, ref.ActionID) {
			accepted++
		}
	}
	if original == 0 || accepted != original {
		t.Errorf("product acceptance marked %d of %d patch edges", accepted, original)
	}
	if got := after.View.Entities[host].CVEOverrides["OpenSSH"]; got.OverrideID != ref.ActionID || got.Status != "active" || got.Disposition != "accept" || !after.CVELoaded || !before.LastFullScanAt.Equal(after.LastFullScanAt) {
		t.Fatalf("demo patch decision: %+v", got)
	}
	overrideRequest(t, h, "PUT", "overrides/risks", fmt.Sprintf(`{"id":%q,"disposition":"false-positive","reason":"vendor backport"}`, ref.ActionID), 200, nil)
	var excluded blast.Report
	getBlastJSON(t, h, "blast?include_simulation=true", "", 200, &excluded)
	if !slices.Contains(excluded.Simulation.ExcludedFalsePositiveIDs, ref.ActionID) || slices.ContainsFunc(excluded.Simulation.Edges, func(edge blast.SimEdge) bool { return slices.Contains(edge.CutIDs, patch) }) {
		t.Error("false-positive product decision did not exclude its patch edges")
	}
	overrideRequest(t, h, "DELETE", "overrides/risks?id="+url.QueryEscape(ref.ActionID), "", 200, nil)
	if got := e.Snapshot().View.Entities[host].CVEOverrides["OpenSSH"]; got.ActionID != ref.ActionID || got.OverrideID != "" {
		t.Fatalf("demo decision survived deletion: %+v", got)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatalf("demo wrote files: %v, %v", files, err)
	}
}

// TestDeviceLocationInheritance checks which jacks take their zone from a dashboard edit.
func TestDeviceLocationInheritance(t *testing.T) {
	e := NewDemoEngineForTest(t)
	const sw = "02:aa:bb:00:00:02"
	e.cfg.Network.PhysicalPorts = []config.PhysicalPortRule{
		{Device: "Office 24 PoE Switch", Port: 2, Zone: "internal"},
		{Device: sw, Port: 3, Zone: "unused"},
	}
	e.recomputeAndPublish(t.Context(), false, nil)
	overrideRequest(t, e.testHandler(t), "PUT", "overrides/physical_locations", fmt.Sprintf(`{"device":%q,"location":"outdoor"}`, sw), 200, nil)

	entities := e.Snapshot().View.Entities
	for _, tc := range []struct {
		port                       int
		zone, source, directSource string
	}{
		{1, "external", "ui", ""},
		{2, "internal", "config", "config.yaml"},
		{3, "unused", "config", ""},
	} {
		ent := entities[portEntityID(sw, tc.port)]
		if ent == nil || ent.PortZone != tc.zone || ent.ZoneSource != tc.source || ent.LocationOverrideSource != tc.directSource {
			t.Errorf("port %d: want zone %q, source %q and direct source %q, got %+v", tc.port, tc.zone, tc.source, tc.directSource, ent)
		}
	}
}

// TestOverrideErrors checks ownership, strict input validation and the API's security boundary.
func TestOverrideErrors(t *testing.T) {
	e := NewDemoEngineForTest(t)
	initial := e.overrides.Snapshot()
	const mac = "02:11:22:00:01:45"
	e.cfg.Overrides.Risks = []config.RiskOverrideConfig{{ID: "act:wan-pf:test"}}
	e.cfg.Overrides.ProbeOptOuts = []config.ProbeOptOutConfig{{Host: mac, Transport: "tcp", Port: 22, Mode: "skip-ssh-auth"}}
	e.cfg.Network.InternalDevices = []string{"Office 24 PoE Switch"}
	e.cfg.Network.PhysicalPorts = []config.PhysicalPortRule{{Device: "Office 24 PoE Switch", Port: 24, Zone: "unused"}}
	e.recomputeAndPublish(t.Context(), false, nil)
	initialFromUI := e.Snapshot().View.Overrides.Counts.FromUI
	h := e.testHandler(t)
	for _, tc := range []struct{ category, body, query string }{
		{"risks", `{"id":"act:wan-pf:test"}`, "id=act:wan-pf:test"},
		{"physical_locations", `{"device":"02:aa:bb:00:00:02","location":"outdoor"}`, "device=02:aa:bb:00:00:02"},
		{"physical_locations", `{"device":"02:aa:bb:00:00:04","location":"indoor"}`, "device=02:aa:bb:00:00:04"},
		{"physical_locations", `{"device":"02:aa:bb:00:00:02","port":24,"location":"outdoor"}`, "device=02:aa:bb:00:00:02&port=24"},
		{"probe_opt_outs", `{"host":"192.168.1.45","port":22,"transport":"tcp","mode":"skip-active-probe"}`, "host=192.168.1.45&port=22&transport=tcp"},
		{"asset_tiers", `{"host":"192.168.10.6","tier":"low"}`, "host=192.168.10.6"},
	} {
		var put, del apiError
		overrideRequest(t, h, "PUT", "overrides/"+tc.category, tc.body, 409, &put)
		overrideRequest(t, h, "DELETE", "overrides/"+tc.category+"?"+tc.query, "", 409, &del)
		if put.Error != "config_owned" || del.Error != "config_owned" {
			t.Fatalf("wrong conflict code: %+v %+v", put, del)
		}
	}
	for _, path := range []string{"risks?id=act:wan-pf:absent", "physical_locations?device=absent", "probe_opt_outs?host=absent&port=1&transport=udp", "asset_tiers?host=absent"} {
		var reply apiError
		overrideRequest(t, h, "DELETE", "overrides/"+path, "", 404, &reply)
		if reply.Error != "not_found" {
			t.Fatal(reply)
		}
	}
	checkError := func(method, path, body string, status int, code string) {
		t.Helper()
		var reply apiError
		overrideRequest(t, h, method, "overrides/"+path, body, status, &reply)
		if reply.Error != code || reply.Message == "" || strings.Contains(reply.Message, "config: ") {
			t.Errorf("%s %s: got %+v, want %s", method, path, reply, code)
		}
	}
	for _, tc := range []struct{ path, body string }{
		{"risks", `{"id":"act:vlan-egress:iot"}`}, {"risks", `{"id":"act:wan-pf:test","disposition":"false-positive"}`},
		{"risks", `{"id":"act:wan-pf:new","disposition":"false_positive","reason":"verified"}`},
		{"probe_opt_outs", `{"host":"host","transport":"udp","port":22,"mode":"skip-ssh-auth"}`}, {"probe_opt_outs", `{"host":"h","transport":"tcp","port":65536,"mode":"skip-active-probe"}`},
		{"physical_locations", `{"device":"sw","port":-1,"location":"indoor"}`}, {"asset_tiers", `{"host":"target","tier":"unrecognized"}`},
		{"asset_tiers", fmt.Sprintf(`{"host":"target","tier":"high","reason":%q}`, strings.Repeat("a", 513))},
	} {
		checkError("PUT", tc.path, tc.body, 400, "invalid_override")
	}
	for _, body := range []string{`{"id":"act:wan-pf:new","source":"ui"}`, `{"id":"act:wan-pf:new","baseline":{}}`, "null", "{", "{} {}"} {
		checkError("PUT", "risks", body, 400, "invalid_json")
	}
	for _, body := range []string{`{"id":"act:wan-pf:new"}` + strings.Repeat(" ", 64<<10), strings.Repeat(" ", 64<<10) + "{}"} {
		checkError("PUT", "risks", body, 413, "payload_too_large")
	}
	for _, path := range []string{"risks", "risks?id=absent", "physical_locations?device=s&port=bad", "physical_locations?device=s&port=%zz", "probe_opt_outs?host=h&port=0&transport=tcp", "asset_tiers"} {
		checkError("DELETE", path, "", 400, "invalid_parameter")
	}
	t.Setenv("UNIBLUE_API_TOKEN", "test-token")
	h = e.testHandler(t)
	overrideRequest(t, h, "PUT", "overrides/risks", "{}", 401, nil)
	for header, value := range map[string]string{"Origin": "https://another.example", "Sec-Fetch-Site": "cross-site"} {
		req := httptest.NewRequest("PUT", "http://localhost/api/v1/overrides/risks", strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer test-token")
		req.Header.Set(header, value)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 403 {
			t.Fatalf("%s returned %d", header, rec.Code)
		}
	}
	if !reflect.DeepEqual(e.overrides.Snapshot(), initial) || e.Snapshot().View.Overrides.Counts.FromUI != initialFromUI {
		t.Fatal("rejected edits changed the store or published UI count")
	}
}

// TestOverrideSaveFailure keeps filesystem details in the server log and the
// published inventory at its last successful revision.
func TestOverrideSaveFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overrides.json")
	store, err := overrides.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	// A directory at the destination makes the final atomic rename fail.
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	e := &Engine{cfg: config.Default(), overrides: store, logger: slog.New(slog.NewTextHandler(&log, nil))}
	e.cfg.State.Path = ""
	var reply apiError
	overrideRequest(t, e.testHandler(t), "PUT", "overrides/risks", `{"id":"act:wan-pf:test"}`, 500, &reply)
	if reply.Error != "save_failed" || reply.Message != "failed to save override" || !strings.Contains(log.String(), path) {
		t.Fatalf("unexpected save error %+v or log %q", reply, log.String())
	}
	if e.currentOverrides().Counts.Total != 0 {
		t.Fatal("failed save published an override")
	}
}

// TestOverridesBeforeFirstScan checks offline audit data and the category limit
// without requiring the controller or any evidence from a previous scan.
func TestOverridesBeforeFirstScan(t *testing.T) {
	var initial overrides.File
	for i := range overrides.MaxRulesPerCategory {
		initial.AssetTiers = append(initial.AssetTiers, overrides.AssetTierOverride{Host: fmt.Sprintf("host-%d", i), Tier: "medium"})
	}
	store, err := overrides.NewMemoryStore(initial)
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{cfg: config.Default(), overrides: store}
	e.cfg.State.Path = ""
	h := e.testHandler(t)
	var view OverridesView
	getBlastJSON(t, h, "overrides", "", 200, &view)
	if !view.Writable || view.Counts.AssetTiers != overrides.MaxRulesPerCategory {
		t.Fatal("missing initial sidecar")
	}
	overrideRequest(t, h, "PUT", "overrides/asset_tiers", `{"host":"overflow","tier":"high"}`, 400, nil)
	var wire struct {
		Counts map[string]int
		Risks  []map[string]any
	}
	overrideRequest(t, h, "PUT", "overrides/risks", `{"id":"act:wan-pf:offline","device_name":"Offline host","title":"Review publication"}`, 200, &wire)
	for _, name := range []string{"risks", "physical_locations", "probe_opt_outs", "asset_tiers", "false_positive"} {
		if _, ok := wire.Counts[name]; !ok {
			t.Errorf("missing override count %q", name)
		}
	}
	if len(wire.Risks) != 1 || wire.Risks[0]["reason"] != nil {
		t.Fatalf("expected one risk with an omitted reason: %+v", wire.Risks)
	}
	overrideRequest(t, h, "PUT", "overrides/risks", `{"id":"act:wan-pf:offline","reason":"Retain assessment"}`, 200, &view)
	if len(view.Risks) != 1 || view.Risks[0].Status != "pending" || view.Risks[0].EffectiveBaseline != nil || view.Risks[0].DeviceName != "Offline host" || view.Risks[0].Title != "Review publication" || view.Counts.Inactive != 0 {
		t.Fatal("offline edit lost its audit trail or acquired a baseline")
	}
}

// TestOverrideRegressions covers port-forward WANFlow parity, offline baseline
// retention, check-spelling 409/DELETE identity, shared switch names, static HTML
// read-only export, indoor-on-outdoor jacks, IP CVE fallback, and ambiguous hosts.
func TestOverrideRegressions(t *testing.T) {
	e := NewDemoEngineForTest(t)
	h := e.testHandler(t)
	snap := e.Snapshot()

	// 1. Port forwards must NOT inflate host verdicts; they attach to WANFlows instead.
	if caddy := snap.View.Entities["host:02:11:22:00:10:20"]; caddy == nil || caddy.State == VerdictExposed {
		t.Fatalf("port forward inflated Caddy host verdict: %+v", caddy)
	}
	findFlow := func(actionID string) (WANFlow, bool) {
		for _, fl := range e.Snapshot().View.WANFlows {
			if fl.ActionID == actionID {
				return fl, true
			}
		}
		return WANFlow{}, false
	}
	if fl, ok := findFlow("act:wan-pf:pf-https"); !ok || fl.Override == nil || fl.Override.Status != "" {
		t.Fatalf("initial WANFlow missing ActionID: %+v %v", fl, ok)
	}
	overrideRequest(t, h, "PUT", "overrides/risks", `{"id":"act:wan-pf:pf-https","reason":"Intentional proxy"}`, 200, nil)
	if fl, ok := findFlow("act:wan-pf:pf-https"); !ok || fl.Override == nil || fl.Override.Status != "active" || fl.Override.Disposition != "accept" {
		t.Fatalf("WANFlow did not reflect active risk override: %+v", fl)
	}
	// RenderStaticHTML flips Writable to false on export without mutating live state.
	var htmlBuf bytes.Buffer
	if err := RenderStaticHTML(&htmlBuf, e.Snapshot()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(htmlBuf.String(), `"writable":false`) || !e.Snapshot().View.Overrides.Writable {
		t.Fatal("RenderStaticHTML did not clear writable on export cleanly")
	}
	overrideRequest(t, h, "DELETE", "overrides/risks?id=act:wan-pf:pf-https", "", 200, nil)

	// 2. Re-saving a UI risk override while its host is offline retains its original baseline.
	const rokuMAC = "02:11:22:00:01:45"
	const rokuID = "act:check:UB-2026-0063:" + rokuMAC + ":8060"
	overrideRequest(t, h, "PUT", "overrides/risks", fmt.Sprintf(`{"id":%q,"reason":"initial"}`, rokuID), 200, nil)
	savedClients, savedFindings := slices.Clone(e.snap.Clients), slices.Clone(e.findingsByMAC[rokuMAC])
	e.snap.Clients = slices.DeleteFunc(slices.Clone(savedClients), func(c unifi.Client) bool { return c.MAC == rokuMAC })
	delete(e.findingsByMAC, rokuMAC)
	e.recomputeAndPublish(t.Context(), false, nil)
	// Edit reason while offline; original medium baseline must survive.
	var offlineView OverridesView
	overrideRequest(t, h, "PUT", "overrides/risks", fmt.Sprintf(`{"id":%q,"reason":"updated while offline"}`, rokuID), 200, &offlineView)
	if r := riskByID(t, &offlineView, rokuID); r.EffectiveBaseline == nil || r.EffectiveBaseline.Severity != "medium" {
		t.Fatalf("offline re-save wiped risk baseline: %+v", offlineView.Risks)
	}
	// Host returns with critical severity -> must drift!
	e.snap.Clients = savedClients
	critFindings := slices.Clone(savedFindings)
	critFindings[0].BaseSeverity = checks.SeverityCritical
	e.findingsByMAC[rokuMAC] = critFindings
	e.recomputeAndPublish(t.Context(), false, nil)
	var driftedView OverridesView
	getBlastJSON(t, h, "overrides", "", 200, &driftedView)
	if driftedView.Counts.Drifted != 1 || riskByID(t, &driftedView, rokuID).Status != "drifted" {
		t.Fatalf("host returning critical after offline re-save did not drift: %+v", driftedView.Risks)
	}
	e.findingsByMAC[rokuMAC] = savedFindings
	overrideRequest(t, h, "DELETE", "overrides/risks?id="+url.QueryEscape(rokuID), "", 200, nil)

	// Socket and port spellings identify the same rule for ownership and deletion.
	const nasMAC = "02:11:22:00:10:12"
	const tlsSocket = "act:check:NERVA-TLS-CERTIFICATE-EXPIRED:" + nasMAC + ":tcp/443"
	const tlsPort = "act:check:NERVA-TLS-CERTIFICATE-EXPIRED:" + nasMAC + ":443"
	overrideRequest(t, h, "PUT", "overrides/risks", fmt.Sprintf(`{"id":%q}`, tlsPort), 200, nil)
	overrideRequest(t, h, "DELETE", "overrides/risks?id="+url.QueryEscape(tlsSocket), "", 200, nil)
	e.cfg.Overrides.Risks = []config.RiskOverrideConfig{{ID: tlsSocket, Disposition: "accept"}}
	e.recomputeAndPublish(t.Context(), false, nil)
	overrideRequest(t, h, "PUT", "overrides/risks", fmt.Sprintf(`{"id":%q,"disposition":"false-positive","reason":"bypass"}`, tlsPort), 409, nil)
	overrideRequest(t, h, "DELETE", "overrides/risks?id="+url.QueryEscape(tlsPort), "", 409, nil)
	// IP-keyed CVE override resolves onto Entity.CVEOverrides and config AutoTier/AutoSide stay distinct.
	e.cfg.Overrides.Risks = []config.RiskOverrideConfig{{ID: "act:patch-product:openssh:192.168.10.5", Disposition: "accept"}}
	e.cfg.Overrides.AssetTiers = []config.AssetTierOverrideConfig{{Host: "02:11:22:00:01:25", Tier: "crown"}}
	e.recomputeAndPublish(t.Context(), false, nil)
	st := e.Snapshot().View
	if ref := st.Entities["host:02:11:22:00:10:05"].CVEOverrides["OpenSSH"]; ref.Status != "active" || ref.OverrideID != "act:patch-product:openssh:192.168.10.5" {
		t.Fatalf("IP-keyed CVE override missed entity: %+v", ref)
	}
	if ha := st.Entities["host:02:11:22:00:01:25"]; ha.AssetTier != "crown" || ha.AutoAssetTier == "crown" || ha.AssetTierSource != "config.yaml" {
		t.Fatalf("config tier lost auto tier: %+v", ha)
	}
	// Indoor jack on an outdoor switch (Detached Shed Switch port 1) shows AutoSide=outside, Side=inside.
	const shedMAC = "02:aa:bb:00:00:04"
	overrideRequest(t, h, "PUT", "overrides/physical_locations", fmt.Sprintf(`{"device":%q,"port":1,"location":"indoor","title":""}`, shedMAC), 400, nil)
	overrideRequest(t, h, "PUT", "overrides/physical_locations", fmt.Sprintf(`{"device":%q,"port":1,"location":"indoor","device_name":%q}`, shedMAC, strings.Repeat("x", 400)), 200, nil)
	shedPort := e.Snapshot().View.Entities["port:"+shedMAC+"/1"]
	if shedPort == nil || shedPort.AutoSide != "outside" || shedPort.Side != "inside" || shedPort.LocationOverrideSource != "ui" {
		t.Fatalf("indoor jack on outdoor switch: %+v", shedPort)
	}
	if r, ok := e.lastMerged.FindLocation(shedMAC, 1); !ok || len(r.DeviceName) != overrides.MaxAuditLabelLen {
		t.Fatalf("unexpected shed port audit label length: %d", len(r.DeviceName))
	}
	overrideRequest(t, h, "DELETE", "overrides/physical_locations?device="+shedMAC+"&port=1", "", 200, nil)

	// 4. Shared switch name cannot bypass a config.yaml MAC-pinned location override.
	e.snap.Devices = append(e.snap.Devices,
		unifi.Device{MAC: "02:aa:bb:00:00:51", Name: "Shared Switch", Type: "usw"},
		unifi.Device{MAC: "02:aa:bb:00:00:52", Name: "Shared Switch", Type: "usw"},
	)
	e.cfg.Network.InternalDevices = append(e.cfg.Network.InternalDevices, "02:aa:bb:00:00:51")
	e.recomputeAndPublish(t.Context(), false, nil)
	overrideRequest(t, h, "PUT", "overrides/physical_locations", `{"device":"Shared Switch","location":"outdoor"}`, 409, nil)
	overrideRequest(t, h, "DELETE", "overrides/physical_locations?device=Shared+Switch", "", 409, nil)

	// 5. Ambiguous host IP stays unresolved in indexOverrideTargets instead of misattributing.
	dupSnap := &unifi.Snapshot{Clients: []unifi.Client{
		{MAC: "02:00:00:00:00:a1", IP: "10.0.0.50", Hostname: "host-a"},
		{MAC: "02:00:00:00:00:a2", IP: "10.0.0.50", Hostname: "host-b"},
	}}
	dupPM := &PresentationModel{Entities: map[string]*Entity{
		"host:02:00:00:00:00:a1": {ID: "host:02:00:00:00:00:a1", MAC: "02:00:00:00:00:a1", Label: "host-a", IP: "10.0.0.50"},
		"host:02:00:00:00:00:a2": {ID: "host:02:00:00:00:00:a2", MAC: "02:00:00:00:00:a2", Label: "host-b", IP: "10.0.0.50"},
	}}
	if idx := indexOverrideTargets(dupPM, dupSnap); idx.hosts["10.0.0.50"] != nil {
		t.Fatalf("ambiguous IP resolved to a single host: %+v", idx.hosts["10.0.0.50"])
	}
}

// TestOverrideLabelsBounded keeps client-supplied audit labels within the sidecar
// cap without splitting runes, including in the override_updated event.
func TestOverrideLabelsBounded(t *testing.T) {
	e := NewDemoEngineForTest(t)
	label := strings.Repeat("€", 300)
	overrideRequest(t, e.testHandler(t), "PUT", "overrides/risks", fmt.Sprintf(`{"id":"act:wan-pf:ghost","device_name":%q}`, label), 200, nil)
	if r, ok := e.lastMerged.FindRisk("act:wan-pf:ghost"); !ok || r.DeviceName == "" || len(r.DeviceName) > overrides.MaxAuditLabelLen || !utf8.ValidString(r.DeviceName) {
		t.Fatalf("stored label has %d bytes (valid UTF-8: %v)", len(r.DeviceName), utf8.ValidString(r.DeviceName))
	}
	for _, ev := range e.Snapshot().Events {
		if ev.Type == "override_updated" {
			if len(ev.Summary) > 2*overrides.MaxAuditLabelLen || !utf8.ValidString(ev.Summary) {
				t.Fatalf("event summary has %d bytes", len(ev.Summary))
			}
			return
		}
	}
	t.Fatal("no override_updated event")
}
