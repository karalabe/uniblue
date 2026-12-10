// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karalabe/uniblue/internal/blast"
	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/classify"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/topology"
	"github.com/karalabe/uniblue/internal/unifi"
)

func newTestEngine() *Engine {
	snap := &unifi.Snapshot{
		Site:           "default",
		ControllerType: "integration-v1",
		Clients: []unifi.Client{
			{
				MAC:         "aa:bb:cc:dd:ee:01",
				Name:        "workstation-1",
				IP:          "192.0.2.10",
				NetworkName: "Default",
			},
		},
	}
	eng := &Engine{
		eventMode:      "poll-5s",
		snap:           snap,
		fullRescanCh:   make(chan string, 1),
		hostScanCh:     make(chan hostScanTask, 4),
		missingClients: make(map[string]missingClient),
		subscribers:    make(map[chan LiveEvent]struct{}),
		current: StateSnapshot{
			StartedAt:      time.Now().UTC(),
			UpdatedAt:      time.Now().UTC(),
			EventMode:      "poll-5s",
			Site:           "default",
			ControllerType: "integration-v1",
			Topology: &topology.Model{
				Site: "default",
				VLANs: []topology.VLANGroup{
					{
						Name:     "Default",
						Subnet:   "192.0.2.0/24",
						ZoneName: "Internal",
						Clients: []topology.ClientNode{
							{Name: "workstation-1", IP: "192.0.2.10", MAC: "aa:bb:cc:dd:ee:01", Placement: topology.PlacementOK},
						},
					},
				},
			},
		},
	}
	return eng
}

// TestHTTPHandlers verifies the dashboard HTML, static logo assets, JSON state
// endpoint, offline HTML export, and full/single-host rescan endpoints.
func TestHTTPHandlers(t *testing.T) {
	eng := newTestEngine()
	h := eng.testHandler(t)

	// GET / serves the self-contained dashboard HTML.
	t.Run("index", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET / status = %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Fatalf("GET / content-type = %q, want text/html", ct)
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Error("dashboard allows embedding in a frame")
		}
		if !strings.Contains(rec.Body.String(), "UniBlue") || !strings.Contains(rec.Body.String(), "/api/v1/events/stream") {
			t.Fatalf("GET / missing expected dashboard markup")
		}
	})

	// Unknown root subpaths return 404; unknown /api/ paths return JSON 404.
	t.Run("not_found", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/does-not-exist", nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET /does-not-exist status = %d, want 404", rec.Code)
		}

		recAPI := httptest.NewRecorder()
		h.ServeHTTP(recAPI, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/nope", nil))
		if recAPI.Code != http.StatusNotFound {
			t.Fatalf("GET /api/v1/nope status = %d, want 404", recAPI.Code)
		}
		var apiErr apiError
		if err := json.Unmarshal(recAPI.Body.Bytes(), &apiErr); err != nil || apiErr.Error != "not_found" {
			t.Fatalf("expected JSON not_found error, got %q (%v)", recAPI.Body.String(), err)
		}
	})

	// Embedded theme-specific SVG logos are served with image/svg+xml.
	for _, path := range []string{"/assets/logo-light.svg", "/assets/logo-dark.svg"} {
		t.Run("asset_"+path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+path, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want 200", path, rec.Code)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "image/svg+xml") {
				t.Fatalf("GET %s content-type = %q, want image/svg+xml", path, ct)
			}
			if !strings.Contains(rec.Body.String(), "<svg") {
				t.Fatalf("GET %s did not return SVG payload", path)
			}
		})
	}

	// GET /api/v1/state returns the live StateSnapshot JSON.
	t.Run("state", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/state", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/state status = %d, want 200", rec.Code)
		}
		var got StateSnapshot
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode /api/v1/state: %v", err)
		}
		if got.Site != "default" || got.EventMode != "poll-5s" {
			t.Fatalf("unexpected state: %+v", got)
		}
	})

	// GET /api/v1/health returns lightweight liveness and watchdog status.
	t.Run("health", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/health", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/health status = %d, want 200", rec.Code)
		}
		var got HealthResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode /api/v1/health: %v", err)
		}
		if got.Status != "ok" || got.Site != "default" || got.EventMode != "poll-5s" {
			t.Fatalf("unexpected health: %+v", got)
		}
	})

	// RenderStaticHTML produces a self-contained offline HTML report with embedded state.
	t.Run("static_html_export", func(t *testing.T) {
		var buf strings.Builder
		if err := RenderStaticHTML(&buf, eng.Snapshot()); err != nil {
			t.Fatalf("RenderStaticHTML: %v", err)
		}
		out := buf.String()
		if !strings.Contains(out, `id="uniblue-static-state"`) || !strings.Contains(out, "workstation-1") {
			t.Fatalf("RenderStaticHTML missing embedded state or client name")
		}
	})

	// POST /api/v1/scans and POST /api/v1/hosts/{id}/scan queue full or single-host
	// scans and reject unknown hosts with JSON 404.
	t.Run("scans", func(t *testing.T) {
		tooLarge := httptest.NewRecorder()
		h.ServeHTTP(tooLarge, httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/scans", strings.NewReader(strings.Repeat(" ", 8193))))
		if tooLarge.Code != http.StatusRequestEntityTooLarge || !strings.Contains(tooLarge.Body.String(), `"payload_too_large"`) || len(eng.fullRescanCh) != 0 {
			t.Fatalf("oversized request: %d %s", tooLarge.Code, tooLarge.Body.String())
		}

		// Full rescan
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/scans", nil))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("POST /api/v1/scans status = %d, want 202", rec.Code)
		}
		select {
		case <-eng.fullRescanCh:
		default:
			t.Fatalf("expected full rescan signal to be queued")
		}

		// Known host rescan via /api/v1/hosts/{id}/scan (by IP)
		recHost := httptest.NewRecorder()
		h.ServeHTTP(recHost, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/hosts/192.0.2.10/scan", nil))
		if recHost.Code != http.StatusAccepted {
			t.Fatalf("POST /api/v1/hosts/192.0.2.10/scan status = %d, want 202", recHost.Code)
		}
		select {
		case task := <-eng.hostScanCh:
			if task.client.IP != "192.0.2.10" {
				t.Fatalf("queued host IP = %q, want 192.0.2.10", task.client.IP)
			}
		default:
			t.Fatalf("expected host rescan to be queued")
		}

		// Known host rescan via POST /api/v1/scans body (by MAC)
		recHostBody := httptest.NewRecorder()
		h.ServeHTTP(recHostBody, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/scans", strings.NewReader(`{"host":"aa:bb:cc:dd:ee:01"}`)))
		if recHostBody.Code != http.StatusAccepted {
			t.Fatalf("POST /api/v1/scans {host:MAC} status = %d, want 202", recHostBody.Code)
		}
		select {
		case task := <-eng.hostScanCh:
			if task.client.MAC != "aa:bb:cc:dd:ee:01" {
				t.Fatalf("queued host MAC = %q, want aa:bb:cc:dd:ee:01", task.client.MAC)
			}
		default:
			t.Fatalf("expected host rescan via JSON body to be queued")
		}

		// Unknown host rescan returns JSON 404
		recUnknown := httptest.NewRecorder()
		h.ServeHTTP(recUnknown, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/hosts/192.0.2.99/scan", nil))
		if recUnknown.Code != http.StatusNotFound {
			t.Fatalf("POST /api/v1/hosts/192.0.2.99/scan status = %d, want 404", recUnknown.Code)
		}
		var apiErr apiError
		if err := json.Unmarshal(recUnknown.Body.Bytes(), &apiErr); err != nil || apiErr.Error != "not_found" {
			t.Fatalf("expected JSON not_found error, got %q", recUnknown.Body.String())
		}
	})
}

// TestEventsSSE verifies that /api/v1/events/stream sends an initial keepalive
// frame and streams live Engine events to subscribed clients.
func TestEventsSSE(t *testing.T) {
	eng := newTestEngine()
	srv := httptest.NewServer(eng.testHandler(t))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/events/stream", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/events/stream: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/events/stream status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("GET /api/v1/events/stream content-type = %q, want text/event-stream", ct)
	}

	br := bufio.NewReader(resp.Body)
	// First line should be the ": connected" keepalive comment.
	firstLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read initial SSE comment: %v", err)
	}
	if !strings.HasPrefix(firstLine, ": connected") {
		t.Fatalf("first SSE line = %q, want ': connected'", firstLine)
	}
	// Consume blank line separating comment frame.
	_, _ = br.ReadString('\n')

	// Emit a live event and confirm it arrives over SSE.
	eng.emit(LiveEvent{
		Type:     "client_joined",
		Severity: "info",
		Host:     "sensor-1",
		IP:       "192.0.2.55",
		Summary:  "sensor-1 joined IoT (192.0.2.55)",
	})

	var eventName, dataLine string
	for range 5 {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read SSE event line: %v", err)
		}
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "event: ") {
			eventName = strings.TrimPrefix(line, "event: ")
		}
		if strings.HasPrefix(line, "data: ") {
			dataLine = strings.TrimPrefix(line, "data: ")
			break
		}
	}
	if eventName != "uniblue" {
		t.Fatalf("SSE event name = %q, want 'uniblue'", eventName)
	}
	var got LiveEvent
	if err := json.Unmarshal([]byte(dataLine), &got); err != nil {
		t.Fatalf("unmarshal SSE payload %q: %v", dataLine, err)
	}
	if got.Type != "client_joined" || got.IP != "192.0.2.55" || got.ID == 0 {
		t.Fatalf("unexpected SSE event: %+v", got)
	}
}

// TestWiredUnplugEvictsFindingsImmediatelyAndReplugRescans verifies that when a
// wired client's switch access port drops link, UniBlue immediately removes the
// client and its cached vulnerabilities even while UniFi still caches the client,
// publishes the clean snapshot before notifying SSE subscribers, and queues a
// fresh security scan when the cable is plugged back in.
func TestWiredUnplugEvictsFindingsImmediatelyAndReplugRescans(t *testing.T) {
	const (
		swMAC  = "11:22:33:44:55:66"
		clMAC  = "aa:bb:cc:dd:ee:42"
		clIP   = "192.0.2.42"
		portNo = 7
	)
	makeSnap := func(portUp bool, includeClient bool) *unifi.Snapshot {
		s := &unifi.Snapshot{
			Site:           "default",
			ControllerType: "unifi-os",
			Networks: []unifi.Network{
				{ID: "net-iot", Name: "IoT", VLAN: "20", Subnet: "192.0.2.0/24", ZoneName: "IoT", IsolationEnabled: true},
			},
			Devices: []unifi.Device{
				{
					MAC:   swMAC,
					Name:  "USW-Main",
					Model: "USW-Pro-24",
					Type:  "usw",
					IP:    "192.0.2.2",
					Ports: []unifi.SwitchPort{
						{
							PortIdx:           portNo,
							Name:              "Ventilation",
							Up:                portUp,
							Enabled:           true,
							NativeNetworkName: "IoT",
							TaggedVLANMgmt:    "block_all",
						},
					},
				},
			},
		}
		if includeClient {
			s.Clients = []unifi.Client{
				{
					MAC:         clMAC,
					Name:        "ventilation-unit",
					IP:          clIP,
					NetworkID:   "net-iot",
					NetworkName: "IoT",
					VLAN:        "20",
					IsWired:     true,
					SwitchMAC:   swMAC,
					SwitchPort:  portNo,
				},
			}
		}
		return s
	}

	initSnap := makeSnap(true, true)
	hvacClient := initSnap.Clients[0]
	eng := &Engine{
		cfg:            &config.Config{},
		eventMode:      "poll-5s",
		snap:           initSnap,
		profilesByMAC:  map[string]probe.HostProfile{},
		findingsByMAC:  map[string][]checks.Finding{},
		missingClients: map[string]missingClient{},
		lastPorts:      snapshotPortStates(initSnap, config.NetworkConfig{}),
		anomalies:      newAnomalyTracker(),
		lastClasses:    map[string]classify.Result{},
		fullRescanCh:   make(chan string, 1),
		hostScanCh:     make(chan hostScanTask, 8),
		subscribers:    map[chan LiveEvent]struct{}{},
	}
	now := time.Now().UTC()
	eng.profilesByMAC[clMAC] = probe.HostProfile{
		Client:    hvacClient,
		OpenPorts: []int{56747},
		ScannedAt: now,
	}
	eng.findingsByMAC[clMAC] = []checks.Finding{
		{
			CheckID:           "UB-2026-0039",
			Title:             "Ventilation API exposed",
			BaseSeverity:      checks.SeverityHigh,
			EffectiveSeverity: checks.SeverityHigh,
			Client:            hvacClient,
			Port:              56747,
		},
	}
	eng.recomputeAndPublish(context.Background(), true, nil)

	before := eng.Snapshot()
	if len(before.Clients) != 1 {
		t.Fatalf("initial clients = %d, want 1", len(before.Clients))
	}
	hasCheckBefore := false
	for _, f := range before.Report.Findings {
		if f.CheckID == "UB-2026-0039" {
			hasCheckBefore = true
		}
	}
	if !hasCheckBefore {
		t.Fatalf("expected initial report to contain UB-2026-0039")
	}

	// Subscribe to SSE before unplugging so we verify snapshot freshness on event receipt.
	subCh, unsub := eng.Subscribe()
	defer unsub()

	// Step 1: Unplug Ethernet cable (port goes DOWN, but UniFi still caches the client).
	unplugSnap := makeSnap(false, true)
	toScan := eng.applySnapshotDelta(context.Background(), unplugSnap, now.Add(5*time.Second))
	if len(toScan) != 0 {
		t.Fatalf("unplug queued %d scans, want 0", len(toScan))
	}

	// Drain SSE events and verify e.Snapshot() already reflects zero vulnerabilities.
	var sawLeft, sawPortDown bool
	for {
		select {
		case ev := <-subCh:
			snapAtEvent := eng.Snapshot()
			for _, f := range snapAtEvent.Report.Findings {
				if f.CheckID == "UB-2026-0039" {
					t.Fatalf("SSE event %q arrived while stale UB-2026-0039 was still in Snapshot()", ev.Type)
				}
			}
			if ev.Type == "client_left" {
				sawLeft = true
			}
			if ev.Type == "port_link_down" {
				sawPortDown = true
			}
		default:
			goto drainedUnplug
		}
	}
drainedUnplug:
	if !sawLeft || !sawPortDown {
		t.Fatalf("expected client_left (%v) and port_link_down (%v) on unplug", sawLeft, sawPortDown)
	}
	afterUnplug := eng.Snapshot()
	if len(afterUnplug.Clients) != 0 {
		t.Fatalf("clients after unplug = %d, want 0", len(afterUnplug.Clients))
	}
	if len(eng.profilesByMAC) != 0 || len(eng.findingsByMAC) != 0 {
		t.Fatalf("expected profilesByMAC (%d) and findingsByMAC (%d) to be evicted immediately", len(eng.profilesByMAC), len(eng.findingsByMAC))
	}

	// Step 2: Plug Ethernet cable back in (port comes UP, client still cached by UniFi).
	replugSnap := makeSnap(true, true)
	toScan = eng.applySnapshotDelta(context.Background(), replugSnap, now.Add(15*time.Second))
	if len(toScan) != 1 || toScan[0].client.IP != clIP || !toScan[0].retryOnEmpty {
		t.Fatalf("replug toScan = %+v, want 1 task for %s with retryOnEmpty=true", toScan, clIP)
	}

	var sawJoined, sawPortUp bool
	for {
		select {
		case ev := <-subCh:
			if ev.Type == "client_joined" && strings.Contains(ev.Summary, "queuing security scan") {
				sawJoined = true
			}
			if ev.Type == "port_link_up" {
				sawPortUp = true
			}
		default:
			goto drainedReplug
		}
	}
drainedReplug:
	if !sawJoined || !sawPortUp {
		t.Fatalf("expected client_joined (%v) and port_link_up (%v) on replug", sawJoined, sawPortUp)
	}
	afterReplug := eng.Snapshot()
	if len(afterReplug.Clients) != 1 || afterReplug.Clients[0].LastScannedAt != nil {
		t.Fatalf("expected reconnected client to appear as unassessed pending scan, got %+v", afterReplug.Clients)
	}

	// Step 3: Simulate scan completion after replug: the unchanged UB-2026-0039
	// finding returns to the live dashboard WITHOUT re-firing a false finding_new
	// alert (carried forward across transient offline unplug), while a genuinely
	// new exposure (UB-0001) DOES fire finding_new.
	eng.mu.Lock()
	eng.profilesByMAC[clMAC] = probe.HostProfile{Client: hvacClient, OpenPorts: []int{23, 56747}, ScannedAt: now.Add(20 * time.Second)}
	eng.findingsByMAC[clMAC] = []checks.Finding{
		{
			CheckID:           "UB-2026-0039",
			Title:             "Ventilation API exposed",
			BaseSeverity:      checks.SeverityHigh,
			EffectiveSeverity: checks.SeverityHigh,
			Client:            hvacClient,
			Port:              56747,
		},
		{
			CheckID:           "UB-0001",
			Title:             "Cleartext Telnet Service",
			BaseSeverity:      checks.SeverityHigh,
			EffectiveSeverity: checks.SeverityHigh,
			Client:            hvacClient,
			Port:              23,
		},
	}
	eng.mu.Unlock()
	eng.recomputeAndPublish(context.Background(), false, nil)

	var sawDuplicateOld, sawGenuineNew bool
	for {
		select {
		case ev := <-subCh:
			if ev.Type == "finding_new" && strings.Contains(ev.Summary, "UB-2026-0039") {
				sawDuplicateOld = true
			}
			if ev.Type == "finding_new" && strings.Contains(ev.Summary, "UB-0001") {
				sawGenuineNew = true
			}
		default:
			goto drainedFinding
		}
	}
drainedFinding:
	if sawDuplicateOld {
		t.Fatalf("did not expect duplicate finding_new for unchanged UB-2026-0039 after brief unplug/replug")
	}
	if !sawGenuineNew {
		t.Fatalf("expected finding_new event for genuinely new UB-0001 after replug scan")
	}

	// Step 4: Verify rapid link-up while client was still in prevClients also queues rescan.
	eng.mu.Lock()
	p := eng.lastPorts[portKey(swMAC, portNo)]
	p.Up = false
	eng.lastPorts[portKey(swMAC, portNo)] = p
	eng.mu.Unlock()
	toScan = eng.applySnapshotDelta(context.Background(), makeSnap(true, true), now.Add(30*time.Second))
	if len(toScan) != 1 || toScan[0].client.IP != clIP {
		t.Fatalf("rapid link-up toScan = %+v, want rescan for %s", toScan, clIP)
	}
}

// TestWirelessLeaveGraceEvictsProfileAndFindings verifies that wireless clients
// still honor defaultLeaveGrace to prevent sleep/roam flapping, and evict both
// cached profiles and cached findings once the grace period expires.
func TestWirelessLeaveGraceEvictsProfileAndFindings(t *testing.T) {
	const (
		clMAC = "aa:bb:cc:dd:ee:99"
		clIP  = "192.0.2.99"
	)
	wifiClient := unifi.Client{
		MAC:         clMAC,
		Name:        "phone-1",
		IP:          clIP,
		NetworkName: "Default",
		IsWired:     false,
	}
	initSnap := &unifi.Snapshot{
		Site:    "default",
		Clients: []unifi.Client{wifiClient},
	}
	eng := &Engine{
		cfg:            &config.Config{},
		eventMode:      "poll-5s",
		snap:           initSnap,
		profilesByMAC:  map[string]probe.HostProfile{clMAC: {Client: wifiClient, OpenPorts: []int{80}}},
		findingsByMAC:  map[string][]checks.Finding{clMAC: {{CheckID: "UB-0001", Client: wifiClient, EffectiveSeverity: checks.SeverityMedium}}},
		missingClients: map[string]missingClient{},
		lastPorts:      map[string]portLiveState{},
		anomalies:      newAnomalyTracker(),
		lastClasses:    map[string]classify.Result{},
		prevRiskState:  &risk.State{ScoringVersion: risk.CurrentScoringVersion, Findings: map[string]checks.Severity{}},
		fullRescanCh:   make(chan string, 1),
		hostScanCh:     make(chan hostScanTask, 4),
		subscribers:    map[chan LiveEvent]struct{}{},
	}

	t0 := time.Now().UTC()
	// Absent at t0: should enter missingClients grace window without eviction.
	eng.applySnapshotDelta(context.Background(), &unifi.Snapshot{Site: "default"}, t0)
	if _, ok := eng.missingClients[clMAC]; !ok {
		t.Fatalf("expected wireless client to enter missingClients grace window")
	}
	if _, ok := eng.findingsByMAC[clMAC]; !ok {
		t.Fatalf("expected wireless findings to remain cached during grace window")
	}

	// Still absent after defaultLeaveGrace: both profile and findings must be evicted.
	eng.applySnapshotDelta(context.Background(), &unifi.Snapshot{Site: "default"}, t0.Add(defaultLeaveGrace+time.Second))
	if len(eng.profilesByMAC) != 0 || len(eng.findingsByMAC) != 0 || len(eng.missingClients) != 0 {
		t.Fatalf("expected wireless client eviction after grace: profiles=%d findings=%d missing=%d",
			len(eng.profilesByMAC), len(eng.findingsByMAC), len(eng.missingClients))
	}
}

// TestServeExitsImmediatelyWithActiveSSE verifies that cancelling the server
// context (as on Ctrl-C) immediately terminates open SSE streams and shuts down
// Serve without blocking on the graceful shutdown timeout.
func TestServeExitsImmediatelyWithActiveSSE(t *testing.T) {
	// Reserve an ephemeral localhost port then release it for Engine.Serve.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral port: %v", err)
	}
	addr := probeLn.Addr().String()
	_ = probeLn.Close()

	eng := newTestEngine()
	eng.opts.ListenAddr = addr
	eng.logger = slog.New(slog.NewTextHandler(io.Discard, nil))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- eng.Serve(ctx)
	}()

	// Wait until /api/v1/events/stream accepts connections and emits the initial SSE comment.
	var resp *http.Response
	for range 40 {
		resp, err = http.Get("http://" + addr + "/api/v1/events/stream")
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("connect /api/v1/events/stream: %v", err)
	}
	defer resp.Body.Close()

	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(line, ": connected") {
		t.Fatalf("unexpected initial SSE line %q (err=%v)", line, err)
	}

	// Simulate Ctrl-C while the browser SSE connection is still open.
	start := time.Now()
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("Serve took %s to exit with open SSE stream, want <500ms", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Serve hung on shutdown while SSE stream was open")
	}
}

// testHandler returns the handler Serve builds for a loopback listener.
func (e *Engine) testHandler(t *testing.T) http.Handler {
	t.Helper()
	srv, err := e.dashboardServer(t.Context(), net.IPv6loopback)
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler
}

// TestServePersistsPollingEvents checks that shutdown persists a buffered event and the
// alert of a poll that adopted a policy edit but has not queued it yet. A full scan
// canceled before publication must leave the policy baseline alone.
func TestServePersistsPollingEvents(t *testing.T) {
	var edited atomic.Bool
	ctrl := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch path := r.URL.Path; {
		case path == "/hook":
			t.Error("unexpected webhook delivery during shutdown")
		case path == "/proxy/network/integration/v1/sites":
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`)
		case strings.HasSuffix(path, "/firewall/policies") && edited.Load():
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"rule","name":"Guest rule","enabled":false}]}`)
		case strings.HasPrefix(path, "/proxy/network/v2/"):
			io.WriteString(w, `[]`)
		default:
			io.WriteString(w, `{"count":0,"totalCount":0,"data":[]}`)
		}
	}))
	defer ctrl.Close()
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = ctrl.URL, "fixture"
	cfg.UniFi.InsecureSkipVerify = true
	hook := httptest.NewServer(ctrl.Config.Handler)
	defer hook.Close()
	cfg.Notify.WebhookURL = hook.URL + "/hook"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, nil, Options{ListenAddr: "127.0.0.1:0", SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	e.webhookCoalesceWindow = time.Hour
	e.pollDelta(t.Context())
	e.recomputeAndPublish(t.Context(), true, nil)
	baseline := e.policyBaseline
	if !baseline.initialized {
		t.Fatal("missing initial policy baseline")
	}
	// t.Context outlives the server and the window is 1h, so only shutdown can flush this
	e.enqueueLiveEvents(t.Context(), "default", []risk.AlertEvent{{Type: "policy_changed", Summary: "earlier edit", Severity: checks.SeverityHigh}})

	// Holding recomputeMu stops the poll after it adopts the edit and before it queues the alert
	edited.Store(true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- e.Serve(ctx) }()
	e.recomputeMu.Lock()
	done := make(chan struct{})
	go func() {
		e.pollDelta(ctx)
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		e.mu.RLock()
		adopted := e.policyBaseline != baseline
		e.mu.RUnlock()
		if adopted {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			e.recomputeMu.Unlock()
			<-done
			<-served
			t.Fatal("poll did not adopt the policy edit")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	e.recomputeMu.Unlock()
	defer func() { <-done }()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(e.pendingWebhooksPath())
	if err != nil {
		t.Fatal(err)
	}
	var outbox []persistedWebhook
	if err := json.Unmarshal(raw, &outbox); err != nil {
		t.Fatal(err)
	}
	if len(outbox) != 1 || len(outbox[0].Diff.Events) != 2 {
		t.Fatalf("persisted policy edit = %+v", outbox)
	}
	events := outbox[0].Diff.Events
	if events[0].Summary != "earlier edit" || events[1].Type != "policy_changed" || events[1].Summary != "UniFi firewall policies changed" {
		t.Fatalf("unexpected persisted events: %+v", events)
	}

	// A full scan canceled while it waits for recomputeMu must leave the edit to the next scan
	edited.Store(false)
	baseline = e.policyBaseline
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	e.recomputeMu.Lock()
	scanned := make(chan error, 1)
	go func() { scanned <- e.runFullScan(ctx, "reconcile") }()
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if p := e.Snapshot().ScanProgress; p != nil && p.Phase == "evaluating" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	progress := e.Snapshot().ScanProgress
	cancel()
	e.recomputeMu.Unlock()
	if err := <-scanned; progress == nil || progress.Phase != "evaluating" || !errors.Is(err, context.Canceled) || e.policyBaseline != baseline {
		t.Fatalf("canceled scan: progress=%+v err=%v baseline changed=%t", progress, err, e.policyBaseline != baseline)
	}
}

// TestServeBoundsPollWait checks that Serve stops waiting for a stalled poll after its
// 1s shutdown budget and reports the missed deadline.
func TestServeBoundsPollWait(t *testing.T) {
	e := newTestEngine()
	e.opts.ListenAddr, e.logger = "127.0.0.1:0", slog.Default()
	e.pollMu.Lock()
	defer e.pollMu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	done := make(chan error, 1)
	go func() { done <- e.Serve(ctx) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdown with a stalled poll: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown did not time out")
	}
}

// TestScanProgressBroadcastWithoutActivitySpam verifies that live scan progress
// updates are exposed in Snapshot().ScanProgress and pushed over SSE to wake UI
// clients without cluttering the persisted Activity event history.
func TestScanProgressBroadcastWithoutActivitySpam(t *testing.T) {
	eng := newTestEngine()
	subCh, unsub := eng.Subscribe()
	defer unsub()

	eng.setScanProgress(&ScanProgress{
		Phase:       "probing",
		Label:       "Probing devices for open ports (3 of 10)…",
		Completed:   3,
		Total:       10,
		CurrentHost: "workstation-1",
		Percent:     28,
		Initial:     true,
	})

	snap := eng.Snapshot()
	if !snap.Scanning || snap.ScanProgress == nil {
		t.Fatalf("expected Scanning=true and non-nil ScanProgress, got %+v", snap)
	}
	if snap.ScanProgress.Phase != "probing" || snap.ScanProgress.Completed != 3 || snap.ScanProgress.Percent != 28 {
		t.Fatalf("unexpected ScanProgress: %+v", snap.ScanProgress)
	}
	if len(snap.Events) != 0 {
		t.Fatalf("expected transient scan_progress not to pollute Activity events, got %d events", len(snap.Events))
	}

	select {
	case ev := <-subCh:
		if ev.Type != "scan_progress" {
			t.Fatalf("SSE event type = %q, want scan_progress", ev.Type)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("expected transient scan_progress SSE notification")
	}

	eng.setScanProgress(nil)
	if after := eng.Snapshot(); after.ScanProgress != nil {
		t.Fatalf("expected ScanProgress to clear after setScanProgress(nil), got %+v", after.ScanProgress)
	}
}

// TestAPIV1EndpointsAndSSEReplay verifies the focused /api/v1/* read endpoints
// (health, findings, cves, hosts, hosts/{id}, isolation, events JSON filters)
// and Last-Event-ID replay on /api/v1/events/stream.
func TestAPIV1EndpointsAndSSEReplay(t *testing.T) {
	eng := NewDemoEngineForTest(t)
	eng.mu.Lock()
	eng.lastScanError = "unifi unreachable"
	eng.current.LastScanError = "unifi unreachable"
	eng.mu.Unlock()

	h := eng.testHandler(t)

	// 1. GET /api/v1/health reflects degraded status on scan error.
	recHealth := httptest.NewRecorder()
	h.ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/health", nil))
	if recHealth.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/health = %d, want 200", recHealth.Code)
	}
	var health HealthResponse
	if err := json.Unmarshal(recHealth.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if health.Status != "degraded" || health.LastScanError != "unifi unreachable" || health.ClientCount == 0 {
		t.Fatalf("unexpected health response: %+v", health)
	}

	// 2. GET /api/v1/findings supports severity filtering and rejects invalid severity with JSON 400.
	recFind := httptest.NewRecorder()
	h.ServeHTTP(recFind, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/findings?severity=high", nil))
	if recFind.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/findings?severity=high = %d, want 200", recFind.Code)
	}
	var findBody struct {
		Findings []checks.Finding `json:"findings"`
	}
	if err := json.Unmarshal(recFind.Body.Bytes(), &findBody); err != nil {
		t.Fatalf("decode findings: %v", err)
	}
	if len(findBody.Findings) == 0 {
		t.Fatal("expected demo high+ findings")
	}
	for _, f := range findBody.Findings {
		if f.EffectiveSeverity < checks.SeverityHigh {
			t.Fatalf("finding %s has severity %s < high", f.CheckID, f.EffectiveSeverity)
		}
	}
	if strings.Contains(recFind.Body.String(), `"UniFiActions"`) || strings.Contains(recFind.Body.String(), `"Summary"`) {
		t.Fatalf("expected snake_case remediation JSON tags, got PascalCase in: %s", recFind.Body.String()[:min(300, recFind.Body.Len())])
	}

	recBadSev := httptest.NewRecorder()
	h.ServeHTTP(recBadSev, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/findings?severity=bogus", nil))
	if recBadSev.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid severity, got %d", recBadSev.Code)
	}

	// 3. GET /api/v1/hosts and GET /api/v1/hosts/{id} resolve by ID, MAC, and IP.
	recHosts := httptest.NewRecorder()
	h.ServeHTTP(recHosts, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/hosts?state=exposed", nil))
	if recHosts.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/hosts?state=exposed = %d, want 200", recHosts.Code)
	}
	var hostsBody struct {
		Hosts []Entity `json:"hosts"`
	}
	if err := json.Unmarshal(recHosts.Body.Bytes(), &hostsBody); err != nil {
		t.Fatalf("decode hosts: %v", err)
	}
	if len(hostsBody.Hosts) == 0 {
		t.Fatal("expected exposed demo hosts")
	}
	sample := hostsBody.Hosts[0]
	for _, lookup := range []string{sample.ID, sample.MAC, sample.IP} {
		if lookup == "" {
			continue
		}
		recOne := httptest.NewRecorder()
		h.ServeHTTP(recOne, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/hosts/"+lookup, nil))
		if recOne.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/hosts/%s = %d, want 200 (%s)", lookup, recOne.Code, recOne.Body.String())
		}
		var got Entity
		if err := json.Unmarshal(recOne.Body.Bytes(), &got); err != nil || got.ID != sample.ID {
			t.Fatalf("lookup %q returned %+v (err=%v), want ID %q", lookup, got, err, sample.ID)
		}
	}

	// 4. GET /api/v1/cves and GET /api/v1/isolation return valid non-null arrays.
	recCVE := httptest.NewRecorder()
	h.ServeHTTP(recCVE, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/cves?kev=true", nil))
	if recCVE.Code != http.StatusOK || !strings.Contains(recCVE.Body.String(), `"exact":`) {
		t.Fatalf("GET /api/v1/cves?kev=true = %d %s", recCVE.Code, recCVE.Body.String())
	}

	recIso := httptest.NewRecorder()
	h.ServeHTTP(recIso, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/isolation?verdict=violation", nil))
	if recIso.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/isolation?verdict=violation = %d, want 200", recIso.Code)
	}
	var iso risk.IsolationMatrix
	if err := json.Unmarshal(recIso.Body.Bytes(), &iso); err != nil {
		t.Fatalf("decode isolation: %v", err)
	}
	for _, cell := range iso.Cells {
		if cell.Verdict != risk.IsolationViolation {
			t.Fatalf("unexpected non-violation cell %+v", cell)
		}
	}

	// 5. GET /api/v1/events returns JSON with since_id/type/limit filters, and
	// GET /api/v1/events/stream replays missed events via Last-Event-ID.
	eng.emit(LiveEvent{Type: "admin_activity", Severity: "medium", Summary: "ev1"})
	eng.emit(LiveEvent{Type: "policy_changed", Severity: "high", Summary: "ev2"})
	eng.emit(LiveEvent{Type: "honeypot_hit", Severity: "high", Summary: "ev3"})

	recAllEv := httptest.NewRecorder()
	h.ServeHTTP(recAllEv, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/events?type=admin_activity,policy_changed,honeypot_hit&limit=10", nil))
	if recAllEv.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/events = %d, want 200", recAllEv.Code)
	}
	var evResp struct {
		Events []LiveEvent `json:"events"`
	}
	if err := json.Unmarshal(recAllEv.Body.Bytes(), &evResp); err != nil {
		t.Fatalf("decode events: %v", err)
	}
	if len(evResp.Events) != 3 {
		t.Fatalf("expected 3 filtered events, got %d", len(evResp.Events))
	}
	// Newest-first: evResp.Events[2] is ev1, evResp.Events[1] is ev2, evResp.Events[0] is ev3.
	firstID := evResp.Events[2].ID

	srv := httptest.NewServer(h)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reqSSE, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/events/stream", nil)
	if err != nil {
		t.Fatalf("new SSE request: %v", err)
	}
	reqSSE.Header.Set("Last-Event-ID", strings.TrimSpace(strconv.FormatInt(firstID, 10)))
	respSSE, err := srv.Client().Do(reqSSE)
	if err != nil {
		t.Fatalf("SSE connect: %v", err)
	}
	defer respSSE.Body.Close()

	br := bufio.NewReader(respSSE.Body)
	var replayed []LiveEvent
	for len(replayed) < 2 {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read replayed SSE line: %v", err)
		}
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "data: ") {
			var ev LiveEvent
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev); err != nil {
				t.Fatalf("unmarshal replayed event: %v", err)
			}
			replayed = append(replayed, ev)
		}
	}
	if replayed[0].Summary != "ev2" || replayed[1].Summary != "ev3" {
		t.Fatalf("expected chronological replay [ev2, ev3], got [%s, %s]", replayed[0].Summary, replayed[1].Summary)
	}
}

// apiInfraTarget reads the device identity independently of transport verdict details.
type apiInfraTarget struct {
	// Target is the device name shown in the dashboard.
	Target string `json:"target"`
	// TargetID distinguishes equipment that shares a name.
	TargetID string `json:"target_id"`
	// Scope distinguishes the controller from its physical host.
	Scope string `json:"scope"`
	// OmittedLegs counts transport legs excluded from the response.
	OmittedLegs int `json:"omitted_legs"`
}

// getBlastJSON exercises the authenticated HTTP router and checks its JSON envelope.
func getBlastJSON(t *testing.T, h http.Handler, path, token string, status int, dest any) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/"+path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != status {
		t.Fatalf("GET %s = %d, want %d: %.200s", path, rec.Code, status, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), dest); err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return rec.Body.String()
}

// TestBlastAPI checks queue filters, payload size controls, and device aliases
// against the same published inventory that powers the dashboard.
func TestBlastAPI(t *testing.T) {
	const token = "test-blast-token"
	eng, err := NewDemoEngine(Options{APIToken: token})
	if err != nil {
		t.Fatal(err)
	}
	h := eng.testHandler(t)
	snap := eng.Snapshot()
	type response struct {
		siteBlastResponse
		// InfraBlast selects the identity fields of each infrastructure report.
		InfraBlast []apiInfraTarget `json:"infra_blast"`
	}
	var bounded response
	body := getBlastJSON(t, h, "blast?include_infra_legs=false", token, http.StatusOK, &bounded)
	if strings.Contains(body, `"legs":`) || !strings.Contains(body, `"omitted_legs":`) || len(bounded.InfraBlast) != len(snap.View.InfraBlast) {
		t.Fatal("bounded response must summarize transport legs without dropping scopes")
	}
	for i, scope := range bounded.InfraBlast {
		if full := snap.View.InfraBlast[i]; scope.TargetID != full.TargetID || scope.OmittedLegs != len(full.Legs) {
			t.Errorf("scope %s omits %d legs, want %d", scope.TargetID, scope.OmittedLegs, len(full.Legs))
		}
	}
	for _, opt := range []string{"", "?include_simulation=false", "?include_simulation=0", "?include_simulation=1", "?include_simulation=true", "?include_simulation=+TRUE+"} {
		var got response
		body := getBlastJSON(t, h, "blast"+opt, token, http.StatusOK, &got)
		if !strings.Contains(body, `"legs":`) || strings.Contains(body, `"omitted_legs":`) {
			t.Fatal("expected full infrastructure legs by default")
		}
		include := opt == "?include_simulation=1" || opt == "?include_simulation=true" || opt == "?include_simulation=+TRUE+"
		if strings.Contains(body, `"simulation":`) != include || include && !reflect.DeepEqual(got.Simulation, snap.View.Blast.Simulation) ||
			got.Site != snap.Site || !got.UpdatedAt.Equal(snap.UpdatedAt) ||
			len(got.Actions) != len(snap.View.Blast.Actions) || len(got.InfraBlast) != len(snap.View.InfraBlast) ||
			len(got.SuppressedActions) != len(snap.View.Blast.SuppressedActions) ||
			len(got.Cloud) != len(snap.View.Blast.Cloud) || len(got.Exposures) != len(snap.View.Blast.Exposures) {
			t.Fatalf("incorrect snapshot or graph for %q", opt)
		}
	}
	for _, filter := range []string{"lane=fix-now", "lane=reduce-exposure", "lane=verify", "priority=+p2+", "lane=reduce-exposure&priority=p3"} {
		q, _ := url.ParseQuery(filter)
		var got response
		getBlastJSON(t, h, "blast?"+filter, token, http.StatusOK, &got)
		if len(got.Actions) == 0 {
			t.Fatalf("no matching demo action for %s", filter)
		}
		check := func(l blast.Lane, p blast.Priority) {
			t.Helper()
			if q.Has("lane") && string(l) != q.Get("lane") || q.Has("priority") && !strings.EqualFold(string(p), strings.TrimSpace(q.Get("priority"))) {
				t.Errorf("%s returned lane %q priority %q", filter, l, p)
			}
		}
		for _, a := range got.Actions {
			check(a.Lane, a.HighestTierReduced)
		}
		for _, x := range got.Exposures {
			check(x.Lane, x.Priority)
		}
	}

	const bmc = "02:11:22:00:10:05"
	var bmcActions []blast.Action
	for _, id := range []string{bmc, "host:" + bmc, "192.168.10.5", "fd00:10::5"} {
		var got response
		getBlastJSON(t, h, "blast?host="+id, token, http.StatusOK, &got)
		if len(got.Actions) == 0 || len(got.Exposures) == 0 || len(got.Cloud) != 1 || got.Cloud[0].Asset != bmc || len(got.InfraBlast) != 0 {
			t.Fatalf("incomplete or unrelated rows for %s", id)
		}
		if bmcActions == nil {
			bmcActions = got.Actions
		} else if !reflect.DeepEqual(got.Actions, bmcActions) {
			t.Errorf("alias %s selected different actions", id)
		}
		for _, x := range got.Exposures {
			if x.Asset != bmc {
				t.Errorf("%s returned unrelated exposure for %q", id, x.Asset)
			}
		}
	}
	const nas = "02:11:22:00:10:12"
	for _, tc := range []struct {
		query string
		want  []string
		other string
	}{
		{"host=192.168.10.12", []string{"act:check:NERVA-TLS-CERTIFICATE-EXPIRED:" + nas + ":tcp/443"}, bmc},
		{"host=192.168.10.5&lane=+VERIFY+", []string{"act:verify:UB-0019:" + bmc + ":udp/623", "act:verify:UB-0020:" + bmc + ":tcp/443"}, nas},
	} {
		var got response
		getBlastJSON(t, h, "blast?"+tc.query, token, http.StatusOK, &got)
		var ids []string
		for _, a := range got.Actions {
			ids = append(ids, a.ID)
			if strings.Contains(a.ID, tc.other) || strings.Contains(tc.query, "lane=") && a.Lane != blast.LaneVerify {
				t.Errorf("%s returned unrelated action %s", tc.query, a.ID)
			}
		}
		for _, want := range tc.want {
			if !slices.Contains(ids, want) {
				t.Errorf("%s missing %s in %v", tc.query, want, ids)
			}
		}
	}
	var gateway response
	getBlastJSON(t, h, "blast?host=198.51.100.42", token, http.StatusOK, &gateway)
	if len(gateway.InfraBlast) != 2 || gateway.InfraBlast[0].Scope != "Controller" || gateway.InfraBlast[1].Target != "Dream Machine SE" {
		t.Fatalf("WAN address returned scopes %+v", gateway.InfraBlast)
	}
	var unknown response
	getBlastJSON(t, h, "blast?host=missing&include_simulation=true", token, http.StatusOK, &unknown)
	if unknown.Simulation == nil || unknown.Actions == nil || unknown.Exposures == nil || unknown.Cloud == nil || unknown.InfraBlast == nil ||
		len(unknown.Actions)+len(unknown.Exposures)+len(unknown.Cloud)+len(unknown.InfraBlast) != 0 {
		t.Fatal("unknown host must return empty arrays and the requested full graph")
	}
	for _, filter := range []string{"lane=unknown", "priority=P6", "include_simulation=yes", "include_simulation=t", "include_simulation="} {
		var body apiError
		getBlastJSON(t, h, "blast?"+filter, token, http.StatusBadRequest, &body)
		if body.Error != "invalid_parameter" || body.Message == "" {
			t.Errorf("invalid %s: %+v", filter, body)
		}
	}
	for _, path := range []string{"blast", "hosts/192.168.10.5/blast"} {
		var body apiError
		getBlastJSON(t, h, path, "", http.StatusUnauthorized, &body)
		if body.Error != "unauthorized" {
			t.Errorf("unauthenticated GET %s: %+v", path, body)
		}
	}
}

// TestHostBlastAPI follows the demo's management cascade and verifies hypothetical
// fixes are local to one request, including valid actions outside the host's baseline.
func TestHostBlastAPI(t *testing.T) {
	eng, err := NewDemoEngine(Options{})
	if err != nil {
		t.Fatal(err)
	}
	h := eng.testHandler(t)
	type response struct {
		// Site identifies the inventory that supplied these paths.
		Site string `json:"site"`
		// UpdatedAt is the publication time of the scan.
		UpdatedAt time.Time `json:"updated_at"`
		// Simulation holds reach and predecessor paths from Patient Zero.
		Simulation blast.HostSimulation `json:"simulation"`
		// RelevantActions lists the selected open remediations in queue order.
		RelevantActions []blast.Action `json:"relevant_actions"`
		// SuppressedActions includes the decisions covering selected remediations.
		SuppressedActions []blast.SuppressedAction `json:"suppressed_actions"`
		// InfraBlast contains infrastructure scopes for this host.
		InfraBlast []apiInfraTarget `json:"infra_blast"`
	}
	get := func(path string) response {
		t.Helper()
		var got response
		getBlastJSON(t, h, "hosts/"+path, "", http.StatusOK, &got)
		return got
	}
	const proxy = "192.168.10.20/blast"
	base := get(proxy)
	sim := base.Simulation
	if base.Site != eng.current.Site || !base.UpdatedAt.Equal(eng.current.UpdatedAt) || base.InfraBlast == nil || len(base.InfraBlast) != 0 || sim.AppliedFixes == nil || len(sim.AppliedFixes) != 0 ||
		sim.Mode != blast.ModeRealistic || sim.Host.Name != "Caddy Reverse Proxy" || sim.Host.EntryExposure != "WAN TCP/443" ||
		sim.DirectReach != 4 || sim.CascadedReach != 1 || !slices.ContainsFunc(sim.Paths, func(p blast.HostBlastPath) bool {
		return p.Hop == 2 && p.FromName == "Rack Server iDRAC" && p.Target.Name == "Rack Virtualization Server"
	}) {
		t.Fatalf("demo proxy: entry %s, direct %d, cascaded %d", sim.Host.EntryExposure, sim.DirectReach, sim.CascadedReach)
	}
	if !slices.ContainsFunc(sim.Paths, func(p blast.HostBlastPath) bool {
		return p.Hop == 1 && p.Target.Name == "Ubuntu Lab & AI Host" && p.Tier == "likely" &&
			slices.Contains(p.CutIDs, "act:patch:CVE-2024-6387:"+p.Target.ID)
	}) {
		t.Fatal("missing conditional sshd path from the proxy to the lab host")
	}
	if p, w := get(proxy+"?mode=proven").Simulation, get(proxy+"?mode=worst").Simulation; p.Mode != blast.ModeProven ||
		w.Mode != blast.ModeWorstCase || p.TotalReach != 0 || w.TotalReach <= sim.TotalReach {
		t.Fatalf("unexpected reach across modes: proven %d, realistic %d, worst %d", p.TotalReach, sim.TotalReach, w.TotalReach)
	}
	cuts := []string{"act:vlan-ingress:net-home", "act:check:NERVA-SMB-V1-ENABLED:02:11:22:00:10:12:tcp/445"}
	const other = "act:vlan-egress:net-home->net-iot"
	q := url.Values{"fix": {cuts[0], cuts[1], other}}
	fixed := get(proxy + "?" + q.Encode())
	if fixed.Simulation.TotalReach != sim.TotalReach-2 || !slices.Equal(fixed.Simulation.RelevantFixes, sim.RelevantFixes) ||
		slices.Contains(sim.RelevantFixes, other) || !reflect.DeepEqual(get(proxy), base) {
		t.Fatalf("reach after both cuts = %d, baseline = %d", fixed.Simulation.TotalReach, sim.TotalReach)
	}
	var wantIDs, gotIDs []string
	for _, a := range eng.current.View.Blast.Actions {
		if slices.Contains(sim.RelevantFixes, a.ID) || a.ID == other {
			wantIDs = append(wantIDs, a.ID)
		}
	}
	if !slices.Contains(sim.RelevantFixes, cuts[1]) || len(base.SuppressedActions) != 1 {
		t.Fatal("expected the accepted SMB fix in the simulation and one suppressed action")
	}
	smb := base.SuppressedActions[0]
	if smb.Action.ID != cuts[1] || smb.OverrideID != cuts[1] || smb.Disposition != "accept" || smb.Source != "config.yaml" || smb.Reason == "" {
		t.Fatalf("accepted SMB fix lost its decision: %+v", smb)
	}
	if !reflect.DeepEqual(fixed.SuppressedActions, base.SuppressedActions) {
		t.Fatalf("applying the accepted fix changed its suppressed action: %+v", fixed.SuppressedActions)
	}
	for _, a := range fixed.RelevantActions {
		gotIDs = append(gotIDs, a.ID)
	}
	if !slices.Equal(gotIDs, wantIDs) || !slices.Contains(gotIDs, other) {
		t.Fatalf("relevant actions %v, want %v", gotIDs, wantIDs)
	}
	// The guest has no baseline SMB path, but can still request the accepted fix.
	const guest = "192.168.50.11/blast?mode=proven"
	var fields map[string]json.RawMessage
	getBlastJSON(t, h, "hosts/"+guest, "", http.StatusOK, &fields)
	if _, ok := fields["suppressed_actions"]; ok {
		t.Fatal("guest response included suppressed actions without a matching fix")
	}
	if got := get(guest + "&fix=" + url.QueryEscape(cuts[1])); !reflect.DeepEqual(got.SuppressedActions, base.SuppressedActions) {
		t.Fatalf("missing applied SMB decision for guest: %+v", got.SuppressedActions)
	}
	if got := get(proxy + "?fix=act:wan-pf:pf-https").Simulation.Host.EntryExposure; got != "Local LAN" {
		t.Errorf("entry after closing proxy forward = %q", got)
	}
	for _, id := range []string{"dev:02:aa:bb:00:00:01", "02:aa:bb:00:00:01", "192.168.1.1", "198.51.100.42"} {
		gw := get(id + "/blast")
		if gw.Simulation.Host.Name != "Dream Machine SE" || gw.Simulation.DirectReach == 0 || gw.Simulation.CascadedReach == 0 ||
			len(gw.InfraBlast) != 2 || gw.InfraBlast[0].Scope != "Controller" || gw.InfraBlast[1].Scope != "Gateway" || gw.InfraBlast[1].TargetID != gw.Simulation.Host.ID {
			t.Errorf("gateway lookup %s did not return device paths and scope", id)
		}
	}
	for _, tc := range []struct {
		path, code string
		status     int
	}{
		{proxy + "?mode=typo", "invalid_parameter", http.StatusBadRequest},
		{proxy + "?fix=", "invalid_parameter", http.StatusBadRequest},
		{proxy + "?fix=%zz", "invalid_parameter", http.StatusBadRequest},
		{proxy + "?fix=act:wan-pf:pf-https&fix=%zz", "invalid_parameter", http.StatusBadRequest},
		{proxy + "?fix=act:typo", "invalid_parameter", http.StatusBadRequest},
		{proxy + "?fix=a,b", "invalid_parameter", http.StatusBadRequest},
		{proxy + "?fix=act:wan-pf:pf-https&fix=", "invalid_parameter", http.StatusBadRequest},
		{proxy + "?fix=act:port-tags:02:aa:bb:00:00:02:1", "invalid_parameter", http.StatusBadRequest},
		{"missing/blast", "not_found", http.StatusNotFound},
	} {
		var body apiError
		getBlastJSON(t, h, "hosts/"+tc.path, "", tc.status, &body)
		if body.Error != tc.code || body.Message == "" {
			t.Error(body)
		}
	}
	eng.current.View.Blast.Simulation = nil
	var missing apiError
	getBlastJSON(t, h, "hosts/"+proxy, "", http.StatusNotFound, &missing)
	if missing.Error != "not_found" || !strings.Contains(missing.Message, "simulation unavailable") {
		t.Errorf("known host without graph: %+v", missing)
	}
}

// TestHostBlastWithoutMAC checks both stable controller IDs and IPv6-only inventory
// when a client has no hardware address to link its drawer to the simulation.
func TestHostBlastWithoutMAC(t *testing.T) {
	clients := []unifi.Client{
		{ID: "client-A", IPv6: []string{"2001:DB8::A", "2001:DB8::1A"}},
		{IPv6: []string{"2001:DB8::B"}},
		{ID: "left", IP: "192.0.2.7"}, {ID: "right", IP: "192.0.2.7"},
	}
	eng := newTestEngine()
	eng.cfg, eng.snap.Clients = &config.Config{}, clients
	eng.recomputeAndPublish(t.Context(), false, nil)
	h := eng.testHandler(t)
	const drawerA, drawerB = "host:ip/2001:DB8::A", "host:ip/2001:DB8::B"
	const left, right = "host:ip/192.0.2.7/left", "host:ip/192.0.2.7/right"
	for _, tc := range []struct{ id, key, entity string }{
		{"2001:db8::a", "client-A", drawerA}, {"2001:db8::1a", "client-A", drawerA},
		{"client-A", "client-A", drawerA}, {drawerA, "client-A", drawerA},
		{"2001:db8::b", "2001:DB8::B", drawerB}, {drawerB, "2001:DB8::B", drawerB},
		{left, "left", left}, {right, "right", right},
	} {
		if ent := eng.Snapshot().View.Entities[tc.entity]; ent == nil || ent.Kind != "host" {
			t.Errorf("missing drawer %q", tc.entity)
		}
		var site blast.Report
		getBlastJSON(t, h, "blast?host="+tc.id, "", http.StatusOK, &site)
		if len(site.Cloud) != 1 || site.Cloud[0].Asset != tc.key {
			t.Errorf("cloud rows for %q = %+v", tc.id, site.Cloud)
		}
		var host struct {
			// Simulation identifies the selected asset independently of its drawer ID.
			Simulation blast.HostSimulation `json:"simulation"`
		}
		getBlastJSON(t, h, "hosts/"+url.PathEscape(tc.id)+"/blast", "", http.StatusOK, &host)
		if n := host.Simulation.Host; n.ID != tc.key || n.EntityID != tc.entity {
			t.Errorf("simulation for %q selected %q with drawer %q", tc.id, n.ID, n.EntityID)
		}
	}
}

// TestBlastOfflineForward checks that an offline backend can be found even when
// its only remaining reference is a suppressed action.
func TestBlastOfflineForward(t *testing.T) {
	const backend = "192.0.2.42"
	eng := newTestEngine()
	in := blast.Input{Snapshot: &unifi.Snapshot{
		PortForwards:     []unifi.PortForward{{ID: "offline", Enabled: true, Proto: "tcp", DstPort: "8443", FwdIP: backend, FwdPort: "8443"}},
		SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabled: true},
	}}
	report := blast.Evaluate(in)
	eng.current.View = &PresentationModel{Blast: &blast.Report{Exposures: report.Exposures}}
	h := eng.testHandler(t)
	get := func() blast.Report {
		var got blast.Report
		getBlastJSON(t, h, "blast?host=::ffff:192.0.2.42", "", http.StatusOK, &got)
		return got
	}
	if got := get(); !slices.ContainsFunc(got.Exposures, func(x blast.Exposure) bool { return x.Asset == backend && x.Entry == blast.Internet }) {
		t.Fatalf("missing forwarded backend in exposures: %+v", got.Exposures)
	}
	eng.current.View.Blast = &blast.Report{Actions: report.Actions}
	got := get()
	for _, want := range []string{"act:wan-pf:offline", "act:verify:upnp-leases:site"} {
		if !slices.ContainsFunc(got.Actions, func(a blast.Action) bool { return a.ID == want }) {
			t.Errorf("missing %s for offline backend", want)
		}
	}
	sa := blast.SuppressedAction{Action: blast.Action{
		ID: "act:wan-pf:offline", AffectedAssets: []string{backend}, Lane: blast.LaneReduceExposure, HighestTierReduced: blast.P2,
	}, OverrideID: "act:wan-pf:offline", Disposition: "accept"}
	other := blast.SuppressedAction{Action: blast.Action{
		ID: "act:wan-pf:other", AffectedAssets: []string{"192.0.2.44"}, Lane: blast.LaneReduceExposure, HighestTierReduced: blast.P2,
	}, OverrideID: "act:wan-pf:other", Disposition: "false-positive"}
	eng.current.View.Blast = &blast.Report{SuppressedActions: []blast.SuppressedAction{sa, other}}
	if got := get(); !reflect.DeepEqual(got.SuppressedActions, []blast.SuppressedAction{sa}) || len(got.Actions) != 0 {
		t.Fatalf("missing suppressed remedy for offline backend: %+v", got)
	}
	for _, filter := range []string{"lane=fix-now", "priority=P3", "host=192.0.2.43"} {
		var got blast.Report
		body := getBlastJSON(t, h, "blast?"+filter, "", http.StatusOK, &got)
		if strings.Contains(body, `"suppressed_actions"`) {
			t.Errorf("%s returned suppressed actions: %+v", filter, got.SuppressedActions)
		}
	}
}

// TestBlastAPIEgressTargets checks that the seventh sensor is still covered
// after the ranking display has filled its six asset chips.
func TestBlastAPIEgressTargets(t *testing.T) {
	const network = "sensors"
	snap := &unifi.Snapshot{
		Networks: []unifi.Network{{ID: network, Name: network, ZoneName: network}},
		FirewallPolicies: []unifi.FirewallPolicy{{Enabled: true, Action: "ALLOW", Protocol: "all", IPVersion: "both",
			Source:      unifi.PolicyEndpoint{ZoneName: network, AnyTarget: true, AnyPort: true},
			Destination: unifi.PolicyEndpoint{ZoneName: "External", AnyTarget: true, AnyPort: true}}},
	}
	eng := newTestEngine()
	for i := 1; i <= 7; i++ {
		cl := unifi.Client{ID: "sensor-" + strconv.Itoa(i), IP: "192.0.2." + strconv.Itoa(i), NetworkID: network}
		snap.Clients = append(snap.Clients, cl)
		eng.current.Clients = append(eng.current.Clients, ClientView{Client: cl})
	}
	report := blast.Evaluate(blast.Input{Snapshot: snap, NetCfg: config.NetworkConfig{
		IsolationPolicy: config.IsolationIntent{IoTVLANs: []string{network}},
	}})
	eng.current.View = &PresentationModel{Blast: &report}
	h := eng.testHandler(t)
	var got blast.Report
	getBlastJSON(t, h, "blast?host=192.0.2.7&lane=reduce-exposure", "", http.StatusOK, &got)
	const cut = "act:vlan-egress:sensors->internet"
	if !slices.ContainsFunc(got.Actions, func(a blast.Action) bool {
		return a.ID == cut && len(a.AffectedAssets) == 6 && !slices.Contains(a.AffectedAssets, "sensor-7")
	}) {
		t.Fatalf("seventh sensor's actions = %+v", got.Actions)
	}
	var host struct {
		// Simulation reports the effect of applying the VLAN egress control.
		Simulation blast.HostSimulation `json:"simulation"`
	}
	getBlastJSON(t, h, "hosts/sensor-7/blast?fix="+url.QueryEscape(cut), "", http.StatusOK, &host)
	if host.Simulation.Host.InternetState != "local-only (policy)" || !slices.Equal(host.Simulation.AppliedFixes, []string{cut}) {
		t.Fatalf("egress cut on seventh sensor = %+v", host.Simulation)
	}
}

// TestBlastAPIEdgeless checks the graph produced for a lone host and the API
// representation of snapshots whose empty edge list was never initialized.
func TestBlastAPIEdgeless(t *testing.T) {
	eng := newTestEngine()
	report := blast.Evaluate(blast.Input{Snapshot: eng.snap})
	if report.Simulation == nil || report.Simulation.Edges == nil || len(report.Simulation.Edges) != 0 {
		t.Fatalf("single-host graph = %+v", report.Simulation)
	}
	report.Simulation.Edges = nil
	eng.current.View = &PresentationModel{Blast: &report}
	var got blast.Report
	getBlastJSON(t, eng.testHandler(t), "blast?include_simulation=TRUE", "", http.StatusOK, &got)
	if got.Simulation == nil || got.Simulation.Edges == nil || len(got.Simulation.Edges) != 0 || report.Simulation.Edges != nil {
		t.Fatalf("edgeless graph = %+v, stored edges = %#v", got.Simulation, report.Simulation.Edges)
	}
}

// TestHostBlastCloudKey distinguishes a dedicated controller from identically named equipment.
func TestHostBlastCloudKey(t *testing.T) {
	d := unifi.Device{ID: "console-id", MAC: "02:00:00:00:00:01", Name: "Cloud Key", IP: "192.0.2.1", Type: "uck"}
	sw := unifi.Device{ID: "switch-id", MAC: "02:00:00:00:00:02", Name: d.Name, IP: "192.0.2.2", Type: "usw"}
	in := blast.Input{Snapshot: &unifi.Snapshot{Devices: []unifi.Device{d, sw}}}
	eng := newTestEngine()
	eng.current.View = BuildPresentationModel(in.Snapshot, risk.Report{}, in.NetCfg, nil, nil, nil, nil, nil)
	AttachBlast(eng.current.View, blast.Evaluate(in), blast.EvaluateAllInfra(in))
	h := eng.testHandler(t)
	for _, id := range []string{d.ID, d.IP, d.MAC, devEntityID(d.MAC)} {
		var got struct {
			// InfraBlast includes the Network application hosted on this console.
			InfraBlast []apiInfraTarget `json:"infra_blast"`
		}
		getBlastJSON(t, h, "hosts/"+id+"/blast", "", http.StatusOK, &got)
		if len(got.InfraBlast) != 1 || got.InfraBlast[0].Scope != "Controller" || got.InfraBlast[0].Target != "Network controller" {
			t.Errorf("Cloud Key alias %s returned %+v", id, got.InfraBlast)
		}
	}
	var got siteBlastResponse
	getBlastJSON(t, h, "blast?host="+sw.ID, "", http.StatusOK, &got)
	if len(got.InfraBlast) != 1 || got.InfraBlast[0].Scope != "Switch" {
		t.Errorf("switch sharing the controller name returned %+v", got.InfraBlast)
	}

	vm := unifi.Client{ID: "vm-id", IP: "192.0.2.3", Name: d.Name}
	in.ControllerHost = vm.IP
	in.Snapshot.Clients = []unifi.Client{vm}
	eng.current.Clients = []ClientView{{Client: vm}}
	AttachBlast(eng.current.View, blast.Evaluate(in), blast.EvaluateAllInfra(in))
	getBlastJSON(t, h, "hosts/"+vm.ID+"/blast", "", http.StatusOK, &got)
	if len(got.InfraBlast) != 1 || got.InfraBlast[0].Scope != "Controller" || got.InfraBlast[0].HostedOnID != vm.ID {
		t.Errorf("controller VM returned %+v", got.InfraBlast)
	}
}

// TestDashboardSimulationControls checks the controls shared by the live and offline dashboards.
func TestDashboardSimulationControls(t *testing.T) {
	html := string(dashboardHTML)
	for _, s := range []string{
		`data-action="checkup-page"`, `data-action="checkup-lane"`, "const checkupPageSize = 5", "Helps protect:",
		`let blastMode = "realistic"`, `<select id="blast-device"`, `blastControl("mode", "proven", "Proven"`,
		`blastControl("mode", "realistic", "Realistic"`, `blastControl("mode", "worst", "Worst-Case"`,
		"For this device", "All simulatable", "WAN Gateway",
	} {
		if !strings.Contains(html, s) {
			t.Errorf("missing %s", s)
		}
	}
	if strings.Contains(html, "nb-br") {
		t.Error("obsolete simulator badge is still referenced")
	}
	legend, canvas := strings.Index(html, `<div class="br-legend"`), strings.Index(html, `<div class="br-map"`)
	if legend < 0 || canvas < legend {
		t.Fatal("map legend must precede the canvas")
	}
}

// runDashboardScript loads the embedded UI without starting its network or render loops.
func runDashboardScript(t *testing.T, run string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to render the dashboard JavaScript")
	}
	_, script, ok := strings.Cut(string(dashboardHTML), "<script>")
	script, _, hasBootstrap := strings.Cut(script, "const staticEl =")
	if !ok || !hasBootstrap {
		t.Fatal("missing dashboard script")
	}
	const dom = `const assert = require("node:assert/strict");
const elements = new Map();
const document = {addEventListener() {}, querySelectorAll: () => [], getElementById(id) {
  if (!elements.has(id)) elements.set(id, {id, addEventListener() {}, querySelectorAll: () => []});
  return elements.get(id);
}};
const window = document, ResizeObserver = class {};`
	cmd := exec.Command(node)
	cmd.Stdin = strings.NewReader(dom + "\n" + script + "\n" + run)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run dashboard script: %v\n%s", err, out)
	}
}

// TestDashboardOverrideRequests checks shared-IP rules and the wire format used for edits.
func TestDashboardOverrideRequests(t *testing.T) {
	runDashboardScript(t, `
const rule = {host: "2001:db8::1", transport: "udp", port: 53, mode: "skip-active-probe", source: "ui"};
const ent = {id: "host:resolver", ipv6: ["2001:0DB8:0:0::1"], services: [{transport: "udp", port: 53, probe_opt_out_mode: rule.mode}]};
const card = drawerProbeCard({overrides: {writable: true, probe_opt_outs: [rule]}}, ent);
assert.match(card, /Shared IP rule/);
assert.match(card, /aria-label="Probe mode for udp\/53"[^>]+disabled/);
const calls = [];
globalThis.fetch = async (url, opts) => { calls.push(opts); return {ok: true}; };
(async () => {
  await apiOverrideRequest("PUT", "probe_opt_outs", rule);
  await apiOverrideRequest("DELETE", "probe_opt_outs?host=2001:db8::1&transport=udp&port=53");
  assert.equal(calls[0].headers["Content-Type"], "application/json");
  assert.deepEqual(JSON.parse(calls[0].body), rule);
  assert.equal(calls[1].headers["Content-Type"], undefined);
  assert.equal(calls[1].body, undefined);
  assert.equal(calls[1].headers["X-UniBlue-Request"], "1");
})();`)
}

// TestDashboardFirewallLogs exercises the Activity and host drawer with overlapping live and saved logs.
func TestDashboardFirewallLogs(t *testing.T) {
	runDashboardScript(t, `
const host = {id: "host:plug", kind: "host", ip: "192.0.2.10", label: "Plug", state: "ok"};
const log = {category: "SECURITY", src_ip: host.ip, message: "Plug was blocked from accessing Gateway by the Guest rules Firewall Policy."};
const recent = Array.from({length: 50}, (_, i) => ({...log, id: String(i), timestamp: new Date(Date.UTC(2026, 0, 1, 12, 0, i)).toISOString()}));
const last = recent.at(-1);
state = {events: [{type: "firewall_block", count: 14, first_hit: recent[36].timestamp, time: last.timestamp, summary: "Latest policy hit", ip: host.ip, policy: "Guest rules"}],
  report: {unifi_posture: {recent_logs: recent}}, view: {entities: {[host.id]: host}}};
const html = id => document.getElementById(id).innerHTML;
assert.deepEqual(humanEventType("controller_log"), {label: "Controller log", tone: "neutral"});
assert.equal(controllerLogKind({category: "ADMIN", event: "FIREWALL_EDIT"}), "admin_activity");
assert.equal(controllerLogKind({category: "THREATS", policy: "Suricata rule"}), "ids_threat");
assert.equal(controllerLogKind({category: "SECURITY", title: "IPS inspected a firewall policy"}), "controller_security");
assert.deepEqual(activityRows().map(r => [r.time, r.count, r.severity]), [[last.timestamp, 50, "info"]]);
state.report.unifi_posture.recent_logs = recent.slice(0, 40);
assert.equal(activityRows()[0].count, 50);
state.report.unifi_posture.recent_logs = recent;
renderActivity();
assert.match(html("view-activity"), /tag neutral">Firewall block</);
assert.match(html("view-activity"), />50x</);
drawerStack = [host.id];
renderDrawer();
assert.doesNotMatch(html("drawer-hd-content") + html("drawer-body"), /Router alert|Detected outbound threat/);
showToast(state.events[0]);
const different = [{...last, id: "second-host", src_ip: "192.0.2.11"}, {...last, id: "second-policy", policy: "Other rule"}];
recent.push(...different);
assert.deepEqual(activityRows().map(r => r.count).sort((a, b) => a - b), [1, 1, 50]);
recent.push({...log, kind: "controller_security", message: "Security notice"}, {...log, kind: "ids_threat", message: "Intrusion"},
  {...log, event: "HONEYPOT_TRIGGERED", message: "Trap"});
assert.deepEqual(hostSecurityLogs(host).map(r => r.type).sort(), ["honeypot_hit", "ids_threat"]);
activityFilter = "threats";
renderActivity();
assert.match(html("view-activity"), /Detected threat/);
assert.doesNotMatch(html("view-activity"), /Blocked threat|Firewall block|Security notice/);
renderDrawer();
assert.match(html("drawer-hd-content"), /Router alert \(2\)/);
assert.match(html("drawer-body"), /Detected outbound threat/);
assert.doesNotMatch(html("drawer-body"), /Blocked outbound threat|IPS blocked|router blocked/);

const scan = {...last, id: "lan", kind: "ids_threat", severity: "high", dst_ip: "10.0.0.2", message: "Signature matched"};
state.scanner_ips = [host.ip];
assert.equal(siteLogKind({...scan, src_ip: "::ffff:" + host.ip}), "scanner_ips_blocked");
assert.equal(siteLogKind({...scan, src_ip: "::ffff:" + host.ip, dst_ip: ""}), "ids_threat");
assert.equal(siteLogKind({...scan, dst_ip: "10.bad"}), "ids_threat");
assert.equal(siteLogKind({...scan, kind: "honeypot_hit"}), "honeypot_hit");
state.events = [{type: "scanner_ips_blocked", ip: host.ip, dst_ip: scan.dst_ip, time: scan.timestamp, summary: "Live scan notice", severity: "info"}];
state.report.unifi_posture.recent_logs = [scan];
assert.deepEqual(humanEventType("scanner_ips_blocked"), {label: "Scan detected by IDS/IPS", tone: "neutral"});
assert.deepEqual(activityRows().map(r => [r.type, r.severity, r.count]), [["scanner_ips_blocked", "info", 1]]);
showToast(state.events[0]);
renderDrawer();
assert.match(html("drawer-body"), /fix-card neutral"[\s\S]*UniBlue scan probe flagged by router IDS\/IPS/);
assert.match(html("drawer-body"), /10\.0\.0\.2/);
assert.doesNotMatch(html("drawer-hd-content") + html("drawer-body"), /Router alert|Detected outbound threat|Inspect running apps|fix-card crit/);
const wan = {...scan, id: "wan", dst_ip: "198.51.100.5"};
state.report.unifi_posture.recent_logs.push(wan);
renderDrawer();
assert.match(html("drawer-hd-content"), /Router alert \(1\)/);
assert.match(html("drawer-body"), /Detected outbound threat[^<]*198\.51\.100\.5/);
assert.match(html("drawer-body"), /Inspect running apps/);
renderActivity();
assert.match(html("view-activity"), /Detected threat/);
assert.doesNotMatch(html("view-activity"), /Scan detected by IDS\/IPS|Live scan notice/);`)
}

// TestDashboardCoverageAndVerdicts checks coverage labels and counts shared WAN findings once.
func TestDashboardCoverageAndVerdicts(t *testing.T) {
	runDashboardScript(t, `
const html = id => document.getElementById(id).innerHTML;

// Missing cable or isolation evidence prevents an all-clear result
state = {
  view: {
    census: {coverage_incomplete: true, cable_coverage_incomplete: true, total_wall_gates: 1},
    visibility: {wlans_available: false, missing_feeds: ["switch-ports (HTTP 500)", "rogue-aps (HTTP 500)"]},
    entities: {},
    physical: [],
    logical: [{name: "Guest", isolated: true, valve_state: "unknown"}],
    isolation: {unknown_count: 1, cells: [{verdict: "unknown"}]},
    wan_flows: []
  },
  report: {unifi_posture: {evil_twin_count: 0, evil_twin_known: false, neighbor_aps: 0}}
};
renderCheckup();
let checkup = html("view-checkup");
assert.match(checkup, /Network checkup incomplete/);
assert.doesNotMatch(checkup, /Your home network looks great|Nothing needs fixing right now|All sockets OK|All outdoor cables locked/);
assert.match(checkup, /House &amp; Outdoor Cables[\s\S]*Coverage unknown/);
assert.match(checkup, /Fake Wi-Fi Watch[\s\S]*Unknown \(feed unavailable\)/);
assert.doesNotMatch(checkup, /All clear \(0 nearby\)/);

// A detected radio remains visible when coverage is incomplete
state.report.unifi_posture.evil_twin_count = 2;
renderCheckup();
assert.match(html("view-checkup"), /Fake Wi-Fi Watch[\s\S]*2 suspicious!/);
state.report.unifi_posture = {evil_twin_count: 0, evil_twin_known: true, neighbor_aps: 4};
state.view.visibility = {wlans_available: true, missing_feeds: []};
state.view.census = {coverage_incomplete: false, cable_coverage_incomplete: false};
state.view.isolation = {unknown_count: 0, cells: []};
renderCheckup();
assert.match(html("view-checkup"), /Fake Wi-Fi Watch[\s\S]*All clear \(4 nearby\)/);

// A missing WLAN feed does not imply missing cable evidence
state.view.census = {coverage_incomplete: true, cable_coverage_incomplete: false};
state.view.visibility = {wlans_available: false, missing_feeds: ["wlan-config (HTTP 403)"]};
state.report.unifi_posture = {evil_twin_count: 0, evil_twin_known: false};
renderCheckup();
checkup = html("view-checkup");
assert.match(checkup, /Network checkup incomplete/);
assert.match(checkup, /House &amp; Outdoor Cables[\s\S]*All sockets OK/);
assert.match(checkup, /Fake Wi-Fi Watch[\s\S]*Unknown \(feed unavailable\)/);

// An unplaced lane has no confirmed containment
renderDevices();
assert.match(html("view-devices"), /Containment unverified/);

// Inventory-only children and LAN listeners have distinct reachability labels
const child = {id: "child:bridge/z1", kind: "child", label: "Hall Sensor", state: "unknown", state_label: "Child inventory", direct_lan_reachability: "non-ip-radio", identity_source: "zigbee2mqtt"};
const host = {id: "host:guest", kind: "host", label: "Guest Printer", state: "ok", scanned_at: "2026-01-01T00:00:00Z", assessment_complete: true, services: [
  {transport: "tcp", port: 631, label: "IPP", reachable: "unknown"},
  {transport: "tcp", port: 80, label: "HTTP", reachable: "vlan-only"},
  {transport: "tcp", port: 443, label: "HTTPS", reachable: "lan"}
]};
state.view.entities = {[child.id]: child, [host.id]: host};
assert.equal(humanStateLabel(child), "Child inventory");
assert.equal(humanStateTone(child), "neutral");
drawerStack = [child.id];
renderDrawer();
assert.match(html("drawer-body"), /inventory-only radio device/);
drawerStack = [host.id];
renderDrawer();
assert.match(html("drawer-body"), /Reachability Unverified/);
assert.match(html("drawer-body"), /Isolated VLAN \(Reachability Unverified\)/);
assert.match(html("drawer-body"), /Local Network \(Observed\)/);
assert.doesNotMatch(html("drawer-body"), /This Network Only|Whole Home/);

// Routed or unknown child devices prevent an all-clear Devices pillar while non-ip-radio does not
state.view.census = {coverage_incomplete: false, cable_coverage_incomplete: false};
state.view.visibility = {wlans_available: true, missing_feeds: []};
state.report.unifi_posture = {evil_twin_count: 0, evil_twin_known: true, neighbor_aps: 2};
renderCheckup();
assert.match(html("view-checkup"), /Devices &amp; Updates[\s\S]*?All 1 look good/);
state.view.entities["child:bridge/r1"] = {id: "child:bridge/r1", kind: "child", label: "PoE Cam", state: "unknown", direct_lan_reachability: "routed"};
renderCheckup();
checkup = html("view-checkup");
assert.match(checkup, /Network checkup incomplete/);
assert.match(checkup, /Devices &amp; Updates[\s\S]*?1 OK \(1 child device unassessed\)/);
assert.doesNotMatch(checkup, /All 1 look good/);

// Retained House sockets withhold all-locked/Sockets OK during switch-ports outage while preserving alerts
const sw = {id: "dev:sw1", kind: "device", role: "switch", label: "Core Switch", side: "inside", state: "ok"};
const okPort = {id: "port:sw1/1", kind: "port", device_id: "dev:sw1", port_idx: 1, port_state: "active", port_security: true, native_vlan: "Cameras", state: "ok"};
const customPort = {id: "port:sw1/3", kind: "port", device_id: "dev:sw1", port_idx: 3, port_state: "active", port_security: true, tagged_policy: "custom", native_vlan: "Cameras", state: "ok"};
const badPort = {id: "port:sw1/2", kind: "port", device_id: "dev:sw1", port_idx: 2, port_state: "active", tagged_policy: "all", state: "exposed", max_severity: "critical"};
state.view.entities = {"dev:sw1": sw, "port:sw1/1": okPort, "port:sw1/3": customPort};
state.view.physical = [{device_id: "dev:sw1", name: "Core Switch", side: "inside", model: "USW", port_ids: ["port:sw1/1", "port:sw1/3"]}];
state.view.wall_gates = [
  {port_id: "port:sw1/1", switch_name: "Core Switch", port_idx: 1, target_name: "Porch AP", state: "ok"},
  {port_id: "port:sw1/3", switch_name: "Core Switch", port_idx: 3, target_name: "Barn Switch", state: "ok"}
];
state.view.census = {coverage_incomplete: false, cable_coverage_incomplete: false, total_wall_gates: 2};
state.view.visibility = {missing_feeds: []};
renderHouse();
let house = html("view-house");
assert.match(house, /Porch AP<\/div>\s*<div class="small">Locked to Cameras</);
assert.match(house, /Barn Switch<\/div>\s*<div class="small">Device lock on · Cameras \+ custom VLANs</);
assert.doesNotMatch(house, /Barn Switch<\/div>\s*<div class="small">Locked to Cameras/);

state.view.census = {coverage_incomplete: true, cable_coverage_incomplete: true, total_wall_gates: 2};
state.view.visibility = {missing_feeds: ["switch-ports (timeout)"]};
renderHouse();
house = html("view-house");
assert.match(house, /switch-port feed unavailable/);
assert.match(house, /Last known: Locked to Cameras/);
assert.match(house, /Last known: Device lock on · Cameras \+ custom VLANs/);
assert.match(house, /Last known \(feed unavailable\)/);
assert.doesNotMatch(house, /all locked|Sockets OK|var\(--ok\)/);

// Global cable_coverage_incomplete without switch-ports outage withholds aggregate OK without marking fresh sockets stale
state.view.visibility = {missing_feeds: ["security-settings (HTTP 500)"]};
renderHouse();
house = html("view-house");
assert.match(house, /coverage incomplete/);
assert.match(house, /Coverage incomplete/);
assert.doesNotMatch(house, /Last known:|Last known \(feed unavailable\)|all locked|Sockets OK/);

// Known alerts stay visible during a switch-ports outage
state.view.entities["port:sw1/2"] = badPort;
state.view.physical[0].port_ids.push("port:sw1/2");
state.view.wall_gates.push({port_id: "port:sw1/2", switch_name: "Core Switch", port_idx: 2, target_name: "Yard AP", state: "exposed"});
state.view.visibility = {missing_feeds: ["switch-ports (timeout)"]};
renderHouse();
house = html("view-house");
assert.match(house, /1 needs attention/);
assert.match(house, /1 socket to check/);

// Unknown lane valve stays unverified even when network entity and containment are present, unless peerIssue wins
state.view.entities = {
  "net:iot": {id: "net:iot", kind: "network", label: "IoT", state: "ok", reasons: []},
  "net:guest": {id: "net:guest", kind: "network", label: "Guest", state: "exposed", reasons: [{id: "peer-coverage:net:guest"}]}
};
state.view.logical = [
  {name: "IoT", network_id: "net:iot", isolated: true, valve_state: "unknown", containment: {peers: {state: "unknown"}}},
  {name: "Guest", network_id: "net:guest", isolated: true, valve_state: "unknown", containment: {peers: {state: "unknown", detail: "AP peer state unknown."}}}
];
state.view.visibility = {wlans_available: false, missing_feeds: ["wlan-config (HTTP 403)"]};
state.report.unifi_posture = {
  evil_twin_known: false,
  neighbor_aps: 4,
  wlans: [{name: "Home", enabled: true, security: "wpapsk", wpa3_support: true, network_name: "Main"}]
};
renderDevices();
let devs = html("view-devices");
assert.match(devs, /IoT[\s\S]*?Containment unverified[\s\S]*?Network containment evidence unavailable\./);
assert.match(devs, /Guest[\s\S]*?Peer isolation unverified[\s\S]*?AP peer state unknown\./);
assert.match(devs, /4 neighboring Wi-Fi routers nearby \(copycat check unverified\)/);
assert.doesNotMatch(devs, /Neighboring Wi-Fi scan unavailable/);

// Rogue-AP outage still reports the radio scan unavailable
state.view.visibility = {missing_feeds: ["rogue-aps (HTTP 500)"]};
renderDevices();
assert.match(html("view-devices"), /Neighboring Wi-Fi scan unavailable/);

// WAN lists prefer flow entity, then target host, omit Inspect when neither exists, and keep unresolved forwards out of Open to internet
const wanRule = {id: "wan:pf:1", kind: "rule", role: "forward", label: "HTTPS", state: "exposed"};
const wanHost = {id: "host:web", kind: "host", label: "Web", ip: "192.0.2.5", state: "exposed"};
const unkHost = {id: "host:unk", kind: "host", label: "Ambiguous", ip: "192.0.2.11", state: "ok"};
const wanFlow = {id: "wan:pf:1", kind: "forward", rule_name: "HTTPS", label: "TCP 443 -> 192.0.2.5:443", target_id: "host:web", target_name: "Web", target_ip: "192.0.2.5", severity: "high", state: "exposed"};
const unkFlow = {id: "wanfwd:1", kind: "dnat", rule_name: "Unresolved DNAT", label: "DNAT destination unresolved", target_ip: "192.0.2.11", severity: "medium", state: "unknown"};
state.view = {
  entities: {"wan:pf:1": wanRule, "host:web": wanHost, "host:unk": unkHost, "dev:gw": {id: "dev:gw", kind: "device", role: "gateway", label: "Gateway"}},
  gateway_id: "dev:gw",
  wan_flows: [wanFlow, unkFlow],
  logical: [{name: "LAN", pinned_host_ids: ["host:web", "host:unk"]}],
  blast: {actions: []}
};
renderCheckup(); renderDevices();
assert.match(html("view-checkup"), /data-entity-id="wan:pf:1"[\s\S]*?Inspect →/);
devs = html("view-devices");
assert.match(devs, /Open to internet \(1\)/);
assert.match(devs, /data-entity-id="wan:pf:1"[\s\S]*?Inspect →/);
assert.match(devs, /Unresolved DNAT <span class="tag unk">Unknown<\/span>[\s\S]*?Target unverified \(<strong>192\.0\.2\.11<\/strong>\)/);
delete state.view.entities["wan:pf:1"];
renderCheckup(); renderDevices();
assert.match(html("view-checkup"), /data-entity-id="host:web"[\s\S]*?Inspect →/);
assert.match(html("view-devices"), /data-entity-id="host:web"[\s\S]*?Inspect →/);
delete state.view.entities["host:web"];
state.view.wan_flows = [wanFlow];
renderCheckup(); renderDevices();
const wanSection = html("view-checkup").slice(html("view-checkup").indexOf('id="checkup-wan"'), html("view-checkup").indexOf("Router Protection"));
const devWanSection = html("view-devices").slice(html("view-devices").indexOf("Open Doors to the Internet"));
assert.doesNotMatch(wanSection, /data-entity-id=|Inspect →/);
assert.doesNotMatch(devWanSection, /data-entity-id=|Inspect →/);

// A forward and its secondary host reason represent one action
const pfAct = "act:wan-forward:pf1";
const pfVM = {
  entities: {
    "wan:pf:1": {id: "wan:pf:1", kind: "rule", role: "forward", label: "RDP", state: "exposed", reasons: [{ref: "UB-UNIFI-PORTFWD", state: "exposed", severity: "critical", action_id: pfAct}]},
    "host:pc": {id: "host:pc", kind: "host", label: "Office PC", state: "exposed", reasons: [{ref: "UB-UNIFI-PORTFWD", state: "exposed", severity: "critical", action_id: pfAct, secondary: true}]}
  },
  wan_flows: [{id: "wan:pf:1", kind: "forward", rule_name: "RDP", target_id: "host:pc", severity: "critical", state: "exposed", action_id: pfAct}],
  queue: [{category: "wan", subject_id: "wan:pf:1", reason_ref: "UB-UNIFI-PORTFWD", severity: "critical", sentence: "WAN forward: Remote Desktop"}],
  blast: {actions: [{id: pfAct, lane: "fix-now", highest_tier_reduced: "P1", title: "Close RDP forward"}]}
};
assert.equal(checkupItems(pfVM).openCount, 1);
pfVM.blast.actions = [];
assert.equal(checkupItems(pfVM).openCount, 1);`)
}

// TestDashboardRecheckEvidence verifies that recheck_inconclusive marks
// finding evidence as coming from a previous check and that UB-0012 omits the
// literal default community string.
func TestDashboardRecheckEvidence(t *testing.T) {
	runDashboardScript(t, `
const host = {
  id: "host:cam", kind: "host", label: "Hall Camera", ip: "192.0.2.40", state: "exposed", max_severity: "high",
  reasons: [
    {id: "f1", kind: "check", ref: "UB-0040", port: 8080, state: "exposed", severity: "high", title: "Embedded Panel", evidence: "Panel responded", recheck_inconclusive: true},
    {id: "f2", kind: "check", ref: "UB-0012", port: 161, state: "exposed", severity: "medium", title: "SNMP", evidence: "SNMPv2c accepted the configured community without returning a system description"}
  ]
};
state = {view: {entities: {[host.id]: host}}};
drawerStack = [host.id];
renderDrawer();
const body = document.getElementById("drawer-body").innerHTML;
assert.match(body, /Previous check/);
assert.match(body, /Latest recheck was inconclusive; showing evidence from a previous check\./);
assert.match(body, /UB-0040 :8080 · high · Previous check \(recheck inconclusive\)/);
assert.match(body, /Accepts the default SNMP community/);
assert.doesNotMatch(body, /default 'public'/);
host.reasons[0].recheck_inconclusive = false;
renderDrawer();
const fresh = document.getElementById("drawer-body").innerHTML;
assert.doesNotMatch(fresh, /Previous check|Latest recheck was inconclusive/);`)
}

// TestDashboardConnectOnlyListeners checks that hosts with guarded connect-only
// listeners or incomplete sweeps are reported as unassessed without claiming
// printer or serial identity, while preserving independent findings.
func TestDashboardConnectOnlyListeners(t *testing.T) {
	runDashboardScript(t, `
const html = id => document.getElementById(id).innerHTML;
const guardedOnly = {id: "host:guard", kind: "host", label: "Relay Box", ip: "192.0.2.21", state: "unknown", connect_only_ports: [2222], unassessed_ports: [2222]};
const guardedExposed = {id: "host:pos", kind: "host", label: "Shop Server", ip: "192.0.2.22", state: "exposed", max_severity: "high", connect_only_ports: [2222], unassessed_ports: [2222],
  reasons: [{id: "r1", kind: "check", ref: "UB-0001", port: 23, state: "exposed", severity: "high", title: "Cleartext Telnet"}]};
const confirmedPrinter = {id: "host:printer", kind: "host", label: "Office LaserJet", ip: "192.0.2.24", state: "ok", scanned_at: "2026-01-01T00:00:00Z", assessment_complete: true, connect_only_ports: [9100]};
const silent = {id: "host:silent", kind: "host", label: "Quiet Box", ip: "192.0.2.23", state: "unknown"};
state = {
  view: {
    entities: {[guardedOnly.id]: guardedOnly, [guardedExposed.id]: guardedExposed, [confirmedPrinter.id]: confirmedPrinter, [silent.id]: silent},
    logical: [{name: "LAN", pinned_host_ids: [guardedExposed.id], unknown_host_ids: [guardedOnly.id, silent.id], clean_host_ids: [confirmedPrinter.id], total_hosts: 4}],
    service_coverage: {total_observed_endpoints: 2, connect_only_ports: 3, by_state: {"observed-protocol": 2}}
  }
};
assert.equal(humanStateLabel(guardedOnly), "Unassessed");
assert.equal(humanStateLabel(confirmedPrinter), "Looks good");
assert.equal(humanStateLabel(silent), "Unassessed");
state.scanning = true;
assert.equal(humanStateLabel(silent), "Checking…");
assert.equal(humanStateLabel(guardedOnly), "Unassessed");
state.scanning = false;
renderDevices();
const devs = html("view-devices");
assert.match(devs, /TCP\/2222 unassessed/);
assert.doesNotMatch(devs, /TCP\/9100 unassessed/);

drawerStack = [guardedOnly.id];
renderDrawer();
let body = html("drawer-body");
assert.match(body, /Guarded listener \(TCP\/2222\) received no application probes and remains unassessed \(not confirmed as a printer or serial device\)\./);
assert.match(body, /Partially assessed/);

drawerStack = [guardedExposed.id];
renderDrawer();
body = html("drawer-body");
assert.match(body, /Cleartext Telnet/);
assert.match(body, /Guarded listener \(TCP\/2222\) received no application probes and remains unassessed \(not confirmed as a printer or serial device\)\./);

drawerStack = [confirmedPrinter.id];
renderDrawer();
body = html("drawer-body");
assert.match(body, /looks healthy/);
assert.doesNotMatch(body, /Guarded listener|not confirmed as a printer|Partially assessed/);

drawerStack = ["panel:coverage"];
renderDrawer();
body = html("drawer-body");
assert.match(body, /Connect-only guarded ports \(no payload sent\): 3/);
assert.doesNotMatch(body, /Connect-only guarded ports \(unassessed\)/);

drawerStack = [silent.id];
renderDrawer();
body = html("drawer-body");
assert.match(body, /has not completed assessment yet/);
assert.doesNotMatch(body, /Guarded listener/);`)
}

// TestDashboardAssessmentCompleteFilter checks that partially assessed hosts with a
// scan timestamp remain counted as unassessed in header progress, Checkup, and the
// Devices filter.
func TestDashboardAssessmentCompleteFilter(t *testing.T) {
	runDashboardScript(t, `
const html = id => document.getElementById(id).innerHTML;
document.querySelector = () => null;
for (const id of ["status-pill", "nb-ck", "nb-hs", "nb-dv", "nb-ov", "app-footer"]) {
  Object.assign(document.getElementById(id), {style: {}, parentElement: {}, firstElementChild: {}, lastElementChild: {}});
}
const okHost = {id: "host:ok", kind: "host", label: "Desk PC", ip: "192.0.2.10", state: "ok", scanned_at: "2026-01-01T00:00:00Z", assessment_complete: true};
const partialHost = {id: "host:partial", kind: "host", label: "Slow Camera", ip: "192.0.2.11", state: "unknown", scanned_at: "2026-01-01T00:00:00Z"};
const vm = {
  entities: {[okHost.id]: okHost, [partialHost.id]: partialHost},
  census: {unassessed_count: 1},
  logical: [{name: "LAN", unknown_host_ids: [partialHost.id], clean_host_ids: [okHost.id], total_hosts: 2}],
  physical: [],
  queue: [],
  wan_flows: [],
  blast: {actions: []}
};
state = {view: vm, scanning: true};
renderHeader();
renderCheckup();
assert.match(document.getElementById("status-lbl").textContent, /Checking 1\/2/);
assert.match(html("view-checkup"), /Checked 1 of 2 devices so far/);
assert.match(html("view-checkup"), /Checking 1\/2/);
deviceFilter = "checking";
renderDevices();
let devs = html("view-devices");
assert.match(devs, /data-filter="checking">Checking \(1\)/);
assert.match(devs, /Slow Camera/);
assert.doesNotMatch(devs, /Desk PC/);

state.scanning = false;
renderHeader();
renderCheckup();
assert.match(html("view-checkup"), /data-device-filter="checking"[^]*?1 unassessed/);
renderDevices();
devs = html("view-devices");
assert.match(devs, /data-filter="checking">Unassessed \(1\)/);
assert.match(devs, /Slow Camera/);
assert.doesNotMatch(devs, /Desk PC/);`)
}

// TestDashboardPatchAdvisories renders the drawer fragment with each kind of
// advisory so known versions and client-specific guidance stay visible.
func TestDashboardPatchAdvisories(t *testing.T) {
	runDashboardScript(t, `
const ent = {id: "host:example", kind: "host", state: "ok", label: "Example", potential_cves: [
  {product: {label: "OpenSSH", version: "10.0p2"}, confidence: "version-ambiguous"},
  {product: {label: "OpenSSH", version: "8.2"}, needs_context: true, ssh_auth_hint: "probed port 22 offered publickey only"},
  {product: {label: "OpenSSH", version: "8.2"}, client_only: true},
  {product: {label: "OpenSSH"}, client_only: true, needs_context: true},
  {product: {label: "OpenSSH"}, needs_context: true},
  {product: {label: "OpenSSH"}}
].map(s => ({...s, total_cves: 1, max_cvss: 10}))};
ent.exact_cves = ["1", "2"].map(version => ({product: {label: "Example server", version}, total_cves: 2, max_cvss: 7}));
ent.reasons = ent.exact_cves.map((s, i) => ({id: "cve-exact:" + ent.id + "/" + i, kind: "cve",
  action_id: "act:patch-product:example:host", override_status: i === 0 ? "active" : ""}));
state = {view: {entities: {[ent.id]: ent}}};
drawerStack = [ent.id];
renderDrawer();
const html = document.getElementById("drawer-body").innerHTML;
for (const want of [
  "Software Updates Needed (1 · 1 overridden)",
  "Unverified Patch Advisories (3 products · 6 possible CVEs)",
  "OpenSSH 8.2</strong>", "OpenSSH 8.2 (client tools)</strong>", "OpenSSH (client tools)</strong>",
  "highest advisory CVSS 10.0", "Verify distro backport", "Verify SSH client tools",
  "Verify installed version. Verify platform applicability", "Verify installed version. Verify SSH client tools",
  "probed port 22 offered publickey only"
]) assert.ok(html.includes(want), want);`)
}

// TestDashboardHostAlertHistory keeps findings visible ahead of the newest router alerts.
func TestDashboardHostAlertHistory(t *testing.T) {
	runDashboardScript(t, `
const host = {id: "host:files", kind: "host", state: "exposed", ip: "192.0.2.10", label: "Files",
  reasons: [{kind: "check", ref: "UB-0002", state: "exposed"}],
  exact_cves: [{product: {label: "File server"}, total_cves: 5, top_cves: ["CVE-2025-1000", "CVE-2025-1001"]}]};
const logs = [1, 4, 3, 5, 2].map(n => ({kind: "ids_threat", dst_ip: host.ip, message: "Threat " + n,
  timestamp: "2026-01-0" + n + "T12:00:00Z"}));
logs.push({...logs[0], kind: "scanner_ips_blocked", message: "Scanner notice"});
state = {view: {entities: {[host.id]: host}}, report: {unifi_posture: {recent_logs: logs}}};
drawerStack = [host.id];
const body = () => { renderDrawer(); return document.getElementById("drawer-body").innerHTML; };
let page = body();
assert.match(page, /Software Updates Needed[^]*Findings \(1 open\)[^]*Recent Router Security Alerts \(5\)[^]*Scanner notice/);
assert.match(page, /nowrap">CVE-2025-1000<\/span>, <span style="white-space:nowrap">CVE-2025-1001<\/span> <span class="muted">\(\+3 more\)/);
assert.match(page, /Threat 5[^]*Threat 4[^]*Threat 3[^]*<details [^>]+>\s*<summary>Show 2 earlier router alerts<\/summary>\s*<div class="tech-body">[^]*Threat 2[^]*Threat 1[^]*<\/div>\s*<\/details>/);
logs.shift();
assert.match(body(), /Show 1 earlier router alert<\/summary>/);
logs.shift();
delete host.exact_cves;
host.reasons = [{kind: "check", ref: "UB-0002", state: "exposed", override_status: "active"}];
host.state = "ok";
logs.push({kind: "ids_threat", src_ip: host.ip, dst_ip: "198.51.100.7", message: "Outbound beacon", timestamp: "2026-01-06T12:00:00Z"});
page = body();
const head = document.getElementById("drawer-hd-content").innerHTML;
assert.match(head, /Router alert \(4\)<\/span><span class="tag neutral">Findings overridden</);
assert.doesNotMatch(head, /Services clean/);
assert.match(page, /only overridden findings, and your UniFi router logged <strong>4 security alerts involving this device<\/strong>/);
assert.doesNotMatch(page, /originating from this device|no open-port vulnerabilities/);
assert.match(page, /class="summary-box [^]*?<div class="dsec"><div class="dsec-t">Recent Router Security Alerts \(4\)/);
assert.match(page, /Detected outbound threat/);
assert.match(page, /Detected inbound threat/);
host.reasons = [];
page = body();
assert.match(document.getElementById("drawer-hd-content").innerHTML, /No active findings/);
assert.match(page, /no active service findings, and your UniFi router logged <strong>4 security alerts involving this device<\/strong>/);`)
}

// TestDashboardPortAndEntityDrawers distinguishes the cable route from the switch location.
func TestDashboardPortAndEntityDrawers(t *testing.T) {
	runDashboardScript(t, `
const sw = {id: "device:switch", label: "Switch", kind: "device", side: "inside", ip: "192.0.2.2", subtitle: "Switch · 192.0.2.2"};
const port = {id: "port:2", kind: "port", device_id: sw.id, port_idx: 2, port_zone: "external_uplink", port_state: "active", speed: 10, state: "exposed"};
const vm = {entities: {[sw.id]: sw, [port.id]: port}};
const row = {device_id: sw.id, name: sw.label, port_ids: [port.id]};
state = {view: vm}; drawerStack = [sw.id];
const originalCard = renderHWCard(vm, row);
for (const [support, label] of [["unsupported", "Not supported by hardware"], ["excluded", "Excluded from Global Switch Settings"], ["supported", "Supported"], ["", ""]]) {
  sw.switch_acl_support = support;
  renderDrawer();
  const body = document.getElementById("drawer-body").innerHTML;
  assert.equal(body.includes('<div class="k">Device Isolation (ACL)</div>'), Boolean(support));
  if (label) assert.ok(body.includes('<div class="kv" style="grid-column:1 / -1"><div class="k">Device Isolation (ACL)</div><div class="v">' + label + '</div></div>'));
  assert.equal(renderHWCard(vm, row), originalCard);
}
assert.equal(plainSummaryForEntity(vm, port), "This socket is on an indoor switch and feeds a cable running outside your house. An unidentified device is linked (10M).");
assert.match(renderHWCard(vm, row), /#2 \(active link\)/);
assert.match(drawerOverrideSection(vm, port), /Where does this socket or cable run\?/);
assert.match(drawerOverrideSection(vm, sw), /Where is this hardware physically located\?/);
sw.side = "outside"; port.port_state = "disabled";
assert.equal(plainSummaryForEntity(vm, port), "This socket is on an outdoor switch. Currently turned off.");
assert.match(renderHWCard(vm, row), /#2 \(disabled\)/);
sw.side = "inside"; port.port_zone = "internal"; port.port_state = "inactive_enabled";
assert.equal(plainSummaryForEntity(vm, port), "This is an indoor switch socket. Nothing is plugged in right now.");
assert.match(renderHWCard(vm, row), /#2 \(empty\)/);
port.peer_ids = ["camera"]; vm.entities.camera = {id: "camera", label: "Camera <A>", state: "ok"};
assert.match(plainSummaryForEntity(vm, port), /Nothing is plugged in right now\. Inventory still lists <strong>Camera &lt;A&gt;<\/strong> on this socket, with no active link\./);
assert.doesNotMatch(plainSummaryForEntity(vm, port), /Connected to/);
assert.match(renderHWCard(vm, row), /#2 \(empty\)/);
state = {view: vm}; drawerStack = [port.id]; renderDrawer();
assert.match(document.getElementById("drawer-body").innerHTML, /Last-known peer \(link down\)/);
assert.doesNotMatch(document.getElementById("drawer-body").innerHTML, /Connected device/);
port.port_state = "active";
assert.match(plainSummaryForEntity(vm, port), /Connected to <strong>Camera &lt;A&gt;<\/strong>/);
assert.match(renderHWCard(vm, row), /#2 \(Camera &lt;A&gt;\)/);
renderDrawer();
assert.match(document.getElementById("drawer-body").innerHTML, /Connected device/);
assert.equal(drawerSubtitle(sw), sw.subtitle);
assert.equal(drawerSubtitle({kind: "network", network_name: "Guest", subtitle: "VLAN 2"}), "VLAN 2");
assert.equal(drawerSubtitle({...sw, subtitle: "Switch", network_name: "Lab"}), 'Switch · Lab network · <span class="mono">192.0.2.2</span>');
state = {view: vm};
for (const kind of ["rule", "device", "port", "host"]) {
  const ent = {...(kind === "port" ? port : sw), kind, side: "outside"};
  vm.entities[ent.id] = ent; drawerStack = [ent.id];
  renderDrawer();
  const header = document.getElementById("drawer-hd-content").innerHTML;
  assert.equal(header.includes('tag neutral">Outdoor<'), kind !== "rule", kind);
  assert.equal(header.includes('tag blue">Internet / WAN<'), kind === "rule", kind);
}`)
}

// TestDashboardActivityAndIsolationCopy checks that badges and policy details identify the event.
func TestDashboardActivityAndIsolationCopy(t *testing.T) {
	runDashboardScript(t, `
const ssh = humanReason({ref: "UB-UNIFI-SSH-PASSWORD"}, {});
assert.equal(ssh.title, "Switches & APs allow password login over SSH");
assert.match(ssh.why, /shared site password across your adopted switches and APs/);
for (const summary of ["User accessed Network", "User LOGGED IN", "Signed in", "Admin login"]) {
  assert.deepEqual(humanEventType("admin_activity", summary), {label: "Admin login", tone: "blue"});
}
state = {view: {}, events: ["User logged in", "Updated loginless profile"].map(summary => ({type: "admin_activity", summary}))};
renderActivity();
const feed = document.getElementById("view-activity").innerHTML;
assert.match(feed, /Admin login<[^]*?class="act-msg">User logged in</);
assert.match(feed, /Admin change<[^]*?class="act-msg">Updated loginless profile</);
const cell = {dest_function: "gateway-admin", decisive_rule_name: "Gateway rule", decisive_reason: "Gateway rule", verdict: "violation"};
renderIsolationPanelDrawer({isolation: {cells: [cell, {...cell, dest_function: "trusted-lan-transit", source_network: "Guest", dest_network: "Management", decisive_rule_name: "Cross-AP rule", decisive_reason: "AP A → AP <B>"}]}}, "all");
const panel = document.getElementById("drawer-body").innerHTML;
assert.match(panel, />Gateway Admin</);
assert.match(panel, />Inter-VLAN Transit</);
assert.doesNotMatch(panel, /Trusted Home Network/);
assert.equal(panel.split("Gateway rule").length - 1, 1);
assert.match(panel, /Cross-AP rule<\/div>\s*<div[^>]*>AP A → AP &lt;B&gt;<\/div>/);
const transit = humanReason({ref: "UB-UNIFI-ISO-TRUSTED-TRANSIT"}, {});
assert.equal(transit.title, "Isolated network can initiate connections into another network");
assert.match(transit.why, /trusted, management, or other isolated network/);
assert.match(transit.fix, /other networks/);
assert.equal(humanServiceChip({label: "Open DNS :53", port: 53}), "DNS resolver :53");
assert.equal(humanServiceChip({label: "Open DNS"}), "DNS resolver");
assert.equal(humanServiceChip({label: "DNS resolver :53", port: 53}), "DNS resolver :53");
const dns = humanReason({ref: "UB-0010"}, {});
assert.equal(dns.title, "DNS resolver answered the scanner");
assert.match(dns.why, /answered the scanner on UDP 53/);
assert.doesNotMatch(dns.title + " " + dns.why, /Open recursive/i);
const vnc = humanReason({ref: "UB-0002"}, {});
assert.match(vnc.why, /does not test screen access or keyboard and mouse control/);
state = {
  view: {
    entities: {},
    logical: [
      {name: "Guest", isolated: true, containment: {archetype: "guest", lan_egress: {state: "blocked", detail: "Blocked from protected LANs and gateway administration"}}},
      {name: "IoT", isolated: true, containment: {archetype: "iot", lan_egress: {state: "open", violation: true, detail: "\"Allow All\" permits access to a protected LAN or gateway administration"}}},
      {name: "Printers", isolated: true, containment: {archetype: "isolated", lan_egress: {state: "restricted"}}},
      {name: "Cameras", isolated: true, containment: {archetype: "camera", lan_egress: {state: "unknown"}}}
    ]
  }
};
renderDevices();
const devices = document.getElementById("view-devices").innerHTML;
assert.doesNotMatch(devices, /LAN egress:/);
assert.match(devices, /class="tag ok" title="Blocked from protected LANs and gateway administration">Protected LANs &amp; admin: blocked</);
assert.match(devices, /class="tag crit" title="&quot;Allow All&quot; permits access to a protected LAN or gateway administration">Protected LANs &amp; admin: open</);
assert.match(devices, /class="tag ok" title="Blocked from protected LANs and gateway admin except approved pinholes\.">Protected LANs &amp; admin: restricted</);
assert.match(devices, /class="tag warn" title="Protected LAN and gateway admin policy telemetry is incomplete\.">Protected LANs &amp; admin: unknown</);`)
}

// TestDashboardPriorityPages checks the range shown for a partial last page.
func TestDashboardPriorityPages(t *testing.T) {
	runDashboardScript(t, `
const actions = Array.from({length: 16}, (_, i) => ({id: "act:patch:" + i, lane: "fix-now", highest_tier_reduced: "P2"}));
state = {view: {entities: {}, blast: {actions}}};
const page = n => { checkupPage = n; renderCheckup(); return document.getElementById("view-checkup").innerHTML; };
assert.match(page(0), /priority-pages"><span>1-5 of 16<\/span>/);
assert.match(page(3), /priority-pages"><span>16 of 16<\/span>/);
actions.pop();
assert.match(page(3), /priority-pages"><span>11-15 of 15<\/span>/);`)
}

// TestDashboardHeaderAndServiceChips protects the space reserved for signed-in
// controls and the readable label shared by service tags and the device drawer.
func TestDashboardHeaderAndServiceChips(t *testing.T) {
	html := string(dashboardHTML)
	for _, rule := range []string{
		"@media (max-width: 1240px)", ".nav-pills { order: 3; width: 100%;",
		".hdr-r .status-pill { min-width: 0; max-width: 100%; }",
		"#status-lbl { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }",
		"flex: 0 1 420px;", `if (lbl.includes("ssh-key-accepted")) return "SSH key invited" + suffix;`,
	} {
		if !strings.Contains(html, rule) {
			t.Errorf("dashboard missing %q", rule)
		}
	}
}

// TestDashboardDeviceLock renders the evaluated ports so the wire field names,
// finding ownership, wall cable severity, and port drawer are exercised together.
func TestDashboardDeviceLock(t *testing.T) {
	sw := unifi.Device{Type: "usw", MAC: "00:00:5e:00:53:01", Name: "Switch", Ports: []unifi.SwitchPort{
		{PortIdx: 1, Name: "Porch", Enabled: true, Up: true, NativeNetworkName: "Cameras", TaggedVLANMgmt: "block_all", TrustedPortMAC: "00:00:5e:00:53:ab", TrustedPortStatus: "trusted"},
		{PortIdx: 2, Name: "Gate", Enabled: true, Up: true, NativeNetworkName: "Cameras", TaggedVLANMgmt: "block_all", TrustedPortMAC: "00:00:5e:00:53:cd", TrustedPortStatus: "untrusted"},
	}}
	snap := &unifi.Snapshot{Devices: []unifi.Device{sw}}
	cfg := config.NetworkConfig{}
	ports, findings, _ := risk.AnalyzeSwitchPorts(snap, cfg, nil, nil)
	vm := BuildPresentationModel(snap, risk.Report{SwitchPorts: ports, Findings: findings}, cfg, nil, nil, nil, nil, nil)
	data, err := json.Marshal(vm)
	if err != nil {
		t.Fatal(err)
	}
	runDashboardScript(t, "state = {view: "+string(data)+"};"+`
const vm = state.view, gates = vm.wall_gates;
assert.equal(gates.length, 2);
const healthy = vm.entities[gates[0].port_id], mismatch = vm.entities[gates[1].port_id];
assert.equal(healthy.state, "ok");
assert.equal(mismatch.state, "exposed");
assert.equal(mismatch.max_severity, "critical");
assert.equal(gates[1].state, mismatch.state);
assert.match(gates[0].inline_fact, /UniFi device lock/);
renderHouse();
const house = document.getElementById("view-house").innerHTML;
assert.match(house, /Locked to Cameras/);
assert.match(house, /cable-pill crit [^"]*" data-entity-id="port:00:00:5e:00:53:01\/2"/);
assert.match(house, /Device lock reports untrusted/);
function body(ent) {
  drawerStack = [ent.id];
  renderDrawer();
  return document.getElementById("drawer-body").innerHTML;
}
assert.match(body(healthy), /Device Lock<\/div><div class="v">UniFi Device Lock \(00:00:5e:00:53:ab · trusted\) \(0 MACs\)/);
const reason = mismatch.reasons.find(r => r.ref === "UB-UNIFI-PORT-UNTRUSTED-DEVICE");
assert.ok(reason);
assert.match(reason.observed, /Device-lock=unifi\(00:00:5e:00:53:cd, untrusted\)/);
const hr = humanReason(reason, mismatch);
assert.match(hr.title, /Switch does not trust/);
assert.match(hr.why, /expects a specific UniFi device/);
assert.match(hr.fix, /Port Manager/);
assert.ok(body(mismatch).includes(hr.title));
const feeder = {ref: "UB-UNIFI-PORT-EXT-UPLINK"};
const locked = humanReason(feeder, healthy).why;
assert.match(locked, /compromised switch/);
assert.doesNotMatch(locked, /connect a laptop/);
const unlocked = humanReason(feeder, {port_security: false}).why;
assert.match(unlocked, /someone could unplug it and connect a laptop/);
assert.doesNotMatch(unlocked, /device lock|compromised switch/i);
healthy.trusted_port_status = "<pending>";
assert.match(body(healthy), / · &lt;pending&gt;\)/);
healthy.trusted_port_mac = ""; healthy.port_security_unknown = true;
assert.match(body(healthy), /Unknown \(0 MACs\)/);
healthy.port_security_unknown = false; healthy.mac_table_count = 1;
assert.match(body(healthy), /MAC Restriction \(1 MAC\)/);
healthy.port_security = false; healthy.mac_table_count = 0; healthy.peer_ids = ["camera"];
assert.match(body(healthy), /Off \(MAC count unavailable\)/);
`)
}

// TestDashboardSwitchPortControls renders the port drawer from evaluated switch
// records, including a LAG member whose switch omits the primary port index.
func TestDashboardSwitchPortControls(t *testing.T) {
	sw := unifi.Device{Name: "Switch", MAC: "00:00:5e:00:53:01", Type: "usw",
		Ports: []unifi.SwitchPort{
			{PortIdx: 1, Enabled: true, Up: true, Dot1XCtrl: "auto", Dot1XStatus: "authorized", VoiceNetworkName: "Phones <HQ>", STPPortMode: new(false)},
			{PortIdx: 2, Enabled: true, OpMode: "mirror", MirrorPortIdx: 7},
			{PortIdx: 3, Enabled: true, IsLAGMember: true, AggregatedBy: 8},
			{PortIdx: 4, Enabled: true, IsLAGMember: true},
			{PortIdx: 5, Enabled: true, Dot1XCtrl: "mac_based", PortSecurityEnabled: true},
			{PortIdx: 6, Enabled: true, Dot1XCtrl: "multi_host"},
			{PortIdx: 7, Enabled: true, Dot1XCtrl: "auto", TrustedPortMAC: "00:00:5e:00:53:02"},
		}}
	s := &unifi.Snapshot{Devices: []unifi.Device{sw}, SecuritySettings: &unifi.SiteSecuritySettings{Dot1XEnabled: new(true)}}
	cfg := config.NetworkConfig{PhysicalPorts: []config.PhysicalPortRule{{Device: sw.MAC, Port: 1, Zone: "external"}}}
	render := func() string {
		t.Helper()
		ports, fs, _ := risk.AnalyzeSwitchPorts(s, cfg, map[string]struct{}{"phones <hq>": {}}, nil)
		vm := BuildPresentationModel(s, risk.Report{SwitchPorts: ports, Findings: fs}, cfg, nil, nil, nil, nil, nil)
		data, err := json.Marshal(vm)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	on := render()
	s.SecuritySettings.Dot1XEnabled = new(false)
	off := render()
	s.SecuritySettings.Dot1XEnabled = nil
	unknown := render()
	runDashboardScript(t, "state = {view: "+on+"};"+`
function portBody(n) {
  const port = Object.values(state.view.entities).find(e => e.kind === "port" && e.port_idx === n);
  drawerStack = [port.id];
  renderDrawer();
  return document.getElementById("drawer-body").innerHTML;
}
function reason(n, ref) {
  return Object.values(state.view.entities).find(e => e.kind === "port" && e.port_idx === n).reasons.find(r => r.ref === "UB-UNIFI-" + ref);
}
assert.match(reason(2, "PORT-MIRROR").observed, /traffic from port #7/);
assert.match(reason(1, "PORT-VOICE-VLAN").observed, /Voice VLAN "Phones <HQ>"/);
assert.match(reason(1, "PORT-STP-DISABLED").observed, /Spanning Tree .* disabled on port/);
const socket = "00:00:5e:00:53:01:2";
for (const [ref, title, action] of [
  ["PORT-MIRROR", /copy of other traffic/, reason(2, "PORT-MIRROR").action_id],
  ["PORT-VOICE-VLAN", /trusted voice network/, reason(1, "PORT-VOICE-VLAN").action_id],
  ["PORT-STP-DISABLED", /Loop protection is off on this socket/, reason(1, "PORT-STP-DISABLED").action_id],
  ["PORT-MAC-MISMATCH", /MAC restriction/, "act:port-mac:" + socket],
  ["SWITCH-STP-DISABLED", /site's switches/, "act:switch-config:stp"],
  ["SWITCH-DOT1X-FALLBACK", /fail authentication/, "act:switch-config:dot1x-fallback"],
]) {
  const human = humanReason({ref: "UB-UNIFI-" + ref}, {});
  assert.match(human.title, title);
  assert.ok(human.why && human.fix);
  assert.match(drawerRiskFooter({overrides: {writable: true}}, {action_id: action}, ""), /Override\.\.\./);
}
const auth = portBody(1);
assert.match(auth, /802\.1X \(auto\)/);
assert.match(auth, /802\.1X Status<\/div><div class="v">authorized/);
assert.match(auth, /Voice VLAN<\/div><div class="v">Phones &lt;HQ&gt;/);
assert.match(auth, /STP State<\/div><div class="v mono">Disabled on port/);
assert.doesNotMatch(auth, />Port Mode</);
const mirror = portBody(2);
assert.match(mirror, /Port Mode<\/div><div class="v">Mirror \(from port #7\)/);
assert.doesNotMatch(mirror, />Voice VLAN</);
assert.match(portBody(3), /Link Aggregation \(primary port #8\)/);
assert.match(portBody(4), /Link Aggregation<\/div>/);
assert.match(portBody(5), /MAC Restriction · 802\.1X \(mac-based\)/);
assert.match(portBody(7), /UniFi Device Lock \(00:00:5e:00:53:02\) · 802\.1X \(auto\)/);
assert.match(portBody(6), /802\.1X \(multi-host - weak\)/);
`+"state = {view: "+off+"};"+`
assert.match(portBody(1), /802\.1X \(auto\) - disabled at site/);
`+"state = {view: "+unknown+"};"+`
assert.match(portBody(1), /802\.1X \(auto\) - site setting unknown/);
assert.match(portBody(5), /MAC Restriction · 802\.1X \(mac-based\) - site setting unknown/);
assert.match(state.view.wall_gates[0].inline_fact, /Verify device lock/);
`)
}

// TestDashboardSafetyHoneypotAndPostureNotes verifies partial/full honeypot
// VLAN coverage, Intrusion Shield scanner-allowlist hint, and Good-to-know
// warning sorting and badges in Checkup.
func TestDashboardSafetyHoneypotAndPostureNotes(t *testing.T) {
	runDashboardScript(t, `
state = {
  view: { entities: {}, blast: { actions: [] } },
  report: {
    unifi_posture: {
      settings: { ips_mode: "ips", honeypot_enabled: true, honeypot_ips: ["10.0.0.2", "10.99.0.2", "10.100.0.2"] },
      health: { wan_status: "ok" },
      honeypot_covered_lans: 3,
      honeypot_eligible_lans: 5,
      honeypot_missing_lans: ["Cameras", "Servers"],
      scanner_ips_allowlist_missing: true
    },
    posture_notes: [
      { severity: "info", title: "Wireless meshing is enabled", detail: "Info detail" },
      { severity: "low", title: "Honeypot coverage excludes some LANs", detail: "Missing on Cameras, Servers." },
      { severity: "low", title: "UniBlue scanner IP is not on the UniFi IPS allow list", detail: "Scanner detail" }
    ]
  }
};
renderCheckup();
let html = document.getElementById("view-checkup").innerHTML;
assert.match(html, /Intrusion Shield[\s\S]*?Blocks attacks; scanner IP not allowlisted[\s\S]*?chk-val ok">Blocking threats/);
assert.match(html, /Intruder Trap[\s\S]*?Missing on Cameras, Servers[\s\S]*?chk-val warn">Partial \(3\/5 VLANs\)/);
assert.match(html, /Good to know \(3 notes\)<\/span><span class="nav-cnt warn"[^>]*>2 warnings<\/span>/);
assert.ok(html.indexOf("Honeypot coverage excludes some LANs") < html.indexOf("Wireless meshing is enabled"), "warnings should sort before info notes");
assert.match(html, /posture-note-tag">Warning<\/span><div class="posture-note-title">Honeypot coverage excludes some LANs/);
assert.doesNotMatch(html, /posture-note-tag">[^<]+<\/span><div class="posture-note-title">Wireless meshing is enabled/);

state.report.unifi_posture.settings.ips_mode = "ids";
renderCheckup();
html = document.getElementById("view-checkup").innerHTML;
assert.match(html, /Intrusion Shield[\s\S]*?Logs threats; scanner IP not allowlisted[\s\S]*?chk-val ok">Alerting only/);

state.report.unifi_posture.settings.ips_mode = "ipsinline";
renderCheckup();
html = document.getElementById("view-checkup").innerHTML;
assert.match(html, /Intrusion Shield[\s\S]*?Blocks attacks; scanner IP not allowlisted[\s\S]*?chk-val ok">Blocking threats/);

state.report.unifi_posture.scanner_ips_allowlist_missing = false;
renderCheckup();
html = document.getElementById("view-checkup").innerHTML;
assert.match(html, /Intrusion Shield[\s\S]*?Blocks attacks automatically[\s\S]*?chk-val ok">Blocking threats/);

state.report.unifi_posture.settings.ips_mode = "ids";
renderCheckup();
html = document.getElementById("view-checkup").innerHTML;
assert.match(html, /Intrusion Shield[\s\S]*?Logs threats without blocking[\s\S]*?chk-val ok">Alerting only/);

state.report.unifi_posture.settings.ips_mode = "ips";
state.report.unifi_posture.honeypot_covered_lans = 0;
state.report.unifi_posture.honeypot_eligible_lans = 4;
state.report.unifi_posture.honeypot_missing_lans = ["Cameras", "Guest", "IoT", "Servers"];
renderCheckup();
html = document.getElementById("view-checkup").innerHTML;
assert.match(html, /Intruder Trap[\s\S]*?Missing on Cameras, Guest \+2 more[\s\S]*?chk-val warn">None \(0\/4 VLANs\)/);

state.report.unifi_posture.honeypot_covered_lans = 5;
state.report.unifi_posture.honeypot_eligible_lans = 5;
state.report.unifi_posture.honeypot_missing_lans = [];
state.report.posture_notes = [{ severity: "info", title: "Wireless meshing is enabled", detail: "Info detail" }];
renderCheckup();
html = document.getElementById("view-checkup").innerHTML;
assert.match(html, /Intrusion Shield[\s\S]*?Blocks attacks automatically[\s\S]*?chk-val ok">Blocking threats/);
assert.match(html, /Intruder Trap[\s\S]*?Decoy address catches scans[\s\S]*?chk-val ok">Active \(5\/5 VLANs\)/);
assert.match(html, /Auto Port Opening[\s\S]*?chk-val neutral">Unknown</);
assert.match(html, /Good to know \(1 note\)<\/span><\/summary>/);

state.report.unifi_posture.settings.upnp_enabled = false;
state.report.unifi_posture.settings.upnp_enabled_known = true;
renderCheckup();
html = document.getElementById("view-checkup").innerHTML;
assert.match(html, /Auto Port Opening[\s\S]*?chk-val ok">Off \(safer\)</);

state.report.unifi_posture.settings = { ips_mode: "ips", upnp_enabled: true };
renderCheckup();
html = document.getElementById("view-checkup").innerHTML;
assert.match(html, /Auto Port Opening[\s\S]*?chk-val warn">On \(risky\)</);

state.report.visibility = { settings_available: false };
renderCheckup();
html = document.getElementById("view-checkup").innerHTML;
assert.match(html, /Auto Port Opening[\s\S]*?chk-val warn">Unknown \(feed unavailable\)</);
`)
}

// TestDashboardUnusedLinkedPort checks that a port marked unused with an active
// link uses active-link copy rather than empty-jack copy on port and mixed switch
// drawers, while empty jacks keep empty-jack copy.
func TestDashboardUnusedLinkedPort(t *testing.T) {
	const garageMAC = "00:00:5e:00:53:02"
	const officeMAC = "00:00:5e:00:53:03"
	cfg := config.NetworkConfig{PhysicalPorts: []config.PhysicalPortRule{
		{Device: garageMAC, Port: 2, Zone: "unused"},
		{Device: officeMAC, Port: 1, Zone: "unused"},
		{Device: officeMAC, Port: 2, Zone: "unused"},
	}}
	snap := &unifi.Snapshot{Devices: []unifi.Device{
		{Name: "Garage Switch", MAC: garageMAC, Type: "usw", Ports: []unifi.SwitchPort{
			{PortIdx: 1, Enabled: true, TaggedVLANMgmt: "block_all"},
			{PortIdx: 2, Enabled: true, Up: true, TaggedVLANMgmt: "block_all"},
		}},
		{Name: "Office Switch", MAC: officeMAC, Type: "usw", Ports: []unifi.SwitchPort{
			{PortIdx: 1, Enabled: true, TaggedVLANMgmt: "block_all"},
			{PortIdx: 2, Enabled: true, Up: true, TaggedVLANMgmt: "block_all"},
		}},
	}}
	ports, findings, _ := risk.AnalyzeSwitchPorts(snap, cfg, nil, nil)
	pm := BuildPresentationModel(snap, risk.Report{SwitchPorts: ports, Findings: findings}, cfg, nil, nil, nil, nil, nil)
	payload, err := json.Marshal(pm)
	if err != nil {
		t.Fatal(err)
	}
	runDashboardScript(t, "state = {view: "+string(payload)+"};"+`
const openBody = id => { drawerStack = [id]; renderDrawer(); return document.getElementById("drawer-body").innerHTML; };

const outdoorEmpty = openBody("port:00:00:5e:00:53:02/1");
assert.match(outdoorEmpty, /Empty sockets on an outdoor switch are still active/);
assert.match(outdoorEmpty, /plug an Ethernet cable straight into an empty socket/);

const outdoorLinked = openBody("port:00:00:5e:00:53:02/2");
assert.match(outdoorLinked, /Outdoor port marked unused has an active link/);
assert.match(outdoorLinked, /marked unused, but a device is currently linked on it/);
assert.doesNotMatch(outdoorLinked, /empty socket|empty jack/i);

const outdoorSwitch = openBody("dev:00:00:5e:00:53:02");
assert.match(outdoorSwitch, /Empty sockets on an outdoor switch are still active \(port 1\)/);
assert.match(outdoorSwitch, /Outdoor port marked unused has an active link \(port 2\)/);

const indoorEmpty = openBody("port:00:00:5e:00:53:03/1");
assert.match(indoorEmpty, /Unused indoor switch ports are still active/);
assert.match(indoorEmpty, /plugging into an empty jack/);

const indoorLinked = openBody("port:00:00:5e:00:53:03/2");
assert.match(indoorLinked, /Indoor port marked unused has an active link/);
assert.doesNotMatch(indoorLinked, /empty socket|empty jack/i);

const indoorSwitch = openBody("dev:00:00:5e:00:53:03");
assert.match(indoorSwitch, /Unused indoor switch ports are still active \(port 1\)/);
assert.match(indoorSwitch, /Indoor port marked unused has an active link \(port 2\)/);
`)
}

// TestDashboardAuthOverlayCopy keeps UNIBLUE_API_TOKEN out of the dashboard, since the
// token can also come from the generated token file.
func TestDashboardAuthOverlayCopy(t *testing.T) {
	if strings.Contains(string(dashboardHTML), "UNIBLUE_API_TOKEN") {
		t.Error("dashboard sign-in overlay must not name UNIBLUE_API_TOKEN")
	}
}

// TestDashboardWANAddressScope checks IPv6 WAN address scopes and independent
// source selector flags across Checkup, Devices & Wi-Fi rows, and host drawers.
func TestDashboardWANAddressScope(t *testing.T) {
	runDashboardScript(t, `
const svcs = [
  {port: 443, transport: "tcp", label: "HTTPS :443", reachable: "wan-ipv6-unknown"},
  {port: 444, transport: "tcp", label: "TCP :444", reachable: "wan-ipv6-unknown", source_restricted: true},
  {port: 445, transport: "tcp", label: "TCP :445", reachable: "wan-ipv6-unknown", source_unknown: true},
  {port: 500, transport: "udp", label: "UDP :500", reachable: "wan-ipv6-nonpublic"},
  {port: 501, transport: "udp", label: "UDP :501", reachable: "wan-ipv6-nonpublic", source_restricted: true},
  {port: 502, transport: "udp", label: "UDP :502", reachable: "wan-ipv6-nonpublic", source_unknown: true},
  {port: 8443, transport: "tcp", label: "HTTPS :8443", reachable: "wan-ipv6-public"},
  {port: 8444, transport: "tcp", label: "TCP :8444", reachable: "wan-ipv6-public", source_restricted: true},
  {port: 8445, transport: "tcp", label: "TCP :8445", reachable: "wan-ipv6-public", source_unknown: true},
  {port: 80, transport: "tcp", label: "HTTP :80", reachable: "wan"},
  {port: 22, transport: "tcp", label: "SSH :22", reachable: "wan-restricted", source_restricted: true},
  {port: 8080, transport: "tcp", label: "HTTP :8080", reachable: "wan-unknown", source_unknown: true},
  {port: 9000, transport: "tcp", label: "TCP :9000", reachable: "wan-cgnat"}
];
const host = {id: "host:v6", kind: "host", label: "App Server", ip: "192.0.2.9", ipv6: ["fd00::9"], state: "exposed", services: svcs};
state = {
  view: {
    entities: {"host:v6": host},
    logical: [{name: "Servers", isolated: false, pinned_host_ids: ["host:v6"]}],
    wan_flows: [
      {id: "f1", kind: "forward", rule_name: "IPv6 Unknown", label: "TCP 443 → fd00::9:443 (IPv6 WAN address unknown)", reachable: "wan-ipv6-unknown", source_unknown: true, severity: "high", target_id: "host:v6", target_name: "App Server"},
      {id: "f2", kind: "forward", rule_name: "IPv6 Nonpublic", label: "UDP 500 → fd00::9:500 (nonpublic IPv6 WAN address)", reachable: "wan-ipv6-nonpublic", source_restricted: true, severity: "medium", target_id: "host:v6", target_name: "App Server"},
      {id: "f3", kind: "forward", rule_name: "IPv6 Public", label: "TCP 8443 → fd00::9:8443 (public IPv6 WAN address)", reachable: "wan-ipv6-public", severity: "high", target_id: "host:v6", target_name: "App Server"}
    ],
    blast: {actions: []}
  },
  report: {unifi_posture: {settings: {ips_mode: "ips"}, health: {wan_status: "ok"}}}
};
renderCheckup();
const checkup = document.getElementById("view-checkup").innerHTML;
assert.match(checkup, /Actual external reachability depends on the uplink address/);
assert.match(checkup, /IPv6 Unknown[\s\S]*?Source unknown[\s\S]*?\(IPv6 WAN address unknown\)/);
assert.match(checkup, /IPv6 Nonpublic[\s\S]*?Restricted source[\s\S]*?\(nonpublic IPv6 WAN address\)/);
assert.match(checkup, /IPv6 Public[\s\S]*?\(public IPv6 WAN address\)/);

renderDevices();
const devices = document.getElementById("view-devices").innerHTML;
for (const expected of [
  "Forward (IPv6 WAN unknown) :443",
  "Forward (IPv6 WAN unknown, restricted) :444",
  "Forward (IPv6 WAN unknown, source unknown) :445",
  "Forward (nonpublic IPv6) :500",
  "Forward (nonpublic IPv6, restricted) :501",
  "Forward (nonpublic IPv6, source unknown) :502",
  "Forward (public IPv6) :8443",
  "Forward (public IPv6, restricted) :8444",
  "Forward (public IPv6, source unknown) :8445",
  "Internet :80",
  "Internet (restricted) :22",
  "Forward (source unknown) :8080",
  "Forward (CGNAT) :9000"
]) {
  assert.ok(devices.includes(expected), "missing device pill: " + expected);
}
assert.doesNotMatch(devices, /class="tag blue">Forward \(public IPv6\)/);

drawerStack = ["host:v6"];
renderDrawer();
const drawer = document.getElementById("drawer-body").innerHTML;
for (const expected of [
  "Forward (IPv6 WAN Unknown)",
  "Forward (IPv6 WAN Unknown, Restricted)",
  "Forward (IPv6 WAN Unknown, Source Unknown)",
  "Forward (Nonpublic IPv6)",
  "Forward (Nonpublic IPv6, Restricted)",
  "Forward (Nonpublic IPv6, Source Unknown)",
  "Forward (Public IPv6)",
  "Forward (Public IPv6, Restricted)",
  "Forward (Public IPv6, Source Unknown)",
  "· Internet\n",
  "· Internet (Restricted Source)\n",
  "· Configured Forward (Source Unknown)\n",
  "· Configured Forward (Behind CGNAT)\n"
]) {
  assert.ok(drawer.includes(expected), "missing drawer service label: " + expected);
}
`)
}

// TestDashboardDeviceSSHAccess checks every Device SSH Access tile state across
// known-off, omitted/unknown, legacy enabled, key-only, and password-enabled settings.
func TestDashboardDeviceSSHAccess(t *testing.T) {
	runDashboardScript(t, `
const checkTile = (settings, wantTone, wantVal) => {
  state = {
    view: {entities: {}, blast: {actions: []}},
    report: {unifi_posture: {settings, health: {wan_status: "ok"}}}
  };
  renderCheckup();
  const html = document.getElementById("view-checkup").innerHTML;
  const re = new RegExp('Device SSH Access[\\s\\S]*?chk-val ' + wantTone + '">' + wantVal + '<');
  assert.match(html, re, JSON.stringify(settings) + " -> want " + wantTone + "/" + wantVal);
};
checkTile({ssh_enabled: false}, "neutral", "Unknown");
checkTile({ssh_enabled: false, ssh_enabled_known: true}, "ok", "Turned off");
checkTile({ssh_enabled: true, ssh_enabled_known: true}, "neutral", "Unknown");
checkTile({ssh_enabled: true}, "neutral", "Unknown");
checkTile({ssh_enabled: true, ssh_enabled_known: true, ssh_password_auth: true, ssh_password_auth_known: true}, "warn", "Password on");
checkTile({ssh_enabled: true, ssh_enabled_known: true, ssh_password_auth: false, ssh_password_auth_known: true}, "ok", "Key-only");
checkTile({ssh_enabled: true, ssh_password_auth: true, ssh_password_auth_known: true}, "warn", "Password on");
checkTile({ssh_enabled: true, ssh_password_auth: false, ssh_password_auth_known: true}, "ok", "Key-only");
`)
}
