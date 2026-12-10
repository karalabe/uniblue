// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package server

import (
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	classifydata "github.com/karalabe/uniblue/classify"
	"github.com/karalabe/uniblue/internal/blast"
	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/classify"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/cve"
	"github.com/karalabe/uniblue/internal/overrides"
	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/unifi"
)

// TestScanCompleteSummary checks the counts reported when a full scan finishes.
func TestScanCompleteSummary(t *testing.T) {
	for _, tc := range []struct {
		clients, findings int
		products          []cve.ProductSummary
		want              string
	}{
		{0, 0, nil, "0 clients, 0 findings, 0 exact CVEs"},
		{1, 1, []cve.ProductSummary{{TotalCVEs: 1}}, "1 client, 1 finding, 1 exact CVE"},
		{24, 37, []cve.ProductSummary{{TotalCVEs: 19}, {TotalCVEs: 2}}, "24 clients, 37 findings, 21 exact CVEs"},
	} {
		snap := StateSnapshot{Report: risk.Report{ClientCount: tc.clients, Findings: make([]checks.Finding, tc.findings)}, ExactCVEs: tc.products}
		if got := scanCompleteSummary("scheduled", snap); got != "Full scan complete (scheduled): "+tc.want {
			t.Errorf("unexpected scan summary %q", got)
		}
	}
}

// scanInventory describes an observed client list and honeypot settings.
func scanInventory(rows ...unifi.Client) *unifi.Snapshot {
	return &unifi.Snapshot{Clients: rows, Visibility: &unifi.SiteVisibility{SettingsAvailable: true},
		SecuritySettings: &unifi.SiteSecuritySettings{HoneypotExclusionsKnown: true}}
}

// applySnapshotDelta publishes a fixture poll without fetching controller inventory.
func (e *Engine) applySnapshotDelta(ctx context.Context, snap *unifi.Snapshot, now time.Time) []hostScanTask {
	e.recomputeMu.Lock()
	defer e.recomputeMu.Unlock()
	tasks, events, changed := e.adoptSnapshotDelta(snap, now)
	if changed {
		e.publishLatest(ctx, false, events)
	}
	return tasks
}

// TestCurrentScanClient follows the queued identity across roams and address changes
// and rejects ambiguous or cached assignments.
func TestCurrentScanClient(t *testing.T) {
	queued := unifi.Client{ID: "bridge", MAC: "02:00:00:00:00:01", IP: "192.0.2.1", IPv6: []string{"2001:db8::1"}, APMAC: "02:00:00:00:01:01"}
	roamed, moved, added, replaced := queued, queued, queued, queued
	roamed.APMAC = "02:00:00:00:01:02"
	moved.IP = "192.0.2.2"
	added.IPv6 = []string{"2001:db8::1", "2001:db8::2"}
	replaced.ID = "replacement"
	cached := scanInventory(queued)
	cached.Visibility.MissingFeeds = []string{"client-enrichment (timeout)"}
	for _, tc := range []struct {
		name string
		snap *unifi.Snapshot
		want *unifi.Client
	}{
		{"roam", scanInventory(roamed), &roamed}, {"new lease", scanInventory(moved), &moved}, {"new IPv6", scanInventory(added), &added},
		{"departed", scanInventory(), nil}, {"changed ID", scanInventory(replaced), nil}, {"cached addresses", cached, nil},
		{"duplicate MAC", scanInventory(queued, moved), nil}, {"duplicate ID", scanInventory(queued, unifi.Client{ID: queued.ID, MAC: "02:00:00:00:00:02"}), nil},
		{"reassigned lease", scanInventory(moved, unifi.Client{MAC: "02:00:00:00:00:02", IP: queued.IP}), nil},
		{"shared IPv6", scanInventory(queued, unifi.Client{MAC: "02:00:00:00:00:02", IPv6: []string{"2001:db8:0:0::1"}}), nil},
		{"shared new IPv6", scanInventory(added, unifi.Client{MAC: "02:00:00:00:00:02", IPv6: []string{"2001:db8::2"}}), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := currentScanClient(tc.snap, queued)
			if ok != (tc.want != nil) || ok && !reflect.DeepEqual(got, *tc.want) {
				t.Fatalf("resolved row %+v, admitted %t; want %+v", got, ok, tc.want)
			}
		})
	}
}

// TestScanCoverageAcrossOutages distinguishes a failed fetch from an observed
// settings gap. Only a new sweep can restore coverage lost during the gap.
func TestScanCoverageAcrossOutages(t *testing.T) {
	const timeout, disconnect, reloginTimeout = -1, -2, -3
	var failed, missing atomic.Bool
	var settingsStatus atomic.Int32
	var requests atomic.Int32
	ctrl := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/auth/login" && settingsStatus.Load() == reloginTimeout:
			io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
		case r.URL.Path == "/service":
			requests.Add(1)
			w.WriteHeader(http.StatusNotFound)
		case strings.HasSuffix(r.URL.Path, "/stat/sta"):
			if failed.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			io.WriteString(w, `{"data":[{"mac":"02:00:00:00:00:01","ip":"127.0.0.1"},{"mac":"02:00:00:00:00:02","ip":"127.0.0.3"},{"mac":"02:00:00:00:00:03","ip":"127.0.0.4"}]}`)
		case strings.HasSuffix(r.URL.Path, "/rest/setting") && !missing.Load():
			if status := settingsStatus.Load(); status != 0 {
				switch status {
				case timeout:
					<-r.Context().Done()
				case disconnect:
					panic(http.ErrAbortHandler)
				case reloginTimeout:
					w.WriteHeader(http.StatusUnauthorized)
				default:
					w.WriteHeader(int(status))
				}
				return
			}
			io.WriteString(w, `{"data":[{"key":"ips","honeypot_enabled":false}]}`)
		default:
			io.WriteString(w, `{"data":[]}`)
		}
	}))
	defer ctrl.Close()
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.Username, cfg.UniFi.Password = ctrl.URL, "fixture", "fixture"
	cfg.UniFi.InsecureSkipVerify = true
	cfg.UniFi.Timeout = 500 * time.Millisecond
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	cfg.Network.PassiveFlowsPath = filepath.Join(t.TempDir(), "flows.json")
	if err := os.WriteFile(cfg.Network.PassiveFlowsPath, []byte(`[{"direction":"hosted","local_ip":"127.0.0.4","port":514,"transport":"udp","protocol":"syslog"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	observe := &checks.Check{ID: "flow", Probe: checks.ProbeSpec{Type: "observe"}, Preconditions: checks.Preconditions{ServiceProtoAny: []string{"syslog"}}}
	port := ctrl.Listener.Addr().(*net.TCPAddr).Port
	service := &checks.Check{ID: "service", Probe: checks.ProbeSpec{Type: "http", Port: port, Scheme: "https", Timeout: time.Second,
		HTTPStepSpec: checks.HTTPStepSpec{Method: "GET", Path: "/service", Match: checks.MatchSpec{Status: []int{http.StatusOK}}}}}
	e, err := NewEngine(cfg, []*checks.Check{observe, service}, []int{port}, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	initial, err := e.ctrl.FetchSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	e.adoptSnapshotLocked(initial, time.Now())
	clean, exposed := initial.Clients[0], initial.Clients[1]
	start := time.Now().UTC().Add(-time.Hour)
	for _, cl := range []unifi.Client{clean, exposed} {
		e.profilesByMAC[cl.MAC] = probe.HostProfile{Client: cl, ProbeIP: cl.IP, ScannedAt: start, SweepComplete: true, AssessmentComplete: true}
	}
	e.findingsByMAC[exposed.MAC] = []checks.Finding{{Client: exposed, CheckID: "prior", BaseSeverity: checks.SeverityHigh}}
	e.recomputeAndPublish(t.Context(), false, nil)
	coverage := func(complete bool, count int) time.Time {
		t.Helper()
		s := e.Snapshot()
		i := slices.IndexFunc(s.Clients, func(c ClientView) bool { return c.Client.MAC == clean.MAC })
		_, covered := e.lastScan.coverage.HostKeys()[clean.MAC]
		if i < 0 || s.Clients[i].LastScannedAt == nil || s.Clients[i].AssessmentComplete != complete || covered != complete || s.Report.CleanClients != count {
			t.Fatalf("want complete=%t and %d clean clients: clients %+v, clean=%d, keys=%v", complete, count, s.Clients, s.Report.CleanClients, e.lastScan.coverage.HostKeys())
		}
		return *s.Clients[i].LastScannedAt
	}
	task := hostScanTask{client: clean}
	replay := func() {
		t.Helper()
		select {
		case parked := <-e.hostScanCh:
			e.scanSingleHost(t.Context(), parked)
		default:
			t.Fatal("recovery did not requeue the parked scan")
		}
		if len(e.hostScanCh) != 0 {
			t.Fatal("queued more than one rescan for a client")
		}
	}
	before, sent := coverage(true, 1), requests.Load()
	for _, status := range []int32{reloginTimeout, 503, timeout, disconnect, 429} {
		settingsStatus.Store(status)
		prev := e.snap
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		e.pollDelta(ctx)
		cancel()
		if e.snap == prev {
			t.Fatalf("settings failure %d prevented the inventory poll", status)
		}
		e.scanSingleHost(t.Context(), task)
		if e.Snapshot().View.Visibility.SettingsAvailable || !coverage(true, 1).Equal(before) || requests.Load() != sent {
			t.Fatalf("settings fetch failure %d withdrew the completed scan or authorized probes", status)
		}
	}
	for _, denial := range []int32{403, 401} {
		before, sent := coverage(true, 1), requests.Load()
		settingsStatus.Store(denial)
		e.pollDelta(t.Context())
		e.scanSingleHost(t.Context(), task)
		if !coverage(false, 0).Equal(before) || requests.Load() != sent {
			t.Fatalf("settings denial %d admitted a scan", denial)
		}
		settingsStatus.Store(0)
		e.pollDelta(t.Context())
		replay()
		if !coverage(true, 1).After(before) || requests.Load() == sent {
			t.Fatal("settings recovery did not run the parked scan")
		}
	}
	for _, operation := range []string{"poll", "full scan"} {
		before, sent := coverage(true, 1), requests.Load()
		failed.Store(true)
		if operation == "poll" {
			e.pollDelta(t.Context())
		} else if err := e.runFullScan(t.Context(), "fixture"); err == nil || !strings.Contains(err.Error(), "stat/sta returned HTTP 503") {
			t.Fatalf("want controller 503, got %v", err)
		}
		e.scanSingleHost(t.Context(), task)
		e.scanSingleHost(t.Context(), task)
		e.recomputeAndPublish(t.Context(), false, nil)
		if requests.Load() != sent || !coverage(true, 1).Equal(before) || !e.Snapshot().View.Visibility.SettingsAvailable {
			t.Fatalf("failed %s admitted a rescan or withdrew observed settings", operation)
		}
		failed.Store(false)
		e.pollDelta(t.Context())
		if !coverage(true, 1).Equal(before) {
			t.Fatal("poll recovery changed the last attempt")
		}
		replay()
		if requests.Load() == sent || !coverage(true, 1).After(before) {
			t.Fatal("observed settings did not reopen queued scans")
		}
	}
	before, sent = coverage(true, 1), requests.Load()
	missing.Store(true)
	if err := e.runFullScan(t.Context(), "fixture"); err != nil {
		t.Fatal(err)
	}
	e.scanSingleHost(t.Context(), task)
	if requests.Load() != sent || !coverage(false, 0).Equal(before) {
		t.Fatal("missing settings admitted a rescan or changed the last attempt")
	}
	for id, ip := range map[string]string{"prior": exposed.IP, "flow": "127.0.0.4"} {
		if !slices.ContainsFunc(e.Snapshot().Report.Findings, func(f checks.Finding) bool { return f.CheckID == id && f.Client.IP == ip }) {
			t.Errorf("missing %s evidence for %s", id, ip)
		}
	}
	missing.Store(false)
	e.pollDelta(t.Context())
	if !coverage(false, 0).Equal(before) {
		t.Fatal("recovery changed the last attempt")
	}
	replay()
	if !coverage(true, 1).After(before) {
		t.Fatal("fresh sweep did not restore coverage")
	}
}

// TestFullScanDuringPoll checks which overlapping polls interrupt an active sweep
// and when the engine retries or reports the interruption.
func TestFullScanDuringPoll(t *testing.T) {
	const stationsPath = "/proxy/network/api/s/default/stat/sta"
	const settingsPath = "/proxy/network/api/s/default/rest/setting"
	const stations = `{"data":[{"mac":"02:00:00:00:00:01","ip":"127.0.0.1"}]}`
	cl := unifi.Client{MAC: "02:00:00:00:00:01", IP: "127.0.0.1"}
	newEngine := func(t *testing.T, mux *http.ServeMux) *Engine {
		t.Helper()
		ctrl := httptest.NewTLSServer(mux)
		t.Cleanup(ctrl.Close)
		port := ctrl.Listener.Addr().(*net.TCPAddr).Port
		check := &checks.Check{ID: "service", Probe: checks.ProbeSpec{Type: "http", Port: port, Scheme: "https", Timeout: time.Second,
			HTTPStepSpec: checks.HTTPStepSpec{Method: "GET", Path: "/service", Match: checks.MatchSpec{Status: []int{http.StatusOK}}}}}
		cfg := config.Default()
		cfg.UniFi.URL, cfg.UniFi.Username, cfg.UniFi.Password = ctrl.URL, "fixture", "fixture"
		cfg.UniFi.InsecureSkipVerify = true
		cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
		e, err := NewEngine(cfg, []*checks.Check{check}, []int{port}, Options{SkipCVE: true})
		if err != nil {
			t.Fatal(err)
		}
		e.adoptSnapshotLocked(scanInventory(cl), time.Now())
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == settingsPath {
				io.WriteString(w, `{"data":[{"key":"ips","honeypot_enabled":false}]}`)
				return
			}
			io.WriteString(w, `{"data":[]}`)
		})
		return e
	}
	for _, when := range []string{"healthy fetch", "failure during fetch", "failure during check", "passive during poll"} {
		t.Run(when, func(t *testing.T) {
			mux := http.NewServeMux()
			e := newEngine(t, mux)
			var checked, interrupted, failPoll atomic.Bool
			mux.HandleFunc("/service", func(w http.ResponseWriter, r *http.Request) {
				checked.Store(true)
				if when == "failure during check" && !interrupted.Swap(true) {
					failPoll.Store(true)
					e.pollDelta(r.Context())
					failPoll.Store(false)
				}
				w.WriteHeader(http.StatusOK)
			})
			mux.HandleFunc(stationsPath, func(w http.ResponseWriter, r *http.Request) {
				if failPoll.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if when == "failure during fetch" && !interrupted.Swap(true) {
					e.controllerUnavailable()
				} else if when == "healthy fetch" {
					e.applySnapshotDelta(r.Context(), scanInventory(cl), time.Now())
				} else if when == "passive during poll" && !interrupted.Swap(true) {
					e.pollDelta(r.Context())
				}
				io.WriteString(w, stations)
			})
			if when == "passive during poll" {
				mux.HandleFunc(settingsPath, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
				if err := e.runFullScan(t.Context(), "fixture"); err != nil {
					t.Fatalf("passive scan returned %v", err)
				}
				state := e.Snapshot()
				if checked.Load() || e.lastProbeGap.IsZero() || !e.probeBlocked || !e.baselineComplete || state.LastFullScanAt.IsZero() ||
					len(state.Clients) != 1 || state.Clients[0].LastScannedAt != nil || state.Clients[0].AssessmentComplete {
					t.Fatalf("passive scan sent check=%t, blocked=%t, full scan at %v, clients=%+v", checked.Load(), e.probeBlocked, state.LastFullScanAt, state.Clients)
				}
				return
			}
			err := e.runFullScan(t.Context(), "fixture")
			if when != "healthy fetch" {
				if !errors.Is(err, errScanInterruptedByPoll) {
					t.Fatalf("interrupted scan returned %v, want %v", err, errScanInterruptedByPoll)
				}
				state := e.Snapshot()
				if checked.Load() != (when == "failure during check") || !e.probeBlocked || e.baselineComplete ||
					!state.LastFullScanAt.IsZero() || state.ScanProgress != nil || len(e.profilesByMAC) != 0 || e.lastDiscovery != nil ||
					slices.ContainsFunc(state.Events, func(ev LiveEvent) bool { return ev.Type == "scan_complete" }) {
					t.Fatalf("interrupted scan sent check=%t, blocked=%t, complete=%t, events=%v", checked.Load(), e.probeBlocked, e.baselineComplete, state.Events)
				}
				checked.Store(false)
				err = e.runFullScan(t.Context(), "initial baseline retry")
			}
			if err != nil {
				t.Fatal(err)
			}
			cv := e.Snapshot().Clients[0]
			if !checked.Load() || !e.baselineComplete || e.probeBlocked || !cv.AssessmentComplete || cv.LastScannedAt == nil {
				t.Fatalf("sent check=%t, published client=%+v", checked.Load(), cv)
			}
		})
	}

	t.Run("post-baseline", func(t *testing.T) {
		mux := http.NewServeMux()
		e := newEngine(t, mux)
		var failPoll atomic.Bool
		var checksSent, interruptionsLeft atomic.Int32
		mux.HandleFunc(stationsPath, func(w http.ResponseWriter, _ *http.Request) {
			if failPoll.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			io.WriteString(w, stations)
		})
		mux.HandleFunc("/service", func(w http.ResponseWriter, r *http.Request) {
			checksSent.Add(1)
			if interruptionsLeft.Load() > 0 {
				interruptionsLeft.Add(-1)
				failPoll.Store(true)
				e.pollDelta(r.Context())
				failPoll.Store(false)
			}
			w.WriteHeader(http.StatusOK)
		})

		events, unsubscribe := e.Subscribe()
		defer unsubscribe()
		waitResult := func(want string) LiveEvent {
			t.Helper()
			deadline := time.After(10 * time.Second)
			for {
				select {
				case ev := <-events:
					if ev.Type == "scan_error" || ev.Type == "scan_complete" {
						if ev.Type != want {
							t.Fatalf("got %+v, want %s", ev, want)
						}
						return ev
					}
				case <-deadline:
					t.Fatalf("timed out waiting for %s after %d checks", want, checksSent.Load())
				}
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		var worker sync.WaitGroup
		var delays []time.Duration
		worker.Go(func() {
			e.fullScanLoop(ctx, func(delay time.Duration) <-chan time.Time {
				delays = append(delays, delay)
				if msg := e.Snapshot().LastScanError; msg != "" {
					t.Errorf("published error during retry backoff: %q", msg)
				}
				return time.After(0)
			})
		})
		defer func() { cancel(); worker.Wait() }()

		e.TriggerFullRescan()
		waitResult("scan_complete")
		baseline := e.Snapshot().LastFullScanAt
		interruptionsLeft.Store(1)
		e.TriggerFullRescan()
		waitResult("scan_complete")
		recovered := e.Snapshot()
		if baseline.IsZero() || !recovered.LastFullScanAt.After(baseline) || recovered.LastScanError != "" ||
			!recovered.Clients[0].AssessmentComplete || checksSent.Load() != 3 {
			t.Fatalf("retry completed at %v, error %q, checks sent %d", recovered.LastFullScanAt, recovered.LastScanError, checksSent.Load())
		}

		interruptionsLeft.Store(4)
		e.TriggerFullRescan()
		ev := waitResult("scan_error")
		cancel()
		worker.Wait()
		state := e.Snapshot()
		if ev.Severity != "high" || state.LastScanError != errScanInterruptedByPoll.Error() ||
			!state.LastFullScanAt.Equal(recovered.LastFullScanAt) || checksSent.Load() != 7 {
			t.Fatalf("exhausted retries: event %+v, last error %q, checks sent %d", ev, state.LastScanError, checksSent.Load())
		}
		if !slices.Equal(delays, []time.Duration{5 * time.Second, 5 * time.Second, 10 * time.Second, 20 * time.Second}) {
			t.Errorf("unexpected scheduled retries %v", delays)
		}
	})
}

// newHostScanTestEngine directs a single-host HTTP check to the fixture's /service handler.
func newHostScanTestEngine(t *testing.T) (*Engine, *http.ServeMux) {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	check := &checks.Check{ID: "service", Probe: checks.ProbeSpec{Type: "http", Port: port, Scheme: "http", Timeout: time.Second,
		HTTPStepSpec: checks.HTTPStepSpec{Method: "GET", Path: "/service", Match: checks.MatchSpec{Status: []int{http.StatusOK}}}}}
	cfg := config.Default()
	cfg.UniFi.URL = "https://controller.example"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, []*checks.Check{check}, []int{port}, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	e.lastDiscovery, e.lastDiscoveryAt = new(probe.LANDiscovery), time.Now()
	return e, mux
}

// TestHostScanRetriesAcrossOutages checks that recovery requeues an interrupted scan
// with the latest parked client and the notification requests for that identity.
func TestHostScanRetriesAcrossOutages(t *testing.T) {
	cl := unifi.Client{ID: "station", MAC: "02:00:00:00:00:01", IP: "127.0.0.1"}
	renamed := cl
	renamed.Name = "Office printer"
	e, mux := newHostScanTestEngine(t)
	var requests atomic.Int32
	mux.HandleFunc("/service", func(w http.ResponseWriter, r *http.Request) {
		switch requests.Add(1) {
		case 1:
			e.controllerUnavailable()
			e.scanSingleHost(r.Context(), hostScanTask{client: renamed, quietOnEmpty: true})
		case 2:
			e.controllerUnavailable()
			e.applySnapshotDelta(r.Context(), scanInventory(cl), time.Now())
		}
		w.WriteHeader(http.StatusOK)
	})
	for _, task := range []hostScanTask{{client: cl, retryOnEmpty: true}, {client: cl, quietOnEmpty: true}} {
		outage := scanInventory(cl)
		outage.Visibility.MissingFeeds = []string{"client-enrichment (HTTP 503)"}
		e.applySnapshotDelta(t.Context(), outage, time.Now())
		e.scanSingleHost(t.Context(), task)
		if len(e.parkedScans) != 1 || len(e.hostScanCh) != 0 || requests.Load() != 0 {
			t.Fatalf("station outage parked %d scans, queued %d, sent %d checks", len(e.parkedScans), len(e.hostScanCh), requests.Load())
		}
	}
	for attempt := 1; attempt <= 3; attempt++ {
		if attempt <= 2 {
			e.applySnapshotDelta(t.Context(), scanInventory(cl), time.Now())
		}
		if len(e.hostScanCh) != 1 || len(e.parkedScans) != 0 {
			t.Fatalf("attempt %d has %d queued and %d parked scans", attempt, len(e.hostScanCh), len(e.parkedScans))
		}
		task := <-e.hostScanCh
		if task.client.ID != cl.ID || attempt > 1 && task.client.Name != renamed.Name ||
			!task.retryOnEmpty || task.quietOnEmpty || task.gapRetries != attempt-1 {
			t.Fatalf("unexpected retry task %+v", task)
		}
		e.scanSingleHost(t.Context(), task)
		if attempt == 1 && (len(e.parkedScans) != 1 || len(e.hostScanCh) != 0) {
			t.Fatal("in-flight task did not stay parked during the controller outage")
		}
		if got := e.profilesByMAC[cl.MAC]; (got.ProbeIP == cl.IP && got.SweepComplete) != (attempt == 3) || requests.Load() != int32(attempt) {
			t.Fatalf("attempt %d sent %d checks, stored profile %+v", attempt, requests.Load(), got)
		}
	}
}

// TestInterruptedHostScanLimit checks that a newer profile or three interrupted
// retries end the task without scheduling another probe on recovery.
func TestInterruptedHostScanLimit(t *testing.T) {
	cl := unifi.Client{ID: "station", MAC: "02:00:00:00:00:01", IP: "127.0.0.1"}
	for _, tc := range []struct {
		name     string
		attempts int
	}{
		{"retry limit", 4},
		{"newer profile", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, mux := newHostScanTestEngine(t)
			e.adoptSnapshotLocked(scanInventory(cl), time.Now())
			var requests atomic.Int32
			mux.HandleFunc("/service", func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				if tc.name == "newer profile" {
					now := time.Now().UTC()
					hp := probe.HostProfile{Client: cl, ProbeIP: cl.IP, ScannedAt: now, SweepComplete: true, AssessmentComplete: true}
					e.mu.Lock()
					if !e.storeHostScan(cl.MAC, cl, hp, checks.HostAssessment{}, now) {
						t.Error("rejected the newer host scan")
					}
					e.mu.Unlock()
				}
				e.controllerUnavailable()
				w.WriteHeader(http.StatusOK)
			})
			task := hostScanTask{client: cl}
			for attempt := 1; attempt <= tc.attempts; attempt++ {
				e.scanSingleHost(t.Context(), task)
				if requests.Load() != int32(attempt) {
					t.Fatalf("attempt %d sent %d checks", attempt, requests.Load())
				}
				if attempt == tc.attempts && len(e.parkedScans) != 0 {
					t.Fatalf("parked another scan after %d attempts", attempt)
				}
				e.applySnapshotDelta(t.Context(), scanInventory(cl), time.Now())
				if attempt < tc.attempts {
					select {
					case task = <-e.hostScanCh:
					default:
						t.Fatalf("missing retry after attempt %d", attempt)
					}
				}
			}
			if len(e.hostScanCh) != 0 || e.profilesByMAC[cl.MAC].AssessmentComplete != (tc.name == "newer profile") {
				t.Fatalf("queued %d retries, stored profile %+v", len(e.hostScanCh), e.profilesByMAC[cl.MAC])
			}
		})
	}
}

// TestUnfinishedRescanKeepsFindings retains both check and service evidence. A
// subsequent complete sweep can resolve those findings at the same endpoint.
func TestUnfinishedRescanKeepsFindings(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL = "https://controller.example"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	cl := unifi.Client{MAC: "02:00:00:00:00:01", IP: "192.0.2.1"}
	e.adoptSnapshotLocked(scanInventory(cl), time.Now())
	at := time.Now().UTC().Add(-time.Hour)
	e.profilesByMAC[cl.MAC] = probe.HostProfile{Client: cl, ProbeIP: cl.IP, ScannedAt: at, SweepComplete: true, AssessmentComplete: true,
		Services: []probe.Service{{Port: 80, Protocol: "http", Findings: []probe.ServiceFinding{{ID: "http-version", Severity: "low"}}}}}
	e.findingsByMAC[cl.MAC] = []checks.Finding{{Client: cl, CheckID: "prior", BaseSeverity: checks.SeverityHigh, ConfirmedAt: at}}
	for _, complete := range []bool{false, true} {
		at = at.Add(time.Minute)
		hp := probe.HostProfile{Client: cl, ProbeIP: cl.IP, ScannedAt: at, SweepComplete: complete, AssessmentComplete: complete}
		if !e.storeHostScan(cl.MAC, cl, hp, checks.HostAssessment{}, at) {
			t.Fatalf("rejected newer scan, complete=%t", complete)
		}
		e.recomputeAndPublish(t.Context(), false, nil)
		state := e.Snapshot()
		cv := state.Clients[0]
		if cv.LastScannedAt == nil || !cv.LastScannedAt.Equal(at) || cv.AssessmentComplete != complete {
			t.Fatalf("attempt %v, complete=%t: %+v", at, complete, cv)
		}
		for _, id := range []string{"prior", "NERVA-HTTP-VERSION"} {
			if has := slices.ContainsFunc(state.Report.Findings, func(f checks.Finding) bool { return f.CheckID == id && f.Client.MAC == cl.MAC }); has == complete {
				t.Errorf("complete=%t: published %s = %t", complete, id, has)
			}
		}
	}
}

// TestEngineProbeOptOuts checks the stored profile and check traffic from
// both a full inventory scan and a subsequent targeted rescan.
func TestEngineProbeOptOuts(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:01", IP: "127.0.0.1"}
	mux := http.NewServeMux()
	mux.HandleFunc("/proxy/network/api/s/default/rest/setting", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"data":[{"key":"ips","honeypot_enabled":false}]}`)
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/sta", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"data":[{"mac":%q,"ip":%q}]}`, cl.MAC, cl.IP)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"data":[]}`) })
	ctrl := httptest.NewTLSServer(mux)
	defer ctrl.Close()

	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.Username, cfg.UniFi.Password = ctrl.URL, "fixture", "fixture"
	cfg.UniFi.InsecureSkipVerify = true
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	cfg.Overrides.ProbeOptOuts = []config.ProbeOptOutConfig{{Host: cl.MAC, Transport: "tcp", Port: 22, Mode: "skip-ssh-auth"}}
	if err := overrides.SaveFile(overrides.SidecarPath(cfg.State.Path), overrides.File{ProbeOptOuts: []overrides.ProbeOptOut{
		{Host: cl.IP, Transport: "tcp", Port: port, Mode: "skip-active-probe"},
	}}); err != nil {
		t.Fatal(err)
	}
	check := &checks.Check{ID: "web", Probe: checks.ProbeSpec{Type: "http", Port: port, Scheme: "http", Timeout: time.Second,
		HTTPStepSpec: checks.HTTPStepSpec{Method: "GET", Path: "/", Match: checks.MatchSpec{Status: []int{200}}}}}
	e, err := NewEngine(cfg, []*checks.Check{check}, []int{port}, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.runFullScan(t.Context(), "reconcile"); err != nil {
		t.Fatal(err)
	}
	verify := func() {
		t.Helper()
		hp := e.profilesByMAC[cl.MAC]
		if !hp.HasPort(port) || !hp.IsActiveProbeOptedOut("tcp", port) || !hp.IsSSHAuthOptedOut(22) ||
			requests.Load() != 0 || len(e.findingsByMAC[cl.MAC]) != 0 {
			t.Fatalf("engine profile %+v, requests %d, findings %+v", hp, requests.Load(), e.findingsByMAC[cl.MAC])
		}
	}
	verify()
	delete(e.profilesByMAC, cl.MAC)
	e.scanSingleHost(t.Context(), hostScanTask{client: cl})
	verify()
	e.lastDiscovery = &probe.LANDiscovery{RawPrintIPs: map[string]map[int]struct{}{cl.IP: {port: {}}}}
	e.lastDiscoveryAt = time.Now()
	e.scanSingleHost(t.Context(), hostScanTask{client: cl})
	if ev := e.Snapshot().Events[0]; ev.Type != "host_scanned" || !strings.HasSuffix(ev.Summary, ": partially assessed") {
		t.Errorf("protected listener event = %q, want a partial assessment", ev.Summary)
	}
}

// TestStoreHostScanRecheck separates a stalled check from a completed challenge
// on the same host and keeps a new match from either kind of sweep.
func TestStoreHostScanRecheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/slow":
			<-req.Context().Done()
		case "/locked":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			io.WriteString(w, "ready")
		}
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	cl := unifi.Client{IP: "127.0.0.1", MAC: "02:00:00:00:00:01"}
	var list []*checks.Check
	for _, path := range []string{"slow", "locked", "ready"} {
		list = append(list, &checks.Check{ID: path, Preconditions: checks.Preconditions{PortsAny: []int{port}},
			Probe: checks.ProbeSpec{Type: "http", Timeout: 100 * time.Millisecond, HTTPStepSpec: checks.HTTPStepSpec{
				Method: "GET", Path: "/" + path, Match: checks.MatchSpec{Status: []int{200}},
			}},
		})
	}
	for _, incomplete := range []bool{false, true} {
		hp := probe.HostProfile{Client: cl, ProbeIP: cl.IP, OpenPorts: []int{port, 9100}, ScannedAt: time.Now(), SweepComplete: !incomplete}
		old := []checks.Finding{
			{Client: cl, CheckID: "slow", Port: port, Evidence: "last complete response", ConfirmedAt: time.Now()},
			{Client: cl, CheckID: "locked", Port: port, Evidence: "now challenged"},
			{Client: cl, CheckID: "slow", Port: 80, Evidence: "different port", ConfirmedAt: time.Now()},
			{Client: cl, CheckID: "slow", Port: 9100, Evidence: "protected sink", ConfirmedAt: time.Now()},
			{Client: cl, CheckID: "expired", Port: 9100, ConfirmedAt: time.Now().Add(-8 * 24 * time.Hour)},
		}
		e := Engine{profilesByMAC: map[string]probe.HostProfile{cl.MAC: hp}, findingsByMAC: map[string][]checks.Finding{cl.MAC: old}}
		fresh := checks.NewRunner(list, 1).AssessHost(t.Context(), hp)
		if !e.storeHostScan(cl.MAC, cl, hp, fresh, time.Now()) {
			t.Fatal("rejected same-endpoint scan")
		}
		got := e.findingsByMAC[cl.MAC]
		var retained, challenged, otherPort, protected, matched bool
		for _, f := range got {
			wire, _ := json.Marshal(f)
			switch {
			case f.CheckID == "expired":
				t.Error("expired confirmation survived an inconclusive recheck")
			case f.CheckID == "slow" && f.Port == port:
				retained = f.Evidence == "last complete response" && strings.Contains(string(wire), `"recheck_inconclusive":true`)
			case f.CheckID == "locked":
				challenged = true
			case f.Port == 80:
				otherPort = f.RecheckInconclusive
			case f.Port == 9100:
				protected = f.RecheckInconclusive && f.Evidence == "protected sink"
			case f.CheckID == "ready":
				matched = !strings.Contains(string(wire), `"recheck_inconclusive"`)
			}
		}
		if !retained || challenged || otherPort != incomplete || !protected || !matched {
			t.Errorf("incomplete sweep %t: retained=%t challenged present=%t other port=%t protected=%t new match=%t", incomplete, retained, challenged, otherPort, protected, matched)
		}
		// A mixed result must not evict evidence belonging to a confirmed sibling
		sibling := cl
		sibling.IP = "127.0.0.2"
		now := time.Now()
		e.snap = &unifi.Snapshot{Clients: []unifi.Client{cl}}
		e.recordIPv4Change(cl.MAC, cl, sibling, now)
		e.recordIPv4Change(cl.MAC, sibling, cl, now)
		e.profilesByMAC[cl.MAC] = probe.HostProfile{Client: sibling, ProbeIP: sibling.IP, ScannedAt: hp.ScannedAt}
		e.findingsByMAC[cl.MAC] = []checks.Finding{{Client: sibling, CheckID: "other endpoint", Port: port}}
		if e.storeHostScan(cl.MAC, cl, hp, fresh, now) || e.profilesByMAC[cl.MAC].ProbeIP != sibling.IP ||
			len(e.findingsByMAC[cl.MAC]) != 1 || e.findingsByMAC[cl.MAC][0].Client.IP != sibling.IP {
			t.Error("partial sibling scan with a new match replaced prior endpoint evidence")
		}
		hp.OpenPorts, hp.ScannedAt = []int{port}, now
		hp.SweepComplete = true
		complete := checks.NewRunner(list[1:], 1).AssessHost(t.Context(), hp)
		if !e.storeHostScan(cl.MAC, cl, hp, complete, now) || e.profilesByMAC[cl.MAC].ProbeIP != cl.IP {
			t.Error("complete positive sibling scan did not replace the cached endpoint")
		}
	}
}

// TestServeRecheckAfterRestart keeps a stored finding through inconclusive checks,
// suppresses duplicate alerts on confirmation, and resolves a definitive negative.
func TestServeRecheckAfterRestart(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:01", IP: "127.0.0.1"}
	mux := http.NewServeMux()
	ctrl := httptest.NewTLSServer(mux)
	defer ctrl.Close()
	mux.HandleFunc("/proxy/network/api/s/default/stat/sta", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"data":[{"mac":%q,"ip":%q}]}`, cl.MAC, cl.IP)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"data":[]}`) })
	var status atomic.Int32
	mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(status.Load()))
	})
	port := ctrl.Listener.Addr().(*net.TCPAddr).Port
	gate := checks.Preconditions{PortsAny: []int{port}}
	generic := &checks.Check{ID: "panel", Preconditions: gate, Probe: checks.ProbeSpec{Type: "observe"}}
	specific := &checks.Check{ID: "status", Property: "ready", Severity: checks.SeverityHigh, Supersedes: []string{generic.ID}, Preconditions: gate,
		Probe: checks.ProbeSpec{Type: "http", Scheme: "https", Timeout: time.Second,
			HTTPStepSpec: checks.HTTPStepSpec{Method: "GET", Path: "/status", Match: checks.MatchSpec{Status: []int{http.StatusOK}}}}}
	key := fmt.Sprintf("status|%s|%d|ready", cl.MAC, port)
	action := fmt.Sprintf("act:check:status:%s:tcp/%d", cl.MAC, port)
	for _, prior := range []string{"none", "passive", "incomplete"} {
		t.Run(prior, func(t *testing.T) {
			cfg := config.Default()
			cfg.UniFi.URL, cfg.UniFi.Username, cfg.UniFi.Password = ctrl.URL, "fixture", "fixture"
			cfg.UniFi.InsecureSkipVerify = true
			cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
			seen := time.Now().UTC().Add(-time.Hour)
			if err := risk.SaveState(cfg.State.Path, &risk.State{ScoringVersion: risk.CurrentScoringVersion, UpdatedAt: seen,
				Findings: map[string]checks.Severity{key: checks.SeverityHigh}, FindingLastSeen: map[string]time.Time{key: seen},
				Actions: map[string]string{action: "P3"}, ActionLastSeen: map[string]time.Time{action: seen},
			}); err != nil {
				t.Fatal(err)
			}
			e, err := NewEngine(cfg, []*checks.Check{generic, specific}, nil, Options{SkipCVE: true})
			if err != nil {
				t.Fatal(err)
			}
			e.webhookRunning = true
			if prior == "passive" {
				if err := e.runFullScan(t.Context(), "startup"); err != nil {
					t.Fatal(err)
				}
				if hp, ok := e.profilesByMAC[cl.MAC]; !ok || hp.ProbeIP != "" || !hp.ScannedAt.IsZero() || hp.SweepComplete {
					t.Fatalf("expected a passive profile, got %+v", hp)
				}
			}
			e.adoptSnapshotLocked(scanInventory(cl), time.Now())
			hp := probe.HostProfile{Client: cl, ProbeIP: cl.IP, ScannedAt: time.Now()}
			if prior == "incomplete" {
				if !e.storeHostScan(cl.MAC, cl, hp, checks.HostAssessment{}, hp.ScannedAt) {
					t.Fatal("incomplete sweep rejected")
				}
				e.recomputeAndPublish(t.Context(), true, nil)
			}
			hp.SweepComplete, hp.AssessmentComplete, hp.OpenPorts = true, true, []int{port}
			runner := checks.NewRunner(e.checkList, 1)
			for _, code := range []int32{http.StatusServiceUnavailable, http.StatusOK, http.StatusUnauthorized} {
				status.Store(code)
				hp.ScannedAt = time.Now()
				a := runner.AssessHost(t.Context(), hp)
				if code == http.StatusServiceUnavailable && (!slices.Equal(a.InconclusiveKeys, []string{key}) || len(a.Findings) != 1 || a.Findings[0].CheckID != generic.ID) {
					t.Fatalf("unexpected inconclusive recheck %+v", a)
				}
				if !e.storeHostScan(cl.MAC, cl, hp, a, hp.ScannedAt) {
					t.Fatal("same-endpoint scan rejected")
				}
				if code == http.StatusServiceUnavailable && (!e.inconclusiveByMAC[cl.MAC][key] || len(e.findingsByMAC[cl.MAC]) != 0) {
					t.Fatalf("retained keys %v, generic findings %v", e.inconclusiveByMAC[cl.MAC], e.findingsByMAC[cl.MAC])
				}
				e.recomputeAndPublish(t.Context(), true, nil)
				state, err := risk.LoadState(cfg.State.Path)
				if err != nil {
					t.Fatal(err)
				}
				_, kept := state.Findings[key]
				if kept != (code != http.StatusUnauthorized) ||
					code == http.StatusServiceUnavailable && (state.Findings[key] != checks.SeverityHigh || !state.FindingLastSeen[key].Equal(seen)) ||
					code == http.StatusOK && !state.FindingLastSeen[key].After(seen) {
					t.Fatalf("status %d: stored severity %v, last seen %v", code, state.Findings[key], state.FindingLastSeen[key])
				}
				if (state.Actions[action] != "") != kept || code == http.StatusServiceUnavailable && !state.ActionLastSeen[action].Equal(seen) {
					t.Errorf("status %d: finding retained=%t, action=%q, seen=%v", code, kept, state.Actions[action], state.ActionLastSeen[action])
				}
				for _, batch := range e.pendingWebhooks {
					if slices.ContainsFunc(batch.diff.NewActions, func(a risk.ActionAlert) bool { return a.ID == action }) {
						t.Errorf("status %d queued a duplicate new action for %s", code, key)
					}
					if slices.ContainsFunc(batch.diff.NewFindings, func(f checks.Finding) bool { return f.Key() == key }) {
						t.Fatalf("status %d queued a duplicate new finding for %s", code, key)
					}
				}
			}
		})
	}
}

// TestRestartMissingAdvertisement keeps a stored service while its unadvertised port
// accepts connections. Closing the listener resolves the finding without a new match.
func TestRestartMissingAdvertisement(t *testing.T) {
	cl := unifi.Client{IP: "127.0.0.1", MAC: "02:00:00:00:00:58"}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	baseline, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := baseline.Addr().(*net.TCPAddr).Port
	if err := baseline.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://controller.example", "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	snap := scanInventory(cl)
	seen := time.Now().UTC().Add(-time.Hour)
	f := checks.Finding{CheckID: "speaker", Client: cl, Port: port, ConfirmedAt: seen, ObservedIPs: []string{cl.IP}, EffectiveSeverity: checks.SeverityMedium}
	if err := risk.SaveState(cfg.State.Path, &risk.State{ScoringVersion: risk.CurrentScoringVersion, UpdatedAt: seen.Add(-8 * 24 * time.Hour), Findings: map[string]checks.Severity{f.Key(): checks.SeverityMedium}}); err != nil {
		t.Fatal(err)
	}
	chk := &checks.Check{ID: f.CheckID, Preconditions: checks.Preconditions{MDNSTypeAny: []string{"_speaker._tcp"}}, Probe: checks.ProbeSpec{Type: "http"}}
	for _, stage := range []string{"expired", "advertised port", "explicit port", "closed"} {
		switch stage {
		case "advertised port":
			if err := risk.SaveState(cfg.State.Path, risk.BuildState(snap, risk.Report{Findings: []checks.Finding{f}}, cfg.Network)); err != nil {
				t.Fatal(err)
			}
		case "explicit port":
			chk.Preconditions.PortsAny = []int{port}
		case "closed":
			if err := listener.Close(); err != nil {
				t.Fatal(err)
			}
		}
		e, err := NewEngine(cfg, []*checks.Check{chk}, []int{closedPort}, Options{SkipCVE: true})
		if err != nil {
			t.Fatal(err)
		}
		e.snap, e.baselineComplete = snap, true
		e.scanSingleHost(t.Context(), hostScanTask{client: cl})
		st, err := risk.LoadState(cfg.State.Path)
		if err != nil {
			t.Fatal(err)
		}
		_, kept := st.Findings[f.Key()]
		want := stage != "expired" && stage != "closed"
		if kept != want || kept && !st.FindingEndpoints[f.Key()][cl.IP].Seen.Equal(seen) || len(e.findingsByMAC[cl.MAC]) != 0 {
			t.Fatalf("%s: kept=%t, endpoint=%v, fresh findings=%v", stage, kept, st.FindingEndpoints[f.Key()], e.findingsByMAC[cl.MAC])
		}
		if stage != "closed" {
			listener.(*net.TCPListener).SetDeadline(time.Now().Add(20 * time.Millisecond))
			count := 0
			for {
				conn, err := listener.Accept()
				if os.IsTimeout(err) {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				conn.SetReadDeadline(time.Now().Add(time.Second))
				_, err = conn.Read(make([]byte, 1))
				conn.Close()
				if err != io.EOF {
					t.Fatalf("%s: expected no payload, read %v", stage, err)
				}
				count++
			}
			if want && count != 1 || !want && count != 0 {
				t.Fatalf("%s: got %d connections", stage, count)
			}
		}
	}
}

// TestRestartSupersededFinding checks suppression after a restart. A newer negative
// survives overlapping scans and a cache eviction after its webhook enqueue fails.
func TestRestartSupersededFinding(t *testing.T) {
	var negative atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if negative.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		<-req.Context().Done()
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	cl := unifi.Client{MAC: "02:00:00:00:00:01", IP: "127.0.0.1"}
	hp := probe.HostProfile{Client: cl, ProbeIP: cl.IP, OpenPorts: []int{port}, ScannedAt: time.Now(), SweepComplete: true}
	generic := &checks.Check{ID: "panel", Severity: checks.SeverityMedium, Preconditions: checks.Preconditions{PortsAny: []int{port}}, Probe: checks.ProbeSpec{Type: "observe"}}
	specific := &checks.Check{ID: "settings", Severity: checks.SeverityHigh, Property: "read", Supersedes: []string{generic.ID}, Preconditions: generic.Preconditions,
		Probe: checks.ProbeSpec{Type: "http", Timeout: 100 * time.Millisecond, HTTPStepSpec: checks.HTTPStepSpec{Method: "GET", Path: "/", Match: checks.MatchSpec{Status: []int{200}}}}}
	runner := checks.NewRunner([]*checks.Check{generic, specific}, 1)
	a := runner.AssessHost(t.Context(), hp)
	key := fmt.Sprintf("settings|%s|%d|read", cl.MAC, port)
	panelKey := fmt.Sprintf("panel|%s|%d", cl.MAC, port)
	if len(a.Findings) != 1 || a.Findings[0].CheckID != generic.ID || !slices.Equal(a.InconclusiveKeys, []string{key}) {
		t.Fatalf("unexpected current evidence: %+v, unresolved %v", a.Findings, a.InconclusiveKeys)
	}
	for _, tc := range []struct {
		age          time.Duration
		enqueueFails bool
		evict        bool
	}{{time.Hour, false, false}, {8 * 24 * time.Hour, false, false}, {time.Hour, true, true}, {time.Hour, false, true}} {
		age := tc.age
		cfg := config.Default()
		cfg.UniFi.URL, cfg.UniFi.APIKey = "https://controller.example", "test"
		cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
		seen := time.Now().UTC().Add(-age)
		if err := risk.SaveState(cfg.State.Path, &risk.State{ScoringVersion: risk.CurrentScoringVersion, UpdatedAt: time.Now(),
			Findings: map[string]checks.Severity{key: checks.SeverityHigh}, FindingLastSeen: map[string]time.Time{key: seen},
		}); err != nil {
			t.Fatal(err)
		}
		e, err := NewEngine(cfg, []*checks.Check{generic, specific}, nil, Options{SkipCVE: true})
		if err != nil {
			t.Fatal(err)
		}
		e.snap = &unifi.Snapshot{Clients: []unifi.Client{cl}}
		e.webhookRunning = true
		if !e.storeHostScan(cl.MAC, cl, hp, a, time.Now()) {
			t.Fatal("scan rejected after restart")
		}
		e.recomputeAndPublish(t.Context(), true, nil)
		alert := slices.ContainsFunc(e.Snapshot().Events, func(ev LiveEvent) bool { return ev.Type == "finding_new" && strings.Contains(ev.Summary, generic.ID) })
		state, err := risk.LoadState(cfg.State.Path)
		if err != nil {
			t.Fatal(err)
		}
		_, stored := state.Findings[panelKey]
		if want := age > 7*24*time.Hour; alert != want || stored != want {
			t.Errorf("prior finding %v old: generic alert=%t stored=%t, want both %t", age, alert, stored, want)
		}
		if age == time.Hour {
			outbox := cfg.State.Path + ".pending-webhooks.json"
			// Accept a negative and two timeouts before either scanner can publish
			for i, denied := range []bool{true, false, false} {
				negative.Store(denied)
				hp := hp
				hp.ScannedAt = time.Now()
				assessment := runner.AssessHost(t.Context(), hp)
				if !e.storeHostScan(cl.MAC, cl, hp, assessment, time.Now()) {
					t.Fatal("newer scan rejected")
				}
				if i == 0 && tc.enqueueFails {
					if err := os.Mkdir(outbox, 0o700); err != nil {
						t.Fatal(err)
					}
					e.recomputeAndPublish(t.Context(), false, nil)
					if err := os.Remove(outbox); err != nil {
						t.Fatal(err)
					}
				}
				if i == 0 && tc.evict {
					e.missingProbeSettingsLocked(&unifi.Snapshot{}, time.Now())
					e.forgetHostScan(cl.MAC)
				}
			}
			e.recomputeAndPublish(t.Context(), false, nil)
			state, err = risk.LoadState(cfg.State.Path)
			if err != nil {
				t.Fatal(err)
			}
			_, genericStored := state.Findings[panelKey]
			_, specificStored := state.Findings[key]
			if !genericStored || specificStored {
				t.Errorf("after overlapping scans: generic stored=%t, specific stored=%t", genericStored, specificStored)
			}
		}
	}
}

// TestPublicationDuringBlast checks that a poll can adopt and an edit can publish
// while an older scan ranks, without reverting the edit or losing the poll's event.
func TestPublicationDuringBlast(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL = "https://unifi"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	cl := unifi.Client{MAC: "02:00:00:00:00:01", IP: "192.0.2.1"}
	e.snap = scanInventory(cl)
	e.recomputeAndPublish(t.Context(), true, nil)
	e.lastScan.projectedUntil = time.Now().Add(-time.Second)
	started, release := make(chan struct{}), make(chan struct{})
	var ranks atomic.Int32
	e.beforeBlast = func() {
		if ranks.Add(1) == 1 {
			close(started)
			<-release
		}
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	wg.Go(func() { e.recomputeAndPublish(t.Context(), false, nil) })
	<-started
	joined := unifi.Client{MAC: "02:00:00:00:00:02", IP: cl.IP}
	moved := cl
	moved.IP = "192.0.2.2"
	wg.Go(func() { e.applySnapshotDelta(t.Context(), scanInventory(moved, joined), time.Now()) })
	deadline := time.Now().Add(3 * time.Second)
	for {
		e.mu.RLock()
		adopted := len(e.snap.Clients) == 2
		e.mu.RUnlock()
		if adopted {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("poll did not adopt during ranking")
		}
		time.Sleep(time.Millisecond)
	}
	edited := make(chan error, 1)
	wg.Go(func() {
		_, err := e.updateOverrides(t.Context(), overrideEdit{category: "asset_tiers", tier: overrides.AssetTierOverride{Host: cl.IP, Tier: "crown"}})
		edited <- err
	})
	select {
	case err := <-edited:
		if err != nil || e.Snapshot().View.Entities[hostEntityID(cl)].AssetTier != "crown" {
			t.Fatalf("edit did not publish: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("edit waited for the scan ranking")
	}
	unblock()
	wg.Wait()
	snap := e.Snapshot()
	var joins int
	for _, ev := range snap.Events {
		if ev.Type == "client_joined" && ev.IP == joined.IP {
			joins++
		}
	}
	if ranks.Load() != 2 || joins != 1 || snap.View.Entities[hostEntityID(joined)] == nil || snap.View.Entities[hostEntityID(cl)].AssetTier != "crown" {
		t.Fatalf("final publication: ranks=%d joins=%d clients=%+v", ranks.Load(), joins, snap.Clients)
	}
}

// TestEngineNetworkOverrides follows a sidecar and YAML policy through the
// published port report, physical blueprint, wireless clients, and blast tiers.
func TestEngineNetworkOverrides(t *testing.T) {
	const sw, ap = "00:00:5e:00:53:01", "00:00:5e:00:53:02"
	cl := unifi.Client{ID: "Client-A", MAC: "00:00:5e:00:53:03", IP: "192.0.2.3", APMAC: ap}
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://controller.example", "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	cfg.Overrides.PhysicalLocations = []config.PhysicalLocationOverrideConfig{{Device: "Shed Switch", Location: "indoor"}}
	cfg.Overrides.AssetTiers = []config.AssetTierOverrideConfig{{Host: cl.ID, Tier: "crown"}}
	path := overrides.SidecarPath(cfg.State.Path)
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true}); err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("opening a corrupt sidecar returned %v", err)
	}
	if err := overrides.SaveFile(path, overrides.File{
		PhysicalLocations: []overrides.LocationOverride{{Device: sw, Location: "outdoor"}, {Device: ap, Location: "outdoor"}},
		AssetTiers:        []overrides.AssetTierOverride{{Host: cl.MAC, Tier: "low"}, {Host: ap, Tier: "disposable"}},
	}); err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	e.snap = &unifi.Snapshot{
		Devices: []unifi.Device{
			{Name: "Shed Switch", MAC: sw, Type: "usw", Ports: []unifi.SwitchPort{{PortIdx: 1}, {PortIdx: 2, Enabled: true}}},
			{Name: "Office AP", MAC: ap, Type: "uap", UplinkMAC: sw, UplinkPort: 1},
			{Name: "Patio AP", MAC: "00:00:5e:00:53:04", Type: "uap"},
		},
		Clients: []unifi.Client{cl},
	}
	check := func(side, feeder string) {
		t.Helper()
		e.recomputeAndPublish(t.Context(), false, nil)
		state := e.Snapshot()
		ports := state.Report.SwitchPorts
		if len(ports) != 1 || ports[0].ExternalDevice || ports[0].ZoneSource != "config" ||
			ports[0].Ports[0].Zone != feeder || ports[0].Ports[1].Zone != "internal" {
			t.Fatalf("switch port evaluation = %+v", ports)
		}
		for _, want := range []struct{ mac, side, source string }{
			{sw, "inside", "config"}, {ap, side, "ui"}, {e.snap.Devices[2].MAC, "outside", "auto"},
		} {
			id := devEntityID(want.mac)
			ent := state.View.Entities[id]
			if ent == nil || ent.Side != want.side || ent.ZoneSource != want.source || !slices.ContainsFunc(state.View.Physical, func(row PhysicalRow) bool {
				return row.DeviceID == id && row.Side == want.side && row.ZoneSource == want.source
			}) {
				t.Errorf("device %s: entity %+v, physical rows %+v", id, ent, state.View.Physical)
			}
		}
		if host := state.View.Entities[hostEntityID(cl)]; host == nil || host.Side != side {
			t.Errorf("wireless client placement = %+v, want %s", host, side)
		}
		for mac, tier := range map[string]string{ap: "disposable", cl.MAC: "crown"} {
			if !slices.ContainsFunc(state.View.Blast.Simulation.Nodes, func(n blast.SimNode) bool { return n.ID == mac && n.Tier == tier }) {
				t.Errorf("missing tier %s for %s in blast inventory: %+v", tier, mac, state.View.Blast.Simulation.Nodes)
			}
		}
	}
	check("outside", "external_uplink")
	if err := e.overrides.UpsertLocation(overrides.LocationOverride{Device: ap, Location: "indoor"}); err != nil {
		t.Fatal(err)
	}
	check("inside", "uplink")
}

// TestPollDeltaTimeout checks the local deadline and the budget for paced
// snapshots, including large durations that could overflow when scaled.
func TestPollDeltaTimeout(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		delay, timeout, interval, want time.Duration
	}{
		{"local", 0, 10 * time.Second, 5 * time.Second, 15 * time.Second},
		{"unpaced slow poll", 0, 10 * time.Second, time.Minute, time.Minute},
		{"paced", 500 * time.Millisecond, 10 * time.Second, 5 * time.Second, 30 * time.Second},
		{"slow HTTP", 0, 25 * time.Second, 5 * time.Second, 25 * time.Second},
		{"long interval", time.Second, 10 * time.Second, time.Minute, time.Minute},
		{"capped", time.Duration(1<<63 - 1), time.Minute, time.Hour, 2 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &Engine{cfg: config.Default(), opts: Options{PollInterval: tc.interval}}
			e.cfg.UniFi.RequestDelay, e.cfg.UniFi.Timeout = tc.delay, tc.timeout
			if got := e.pollDeltaTimeout(); got != tc.want {
				t.Errorf("pollDeltaTimeout = %s, want %s", got, tc.want)
			}
		})
	}
}

// TestHTTPProtectionHostOriginTokenAndRescanResponses verifies DNS-rebinding
// Host protection on both loopback and non-loopback listeners, reverse-proxy
// AllowedHosts support, cross-origin POST CSRF blocking, Bearer token and
// HttpOnly session cookie authentication via /api/v1/session, uniform JSON
// error envelopes, and 503 queue-full responses.
func TestHTTPProtectionHostOriginTokenAndRescanResponses(t *testing.T) {
	eng := NewDemoEngineForTest(t)
	h := eng.testHandler(t)

	// 1. Spoofed Host header on loopback listener must be rejected (JSON 403).
	req := httptest.NewRequest(http.MethodGet, "http://rebind.evil.example/api/v1/state", nil)
	req.Host = "rebind.evil.example:8080"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for spoofed Host header, got %d", rec.Code)
	}
	var hostErr apiError
	if err := json.Unmarshal(rec.Body.Bytes(), &hostErr); err != nil || hostErr.Error != "forbidden_host" {
		t.Fatalf("expected JSON forbidden_host error, got %q (%v)", rec.Body.String(), err)
	}

	// 2. A non-loopback listener rejects external Host headers even with a valid token
	engLAN := NewDemoEngineForTest(t)
	engLAN.opts.APIToken = "configured"
	srv, err := engLAN.dashboardServer(t.Context(), net.IPv4zero)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method string
		path   string
		host   string
		want   int
	}{
		{http.MethodGet, "/api/v1/state", "rebind.evil.example:8080", http.StatusForbidden},
		{http.MethodPost, "/api/v1/scans", "rebind.evil.example:8080", http.StatusForbidden},
		{http.MethodGet, "/api/v1/state", "192.168.1.50:8080", http.StatusOK},
		{http.MethodGet, "/api/v1/state", "[fd00::50]:8080", http.StatusOK},
		{http.MethodGet, "/api/v1/state", "uniblue.local:8080", http.StatusOK},
		{http.MethodGet, "/api/v1/state", "uniblue.lan", http.StatusOK},
		{http.MethodGet, "/api/v1/state", "uniblue", http.StatusOK},
	} {
		r := httptest.NewRequest(tc.method, "http://127.0.0.1"+tc.path, nil)
		r.Host = tc.host
		r.Header.Set("Authorization", "Bearer configured")
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("non-loopback %s %s Host=%q: got %d, want %d", tc.method, tc.path, tc.host, w.Code, tc.want)
		}
	}

	// 3. Cross-origin POST /api/v1/scans must be rejected (403).
	reqCSRF := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/scans", nil)
	reqCSRF.Host = "127.0.0.1:8080"
	reqCSRF.Header.Set("Origin", "https://evil.example")
	recCSRF := httptest.NewRecorder()
	h.ServeHTTP(recCSRF, reqCSRF)
	if recCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST /api/v1/scans, got %d", recCSRF.Code)
	}

	// 4. Same-origin POST /api/v1/scans succeeds.
	reqOK := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/scans", nil)
	reqOK.Host = "127.0.0.1:8080"
	reqOK.Header.Set("Origin", "http://127.0.0.1:8080")
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for same-origin POST /api/v1/scans, got %d", recOK.Code)
	}

	// 5. Reverse-proxy AllowedHosts supports both Host-preserving (Caddy) and
	// Host-rewriting (nginx) proxies on loopback listeners while still rejecting
	// unlisted origins.
	engProxy := NewDemoEngineForTest(t)
	engProxy.opts.AllowedHosts = []string{"uniblue.example.com"}
	engProxy.opts.APIToken = "configured"
	hProxy := engProxy.testHandler(t)

	reqCaddy := httptest.NewRequest(http.MethodGet, "http://uniblue.example.com/api/v1/state", nil)
	reqCaddy.Host = "uniblue.example.com"
	reqCaddy.Header.Set("Authorization", "Bearer configured")
	reqCaddy.Header.Set("Origin", "https://uniblue.example.com")
	recCaddy := httptest.NewRecorder()
	hProxy.ServeHTTP(recCaddy, reqCaddy)
	if recCaddy.Code != http.StatusOK {
		t.Fatalf("expected 200 for Host-preserving reverse proxy, got %d", recCaddy.Code)
	}

	reqNginx := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/scans", nil)
	reqNginx.Host = "127.0.0.1:8080"
	reqNginx.Header.Set("Authorization", "Bearer configured")
	reqNginx.Header.Set("Origin", "https://uniblue.example.com")
	recNginx := httptest.NewRecorder()
	hProxy.ServeHTTP(recNginx, reqNginx)
	if recNginx.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for Host-rewriting reverse proxy scan, got %d", recNginx.Code)
	}

	reqEvilOrigin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/scans", nil)
	reqEvilOrigin.Host = "127.0.0.1:8080"
	reqEvilOrigin.Header.Set("Origin", "https://attacker.example")
	recEvilOrigin := httptest.NewRecorder()
	hProxy.ServeHTTP(recEvilOrigin, reqEvilOrigin)
	if recEvilOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unlisted Origin even with AllowedHosts, got %d", recEvilOrigin.Code)
	}

	// 6. Optional Bearer token and POST /api/v1/session HttpOnly session cookie protect /api/v1/*.
	eng.opts.APIToken = "secret-token"
	hTok := eng.testHandler(t)
	reqNoAuth := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/state", nil)
	reqNoAuth.Host = "127.0.0.1:8080"
	recNoAuth := httptest.NewRecorder()
	hTok.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when APIToken required and absent, got %d", recNoAuth.Code)
	}
	var unauthErr apiError
	if err := json.Unmarshal(recNoAuth.Body.Bytes(), &unauthErr); err != nil || unauthErr.Error != "unauthorized" {
		t.Fatalf("expected JSON unauthorized error, got %q", recNoAuth.Body.String())
	}

	// GET /api/v1/session reports unauthenticated cleanly without triggering auth errors.
	reqSessCheck := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/session", nil)
	reqSessCheck.Host = "127.0.0.1:8080"
	recSessCheck := httptest.NewRecorder()
	hTok.ServeHTTP(recSessCheck, reqSessCheck)
	if recSessCheck.Code != http.StatusOK || !strings.Contains(recSessCheck.Body.String(), `"authenticated":false`) {
		t.Fatalf("expected 200 authenticated=false from GET /api/v1/session, got %d %s", recSessCheck.Code, recSessCheck.Body.String())
	}

	reqAuth := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/state", nil)
	reqAuth.Host = "127.0.0.1:8080"
	reqAuth.Header.Set("Authorization", "Bearer secret-token")
	recAuth := httptest.NewRecorder()
	hTok.ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid Bearer token, got %d", recAuth.Code)
	}

	// Bad token to POST /api/v1/session returns 401.
	reqBadLogin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/session", strings.NewReader(`{"token":"wrong"}`))
	reqBadLogin.Host = "127.0.0.1:8080"
	recBadLogin := httptest.NewRecorder()
	hTok.ServeHTTP(recBadLogin, reqBadLogin)
	if recBadLogin.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad /api/v1/session token, got %d", recBadLogin.Code)
	}

	// Valid token to POST /api/v1/session issues HttpOnly; SameSite=Strict session cookie.
	reqLogin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/session", strings.NewReader(`{"token":"secret-token"}`))
	reqLogin.Host = "127.0.0.1:8080"
	recLogin := httptest.NewRecorder()
	hTok.ServeHTTP(recLogin, reqLogin)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid /api/v1/session token, got %d", recLogin.Code)
	}
	cookies := recLogin.Result().Cookies()
	var sessCookie *http.Cookie
	for _, ck := range cookies {
		if ck.Name == sessionCookieName {
			sessCookie = ck
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict session cookie, got %+v", cookies)
	}
	if sessCookie.Value == "secret-token" {
		t.Fatal("session cookie must not store raw plaintext API token")
	}
	reqCookieState := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/state", nil)
	reqCookieState.Host = "127.0.0.1:8080"
	reqCookieState.AddCookie(sessCookie)
	recCookieState := httptest.NewRecorder()
	hTok.ServeHTTP(recCookieState, reqCookieState)
	if recCookieState.Code != http.StatusOK {
		t.Fatalf("expected 200 for GET /api/v1/state with session cookie, got %d", recCookieState.Code)
	}

	// 7. Full host-scan queue returns 503 Service Unavailable (not 404).
	liveEng := &Engine{
		demoMode:    false,
		hostScanCh:  make(chan hostScanTask, 1),
		subscribers: make(map[chan LiveEvent]struct{}),
		snap: &unifi.Snapshot{
			Clients: []unifi.Client{{MAC: "02:aa:00:00:00:01", IP: "192.0.2.10", Name: "host1"}},
		},
	}
	liveEng.hostScanCh <- hostScanTask{} // fill queue
	recFull := httptest.NewRecorder()
	liveEng.testHandler(t).ServeHTTP(recFull, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/hosts/192.0.2.10/scan", nil))
	if recFull.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when hostScanCh is full, got %d", recFull.Code)
	}
	var queueErr apiError
	if err := json.Unmarshal(recFull.Body.Bytes(), &queueErr); err != nil || queueErr.Error != "queue_full" {
		t.Fatalf("expected JSON queue_full error, got %q", recFull.Body.String())
	}
}

// NewDemoEngineForTest constructs a demo Engine for HTTP handler tests.
func NewDemoEngineForTest(t *testing.T) *Engine {
	t.Helper()
	eng, err := NewDemoEngine(Options{})
	if err != nil {
		t.Fatalf("NewDemoEngine: %v", err)
	}
	return eng
}

// TestVPNOutagePolls checks that Checkup sees coverage changes and the last complete
// peer list through successive failed polls, even when no anomaly triggers a refresh.
func TestVPNOutagePolls(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://192.0.2.1", "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	complete := &unifi.Snapshot{
		Visibility: &unifi.SiteVisibility{VPNAvailable: true},
		Health:     &unifi.SystemHealth{ActiveVPNUsers: 1, VPNConnections: []unifi.VPNConnection{{ID: "wg"}}},
	}
	now := time.Now()
	e.adoptSnapshotLocked(complete, now)
	e.anomalies.Seed(complete, nil, now)
	e.recomputeAndPublish(t.Context(), false, nil)
	poll := func(snap *unifi.Snapshot, count int, peers []unifi.VPNConnection) {
		t.Helper()
		e.applySnapshotDelta(t.Context(), snap, now)
		state := e.Snapshot()
		if got := state.View.Visibility.VPNAvailable; got != snap.Visibility.VPNAvailable {
			t.Errorf("published VPN availability = %t, want %t", got, snap.Visibility.VPNAvailable)
		}
		if h := state.Report.UniFiPosture.Health; h == nil || h.ActiveVPNUsers != count || !slices.Equal(h.VPNConnections, peers) {
			t.Errorf("published health = %+v, want %d active and peers %+v", h, count, peers)
		}
	}
	peers := complete.Health.VPNConnections
	poll(&unifi.Snapshot{Visibility: &unifi.SiteVisibility{}}, 1, peers)
	poll(&unifi.Snapshot{Visibility: &unifi.SiteVisibility{}, Health: &unifi.SystemHealth{ActiveVPNUsers: 2}}, 2, peers)
	e.lastCompleteVPNAt = now.Add(-15 * time.Minute)
	poll(&unifi.Snapshot{Visibility: &unifi.SiteVisibility{}, Health: &unifi.SystemHealth{}}, 0, nil)
	poll(complete, 1, peers)
	poll(&unifi.Snapshot{Visibility: &unifi.SiteVisibility{}}, 1, peers)
}

// TestVPNTelemetryChanged checks that reordering sessions with a shared ID is
// quiet while a change to either peer's details still refreshes the dashboard.
func TestVPNTelemetryChanged(t *testing.T) {
	a := unifi.VPNConnection{ID: "shared", Type: "wireguard"}
	b := unifi.VPNConnection{ID: "shared", Type: "openvpn"}
	prev := &unifi.Snapshot{Health: &unifi.SystemHealth{VPNConnections: []unifi.VPNConnection{a, b}}}
	next := &unifi.Snapshot{Health: &unifi.SystemHealth{VPNConnections: []unifi.VPNConnection{b, a}}}
	if vpnTelemetryChanged(prev, next) {
		t.Error("reordering VPN peers triggered a refresh")
	}
	next.Health.VPNConnections[0].Name = "Office"
	if !vpnTelemetryChanged(prev, next) {
		t.Error("renaming a VPN peer did not trigger a refresh")
	}
}

// TestFirewallBlockPolls preserves alert history and the last assessment through a burst of drops.
func TestFirewallBlockPolls(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://192.0.2.1", "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	e.adoptSnapshotLocked(&unifi.Snapshot{}, time.Now())
	e.recomputeAndPublish(t.Context(), true, nil)
	for range maxEventHistory - 1 {
		e.emit(LiveEvent{Type: "finding_new"})
	}
	before := e.Snapshot()
	hour := time.Now().UTC().Truncate(time.Hour)
	var logs []unifi.ControllerLogEvent
	for i := range maxEventHistory + 5 {
		logs = append(logs, unifi.ControllerLogEvent{ID: strconv.Itoa(i), Timestamp: hour.Add(time.Duration(i) * time.Second),
			Category: "SECURITY", Policy: "Guest rules", SrcIP: "192.0.2.10", Message: fmt.Sprintf("Denied connection %d", i)})
	}
	e.applySnapshotDelta(t.Context(), &unifi.Snapshot{RecentLogs: logs[:1]}, hour)
	first := e.Snapshot()
	e.applySnapshotDelta(t.Context(), &unifi.Snapshot{RecentLogs: logs}, logs[len(logs)-1].Timestamp)
	got := e.Snapshot()
	if got.View != before.View || got.Topology != before.Topology {
		t.Fatal("firewall-only poll replaced the risk assessment")
	}
	if len(before.Report.UniFiPosture.RecentLogs) != 0 || len(first.Report.UniFiPosture.RecentLogs) != 1 ||
		len(got.Report.UniFiPosture.RecentLogs) != len(logs) {
		t.Fatal("published snapshots lost their controller log windows")
	}
	if len(got.Events) != maxEventHistory || got.Events[maxEventHistory-1].ID != before.Events[maxEventHistory-2].ID {
		t.Fatal("repeated hits displaced an unrelated event")
	}
	replay, _, unsubscribe := e.SubscribeWithReplay(first.Events[0].ID)
	defer unsubscribe()
	if len(replay) != 1 || replay[0] != got.Events[0] || replay[0].Count != len(logs) ||
		replay[0].FirstHit != hour || replay[0].Time != logs[len(logs)-1].Timestamp || replay[0].Summary != logs[len(logs)-1].Message {
		t.Fatalf("unexpected coalesced event: %+v", replay)
	}
	// A threat arriving or leaving the controller window still changes posture.
	mixed := append(slices.Clone(logs), unifi.ControllerLogEvent{ID: "ids", Event: "THREAT_BLOCKED"})
	e.applySnapshotDelta(t.Context(), &unifi.Snapshot{RecentLogs: mixed}, hour)
	withThreat := e.Snapshot()
	e.applySnapshotDelta(t.Context(), &unifi.Snapshot{RecentLogs: logs}, hour)
	after := e.Snapshot()
	if withThreat.View == got.View || after.View == withThreat.View || slices.ContainsFunc(after.Report.PostureNotes, func(n risk.PostureNote) bool {
		return strings.Contains(n.Title, "intrusion attempt")
	}) {
		t.Fatal("posture did not follow the intrusion into and out of the log window")
	}
}

// TestCoveragePolls publishes changes to feed availability without requiring an inventory edit.
func TestCoveragePolls(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://192.0.2.1", "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, tc := range []struct {
		minute    int
		gap, ssid string
		want      bool
	}{
		{0, "", "Home", true}, {1, "rogue-aps (unavailable)", "", true},
		{14, "rogue-aps (HTTP 503)", "", true}, {15, "rogue-aps (HTTP 503)", "", false},
		{16, "", "Home", true}, {17, "rogue-aps (HTTP 503)", "", true},
		{18, "port-profiles (HTTP 503)", "", false}, {19, "switch-ports (HTTP 503)", "", false},
		{20, "", "Home", true}, {21, "", "Cafe", false}, {22, "", "Home", true}, {23, "", "Home", true},
	} {
		gap := tc.gap
		v := &unifi.SiteVisibility{WLANsAvailable: true, GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true}
		if gap != "" {
			v.MissingFeeds = []string{gap}
		}
		snap := &unifi.Snapshot{Visibility: v, WLANs: []unifi.WLANConfig{{Name: "Home", Enabled: true, Security: "wpapsk"}}}
		if tc.ssid != "" {
			snap.RogueAPs = []unifi.RogueAP{{ESSID: tc.ssid, BSSID: "02:00:00:00:00:03", RSSI: -30 - tc.minute, IsRogue: true}}
		}
		before := e.Snapshot().View
		e.applySnapshotDelta(t.Context(), snap, now.Add(time.Duration(tc.minute)*time.Minute))
		s := e.Snapshot()
		if got := slices.ContainsFunc(s.View.Queue, func(i QueueItem) bool { return i.ReasonRef == "UB-UNIFI-WIFI-EVIL-TWIN" }); got != tc.want {
			t.Errorf("minute %d: queued radio finding = %t, want %t", tc.minute, got, tc.want)
		}
		if (tc.minute == 14 || tc.minute == 23) && before != s.View {
			t.Errorf("minute %d: unchanged coverage and radio identities republished the assessment", tc.minute)
		}
		wantRadio := !strings.HasPrefix(gap, "rogue-aps")
		wantCableGap := strings.HasPrefix(gap, "port-profiles") || strings.HasPrefix(gap, "switch-ports")
		if s.Report.UniFiPosture == nil || s.Report.UniFiPosture.EvilTwinKnown != wantRadio ||
			s.View.Census.CoverageIncomplete != (gap != "") || s.View.Census.CableCoverageIncomplete != wantCableGap {
			t.Fatalf("gap %q: posture %+v, census %+v", gap, s.Report.UniFiPosture, s.View.Census)
		}
	}
}

// TestIPv6OnlyScanOwnership keeps probe evidence separate for clients without MACs.
func TestIPv6OnlyScanOwnership(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://controller.example", "test"
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	a := unifi.Client{IPv6: []string{"2001:db8::51"}}
	b := unifi.Client{IPv6: []string{"2001:db8::52"}}
	e.snap = &unifi.Snapshot{Clients: []unifi.Client{a, b}}
	e.storeHostScan(clientKey(a), a, probe.HostProfile{Client: a}, checks.HostAssessment{Findings: []checks.Finding{{CheckID: "UB-0002", Client: a}}}, time.Now())
	e.storeHostScan(clientKey(b), b, probe.HostProfile{Client: b}, checks.HostAssessment{}, time.Now())
	got := e.collectScanEvidence()
	if len(got.profiles) != 2 || !slices.ContainsFunc(got.findings, func(f checks.Finding) bool { return f.CheckID == "UB-0002" && f.Client.PrimaryIP() == a.PrimaryIP() }) {
		t.Fatalf("got %d profiles, findings %+v", len(got.profiles), got.findings)
	}
}

// TestPartialSystemLogPolls checks the published log window and live alerts across
// partial polls, expiry during a total outage, and an authoritative empty recovery.
func TestPartialSystemLogPolls(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://192.0.2.1", "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	old := unifi.ControllerLogEvent{ID: "admin:login", Category: "ADMIN", Timestamp: now.Add(-23 * time.Hour)}
	shared := unifi.ControllerLogEvent{ID: "ips", Event: "THREAT_BLOCKED", Timestamp: now.Add(-time.Hour)}
	start := &unifi.Snapshot{RecentLogs: []unifi.ControllerLogEvent{shared, old}}
	e.adoptSnapshotLocked(start, now)
	e.anomalies.Seed(start, nil, now)
	fresh := unifi.ControllerLogEvent{ID: "new", Event: "THREAT_BLOCKED", Timestamp: now.Add(time.Minute)}
	shared.Message = "Updated controller detail"
	const gap = "system-logs (HTTP 503)"
	poll := func(at time.Time, feeds []string, input, want []unifi.ControllerLogEvent) {
		t.Helper()
		snap := &unifi.Snapshot{CollectedAt: at, Visibility: &unifi.SiteVisibility{MissingFeeds: slices.Clone(feeds)}, RecentLogs: input}
		e.applySnapshotDelta(t.Context(), snap, at)
		state := e.Snapshot()
		if got := state.Report.UniFiPosture.RecentLogs; !slices.Equal(got, want) {
			t.Errorf("at %s, posture logs = %+v, want %+v", at, got, want)
		}
		if got := state.View.Visibility.MissingFeeds; !slices.Equal(got, feeds) {
			t.Errorf("published missing feeds = %v, want %v", got, feeds)
		}
		var ids []string
		for _, event := range state.Events {
			if event.LogID != "" {
				ids = append(ids, event.LogID)
			}
		}
		if !slices.Equal(ids, []string{"new"}) {
			t.Errorf("at %s, live log IDs = %v, want [new]", at, ids)
		}
	}
	for _, delay := range []time.Duration{time.Minute, 2 * time.Minute} {
		poll(now.Add(delay), []string{gap}, []unifi.ControllerLogEvent{fresh, shared}, []unifi.ControllerLogEvent{fresh, shared, old})
	}
	poll(now.Add(2*time.Hour), []string{gap}, nil, []unifi.ControllerLogEvent{fresh, shared})
	poll(now.Add(3*time.Hour), nil, nil, nil)
	poll(now.Add(4*time.Hour), []string{gap}, nil, nil)
	poll(now.Add(5*time.Hour), nil, nil, nil)
}

// TestPartialSystemLogLimit checks that the merged window keeps the newest rows of both
// sources within systemLogLimit, and that a fresh row it leaves out raises one live event.
func TestPartialSystemLogLimit(t *testing.T) {
	now := time.Now().UTC()
	prev := &unifi.Snapshot{}
	next := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{MissingFeeds: []string{"system-logs (HTTP 403)"}}}
	for i := range systemLogLimit + 2 {
		ev := unifi.ControllerLogEvent{ID: strconv.Itoa(i), Timestamp: now.Add(-time.Duration(i) * time.Second)}
		if i%2 == 0 {
			prev.RecentLogs = append(prev.RecentLogs, ev)
		} else {
			next.RecentLogs = append(next.RecentLogs, ev)
		}
	}
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://controller.example", "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	e.snap = prev
	e.anomalies.Seed(prev, nil, now)
	admin := unifi.ControllerLogEvent{ID: "admin:older", Category: "ADMIN", Timestamp: now.Add(-time.Hour)}
	next.RecentLogs = append(next.RecentLogs, admin)
	e.applySnapshotDelta(t.Context(), next, now)
	if len(next.RecentLogs) != systemLogLimit {
		t.Fatalf("got %d rows, want %d", len(next.RecentLogs), systemLogLimit)
	}
	for i, ev := range next.RecentLogs {
		if ev.ID != strconv.Itoa(i) {
			t.Fatalf("row %d has ID %s", i, ev.ID)
		}
	}
	e.applySnapshotDelta(t.Context(), &unifi.Snapshot{Visibility: next.Visibility, RecentLogs: []unifi.ControllerLogEvent{admin}}, now)
	var seen int
	for _, ev := range e.Snapshot().Events {
		if ev.LogID == admin.ID {
			seen++
		}
	}
	if seen != 1 {
		t.Errorf("fresh admin event outside the displayed window appeared %d times", seen)
	}
}

// TestScannerIPSPolls keeps scanner notices and external threats distinct across overlapping polls.
func TestScannerIPSPolls(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://192.0.2.1", "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	const scanner = "192.0.2.20"
	base := unifi.Snapshot{
		ScannerIPs: []string{"192.0.2.21"}, Devices: []unifi.Device{{Type: "udm"}},
		Networks: []unifi.Network{{ID: "scanner", Subnet: "192.0.2.1/24"}, {ID: "remote", Subnet: "198.51.100.1/24"}},
		SecuritySettings: &unifi.SiteSecuritySettings{IPSMode: "ids", IPSSuppressionKnown: true,
			IPSAllowlist: []unifi.IPSAllowlistEntry{{Mode: "ip", Value: "192.0.2.21", Direction: "src"}}},
	}
	e.snap = &base
	e.recomputeAndPublish(t.Context(), true, nil)
	now := time.Now().UTC()
	snap := base
	snap.ScannerIPs = []string{scanner}
	e.applySnapshotDelta(t.Context(), &snap, now)
	if !slices.ContainsFunc(e.Snapshot().Report.PostureNotes, func(n risk.PostureNote) bool {
		return n.Title == "UniBlue scanner IP is not on the UniFi IDS allow list"
	}) {
		t.Fatal("scanner address change did not refresh the allow list note")
	}
	hit := unifi.ControllerLogEvent{
		ID: "lan", Timestamp: now, Category: "THREATS", Severity: "high",
		SrcIP: scanner, DstIP: "10.0.0.12", Message: "Signature matched",
	}
	first := snap
	first.RecentLogs = []unifi.ControllerLogEvent{hit}
	e.applySnapshotDelta(t.Context(), &first, now)
	state := e.Snapshot()
	if !slices.ContainsFunc(state.Report.PostureNotes, func(n risk.PostureNote) bool {
		return n.Title == "UniBlue scanner IP is not on the UniFi IDS allow list" && n.Severity == checks.SeverityLow &&
			strings.Contains(n.Detail, "IDS flagged scanner probes in 1 of the recent log entries (alert-only mode does not drop traffic).")
	}) {
		t.Fatal("first IDS detection did not refresh the allow list note")
	}
	if !slices.Equal(state.ScannerIPs, []string{scanner}) || len(state.Events) == 0 ||
		state.Events[0].Type != "scanner_ips_blocked" || state.Events[0].Severity != "info" ||
		!strings.Contains(state.Events[0].Summary, hit.DstIP) || strings.Contains(state.Events[0].Summary, "blocked") {
		t.Fatalf("missing scanner notice: %+v", state.Events)
	}
	repeat, external := hit, hit
	repeat.ID, repeat.Timestamp = "repeat", now.Add(time.Second)
	external.ID, external.DstIP = "external", "198.51.100.5"
	next := snap
	next.RecentLogs = []unifi.ControllerLogEvent{hit, repeat, external}
	e.applySnapshotDelta(t.Context(), &next, repeat.Timestamp)
	state = e.Snapshot()
	var notices, threats int
	for _, event := range state.Events {
		switch event.Type {
		case "scanner_ips_blocked":
			notices++
			if event.Count != 2 || event.Severity != "info" {
				t.Errorf("scanner group = %+v", event)
			}
		case "ids_threat":
			threats++
			if event.Severity != "high" {
				t.Errorf("external alert = %+v", event)
			}
		}
	}
	if notices != 1 || threats != 1 || !slices.ContainsFunc(state.Report.PostureNotes, func(n risk.PostureNote) bool {
		return n.Title == "Gateway IDS/IPS detected 1 intrusion attempt(s) in the last 24h"
	}) {
		t.Fatalf("notices=%d threats=%d posture=%+v", notices, threats, state.Report.PostureNotes)
	}

	// A rolling log window can change the scanner source while retaining one detection.
	sources := []string{"203.0.113.10", "203.0.113.11"}
	for i, source := range sources {
		poll := snap
		poll.ScannerIPs = sources
		event := hit
		event.ID, event.SrcIP, event.Timestamp = source, source, now.Add(time.Duration(i+2)*time.Second)
		poll.RecentLogs = []unifi.ControllerLogEvent{event}
		e.applySnapshotDelta(t.Context(), &poll, event.Timestamp)
		if !slices.ContainsFunc(e.Snapshot().Report.PostureNotes, func(n risk.PostureNote) bool {
			return n.Title == "UniFi IDS flagged recent UniBlue scanner probes" && strings.Contains(n.Detail, "from "+source+", outside")
		}) {
			t.Fatalf("allow list note did not follow logged scanner source %s", source)
		}
	}
}

// TestEngineBaselinePreservationFirstForwardDetectionAndConcurrency verifies
// that startup recompute before baseline does not wipe persisted host findings,
// adding the first port forward on an empty site fires policy_changed,
// concurrent recomputeAndPublish calls stay serialized without corrupting
// state.json, and policy signatures are order-independent and complete.
func TestEngineBaselinePreservationFirstForwardDetectionAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")

	// Seed persisted baseline containing an existing host finding.
	seedState := &risk.State{
		ScoringVersion: risk.CurrentScoringVersion,
		UpdatedAt:      time.Now().UTC(),
		Findings: map[string]checks.Severity{
			"UB-0022|02:aa:bb:00:00:01|6379": checks.SeverityHigh,
		},
		TrustedClients: map[string]string{"02:aa:bb:00:00:01": "redis-box"},
	}
	if err := risk.SaveState(statePath, seedState); err != nil {
		t.Fatalf("SaveState seed: %v", err)
	}

	var webhookHits atomic.Int32
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	cfg := config.Default()
	cfg.UniFi.URL = "https://192.0.2.1"
	cfg.UniFi.APIKey = "test"
	cfg.State.Path = statePath
	cfg.Notify.WebhookURL = whSrv.URL
	cfg.Notify.Format = "json"

	eng, err := NewEngine(cfg, nil, []int{6379}, Options{SkipCVE: true})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	snap := &unifi.Snapshot{
		Site: "default",
		Networks: []unifi.Network{
			{ID: "n1", Name: "Main", VLAN: "1", Subnet: "192.0.2.1/24", Purpose: "corporate", ZoneName: "Internal"},
		},
		Clients: []unifi.Client{
			{MAC: "02:aa:bb:00:00:01", IP: "192.0.2.10", Name: "redis-box", NetworkName: "Main"},
		},
	}
	eng.mu.Lock()
	eng.snap = snap
	eng.updateForwardBaseline(snap)
	eng.updatePolicyBaseline(snap)
	eng.mu.Unlock()

	// Pre-baseline recompute must not wipe uniblue-state.json or send alerts.
	eng.recomputeAndPublish(context.Background(), false, nil)
	loaded, err := risk.LoadState(statePath)
	if err != nil || loaded.Findings["UB-0022|02:aa:bb:00:00:01|6379"] != checks.SeverityHigh {
		t.Fatalf("pre-baseline recompute wiped persisted host finding: loaded=%+v err=%v", loaded, err)
	}
	if webhookHits.Load() != 0 {
		t.Fatalf("expected 0 webhooks before baseline completes, got %d", webhookHits.Load())
	}

	// Adding the very first port forward (from empty) must emit policy_changed.
	snapWithFwd := *snap
	snapWithFwd.PortForwards = []unifi.PortForward{
		{ID: "pf1", Name: "RDP", Enabled: true, Proto: "tcp", DstPort: "3389", FwdIP: "192.0.2.10", FwdPort: "3389", Src: "any"},
	}
	eng.applySnapshotDelta(context.Background(), &snapWithFwd, time.Now().UTC())
	foundPolicyEvent := false
	for _, ev := range eng.Snapshot().Events {
		if ev.Type == "policy_changed" {
			foundPolicyEvent = true
			break
		}
	}
	if !foundPolicyEvent {
		t.Fatalf("expected policy_changed event when first port forward is added, got %+v", eng.Snapshot().Events)
	}

	// Concurrent recomputes after baseline must not corrupt state.json or race.
	eng.mu.Lock()
	eng.baselineComplete = true
	eng.profilesByMAC["02:aa:bb:00:00:01"] = probe.HostProfile{Client: snap.Clients[0], ScannedAt: time.Now().UTC()}
	eng.mu.Unlock()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			eng.recomputeAndPublish(context.Background(), false, nil)
		}()
	}
	wg.Wait()
	if _, err := risk.LoadState(statePath); err != nil {
		t.Fatalf("state.json corrupted after concurrent recomputes: %v", err)
	}

	// Both operator and built-in rules contribute to drift independently of response order.
	pA := unifi.FirewallPolicy{ID: "a", Name: "A", Enabled: true, Origin: "USER_DEFINED", Source: unifi.PolicyEndpoint{MACs: []string{"02:00:00:00:00:01"}}}
	pB := unifi.FirewallPolicy{ID: "b", Name: "B", Enabled: true, Origin: "USER_DEFINED", Destination: unifi.PolicyEndpoint{NegatePort: true}}
	pSys := unifi.FirewallPolicy{ID: "s", Name: "Sys", Enabled: true, Origin: "SYSTEM_DEFINED"}
	sig1 := firewallPolicySignature([]unifi.FirewallPolicy{pA, pB, pSys})
	sig2 := firewallPolicySignature([]unifi.FirewallPolicy{pSys, pB, pA})
	if sig1 != sig2 {
		t.Fatalf("expected order-independent policy signature, got %q vs %q", sig1, sig2)
	}
	pA2 := pA
	pA2.Source.MACs = []string{"02:00:00:00:00:02"}
	if firewallPolicySignature([]unifi.FirewallPolicy{pA2, pB, pSys}) == sig1 {
		t.Fatal("expected MAC filter edit to change firewallPolicySignature")
	}
}

// TestJoinWithControllerHistory compares a joining client with the controller's history
// when the tracker holds no current baseline for it, as after local retention expires.
func TestJoinWithControllerHistory(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://controller.example", "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cl := unifi.Client{MAC: "00:00:5e:00:53:01"}
	history := unifi.HistoricalClient{MAC: cl.MAC, IsWired: true, LastSeen: now.Add(-92 * 24 * time.Hour).Unix()}
	e.applySnapshotDelta(t.Context(), &unifi.Snapshot{Clients: []unifi.Client{cl}, KnownClients: []unifi.HistoricalClient{history}}, now)
	for _, kind := range []string{"client_medium_swap", "client_dormant_wakeup"} {
		if !slices.ContainsFunc(e.Snapshot().Events, func(ev LiveEvent) bool { return ev.Type == kind }) {
			t.Errorf("missing %s", kind)
		}
	}
}

// TestAnomalyTrackerTransientFeedHistoryRefreshAndPortBaseline verifies that
// transient settings/VPN unavailability does not emit false config_drift or VPN
// disconnect alerts, knownHistory refreshes to avoid 30-day false wakeups and
// repeated medium swaps, port baselines silence legit multi-MAC ports while
// still catching inline mini-switches inserted across a link-down, VPN counter
// fallback works on controllers without v2 VPN connections, and owned radio
// BSSID matching requires exact MAC/BSSID matches.
func TestAnomalyTrackerTransientFeedHistoryRefreshAndPortBaseline(t *testing.T) {
	now := time.Now().UTC()
	at := newAnomalyTracker()

	snapOK := &unifi.Snapshot{
		SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabled: false, SSHEnabled: false},
		WLANs:            []unifi.WLANConfig{{ID: "w1", Name: "Home", Enabled: true, Security: "wpapsk"}},
		Health: &unifi.SystemHealth{
			VPNConnections: []unifi.VPNConnection{{ID: "v1", User: "alice"}},
		},
		Clients: []unifi.Client{{MAC: "02:aa:00:00:00:01", Name: "desktop", IsWired: true, LastSeen: now.Unix()}},
		Visibility: &unifi.SiteVisibility{
			SettingsAvailable: true,
			WLANsAvailable:    true,
			VPNAvailable:      true,
		},
	}
	ports := map[string]portLiveState{
		"sw|2": {DeviceName: "SW", Zone: "internal", SwitchPort: &unifi.SwitchPort{PortIdx: 2, Up: true, MACTableCount: 3, PoEPowerWatts: 6.0}},
		"sw|3": {DeviceName: "SW", Zone: "internal", SwitchPort: &unifi.SwitchPort{PortIdx: 3, Up: true, MACTableCount: 1}},
	}
	at.Seed(snapOK, ports, now)

	// Transient fetch failure (SettingsAvailable=false, VPNAvailable=false) must emit 0 drift/VPN events.
	snapFail := &unifi.Snapshot{
		Health:     &unifi.SystemHealth{},
		Visibility: &unifi.SiteVisibility{SettingsAvailable: false, WLANsAvailable: false, VPNAvailable: false},
	}
	if evs := at.EvaluateSiteTelemetry(snapFail, nil); len(evs) != 0 {
		t.Fatalf("expected 0 events on transient unavailable telemetry, got %+v", evs)
	}

	// Refreshing live clients updates knownHistory so reconnects 31 days later do not false-alert.
	later := now.Add(31 * 24 * time.Hour)
	snapLater := &unifi.Snapshot{
		Clients: []unifi.Client{{MAC: "02:aa:00:00:00:01", Name: "desktop", IsWired: true, LastSeen: later.Unix()}},
	}
	at.EvaluateSiteTelemetry(snapLater, nil)
	if evs := at.EvaluateClientJoinAnomalies(snapLater.Clients[0], later.Add(time.Minute), nil); len(evs) != 0 {
		t.Fatalf("expected 0 dormant wakeup events after history refresh, got %+v", evs)
	}

	// Link-up repopulating a known 3-MAC mini-switch port must NOT raise port_mac_surge,
	// whereas a mini-switch inserted across a link-down on a single-MAC port MUST alert.
	downPorts := map[string]portLiveState{
		"sw|2": {DeviceName: "SW", Zone: "internal", SwitchPort: &unifi.SwitchPort{PortIdx: 2}},
		"sw|3": {DeviceName: "SW", Zone: "internal", SwitchPort: &unifi.SwitchPort{PortIdx: 3}},
	}
	upPorts := map[string]portLiveState{
		"sw|2": {DeviceName: "SW", Zone: "internal", SwitchPort: &unifi.SwitchPort{PortIdx: 2, Up: true, MACTableCount: 3, PoEPowerWatts: 6.0}},
		"sw|3": {DeviceName: "SW", Zone: "internal", SwitchPort: &unifi.SwitchPort{PortIdx: 3, Up: true, MACTableCount: 2}},
	}
	var port2Surge, port3Surge bool
	for _, ev := range at.EvaluatePortAnomalies(downPorts, upPorts) {
		if ev.Type == "port_mac_surge" && ev.Host == "SW Port 2" {
			port2Surge = true
		}
		if ev.Type == "port_mac_surge" && ev.Host == "SW Port 3" && ev.Severity == "high" {
			port3Surge = true
		}
	}
	if port2Surge {
		t.Fatal("unexpected port_mac_surge on link-up of known 3-MAC port")
	}
	if !port3Surge {
		t.Fatal("expected high port_mac_surge when inline mini-switch inserted across link-down on single-MAC port")
	}

	// Controller without v2 VPN endpoint (VPNAvailable=false) must still fire
	// stat/health ActiveVPNUsers fallback transitions (0 -> 1 -> 0).
	atLegacyVPN := newAnomalyTracker()
	atLegacyVPN.Seed(&unifi.Snapshot{
		Health:     &unifi.SystemHealth{ActiveVPNUsers: 0},
		Visibility: &unifi.SiteVisibility{VPNAvailable: false, HealthAvailable: true},
	}, nil, now)
	evsUp := atLegacyVPN.EvaluateSiteTelemetry(&unifi.Snapshot{
		Health:     &unifi.SystemHealth{ActiveVPNUsers: 1},
		Visibility: &unifi.SiteVisibility{VPNAvailable: false, HealthAvailable: true},
	}, nil)
	evsDown := atLegacyVPN.EvaluateSiteTelemetry(&unifi.Snapshot{
		Health:     &unifi.SystemHealth{ActiveVPNUsers: 0},
		Visibility: &unifi.SiteVisibility{VPNAvailable: false, HealthAvailable: true},
	}, nil)
	if len(evsUp) != 1 || evsUp[0].Type != "vpn_session_changed" || len(evsDown) != 1 || evsDown[0].Type != "vpn_session_changed" {
		t.Fatalf("expected 2 vpn_session_changed fallback events, got up=%+v down=%+v", evsUp, evsDown)
	}

	// Owned radio BSSID check must require exact AP MAC/BSSID match and reject clones.
	owned := map[string]struct{}{
		"24:5a:4c:11:22:33": {},
		"24:5a:4c:11:22:34": {}, // explicit VAP BSSID
	}
	if !isOwnedRadioBSSID(unifi.RogueAP{BSSID: "24:5a:4c:11:22:33", OUI: "Ubiquiti Inc."}, owned) {
		t.Fatal("expected exact owned AP MAC to be recognized")
	}
	if !isOwnedRadioBSSID(unifi.RogueAP{BSSID: "24:5a:4c:11:22:34", OUI: "Ubiquiti Inc."}, owned) {
		t.Fatal("expected exact owned VAP BSSID to be recognized")
	}
	for _, clone := range []unifi.RogueAP{
		{BSSID: "26:5a:4c:11:22:33", OUI: "Ubiquiti Inc."}, // LAA bit flip
		{BSSID: "25:5a:4c:11:22:33", OUI: "Ubiquiti Inc."}, // low nibble flip
		{BSSID: "24:5a:4c:11:22:99", OUI: "Ubiquiti Inc."}, // last-octet near clone
		{BSSID: "24:5a:4c:11:22:33", OUI: "Ubiquiti Inc.", IsRogue: true},
	} {
		if isOwnedRadioBSSID(clone, owned) {
			t.Fatalf("clone/rogue BSSID %+v must not be treated as owned radio", clone)
		}
	}
}

// TestWebhookFailureDoesNotSpamFindingNewOrBlockRecompute verifies that a
// failing or slow webhook endpoint does not block recomputeAndPublish, persists
// state.json, and emits finding_new exactly once across repeated recomputes.
func TestWebhookFailureDoesNotSpamFindingNewOrBlockRecompute(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")

	var hits atomic.Int32
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(150 * time.Millisecond)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer whSrv.Close()

	cfg := config.Default()
	cfg.UniFi.URL = "https://192.0.2.1"
	cfg.UniFi.APIKey = "test"
	cfg.State.Path = statePath
	cfg.Notify.WebhookURL = whSrv.URL
	cfg.Notify.Format = "json"

	eng, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.webhookRetryBase = 5 * time.Second

	cl := unifi.Client{MAC: "02:aa:bb:00:00:05", IP: "192.0.2.50", Name: "nas", NetworkName: "Main"}
	snap := &unifi.Snapshot{
		Site:     "default",
		Networks: []unifi.Network{{ID: "n1", Name: "Main", Subnet: "192.0.2.1/24", Purpose: "corporate", ZoneName: "Internal"}},
		Clients:  []unifi.Client{cl},
	}
	eng.mu.Lock()
	eng.snap = snap
	eng.baselineComplete = true
	eng.prevRiskState = &risk.State{ScoringVersion: risk.CurrentScoringVersion, UpdatedAt: time.Now().UTC(), Findings: map[string]checks.Severity{}}
	eng.profilesByMAC[clientKey(cl)] = probe.HostProfile{Client: cl, ScannedAt: time.Now().UTC()}
	eng.findingsByMAC[clientKey(cl)] = []checks.Finding{
		{CheckID: "UB-0001", Title: "Telnet open", EffectiveSeverity: checks.SeverityHigh, Client: cl, Port: 23},
	}
	eng.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	start := time.Now()
	for range 4 {
		eng.recomputeAndPublish(ctx, false, nil)
	}
	elapsed := time.Since(start)
	if elapsed > 500*time.Millisecond {
		t.Fatalf("recomputeAndPublish appears to have blocked on slow webhook (%v)", elapsed)
	}

	findingNewCount := 0
	for _, ev := range eng.Snapshot().Events {
		if ev.Type == "finding_new" {
			findingNewCount++
		}
	}
	if findingNewCount != 1 {
		t.Fatalf("expected finding_new to fire exactly once across 4 recomputes, got %d", findingNewCount)
	}
	loaded, err := risk.LoadState(statePath)
	if err != nil || len(loaded.Findings) == 0 {
		t.Fatalf("expected state.json baseline to persist despite webhook failure: loaded=%+v err=%v", loaded, err)
	}
}

// TestDot1XSettingsOutage keeps fallback findings visible through a failed poll
// and restores authentication lock credit when the settings feed recovers.
func TestDot1XSettingsOutage(t *testing.T) {
	const sw = "00:00:5e:00:53:01"
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://192.0.2.1", "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	cfg.Network.TrustedVLANs = []string{"Office"}
	cfg.Network.PhysicalPorts = []config.PhysicalPortRule{
		{Device: sw, Port: 1, Zone: "external"},
		{Device: sw, Port: 2, Zone: "external_uplink"},
	}
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	for i, available := range []bool{true, false, true} {
		snap := &unifi.Snapshot{
			Networks:   []unifi.Network{{ID: "office", Name: "Office"}},
			Visibility: &unifi.SiteVisibility{SettingsAvailable: available, PortProfilesAvailable: true},
			Devices: []unifi.Device{{Type: "usw", MAC: sw, Name: "Switch", Ports: []unifi.SwitchPort{
				{PortIdx: 1, Up: true, Enabled: true, Forward: "native", Dot1XCtrl: "auto"},
				{PortIdx: 2, Up: true, Enabled: true, Forward: "native", Dot1XCtrl: "auto"},
				{PortIdx: 3, Up: true, Enabled: true, Forward: "native", Dot1XCtrl: "mac_based"},
				{PortIdx: 4, Up: true, Enabled: true, Forward: "native", Dot1XCtrl: "auto", PortSecurityEnabled: true},
				{PortIdx: 5, Up: true, Enabled: true, Forward: "native", Dot1XCtrl: "auto", TrustedPortMAC: "00:00:5e:00:53:02"},
			}}},
		}
		if available {
			snap.SecuritySettings = &unifi.SiteSecuritySettings{Dot1XEnabled: new(true), Dot1XFallbackNetworkID: "office"}
		}
		if i == 0 {
			e.snap, e.lastPorts = snap, snapshotPortStates(snap, cfg.Network)
			e.recomputeAndPublish(t.Context(), true, nil)
		} else {
			e.applySnapshotDelta(t.Context(), snap, time.Now())
		}
		state := e.Snapshot()
		if !slices.ContainsFunc(state.Report.Findings, func(f checks.Finding) bool {
			return f.CheckID == "UB-UNIFI-SWITCH-DOT1X-FALLBACK"
		}) {
			t.Fatalf("poll %d lost the site fallback finding", i)
		}
		for port, id := range []string{"UB-UNIFI-PORT-EXT-UNRESTRICTED", "UB-UNIFI-PORT-EXT-UPLINK"} {
			ent := state.View.Entities[portEntityID(sw, port+1)]
			if ent == nil || !slices.ContainsFunc(ent.Reasons, func(r Reason) bool {
				return r.Ref == id && strings.Contains(r.Observed, `fallback VLAN "Office"`)
			}) {
				t.Fatalf("poll %d missing observed fallback for %s", i, id)
			}
		}
		for _, p := range state.Report.SwitchPorts[0].Ports {
			independentLock := p.PortIdx == 4 || p.PortIdx == 5
			if p.PortSecurity != (independentLock || p.PortIdx == 3 && available) || p.PortSecurityUnknown != (!independentLock && !available) {
				t.Fatalf("poll %d: unexpected lock credit on port %d: locked=%t unknown=%t", i, p.PortIdx, p.PortSecurity, p.PortSecurityUnknown)
			}
		}
		for _, ev := range state.Events {
			if ev.Type == "finding_new" || ev.Type == "port_config_changed" {
				t.Fatalf("poll %d generated a spurious alert: %+v", i, ev)
			}
		}
	}
}

// TestPreserveUnavailableTelemetryAndFullScanGhostEviction verifies that
// transient settings/WLAN/port-profile fetch errors preserve last-known values
// (preventing false port_config_changed or dropped posture findings) and that
// full-scan adoption evicts clients that departed while in leave-grace.
func TestPreserveUnavailableTelemetryAndFullScanGhostEviction(t *testing.T) {
	prevSnap := &unifi.Snapshot{
		CollectedAt:      time.Now(),
		Site:             "default",
		SecuritySettings: &unifi.SiteSecuritySettings{SSHEnabled: true, SSHPasswordAuth: true, UPnPEnabled: true, Dot1XEnabled: new(true), DeviceIsolationNetworkIDs: []string{"iot"}},
		WLANs:            []unifi.WLANConfig{{ID: "w1", Name: "Home", Enabled: true, Security: "wpapsk"}},
		Devices: []unifi.Device{
			{
				MAC: "aa:00:00:00:00:02", Name: "Switch", Type: "usw", SupportsGlobalACLs: new(true),
				Ports: []unifi.SwitchPort{
					{PortIdx: 1, Enabled: true, Up: true, NativeNetworkName: "IoT", TaggedVLANMgmt: "block_all", PortConfID: "prof-iot", ProfileManaged: true, ProfileAuto: true, PortSecurityEnabled: true},
				},
			},
		},
		Visibility: &unifi.SiteVisibility{SettingsAvailable: true, WLANsAvailable: true, PortProfilesAvailable: true},
	}

	// Simulate transient failure of settings, WLANs, and rest/portconf where
	// profile-derived port fields fall back while direct per-port fields stay unchanged.
	failSnap := &unifi.Snapshot{
		SwitchACLCoverage: &unifi.SwitchACLCoverage{Status: "complete"},
		Site:              "default",
		Devices: []unifi.Device{
			{
				MAC: "aa:00:00:00:00:02", Name: "Switch", Type: "usw", SupportsGlobalACLs: new(true),
				Ports: []unifi.SwitchPort{
					{PortIdx: 1, Enabled: true, Up: true, NativeNetworkName: "", TaggedVLANMgmt: "auto", PortConfID: "prof-iot", ProfileManaged: true, ProfileAuto: true, PortSecurityEnabled: true},
				},
			},
		},
		Visibility: &unifi.SiteVisibility{SettingsAvailable: false, WLANsAvailable: false, PortProfilesAvailable: false},
	}

	preserveUnavailableTelemetry(prevSnap, failSnap)
	if failSnap.SecuritySettings == nil || !failSnap.SecuritySettings.UPnPEnabled || !failSnap.SecuritySettings.PortAuthenticationEnabled() {
		t.Fatalf("expected last-known SecuritySettings preserved, got %+v", failSnap.SecuritySettings)
	}
	if len(failSnap.SwitchACLs) != 1 || !unifi.IsGlobalSwitchACL(failSnap.SwitchACLs[0]) ||
		!slices.Equal(failSnap.SwitchACLs[0].DeviceMACs, []string{failSnap.Devices[0].MAC}) {
		t.Fatalf("carried settings lost switch scope: %+v", failSnap.SwitchACLs)
	}
	if len(failSnap.WLANs) != 1 || failSnap.WLANs[0].Name != "Home" {
		t.Fatalf("expected last-known WLANs preserved, got %+v", failSnap.WLANs)
	}
	p := failSnap.Devices[0].Ports[0]
	if p.NativeNetworkName != "IoT" || p.TaggedVLANMgmt != "block_all" || !p.PortSecurityEnabled {
		t.Fatalf("expected last-known switch port profile config preserved, got %+v", p)
	}

	// Verify applySnapshotDelta emits 0 port_config_changed on transient portconf failure.
	cfg := config.Default()
	cfg.UniFi.URL = "https://192.0.2.1"
	cfg.UniFi.APIKey = "test"
	eng, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.mu.Lock()
	eng.snap = prevSnap
	eng.lastPorts = snapshotPortStates(prevSnap, cfg.Network)
	eng.anomalies.Seed(prevSnap, eng.lastPorts, time.Now().UTC())
	eng.mu.Unlock()
	eng.applySnapshotDelta(context.Background(), failSnap, time.Now().UTC())
	for _, ev := range eng.Snapshot().Events {
		if ev.Type == "port_config_changed" || ev.Type == "config_drift" {
			t.Fatalf("unexpected false drift event on transient portconf/settings failure: %+v", ev)
		}
	}

	// Direct live per-port changes during a portconf outage (e.g., disabling MAC
	// lock or changing Enabled / explicit non-empty NativeNetworkName) MUST NOT
	// be masked and MUST emit port_config_changed.
	directChangeSnap := &unifi.Snapshot{
		Site: "default",
		Devices: []unifi.Device{
			{
				MAC: "aa:00:00:00:00:02", Name: "Switch", Type: "usw",
				Ports: []unifi.SwitchPort{
					{PortIdx: 1, Enabled: false, Up: true, NativeNetworkName: "Management", TaggedVLANMgmt: "auto", PortSecurityEnabled: false},
				},
			},
		},
		Visibility: &unifi.SiteVisibility{SettingsAvailable: false, WLANsAvailable: false, PortProfilesAvailable: false},
	}
	eng.applySnapshotDelta(context.Background(), directChangeSnap, time.Now().UTC().Add(5*time.Second))
	foundPortChanged := false
	for _, ev := range eng.Snapshot().Events {
		if ev.Type == "port_config_changed" {
			foundPortChanged = true
		}
	}
	if !foundPortChanged {
		t.Fatalf("expected port_config_changed for direct per-port change during portconf outage, got %+v", eng.Snapshot().Events)
	}
	changedPort := eng.snap.Devices[0].Ports[0]
	if changedPort.Enabled || changedPort.PortSecurityEnabled || changedPort.NativeNetworkName != "Management" || changedPort.TaggedVLANMgmt != "auto" {
		t.Fatalf("expected direct manual per-port edits preserved live, got %+v", changedPort)
	}

	// Verify runFullScan adoption keeps briefly dozing Wi-Fi clients (<60s)
	// intact while evicting Wi-Fi clients whose leave-grace has elapsed.
	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "tok"})
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/sta", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/device", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/rest/networkconf", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[{"_id":"n1","name":"Main","purpose":"corporate","ip_subnet":"192.0.2.1/24"}]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/rest/portforward", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/rest/setting", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	cfg2 := config.Default()
	cfg2.UniFi.URL = srv.URL
	cfg2.UniFi.Username = "uniblue"
	cfg2.UniFi.Password = "secret"
	cfg2.UniFi.InsecureSkipVerify = true
	cfg2.State.Path = filepath.Join(t.TempDir(), "state.json")
	eng2, err := NewEngine(cfg2, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	dozingPhone := unifi.Client{MAC: "02:cc:dd:ee:ff:01", IP: "192.0.2.77", Name: "dozing-phone", NetworkName: "Main", IsWired: false}
	gonePhone := unifi.Client{MAC: "02:cc:dd:ee:ff:02", IP: "192.0.2.78", Name: "departed-phone", NetworkName: "Main", IsWired: false}
	nowUTC := time.Now().UTC()
	eng2.mu.Lock()
	eng2.snap = &unifi.Snapshot{
		Site:             "default",
		SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabled: true},
		Visibility:       &unifi.SiteVisibility{SettingsAvailable: true},
	}
	eng2.missingClients[clientKey(dozingPhone)] = missingClient{client: dozingPhone, since: nowUTC.Add(-20 * time.Second)}
	eng2.profilesByMAC[clientKey(dozingPhone)] = probe.HostProfile{Client: dozingPhone, ScannedAt: nowUTC}
	eng2.findingsByMAC[clientKey(dozingPhone)] = []checks.Finding{
		{CheckID: "UB-0002", Title: "Dozing host finding", EffectiveSeverity: checks.SeverityMedium, Client: dozingPhone, Port: 80},
	}
	eng2.missingClients[clientKey(gonePhone)] = missingClient{client: gonePhone, since: nowUTC.Add(-defaultLeaveGrace - 5*time.Second)}
	eng2.profilesByMAC[clientKey(gonePhone)] = probe.HostProfile{Client: gonePhone, ScannedAt: nowUTC}
	eng2.findingsByMAC[clientKey(gonePhone)] = []checks.Finding{
		{CheckID: "UB-0001", Title: "Ghost finding", EffectiveSeverity: checks.SeverityHigh, Client: gonePhone, Port: 23},
	}
	eng2.mu.Unlock()

	if err := eng2.runFullScan(context.Background(), "reconcile"); err != nil {
		t.Fatalf("runFullScan: %v", err)
	}
	snapOut := eng2.Snapshot()
	for _, f := range snapOut.Report.Findings {
		if f.CheckID == "UB-0001" {
			t.Fatalf("expired leave-grace ghost finding lingered after full-scan snapshot adoption: %+v", f)
		}
	}
	eng2.mu.RLock()
	_, dozingStillTracked := eng2.missingClients[clientKey(dozingPhone)]
	_, dozingHasProfile := eng2.profilesByMAC[clientKey(dozingPhone)]
	_, dozingHasFindings := eng2.findingsByMAC[clientKey(dozingPhone)]
	eng2.mu.RUnlock()
	if !dozingStillTracked || !dozingHasProfile || !dozingHasFindings {
		t.Fatalf("20s dozing Wi-Fi client should survive full-scan adoption: tracked=%v profile=%v findings=%v",
			dozingStillTracked, dozingHasProfile, dozingHasFindings)
	}
	foundUPnP := false
	for _, f := range snapOut.Report.Findings {
		if f.CheckID == "UB-UNIFI-UPNP-ENABLED" {
			foundUPnP = true
		}
	}
	if !foundUPnP {
		t.Fatalf("expected preserved UPnP finding during full-scan settings 500, got %+v", snapOut.Report.Findings)
	}
	var sawGoneLeft, sawDozingLeft bool
	for _, ev := range snapOut.Events {
		if ev.Type == "client_left" && ev.Host == "departed-phone" {
			sawGoneLeft = true
		}
		if ev.Type == "client_left" && ev.Host == "dozing-phone" {
			sawDozingLeft = true
		}
	}
	if !sawGoneLeft {
		t.Fatalf("expected client_left event for expired leave-grace client, got %+v", snapOut.Events)
	}
	if sawDozingLeft {
		t.Fatalf("did not expect premature client_left for 20s dozing Wi-Fi client, got %+v", snapOut.Events)
	}
}

// TestClientSkipReasonAndIPv6ClassLookup verifies canonical exclude_ips matching,
// public/out-of-subnet skip reasons matching the probe IP guard, and IPv6-only
// client classification lookup by MAC fallback.
func TestClientSkipReasonAndIPv6ClassLookup(t *testing.T) {
	siteSubnets := snapshotSubnets(&unifi.Snapshot{Networks: []unifi.Network{{IPv6Subnet: "fd00::/64", IPv6Subnets: []string{"2001:db8:1::7/64"}}}})
	excluded := map[string]struct{}{
		"2001:0db8:0000:0000::0050": {},
		"::ffff:192.168.1.10":       {},
	}

	if r := clientSkipReason(unifi.Client{IPv6: []string{"2001:db8::50"}}, excluded, siteSubnets, false); !strings.Contains(r, "Excluded") {
		t.Fatalf("expected non-canonical IPv6 exclude_ips match, got %q", r)
	}
	if r := clientSkipReason(unifi.Client{IP: "192.168.1.10"}, excluded, siteSubnets, false); !strings.Contains(r, "Excluded") {
		t.Fatalf("expected IPv4-mapped exclude_ips match, got %q", r)
	}
	if r := clientSkipReason(unifi.Client{IP: "203.0.113.10"}, nil, siteSubnets, false); r == "" {
		t.Fatal("expected public IPv4 outside site subnets to be skipped")
	}
	if r := clientSkipReason(unifi.Client{IPv6: []string{"2001:db8:99::50"}}, nil, siteSubnets, false); r == "" {
		t.Fatal("expected GUA IPv6 outside site subnets to be skipped")
	}
	if r := clientSkipReason(unifi.Client{IPv6: []string{"2001:db8:1::50"}}, nil, siteSubnets, false); r != "" {
		t.Fatalf("expected GUA IPv6 inside site ipv6_subnet to be probeable, got skip=%q", r)
	}
	if r := clientSkipReason(unifi.Client{IPv6: []string{"2001:db8:99::50", "fd12:3456::25"}}, nil, siteSubnets, false); r != "" {
		t.Fatalf("expected IPv6-only host with out-of-subnet GUA and allowed ULA to be probeable, got skip=%q", r)
	}
	if r := clientSkipReason(unifi.Client{IP: "192.168.1.25"}, nil, siteSubnets, false); r != "" {
		t.Fatalf("expected RFC1918 host to be probeable, got skip=%q", r)
	}

	// IPv6-only client keyed by MAC in classify.ClassifyAll must resolve its class.
	v6BMC := unifi.Client{MAC: "02:bb:cc:00:00:01", IPv6: []string{"fd00:10::5"}}
	classes := classify.Results{
		"02:bb:cc:00:00:01": {Category: classify.CategoryBMC, Role: "Server BMC"},
	}
	if got := classes.ForClient(v6BMC); got.Category != classify.CategoryBMC {
		t.Fatalf("expected IPv6-only BMC classification via MAC fallback, got %+v", got)
	}
}

// TestSharedAddressClassification counts a probed management controller only when
// its profile identifies one host. The other host keeps its inventory role.
func TestSharedAddressClassification(t *testing.T) {
	classifier, err := classify.Load(classifydata.BuiltinFS, nil)
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{cfg: &config.Config{}, classifier: classifier}
	const shared, unique = "192.0.2.8", "2001:db8::8"
	a := unifi.Client{ID: "duplicate", MAC: "00:00:5e:00:53:0a", IP: shared, IPv6: []string{unique}, Name: "Office laptop"}
	b := unifi.Client{ID: "duplicate", MAC: "00:00:5e:00:53:0b", IP: shared, Hostname: "prusa-mk4"}
	for _, tc := range []struct {
		name    string
		profile unifi.Client
		probeIP string
		count   int
	}{
		{"shared address", unifi.Client{IP: shared}, shared, 0},
		{"shared probe with a unique inventory alias", unifi.Client{IP: shared, IPv6: []string{unique}}, shared, 0},
		{"matching MAC", a, shared, 1},
		{"unique secondary", unifi.Client{IP: shared, IPv6: []string{unique}}, unique, 1},
		{"ambiguous ID", unifi.Client{ID: a.ID, IP: shared}, shared, 0},
		{"ambiguous ID with unique address", unifi.Client{ID: a.ID}, unique, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profiles := []probe.HostProfile{{Client: tc.profile, ProbeIP: tc.probeIP, HTTP: map[int]probe.HTTPBanner{443: {Title: "iDRAC"}}}}
			for _, order := range [][]unifi.Client{{a, b}, {b, a}} {
				e.recomputeMu.Lock()
				e.publishAssessment(t.Context(), &scanEvidence{snapshot: &unifi.Snapshot{Clients: order}, profiles: profiles})
				e.recomputeMu.Unlock()
				pm := e.Snapshot().View
				x, y := pm.Entities["host:"+a.MAC], pm.Entities["host:"+b.MAC]
				if pm.Census.BMCCount != tc.count || x.IsBMC != (tc.count == 1) || y.Role != "printer" || tc.count == 0 && x.Role != "personal" {
					t.Errorf("first %s: BMC count %d, roles %s/%s", order[0].DisplayName(), pm.Census.BMCCount, x.Role, y.Role)
				}
				for _, host := range []*Entity{x, y} {
					warned := slices.ContainsFunc(host.Reasons, func(r Reason) bool { return r.Kind == "placement" && strings.Contains(r.Evidence, "BMC") })
					if warned != host.IsBMC {
						t.Errorf("%s: BMC placement warning %t, BMC role %t", host.Label, warned, host.IsBMC)
					}
				}
			}
		})
	}
}

// TestHTTPAuthBruteForceLockout verifies per-address throttling of token
// attempts while authenticated browser sessions continue to work.
func TestHTTPAuthBruteForceLockout(t *testing.T) {
	eng := NewDemoEngineForTest(t)
	eng.opts.APIToken = "super-secret-token"
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	eng.authLimiter.nowFn = func() time.Time { return now }
	eng.sessions.nowFn = func() time.Time { return now }
	srv, err := eng.dashboardServer(t.Context(), net.IPv4zero)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler

	// Unauthenticated GET /api/v1/state without Authorization header never locks out.
	for i := 0; i < 8; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://192.168.1.10:8080/api/v1/state", nil)
		req.RemoteAddr = "10.0.0.50:40000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401 for unauthenticated page check, got %d", i+1, rec.Code)
		}
	}

	// Obtain a valid session cookie for 10.0.0.50 before bad login attempts occur.
	reqInit := httptest.NewRequest(http.MethodPost, "http://192.168.1.10:8080/api/v1/session", strings.NewReader(`{"token":"super-secret-token"}`))
	reqInit.RemoteAddr = "10.0.0.50:39999"
	recInit := httptest.NewRecorder()
	h.ServeHTTP(recInit, reqInit)
	if recInit.Code != http.StatusOK {
		t.Fatalf("initial login expected 200, got %d", recInit.Code)
	}
	var validCookie *http.Cookie
	for _, ck := range recInit.Result().Cookies() {
		if ck.Name == sessionCookieName {
			validCookie = ck
		}
	}
	if validCookie == nil {
		t.Fatal("expected session cookie from initial login")
	}

	// 4 bad POST /api/v1/session attempts return 401; the 5th triggers 429 lockout.
	for i := 1; i <= authMaxFailedAttempts; i++ {
		req := httptest.NewRequest(http.MethodPost, "http://192.168.1.10:8080/api/v1/session", strings.NewReader(`{"token":"wrong"}`))
		req.RemoteAddr = "10.0.0.50:40001"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		want := http.StatusUnauthorized
		if i == authMaxFailedAttempts {
			want = http.StatusTooManyRequests
		}
		if rec.Code != want {
			t.Fatalf("bad login %d: expected %d, got %d", i, want, rec.Code)
		}
		if want == http.StatusTooManyRequests && rec.Header().Get("Retry-After") == "" {
			t.Fatal("expected Retry-After header on 429 lockout response")
		}
	}

	// While locked out, further POST /api/v1/session attempts from the same IP
	// (including IPv4-mapped form) are rejected with 429 to throttle guessing.
	for _, remote := range []string{"10.0.0.50:55555", "[::ffff:10.0.0.50]:55556"} {
		req := httptest.NewRequest(http.MethodPost, "http://192.168.1.10:8080/api/v1/session", strings.NewReader(`{"token":"super-secret-token"}`))
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("remote %s login while locked out: expected 429, got %d", remote, rec.Code)
		}
	}

	// Correct and incorrect Bearer credentials receive the same lockout response.
	for _, path := range []string{"/api/v1/state", "/api/v1/session"} {
		for _, candidate := range []string{"super-secret-token", "wrong"} {
			req := httptest.NewRequest(http.MethodGet, "http://192.168.1.10:8080"+path, nil)
			req.RemoteAddr = "10.0.0.50:55557"
			req.Header.Set("Authorization", "Bearer "+candidate)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("locked Bearer on %s returned %d, want 429", path, rec.Code)
			}
		}
	}
	for _, path := range []string{"/api/v1/state", "/api/v1/session"} {
		req := httptest.NewRequest(http.MethodGet, "http://192.168.1.10:8080"+path, nil)
		req.RemoteAddr = "10.0.0.50:55558"
		req.AddCookie(validCookie)
		req.Header.Set("Authorization", "Bearer wrong")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || (path == "/api/v1/session" && !strings.Contains(rec.Body.String(), `"authenticated":true`)) {
			t.Fatalf("valid session during lockout on %s: got %d", path, rec.Code)
		}
	}

	// Another IP is unaffected and can authenticate normally.
	reqOther := httptest.NewRequest(http.MethodPost, "http://192.168.1.10:8080/api/v1/session", strings.NewReader(`{"token":"super-secret-token"}`))
	reqOther.RemoteAddr = "10.0.0.51:12345"
	recOther := httptest.NewRecorder()
	h.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusOK {
		t.Fatalf("different IP expected 200, got %d", recOther.Code)
	}

	// After lockout expires, valid login succeeds and resets state.
	now = now.Add(authLockoutDuration + time.Second)
	reqUnlock := httptest.NewRequest(http.MethodPost, "http://192.168.1.10:8080/api/v1/session", strings.NewReader(`{"token":"super-secret-token"}`))
	reqUnlock.RemoteAddr = "10.0.0.50:60000"
	recUnlock := httptest.NewRecorder()
	h.ServeHTTP(recUnlock, reqUnlock)
	if recUnlock.Code != http.StatusOK {
		t.Fatalf("after lockout expiry expected 200, got %d", recUnlock.Code)
	}

	// A valid Bearer token clears the address's earlier failures
	for i := 0; i < authMaxFailedAttempts-1; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://192.168.1.10:8080/api/v1/state", nil)
		req.RemoteAddr = "10.0.0.52:1000"
		req.Header.Set("Authorization", "Bearer bad-guess")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("bad bearer %d: expected 401, got %d", i+1, rec.Code)
		}
	}
	reqGood := httptest.NewRequest(http.MethodGet, "http://192.168.1.10:8080/api/v1/state", nil)
	reqGood.RemoteAddr = "10.0.0.52:1001"
	reqGood.Header.Set("Authorization", "Bearer super-secret-token")
	recGood := httptest.NewRecorder()
	h.ServeHTTP(recGood, reqGood)
	if recGood.Code != http.StatusOK {
		t.Fatalf("valid bearer before threshold expected 200, got %d", recGood.Code)
	}
	// The next bad token then starts a new window and gets 401 rather than 429
	reqFifthBad := httptest.NewRequest(http.MethodGet, "http://192.168.1.10:8080/api/v1/state", nil)
	reqFifthBad.RemoteAddr = "10.0.0.52:1002"
	reqFifthBad.Header.Set("Authorization", "Bearer bad-again")
	recFifthBad := httptest.NewRecorder()
	h.ServeHTTP(recFifthBad, reqFifthBad)
	if recFifthBad.Code != http.StatusUnauthorized {
		t.Fatalf("first bad bearer after valid bearer expected 401, got %d", recFifthBad.Code)
	}

	// Stale/invalid session cookies are cleared cleanly without triggering lockout
	// (so multiple browser tabs after token rotation never lock out the user).
	for i := 1; i <= authMaxFailedAttempts+2; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://192.168.1.10:8080/api/v1/state", nil)
		req.RemoteAddr = "10.0.0.53:1000"
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "stale-cookie"})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("stale cookie %d: expected 401, got %d", i, rec.Code)
		}
		cookies := rec.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != sessionCookieName || cookies[0].MaxAge >= 0 {
			t.Fatalf("stale cookie was not cleared: %v", cookies)
		}
	}

	// Lock one IPv6 host and sign in from its neighbor in the same subnet.
	for i := 1; i <= authMaxFailedAttempts+1; i++ {
		candidate := "wrong"
		remote := "[2001:db8:abcd:1::10]:40000"
		want := http.StatusUnauthorized
		if i == authMaxFailedAttempts {
			want = http.StatusTooManyRequests
		} else if i > authMaxFailedAttempts {
			remote = "[2001:db8:abcd:1::11]:40000"
			candidate = eng.opts.APIToken
			want = http.StatusOK
		}
		req := httptest.NewRequest(http.MethodPost, "http://192.168.1.10:8080/api/v1/session", strings.NewReader(fmt.Sprintf(`{"token":%q}`, candidate)))
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("IPv6 login %d from %s: got %d, want %d", i, remote, rec.Code, want)
		}
	}
}

// writeTestCVEShard seeds a local nginx feed so tests exercise matching without a sync.
func writeTestCVEShard(cacheDir string, recs []cve.Record, stats *cve.CacheStats) error {
	vendorsDir := filepath.Join(cacheDir, "vendors")
	if err := os.MkdirAll(vendorsDir, 0o755); err != nil {
		return err
	}
	f, err := os.Create(filepath.Join(vendorsDir, "f5.json.gz"))
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	if err := json.NewEncoder(gz).Encode(recs); err != nil {
		_ = gz.Close()
		_ = f.Close()
		return err
	}
	if err := gz.Close(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	rawStats, err := json.Marshal(stats)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(cacheDir, "stats.json"), rawStats, 0o644)
}

// TestBackgroundCVESyncAutoLoadsAndSkipsUnchanged verifies that cveSyncLoop
// populates an initially empty CVE cache, publishes exact CVE matches without
// restart, stays quiet when feeds are unchanged, and re-correlates when new
// CVEs arrive.
func TestBackgroundCVESyncAutoLoadsAndSkipsUnchanged(t *testing.T) {
	eng := NewDemoEngineForTest(t)
	eng.demoMode = false // Exercise live shard matching against the synthetic inventory.
	cacheDir := t.TempDir()
	eng.cfg.CVE.CacheDir = cacheDir
	eng.cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	eng.opts.CVERefreshInterval = 20 * time.Millisecond
	eng.mu.Lock()
	eng.cveCache = nil
	eng.cveIdent = nil
	amp := unifi.Client{MAC: "aa:bb:cc:dd:ee:01", Name: "LivingRoomAmp", IP: "10.0.30.50", NetworkName: "IoT"}
	eng.snap.Clients = append(eng.snap.Clients, amp)
	eng.profilesByMAC[clientKey(amp)] = probe.HostProfile{
		Client:    amp,
		OpenPorts: []int{80},
		HTTP: map[int]probe.HTTPBanner{
			80: {Server: "nginx/1.26.3"},
		},
		ScannedAt: time.Now().UTC(),
	}
	eng.mu.Unlock()

	t1 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 1, 11, 0, 0, 0, time.UTC)
	rec1 := cve.Record{
		ID:       "CVE-2026-99991",
		Severity: checks.SeverityHigh,
		CVSS:     7.5,
		Matches: []cve.CPEMatch{{
			Part: "a", Vendor: "f5", Product: "nginx",
			StartIncl: "1.26.0", EndExcl: "1.26.4",
		}},
	}
	rec2 := cve.Record{
		ID:       "CVE-2026-99992",
		Severity: checks.SeverityCritical,
		CVSS:     9.8,
		Matches: []cve.CPEMatch{{
			Part: "a", Vendor: "f5", Product: "nginx",
			StartIncl: "1.26.0", EndExcl: "1.26.4",
		}},
	}
	stats1 := &cve.CacheStats{
		SyncedAt: t1, TotalCVEs: 1, IndexedCPECVEs: 1, VendorCount: 1,
		KEVSHA: "kev-v1", YearSHAs: map[string]string{"2026": "sha-v1"},
	}
	stats2 := &cve.CacheStats{
		SyncedAt: t2, TotalCVEs: 2, IndexedCPECVEs: 2, VendorCount: 1,
		KEVSHA: "kev-v1", YearSHAs: map[string]string{"2026": "sha-v2"},
	}

	var calls atomic.Int32
	step2Done := make(chan struct{})
	step3Done := make(chan struct{})
	eng.cveSyncFn = func(_ context.Context, _ *cve.Cache) (*cve.CacheStats, error) {
		switch calls.Add(1) {
		case 1:
			if err := writeTestCVEShard(cacheDir, []cve.Record{rec1}, stats1); err != nil {
				return nil, err
			}
			return stats1, nil
		case 2:
			close(step2Done)
			return stats1, nil
		case 3:
			if err := writeTestCVEShard(cacheDir, []cve.Record{rec1, rec2}, stats2); err != nil {
				return nil, err
			}
			close(step3Done)
			return stats2, nil
		default:
			return stats2, nil
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		eng.cveSyncLoop(ctx)
	}()

	// Wait until step 2 (unchanged tick) completes.
	select {
	case <-step2Done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for second CVE sync check")
	}
	// Give the loop a moment to process step 2 without emitting a second event.
	time.Sleep(15 * time.Millisecond)

	// Wait until step 3 (updated feed) triggers and publishes.
	select {
	case <-step3Done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for third CVE sync check")
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap := eng.Snapshot()
		if snap.CVELoaded {
			for _, ex := range snap.ExactCVEs {
				if ex.Product.HostName == "LivingRoomAmp" && ex.TotalCVEs == 2 {
					cancel()
					<-done
					syncedEvents := 0
					for _, ev := range snap.Events {
						if ev.Type == "cve_synced" {
							syncedEvents++
						}
					}
					if syncedEvents != 2 {
						t.Fatalf("expected exactly 2 cve_synced events (initial load + changed feed, skipping unchanged tick), got %d", syncedEvents)
					}
					return
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	t.Fatalf("expected nginx ExactCVEs with TotalCount=2 after background sync, got CVELoaded=%v ExactCVEs=%+v",
		eng.Snapshot().CVELoaded, eng.Snapshot().ExactCVEs)
}

// TestFailedSyncLoadsRestoredCache checks that a failed refresh enables matching against
// the recovered index without reporting a successful update or delaying the retry.
func TestFailedSyncLoadsRestoredCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := NewDemoEngineForTest(t)
		e.demoMode = false
		e.cveCache, e.cveIdent = nil, nil
		e.current.CVELoaded = false
		e.cfg.CVE.CacheDir = t.TempDir()
		e.cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
		e.opts.CVERefreshInterval = 24 * time.Hour
		calls := 0
		e.cveSyncFn = func(_ context.Context, cache *cve.Cache) (*cve.CacheStats, error) {
			calls++
			if err := writeTestCVEShard(cache.Dir(), nil, &cve.CacheStats{VendorCount: 1}); err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("upstream unavailable")
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go e.cveSyncLoop(ctx)
		time.Sleep(time.Second)
		synctest.Wait()
		snap := e.Snapshot()
		if !snap.CVELoaded || slices.ContainsFunc(snap.Events, func(ev LiveEvent) bool { return ev.Type == "cve_synced" }) {
			t.Fatalf("restored cache loaded=%t, events=%v", snap.CVELoaded, snap.Events)
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if calls != 2 {
			t.Errorf("sync attempts after retry: %d", calls)
		}
	})
}

// TestWebhookRetryPreservesIDAndResigns verifies that Engine.drainWebhooks
// keeps the exact same webhook-id across retry attempts while signing each
// attempt with a valid Standard Webhooks HMAC-SHA256 signature.
func TestWebhookRetryPreservesIDAndResigns(t *testing.T) {
	rawKey := []byte("hermes-webhook-signing-key-32bytes")
	secret := "whsec_" + base64.StdEncoding.EncodeToString(rawKey)

	type attempt struct {
		id   string
		ts   int64
		sig  string
		body []byte
	}
	var mu sync.Mutex
	var attempts []attempt
	doneCh := make(chan struct{})

	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ts, _ := strconv.ParseInt(r.Header.Get("webhook-timestamp"), 10, 64)
		mu.Lock()
		attempts = append(attempts, attempt{
			id:   r.Header.Get("webhook-id"),
			ts:   ts,
			sig:  r.Header.Get("webhook-signature"),
			body: body,
		})
		n := len(attempts)
		mu.Unlock()
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		if n == 2 {
			close(doneCh)
		}
	}))
	defer whSrv.Close()

	cfg := config.Default()
	cfg.UniFi.URL = "https://192.0.2.1"
	cfg.UniFi.APIKey = "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	cfg.Notify.WebhookURL = whSrv.URL
	cfg.Notify.WebhookSecret = secret
	cfg.Notify.Format = "json"

	eng, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.webhookRetryBase = 15 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	eng.enqueueWebhook(ctx, pendingWebhook{
		site: "default",
		diff: risk.Diff{
			NewFindings: []checks.Finding{{
				CheckID:           "UB-0001",
				Title:             "Telnet open",
				EffectiveSeverity: checks.SeverityHigh,
				Client:            unifi.Client{IP: "192.0.2.50", Name: "nas"},
			}},
		},
	})

	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for webhook retry delivery")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(attempts) != 2 {
		t.Fatalf("expected 2 webhook attempts, got %d", len(attempts))
	}
	if !strings.HasPrefix(attempts[0].id, "msg_") || attempts[0].id != attempts[1].id {
		t.Fatalf("expected identical msg_* webhook-id across retry, got %q and %q", attempts[0].id, attempts[1].id)
	}
	if attempts[1].ts < attempts[0].ts {
		t.Fatalf("expected non-decreasing timestamp on retry, got %d then %d", attempts[0].ts, attempts[1].ts)
	}
	for i, a := range attempts {
		mac := hmac.New(sha256.New, rawKey)
		_, _ = mac.Write([]byte(a.id + "." + strconv.FormatInt(a.ts, 10) + "."))
		_, _ = mac.Write(a.body)
		want := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
		if a.sig != want {
			t.Fatalf("attempt %d signature mismatch: got %q want %q", i+1, a.sig, want)
		}
	}
}

// TestIPv6OnlyClientJoinTriggersImmediateScan verifies that applySnapshotDelta
// queues an immediate targeted scan when an IPv6-only client joins or changes
// its IPv6 address (even when Client.IP is empty).
func TestIPv6OnlyClientJoinTriggersImmediateScan(t *testing.T) {
	eng := NewDemoEngineForTest(t)
	eng.cfg.State.Path = filepath.Join(t.TempDir(), "state.json")

	baseSnap := &unifi.Snapshot{
		Site: "default",
		Networks: []unifi.Network{
			{ID: "net-iot", Name: "IoT", VLAN: "20", Subnet: "10.0.20.1/24", IPv6Subnet: "fd00:20::1/64", Purpose: "corporate", ZoneName: "IoT"},
		},
		Clients: []unifi.Client{},
	}
	eng.mu.Lock()
	eng.snap = baseSnap
	eng.mu.Unlock()

	v6Client := unifi.Client{
		MAC:         "02:66:77:88:99:01",
		Name:        "matter-sensor",
		IPv6:        []string{"fd00:20::42"},
		NetworkID:   "net-iot",
		NetworkName: "IoT",
		IsWired:     false,
	}
	joinSnap := &unifi.Snapshot{
		Site:     "default",
		Networks: baseSnap.Networks,
		Clients:  []unifi.Client{v6Client},
	}
	toScan := eng.applySnapshotDelta(context.Background(), joinSnap, time.Now().UTC())
	if len(toScan) != 1 || toScan[0].client.MAC != v6Client.MAC || toScan[0].client.PrimaryIP() != "fd00:20::42" {
		t.Fatalf("expected IPv6-only client join to queue immediate scan, got %+v", toScan)
	}
	foundJoined := false
	for _, ev := range eng.Snapshot().Events {
		if ev.Type == "client_joined" && ev.IP == "fd00:20::42" && strings.Contains(ev.Summary, "queuing security scan") {
			foundJoined = true
		}
	}
	if !foundJoined {
		t.Fatalf("expected client_joined event with IPv6 address and scan queued, got %+v", eng.Snapshot().Events)
	}

	// Updating the IPv6 address on the IPv6-only client must also re-queue a scan.
	movedClient := v6Client
	movedClient.IPv6 = []string{"fd00:20::99"}
	moveSnap := &unifi.Snapshot{
		Site:     "default",
		Networks: baseSnap.Networks,
		Clients:  []unifi.Client{movedClient},
	}
	toScanMove := eng.applySnapshotDelta(context.Background(), moveSnap, time.Now().UTC().Add(time.Second))
	if len(toScanMove) != 1 || toScanMove[0].client.PrimaryIP() != "fd00:20::99" {
		t.Fatalf("expected IPv6 address change to re-queue scan, got %+v", toScanMove)
	}
}

// TestClientIPv4Flapping follows a lease change through the first bounce,
// subsequent quiet polls, and a move to another VLAN.
func TestClientIPv4Flapping(t *testing.T) {
	const a, b, c = "192.0.2.10", "192.0.2.11", "192.0.2.12"
	cfg := config.Default()
	cfg.UniFi.URL = "https://unifi"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	cl := unifi.Client{MAC: "02:00:00:00:ab:01", Name: "bridge", NetworkName: "Default", IP: a}
	now := time.Now()
	e.snap = &unifi.Snapshot{Clients: []unifi.Client{cl}}
	e.baselineComplete = true
	poll := func(ip string) []hostScanTask {
		cl.IP = ip
		now = now.Add(5 * time.Second)
		return e.applySnapshotDelta(t.Context(), &unifi.Snapshot{Clients: []unifi.Client{cl}}, now)
	}
	cache := func() {
		e.profilesByMAC[cl.MAC] = probe.HostProfile{Client: cl, ProbeIP: cl.IP, ScannedAt: now}
		e.findingsByMAC[cl.MAC] = []checks.Finding{{Client: cl, CheckID: "bridge-service"}}
	}
	wantMove := func(ip string) {
		t.Helper()
		tasks := poll(ip)
		if len(tasks) != 1 || tasks[0].client.IP != ip || tasks[0].client.NetworkName != cl.NetworkName || !tasks[0].retryOnEmpty {
			t.Fatalf("move to %s/%s queued %+v", ip, cl.NetworkName, tasks)
		}
		if _, ok := e.profilesByMAC[cl.MAC]; ok || len(e.findingsByMAC[cl.MAC]) != 0 {
			t.Fatal("move retained stale scan results")
		}
		ev := e.events[0]
		if ev.Type != "client_moved" || ev.Severity != "medium" || ev.IP != ip {
			t.Fatalf("move event = %+v", ev)
		}
	}

	cache()
	wantMove(b)
	cache()
	updated := e.current.UpdatedAt
	state, err := os.Stat(cfg.State.Path)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{b, a, b, a} {
		if tasks := poll(ip); len(tasks) != 0 {
			t.Fatalf("poll of %s queued %+v", ip, tasks)
		}
		if e.snap.Clients[0].IP != ip || !e.current.UpdatedAt.Equal(updated) {
			t.Fatalf("poll of %s lost the current address or republished the dashboard", ip)
		}
		hp := e.profilesByMAC[cl.MAC]
		fl := e.findingsByMAC[cl.MAC]
		if hp.Client.IP != ip || hp.ProbeIP != b || len(fl) != 1 || fl[0].Client.IP != b {
			t.Fatalf("poll of %s lost the probe of %s: profile %+v, findings %+v", ip, b, hp, fl)
		}
	}
	after, err := os.Stat(cfg.State.Path)
	if err != nil || !os.SameFile(state, after) {
		t.Fatalf("quiet polls replaced the saved state: %v", err)
	}
	if len(e.events) != 2 {
		t.Fatalf("expected one move and one notice, got %+v", e.events)
	}
	ev := e.events[0]
	if ev.Type != "client_multi_ip" || ev.Severity != "info" || ev.SubjectID != hostEntityID(cl) ||
		!strings.Contains(ev.Summary, cl.NetworkName) || !strings.Contains(ev.Summary, a) || !strings.Contains(ev.Summary, b) {
		t.Fatalf("multi-address notice = %+v", ev)
	}

	target, status := e.triggerHostRescanStatus(strings.ToUpper(cl.MAC))
	if status != hostRescanQueued || target.IP != a {
		t.Fatalf("recheck after quiet bounce resolved %q, status %v", target.IP, status)
	}
	if task := <-e.hostScanCh; task.client.IP != a || task.client.MAC != cl.MAC {
		t.Fatalf("recheck queued %+v", task)
	}

	wantMove(c)
	eventCount := len(e.events)
	for _, ip := range []string{a, b, c} {
		if tasks := poll(ip); len(tasks) != 0 || len(e.events) != eventCount {
			t.Fatalf("known address %s queued %+v, events %+v", ip, tasks, e.events)
		}
	}

	cl.NetworkName = "IoT"
	wantMove(b)
	if e.ipv4ByMAC[cl.MAC] != nil {
		t.Fatal("VLAN move retained the old address set")
	}
	wantMove(a)
	if tasks := poll(b); len(tasks) != 0 {
		t.Fatalf("return on IoT queued %+v", tasks)
	}
	// A later return uses the last departure time rather than the first bounce
	now = now.Add(20 * time.Minute)
	wantMove(a)
	now = now.Add(5 * time.Minute)
	if tasks := poll(b); len(tasks) != 0 {
		t.Fatalf("first bounce queued %+v", tasks)
	}
	now = now.Add(10 * time.Minute)
	wantMove(c)
	now = now.Add(10 * time.Minute)
	if tasks := poll(b); len(tasks) != 0 || e.events[0].Type != "client_multi_ip" || e.events[0].IP != b {
		t.Fatalf("return to a recently departed address queued %+v, event %+v", tasks, e.events[0])
	}
	// A brief Wi-Fi absence keeps the host in leave grace, but a returning
	// client must establish its address history again.
	e.applySnapshotDelta(t.Context(), &unifi.Snapshot{}, now)
	if e.ipv4ByMAC[cl.MAC] != nil {
		t.Fatal("missing Wi-Fi client retained its address history")
	}
	wantMove(a)
	wantMove(b)
}

// TestClientIPv4FlapLimits verifies that old leases and long runs of new
// addresses cannot keep a client exempt from normal move handling.
func TestClientIPv4FlapLimits(t *testing.T) {
	e := new(Engine)
	cl := unifi.Client{MAC: "02:00:00:00:ab:01", NetworkName: "Default", IP: "192.0.2.1"}
	now := time.Now()
	change := func(ip string, wantSuppress bool) {
		t.Helper()
		prev := cl
		cl.IP = ip
		suppressed, _ := e.recordIPv4Change(cl.MAC, prev, cl, now)
		if got := len(e.ipv4ByMAC[cl.MAC].seen); suppressed != wantSuppress || got > maxClientIPv4s {
			t.Fatalf("%s -> %s: suppressed=%t, tracked=%d", prev.IP, ip, suppressed, got)
		}
	}
	change("192.0.2.2", false)
	change("192.0.2.1", true)
	now = now.Add(ipv4FlapWindow + time.Second)
	change("192.0.2.2", false)
	change("192.0.2.1", true)
	for i := 3; i <= maxClientIPv4s+1; i++ {
		change(fmt.Sprintf("192.0.2.%d", i), false)
	}
	change("192.0.2.1", false)
}

// TestClientIPv4FlapAttachmentMove checks that a return to a familiar IP on a
// different attachment gets a fresh scan, even when the network name stays the same.
func TestClientIPv4FlapAttachmentMove(t *testing.T) {
	const a, b = "192.0.2.10", "192.0.2.11"
	for _, tc := range []struct {
		name  string
		wired bool
		move  func(*unifi.Client)
	}{
		{"AP roam", false, func(c *unifi.Client) { c.APMAC = "02:00:00:00:00:02" }},
		{"switch port", true, func(c *unifi.Client) { c.SwitchPort++ }},
		{"switch MAC", true, func(c *unifi.Client) { c.SwitchMAC = "02:00:00:00:00:02" }},
		{"medium", false, func(c *unifi.Client) { c.IsWired = true }},
		{"network ID", true, func(c *unifi.Client) { c.NetworkID = "second" }},
		{"VLAN", true, func(c *unifi.Client) { c.VLAN = "20" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.UniFi.URL = "https://unifi"
			cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
			e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
			if err != nil {
				t.Fatal(err)
			}
			cl := unifi.Client{MAC: "02:00:00:00:ab:01", IP: a, IsWired: tc.wired, NetworkID: "first", VLAN: "10"}
			if cl.IsWired {
				cl.SwitchMAC, cl.SwitchPort = "02:00:00:00:ab:cd", 1
			} else {
				cl.APMAC = "02:00:00:00:ab:cd"
			}
			e.snap = &unifi.Snapshot{Clients: []unifi.Client{cl}}
			poll := func() []hostScanTask {
				return e.applySnapshotDelta(t.Context(), &unifi.Snapshot{Clients: []unifi.Client{cl}}, time.Now())
			}
			cl.IP = b
			poll()
			cl.APMAC, cl.SwitchMAC = strings.ToUpper(cl.APMAC), strings.ToUpper(cl.SwitchMAC)
			cl.IP = a
			if tasks := poll(); len(tasks) != 0 {
				t.Fatalf("return to same attachment queued %+v", tasks)
			}
			scanned := probe.HostProfile{Client: cl, ProbeIP: a}
			tc.move(&cl)
			cl.IP = b
			if tasks := poll(); len(tasks) != 1 || attachmentOf(tasks[0].client) != attachmentOf(cl) ||
				e.events[0].Type != "client_moved" || e.ipv4ByMAC[cl.MAC] != nil {
				t.Fatalf("move queued %+v, events %+v, tracker %+v", tasks, e.events, e.ipv4ByMAC)
			}
			if e.storeHostScan(cl.MAC, cl, scanned, checks.HostAssessment{}, time.Now()) {
				t.Fatal("accepted sibling scan from previous attachment")
			}
		})
	}
}

// TestClientRoamKeepsScan checks that a Wi-Fi roam or a switch port report
// that keeps the address and network is not a move and keeps the last scan.
func TestClientRoamKeepsScan(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wired bool
		roam  func(*unifi.Client)
	}{
		{"AP roam", false, func(c *unifi.Client) { c.APMAC = "02:00:00:00:00:02" }},
		{"switch port", true, func(c *unifi.Client) { c.SwitchPort = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.UniFi.URL = "https://unifi"
			cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
			e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
			if err != nil {
				t.Fatal(err)
			}
			cl := unifi.Client{MAC: "02:00:00:00:ab:01", IP: "192.0.2.10", IsWired: tc.wired, NetworkID: "first", NetworkName: "Default"}
			if cl.IsWired {
				cl.SwitchMAC, cl.SwitchPort = "02:00:00:00:ab:cd", 1
			} else {
				cl.APMAC = "02:00:00:00:ab:cd"
			}
			e.snap = &unifi.Snapshot{Clients: []unifi.Client{cl}}
			scanned := probe.HostProfile{Client: cl, ProbeIP: cl.IP, ScannedAt: time.Now()}
			e.profilesByMAC[cl.MAC] = scanned
			e.findingsByMAC[cl.MAC] = []checks.Finding{{Client: cl, CheckID: "bridge-service"}}
			tc.roam(&cl)
			if tasks := e.applySnapshotDelta(t.Context(), &unifi.Snapshot{Clients: []unifi.Client{cl}}, time.Now()); len(tasks) != 0 || len(e.events) != 0 {
				t.Fatalf("roam queued %+v, events %+v", tasks, e.events)
			}
			if hp := e.profilesByMAC[cl.MAC]; attachmentOf(hp.Client) != attachmentOf(cl) || len(e.findingsByMAC[cl.MAC]) != 1 {
				t.Fatalf("roam lost the scan: profile %+v, findings %+v", hp, e.findingsByMAC[cl.MAC])
			}
			scanned.ScannedAt = time.Now()
			if !e.storeHostScan(cl.MAC, cl, scanned, checks.HostAssessment{}, time.Now()) {
				t.Fatal("rejected a scan that started before the roam")
			}
		})
	}
}

// TestFindingAfterIPv6Rotation keeps an advertised service across an IPv6 rotation
// unless a newer scan checks the host without reporting the service.
func TestFindingAfterIPv6Rotation(t *testing.T) {
	run := func(t *testing.T, steps []string) {
		cfg := config.Default()
		cfg.UniFi.URL = "https://unifi"
		cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
		check := &checks.Check{ID: "advertised", Severity: checks.SeverityHigh,
			Preconditions: checks.Preconditions{MDNSTypeAny: []string{"_https._tcp"}}, Probe: checks.ProbeSpec{Type: "observe"}}
		e, err := NewEngine(cfg, []*checks.Check{check}, nil, Options{SkipCVE: true})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour)
		cl := unifi.Client{MAC: "02:00:00:00:ab:01", IP: "192.0.2.10", IPv6: []string{"2001:db8::10"}}
		e.snap = &unifi.Snapshot{Clients: []unifi.Client{cl}}
		poll := func() []hostScanTask {
			return e.applySnapshotDelta(t.Context(), &unifi.Snapshot{Clients: []unifi.Client{cl}}, time.Now())
		}
		sibling := cl
		sibling.IP = "192.0.2.11"
		if slices.Contains(steps, "sibling") {
			cl.IP = sibling.IP
			poll()
			cl.IP = "192.0.2.10"
			poll()
		}
		runner := checks.NewRunner(e.checkList, 1)
		key := "advertised|" + cl.MAC + "|443"
		for _, step := range steps {
			time.Sleep(time.Minute)
			switch step {
			case "scan", "rescan":
				at := time.Now().Add(-10 * time.Minute)
				hp := probe.HostProfile{Client: cl, ProbeIP: cl.IP, ScannedAt: time.Now(), SweepComplete: true,
					MDNSServices: []probe.MDNSService{{Port: 443, Type: "_https._tcp", TargetIPs: cl.IPv6, ObservedAt: &at}}}
				if !e.storeHostScan(cl.MAC, cl, hp, runner.AssessHost(t.Context(), hp), time.Now()) {
					t.Fatalf("%s: rejected scan", step)
				}
			case "sibling":
				hp := probe.HostProfile{Client: sibling, ProbeIP: sibling.IP, ScannedAt: time.Now(), SweepComplete: true}
				if !e.storeHostScan(cl.MAC, cl, hp, checks.HostAssessment{}, time.Now()) {
					t.Fatal("rejected sibling scan")
				}
				continue // publish at the next step
			case "move":
				cl.IP = "192.0.2.12"
				if tasks := poll(); len(tasks) != 1 {
					t.Fatalf("move queued %+v", tasks)
				}
			case "rotate", "resolve":
				cl.IPv6 = []string{"2001:db8::20"}
				if tasks := poll(); len(tasks) != 0 {
					t.Fatalf("IPv6 rotation queued %+v", tasks)
				}
			}
			e.recomputeAndPublish(t.Context(), step == "scan", nil)
			if _, kept := e.prevRiskState.Findings[key]; kept != (step != "resolve") || slices.ContainsFunc(e.Snapshot().Events, func(ev LiveEvent) bool { return ev.Type == "finding_new" }) {
				t.Fatalf("%s: findings %v, events %+v", step, e.prevRiskState.Findings, e.Snapshot().Events)
			}
		}
	}
	for name, steps := range map[string][]string{
		"cached":        {"scan", "publish", "rotate", "rescan"},
		"forgotten":     {"scan", "publish", "move", "rotate", "rescan"},
		"older sibling": {"scan", "sibling", "publish", "rescan", "move", "rotate", "rescan"},
		"newer sibling": {"scan", "sibling", "move", "resolve"},
	} {
		t.Run(name, func(t *testing.T) { synctest.Test(t, func(t *testing.T) { run(t, steps) }) })
	}
}

// TestFindingAfterIPv4Move keeps a bridge's finding through a brief flap, and
// resolves a departed endpoint after both a completed check and the flap window.
func TestFindingAfterIPv4Move(t *testing.T) {
	const a, b, c = "192.0.2.10", "192.0.2.11", "192.0.2.12"
	type step struct {
		minutes  int
		ip, scan string
		keep     bool
	}
	for name, steps := range map[string][]step{
		"returns":              {{60, b, "clean", true}, {8, a, "positive", true}},
		"restart":              {{60, b, "clean", true}, {1, b, "restart", true}, {1, b, "", true}, {6, a, "positive", true}},
		"restart expires":      {{60, b, "clean", true}, {1, b, "restart", true}, {16, b, "", false}},
		"early scan":           {{60, b, "clean", true}, {16, b, "", false}},
		"late scan":            {{60, b, "", true}, {16, b, "inconclusive", true}, {1, b, "clean", false}},
		"second move":          {{60, b, "clean", true}, {5, c, "inconclusive", true}, {11, "", "", true}, {1, c, "", false}},
		"cached positive":      {{60, b, "clean", true}, {1, a, "cached", true}, {1, c, "inconclusive", true}, {16, c, "", true}, {1, c, "clean", false}},
		"unpublished positive": {{60, b, "clean", true}, {1, a, "unpublished", true}, {1, c, "", true}, {16, c, "", true}, {1, a, "positive", true}},
		"protected port":       {{1, a, "protected", true}, {1, a, "clean", false}},
		"expired sibling":      {{60, b, "", true}, {1, a, "positive", true}, {2, b, "projected", true}, {16, b, "expired", true}},
		"recent departure":     {{60, b, "", true}, {1, a, "positive", true}, {12, c, "", true}, {8, c, "clean", true}, {8, c, "", false}},
		"leave grace":          {{60, b, "", true}, {1, a, "positive", true}, {12, b, "clean", true}, {16, b, "", false}, {0, "", "", false}, {0, b, "", false}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := config.Default()
				cfg.UniFi.URL = "https://unifi"
				cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
				e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
				if err != nil {
					t.Fatal(err)
				}
				cl := unifi.Client{MAC: "02:00:00:00:ab:01", IP: a}
				e.snap = &unifi.Snapshot{Clients: []unifi.Client{cl}}
				e.baselineComplete = true
				f := checks.Finding{Client: cl, CheckID: "old-service", Port: 80, ObservedIPs: []string{a}, BaseSeverity: checks.SeverityHigh}
				for _, s := range append([]step{{0, a, "positive", true}}, steps...) {
					time.Sleep(time.Duration(s.minutes) * time.Minute)
					if cl.IP != s.ip {
						cl.IP = s.ip
						snap := scanInventory()
						if cl.IP != "" {
							snap.Clients = []unifi.Client{cl}
						}
						e.applySnapshotDelta(t.Context(), snap, time.Now())
					}
					if s.scan == "restart" {
						e, err = NewEngine(cfg, nil, nil, Options{SkipCVE: true})
						if err != nil {
							t.Fatal(err)
						}
						e.snap = &unifi.Snapshot{Clients: []unifi.Client{cl}}
					}
					switch s.scan {
					case "restart", "clean", "positive", "cached", "unpublished", "inconclusive", "protected":
						hp := probe.HostProfile{Client: cl, ProbeIP: cl.IP, ScannedAt: time.Now(), SweepComplete: true}
						var assessment checks.HostAssessment
						switch s.scan {
						case "cached":
							f.EndpointTimes = map[string]time.Time{a: f.ConfirmedAt}
							fallthrough
						case "positive", "unpublished":
							hp.OpenPorts = []int{80}
							f.ConfirmedAt = hp.ScannedAt
							assessment.Findings = []checks.Finding{f}
						case "protected":
							hp.OpenPorts, hp.ConnectOnlyPorts = []int{80}, []int{80}
						case "inconclusive":
							assessment.InconclusiveKeys = []string{f.Key()}
						}
						if !e.storeHostScan(cl.MAC, cl, hp, assessment, time.Now()) {
							t.Fatalf("%+v: rejected scan", s)
						}
						if s.scan == "unpublished" {
							hp.ScannedAt = hp.ScannedAt.Add(time.Second)
							if !e.storeHostScan(cl.MAC, cl, hp, checks.HostAssessment{InconclusiveKeys: []string{f.Key()}}, hp.ScannedAt) {
								t.Fatal("inconclusive scan rejected")
							}
							continue
						}
					}
					if s.scan == "expired" {
						_, err := e.updateOverrides(t.Context(), overrideEdit{category: "asset_tiers", tier: overrides.AssetTierOverride{Host: cl.MAC, Tier: "high"}})
						if err != nil {
							t.Fatal(err)
						}
					} else {
						e.recomputeAndPublish(t.Context(), s.scan == "restart", nil)
					}
					if _, kept := e.prevRiskState.Findings[f.Key()]; kept != s.keep {
						t.Fatalf("%+v: retained finding=%t", s, kept)
					}
					if s.scan == "protected" && !e.prevRiskState.FindingLastSeen[f.Key()].Equal(f.ConfirmedAt) {
						t.Fatal("protected port recheck refreshed the saved finding")
					}
					if s.scan == "projected" || s.scan == "expired" {
						pub := e.Snapshot()
						ent := pub.View.Entities[hostEntityID(cl)]
						listed := slices.ContainsFunc(pub.Report.Findings, func(g checks.Finding) bool { return g.Key() == f.Key() })
						projected := s.scan == "projected"
						if ent == nil || (ent.IP == a) != projected || (len(ent.Services) != 0) != projected || listed != projected {
							t.Fatalf("%s: host %+v, finding listed=%t", s.scan, ent, listed)
						}
					}
				}
				for _, ev := range e.Snapshot().Events {
					if ev.Type == "finding_new" && strings.Contains(ev.Summary, f.CheckID) {
						t.Fatal("cached finding alerted as new")
					}
				}
			})
		})
	}
}

// TestClientIPv4FlapKeepsCVEs follows a sibling's scan through dashboard
// publication, webhook diffing and reassignment of the observed address.
func TestClientIPv4FlapKeepsCVEs(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL = "https://unifi"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	cfg.CVE.CacheDir = t.TempDir()
	rec := cve.Record{ID: "CVE-2026-99991", Severity: checks.SeverityHigh, CVSS: 8.1, AttackVector: "N",
		Matches: []cve.CPEMatch{{Part: "a", Vendor: "f5", Product: "nginx", StartIncl: "1.26.0", EndExcl: "1.26.4"}}}
	if err := writeTestCVEShard(cfg.CVE.CacheDir, []cve.Record{rec}, &cve.CacheStats{VendorCount: 1}); err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(cfg, nil, nil, Options{})
	if err != nil {
		t.Fatal(err)
	}

	a := unifi.Client{MAC: "02:00:00:00:ab:01", IP: "192.0.2.10", Name: "bridge"}
	b := a
	b.IP = "192.0.2.11"
	poll := func(clients ...unifi.Client) {
		e.applySnapshotDelta(t.Context(), scanInventory(clients...), time.Now())
	}
	e.snap = scanInventory(a)
	e.baselineComplete = true
	first := probe.HostProfile{Client: a, ProbeIP: a.IP, ScannedAt: time.Now(), SweepComplete: true, AssessmentComplete: true}
	old := checks.Finding{Client: a, CheckID: "old-service", Port: 80, ConfirmedAt: first.ScannedAt, ObservedIPs: []string{a.IP}, BaseSeverity: checks.SeverityHigh}
	e.storeHostScan(a.MAC, a, first, checks.HostAssessment{Findings: []checks.Finding{old}}, time.Now())
	e.recomputeAndPublish(t.Context(), true, nil)
	poll(b)
	hp := probe.HostProfile{Client: b, ProbeIP: b.IP, ScannedAt: time.Now(), SweepComplete: true, AssessmentComplete: true, OpenPorts: []int{80},
		HTTP:     map[int]probe.HTTPBanner{80: {Server: "nginx/1.26.3"}},
		Services: []probe.Service{{Port: 80, Protocol: "http", Findings: []probe.ServiceFinding{{ID: "http-version", Severity: "low"}}}}}
	f := checks.Finding{Client: b, CheckID: "bridge-service", ObservedIPs: []string{b.IP}}
	positive := checks.HostAssessment{Findings: []checks.Finding{f}}
	if !e.storeHostScan(b.MAC, b, hp, positive, time.Now()) {
		t.Fatal("could not seed the probe at the current address")
	}
	e.recomputeAndPublish(t.Context(), true, nil)
	notifications := e.webhookSeq
	poll(a)
	older := hp
	hp.ScannedAt = time.Now()
	if !e.storeHostScan(a.MAC, a, hp, positive, time.Now()) || e.storeHostScan(a.MAC, a, older, checks.HostAssessment{}, time.Now()) {
		t.Fatal("expected only the newer probe of the sibling to be accepted")
	}
	empty := probe.HostProfile{Client: a, ProbeIP: a.IP, ScannedAt: time.Now(), SweepComplete: true, AssessmentComplete: true}
	if got := e.prevRiskState.FindingLastSeen[old.Key()]; !got.Equal(first.ScannedAt) {
		t.Fatalf("scan of sibling B changed A's confirmation time to %v", got)
	}
	for _, tc := range []struct {
		name         string
		hp           probe.HostProfile
		inconclusive []string
	}{
		{"opted out", probe.HostProfile{ProbeOptOuts: []probe.ProbeOptOut{{Port: 80, Transport: "tcp", Mode: "skip-active-probe"}}}, nil},
		{"raw print", probe.HostProfile{RawPrintPorts: []int{9100}}, nil},
		{"inconclusive", probe.HostProfile{}, []string{old.Key()}},
		{"older", probe.HostProfile{ScannedAt: hp.ScannedAt}, nil},
	} {
		scan := tc.hp
		scan.Client, scan.ProbeIP = a, a.IP
		scan.SweepComplete = true
		if scan.ScannedAt.IsZero() {
			scan.ScannedAt = empty.ScannedAt
		}
		e.storeHostScan(a.MAC, a, scan, checks.HostAssessment{InconclusiveKeys: tc.inconclusive}, time.Now())
		e.recomputeAndPublish(t.Context(), false, nil)
		if _, kept := e.prevRiskState.Findings[old.Key()]; !kept {
			t.Fatalf("%s sibling scan resolved A's finding", tc.name)
		}
	}
	empty.ScannedAt = time.Now()
	e.storeHostScan(a.MAC, a, empty, checks.HostAssessment{}, time.Now())
	e.recomputeAndPublish(t.Context(), false, nil)
	if _, kept := e.prevRiskState.Findings[old.Key()]; kept {
		t.Fatal("a clean recheck of A retained A's old finding")
	}
	published := e.Snapshot()
	ent := published.View.Entities[hostEntityID(a)]
	if ent == nil || ent.IP != b.IP || ent.ExactCVECount != 1 || e.snap.Clients[0].IP != a.IP {
		t.Fatalf("sibling publication: host %+v, inventory %+v", ent, e.snap.Clients)
	}
	keys := e.prevRiskState.ExactCVEs
	cveKey := a.MAC + "|nginx|1.26.3|" + rec.ID
	if len(keys) != 1 || keys[cveKey] == "" || e.webhookSeq != notifications {
		t.Fatalf("CVE alert keys %v, queued webhooks %d", keys, e.webhookSeq)
	}
	if !slices.ContainsFunc(published.View.Blast.Actions, func(action blast.Action) bool {
		return action.ID == "act:patch:"+rec.ID+":"+a.MAC
	}) {
		t.Fatalf("missing patch action for the bridge in %+v", published.View.Blast.Actions)
	}
	for _, id := range []string{f.CheckID, "NERVA-HTTP-VERSION"} {
		if !slices.ContainsFunc(published.Report.Findings, func(f checks.Finding) bool {
			return f.CheckID == id && f.Client.IP == b.IP && slices.Equal(f.ObservedIPs, []string{b.IP})
		}) {
			t.Fatalf("missing %s at %s in %+v", id, b.IP, published.Report.Findings)
		}
	}

	other := unifi.Client{MAC: "02:00:00:00:ab:02", IP: b.IP, Name: "new owner"}
	poll(a, other)
	view := e.Snapshot().View
	bridge, owner := view.Entities[hostEntityID(a)], view.Entities[hostEntityID(other)]
	if bridge == nil || bridge.IP != a.IP || owner == nil || owner.IP != b.IP || owner.ExactCVECount != 0 || len(owner.Services) != 0 {
		t.Fatalf("reassigned probe address: bridge %+v, new owner %+v", bridge, owner)
	}
	if len(e.prevRiskState.ExactCVEs) != 1 || e.prevRiskState.ExactCVEs[cveKey] == "" ||
		len(e.findingsByMAC[a.MAC]) != 1 || e.webhookSeq != notifications {
		t.Fatalf("reassignment changed attribution: keys %v, findings %+v, queued webhooks %d", e.prevRiskState.ExactCVEs, e.findingsByMAC, e.webhookSeq)
	}
	if e.storeHostScan(a.MAC, a, hp, positive, time.Now()) || !e.storeHostScan(a.MAC, a, empty, checks.HostAssessment{}, time.Now()) {
		t.Fatal("reassignment must reject the old sibling and accept a scan of the current address")
	}
}

// TestClientIPv4FlapDuringProbe changes the live address inside a loopback
// HTTP check so both scan paths finish with a newer poll reporting a sibling.
func TestClientIPv4FlapDuringProbe(t *testing.T) {
	for _, mode := range []string{"single host", "full scan", "duplicate MAC"} {
		t.Run(mode, func(t *testing.T) {
			cl := unifi.Client{MAC: "02:00:00:00:ab:01", Name: "bridge", NetworkName: "Default", IP: "127.0.0.2"}
			sibling := scanInventory(cl)
			cl.IP = "127.0.0.1"
			mux := http.NewServeMux()
			srv := httptest.NewServer(mux)
			defer srv.Close()
			ctrl := httptest.NewTLSServer(mux)
			defer ctrl.Close()
			port := srv.Listener.Addr().(*net.TCPAddr).Port
			check := &checks.Check{
				ID: "bridge-service", Title: "Bridge service", Severity: checks.SeverityLow,
				Preconditions: checks.Preconditions{PortsAny: []int{port}},
				Probe: checks.ProbeSpec{Type: "http", Port: port, Scheme: "http", Timeout: 5 * time.Second, HTTPStepSpec: checks.HTTPStepSpec{
					Method: "GET", Path: "/bridge-check", Match: checks.MatchSpec{Status: []int{http.StatusOK}},
				}},
			}
			cfg := config.Default()
			cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
			cfg.UniFi.URL, cfg.UniFi.Username, cfg.UniFi.Password = ctrl.URL, "test", "test"
			cfg.UniFi.InsecureSkipVerify = true
			e, err := NewEngine(cfg, []*checks.Check{check}, []int{port}, Options{SkipCVE: true})
			if err != nil {
				t.Fatal(err)
			}
			e.snap = sibling
			tasks := e.applySnapshotDelta(t.Context(), scanInventory(cl), time.Now())
			if len(tasks) != 1 {
				t.Fatalf("first move queued %+v", tasks)
			}
			mux.HandleFunc("/bridge-check", func(w http.ResponseWriter, r *http.Request) {
				if mode == "duplicate MAC" {
					wrong := cl
					wrong.NetworkID = "other"
					e.applySnapshotDelta(r.Context(), scanInventory(wrong, cl), time.Now())
				} else {
					e.applySnapshotDelta(r.Context(), sibling, time.Now())
				}
				w.WriteHeader(http.StatusOK)
			})
			var departed atomic.Bool
			mux.HandleFunc("/proxy/network/api/s/default/stat/sta", func(w http.ResponseWriter, _ *http.Request) {
				if departed.Load() {
					io.WriteString(w, `{"data":[]}`)
					return
				}
				fmt.Fprintf(w, `{"data":[{"mac":%q,"ip":%q,"network":%q}]}`, cl.MAC, cl.IP, cl.NetworkName)
			})
			mux.HandleFunc("/proxy/network/api/s/default/rest/setting", func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, `{"data":[{"key":"ips","honeypot_enabled":false}]}`)
			})
			mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"data":[]}`) })
			if mode != "full scan" {
				e.scanSingleHost(t.Context(), tasks[0])
			} else if err := e.runFullScan(t.Context(), "reconcile"); err != nil {
				t.Fatal(err)
			}
			hp := e.profilesByMAC[cl.MAC]
			fl := e.findingsByMAC[cl.MAC]
			wantIP := sibling.Clients[0].IP
			if mode == "duplicate MAC" {
				wantIP = cl.IP
			}
			if hp.Client.IP != wantIP || hp.Client.NetworkID != cl.NetworkID || hp.ProbeIP != cl.IP || !hp.HasPort(port) ||
				len(fl) != 1 || fl[0].CheckID != check.ID || !slices.Equal(fl[0].ObservedIPs, []string{cl.IP}) {
				t.Fatalf("completed probe of %s: profile %+v, findings %+v", cl.IP, hp, fl)
			}
			cv := e.Snapshot().Clients[0]
			if cv.Client.IP != cl.IP || cv.LastScannedAt == nil || !slices.Contains(cv.OpenPorts, port) || cv.FindingCount == 0 {
				t.Fatalf("published client lost the sibling probe: %+v", cv)
			}
			if mode == "full scan" {
				departed.Store(true)
				if err := e.runFullScan(t.Context(), "reconcile"); err != nil {
					t.Fatal(err)
				}
				if e.ipv4ByMAC[cl.MAC] != nil {
					t.Fatal("adopted full scan retained the departed client's address history")
				}
			}
		})
	}
}

// TestWebhookQueueOverflowPreservesInFlightAndQueuedBatches verifies that
// overflowing the async webhook queue while batch 0 is in flight never drops
// the in-flight batch or silently pops/overwrites the next queued batch on
// completion or retry.
func TestWebhookQueueOverflowPreservesInFlightAndQueuedBatches(t *testing.T) {
	batch0Started := make(chan struct{})
	releaseBatch0 := make(chan struct{})
	var batch0Once sync.Once

	var mu sync.Mutex
	var delivered []string
	allDone := make(chan struct{})
	var allDoneOnce sync.Once

	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Site string `json:"site"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		if payload.Site == "batch-0" {
			batch0Once.Do(func() { close(batch0Started) })
			<-releaseBatch0
		}
		mu.Lock()
		delivered = append(delivered, payload.Site)
		if len(delivered) >= maxPendingWebhooks {
			allDoneOnce.Do(func() { close(allDone) })
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	cfg := config.Default()
	cfg.UniFi.URL = "https://192.0.2.1"
	cfg.UniFi.APIKey = "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	cfg.Notify.WebhookURL = whSrv.URL
	cfg.Notify.Format = "json"

	eng, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.webhookRetryBase = 10 * time.Millisecond

	makeDiff := func(name string) risk.Diff {
		return risk.Diff{
			NewFindings: []checks.Finding{{
				CheckID:           "UB-0001",
				Title:             name,
				EffectiveSeverity: checks.SeverityHigh,
				Client:            unifi.Client{IP: "192.0.2.50", Name: name},
			}},
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start batch 0 in flight and wait until the server has received it.
	eng.enqueueWebhook(ctx, pendingWebhook{site: "batch-0", diff: makeDiff("batch-0")})
	select {
	case <-batch0Started:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for batch-0 to start sending")
	}

	// Overflow past maxPendingWebhooks (total 66 batches: 0..65). Index 1 is
	// evicted on overflow so batch-0 stays intact at index 0 and batches 3..65
	// occupy indices 1..63.
	for i := 1; i <= maxPendingWebhooks+1; i++ {
		name := "batch-" + strconv.Itoa(i)
		eng.enqueueWebhook(ctx, pendingWebhook{site: name, diff: makeDiff(name)})
	}
	close(releaseBatch0)

	select {
	case <-allDone:
	case <-time.After(5 * time.Second):
		mu.Lock()
		n := len(delivered)
		mu.Unlock()
		t.Fatalf("timed out waiting for %d webhook deliveries, got %d", maxPendingWebhooks, n)
	}

	// Wait briefly to confirm no stray extra/duplicate deliveries occur.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		eng.webhookMu.Lock()
		empty := len(eng.pendingWebhooks) == 0 && !eng.webhookRunning
		eng.webhookMu.Unlock()
		if empty {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(delivered) != maxPendingWebhooks {
		t.Fatalf("expected exactly %d delivered batches (batch-0 + newest 63), got %d: %v", maxPendingWebhooks, len(delivered), delivered)
	}
	if delivered[0] != "batch-0" {
		t.Fatalf("first delivered batch = %q, want batch-0", delivered[0])
	}
	if delivered[1] != "batch-3" || delivered[len(delivered)-1] != "batch-65" {
		t.Fatalf("expected continuous tail batch-3..batch-65 with no extra silent pop, got [1]=%q last=%q", delivered[1], delivered[len(delivered)-1])
	}
}

// TestPendingWebhooksSurviveRestartWithSameID verifies that unsent webhook
// alerts persist to `<statePath>.pending-webhooks.json`, remain on disk across
// context cancellation, and are automatically delivered on Start by a restarted
// Engine with the exact same Standard Webhooks webhook-id.
func TestPendingWebhooksSurviveRestartWithSameID(t *testing.T) {
	rawKey := []byte("restart-durable-webhook-key-32b!")
	secret := "whsec_" + base64.StdEncoding.EncodeToString(rawKey)
	statePath := filepath.Join(t.TempDir(), "state.json")

	var failWebhook atomic.Bool
	failWebhook.Store(true)
	firstHit := make(chan string, 4)
	deliveredCh := make(chan string, 4)

	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("webhook-id")
		if failWebhook.Load() {
			firstHit <- id
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		deliveredCh <- id
	}))
	defer whSrv.Close()

	// Minimal mock UniFi server so restartedEngine.Start runs its real startup path.
	unifiMux := http.NewServeMux()
	unifiMux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "tok"})
		w.WriteHeader(http.StatusOK)
	})
	unifiMux.HandleFunc("/proxy/network/api/s/default/stat/sta", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
	})
	unifiMux.HandleFunc("/proxy/network/api/s/default/stat/device", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
	})
	unifiMux.HandleFunc("/proxy/network/api/s/default/rest/networkconf", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[{"_id":"n1","name":"Main","purpose":"corporate","ip_subnet":"192.0.2.1/24"}]}`))
	})
	unifiMux.HandleFunc("/proxy/network/api/s/default/rest/portforward", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
	})
	unifiSrv := httptest.NewTLSServer(unifiMux)
	defer unifiSrv.Close()

	makeCfg := func() *config.Config {
		cfg := config.Default()
		cfg.UniFi.URL = unifiSrv.URL
		cfg.UniFi.Username = "uniblue"
		cfg.UniFi.Password = "secret"
		cfg.UniFi.InsecureSkipVerify = true
		cfg.State.Path = statePath
		cfg.Notify.WebhookURL = whSrv.URL
		cfg.Notify.WebhookSecret = secret
		cfg.Notify.Format = "json"
		return cfg
	}

	eng1, err := NewEngine(makeCfg(), nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatalf("NewEngine 1: %v", err)
	}
	eng1.webhookRetryBase = 5 * time.Second

	ctx1, cancel1 := context.WithCancel(context.Background())
	eng1.enqueueWebhook(ctx1, pendingWebhook{
		site: "default",
		diff: risk.Diff{
			NewFindings: []checks.Finding{{
				CheckID:           "UB-0001",
				Title:             "Telnet open",
				EffectiveSeverity: checks.SeverityHigh,
				Client:            unifi.Client{IP: "192.0.2.50", Name: "nas"},
			}},
		},
	})

	var firstID string
	select {
	case firstID = <-firstHit:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for initial failed webhook attempt")
	}
	if !strings.HasPrefix(firstID, "msg_") {
		t.Fatalf("expected msg_* webhook-id, got %q", firstID)
	}

	// Cancel engine 1 while retry is pending; persisted file must remain intact.
	cancel1()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		eng1.webhookMu.Lock()
		stopped := !eng1.webhookRunning
		eng1.webhookMu.Unlock()
		if stopped {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	persistPath := statePath + ".pending-webhooks.json"
	if _, err := os.Stat(persistPath); err != nil {
		t.Fatalf("expected persisted pending webhooks file %q to survive shutdown: %v", persistPath, err)
	}

	// Webhook endpoint recovers and a brand-new Engine starts against the same state path.
	failWebhook.Store(false)
	eng2, err := NewEngine(makeCfg(), nil, nil, Options{SkipCVE: true, PollInterval: time.Hour, ReconcileInterval: time.Hour})
	if err != nil {
		t.Fatalf("NewEngine 2: %v", err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	if err := eng2.Start(ctx2); err != nil {
		t.Fatalf("eng2.Start: %v", err)
	}

	select {
	case deliveredID := <-deliveredCh:
		if deliveredID != firstID {
			t.Fatalf("restarted engine delivered webhook-id %q, want %q", deliveredID, firstID)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for restarted engine to deliver persisted webhook")
	}

	// Persisted file should be removed once the queue drains cleanly.
	cleanDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(cleanDeadline) {
		if _, err := os.Stat(persistPath); os.IsNotExist(err) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected %q to be removed after queue drained", persistPath)
}

// TestRandomPerLoginSessionCookiesAndLogout verifies that each POST /api/v1/session
// mints a distinct 32-byte random hex session cookie, validates against the
// engine's bounded session store, expires old sessions, and revokes only the
// caller's session on DELETE /api/v1/session.
func TestRandomPerLoginSessionCookiesAndLogout(t *testing.T) {
	eng := NewDemoEngineForTest(t)
	eng.cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	eng.opts.APIToken = "session-secret-token"
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	eng.sessions.nowFn = func() time.Time { return now }
	h := eng.testHandler(t)

	login := func() *http.Cookie {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/session", strings.NewReader(`{"token":"session-secret-token"}`))
		req.Host = "127.0.0.1:8080"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/v1/session status = %d, want 200", rec.Code)
		}
		for _, ck := range rec.Result().Cookies() {
			if ck.Name == sessionCookieName {
				return ck
			}
		}
		t.Fatal("POST /api/v1/session did not set session cookie")
		return nil
	}

	ck1 := login()
	ck2 := login()
	if strings.Contains(ck1.Value, eng.opts.APIToken) || strings.Contains(ck2.Value, eng.opts.APIToken) {
		t.Fatalf("session cookie must never contain raw API token")
	}
	for _, ck := range []*http.Cookie{ck1, ck2} {
		if len(ck.Value) != 64 || strings.Trim(ck.Value, "0123456789abcdef") != "" {
			t.Fatal("expected a hex-encoded 256-bit session cookie")
		}
	}
	if ck1.Value == ck2.Value {
		t.Fatalf("expected distinct random session cookies per login, both were %q", ck1.Value)
	}

	// Stored sessions survive a server restart with the same API token.
	engRestarted := NewDemoEngineForTest(t)
	engRestarted.cfg.State.Path = eng.cfg.State.Path
	engRestarted.opts.APIToken = "session-secret-token"
	engRestarted.sessions.nowFn = func() time.Time { return now }
	reqRestart := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/state", nil)
	reqRestart.Host = "127.0.0.1:8080"
	reqRestart.AddCookie(ck2)
	recRestart := httptest.NewRecorder()
	h = engRestarted.testHandler(t)
	h.ServeHTTP(recRestart, reqRestart)
	if recRestart.Code != http.StatusOK {
		t.Fatalf("cookie after restart with same token status = %d, want 200", recRestart.Code)
	}

	checkState := func(ck *http.Cookie, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/state", nil)
		req.Host = "127.0.0.1:8080"
		req.AddCookie(ck)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("GET /api/v1/state status = %d, want %d", rec.Code, want)
		}
	}

	checkState(ck1, http.StatusOK)
	checkState(ck2, http.StatusOK)

	// DELETE /api/v1/session revokes ck1 and clears the cookie without affecting ck2.
	reqLogout := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:8080/api/v1/session", nil)
	reqLogout.Host = "127.0.0.1:8080"
	reqLogout.AddCookie(ck1)
	recLogout := httptest.NewRecorder()
	h.ServeHTTP(recLogout, reqLogout)
	if recLogout.Code != http.StatusOK {
		t.Fatalf("DELETE /api/v1/session status = %d, want 200", recLogout.Code)
	}
	cleared := false
	for _, ck := range recLogout.Result().Cookies() {
		if ck.Name == sessionCookieName && ck.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("expected DELETE /api/v1/session to expire session cookie, got %+v", recLogout.Result().Cookies())
	}

	checkState(ck1, http.StatusUnauthorized)
	checkState(ck2, http.StatusOK)

	// Expired session cookie is rejected after sessionTTL.
	now = now.Add(sessionTTL + time.Minute)
	checkState(ck2, http.StatusUnauthorized)

	fresh := login()
	// Rotating the API token immediately invalidates prior sessions.
	engRotated := NewDemoEngineForTest(t)
	engRotated.cfg.State.Path = eng.cfg.State.Path
	engRotated.opts.APIToken = "rotated-secret-token"
	engRotated.sessions.nowFn = func() time.Time { return now }
	reqRot := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/state", nil)
	reqRot.Host = "127.0.0.1:8080"
	reqRot.AddCookie(fresh)
	recRot := httptest.NewRecorder()
	engRotated.testHandler(t).ServeHTTP(recRot, reqRot)
	if recRot.Code != http.StatusUnauthorized {
		t.Fatalf("cookie after token rotation status = %d, want 401", recRot.Code)
	}
}

// TestWebhookPushesNewCVEsCoalescesHighSignalEventsAndFiltersNoise verifies:
// (1) initial/upgraded CVE baselines seed silently without blasting old CVEs,
//
//	while newly discovered or newly KEV-promoted exact CVEs push immediately;
//
// (2) bursty admin/policy/config events coalesce into a single webhook push;
// (3) edge physical tamper, evil-twin, honeypot, and trusted medium-swap events
//
//	push, whereas WAN IPS blocks, internal link/PoE/STP flaps, dormant wakeups,
//	and untrusted medium swaps stay off the push.
func TestWebhookPushesNewCVEsCoalescesHighSignalEventsAndFiltersNoise(t *testing.T) {
	type receivedWebhook struct {
		Diff risk.Diff `json:"diff"`
	}
	var mu sync.Mutex
	var received []receivedWebhook
	notifyCh := make(chan struct{}, 16)

	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p receivedWebhook
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		received = append(received, p)
		mu.Unlock()
		select {
		case notifyCh <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	cacheDir := t.TempDir()
	rec1 := cve.Record{
		ID: "CVE-2026-88001", Severity: checks.SeverityHigh, CVSS: 7.5,
		Matches: []cve.CPEMatch{{Part: "a", Vendor: "f5", Product: "nginx", StartIncl: "1.26.0", EndExcl: "1.26.4"}},
	}
	rec2 := cve.Record{
		ID: "CVE-2026-88002", Severity: checks.SeverityCritical, CVSS: 9.8, KEV: true,
		Matches: []cve.CPEMatch{{Part: "a", Vendor: "f5", Product: "nginx", StartIncl: "1.26.0", EndExcl: "1.26.5"}},
	}
	if err := writeTestCVEShard(cacheDir, []cve.Record{rec1}, &cve.CacheStats{SyncedAt: time.Now().UTC(), TotalCVEs: 1, IndexedCPECVEs: 1, VendorCount: 1}); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.UniFi.URL = "https://192.0.2.1"
	cfg.UniFi.APIKey = "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	cfg.CVE.CacheDir = cacheDir
	cfg.Notify.WebhookURL = whSrv.URL
	cfg.Notify.Format = "json"
	cfg.Notify.MinSeverity = "medium"
	cfg.Network.TrustedVLANs = []string{"Main"}
	cfg.Network.IsolatedVLANs = []string{"IoT"}

	eng, err := NewEngine(cfg, nil, nil, Options{})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.webhookCoalesceWindow = 250 * time.Millisecond

	trustedCl := unifi.Client{MAC: "02:aa:bb:00:00:10", IP: "10.0.1.10", Name: "workstation", NetworkName: "Main", IsWired: true}
	iotCl := unifi.Client{MAC: "02:aa:bb:00:00:20", IP: "10.0.20.20", Name: "amp", NetworkName: "IoT", IsWired: true}
	snap := &unifi.Snapshot{
		Site: "Home",
		Networks: []unifi.Network{
			{ID: "n1", Name: "Main", Subnet: "10.0.1.1/24", Purpose: "corporate", ZoneName: "Internal"},
			{ID: "n2", Name: "IoT", Subnet: "10.0.20.1/24", Purpose: "corporate", ZoneName: "IoT", IsolationEnabled: true},
		},
		Clients: []unifi.Client{trustedCl, iotCl},
	}

	eng.mu.Lock()
	eng.snap = snap
	eng.baselineComplete = true
	// Simulate upgraded state.json where ExactCVEs was not yet seeded (nil map).
	eng.prevRiskState = &risk.State{
		UpdatedAt:      time.Now().UTC(),
		Findings:       map[string]checks.Severity{},
		TrustedClients: map[string]string{trustedCl.MAC: trustedCl.Name},
		PortForwards:   map[string]string{},
	}
	eng.profilesByMAC[clientKey(iotCl)] = probe.HostProfile{
		Client:    iotCl,
		OpenPorts: []int{80},
		HTTP:      map[int]probe.HTTPBanner{80: {Server: "nginx/1.26.3"}},
		ScannedAt: time.Now().UTC(),
	}
	eng.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. First recompute seeds ExactCVEs silently; noisy events must NOT push.
	eng.recomputeAndPublish(ctx, false, []LiveEvent{
		{Type: "ids_threat", Severity: "high", Summary: "Blocked WAN scan"},
		{Type: "firewall_block", Severity: "high", Summary: "Guest rules blocked a connection"},
		{Type: "port_stp_blocked", Severity: "high", Summary: "STP blocked Switch Port 3"},
		{Type: "client_dormant_wakeup", Severity: "medium", Summary: "Old tablet woke up"},
		{Type: "port_link_up", Severity: "info", Summary: "Physical link UP on Main Switch Port 2 (zone=internal, VLAN=Main)"},
		{Type: "port_poe_tamper", Severity: "high", Summary: "Possible physical cable swap on Main Switch Port 2 (zone=internal)"},
		{Type: "client_medium_swap", Severity: "high", SubjectID: hostEntityID(iotCl), IP: iotCl.IP, Summary: "IoT device swapped medium"},
	})
	time.Sleep(60 * time.Millisecond)
	mu.Lock()
	if len(received) != 0 {
		t.Fatalf("expected 0 webhooks on silent CVE seed + noisy events, got %+v", received)
	}
	mu.Unlock()

	// 2. Burst of high-signal events (admin + policy + edge tamper + trusted swap)
	// coalesces into a SINGLE webhook delivery.
	eng.recomputeAndPublish(ctx, false, []LiveEvent{
		{Type: "admin_activity", Severity: "medium", Summary: "Alice changed firewall settings"},
		{Type: "policy_changed", Severity: "high", Summary: "UniFi firewall policies changed"},
	})
	eng.recomputeAndPublish(ctx, false, []LiveEvent{
		{Type: "port_link_down", Severity: "high", Summary: "Physical link DOWN on Garage Switch Port 4 (zone=external)"},
		{Type: "port_poe_tamper", Severity: "critical", Summary: "Possible physical cable swap on Garage Switch Port 4 (zone=external)"},
		{Type: "port_mac_surge", Severity: "high", Summary: "MAC table jumped 1 -> 2 on Switch Port 5 (zone=internal)"},
		{Type: "wifi_evil_twin", Severity: "critical", Summary: "Possible Evil-Twin AP broadcasting HomeWiFi"},
		{Type: "honeypot_hit", Severity: "high", Summary: "Internal device probed UniFi Honeypot"},
		{Type: "client_medium_swap", Severity: "high", SubjectID: hostEntityID(trustedCl), IP: trustedCl.IP, Summary: "workstation swapped Wired -> Wi-Fi"},
	})

	select {
	case <-notifyCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for coalesced live-event webhook")
	}
	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	if len(received) != 1 {
		t.Fatalf("expected burst of live events to coalesce into 1 webhook, got %d (%+v)", len(received), received)
	}
	if len(received[0].Diff.Events) != 8 {
		t.Fatalf("expected 8 coalesced high-signal events, got %d (%+v)", len(received[0].Diff.Events), received[0].Diff.Events)
	}
	mu.Unlock()

	// 3. New KEV CVE lands in cache -> pushes immediately with CVE + MinFixedVersion.
	if err := writeTestCVEShard(cacheDir, []cve.Record{rec1, rec2}, &cve.CacheStats{SyncedAt: time.Now().UTC().Add(time.Second), TotalCVEs: 2, IndexedCPECVEs: 2, VendorCount: 1, KEVCount: 1}); err != nil {
		t.Fatal(err)
	}
	eng.recomputeAndPublish(ctx, false, nil)

	select {
	case <-notifyCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for new exact CVE webhook")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("expected 2 total webhooks, got %d", len(received))
	}
	cves := received[1].Diff.NewCVEs
	if len(cves) != 1 || cves[0].CVEID != "CVE-2026-88002" || !cves[0].KEV || cves[0].MinFixedVersion != "1.26.5" {
		t.Fatalf("unexpected NewCVEs webhook payload: %+v", cves)
	}
}

func TestMissingCVECachePreservesPatchAction(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://192.0.2.1", "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	cfg.CVE.CacheDir = t.TempDir()
	vendors := filepath.Join(cfg.CVE.CacheDir, "vendors")
	if err := os.Mkdir(vendors, 0o755); err != nil {
		t.Fatal(err)
	}
	shard := filepath.Join(vendors, "example.json.gz")
	f, err := os.Create(shard)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	if err := json.NewEncoder(gz).Encode([]cve.Record{{ID: "CVE-1"}}); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.CVE.CacheDir, "stats.json"), []byte(`{"vendor_count":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(cfg, nil, nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if e.cveCache == nil {
		t.Fatal("CVE cache did not load at startup")
	}
	const patch = "act:patch:CVE-1:gateway"
	seen := time.Now().UTC().Add(-24 * time.Hour)
	e.prevRiskState = &risk.State{ScoringVersion: risk.CurrentScoringVersion, Actions: map[string]string{patch: "P1"}, ActionLastSeen: map[string]time.Time{patch: seen}}
	e.snap = &unifi.Snapshot{Devices: []unifi.Device{{ID: "gateway"}}}
	for _, removed := range []string{shard, vendors, cfg.CVE.CacheDir} {
		if err := os.RemoveAll(removed); err != nil {
			t.Fatal(err)
		}
		e.recomputeAndPublish(t.Context(), true, nil)
		if e.Snapshot().CVELoaded || e.prevRiskState.Actions[patch] != "P1" || !e.prevRiskState.ActionLastSeen[patch].Equal(seen) {
			t.Fatalf("removed %s: loaded=%t actions=%v seen=%v", removed, e.Snapshot().CVELoaded, e.prevRiskState.Actions, e.prevRiskState.ActionLastSeen)
		}
	}
}

// TestEngineActionBaselineUpgrade follows a saved legacy baseline through the
// real blast evaluator, dashboard publication and outbound JSON webhook.
func TestEngineActionBaselineUpgrade(t *testing.T) {
	delivered := make(chan risk.Diff, 3)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct{ Diff risk.Diff }
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		delivered <- payload.Diff
	}))
	defer srv.Close()
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://192.0.2.1", "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "uniblue-state.json")
	cfg.Notify.WebhookURL, cfg.Notify.Format, cfg.Notify.MinSeverity = srv.URL, "json", "high"
	if err := os.WriteFile(cfg.State.Path, []byte(`{"scoring_version":0,"findings":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	cl := unifi.Client{MAC: "02:00:00:00:00:0a", IP: "192.0.2.10", NetworkID: "lab", NetworkName: "Sensors"}
	console := unifi.Client{MAC: "02:00:00:00:00:0b", IP: "192.0.2.11", NetworkID: "lab", NetworkName: "Sensors"}
	publish := func(port int) {
		e.snap = &unifi.Snapshot{Site: "test", Clients: []unifi.Client{cl, console},
			Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true},
			Networks:   []unifi.Network{{ID: "lab", Name: cl.NetworkName, VLAN: "20", ZoneName: "Internal"}}}
		if port == 80 {
			e.snap.Visibility.MissingFeeds = []string{"nat-rules (HTTP 503)"}
		} else {
			e.snap.NATRules = []unifi.NATRule{{Type: "DNAT", WANIngress: new(true), PortForward: unifi.PortForward{
				Name: "rdp", Enabled: true, Proto: "tcp", DstPort: "3389", FwdPort: "3389", FwdIP: cl.IP}}}
			e.snap.PortForwards = []unifi.PortForward{{ID: "console", Enabled: true, Proto: "tcp", DstPort: "5900", FwdPort: "5900", FwdIP: console.IP}}
		}
		e.profilesByMAC[cl.MAC] = probe.HostProfile{Client: cl}
		e.findingsByMAC[cl.MAC] = []checks.Finding{{
			CheckID: fmt.Sprintf("service-%d", port), Title: "Review service", Client: cl, Port: port, BaseSeverity: checks.SeverityHigh,
		}}
		e.recomputeAndPublish(t.Context(), true, nil)
	}
	publish(80)
	st, err := risk.LoadState(cfg.State.Path)
	id := "act:check:service-80:" + cl.MAC + ":tcp/80"
	if err != nil || st == nil || st.ScoringVersion != risk.CurrentScoringVersion || !st.PendingNATUpgrade ||
		st.Actions[id] == "" || st.ActionPeakAt[id].IsZero() || e.webhookSeq != 0 {
		t.Fatalf("upgrade state=%+v err=%v queued=%d", st, err, e.webhookSeq)
	}
	publish(443)
	select {
	case d := <-delivered:
		if len(d.NewActions) != 1 || d.NewActions[0].ID != "act:wan-pf:console" || e.prevRiskState.Actions["act:wan-pf:rdp"] != "P1" ||
			e.prevRiskState.Actions["act:check:service-443:"+cl.MAC+":tcp/443"] != "P3" ||
			len(d.NewFindings) != 1 || d.NewFindings[0].EffectiveSeverity != checks.SeverityHigh || len(d.EscalatedFindings) != 0 {
			t.Fatalf("new service diff = %+v", d)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("no high finding webhook for new service, actions = %+v", e.prevRiskState.Actions)
	}
	var findings int
	for _, ev := range e.Snapshot().Events {
		if ev.Type == "finding_new" {
			findings++
		}
	}
	if findings != 1 {
		t.Fatalf("dashboard reported %d new findings, want only the new service", findings)
	}
	cl.NetworkName = "Building automation"
	publish(443)
	if e.webhookSeq != 1 {
		t.Fatalf("VLAN rename queued another webhook, total = %d", e.webhookSeq)
	}
}

// TestBlastAlertCoverage exercises the exact rule and socket identities used
// to replace findings in both the new and escalated parts of a webhook.
func TestBlastAlertCoverage(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:0a", IP: "192.0.2.10"}
	v6 := unifi.Client{IPv6: []string{"2001:DB8::A"}}
	const expanded = "2001:0db8:0000:0000:0000:0000:0000:000a"
	device := unifi.Device{MAC: "02-00-00-00-00-0B", IP: "192.0.2.11"}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl}, Devices: []unifi.Device{device, {MAC: "02:00:00:00:00:06", IP: "2001:db8::a"}}, PortForwards: []unifi.PortForward{
		{ID: "https", Enabled: true, FwdIP: cl.IP, Proto: "tcp_udp", FwdPort: "443"},
		{ID: "ssh", Enabled: true, FwdIP: cl.IP, Proto: "tcp", FwdPort: "22"},
		{Name: "Web", Enabled: true, FwdIP: cl.IP, Proto: "tcp", DstPort: "8443", FwdPort: "443"},
		{Name: "web", Enabled: false},
		{Name: "Mail", Enabled: true, FwdIP: cl.IP, Proto: "tcp", DstPort: "25"},
		{Name: "MAIL", Enabled: true, FwdIP: device.IP, Proto: "tcp", DstPort: "25"},
		{Enabled: true, FwdIP: device.IP, Proto: "tcp", DstPort: "2525", FwdPort: "25,465"},
		{Enabled: true, FwdIP: cl.IP, Proto: "tcp", DstPort: "8443", FwdPort: "8000-8002"},
		{Enabled: true, FwdIP: cl.IP, Proto: "tcp", DstPort: "8000-8002"},
		{Enabled: true, FwdIP: expanded, Proto: "tcp", DstPort: "18000-18002", FwdPort: "8000-8002"},
	}}
	forward := func(id string, port int) checks.Finding {
		return checks.Finding{CheckID: "UB-UNIFI-PORTFWD", Property: "portfwd:" + id, Client: cl, Port: port}
	}
	dns := checks.Finding{CheckID: "DNS", Client: v6, Port: 53, Transport: "UDP"}
	tcp := dns
	tcp.Transport = "tcp"
	vnc := checks.Finding{CheckID: "UB-0002", Client: cl, Port: 5900}
	high := vnc
	high.EffectiveSeverity = checks.SeverityHigh
	deviceForward := forward("tcp-25-"+device.IP+"-", 0)
	deviceForward.Client = unifi.Client{IP: device.IP}
	gw := checks.Finding{CheckID: "UB-UNIFI-FW-WAN-GW", Client: unifi.Client{MAC: "fw:Rule"}}
	for _, tc := range []struct {
		name, id string
		tier     blast.Priority
		lane     blast.Lane
		f        checks.Finding
		covered  bool
	}{
		{"verify only", "act:verify:UB-0002:" + cl.MAC + ":tcp/5900", blast.P2, blast.LaneVerify, vnc, false},
		{"verify lane", "act:check:UB-0002:" + cl.MAC + ":5900", blast.P2, blast.LaneVerify, vnc, false},
		{"zero credit", "act:check:UB-0002:" + cl.MAC + ":5900", "", blast.LaneFixNow, vnc, false},
		{"high finding with medium action", "act:check:UB-0002:" + cl.MAC + ":5900", blast.P3, blast.LaneFixNow, high, false},
		{"high finding with low action", "act:check:UB-0002:" + cl.MAC + ":5900", blast.P4, blast.LaneFixNow, high, false},
		{"host check bundle", "act:check-host:UB-0002:" + cl.MAC, blast.P2, blast.LaneFixNow, high, true},
		{"lower priority host check bundle", "act:check-host:UB-0002:" + cl.MAC, blast.P3, blast.LaneReduceExposure, high, false},
		{"IPv6 infra bundle", "act:wan-service:02:00:00:00:00:06:tcp/8000", blast.P2, blast.LaneFixNow, forward("tcp-18000-18002-"+expanded+"-8000-8002", 0), true},
		{"high finding with high action", "act:check:UB-0002:" + cl.MAC + ":5900", blast.P2, blast.LaneFixNow, high, true},
		{"posture", "act:gateway-local:rule", blast.P2, blast.LaneFixNow, checks.Finding{CheckID: "UB-UNIFI-SSH-PASSWORD", Client: gw.Client}, false},
		{"WAN to gateway", "act:gateway-local:RULE", blast.P2, blast.LaneFixNow, gw, true},
		{"gateway routed", "act:gateway-routed:rule", blast.P2, blast.LaneFixNow, checks.Finding{CheckID: "UB-UNIFI-FW-WAN-LAN", Client: gw.Client}, true},
		{"switch routed", "act:switch-routed:rule", blast.P2, blast.LaneFixNow, checks.Finding{CheckID: "UB-UNIFI-FW-ISO-LEAK", Client: gw.Client}, true},
		{"forward ID", "act:wan-pf:HTTPS", blast.P1, blast.LaneFixNow, forward("https", 443), true},
		{"forward name", "act:wan-pf:WEB", blast.P1, blast.LaneFixNow, forward("tcp-8443-"+cl.IP+"-443", 443), true},
		{"duplicate name", "act:wan-pf:mail", blast.P2, blast.LaneFixNow, forward("tcp-25-"+cl.IP+"-", 0), false},
		{"duplicate name on other backend", "act:wan-pf:mail", blast.P2, blast.LaneFixNow, deviceForward, false},
		{"socket fallback", "act:wan-pf:" + device.IP + ":tcp/25", blast.P2, blast.LaneFixNow, forward("tcp-2525-"+device.IP+"-25,465", 0), true},
		{"omitted translated port", "act:wan-service:" + device.IP + ":tcp/25", blast.P2, blast.LaneFixNow, deviceForward, true},
		{"translated range", "act:wan-service:" + cl.IP + ":tcp/8443", blast.P2, blast.LaneFixNow, forward("tcp-8443-"+cl.IP+"-8000-8002", 0), false},
		{"untranslated range", "act:wan-pf:" + cl.IP + ":tcp/8000", blast.P2, blast.LaneFixNow, forward("tcp-8000-8002-"+cl.IP+"-", 0), true},
		{"translated IPv6 range", "act:wan-pf:2001:db8::a:tcp/8000", blast.P2, blast.LaneFixNow, forward("tcp-18000-18002-"+expanded+"-8000-8002", 0), true},
		{"canonical IPv6 bundle", "act:wan-service:2001:db8::a:tcp/8000", blast.P2, blast.LaneFixNow, forward("tcp-18000-18002-"+expanded+"-8000-8002", 0), true},
		{"device bundle", "act:wan-service:02:00:00:00:00:0b:tcp/25", blast.P2, blast.LaneFixNow, deviceForward, true},
		{"bundle by MAC", "act:wan-service:" + cl.MAC + ":tcp/443", blast.P1, blast.LaneFixNow, forward("https", 443), true},
		{"bundle by IP and translated port", "act:wan-service:" + cl.IP + ":udp/443", blast.P1, blast.LaneFixNow, forward("https", 0), true},
		{"different forward", "act:wan-service:" + cl.MAC + ":tcp/443", blast.P1, blast.LaneFixNow, forward("ssh", 22), false},
		{"different forward transport", "act:wan-service:" + cl.IP + ":udp/22", blast.P1, blast.LaneFixNow, forward("ssh", 22), false},
		{"TCP grant", "act:check:dns:2001:db8::a:53", blast.P2, blast.LaneFixNow, tcp, true},
		{"TCP socket", "act:check:dns:2001:db8::a:tcp/53", blast.P2, blast.LaneFixNow, tcp, true},
		{"UDP grant", "act:check:dns:2001:db8::a:53:udp", blast.P2, blast.LaneFixNow, dns, true},
		{"UDP socket", "act:check:dns:2001:db8::a:udp/53", blast.P2, blast.LaneFixNow, dns, true},
		{"different socket transport", "act:check:dns:2001:db8::a:53:udp", blast.P2, blast.LaneFixNow, tcp, false},
		{"different socket port", "act:check:dns:2001:db8::a:tcp/853", blast.P2, blast.LaneFixNow, tcp, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := risk.Diff{NewFindings: []checks.Finding{tc.f}, EscalatedFindings: []checks.Finding{tc.f}}
			rep := blast.Report{Actions: []blast.Action{{ID: tc.id, HighestTierReduced: tc.tier, Lane: tc.lane}}}
			unseeded := risk.State{ScoringVersion: risk.CurrentScoringVersion}
			ApplyBlastActionsToDiff(&d, &unseeded, snap, rep, nil, nil, true)
			if len(d.NewActions) != 0 || len(d.NewFindings) != 1 || len(d.EscalatedFindings) != 1 {
				t.Fatalf("initial seed changed alerts: %+v", d)
			}
			ApplyBlastActionsToDiff(&d, nil, snap, rep, nil, nil, true)
			if (len(d.NewFindings) == 0) != tc.covered || (len(d.EscalatedFindings) == 0) != tc.covered {
				t.Fatalf("covered = %t, diff = %+v", tc.covered, d)
			}
			if tc.f.EffectiveSeverity == checks.SeverityHigh && (!d.HasAlerts(checks.SeverityHigh) || !d.HasAlerts(checks.SeverityMedium)) {
				t.Fatalf("high finding lost webhook delivery: %+v", d)
			}
		})
	}
}

// TestServiceSettingBundleAlerts verifies that a newly emitted bundle covers
// its same-severity member findings without hiding higher-severity members,
// unrelated auth findings, or new findings joining an already-baselined bundle.
func TestServiceSettingBundleAlerts(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:0a"}
	kex := checks.Finding{CheckID: "NERVA-SSH-WEAK-KEX", Port: 22, Client: cl, EffectiveSeverity: checks.SeverityMedium}
	mac, auth, cipher := kex, kex, kex
	mac.CheckID, mac.EffectiveSeverity = "NERVA-SSH-WEAK-MAC", checks.SeverityHigh
	auth.CheckID, auth.Grants = "UB-SSH-NONE-AUTH", []checks.GrantSpec{{Effect: checks.GrantControl}}
	cipher.CheckID = "NERVA-SSH-WEAK-CIPHER"
	bundleID := "act:check-service:" + cl.MAC + ":tcp/22"
	rep := blast.Report{Actions: []blast.Action{{
		ID: bundleID, Lane: blast.LaneReduceExposure, HighestTierReduced: blast.P3,
		BundledActions: []string{
			"act:check:" + kex.CheckID + ":" + cl.MAC + ":tcp/22",
			"act:check:" + mac.CheckID + ":" + cl.MAC + ":tcp/22",
			"act:check:" + cipher.CheckID + ":" + cl.MAC + ":tcp/22",
		},
	}}}
	findings := []checks.Finding{kex, mac, auth}
	d := risk.Diff{NewFindings: slices.Clone(findings), EscalatedFindings: slices.Clone(findings)}
	ApplyBlastActionsToDiff(&d, nil, &unifi.Snapshot{Clients: []unifi.Client{cl}}, rep, nil, nil, true)
	for _, remaining := range [][]checks.Finding{d.NewFindings, d.EscalatedFindings} {
		if len(remaining) != 2 || remaining[0].CheckID != mac.CheckID || remaining[1].CheckID != auth.CheckID {
			t.Fatalf("findings after bundle alert = %+v", remaining)
		}
	}
	// When the bundle is already in the baseline at the same priority, a new
	// member finding must not be silently dropped by the unchanged bundle.
	prev := &risk.State{ScoringVersion: risk.CurrentScoringVersion, Actions: map[string]string{bundleID: "P3"}}
	d2 := risk.Diff{NewFindings: []checks.Finding{cipher}}
	ApplyBlastActionsToDiff(&d2, prev, &unifi.Snapshot{Clients: []unifi.Client{cl}}, rep, nil, nil, true)
	if len(d2.NewActions) != 0 || len(d2.NewFindings) != 1 || d2.NewFindings[0].CheckID != cipher.CheckID {
		t.Fatalf("unchanged bundle silenced new finding: %+v", d2)
	}
}

func TestPatchActionCoverageAtWebhookThreshold(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:0A", IPv6: []string{"2001:db8::A"}}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl}}
	patch := blast.Action{ID: "act:patch:CVE-1:" + strings.ToLower(cl.MAC), HighestTierReduced: blast.P1, Lane: blast.LaneFixNow}
	other := patch
	other.ID = "act:patch:CVE-1:192.0.2.2"
	rep := blast.Report{Actions: []blast.Action{patch, other}}
	high := risk.CVEAlert{CVEID: "cve-1", HostIP: "2001:DB8::a", Severity: checks.SeverityHigh}
	kev := high
	kev.KEV = true
	for _, tc := range []struct {
		name string
		tier blast.Priority
		cves []risk.CVEAlert
		keep bool
	}{
		{"higher priority than CVE", blast.P1, []risk.CVEAlert{high}, true},
		{"equal threshold", blast.P2, []risk.CVEAlert{high}, false},
		{"KEV promotion", blast.P1, []risk.CVEAlert{kev, high}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep.Actions[0].HighestTierReduced = tc.tier
			d := risk.Diff{NewCVEs: tc.cves}
			actions, seen, _, _, _, _ := ApplyBlastActionsToDiff(&d, nil, snap, rep, nil, nil, true)
			has := func(id string) bool {
				return slices.ContainsFunc(d.NewActions, func(a risk.ActionAlert) bool { return a.ID == id })
			}
			if has(patch.ID) != tc.keep || !has(other.ID) || actions[patch.ID] != string(tc.tier) {
				t.Fatalf("diff = %+v, actions = %v", d, actions)
			}
			if tc.tier == blast.P2 {
				prev := risk.State{ScoringVersion: risk.CurrentScoringVersion, Actions: actions, ActionLastSeen: seen}
				rep.Actions[0].HighestTierReduced = blast.P1
				ApplyBlastActionsToDiff(&d, &prev, snap, rep, nil, nil, true)
				if len(d.EscalatedActions) != 1 || d.EscalatedActions[0].ID != patch.ID || d.EscalatedActions[0].Previous != "P2" {
					t.Fatalf("patch exposure escalation = %+v", d)
				}
			}
		})
	}
	high.Product = "Web Server"
	bundle := "act:patch-product:web-server:" + strings.ToLower(cl.MAC)
	rep.Actions[0] = blast.Action{ID: bundle, HighestTierReduced: blast.P2, Lane: blast.LaneFixNow}
	d := risk.Diff{NewCVEs: []risk.CVEAlert{high}}
	ApplyBlastActionsToDiff(&d, nil, snap, rep, nil, nil, true)
	if len(d.NewActions) != 1 || d.NewActions[0].ID != other.ID || len(d.NewCVEs) != 1 {
		t.Fatal(d)
	}

}

func TestActionsPreventWebhookCoalescing(t *testing.T) {
	for _, d := range []risk.Diff{{NewActions: []risk.ActionAlert{{ID: "new"}}}, {EscalatedActions: []risk.ActionAlert{{ID: "escalated"}}}} {
		d.Events = []risk.AlertEvent{{Type: "event"}}
		if isLiveEventOnlyDiff(d) {
			t.Fatalf("action classified as event only: %+v", d)
		}
		d.Events, d.NewCVEs = nil, []risk.CVEAlert{{CVEID: "CVE-1"}}
		if isCVEOnlyDiff(d) {
			t.Fatalf("action classified as CVE only: %+v", d)
		}
	}
}

// TestOverrideWebhookDiff follows a previously reported CVE through acceptance,
// a restart, drift, and removal. Each return to the queue must alert exactly once.
func TestOverrideWebhookDiff(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:07", IP: "192.0.2.7"}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl}}
	match := cve.Match{Record: cve.Record{ID: "CVE-2026-1234", Severity: checks.SeverityHigh},
		Product: cve.Product{Label: "Example", Version: "1", HostIP: cl.IP}, Confidence: cve.ConfidenceExact}
	id := "act:patch:" + match.Record.ID + ":" + cl.MAC
	rules := []overrides.RiskOverride{{ID: id, Source: overrides.SourceConfig, Disposition: overrides.DispositionAccept}}
	prev := &risk.State{ScoringVersion: risk.CurrentScoringVersion, Actions: map[string]string{id: "P2"}, ExactCVEs: map[string]string{}}
	path := filepath.Join(t.TempDir(), "state.json")
	cycle := func(wantAlert bool) {
		t.Helper()
		report := blast.Report{Actions: []blast.Action{{ID: id, Lane: blast.LaneFixNow, HighestTierReduced: blast.P2}}}
		e := overrides.ApplyRisks(&report, prev, overrides.EvaluateInput{Merged: overrides.Merged{Risks: rules}, Snapshot: snap, CVEMatches: []cve.Match{match}})
		next := risk.BuildStateWithPrev(prev, snap, risk.Report{}, config.NetworkConfig{}, nil)
		var diff risk.Diff
		diff.NewCVEs, next.ExactCVEs, next.ExactCVELastSeen = diffExactCVEs(prev, snap, nil, []cve.Match{match}, nil)
		e.SuppressDiff(&diff, next, snap)
		next.Actions, next.ActionLastSeen, next.ActionPeakAt, next.CarriedActions, next.ActionAssets, next.KnownClientIPs = ApplyBlastActionsToDiff(&diff, prev, snap, report, nil, next, true)
		next.RiskOverrideBaselines = e.NextBaselines
		if diff.HasAlerts(checks.SeverityHigh) != wantAlert || (wantAlert && len(diff.NewCVEs) != 1) || len(diff.NewActions) != 0 {
			t.Fatalf("want alert=%t, got %+v", wantAlert, diff)
		}
		if err := risk.SaveState(path, next); err != nil {
			t.Fatal(err)
		}
		var err error
		prev, err = risk.LoadState(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(rules) > 0 && prev.RiskOverrideBaselines[overrides.RiskKey(id)].Version != "1" {
			t.Fatal("lost original version after restart")
		}
	}
	cycle(false)
	if len(prev.Actions) != 0 || prev.ExactCVEs == nil || len(prev.ExactCVEs) != 0 {
		t.Fatalf("suppressed keys survived: %+v", prev)
	}
	match.Product.Version = "2"
	cycle(true)
	cycle(false)
	match.Product.Version = "1"
	cycle(false)
	rules = nil
	cycle(true)
	cycle(false)
}

// TestOverrideFindingEvents checks the live publication path when an unresolved
// listener has a scored finding but no independently ranked remediation.
func TestOverrideFindingEvents(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://192.0.2.1", "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	cl := unifi.Client{MAC: "02:00:00:00:00:07", IP: "192.0.2.7"}
	id := "act:check:UB-0001:" + cl.MAC + ":23"
	cfg.Overrides.Risks = []config.RiskOverrideConfig{{ID: id, Disposition: "accept"}}
	eng, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	eng.snap = &unifi.Snapshot{Clients: []unifi.Client{cl}}
	eng.baselineComplete = true
	eng.prevRiskState = &risk.State{ScoringVersion: risk.CurrentScoringVersion}
	eng.profilesByMAC[clientKey(cl)] = probe.HostProfile{Client: cl}
	f := checks.Finding{CheckID: "UB-0001", Client: cl, Port: 23, ObservedIPs: []string{}}
	cycle := func(sev checks.Severity, wantEvents int, wantActive bool) {
		t.Helper()
		f.BaseSeverity = sev
		eng.findingsByMAC[clientKey(cl)] = []checks.Finding{f}
		eng.recomputeAndPublish(t.Context(), false, nil)
		count := 0
		for _, ev := range eng.Snapshot().Events {
			if ev.Type == "finding_new" && ev.IP == cl.IP && strings.Contains(ev.Summary, f.CheckID) {
				count++
			}
		}
		_, active := eng.prevRiskState.Findings[f.Key()]
		if count != wantEvents || active != wantActive {
			t.Fatalf("severity %s: %d live events, finding retained=%t", sev, count, active)
		}
	}
	cycle(checks.SeverityMedium, 0, false)
	cycle(checks.SeverityHigh, 1, true)
	cycle(checks.SeverityHigh, 1, true)
	cycle(checks.SeverityMedium, 1, false)
	cfg.Overrides.Risks = nil
	cycle(checks.SeverityMedium, 2, true)
}

// TestDeviceLockPolls follows a port through binding, replacement, a profile
// outage and recovery so only meaningful changes reach the activity feed.
func TestDeviceLockPolls(t *testing.T) {
	const sw, first, second = "00:00:5e:00:53:01", "00:00:5e:00:53:ab", "00:00:5e:00:53:cd"
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://192.0.2.1", "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	p := unifi.SwitchPort{PortIdx: 1, Name: "Camera", NativeNetworkName: "Cameras", TaggedVLANMgmt: "block_all", Enabled: true, Up: true, ProfileManaged: true, PortConfID: "camera"}
	snapshot := func(profilesOK bool) *unifi.Snapshot {
		return &unifi.Snapshot{Devices: []unifi.Device{{Type: "usw", MAC: sw, Name: "Switch", Ports: []unifi.SwitchPort{p}}},
			Visibility: &unifi.SiteVisibility{PortProfilesAvailable: profilesOK}}
	}
	e.snap = snapshot(true)
	e.lastPorts = snapshotPortStates(e.snap, cfg.Network)
	e.anomalies.Seed(e.snap, e.lastPorts, time.Now())
	poll := func(profilesOK bool, wantChange string) *Entity {
		t.Helper()
		lastID := e.eventSeq.Load()
		e.applySnapshotDelta(t.Context(), snapshot(profilesOK), time.Now())
		state := e.Snapshot()
		var events []LiveEvent
		for _, ev := range state.Events {
			if ev.ID > lastID && ev.Type == "port_config_changed" {
				events = append(events, ev)
			}
		}
		pid := portEntityID(sw, 1)
		if wantChange == "" {
			if len(events) != 0 {
				t.Fatalf("unexpected lock alert: %+v", events)
			}
		} else if len(events) != 1 || !strings.Contains(events[0].Summary, "lock="+wantChange) || events[0].SubjectID != pid {
			t.Fatalf("lock change %q: %+v", wantChange, events)
		}
		return state.View.Entities[pid]
	}
	p.PortSecurityEnabled = true
	poll(true, "off->on")
	p.PortSecurityEnabled, p.TrustedPortMAC = false, first
	poll(true, "on->unifi("+first+")")
	p.TrustedPortStatus = "trusted"
	if pe := poll(true, ""); pe.TrustedPortStatus != "trusted" {
		t.Fatalf("missing runtime status in dashboard: %+v", pe)
	}
	p.TrustedPortStatus = "untrusted"
	pe := poll(true, "unifi("+first+")->unifi("+first+", untrusted)")
	if pe.State != VerdictExposed || pe.MaxSeverity != "critical" {
		t.Fatalf("missing mismatch finding on port: %+v", pe)
	}
	poll(true, "")
	p.TrustedPortStatus = ""
	if pe := poll(false, ""); pe.TrustedPortStatus != "" || pe.State == VerdictExposed {
		t.Fatalf("stale mismatch during profile outage: %+v", pe)
	}
	// The binding was removed while the newly assigned profile is unavailable.
	p.TrustedPortMAC, p.PortConfID = "", "replacement"
	p.PortSecurityUnknown = true
	if pe := poll(false, "unifi("+first+")->unknown"); pe.TrustedPortMAC != "" || pe.PortSecurity {
		t.Fatalf("removed lock survived profile outage: %+v", pe)
	}
	p.TrustedPortMAC = second
	p.PortSecurityUnknown = false
	if pe := poll(false, "unknown->unifi("+second+")"); pe.TrustedPortStatus != "" {
		t.Fatalf("new device inherited previous device's status: %+v", pe)
	}
	p.TrustedPortStatus = "untrusted"
	poll(true, "unifi("+second+")->unifi("+second+", untrusted)")
	p.TrustedPortStatus = "trusted"
	if pe := poll(true, "unifi("+second+", untrusted)->unifi("+second+")"); pe.State != VerdictOK {
		t.Fatalf("mismatch finding survived recovery: %+v", pe)
	}
	p.Up, p.TrustedPortStatus = false, "untrusted"
	poll(true, "")
	p.TrustedPortMAC, p.TrustedPortStatus = "", ""
	poll(true, "unifi("+second+", untrusted)->off")
}

// TestSwitchPortPosturePolls checks the published peer verdict and physical port
// findings when only one port changes between polls, before a full reconciliation.
func TestSwitchPortPosturePolls(t *testing.T) {
	const sw, camera = "00:00:5e:00:53:01", "00:00:5e:00:53:02"
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://controller.example", "test"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	cfg.Network.IsolatedVLANs = []string{"IoT"}
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	p := unifi.SwitchPort{PortIdx: 1, Name: "Outdoor Camera", Up: true, Enabled: true, Isolation: true, MACTableCount: 1,
		NativeNetworkName: "IoT", Forward: "native", STPPortMode: new(true), TrustedPortMAC: camera}
	snapshot := func() *unifi.Snapshot {
		return &unifi.Snapshot{
			Networks: []unifi.Network{{ID: "main", Name: "Default", Purpose: "corporate", ZoneName: "Internal"},
				{ID: "iot", Name: "IoT", Purpose: "corporate", ZoneName: "IoT", IsolationEnabled: true}},
			Devices: []unifi.Device{{MAC: sw, Type: "usw", Name: "Switch", Ports: []unifi.SwitchPort{p, {PortIdx: 2, Up: true, Enabled: true, Isolation: true}}}},
			Clients: []unifi.Client{{MAC: camera, IP: "192.0.2.2", NetworkName: "IoT", IsWired: true, SwitchMAC: sw, SwitchPort: 1},
				{MAC: "00:00:5e:00:53:03", IP: "192.0.2.3", NetworkName: "IoT", IsWired: true, SwitchMAC: sw, SwitchPort: 2}},
			SwitchACLCoverage: &unifi.SwitchACLCoverage{Status: "complete"},
		}
	}
	poll := func() { e.applySnapshotDelta(t.Context(), snapshot(), time.Now()) }
	poll()
	checkPeer := func(want risk.IsolationVerdict) {
		t.Helper()
		for _, cell := range e.Snapshot().Report.Isolation.Cells {
			if cell.SourceNetwork == "IoT" && cell.PathKind == "wired-same-vlan" {
				if cell.Verdict != want {
					t.Errorf("published wired peer verdict = %s, want %s", cell.Verdict, want)
				}
				return
			}
		}
		t.Fatal("missing IoT wired peer verdict")
	}
	checkPeer(risk.IsolationBlockedOK)
	p.Isolation = false
	poll()
	checkPeer(risk.IsolationViolation)
	open := e.Snapshot().View
	poll()
	checkPeer(risk.IsolationViolation)
	if e.Snapshot().View != open {
		t.Error("identical open poll republished posture")
	}
	p.Isolation = true
	poll()
	checkPeer(risk.IsolationBlockedOK)
	e.recomputeAndPublish(t.Context(), true, nil)
	var edits []string
	for _, ev := range e.Snapshot().Events {
		if ev.Type == "port_config_changed" && ev.SubjectID == portEntityID(sw, 1) {
			edits = append(edits, ev.Summary)
		}
	}
	if len(edits) != 2 || !strings.Contains(edits[1], "isolation=true->false") || !strings.Contains(edits[0], "isolation=false->true") {
		t.Errorf("expected the exposure and restoration in activity, got %v", edits)
	}
	p.IsolationUnknown = true
	poll()
	checkPeer(risk.IsolationUnknown)
	p.IsolationUnknown = false
	poll()
	checkPeer(risk.IsolationBlockedOK)

	base := p
	for _, tc := range []struct {
		id   string
		edit func()
	}{
		{"UB-UNIFI-PORT-STP-DISABLED", func() { p.STPPortMode = new(false) }},
		{"UB-UNIFI-PORT-VOICE-VLAN", func() { p.VoiceNetworkID = "main" }},
		{"UB-UNIFI-PORT-MIRROR", func() { p.OpMode, p.MirrorPortIdx = "mirror", 2 }},
		{"UB-UNIFI-PORT-MAC-MISMATCH", func() { p.PortSecurityEnabled, p.PortSecurityMACs = true, []string{"00:00:5e:00:53:ff"} }},
		{"UB-UNIFI-PORT-STP-BLOCKED", func() { p.STPState = "blocking" }},
		{"UB-UNIFI-PORT-EXT-MULTI-MAC", func() { p.MACTableCount++ }},
	} {
		for _, active := range []bool{true, false} {
			p = base
			if active {
				tc.edit()
			}
			poll()
			if found := slices.ContainsFunc(e.Snapshot().Report.Findings, func(f checks.Finding) bool {
				return f.CheckID == tc.id && f.Port == p.PortIdx
			}); found != active {
				t.Errorf("published %s = %t, want %t", tc.id, found, active)
			}
		}
	}
	before := e.Snapshot().View
	p.RXErrors, p.TXDropped, p.STPStateChanges, p.PoEPowerWatts = 3, 9, 7, 4.2
	poll()
	if e.Snapshot().View != before {
		t.Error("routine port counters republished posture")
	}
	p.PoEMode = "auto"
	poll()
	if e.Snapshot().View == before || e.Snapshot().Report.SwitchPorts[0].Ports[0].PoEMode != "auto" {
		t.Error("configured PoE mode did not reach the published report")
	}

	t.Run("link-only detail", func(t *testing.T) {
		const sites = "/proxy/network/integration/v1/sites"
		var partial, down, stp, missingProfiles, missingNetworks, clearTags atomic.Bool
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case sites:
				io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`)
			case sites + "/site/devices":
				fmt.Fprintf(w, `{"count":1,"totalCount":1,"data":[{"id":"sw","model":"USW","macAddress":%q}]}`, sw)
			case sites + "/site/networks":
				io.WriteString(w, `{"count":2,"totalCount":2,"data":[{"id":"uuid","name":"Guest","vlanId":10},{"id":"iot-id","name":"IoT","vlanId":20}]}`)
			case "/proxy/network/api/s/default/rest/networkconf":
				if missingNetworks.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				io.WriteString(w, `{"data":[{"_id":"legacy","external_id":"uuid","name":"Guest","vlan":10},{"_id":"iot","external_id":"iot-id","name":"IoT","vlan":20}]}`)
			case sites + "/site/devices/sw":
				state := "UP"
				if down.Load() {
					state = "DOWN"
				}
				fmt.Fprintf(w, `{"id":"sw","interfaces":{"ports":[{"idx":1,"state":%q}]}}`, state)
			case "/proxy/network/api/s/default/stat/device":
				if partial.Load() {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				fmt.Fprintf(w, `{"data":[{"mac":%q,"type":"usw","port_table":[{"port_idx":1,"up":true,"isolation":true,"op_mode":"switch",
					"native_networkconf_id":"iot","voice_networkconf_id":"voice","portconf_id":"guest"}]}]}`, sw)
			case "/proxy/network/api/s/default/rest/portconf":
				if down.Load() || missingProfiles.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				tags := `["legacy"]`
				if clearTags.Load() {
					tags = `[]`
				}
				fmt.Fprintf(w, `{"data":[{"_id":"guest","forward":"customize","tagged_networkconf_ids":%s,"stp_port_mode":%t}]}`, tags, stp.Load())
			default:
				io.WriteString(w, `{"count":0,"totalCount":0,"data":[]}`)
			}
		}))
		defer srv.Close()
		cfg := config.Default()
		cfg.UniFi.URL, cfg.UniFi.APIKey = srv.URL, "test"
		cfg.UniFi.InsecureSkipVerify = true
		cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
		e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
		if err != nil {
			t.Fatal(err)
		}
		observe := func(full bool, wantEdit, wantLink string) {
			t.Helper()
			// unifi.Controller caches a 403, so a new session per poll sees current permissions
			e.ctrl, err = unifi.New(cfg.UniFi)
			if err != nil {
				t.Fatal(err)
			}
			lastID := e.eventSeq.Load()
			if full {
				if err := e.runFullScan(t.Context(), "reconcile"); err != nil {
					t.Fatal(err)
				}
			} else {
				s, err := e.ctrl.FetchSnapshot(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				e.applySnapshotDelta(t.Context(), s, s.CollectedAt)
			}
			state := e.Snapshot()
			if len(state.Report.SwitchPorts) != 1 || len(state.Report.SwitchPorts[0].Ports) != 1 {
				t.Fatalf("partial=%t: missing physical port in report", partial.Load())
			}
			port := state.Report.SwitchPorts[0].Ports[0]
			if port.IsolationUnknown != partial.Load() || port.Isolation == partial.Load() || port.Up == down.Load() {
				t.Fatalf("partial=%t down=%t: published port %+v", partial.Load(), down.Load(), port)
			}
			if partial.Load() && (port.NativeVLAN != "" || port.OpMode != "" || !port.PortSecurityUnknown || port.TaggedPolicy != "unknown") {
				t.Errorf("link-only row published unconfirmed settings: %+v", port)
			}
			var edits, links []string
			for _, ev := range state.Events {
				if ev.ID > lastID && ev.SubjectID == portEntityID(sw, 1) {
					switch ev.Type {
					case "port_config_changed":
						_, edit, _ := strings.Cut(ev.Summary, "): ")
						edits = append(edits, edit)
					case "port_link_down", "port_link_up":
						links = append(links, ev.Type)
					}
				}
			}
			if strings.Join(edits, "/") != wantEdit || strings.Join(links, "/") != wantLink {
				t.Errorf("full=%t partial=%t: edits %q, links %q; want %q and %q", full, partial.Load(), edits, links, wantEdit, wantLink)
			}
		}
		observe(true, "", "")
		partial.Store(true)
		down.Store(true)
		observe(false, "", "port_link_down")
		down.Store(false)
		observe(false, "", "port_link_up")
		partial.Store(false)
		observe(false, "", "")
		partial.Store(true)
		observe(true, "", "")
		partial.Store(false)
		stp.Store(true)
		observe(false, "STP setting changed", "")
		partial.Store(true)
		observe(false, "", "")
		partial.Store(false)
		stp.Store(false)
		observe(true, "STP setting changed", "")
		observe(false, "", "")
		missingNetworks.Store(true)
		observe(false, "", "")
		missingNetworks.Store(false)
		observe(false, "", "")
		missingProfiles.Store(true)
		observe(false, "", "")
		missingProfiles.Store(false)
		observe(false, "", "")
		missingProfiles.Store(true)
		observe(false, "", "")
		stp.Store(true)
		missingProfiles.Store(false)
		observe(false, "STP setting changed", "")
		missingNetworks.Store(true)
		clearTags.Store(true)
		stp.Store(false)
		observe(false, "STP setting changed", "")
		missingNetworks.Store(false)
		observe(false, "VLAN membership changed", "")
		observe(false, "", "")
	})
}

// TestAggregateLinkEvents keeps member transitions informational on outdoor
// access ports while retaining the higher severity of a physical feeder.
func TestAggregateLinkEvents(t *testing.T) {
	const sw = "00:00:5e:00:53:01"
	e := NewDemoEngineForTest(t)
	e.cfg.Network.PhysicalPorts = []config.PhysicalPortRule{
		{Device: sw, Port: 1, Zone: "external"}, {Device: sw, Port: 2, Zone: "external_uplink"},
	}
	snapshot := func(up bool) *unifi.Snapshot {
		return &unifi.Snapshot{Devices: []unifi.Device{{MAC: sw, Name: "Switch", Type: "usw",
			Ports: []unifi.SwitchPort{{PortIdx: 1, Enabled: true, IsLAGMember: true, Up: up}, {PortIdx: 2, Enabled: true, IsLAGMember: true, Up: up}}}}}
	}
	e.snap = snapshot(false)
	e.lastPorts = snapshotPortStates(e.snap, e.cfg.Network)
	for _, up := range []bool{true, false} {
		start := e.eventSeq.Load()
		e.applySnapshotDelta(t.Context(), snapshot(up), time.Now())
		events := map[string]string{}
		for _, ev := range e.Snapshot().Events {
			if ev.ID > start && (ev.Type == "port_link_up" || ev.Type == "port_link_down") {
				events[ev.SubjectID] = ev.Severity
			}
		}
		feeder := "high"
		if up {
			feeder = "critical"
		}
		if events[portEntityID(sw, 1)] != "info" || events[portEntityID(sw, 2)] != feeder {
			t.Fatalf("link up=%t: %v", up, events)
		}
	}
}

// TestWirelessCollectionOutage follows complete, failed and recovered polls through
// the collector and the engine so an optional feed cannot replace a live baseline.
func TestWirelessCollectionOutage(t *testing.T) {
	const base = "/proxy/network/integration/v1/sites"
	for _, tc := range []struct {
		name        string
		integration bool
	}{{"transient legacy failure", false}, {"incomplete Integration broadcasts", true}} {
		t.Run(tc.name, func(t *testing.T) {
			var outage atomic.Bool
			mux := http.NewServeMux()
			page := func(w http.ResponseWriter, rows ...string) {
				fmt.Fprintf(w, `{"offset":0,"count":%d,"totalCount":%d,"data":[%s]}`, len(rows), len(rows), strings.Join(rows, ","))
			}
			mux.HandleFunc(base, func(w http.ResponseWriter, r *http.Request) { page(w, `{"id":"site","internalReference":"default"}`) })
			mux.HandleFunc(base+"/site/", func(w http.ResponseWriter, r *http.Request) { page(w) })
			mux.HandleFunc(base+"/site/devices", func(w http.ResponseWriter, r *http.Request) {
				page(w, `{"id":"sw","macAddress":"02:00:00:00:00:01","model":"USW"}`)
			})
			mux.HandleFunc(base+"/site/devices/sw", func(w http.ResponseWriter, r *http.Request) {
				t.Error("device detail requested during a transient outage")
				io.WriteString(w, `{"id":"sw","interfaces":{"ports":[{"idx":1,"state":"UP"},{"idx":2,"state":"UP"}]}}`)
			})
			mux.HandleFunc("/proxy/network/api/s/default/stat/device", func(w http.ResponseWriter, r *http.Request) {
				if !tc.integration && outage.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				io.WriteString(w, `{"data":[{"mac":"02:00:00:00:00:01","type":"usw","port_table":[{"port_idx":1,"up":true,"port_security_enabled":true},{"port_idx":2,"up":true,"port_security_enabled":true}]}]}`)
			})
			mux.HandleFunc("/proxy/network/api/s/default/rest/wlanconf", func(w http.ResponseWriter, r *http.Request) {
				switch {
				case tc.integration:
					w.WriteHeader(http.StatusForbidden)
				case outage.Load():
					w.WriteHeader(http.StatusServiceUnavailable)
				default:
					io.WriteString(w, `{"data":[{"_id":"legacy-a","external_id":"a","name":"Office","enabled":true,"security":"wpapsk","wpa_mode":"wpa1"},{"_id":"legacy-b","external_id":"b","name":"Other","enabled":true,"security":"wpapsk","wpa_enc":"tkip"}]}`)
				}
			})
			mux.HandleFunc(base+"/site/wifi/broadcasts", func(w http.ResponseWriter, r *http.Request) {
				if !tc.integration {
					t.Error("broadcast fallback requested during a transient outage")
				}
				page(w, `{"id":"a","name":"Office","enabled":true}`, `{"id":"b","name":"Other","enabled":true}`)
			})
			mux.HandleFunc(base+"/site/wifi/broadcasts/", func(w http.ResponseWriter, r *http.Request) {
				id := strings.TrimPrefix(r.URL.Path, base+"/site/wifi/broadcasts/")
				if id == "b" && outage.Load() {
					io.WriteString(w, `{"id":"b","securityConfiguration":{"type":"OPEN"}}`)
					return
				}
				fmt.Fprintf(w, `{"id":%q,"clientIsolationEnabled":true,"securityConfiguration":{"type":"WPA2_PERSONAL"}}`, id)
			})
			srv := httptest.NewTLSServer(mux)
			defer srv.Close()
			cfg := config.Default()
			cfg.UniFi.URL, cfg.UniFi.APIKey = srv.URL, "test"
			cfg.UniFi.InsecureSkipVerify = true
			cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
			e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
			if err != nil {
				t.Fatal(err)
			}
			fetch := func() *unifi.Snapshot {
				t.Helper()
				s, err := e.ctrl.FetchSnapshot(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			first := fetch()
			if !first.Visibility.WLANsAvailable || len(first.WLANs) != 2 || len(first.Devices) != 1 || len(first.Devices[0].Ports) != 2 {
				t.Fatal("missing initial inventory")
			}
			if !tc.integration && (first.WLANs[0].ID != "legacy-a" || first.WLANs[1].ID != "legacy-b" || first.WLANs[0].EffectiveSecurityClass() != "wpa1" || first.WLANs[1].EffectiveSecurityClass() != "wpa2-tkip") {
				t.Fatal(first.WLANs)
			}
			e.snap = first
			e.lastPorts = snapshotPortStates(first, cfg.Network)
			e.anomalies.Seed(first, e.lastPorts, time.Now())
			for _, failed := range []bool{true, false} {
				outage.Store(failed)
				next := fetch()
				if next.Visibility.WLANsAvailable == failed || failed && next.WLANs != nil {
					t.Fatalf("invalid collection during outage=%v: %+v", failed, next.WLANs)
				}
				if failed {
					startup := newAnomalyTracker()
					startup.Seed(next, nil, time.Now())
					if startup.lastWLANSig != "" {
						t.Fatal("seeded an incomplete startup WLAN baseline")
					}
					if !tc.integration && len(next.Devices[0].Ports) != 0 {
						t.Fatal("transient outage synthesized switch ports")
					}
				}
				e.applySnapshotDelta(t.Context(), next, time.Now())
				if !reflect.DeepEqual(e.snap.WLANs, first.WLANs) {
					t.Fatalf("WLAN inventory changed during outage=%v: %+v", failed, e.snap.WLANs)
				}
				for _, ev := range e.Snapshot().Events {
					if ev.Type == "port_config_changed" || ev.Type == "config_drift" {
						t.Fatalf("outage=%v: %+v", failed, ev)
					}
				}
			}
		})
	}
}

// TestClassicForwardPollLifecycle checks the published coverage and risk baseline across a missed read.
func TestClassicForwardPollLifecycle(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://127.0.0.1", "fixture"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	e.notifier = nil
	rule := unifi.PortForward{ID: "rdp", Name: "Remote desktop", Enabled: true, Proto: "tcp", FwdIP: "192.0.2.9", FwdPort: "3389", DstPort: "3389"}
	var nat []unifi.NATRule
	poll := func(available bool, rows ...unifi.PortForward) {
		s := &unifi.Snapshot{PortForwards: rows, NATRules: nat, Visibility: &unifi.SiteVisibility{NATRulesAvailable: true, PortForwardsAvailable: available, GatewayPoliciesAvailable: true},
			Networks: []unifi.Network{{ID: "lan", Name: "Main", ZoneName: "Internal", Purpose: "corporate", Subnet: "192.0.2.1/24"}},
			Clients:  []unifi.Client{{MAC: "02:00:00:00:00:09", IP: "192.0.2.9", Name: "Desktop", NetworkName: "Main"}}}
		if !available {
			s.Visibility.MissingFeeds = []string{"port-forwards (HTTP 503)"}
		}
		e.applySnapshotDelta(t.Context(), s, time.Now())
	}
	poll(true, rule)
	e.recomputeAndPublish(t.Context(), true, nil)
	const action = "act:wan-pf:rdp"
	if e.prevRiskState.Actions[action] != "P1" {
		t.Fatalf("initial forward action priority: %q", e.prevRiskState.Actions[action])
	}
	poll(false)
	if e.Snapshot().View.Visibility.PortForwardsAvailable {
		t.Error("published classic forward coverage remains available after a missed read")
	}
	e.recomputeAndPublish(t.Context(), false, nil)
	if len(e.prevRiskState.PortForwards) != 1 || len(e.Snapshot().Report.WANSurface) != 1 || e.prevRiskState.Actions[action] != "P1" {
		t.Errorf("recompute discarded the last known forward or its action: %v, %v", e.prevRiskState.PortForwards, e.prevRiskState.Actions)
	}
	poll(true, rule)
	e.recomputeAndPublish(t.Context(), false, nil)
	if !e.Snapshot().View.Visibility.PortForwardsAvailable || slices.ContainsFunc(e.Snapshot().Events, func(ev LiveEvent) bool {
		return ev.Type == "port_forward_added" || ev.Type == "port_forward_removed" || ev.Type == "finding_new" && strings.Contains(ev.Summary, "UB-UNIFI-PORTFWD")
	}) {
		t.Errorf("unchanged forward after recovery: %+v", e.Snapshot().Events)
	}
	poll(true)
	if len(e.prevRiskState.PortForwards) != 0 || e.prevRiskState.Actions[action] != "" || len(e.Snapshot().Report.WANSurface) != 0 || !slices.ContainsFunc(e.Snapshot().Events, func(ev LiveEvent) bool {
		return ev.Type == "port_forward_removed"
	}) {
		t.Error("authoritative empty table did not remove the forward")
	}

	// Expose the same service through the independently readable DNAT table
	const dnat = "act:wan-pf:dnat:rdp"
	nat = []unifi.NATRule{{Type: "DNAT", WANIngress: new(true), PortForward: rule}}
	poll(true)
	seen, peak := e.prevRiskState.ActionLastSeen[dnat], e.prevRiskState.ActionPeakAt[dnat]
	if e.prevRiskState.Actions[dnat] != "P1" || seen.IsZero() || peak.IsZero() {
		t.Fatal("missing initial DNAT action", e.prevRiskState.Actions)
	}
	poll(false)
	e.recomputeAndPublish(t.Context(), false, nil)
	if e.prevRiskState.Actions[dnat] != "P1" || !e.prevRiskState.ActionLastSeen[dnat].Equal(seen) || !e.prevRiskState.ActionPeakAt[dnat].Equal(peak) {
		t.Error("recompute dropped or refreshed the known DNAT action during a classic outage")
	}
	nat = nil
	poll(false)
	if e.prevRiskState.Actions[dnat] != "" || len(e.Snapshot().Report.WANSurface) != 0 {
		t.Error("classic outage masked an authoritative DNAT removal")
	}
}

// TestNATPollLifecycle exercises publication and event baselines through an outage,
// a scope edit and an authoritative empty response.
func TestNATPollLifecycle(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://192.0.2.1", "fixture"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	rule := unifi.NATRule{Type: "DNAT", PortForward: unifi.PortForward{ID: "svc", Name: "App", Enabled: true, Proto: "tcp", FwdIP: "192.0.2.9", DstPort: "443", FwdPort: "8443"}}
	now := time.Now()
	poll := func(ok bool, rules ...unifi.NATRule) StateSnapshot {
		t.Helper()
		s := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: ok}, NATRules: rules}
		e.applySnapshotDelta(t.Context(), s, now)
		return e.Snapshot()
	}
	poll(true)
	count := func(st StateSnapshot, kind string) int {
		var n int
		for _, ev := range st.Events {
			if ev.Type == kind {
				n++
			}
		}
		return n
	}
	added := poll(true, rule)
	if count(added, "port_forward_added") != 1 || len(added.Report.WANSurface) != 1 {
		t.Fatal(added.Events)
	}
	for _, outage := range []bool{true, true, false} {
		var state StateSnapshot
		if outage {
			state = poll(false)
		} else {
			state = poll(true, rule)
		}
		if len(state.Report.WANSurface) != 1 || !state.View.Visibility.NATRulesAvailable || count(state, "policy_changed") != 1 || count(state, "port_forward_removed") != 0 {
			t.Fatalf("outage=%v, events=%v, visibility=%+v", outage, state.Events, state.View.Visibility)
		}
	}
	now = now.Add(14 * time.Minute)
	if !poll(false).View.Visibility.NATRulesAvailable {
		t.Fatal("NAT cache expired early")
	}
	now = now.Add(time.Minute)
	stale := poll(false)
	if stale.View.Visibility.NATRulesAvailable || len(stale.Report.WANSurface) != 1 || count(stale, "port_forward_removed") != 0 {
		t.Fatal(stale.View.Visibility, stale.Report.WANSurface)
	}
	rule.Interface = "wan2"
	rule.DestinationIP = "203.0.113.5"
	edit := poll(true, rule)
	if count(edit, "policy_changed") != 2 || count(edit, "port_forward_added") != 1 || edit.Report.WANSurface[0].Forward.Interface != "wan2" {
		t.Fatal(edit.Events)
	}
	removed := poll(true)
	if len(removed.Report.WANSurface) != 0 || count(removed, "port_forward_removed") != 1 {
		t.Fatal(removed.Events)
	}
}

// TestForwardSignature checks edits that keep the rule name and socket tuple intact.
func TestForwardSignature(t *testing.T) {
	f := unifi.PortForward{ID: "rule", Enabled: true}
	base := portForwardSignature([]unifi.PortForward{f})
	for _, edit := range []func(*unifi.PortForward){
		func(p *unifi.PortForward) { p.Kind = "dnat" }, func(p *unifi.PortForward) { p.Interface = "wan2" },
		func(p *unifi.PortForward) { p.DestinationIP = "203.0.113.2" }, func(p *unifi.PortForward) { p.IPVersion = "ipv6" },
		func(p *unifi.PortForward) { p.SourceUnknown = true }, func(p *unifi.PortForward) { p.TargetUnknown = true }, func(p *unifi.PortForward) { p.AllPorts = true },
	} {
		changed := f
		edit(&changed)
		if portForwardSignature([]unifi.PortForward{changed}) == base {
			t.Fatal(changed)
		}
	}
}

// TestNetworkEnrichmentOutage keeps UPnP severity and listener scope tied to stable VLAN IDs.
func TestNetworkEnrichmentOutage(t *testing.T) {
	cl := unifi.Client{IP: "10.0.0.53", NetworkID: "office"}
	prev := &unifi.Snapshot{Networks: []unifi.Network{{ID: "iot", UPnPLanEnabled: new(false)}, {ID: "office", Name: "Old name", UPnPLanEnabled: new(false)}}}
	var e Engine
	e.adoptSnapshotLocked(prev, time.Now())
	next := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{SettingsAvailable: true, GatewayPoliciesAvailable: true, PortForwardsAvailable: true, NATRulesAvailable: true, MissingFeeds: []string{"network-enrichment (unavailable)"}},
		SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabled: true},
		Networks:         []unifi.Network{{ID: "office", Name: "Office", ZoneName: "Internal"}, {ID: "iot", UPnPLanEnabled: new(false)}},
		Clients:          []unifi.Client{cl}}
	e.adoptSnapshotLocked(next, time.Now())
	if got := next.Networks[0].UPnPLanEnabled; got == nil || *got {
		t.Fatal(next.Networks)
	}
	_, fs, _ := risk.AnalyzeUniFiPosture(next, nil, nil)
	i := slices.IndexFunc(fs, func(f checks.Finding) bool { return f.CheckID == "UB-UNIFI-UPNP-ENABLED" })
	if i < 0 || fs[i].EffectiveSeverity != checks.SeverityLow {
		t.Fatal(fs)
	}
	if got := risk.NewOracle(next, config.NetworkConfig{}).ListenerWAN(cl, cl.IP, "udp", 53); got != "deny" {
		t.Fatal(got)
	}
}

// TestGuestPolicyAndInventoryPolls follows outages, explicit removal, and a built-in rule edit through watch adoption.
func TestGuestPolicyAndInventoryPolls(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://192.0.2.1", "fixture"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	pre := unifi.FirewallPolicy{ID: "pre", Name: "Pre-Authorization Allowances", Origin: "SYSTEM_DEFINED", Enabled: true, Action: "ALLOW",
		Source: unifi.PolicyEndpoint{ZoneName: "Hotspot", AnyPort: true, AnyTarget: true}, Destination: unifi.PolicyEndpoint{ZoneName: "External", AnyPort: true, AnyTarget: true}}
	post := pre
	post.ID, post.Name, post.Action, post.IPVersion = "post", "Post-Authorization Restrictions", "BLOCK", "ipv4"
	fresh := func() *unifi.Snapshot {
		return &unifi.Snapshot{Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true},
			FirewallPolicies: []unifi.FirewallPolicy{pre, post}}
	}
	initial := fresh()
	initial.Visibility.SettingsAvailable = true
	initial.SecuritySettings = &unifi.SiteSecuritySettings{GuestAccessPresent: true, GuestPortalEnabled: true, GuestPreAuthSubnets: []string{"192.168.0.0/16"}, GuestRestrictedSubnets: []string{"198.51.100.0/24"}}
	initial.Visibility.ActiveTrafficRules, initial.Visibility.ActiveTrafficAllowRules = 3, 1
	initial.Visibility.ActiveTrafficRoutes, initial.Visibility.ActiveObjectPolicies, initial.Visibility.ActiveLegacyFirewallRules = 2, 4, 5
	unifi.SyncGuestAccessPolicies(initial)
	now := time.Now()
	initial.CollectedAt = now
	e.adoptSnapshotLocked(initial, now)
	e.anomalies.Seed(initial, nil, now)
	e.updatePolicyBaseline(initial)
	e.recomputeAndPublish(t.Context(), false, nil)
	report := e.Snapshot().Report
	broad := func(f checks.Finding) bool { return f.CheckID == "UB-UNIFI-GUEST-PREAUTH-BROAD" }
	i := slices.IndexFunc(report.Findings, broad)
	if i < 0 {
		t.Fatal("missing initial broad guest allowance")
	}
	key := risk.StateFindingKey(report.Findings[i])
	baseline := risk.BuildState(initial, report, cfg.Network)
	for _, elapsed := range []time.Duration{time.Minute, 15 * time.Minute, 72 * time.Hour} {
		outage := fresh()
		outage.CollectedAt = now.Add(elapsed)
		outage.Visibility.MissingFeeds = []string{"trafficrules (HTTP 503)", "object-oriented-network-configs (HTTP 503)", "firewallrule (HTTP 503)"}
		unifi.SyncGuestAccessPolicies(outage)
		before := e.Snapshot().UpdatedAt
		e.applySnapshotDelta(t.Context(), outage, outage.CollectedAt)
		state := e.Snapshot()
		if elapsed == 15*time.Minute && !state.UpdatedAt.After(before) {
			t.Error("guest rules expired without a new report")
		}
		if stale := elapsed >= 15*time.Minute; (outage.FirewallPolicies[0].UnsupportedReason == "guest_access settings unavailable") != stale ||
			(outage.FirewallPolicies[1].UnsupportedReason == "guest_access settings unavailable") != stale ||
			slices.Contains(outage.FirewallPolicies[1].Destination.IPs, "198.51.100.0/24") == stale {
			t.Errorf("elapsed %s: guest policies %+v", elapsed, outage.FirewallPolicies)
		}
		diff := risk.ComputeDiff(baseline, outage, state.Report, cfg.Network)
		active, resolved := slices.ContainsFunc(state.Report.Findings, broad), slices.Contains(diff.ResolvedKeys, key)
		if !active || resolved || !state.Report.UniFiPosture.Settings.GuestPortalEnabled {
			t.Errorf("after %s without settings: broad guest allowance active=%t, resolved=%t, portal enabled=%t", elapsed, active, resolved, state.Report.UniFiPosture.Settings.GuestPortalEnabled)
		}
		v := state.View.Visibility
		if v.ActiveTrafficRules != 3 || v.ActiveTrafficAllowRules != 1 || v.ActiveTrafficRoutes != 0 || v.ActiveObjectPolicies != 4 || v.ActiveLegacyFirewallRules != 5 {
			t.Fatal(v)
		}
		if len(outage.FirewallPolicies) != 2 || firewallPolicySignature(outage.FirewallPolicies) != firewallPolicySignature(initial.FirewallPolicies) {
			t.Fatal(outage.FirewallPolicies)
		}
		for _, title := range []string{"UniFi Traffic Rules: 3 active", "Object-Oriented Network policies: 4 active", "Legacy firewall rules: 5 active"} {
			if !slices.ContainsFunc(state.Report.PostureNotes, func(n risk.PostureNote) bool { return n.Title == title }) {
				t.Error("missing note", title)
			}
		}
		if slices.ContainsFunc(state.Events, func(ev LiveEvent) bool { return ev.Type == "policy_changed" || ev.Type == "config_drift" }) {
			t.Fatal(state.Events)
		}
	}
	recovered := fresh()
	recovered.SecuritySettings = initial.SecuritySettings
	recovered.Visibility.SettingsAvailable = true
	unifi.SyncGuestAccessPolicies(recovered)
	e.applySnapshotDelta(t.Context(), recovered, now)
	if state := e.Snapshot(); state.View.Visibility.ActiveTrafficRules != 0 || slices.ContainsFunc(state.Report.PostureNotes, func(n risk.PostureNote) bool { return strings.HasPrefix(n.Title, "UniFi Traffic Rules:") }) {
		t.Fatal(state.View.Visibility, state.Report.PostureNotes)
	}
	edited := fresh()
	edited.Visibility.SettingsAvailable = true
	edited.SecuritySettings = initial.SecuritySettings
	edited.FirewallPolicies[0].Enabled = false
	unifi.SyncGuestAccessPolicies(edited)
	before := e.Snapshot().UpdatedAt
	e.applySnapshotDelta(t.Context(), edited, now)
	state := e.Snapshot()
	if !state.UpdatedAt.After(before) || !slices.ContainsFunc(state.Events, func(ev LiveEvent) bool { return ev.Type == "policy_changed" }) {
		t.Fatal(state.UpdatedAt, state.Events)
	}
}

// TestGatewayPolicyOutage follows the published findings and alert baseline through missed polls and recovery.
func TestGatewayPolicyOutage(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://192.0.2.1", "fixture"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	var deliveries atomic.Int32
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		deliveries.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer webhook.Close()
	cfg.Notify.WebhookURL = webhook.URL
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	endpoint := func(zone string) unifi.PolicyEndpoint {
		return unifi.PolicyEndpoint{ZoneName: zone, AnyTarget: true, AnyPort: true}
	}
	fresh := func() *unifi.Snapshot {
		return &unifi.Snapshot{Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true, NATRulesAvailable: true, PortForwardsAvailable: true},
			Networks: []unifi.Network{{ID: "tools", Name: "Tools", ZoneID: "z", ZoneName: "Workshop", Purpose: "corporate", Subnet: "192.0.2.1/24"},
				{ID: "office", Name: "Office", ZoneName: "Internal", Subnet: "198.51.100.1/24"}},
			Zones:   []unifi.FirewallZone{{ID: "z", Name: "Workshop", NetworkIDs: []string{"tools"}}},
			Clients: []unifi.Client{{MAC: "02:00:00:00:00:01", IP: "192.0.2.10", NetworkID: "tools", NetworkName: "Tools"}},
			FirewallPolicies: []unifi.FirewallPolicy{
				{ID: "seg", Action: "BLOCK", Enabled: true, Source: endpoint("Workshop"), Destination: endpoint("Internal")},
				{ID: "wan", Name: "Inbound", Action: "ALLOW", Enabled: true, Index: 1, Source: endpoint("External"), Destination: endpoint("Gateway")},
			}}
	}
	now := time.Now()
	initial := fresh()
	e.adoptSnapshotLocked(initial, now)
	e.updatePolicyBaseline(initial)
	e.updateForwardBaseline(initial)
	e.anomalies.Seed(initial, nil, now)
	e.recomputeAndPublish(t.Context(), true, nil)
	published := func() map[string]checks.Severity {
		result := make(map[string]checks.Severity)
		for _, f := range e.Snapshot().Report.Findings {
			result[risk.StateFindingKey(f)] = f.EffectiveSeverity
		}
		return result
	}
	baseline := published()
	if !slices.ContainsFunc(e.Snapshot().Report.Findings, func(f checks.Finding) bool { return f.CheckID == "UB-UNIFI-FW-WAN-GW" }) {
		t.Fatal("baseline lacks WAN policy finding")
	}
	for i, feed := range []string{"firewall-zones", "firewall-policies", ""} {
		s := fresh()
		if feed != "" {
			s.Visibility.GatewayPoliciesAvailable = false
			s.Visibility.MissingFeeds = []string{feed + " (HTTP 503)"}
			s.FirewallPolicies = nil
			if feed == "firewall-zones" {
				s.Zones = nil
				s.Networks[0].ZoneID, s.Networks[0].ZoneName = "", ""
			}
		}
		at := now.Add(time.Duration(i+1) * time.Minute)
		e.applySnapshotDelta(t.Context(), s, at)
		if !slices.Equal(e.Snapshot().View.Visibility.MissingFeeds, s.Visibility.MissingFeeds) || !s.Visibility.GatewayPoliciesAvailable || len(s.Zones) != 1 ||
			!risk.IsolatedZones(s)["workshop"] || risk.IsClientOnTrustedVLAN(s, s.Clients[0], cfg.Network) {
			t.Fatalf("poll %d changed coverage or tier: %+v, %+v", i, s.Visibility, s.Networks)
		}
		if feed != "" && e.lastPolicyOK != now {
			t.Fatalf("failed poll renewed baseline: %v", e.lastPolicyOK)
		}
		// An unrelated host rescan can publish results while the feed is down.
		e.recomputeAndPublish(t.Context(), false, nil)
		if !reflect.DeepEqual(published(), baseline) || slices.ContainsFunc(e.Snapshot().Events, func(ev LiveEvent) bool {
			return ev.Type == "finding_new" || ev.Type == "policy_changed"
		}) {
			t.Fatalf("poll %d changed findings or events: %+v", i, e.Snapshot().Events)
		}
	}
	e.webhookMu.Lock()
	queued := e.webhookSeq != 0 || len(e.coalescedEvents) != 0
	e.webhookMu.Unlock()
	if queued || deliveries.Load() != 0 {
		t.Fatal("unchanged findings or policies generated a webhook")
	}
	// The first poll at the deadline must publish the coverage loss even without legacy rules.
	e.notifier = nil
	expired := fresh()
	expired.Visibility.GatewayPoliciesAvailable = false
	expired.Visibility.MissingFeeds = []string{"firewall-policies (HTTP 503)"}
	expired.FirewallPolicies = nil
	e.applySnapshotDelta(t.Context(), expired, e.lastPolicyOK.Add(15*time.Minute))
	if expired.Visibility.GatewayPoliciesAvailable || e.Snapshot().View.Visibility.GatewayPoliciesAvailable {
		t.Fatal("expired policy inventory remains available")
	}
}

// TestSettingsDriftAfterStartupOutage checks baseline seeding, outage recovery and edits
// across the settings and Wi-Fi feeds available to a controller role.
func TestSettingsDriftAfterStartupOutage(t *testing.T) {
	for _, tc := range []struct {
		name         string
		globalStatus int
		legacyStatus int
		ipsNetwork   string
	}{
		{"global network outage", http.StatusServiceUnavailable, 0, "old"},
		{"network enrichment outage", 0, http.StatusServiceUnavailable, "old"},
		{"global network unsupported", http.StatusNotFound, 0, "old"},
		{"deleted IPS network", 0, 0, "deleted"},
		{"integration Wi-Fi", 0, http.StatusForbidden, "old"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var outage, edited atomic.Bool
			var deliveries atomic.Int32
			transient := tc.globalStatus == http.StatusServiceUnavailable || tc.legacyStatus == http.StatusServiceUnavailable
			integrationWiFi := tc.legacyStatus == http.StatusForbidden
			outage.Store(transient)
			ctrl := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch path := r.URL.EscapedPath(); {
				case path == "/hook":
					deliveries.Add(1)
				case path == "/proxy/network/integration/v1/sites":
					io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"site","name":"Default","internalReference":"lab/a"}]}`)
				case strings.HasSuffix(path, "/site/networks"):
					io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"lan","name":"Office"}]}`)
				case strings.HasSuffix(path, "/networks/lan"):
					io.WriteString(w, `{"id":"lan"}`)
				case strings.HasSuffix(path, "/rest/networkconf"):
					if tc.legacyStatus != 0 && (!transient || outage.Load()) {
						w.WriteHeader(tc.legacyStatus)
						return
					}
					io.WriteString(w, `{"data":[{"_id":"old","external_id":"lan","name":"Office"}]}`)
				case strings.HasSuffix(path, "/rest/setting"):
					fmt.Fprintf(w, `{"data":[{"key":"ips","enabled_networks":[%q]},{"key":"igmp_snooping","enabled":true},
						{"key":"global_network","default_security_posture":"ALLOW_ALL"},{"key":"mgmt","auto_upgrade":%t}]}`, tc.ipsNetwork, !integrationWiFi && edited.Load())
				case strings.HasSuffix(path, "/rest/wlanconf"):
					if integrationWiFi {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					io.WriteString(w, `{"data":[{"_id":"w","name":"Office Wi-Fi","networkconf_id":"old"}]}`)
				case strings.HasSuffix(path, "/wifi/broadcasts"):
					io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"w","name":"Office Wi-Fi","enabled":true}]}`)
				case strings.HasSuffix(path, "/wifi/broadcasts/w"):
					fmt.Fprintf(w, `{"id":"w","clientIsolationEnabled":%t,"securityConfiguration":{"type":"WPA2_PERSONAL"}}`, edited.Load())
				case path == "/proxy/network/api/s/lab%2Fa/stat/sysinfo":
					io.WriteString(w, `{"data":[{"version":"11.0.104"}]}`)
				case path == "/proxy/network/v2/api/site/lab%2Fa/global/config/network":
					if tc.globalStatus != 0 && (!transient || outage.Load()) {
						w.WriteHeader(tc.globalStatus)
						return
					}
					io.WriteString(w, `{"igmp_snooping_for":"some","igmp_snooping_for_network_ids":["lan"]}`)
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
			cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
			hook := httptest.NewServer(ctrl.Config.Handler)
			defer hook.Close()
			cfg.Notify.WebhookURL = hook.URL + "/hook"
			e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
			if err != nil {
				t.Fatal(err)
			}
			fetch := func() *unifi.Snapshot {
				t.Helper()
				s, err := e.ctrl.FetchSnapshot(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if s.Visibility.SiteSettingsIncomplete != outage.Load() || !s.Visibility.SettingsAvailable ||
					s.Visibility.ControllerVersion != "11.0.104" || s.SecuritySettings.DefaultSecurityPosture != "ALLOW_ALL" {
					t.Fatalf("outage=%t: visibility %+v, settings %+v", outage.Load(), s.Visibility, s.SecuritySettings)
				}
				if tc.ipsNetwork == "deleted" && !slices.Equal(s.SecuritySettings.IPSEnabledNetworkIDs, []string{"deleted"}) {
					t.Fatalf("stale IPS network ID lost: %v", s.SecuritySettings.IPSEnabledNetworkIDs)
				}
				return s
			}
			first := fetch()
			now := time.Now().UTC()
			e.adoptSnapshotLocked(first, now)
			e.anomalies.Seed(first, nil, now)
			if (e.anomalies.lastSettingsSig == "") != transient {
				t.Fatalf("unexpected settings baseline at startup: %q", e.anomalies.lastSettingsSig)
			}
			if integrationWiFi && e.anomalies.lastWLANSig == "" {
				t.Fatal("Integration Wi-Fi baseline missing at startup")
			}
			e.recomputeAndPublish(t.Context(), true, nil)
			var baseline string
			for i, failed := range []bool{false, true, false} {
				outage.Store(transient && failed)
				e.applySnapshotDelta(t.Context(), fetch(), now.Add(time.Duration(i+1)*time.Minute))
				if i == 0 {
					baseline = e.anomalies.lastSettingsSig
				}
				if baseline == "" || e.anomalies.lastSettingsSig != baseline || slices.ContainsFunc(e.Snapshot().Events, func(ev LiveEvent) bool {
					return ev.Type == "config_drift"
				}) {
					t.Fatalf("poll %d changed the baseline or emitted false drift", i)
				}
			}
			e.webhookMu.Lock()
			queued := e.webhookSeq != 0 || len(e.coalescedEvents) != 0
			e.webhookMu.Unlock()
			if queued || deliveries.Load() != 0 {
				t.Fatal("unchanged settings triggered a webhook")
			}
			// Change only the Integration broadcast when the legacy WLAN feed is restricted.
			e.notifier = nil
			edited.Store(true)
			e.applySnapshotDelta(t.Context(), fetch(), now.Add(4*time.Minute))
			if !slices.ContainsFunc(e.Snapshot().Events, func(ev LiveEvent) bool { return ev.Type == "config_drift" }) {
				t.Fatal("configuration edit did not produce drift")
			}
		})
	}
}

// TestFirewallDriftSignature checks which edits should notify independently of port forwards and guest settings.
func TestFirewallDriftSignature(t *testing.T) {
	base := unifi.FirewallPolicy{Name: "User rule", Enabled: true, Origin: "USER_DEFINED",
		Source: unifi.PolicyEndpoint{IPs: []string{"192.0.2.1", "192.0.2.2"}, GroupNames: []string{"First", "Second"}}}
	sig := firewallPolicySignature([]unifi.FirewallPolicy{base})
	companion := unifi.FirewallPolicy{Name: "Allow Port Forward Web", Origin: "SYSTEM_DEFINED", Enabled: true}
	base.LoggingEnabled, base.Source.GroupNames, base.Source.GroupMembers = true, []string{"Renamed", "Other"}, map[string][]string{"Renamed": {"192.0.2.1"}, "Other": {"192.0.2.2"}}
	if firewallPolicySignature([]unifi.FirewallPolicy{base, companion}) != sig {
		t.Fatal("logging, group labels or an automatic forward changed policy drift")
	}
	companion.Origin = "USER_DEFINED"
	if firewallPolicySignature([]unifi.FirewallPolicy{base, companion}) == sig {
		t.Fatal("user-defined rule omitted")
	}
	s := &unifi.Snapshot{FirewallPolicies: []unifi.FirewallPolicy{{Name: "Pre-Authorization Allowances", Origin: "SYSTEM_DEFINED", Action: "ALLOW", Enabled: true,
		Source: unifi.PolicyEndpoint{ZoneName: "Hotspot"}, Destination: unifi.PolicyEndpoint{AnyTarget: true}}}}
	unifi.SyncGuestAccessPolicies(s)
	e := &Engine{}
	e.updatePolicyBaseline(s)
	for _, values := range [][]string{nil, {"192.0.2.1"}, {"198.51.100.0/24"}} {
		s.SecuritySettings = &unifi.SiteSecuritySettings{GuestAccessPresent: true, GuestPreAuthSubnets: values}
		unifi.SyncGuestAccessPolicies(s)
		if ev := e.updatePolicyBaseline(s); ev != nil {
			t.Fatal(ev)
		}
	}
}

// TestEngineHoneypotExclusion counts accepted TCP connections so even a bare
// port-open check would expose an accidental probe during a full or live scan.
func TestEngineHoneypotExclusion(t *testing.T) {
	var accepted atomic.Int32
	trap := httptest.NewUnstartedServer(http.NotFoundHandler())
	trap.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			accepted.Add(1)
		}
	}
	trap.Start()
	defer trap.Close()
	cl := unifi.Client{MAC: "02:00:00:00:00:01", IP: "127.0.0.1"}
	var outage atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/proxy/network/api/s/default/stat/sta", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"data":[{"mac":%q,"ip":%q}]}`, cl.MAC, cl.IP)
	})
	mux.HandleFunc("/proxy/network/api/s/default/rest/setting", func(w http.ResponseWriter, _ *http.Request) {
		if outage.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		io.WriteString(w, `{"data":[{"key":"ips","honeypot_enabled":true,"honeypot":[{"ip_address":"::ffff:127.0.0.1"}]}]}`)
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/sysinfo", func(w http.ResponseWriter, _ *http.Request) {
		if outage.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		io.WriteString(w, `{"data":[{"version":"11.0.104"}]}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"data":[]}`) })
	ctrl := httptest.NewTLSServer(mux)
	defer ctrl.Close()
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.Username, cfg.UniFi.Password = ctrl.URL, "fixture", "fixture"
	cfg.UniFi.InsecureSkipVerify = true
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, []int{trap.Listener.Addr().(*net.TCPAddr).Port}, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, failed := range []bool{false, true} {
		outage.Store(failed)
		if err := e.runFullScan(t.Context(), "reconcile"); err != nil {
			t.Fatal(err)
		}
		e.scanSingleHost(t.Context(), hostScanTask{client: cl})
		clients := e.Snapshot().Clients
		if len(clients) != 1 || !clients[0].Skipped || clients[0].SkipReason != "Skipped (UniFi Honeypot IP)" || len(e.profilesByMAC) != 0 ||
			accepted.Load() != 0 || e.snap.Visibility.ControllerVersion != "11.0.104" {
			t.Fatalf("outage=%t: clients %+v, accepted %d, version %q", failed, clients, accepted.Load(), e.snap.Visibility.ControllerVersion)
		}
	}
}

// TestCachedClientScanVisibility follows the same client across a missing IP
// and two active exclusions while its last successful scan remains cached.
func TestCachedClientScanVisibility(t *testing.T) {
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://192.0.2.1", "fixture"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	cfg.Network.ExcludeIPs = []string{"192.0.2.2"}
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	scanned := time.Now().UTC().Add(-time.Hour)
	cl := unifi.Client{MAC: "02:00:00:00:00:01", IP: "192.0.2.1"}
	e.profilesByMAC[clientKey(cl)] = probe.HostProfile{Client: cl, ScannedAt: scanned, OpenPorts: []int{443}}
	for _, tc := range []struct{ ip, reason string }{
		{"", ""}, {"192.0.2.2", "Excluded via network.exclude_ips"}, {"192.0.2.3", "Skipped (UniFi Honeypot IP)"},
	} {
		cl.IP = tc.ip
		e.snap = &unifi.Snapshot{Clients: []unifi.Client{cl}, SecuritySettings: &unifi.SiteSecuritySettings{
			HoneypotEnabled: true, HoneypotIPs: []string{"192.0.2.3"},
		}}
		e.recomputeAndPublish(t.Context(), false, nil)
		got := e.Snapshot().Clients[0]
		if got.SkipReason != tc.reason || got.Skipped != (tc.reason != "") {
			t.Fatalf("IP %q: skip reason %q, skipped %t", tc.ip, got.SkipReason, got.Skipped)
		}
		if tc.reason == "" {
			if got.LastScannedAt == nil || !got.LastScannedAt.Equal(scanned) || !slices.Equal(got.OpenPorts, []int{443}) {
				t.Fatalf("missing IP hid cached scan: %+v", got)
			}
		} else if got.LastScannedAt != nil || len(got.OpenPorts) != 0 {
			t.Fatalf("excluded IP %q published a cached scan: %+v", tc.ip, got)
		}
	}
}

// TestSnapshotReflectorIPs distinguishes a disabled LAN from an older controller
// that supplies no per-network setting, including the gateway's management IP.
func TestSnapshotReflectorIPs(t *testing.T) {
	s := &unifi.Snapshot{Devices: []unifi.Device{{Type: "udm", IP: "192.0.2.1"}}, Networks: []unifi.Network{
		{Subnet: "192.0.2.1/24", MDNSReflectorEnabled: new(false)}, {Subnet: "198.51.100.1/24"},
		{Subnet: "203.0.113.1/24", Purpose: "wan", MDNSReflectorEnabled: new(true)},
	}}
	s.Devices = append(s.Devices, unifi.Device{Type: "udm", IP: "192.0.2.3", Adopted: new(false)})
	if got := snapshotReflectorIPs(s); !slices.Equal(got, []string{"198.51.100.1"}) {
		t.Fatal(got)
	}
	s.Devices[0].IP = "192.0.2.2"
	if got := snapshotReflectorIPs(s); !slices.Equal(got, []string{"192.0.2.2", "198.51.100.1"}) {
		t.Fatal(got)
	}
	s.Networks[1].MDNSReflectorEnabled = new(false)
	if got := snapshotReflectorIPs(s); len(got) != 0 {
		t.Fatal(got)
	}
}

// TestWebSocketDeltaTopics covers the controller's inventory and settings notifications.
func TestWebSocketDeltaTopics(t *testing.T) {
	for _, topic := range []string{"sta", "event", "device", "port", "firewall", "setting", "wlan", "network", "acl", "user", "vpn", "nat"} {
		if !shouldTriggerDeltaOnWSEvent("sync." + strings.ToUpper(topic)) {
			t.Error(topic)
		}
	}
	for _, msg := range []string{"heartbeat", "pong", "", "PING"} {
		if shouldTriggerDeltaOnWSEvent(msg) {
			t.Error(msg)
		}
	}
}

// TestPolicySelectorOutage pauses the firewall policy baseline while a missing inventory
// leaves a referenced selector unresolved. Zone edits still raise events, and so do
// policy edits when the only unsupported selector does not depend on the missing feed.
func TestPolicySelectorOutage(t *testing.T) {
	s := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{APIMode: "integration-v1", GatewayPoliciesAvailable: true,
		MissingFeeds: []string{"network-enrichment (HTTP 403)"}}, FirewallPolicies: []unifi.FirewallPolicy{{ID: "zone-rule", Action: "BLOCK"},
		{ID: "geo", Source: unifi.PolicyEndpoint{UnsupportedSelector: `traffic filter type "REGION"`}},
		{ID: "network-rule", Destination: unifi.PolicyEndpoint{NetworkIDs: []string{"office"}}}}, Networks: []unifi.Network{{ID: "office"}}}
	var baseline Engine
	baseline.updatePolicyBaseline(s)
	s.FirewallPolicies[0].Action = "ALLOW"
	if ev := baseline.updatePolicyBaseline(s); ev == nil || ev.Summary != "UniFi firewall policies changed" {
		t.Fatal("missed a zone-only action edit during a network enrichment outage")
	}
	for feed, reason := range map[string]string{"firewall-groups": "unresolved firewall group", "traffic-matching-lists": "unresolved traffic matching list", "network-enrichment": "unresolved networkIds"} {
		t.Run(feed, func(t *testing.T) {
			snapshot := func(source unifi.PolicyEndpoint, missing ...string) *unifi.Snapshot {
				return &unifi.Snapshot{Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true, MissingFeeds: missing},
					FirewallPolicies: []unifi.FirewallPolicy{{ID: "block", Source: source}}, Zones: []unifi.FirewallZone{{ID: "iot"}}}
			}
			var e Engine
			s := snapshot(unifi.PolicyEndpoint{IPs: []string{"192.0.2.1"}})
			e.adoptSnapshotLocked(s, time.Now())
			e.updatePolicyBaseline(s)
			baseline := e.policyBaseline
			s = snapshot(unifi.PolicyEndpoint{UnsupportedSelector: reason}, feed+" (HTTP 503)")
			if !e.adoptSnapshotLocked(s, time.Now()) {
				t.Error("policy coverage changed without a new report")
			}
			s.Zones[0].Name = "IoT"
			if ev := e.updatePolicyBaseline(s); ev == nil || ev.Summary != "UniFi firewall zones changed" || e.policyBaseline != baseline {
				t.Fatalf("failed dependency changed the policy baseline: %+v", ev)
			}
			s.Visibility.MissingFeeds = nil
			s.FirewallPolicies[0].Source = unifi.PolicyEndpoint{IPs: []string{"192.0.2.1"}}
			if ev := e.updatePolicyBaseline(s); ev != nil {
				t.Fatal("unchanged selector on recovery", ev)
			}
			s.FirewallPolicies[0].Source.IPs[0] = "192.0.2.2"
			if ev := e.updatePolicyBaseline(s); ev == nil || ev.Summary != "UniFi firewall policies changed" {
				t.Fatal("lost selector edit", ev)
			}
		})
	}
}

// TestSwitchIsolationSettingsGrace keeps Device Isolation through 15m of failed settings
// polls in serve mode, and refreshes the report when it expires or the settings return.
func TestSwitchIsolationSettingsGrace(t *testing.T) {
	var e Engine
	var withoutLiveACL Engine
	start := time.Now()
	for _, minutes := range []int{0, 8, 14, 15, 72 * 60, 72*60 + 1} {
		healthy := minutes == 0 || minutes > 72*60
		s := &unifi.Snapshot{CollectedAt: start.Add(time.Duration(minutes) * time.Minute),
			Visibility: &unifi.SiteVisibility{SettingsAvailable: healthy, SwitchACLsAvailable: true},
			Devices:    []unifi.Device{{MAC: "02:00:00:00:00:a1", SupportsGlobalACLs: new(true)}},
			SwitchACLs: []unifi.SwitchACL{{ID: "custom"}}, SwitchACLCoverage: &unifi.SwitchACLCoverage{Status: "complete"}}
		if healthy {
			s.SecuritySettings = &unifi.SiteSecuritySettings{DeviceIsolationNetworkIDs: []string{"iot"}, HoneypotEnabled: true}
			unifi.SyncGlobalSwitchACLs(s)
		}
		unavailable := *s
		visibility := *s.Visibility
		unavailable.Visibility = &visibility
		visibility.SwitchACLsAvailable = false
		unavailable.SwitchACLs, unavailable.SwitchACLCoverage = nil, &unifi.SwitchACLCoverage{Status: "unavailable"}
		if changed := withoutLiveACL.adoptSnapshotLocked(&unavailable, s.CollectedAt); minutes == 15 && !changed {
			t.Error("expired global settings did not refresh a report using supplemental ACLs")
		}
		changed := e.adoptSnapshotLocked(s, s.CollectedAt)
		want := healthy || minutes < 15
		if s.SecuritySettings.HasDeviceIsolation("iot") != want || slices.ContainsFunc(s.SwitchACLs, unifi.IsGlobalSwitchACL) != want ||
			(s.SwitchACLCoverage.Status == "complete") != want || s.SwitchACLs[0].ID != "custom" || !s.SecuritySettings.HoneypotEnabled ||
			(minutes == 15 || minutes > 72*60) && !changed {
			t.Fatalf("minute %d: changed=%t, settings=%+v ACLs=%+v coverage=%+v", minutes, changed, s.SecuritySettings, s.SwitchACLs, s.SwitchACLCoverage)
		}
	}
}

// TestConfigurationPolls follows individual feed edits and cached observations through publication.
func TestConfigurationPolls(t *testing.T) {
	for feed, endpoint := range map[string]string{"switch-ports": "stat/device", "client-enrichment": "stat/sta"} {
		t.Run(feed+" outage and recovery", func(t *testing.T) { testEnrichmentPolls(t, feed, endpoint) })
	}
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://192.0.2.1", "fixture"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	aclAction, zoneName, weak := "ALLOW", "Internal", false
	fresh := func() *unifi.Snapshot {
		return &unifi.Snapshot{Visibility: &unifi.SiteVisibility{GatewayPoliciesAvailable: true, SwitchACLsAvailable: true},
			SwitchACLCoverage: &unifi.SwitchACLCoverage{Status: "complete"},
			SwitchACLs:        []unifi.SwitchACL{{ID: "rule", Action: aclAction, Enabled: true}},
			Zones:             []unifi.FirewallZone{{ID: "z", Name: zoneName, NetworkIDs: []string{"office"}}},
			Networks: []unifi.Network{{ID: "office", Name: "Office", DHCPGuardServers: []string{"192.0.2.1", "192.0.2.2"}},
				{ID: "vpn", Name: "Remote", Purpose: "remote-user-vpn", VPNType: "l2tp-server", L2TPAllowWeakCiphers: weak}},
		}
	}
	now := time.Now()
	initial := fresh()
	e.adoptSnapshotLocked(initial, now)
	e.updatePolicyBaseline(initial)
	e.anomalies.Seed(initial, nil, now)
	e.recomputeAndPublish(t.Context(), false, nil)
	poll := func(s *unifi.Snapshot, refresh bool, policyCount int) {
		t.Helper()
		before := e.Snapshot().View
		now = now.Add(time.Minute)
		e.applySnapshotDelta(t.Context(), s, now)
		state := e.Snapshot()
		var count int
		for _, ev := range state.Events {
			if ev.Type == "policy_changed" {
				count++
			}
		}
		if (before != state.View) != refresh || count != policyCount {
			t.Fatalf("refreshed=%t, policy events=%d, want %t/%d", before != state.View, count, refresh, policyCount)
		}
	}
	t.Run("device isolation feed outages", func(t *testing.T) {
		cfg := *cfg
		cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
		var deliveries atomic.Int32
		webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			deliveries.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer webhook.Close()
		cfg.Notify.WebhookURL = webhook.URL
		eng, err := NewEngine(&cfg, nil, nil, Options{SkipCVE: true})
		if err != nil {
			t.Fatal(err)
		}
		snapshot := func(feed string) *unifi.Snapshot {
			s := fresh()
			s.Devices = []unifi.Device{{Type: "usw", MAC: "02:00:00:00:00:01", SupportsGlobalACLs: new(true)}}
			s.Visibility.SettingsAvailable = true
			s.SecuritySettings = &unifi.SiteSecuritySettings{DeviceIsolationNetworkIDs: []string{"office"}}
			switch feed {
			case "switch-ports":
				s.Devices[0].SupportsGlobalACLs = nil
			case "network-enrichment":
				s.Visibility.NetworkEnrichmentOutage, s.Visibility.SiteSettingsIncomplete = true, true
				s.SecuritySettings.DeviceIsolationNetworkIDs = []string{"legacy-office"}
			}
			if feed != "" {
				s.Visibility.MissingFeeds = []string{feed + " (HTTP 503)"}
			}
			unifi.SyncGlobalSwitchACLs(s)
			return s
		}
		start := snapshot("")
		if len(start.SwitchACLs) != 2 || !unifi.IsGlobalSwitchACL(start.SwitchACLs[1]) {
			t.Fatal(start.SwitchACLs)
		}
		eng.adoptSnapshotLocked(start, now)
		eng.updatePolicyBaseline(start)
		eng.anomalies.Seed(start, nil, now)
		eng.recomputeAndPublish(t.Context(), true, nil)
		for i, feed := range []string{"switch-ports", "", "network-enrichment", ""} {
			next := snapshot(feed)
			eng.applySnapshotDelta(t.Context(), next, now.Add(time.Duration(i+1)*time.Minute))
			if feed == "switch-ports" && !slices.ContainsFunc(next.SwitchACLs, unifi.IsGlobalSwitchACL) {
				t.Fatal("restored switch capabilities did not restore the device isolation rule")
			}
			if slices.ContainsFunc(eng.Snapshot().Events, func(ev LiveEvent) bool { return ev.Type == "policy_changed" }) {
				t.Fatalf("feed %q generated a policy alert", feed)
			}
		}
		eng.webhookMu.Lock()
		defer eng.webhookMu.Unlock()
		if deliveries.Load() != 0 || eng.webhookSeq != 0 || len(eng.coalescedEvents) != 0 {
			t.Fatal("device isolation feed outages generated a webhook")
		}
	})
	for _, feed := range []string{"trafficrules", "object-oriented-network-configs"} {
		denied := fresh()
		denied.Visibility.DeniedPolicyFeeds = []string{feed}
		poll(denied, true, 0)
		poll(fresh(), true, 0)
	}
	for _, known := range []bool{true, false, true} {
		s := fresh()
		s.Visibility.SettingsAvailable = true
		s.SecuritySettings = &unifi.SiteSecuritySettings{UPnPEnabledKnown: known}
		poll(s, true, 0)
	}
	for _, tc := range []struct {
		ssh, password *bool
		keys          *int
		events        int
	}{
		{new(false), new(false), new(2), 0}, {nil, new(false), new(2), 0}, {new(false), new(false), new(2), 0},
		{new(true), new(false), new(2), 1}, {new(true), nil, new(2), 1}, {new(true), new(true), new(2), 2},
		{nil, nil, nil, 2}, {new(true), new(true), new(2), 2}, {nil, nil, nil, 2}, {new(true), new(true), new(0), 3},
	} {
		s := fresh()
		s.Visibility.SettingsAvailable = true
		s.SecuritySettings = &unifi.SiteSecuritySettings{UPnPEnabledKnown: true, SSHEnabledKnown: tc.ssh != nil, SSHEnabled: tc.ssh != nil && *tc.ssh,
			SSHPasswordAuthKnown: tc.password != nil, SSHPasswordAuth: tc.password != nil && *tc.password}
		if tc.keys != nil {
			s.SecuritySettings.SSHKeyCount, s.SecuritySettings.SSHKeyCountKnown = *tc.keys, true
		}
		poll(s, true, 0)
		var drift int
		for _, ev := range e.Snapshot().Events {
			if ev.Type == "config_drift" {
				drift++
			}
		}
		if drift != tc.events {
			t.Fatalf("SSH enabled=%t known=%t password known=%t: got %d drift events, want %d", s.SecuritySettings.SSHEnabled, tc.ssh != nil, tc.password != nil, drift, tc.events)
		}
	}
	poll(fresh(), true, 0)
	detailOutage := fresh()
	detailOutage.Visibility.MissingFeeds = []string{"network-details (HTTP 503)"}
	detailOutage.Networks[0].IsolationEnabled = true
	poll(detailOutage, true, 0)
	poll(fresh(), true, 0)
	churn := fresh()
	churn.Networks[0].ActiveLeases = 12
	slices.Reverse(churn.Networks[0].DHCPGuardServers)
	slices.Reverse(churn.Networks)
	poll(churn, false, 0)
	aclAction = "BLOCK"
	poll(fresh(), true, 1)
	zoneName = "Office zone"
	poll(fresh(), true, 2)
	weak = true
	poll(fresh(), true, 2)
	hasWeak := func() bool {
		return slices.ContainsFunc(e.Snapshot().Report.Findings, func(f checks.Finding) bool { return f.CheckID == "UB-UNIFI-VPN-WEAK-L2TP" })
	}
	if !hasWeak() {
		t.Fatal("server edit was not audited")
	}
	netOutage := fresh()
	netOutage.Networks = nil
	netOutage.Visibility.MissingFeeds = []string{"networks (HTTP 404)"}
	poll(netOutage, true, 2)
	if !e.Snapshot().View.Visibility.MissingFeed("networks") {
		t.Fatal("published visibility omitted the networks outage")
	}
	if len(netOutage.Networks) != 2 || !hasWeak() {
		t.Fatal("missing networks feed dropped the cached VPN finding")
	}
	for _, status := range []string{"unknown", "unavailable"} {
		outage := fresh()
		outage.SwitchACLs, outage.Zones, outage.Networks = nil, nil, nil
		outage.SwitchACLCoverage.Status = status
		outage.Visibility.SwitchACLsAvailable, outage.Visibility.GatewayPoliciesAvailable = false, false
		outage.Visibility.NetworkEnrichmentOutage = true
		outage.Visibility.MissingFeeds = []string{"firewall-zones (HTTP 503)", "network-enrichment (HTTP 503)", "switch-acls (HTTP 503)"}
		poll(outage, status == "unknown", 2)
		if len(outage.SwitchACLs) != 1 || outage.SwitchACLs[0].Action != "BLOCK" || !outage.Visibility.SwitchACLsAvailable ||
			len(outage.Zones) != 1 || outage.Zones[0].Name != zoneName || len(outage.Networks) != 2 {
			t.Fatal("cached configuration lost")
		}
		e.recomputeAndPublish(t.Context(), false, nil)
		if !hasWeak() {
			t.Fatal("unrelated recompute lost VPN finding")
		}
	}
	poll(fresh(), true, 2)
	// After the ACL grace period, publish unknown coverage once and retain the
	// last successful signature so an edit made during the outage is visible.
	now = now.Add(15 * time.Minute)
	missing := func() *unifi.Snapshot {
		s := fresh()
		s.SwitchACLs = nil
		s.Visibility.SwitchACLsAvailable = false
		s.SwitchACLCoverage.Status = "unavailable"
		return s
	}
	poll(missing(), true, 2)
	poll(missing(), false, 2)
	aclAction = "ALLOW"
	poll(fresh(), true, 3)
	weak = false
	poll(fresh(), true, 3)
	if hasWeak() {
		t.Fatal("resolved VPN finding still published")
	}
	combined := fresh()
	combined.FirewallPolicies = []unifi.FirewallPolicy{{ID: "new"}}
	combined.Zones, combined.SwitchACLs = nil, nil
	poll(combined, true, 4)
	if !slices.ContainsFunc(e.Snapshot().Events, func(ev LiveEvent) bool {
		return ev.Type == "policy_changed" && ev.Summary == "UniFi firewall policies, firewall zones, and switch ACLs changed"
	}) {
		t.Fatal(e.Snapshot().Events)
	}
}

// testEnrichmentPolls follows an unchanged site through a failed legacy fetch
// and its recovery, with real port and peer findings in the webhook baseline.
func testEnrichmentPolls(t *testing.T, feed, endpoint string) {
	const sites = "/proxy/network/integration/v1/sites"
	const legacy = "/proxy/network/api/s/default/"
	const sw = "02:00:00:00:00:01"
	rows := map[string]string{
		sites: `{"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`,
		sites + "/site/devices": `{"count":2,"totalCount":2,"data":[{"model":"USW","macAddress":"02:00:00:00:00:01"},
			{"model":"U6-Pro","macAddress":"02:00:00:00:00:02"}]}`,
		sites + "/site/clients": `{"count":3,"totalCount":3,"data":[{"id":"v1-a","name":"Front door","type":"WIRELESS","macAddress":"02:00:00:00:00:11"},
			{"id":"v1-b","type":"WIRELESS","macAddress":"02:00:00:00:00:12"},{"id":"v1-c","type":"WIRED","macAddress":"02:00:00:00:00:13"}]}`,
		sites + "/site/networks":        `{"count":1,"totalCount":1,"data":[{"id":"office","name":"Office","isolationEnabled":true}]}`,
		sites + "/site/networks/office": `{"id":"office","isolationEnabled":true}`,
		legacy + "rest/networkconf":     `{"data":[{"_id":"office","name":"Office","network_isolation_enabled":true}]}`,
		legacy + "rest/wlanconf":        `{"data":[{"name":"Staff","enabled":true,"networkconf_id":"office","security":"wpapsk"}]}`,
		legacy + "stat/device": `{"data":[{"mac":"02:00:00:00:00:01","type":"usw","port_table":[
			{"port_idx":1,"up":true,"enable":true,"port_security_enabled":true,"mac_table_count":2}]},
			{"mac":"02:00:00:00:00:02","type":"uap","vap_table":[{"essid":"Staff","bssid":"02:00:00:00:01:02"}]}]}`,
		legacy + "stat/sta": `{"data":[{"mac":"02:00:00:00:00:11","user_id":"a","essid":"Staff","ap_mac":"02:00:00:00:00:02","network_id":"office",
			"hostname":"station-a","oui":"Example","is_guest":true,"authorized":false,"blocked":true,"virtual_network_override_enabled":true,
			"virtual_network_override_id":"office","ipv6_addresses":["2001:db8::11"],"first_seen":10,"last_seen":20,"tx_bytes":123,"rx_bytes":456},
			{"mac":"02:00:00:00:00:12","user_id":"b","essid":"Staff","ap_mac":"02:00:00:00:00:02","network_id":"office"},
			{"mac":"02:00:00:00:00:13","user_id":"c","sw_mac":"02:00:00:00:00:01","sw_port":1,"network_id":"office"}]}`,
	}
	var outage atomic.Bool
	var deliveries atomic.Int32
	ctrl := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/hook":
			deliveries.Add(1)
		case outage.Load() && r.URL.Path == legacy+endpoint:
			w.WriteHeader(http.StatusServiceUnavailable)
		case rows[r.URL.Path] != "":
			io.WriteString(w, rows[r.URL.Path])
		case strings.HasPrefix(r.URL.Path, "/proxy/network/v2/"):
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
	cfg.State.Path, cfg.Notify.WebhookURL = filepath.Join(t.TempDir(), "state.json"), hook.URL+"/hook"
	cfg.Network.PhysicalPorts = []config.PhysicalPortRule{{Device: sw, Port: 1, Zone: "external"}}
	eng, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
	if err != nil {
		t.Fatal(err)
	}
	fetch := func(failed bool) *unifi.Snapshot {
		t.Helper()
		outage.Store(failed)
		s, err := eng.ctrl.FetchSnapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(s.Visibility.MissingFeeds, feed+" (HTTP 503)") != failed {
			t.Fatalf("outage=%t: missing feeds %v", failed, s.Visibility.MissingFeeds)
		}
		return s
	}
	first := fetch(true)
	start := fetch(false)
	eng.adoptSnapshotLocked(first, first.CollectedAt)
	if !eng.adoptSnapshotLocked(start, start.CollectedAt) {
		t.Fatal("first successful enrichment after a startup outage did not request a fresh report")
	}
	eng.lastPorts = snapshotPortStates(start, cfg.Network)
	eng.anomalies.Seed(start, eng.lastPorts, start.CollectedAt)
	eng.recomputeAndPublish(t.Context(), true, nil)
	baseline := eng.Snapshot()
	if !slices.ContainsFunc(baseline.Report.Findings, func(f checks.Finding) bool { return f.CheckID == "UB-UNIFI-PORT-EXT-MULTI-MAC" }) ||
		!slices.ContainsFunc(baseline.Report.Findings, func(f checks.Finding) bool { return f.Property == "isolation-same-ap-office" }) {
		t.Fatalf("expected outdoor port and Wi-Fi peer findings, got %+v", baseline.Report.Findings)
	}
	if feed == "client-enrichment" {
		sleeping := fetch(true)
		station := start.Clients[0]
		sleeping.Clients = slices.DeleteFunc(sleeping.Clients, func(cl unifi.Client) bool { return cl.MAC == station.MAC })
		eng.applySnapshotDelta(t.Context(), sleeping, sleeping.CollectedAt)
		if _, held := eng.missingClients[clientKey(station)]; !held || !slices.ContainsFunc(eng.Snapshot().Clients, func(cv ClientView) bool { return cv.Client.MAC == station.MAC }) {
			t.Fatal("sleeping station left the view during leave grace")
		}
	}
	for _, failed := range []bool{true, false} {
		next := fetch(failed)
		eng.applySnapshotDelta(t.Context(), next, next.CollectedAt)
		if !slices.Equal(eng.Snapshot().View.Visibility.MissingFeeds, next.Visibility.MissingFeeds) {
			t.Fatalf("outage=%t did not publish the current coverage", failed)
		}
		wantClients := slices.Clone(start.Clients)
		if failed && feed == "client-enrichment" {
			for i := range wantClients {
				wantClients[i].TxBytes, wantClients[i].RxBytes = 0, 0
			}
		}
		if len(next.Devices[0].Ports) != 1 || !slices.Contains(next.Devices[1].BSSIDs, "02:00:00:00:01:02") || !reflect.DeepEqual(next.Clients, wantClients) {
			t.Fatalf("outage=%t lost ports or client enrichment: %+v, %+v", failed, next.Devices, next.Clients)
		}
	}
	eng.webhookMu.Lock()
	if deliveries.Load() != 0 || eng.webhookSeq != 0 || len(eng.coalescedEvents) != 0 {
		t.Error("outage or recovery generated a webhook")
	}
	eng.webhookMu.Unlock()
	if feed == "switch-ports" {
		lastOK := eng.lastSwitchPortsOK
		for _, minute := range []int{14, 15, 16} {
			before := eng.Snapshot().View
			next := fetch(true)
			next.CollectedAt = lastOK.Add(time.Duration(minute) * time.Minute)
			eng.applySnapshotDelta(t.Context(), next, next.CollectedAt)
			if refreshed := eng.Snapshot().View != before; refreshed != (minute <= 15) || (len(next.Devices[0].Ports) > 0) != (minute < 15) {
				t.Fatalf("minute %d: refreshed=%t, ports=%v", minute, refreshed, next.Devices[0].Ports)
			}
		}
	}
}

// TestDeviceInventoryChanged covers the inventory edits that refresh device posture.
func TestDeviceInventoryChanged(t *testing.T) {
	dev := unifi.Device{ID: "ap", Type: "uap", Model: "UX", State: "online", Adopted: new(true)}
	prev := []unifi.Device{dev, {MAC: "switch", Type: "usw"}}
	for _, edit := range []func(*unifi.Device){
		func(d *unifi.Device) { d.ID = "other" },
		func(d *unifi.Device) { d.State = "offline" },
		func(d *unifi.Device) { d.Type = "udm" },
		func(d *unifi.Device) { d.Model = "UX7" },
		func(d *unifi.Device) { d.Adopted = new(false) },
		func(d *unifi.Device) { d.Adopted = nil },
	} {
		next := slices.Clone(prev)
		edit(&next[0])
		if !deviceInventoryChanged(prev, next) {
			t.Errorf("missed inventory edit: %+v", next[0])
		}
	}
	reordered := []unifi.Device{prev[1], dev}
	reordered[1].Adopted = new(true)
	if deviceInventoryChanged(prev, reordered) || !deviceInventoryChanged(prev, prev[:1]) || !deviceInventoryChanged(prev[:1], prev) {
		t.Fatal("incorrect inventory membership comparison")
	}
}

// TestRoamPublication refreshes peer isolation only on networks with a peer verdict.
func TestRoamPublication(t *testing.T) {
	for _, isolated := range []bool{false, true} {
		cfg := config.Default()
		cfg.UniFi.URL, cfg.UniFi.APIKey = "https://192.0.2.1", "fixture"
		cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
		e, err := NewEngine(cfg, nil, nil, Options{SkipCVE: true})
		if err != nil {
			t.Fatal(err)
		}
		fresh := func(ap string) *unifi.Snapshot {
			return &unifi.Snapshot{
				Devices:  []unifi.Device{{Type: "uap", MAC: "02:00:00:00:00:02", Name: "AP", State: "online", Adopted: new(true)}},
				Networks: []unifi.Network{{Name: "Office", ID: "office", IsolationEnabled: isolated}},
				WLANs:    []unifi.WLANConfig{{Name: "Staff", NetworkID: "office", Enabled: true}},
				Clients:  []unifi.Client{{MAC: "02:00:00:00:00:01", NetworkID: "office", NetworkName: "Office", IP: "192.0.2.3", ESSID: "Staff", APMAC: ap}},
			}
		}
		now := time.Now()
		s := fresh("02:00:00:00:00:02")
		e.adoptSnapshotLocked(s, now)
		e.recomputeAndPublish(t.Context(), true, nil)
		before := e.Snapshot().View
		tasks := e.applySnapshotDelta(t.Context(), fresh("02:00:00:00:00:03"), now.Add(time.Minute))
		if len(tasks) != 0 || (e.Snapshot().View != before) != isolated {
			t.Errorf("isolated=%t: refreshed=%t, tasks=%+v", isolated, e.Snapshot().View != before, tasks)
		}
		offline := fresh("02:00:00:00:00:03")
		offline.Devices[0].State = "offline"
		e.applySnapshotDelta(t.Context(), offline, now.Add(2*time.Minute))
		if !slices.ContainsFunc(e.Snapshot().Report.PostureNotes, func(n risk.PostureNote) bool {
			return n.Severity == checks.SeverityInfo && n.Title == "UniFi device is offline"
		}) {
			t.Fatal("device state change did not publish offline posture")
		}
	}
}
