// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/karalabe/uniblue/internal/blast"
	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/cve"
	"github.com/karalabe/uniblue/internal/overrides"
	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/unifi"
)

// TestPatchVerification verifies that CLI Section 3 counts distinct host
// products without double-counting client/server splits, leads unverified rows
// with VERIFY, and preserves auth hints and client-only labels.
func TestPatchVerification(t *testing.T) {
	ssh := cve.Product{Label: "OpenSSH", Version: "10.3", HostIP: "192.0.2.1"}
	rows := []cve.ProductSummary{
		{Product: ssh, NeedsContext: true, SSHAuthHint: "probed port 22 offered publickey only"},
		{Product: ssh, ClientOnly: true},
		{Product: cve.Product{Label: "Lighttpd", HostIP: ssh.HostIP}},
		{Product: cve.Product{Label: "OpenSSH", Version: ssh.Version, HostIP: "192.0.2.2"}, Confidence: cve.ConfidenceVersionAmbiguous},
	}
	for i := range rows {
		if rows[i].Confidence == "" {
			rows[i].Confidence = cve.ConfidencePotential
		}
		rows[i].MaxSeverity, rows[i].MaxCVSS, rows[i].TotalCVEs = checks.SeverityCritical, 10, 1
	}
	var buf bytes.Buffer
	printReport(&buf, &unifi.Snapshot{}, risk.Report{}, nil, nil, nil, rows, true)
	out := buf.String()
	for _, want := range []string{"Patch Verification (3 product(s))", "OpenSSH 10.3 (client tools)",
		"highest advisory CVSS 10.0", "Verify installed version", "Verify platform applicability",
		"Verify distro backport", "Verify SSH client tools", "probed port 22 offered publickey only"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in report:\n%s", want, out)
		}
	}
	if strings.Count(out, "\n  VERIFY ") != len(rows) {
		t.Errorf("expected a VERIFY label for each unverified row:\n%s", out)
	}
	buf.Reset()
	printCVEMatchTable(&buf, []cve.Match{{Product: ssh, ClientOnly: true, Record: cve.Record{ID: "CVE-2026-60002", Severity: checks.SeverityHigh, CVSS: 7.7}}}, 10)
	if !strings.Contains(buf.String(), "OpenSSH 10.3 (client tools)") {
		t.Errorf("cve explore table missing client tools label:\n%s", buf.String())
	}
}

// TestCLIHelpNegativeLimitCacheDirStateCheckAndReportCounts verifies core CLI
// invariants: -h returns flag.ErrHelp, negative -limit is rejected without
// panic, cve subcommands honor config.yaml cve.cache_dir, unwritable state
// paths fail fast, printReport distinguishes probed vs skipped hosts, and
// cancelled contexts abort executeCycle cleanly.
func TestCLIHelpNegativeLimitCacheDirStateCheckAndReportCounts(t *testing.T) {
	// -h returns flag.ErrHelp so main() exits 0.
	var out, errBuf bytes.Buffer
	err := run([]string{"scan", "-h"}, &out, &errBuf)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp for `scan -h`, got %v", err)
	}

	// Negative -limit in cve explore and printCVEMatchTable must not panic.
	err = run([]string{"cve", "explore", "-limit", "-1"}, &out, &errBuf)
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("expected error for negative -limit, got %v", err)
	}
	printCVEMatchTable(&out, []cve.Match{{}}, -5)

	// resolveCVECacheDir honors config.yaml cve.cache_dir when -cache is omitted.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	customCache := filepath.Join(dir, "custom-cve")
	cfgYAML := "unifi:\n  url: https://192.0.2.1\n  api_key: k\ncve:\n  cache_dir: " + customCache + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := resolveCVECacheDir("", cfgPath, true)
	if err != nil || got != customCache {
		t.Fatalf("resolveCVECacheDir = (%q, %v), want (%q, nil)", got, err, customCache)
	}
	got, err = resolveCVECacheDir("/explicit/cache", cfgPath, true)
	if err != nil || got != "/explicit/cache" {
		t.Fatalf("explicit -cache override failed: got (%q, %v)", got, err)
	}

	// verifyStatePathWritable fails fast on a read-only directory.
	roDir := filepath.Join(dir, "ro")
	if err := os.MkdirAll(roDir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(roDir, 0o755) }()
	if os.Geteuid() != 0 {
		if err := verifyStatePathWritable(filepath.Join(roDir, "state.json")); err == nil {
			t.Fatal("expected verifyStatePathWritable to fail on read-only dir")
		}
	}

	// printReport reports probed vs skipped hosts separately.
	var repBuf bytes.Buffer
	snap := &unifi.Snapshot{Site: "default", ControllerType: "integration-v1"}
	rep := risk.Report{ClientCount: 10, CleanClients: 7}
	profiles := make([]probe.HostProfile, 7)
	for i := range profiles {
		profiles[i] = probe.HostProfile{ScannedAt: time.Now(), SweepComplete: true, AssessmentComplete: true}
	}
	printReport(&repBuf, snap, rep, nil, profiles, nil, nil, false)
	if !strings.Contains(repBuf.String(), "7/7 probed host(s) passed (3 skipped/excluded)") {
		t.Fatalf("expected probed vs skipped count in report, got:\n%s", repBuf.String())
	}

	// A pre-cancelled context passed to executeCycle must abort with context.Canceled.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cfg := config.Default()
	cfg.UniFi.URL = "https://127.0.0.1:1"
	cfg.UniFi.APIKey = "test-key"
	_, err = executeCycle(ctx, cfg, nil, nil, nil, false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from executeCycle with cancelled ctx, got %v", err)
	}
}

// TestMissingConfigFlag distinguishes a requested file from env-only startup
// for each controller command. An invalid notification format prevents network access.
func TestMissingConfigFlag(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("UNIBLUE_UNIFI_URL", "https://controller.example")
	t.Setenv("UNIBLUE_UNIFI_API_KEY", "test")
	t.Setenv("UNIBLUE_WEBHOOK_FORMAT", "unsupported")
	for _, command := range []string{"scan", "blast", "watch", "inventory", "cve explore", "topology", "serve", "ports"} {
		t.Run(command, func(t *testing.T) {
			args := strings.Fields(command)
			err := run(append(args, "-config=config.yaml"), io.Discard, io.Discard)
			if !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "config.yaml") {
				t.Errorf("explicit default filename: got %v, want missing config.yaml", err)
			}
			err = run(args, io.Discard, io.Discard)
			if err == nil || !strings.Contains(err.Error(), `unsupported notify.format "unsupported"`) {
				t.Errorf("implicit default filename: got %v, want env validation error", err)
			}
		})
	}
}

// TestRunScanWithoutSaveStateSkipsWritableStateCheck verifies that a read-only
// one-shot `uniblue scan` neither requires a writable state directory nor
// creates missing state directories unless -save-state is explicitly enabled.
func TestRunScanWithoutSaveStateSkipsWritableStateCheck(t *testing.T) {
	dir := t.TempDir()
	uncreatedDir := filepath.Join(dir, "should-not-be-created")
	cfgPath := filepath.Join(dir, "config.yaml")
	cfgYAML := "unifi:\n  url: https://127.0.0.1:1\n  api_key: test-key\nstate:\n  path: " + filepath.Join(uncreatedDir, "state.json") + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var out, errBuf bytes.Buffer
	err := runScan(ctx, []string{"-config", cfgPath}, &out, &errBuf)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected scan without -save-state to reach controller call (context.Canceled), got %v", err)
	}
	if _, statErr := os.Stat(uncreatedDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("plain scan without -save-state must not create state dir %q, statErr=%v", uncreatedDir, statErr)
	}

	// With a read-only state directory: plain scan must not fail on writability,
	// whereas -save-state must fail fast with a writability error.
	if os.Geteuid() != 0 {
		roDir := filepath.Join(dir, "ro-state")
		if err := os.MkdirAll(roDir, 0o555); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(roDir, 0o755) }()

		roCfgPath := filepath.Join(dir, "ro-config.yaml")
		roCfgYAML := "unifi:\n  url: https://127.0.0.1:1\n  api_key: test-key\nstate:\n  path: " + filepath.Join(roDir, "state.json") + "\n"
		if err := os.WriteFile(roCfgPath, []byte(roCfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		err = runScan(ctx, []string{"-config", roCfgPath}, &out, &errBuf)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("plain scan with read-only state dir should not fail writability check, got %v", err)
		}
		err = runScan(ctx, []string{"-config", roCfgPath, "-save-state"}, &out, &errBuf)
		if err == nil || !strings.Contains(err.Error(), "is not writable") {
			t.Fatalf("scan -save-state with read-only state dir should fail fast, got %v", err)
		}
	}
}

// TestSavedScanRecheck keeps a recent CoAP finding when its advertisement is absent,
// without refreshing its timestamp or keeping unrelated findings for the same host.
func TestSavedScanRecheck(t *testing.T) {
	t.Setenv("UNIBLUE_UNIFI_INSECURE_SKIP_VERIFY", "true")
	ctrl := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/sites"):
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`)
		case strings.HasSuffix(r.URL.Path, "/clients"):
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"sensor","ipAddress":"127.0.0.1","type":"WIRED"}]}`)
		case strings.HasSuffix(r.URL.Path, "/rest/setting"):
			io.WriteString(w, `{"data":[{"key":"ips","honeypot_enabled":false}]}`)
		default:
			io.WriteString(w, `{"count":0,"totalCount":0,"data":[]}`)
		}
	}))
	defer ctrl.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "site.yaml")
	state := filepath.Join(dir, "state.json")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf("unifi: {url: %s, api_key: fixture}\nstate: {path: %s}\nscan: {ports: [%d], timeout: 50ms}\n", ctrl.URL, state, closedPort)
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	seen := time.Now().UTC().Add(-time.Hour)
	const coap = "UB-0018|127.0.0.1|5683|udp"
	const other = "removed-check|127.0.0.1|4567"
	cl := unifi.Client{IP: "127.0.0.1"}
	f := checks.Finding{Client: cl, CheckID: "UB-0018", Port: 5683, Transport: "udp", ObservedIPs: []string{cl.IP}, EffectiveSeverity: checks.SeverityLow, ConfirmedAt: seen}
	prev := risk.BuildState(&unifi.Snapshot{Clients: []unifi.Client{cl}}, risk.Report{Findings: []checks.Finding{f}}, config.NetworkConfig{})
	prev.Findings[other] = checks.SeverityLow
	if err := risk.SaveState(state, prev); err != nil {
		t.Fatal(err)
	}
	if err := runScan(t.Context(), []string{"-config", path, "-save-state", "-no-cve"}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	st, err := risk.LoadState(state)
	if err != nil {
		t.Fatal(err)
	}
	if !st.CarriedFindings[coap] || !st.FindingLastSeen[coap].Equal(seen) || !st.FindingEndpoints[coap][cl.IP].Seen.Equal(seen) {
		t.Fatalf("inconclusive key: retained=%v, last seen=%v, endpoint=%v", st.CarriedFindings[coap], st.FindingLastSeen[coap], st.FindingEndpoints[coap])
	}
	if _, ok := st.Findings[other]; ok {
		t.Fatal("retained a removed check for a probed host")
	}
}

// TestWatchCheckExpiry expires a stale match even when another port on the same
// host has a more recent confirmation.
func TestWatchCheckExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hp := probe.HostProfile{Client: unifi.Client{IP: "192.0.2.1"}, ProbeIP: "192.0.2.1", OpenPorts: []int{80, 81}, ScannedAt: time.Now(), SweepComplete: true}
		chk := &checks.Check{ID: "status", Preconditions: checks.Preconditions{PortsAny: []int{80, 81}}, Probe: checks.ProbeSpec{Type: "observe"}}
		r := checks.NewRunner([]*checks.Check{chk}, 1)
		var w watchSession
		assess := func() []checks.Finding {
			got, _ := w.assessChecks(t.Context(), r, []probe.HostProfile{hp})
			return got
		}
		if got := assess(); len(got) != 2 {
			t.Fatalf("initial matches: %v", got)
		}
		time.Sleep(6 * 24 * time.Hour)
		hp.OpenPorts, hp.ScannedAt, hp.SweepComplete = []int{81}, time.Now(), false
		if got := assess(); len(got) != 2 {
			t.Fatalf("incomplete scan before expiry: %v", got)
		}
		time.Sleep(2 * 24 * time.Hour)
		if got, _ := w.assessChecks(t.Context(), r, nil); len(got) != 0 {
			t.Fatalf("absent host reported: %v", got)
		}
		hp.OpenPorts = nil
		if got := assess(); len(got) != 1 || got[0].Port != 81 || !got[0].RecheckInconclusive {
			t.Fatalf("return after first match expires: %v", got)
		}
		hp.Client.MAC = "02:00:00:00:00:02"
		if got := assess(); len(got) != 0 {
			t.Fatalf("new owner inherited evidence: %v", got)
		}
	})
}

// TestWatchCheckRetryAndRestart covers failed deliveries before and after a definitive
// negative. Restarting during a timeout keeps the queued alert, not the disproved key.
func TestWatchCheckRetryAndRestart(t *testing.T) {
	var status atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if code := status.Load(); code != 0 {
			w.WriteHeader(int(code))
			return
		}
		<-req.Context().Done()
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	cl := unifi.Client{IP: "127.0.0.1", MAC: "02:00:00:00:00:01"}
	profiles := []probe.HostProfile{{Client: cl, ProbeIP: cl.IP, OpenPorts: []int{port}, ScannedAt: time.Now(), SweepComplete: true}}
	advert := []probe.MDNSService{{Type: "_http._tcp", Port: port, TargetIPs: []string{cl.IP}}}
	profiles[0].MDNSServices = advert
	panel := &checks.Check{ID: "panel", Severity: checks.SeverityMedium, Preconditions: checks.Preconditions{MDNSTypeAny: []string{"_http._tcp"}}, Probe: checks.ProbeSpec{Type: "observe"}}
	chk := &checks.Check{ID: "status", Property: "ready", Severity: checks.SeverityHigh, Supersedes: []string{panel.ID},
		Preconditions: panel.Preconditions,
		Probe: checks.ProbeSpec{Type: "http", Timeout: 100 * time.Millisecond, HTTPStepSpec: checks.HTTPStepSpec{
			Method: "GET", Path: "/", Match: checks.MatchSpec{Status: []int{200}},
		}},
	}
	r := checks.NewRunner([]*checks.Check{chk, panel}, 1)
	cfg := config.Default()
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	var sends int
	var failedID string
	var report risk.Report
	start := func() *watchSession {
		w := &watchSession{cfg: cfg, logger: slog.New(slog.DiscardHandler), loadFn: risk.LoadState, saveFn: risk.SaveState}
		w.scanFn = func(ctx context.Context) (*scanResult, error) {
			profiles[0].ScannedAt = time.Now()
			report.Findings, report.InconclusiveKeys = w.assessChecks(ctx, r, profiles)
			return &scanResult{snap: &unifi.Snapshot{Clients: []unifi.Client{cl}}, profiles: profiles, report: report}, nil
		}
		w.sendWithIDFn = func(_ context.Context, id, _ string, d risk.Diff) error {
			sends++
			if sends == 3 {
				failedID = id
			}
			if sends == 4 && (id == "" || id != failedID || len(d.NewFindings) != 1 || d.NewFindings[0].CheckID != panel.ID) {
				t.Errorf("retry changed the generic alert: id %q, findings %v", id, d.NewFindings)
			}
			if sends == 1 || sends == 3 {
				return errors.New("webhook unavailable")
			}
			return nil
		}
		return w
	}
	w := start()
	run := func(code int32) {
		status.Store(code)
		if err := w.runCycle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	beforeMatch := time.Now()
	run(200)
	afterMatch := time.Now()
	if sends != 1 || len(w.pending) != 1 || len(report.Findings) != 1 {
		t.Fatalf("first delivery: sends %d, pending %d, findings %v", sends, len(w.pending), report.Findings)
	}
	key := fmt.Sprintf("status|%s|%d|ready", cl.MAC, port)
	run(0)
	if sends != 2 || w.prevState == nil || len(report.Findings) != 1 || !report.Findings[0].RecheckInconclusive {
		t.Fatalf("retry: sends %d, state %v, findings %v", sends, w.prevState, report.Findings)
	}
	seen := w.prevState.FindingLastSeen[key]
	if seen.Before(beforeMatch) || seen.After(afterMatch) {
		t.Errorf("last confirmation %s outside successful scan %s to %s", seen, beforeMatch, afterMatch)
	}
	profiles[0].MDNSServices = nil
	profiles[0].ProbeOptOuts = []probe.ProbeOptOut{{Port: port, Transport: "tcp", Mode: "skip-active-probe"}}
	run(0)
	if w.prevState.Findings[key] != checks.SeverityHigh || !w.prevState.FindingLastSeen[key].Equal(seen) {
		t.Fatalf("protected port: keys %v, seen %v", w.prevState.Findings, w.prevState.FindingLastSeen[key])
	}
	profiles[0].MDNSServices, profiles[0].ProbeOptOuts = advert, nil
	w = start()
	run(0)
	if len(report.Findings) != 0 || w.prevState.Findings[key] != checks.SeverityHigh || !w.prevState.FindingLastSeen[key].Equal(seen) {
		t.Errorf("restart: findings %v, state keys %v, seen %v", report.Findings, w.prevState.Findings, w.prevState.FindingLastSeen)
	}
	run(401)
	if len(report.Findings) != 1 || report.Findings[0].CheckID != panel.ID || sends != 3 {
		t.Fatalf("definitive negative: findings %v, sends %d", report.Findings, sends)
	}
	w = start()
	run(0)
	_, stale := w.prevState.Findings[key]
	if len(report.Findings) != 1 || report.Findings[0].CheckID != panel.ID || stale || len(w.prevState.Findings) != 1 || sends != 4 {
		t.Fatalf("retry after definitive negative: findings %v, state keys %v, sends %d", report.Findings, w.prevState.Findings, sends)
	}
}

// TestWatchQueueRecovery follows an undelivered finding through a queue write failure,
// a quiet resolution and a restart. The receiver gets the original alert ID.
func TestWatchQueueRecovery(t *testing.T) {
	cfg := config.Default()
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	cl := unifi.Client{IP: "127.0.0.19"}
	snap := &unifi.Snapshot{Clients: []unifi.Client{cl}}
	f := checks.Finding{CheckID: "status", Client: cl, Port: 80, EffectiveSeverity: checks.SeverityHigh, ObservedIPs: []string{cl.IP}}
	var findings []checks.Finding
	var ids []string
	down := true
	start := func() *watchSession {
		return &watchSession{cfg: cfg, logger: slog.New(slog.DiscardHandler), loadFn: risk.LoadState, saveFn: risk.SaveState,
			scanFn: func(context.Context) (*scanResult, error) {
				at := time.Now()
				for i := range findings {
					findings[i].ConfirmedAt = at
				}
				return &scanResult{snap: snap, profiles: []probe.HostProfile{{Client: cl, ProbeIP: cl.IP, ScannedAt: at, SweepComplete: true}}, report: risk.Report{Findings: findings}}, nil
			}, sendWithIDFn: func(_ context.Context, id, _ string, d risk.Diff) error {
				ids = append(ids, id)
				if len(d.NewFindings) != 1 || d.NewFindings[0].Key() != f.Key() {
					t.Fatalf("unexpected delivery: %+v", d)
				}
				if down {
					return errors.New("receiver offline")
				}
				return nil
			}}
	}
	w := start()
	run := func() {
		t.Helper()
		if err := w.runCycle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	run()
	queue := cfg.State.Path + ".watch-queue.json"
	if err := os.Mkdir(queue, 0o700); err != nil {
		t.Fatal(err)
	}
	findings = []checks.Finding{f}
	run()
	staleQueue, err := json.Marshal(w.pending)
	if err != nil {
		t.Fatal(err)
	}
	findings = nil
	run()
	if len(ids) != 2 || ids[0] == "" || ids[0] != ids[1] {
		t.Fatalf("queue write failure interrupted delivery: %v", ids)
	}
	if err := os.Remove(queue); err != nil {
		t.Fatal(err)
	}
	run()
	w = start()
	w.scanFn = func(context.Context) (*scanResult, error) { return nil, errors.New("controller offline") }
	down = false
	run()
	st, err := risk.LoadState(cfg.State.Path)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 4 || ids[3] != ids[0] || st == nil || len(st.Findings) != 0 {
		t.Fatalf("restart after quiet resolution: deliveries %v, state %+v", ids, st)
	}
	// A crash after the checkpoint can leave an older copy of the delivery queue
	if err := os.WriteFile(queue, staleQueue, 0o600); err != nil {
		t.Fatal(err)
	}
	offline := w.scanFn
	w = start()
	w.scanFn = offline
	run()
	st, err = risk.LoadState(cfg.State.Path)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Findings) != 0 {
		t.Fatalf("stale delivery rolled back the durable resolution: %v", st.Findings)
	}
}

// TestWatchSessionRetainsInMemoryBaselineOnSaveFailure verifies that a runtime
// SaveState error keeps the updated baseline in memory so subsequent intervals
// do not reload stale on-disk state and re-send identical webhook alerts.
func TestWatchSessionRetainsInMemoryBaselineOnSaveFailure(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	cfg := config.Default()
	cfg.State.Path = statePath

	snap := &unifi.Snapshot{
		Site: "default",
		Clients: []unifi.Client{
			{IP: "192.168.1.20", MAC: "aa:bb:cc:00:00:20", Name: "nas"},
		},
		PortForwards: []unifi.PortForward{
			{ID: "pf-1", Name: "RDP Forward", Enabled: true, Proto: "tcp", DstPort: "3389", FwdIP: "192.168.1.20", FwdPort: "3389", Src: "any"},
		},
	}
	report := risk.Evaluate(snap, nil, cfg.Network)
	profiles := []probe.HostProfile{{Client: snap.Clients[0]}}

	var logBuf bytes.Buffer
	var loadCalls, sendCalls, saveCalls int
	saveErr := os.ErrPermission
	var sendErr error

	sess := &watchSession{
		cfg:    cfg,
		minSev: checks.SeverityMedium,
		logger: slog.New(slog.NewTextHandler(&logBuf, nil)),
		scanFn: func(context.Context) (*scanResult, error) {
			return &scanResult{snap: snap, profiles: profiles, netCfg: cfg.Network, report: report}, nil
		},
		sendWithIDFn: func(context.Context, string, string, risk.Diff) error {
			sendCalls++
			return sendErr
		},
		loadFn: func(path string) (*risk.State, error) {
			loadCalls++
			return risk.LoadState(path)
		},
		saveFn: func(path string, st *risk.State) error {
			saveCalls++
			if saveErr != nil {
				return saveErr
			}
			return risk.SaveState(path, st)
		},
	}

	// Cycle 1: a failed delivery skips the save, so the disk keeps the old baseline
	sendErr = errors.New("webhook down")
	sess.runCycle(context.Background())
	if sendCalls != 1 || saveCalls != 0 {
		t.Fatalf("cycle 1: sendCalls=%d saveCalls=%d, want 1 and 0", sendCalls, saveCalls)
	}

	// Cycle 2: the acknowledged retry and the new scan each attempt a save
	sendErr = nil
	sess.runCycle(context.Background())
	if sendCalls != 2 || saveCalls != 2 {
		t.Fatalf("cycle 2: sendCalls=%d saveCalls=%d, want 2 and 2", sendCalls, saveCalls)
	}
	if !strings.Contains(logBuf.String(), "retaining updated baseline in memory") {
		t.Fatalf("expected runtime persistence warning in watch log, got:\n%s", logBuf.String())
	}

	// Cycle 3: SaveState still fails -> in-memory baseline prevents duplicate alert.
	sess.runCycle(context.Background())
	if sendCalls != 2 {
		t.Fatalf("cycle 3 re-sent duplicate alert after SaveState failure: sendCalls=%d, want 2", sendCalls)
	}
	if loadCalls != 1 {
		t.Fatalf("expected initial state to load once, got %d load calls", loadCalls)
	}

	// Cycle 4: storage recovers -> SaveState writes the up-to-date baseline cleanly.
	saveErr = nil
	sess.runCycle(context.Background())
	if sendCalls != 2 {
		t.Fatalf("cycle 4 sent unexpected alert: sendCalls=%d, want 2", sendCalls)
	}
	persisted, err := risk.LoadState(statePath)
	if err != nil || persisted == nil || len(persisted.Findings) == 0 {
		t.Fatalf("expected recovered state persisted to disk, got state=%+v err=%v", persisted, err)
	}
}

// TestResolveCVECacheDirParsesCacheDirWithoutCredentials verifies that
// resolveCVECacheDir reads only cve.cache_dir without requiring UniFi API
// credentials or failing on unrelated fields, while returning errors when an
// explicit -config file is missing or malformed.
func TestResolveCVECacheDirParsesCacheDirWithoutCredentials(t *testing.T) {
	dir := t.TempDir()
	customCache := filepath.Join(dir, "nvd-cache")

	// Config with empty credentials (supplied via env in production) and an
	// unrelated unknown field must still honor cve.cache_dir.
	cfgPath := filepath.Join(dir, "config.yaml")
	cfgYAML := `unifi:
  url: ""
  api_key: ""
notify:
  webhook_url: "not-a-valid-url"
unknown_unrelated_key: true
cve:
  cache_dir: "` + customCache + `"
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := resolveCVECacheDir("", cfgPath, true)
	if err != nil {
		t.Fatalf("resolveCVECacheDir with credential-free config failed: %v", err)
	}
	if got != customCache {
		t.Fatalf("resolveCVECacheDir = %q, want %q", got, customCache)
	}

	// Explicit -config pointing to a missing file must return an error.
	if _, err := resolveCVECacheDir("", filepath.Join(dir, "missing.yaml"), true); err == nil {
		t.Fatal("expected error for explicit missing -config path")
	}

	// Implicit default config pointing to a missing file falls back to default dir.
	gotDefault, err := resolveCVECacheDir("", filepath.Join(dir, "missing.yaml"), false)
	if err != nil || gotDefault != cve.DefaultCacheDir() {
		t.Fatalf("implicit missing config = (%q, %v), want (%q, nil)", gotDefault, err, cve.DefaultCacheDir())
	}

	// Explicit -config with malformed YAML must return an error.
	badYAML := filepath.Join(dir, "broken.yaml")
	if err := os.WriteFile(badYAML, []byte("cve:\n  cache_dir: [unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveCVECacheDir("", badYAML, true); err == nil {
		t.Fatal("expected parse error for malformed YAML config")
	}

	// Explicit -cache overrides even a missing -config path.
	gotOverride, err := resolveCVECacheDir("/explicit/dir", filepath.Join(dir, "missing.yaml"), true)
	if err != nil || gotOverride != "/explicit/dir" {
		t.Fatalf("explicit -cache override = (%q, %v), want (/explicit/dir, nil)", gotOverride, err)
	}
}

// TestSiteSubnetsExtractsRoutedIPv4AndIPv6Prefixes verifies that siteSubnets
// extracts both routed public IPv4 subnets and global IPv6 prefixes from a
// UniFi snapshot while ignoring empty or malformed values.
func TestSiteSubnetsExtractsRoutedIPv4AndIPv6Prefixes(t *testing.T) {
	snap := &unifi.Snapshot{
		Networks: []unifi.Network{
			{Name: "RoutedLAN", Subnet: "198.51.100.1/29", IPv6Subnet: "2a02:1234:5678:10::1/64", IPv6Subnets: []string{"2001:db8::7/64"}},
			{Name: "Invalid", Subnet: "not-a-cidr", IPv6Subnet: ""},
		},
	}
	prefixes := siteSubnets(snap)
	if len(prefixes) != 3 {
		t.Fatalf("expected 3 parsed prefixes, got %v", prefixes)
	}
	wantV4 := netip.MustParsePrefix("198.51.100.0/29")
	wantV6 := netip.MustParsePrefix("2a02:1234:5678:10::/64")
	wantSecondary := netip.MustParsePrefix("2001:db8::/64")
	if prefixes[0] != wantV4 || prefixes[1] != wantV6 || prefixes[2] != wantSecondary {
		t.Fatalf("siteSubnets = %v, want [%v %v %v]", prefixes, wantV4, wantV6, wantSecondary)
	}
	if got := siteSubnets(nil); got != nil {
		t.Fatalf("siteSubnets(nil) = %v, want nil", got)
	}
}

// TestRunCheckTestOUIResolutionIPGuardAndHints verifies that `check test`
// populates Client.OUI from -mac (via built-in and local IEEE OUI caches) or
// -oui, explicitly warns and errors when -target is refused by the IP guard,
// and prints clear unevaluable-check hints for both single-check and full runs.
func TestRunCheckTestOUIResolutionIPGuardAndHints(t *testing.T) {
	// 1. Public IP and hostname targets are refused with an explicit warning
	// instead of silently printing "Open ports: []" / "No findings matched.".
	for _, badTarget := range []string{"203.0.113.10", "example.com"} {
		var out, errBuf bytes.Buffer
		err := runCheckTest(context.Background(), []string{"-target", badTarget}, &out, &errBuf)
		if err == nil {
			t.Fatalf("expected error for refused target %q, got nil", badTarget)
		}
		if !strings.Contains(errBuf.String(), "refused by the local-IP probe guard") {
			t.Fatalf("expected explicit IP-guard warning on stderr for %q, got:\n%s", badTarget, errBuf.String())
		}
		if strings.Contains(out.String(), "No findings matched.") {
			t.Fatalf("refused target %q must not print misleading 'No findings matched.'", badTarget)
		}
	}

	// 2. buildCheckTestClient resolves built-in virtual OUIs from -mac.
	clVirt := buildCheckTestClient("127.0.0.1", "", "52-54-00-11-22-33", "")
	if clVirt.MAC != "52:54:00:11:22:33" || clVirt.OUI != "QEMU/KVM" {
		t.Fatalf("expected canonical MAC + QEMU/KVM OUI, got %+v", clVirt)
	}

	// 3. buildCheckTestClient resolves synced IEEE OUI entries from local cache.
	cacheRoot := t.TempDir()
	ouiDir := filepath.Join(cacheRoot, "uniblue", "oui")
	if err := os.MkdirAll(ouiDir, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(ouiDir, "ieee-oui.tsv.gz"))
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	_, _ = gz.Write([]byte("001cb3\tApple, Inc.\n"))
	_ = gz.Close()
	_ = f.Close()

	// Point os.UserCacheDir() at cacheRoot (macOS uses HOME/Library/Caches, Linux uses XDG_CACHE_HOME).
	macCache := filepath.Join(cacheRoot, "Library", "Caches", "uniblue", "oui")
	if err := os.MkdirAll(macCache, 0o755); err != nil {
		t.Fatal(err)
	}
	rawOUI, err := os.ReadFile(filepath.Join(ouiDir, "ieee-oui.tsv.gz"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(macCache, "ieee-oui.tsv.gz"), rawOUI, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CACHE_HOME", cacheRoot)
	t.Setenv("HOME", cacheRoot)

	clApple := buildCheckTestClient("127.0.0.1", "", "00:1c:b3:aa:bb:cc", "")
	if clApple.OUI != "Apple, Inc." {
		t.Fatalf("expected Apple OUI resolved from local IEEE cache, got %+v", clApple)
	}

	// Explicit -oui override works even without a MAC.
	clOverride := buildCheckTestClient("127.0.0.1", "", "", "CustomVendor")
	if clOverride.OUI != "CustomVendor" {
		t.Fatalf("expected explicit -oui override, got %+v", clOverride)
	}

	// 4. reportUnevaluableCheckHints surfaces missing preconditions for both
	// single-check and full-suite runs, including unresolved -mac OUI lookups.
	testChecks := []*checks.Check{
		{ID: "UB-T1", Preconditions: checks.Preconditions{HostnameRegex: "foo"}},
		{ID: "UB-T2", Preconditions: checks.Preconditions{OUIContains: []string{"Apple"}}},
		{ID: "UB-T3", Preconditions: checks.Preconditions{MDNSTypeAny: []string{"_hap._tcp"}}},
	}

	var hintAll bytes.Buffer
	reportUnevaluableCheckHints(&hintAll, testChecks, unifi.Client{IP: "127.0.0.1"}, false)
	allMsg := hintAll.String()
	for _, want := range []string{"hostname-gated", "OUI-gated", "LAN-discovery-gated"} {
		if !strings.Contains(allMsg, want) {
			t.Fatalf("expected full-suite hint to mention %q, got:\n%s", want, allMsg)
		}
	}

	var hintUnresolvedOUI bytes.Buffer
	reportUnevaluableCheckHints(&hintUnresolvedOUI, []*checks.Check{testChecks[1]}, unifi.Client{IP: "127.0.0.1", MAC: "aa:bb:cc:dd:ee:ff"}, true)
	if !strings.Contains(hintUnresolvedOUI.String(), "uniblue oui sync") {
		t.Fatalf("expected single-check unresolved OUI hint, got:\n%s", hintUnresolvedOUI.String())
	}
	var out, errBuf bytes.Buffer
	if err := runCheckTest(t.Context(), []string{"-target", "127.0.0.19", "-check", "UB-0047"}, &out, &errBuf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "not evaluated") || strings.Contains(out.String(), "No findings matched.") {
		t.Fatalf("standalone discovery-only check: %s", out.String())
	}
}

// TestPrintReportFirmwareCoverage checks that the CLI marks infrastructure OK only when every
// device reports current firmware, and counts updates apart from unknown status.
func TestPrintReportFirmwareCoverage(t *testing.T) {
	for _, tc := range []struct {
		name, line            string
		total, clean, unknown int
	}{
		{"empty", "UniFi Infrastructure: no devices reported", 0, 0, 0},
		{"current", "[OK] UniFi Infrastructure: 1/1 device(s) up to date", 1, 1, 0},
		{"unknown", "UniFi Infrastructure: 0/1 device(s) up to date, 0 with an update available, 1 with unknown status", 1, 0, 1},
		{"mixed", "UniFi Infrastructure: 1/3 device(s) up to date, 1 with an update available, 1 with unknown status", 3, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := risk.Report{UniFiDeviceCount: tc.total, CleanUniFiDevices: tc.clean, UnknownFirmwareDevices: tc.unknown}
			var out bytes.Buffer
			printReport(&out, &unifi.Snapshot{}, report, nil, nil, nil, nil, true)
			if !strings.Contains(out.String(), "\n  - "+tc.line+"\n") {
				t.Errorf("missing %q in report:\n%s", tc.line, out.String())
			}
		})
	}
}

// TestWANReportCoverage requires both forwarding tables for an empty inventory claim.
func TestWANReportCoverage(t *testing.T) {
	for _, tc := range []struct {
		visibility *unifi.SiteVisibility
		complete   bool
	}{
		{nil, false}, {&unifi.SiteVisibility{}, false},
		{&unifi.SiteVisibility{PortForwardsAvailable: true}, false}, {&unifi.SiteVisibility{NATRulesAvailable: true}, false},
		{&unifi.SiteVisibility{PortForwardsAvailable: true, NATRulesAvailable: true, MissingFeeds: []string{"nat-rules (HTTP 503)"}}, false},
		{&unifi.SiteVisibility{PortForwardsAvailable: true, NATRulesAvailable: true}, true},
	} {
		var inventory bytes.Buffer
		printInventory(&inventory, &unifi.Snapshot{Visibility: tc.visibility}, nil)
		if strings.Contains(inventory.String(), "Port Forwards: 0\n") != tc.complete || strings.Contains(inventory.String(), "Port Forwards: incomplete") == tc.complete {
			t.Errorf("inventory visibility %+v: %s", tc.visibility, inventory.String())
		}
		for _, forward := range []bool{false, true} {
			var report risk.Report
			if forward {
				report.WANSurface = []risk.ExposureAssessment{{Forward: unifi.PortForward{Name: "Reviewed rule"}}}
			}
			var out bytes.Buffer
			printReport(&out, &unifi.Snapshot{Visibility: tc.visibility}, report, nil, nil, nil, nil, false)
			text := out.String()
			if strings.Contains(text, "WAN Exposure Surface (incomplete)") == tc.complete ||
				strings.Contains(text, "No active WAN port forwards.") != (tc.complete && !forward) ||
				strings.Contains(text, "0 enabled forward(s)") != (tc.complete && !forward) ||
				strings.Contains(text, "Reviewed rule") != forward {
				t.Errorf("visibility %+v, forward %t:\n%s", tc.visibility, forward, text)
			}
		}
	}
}

// TestPrintReportCleanProbedExcludesSkippedHostFindings checks that the report counts
// completed, partial and skipped hosts separately.
func TestPrintReportCleanProbedExcludesSkippedHostFindings(t *testing.T) {
	snap := &unifi.Snapshot{Site: "default", ControllerType: "integration-v1"}
	probedClient := unifi.Client{IP: "192.168.1.50", MAC: "aa:bb:cc:00:00:50", Name: "clean-host"}
	excludedNAS := unifi.Client{IP: "192.168.1.20", MAC: "aa:bb:cc:00:00:20", Name: "excluded-nas"}

	snap.Clients = []unifi.Client{probedClient, excludedNAS, {IP: "192.0.2.3"}, {IP: "192.0.2.4"}}
	findings := []checks.Finding{
		{
			CheckID:           "UB-UNIFI-PORTFWD",
			EffectiveSeverity: checks.SeverityHigh,
			Client:            excludedNAS,
		},
		{
			CheckID:           "UB-INV-INFO",
			ClaimKind:         checks.ClaimServiceObserved,
			BaseSeverity:      checks.SeverityInfo,
			EffectiveSeverity: checks.SeverityInfo,
			Client:            probedClient,
		},
	}
	profiles := []probe.HostProfile{{Client: probedClient, ScannedAt: time.Now(), SweepComplete: true, AssessmentComplete: true}}
	rep := risk.Evaluate(snap, findings, config.NetworkConfig{}, profiles...)

	var buf bytes.Buffer
	printReport(&buf, snap, rep, nil, profiles, nil, nil, false)
	if !strings.Contains(buf.String(), "1/1 probed host(s) passed (3 skipped/excluded)") {
		t.Fatalf("expected 1/1 clean probed hosts when only excluded host has finding, got:\n%s", buf.String())
	}

	// When the probed host itself has a non-inventory finding, count drops to 0/1.
	findings = append(findings, checks.Finding{
		CheckID:           "UB-0001",
		EffectiveSeverity: checks.SeverityHigh,
		Client:            probedClient,
	})
	rep = risk.Evaluate(snap, findings, config.NetworkConfig{}, profiles...)
	buf.Reset()
	printReport(&buf, snap, rep, nil, profiles, nil, nil, false)
	if !strings.Contains(buf.String(), "0/1 probed host(s) passed (3 skipped/excluded)") {
		t.Fatalf("expected 0/1 clean probed hosts when probed host has finding, got:\n%s", buf.String())
	}
	profiles = append(profiles,
		probe.HostProfile{Client: snap.Clients[2], ProbeIP: snap.Clients[2].IP, ScannedAt: time.Now()},
		probe.HostProfile{Client: snap.Clients[3], ProbeIP: snap.Clients[3].IP, ScannedAt: time.Now(), SweepComplete: true, UnassessedPorts: []int{9100}},
	)
	buf.Reset()
	printReport(&buf, snap, rep, nil, profiles, nil, nil, false)
	if !strings.Contains(buf.String(), "0 of 4 active hosts passed; 2 partially assessed, 1 skipped or excluded") {
		t.Fatalf("missing partial assessment in report:\n%s", buf.String())
	}
	keys := risk.ProbedHosts(snap.Clients, profiles).HostKeys()
	if _, found := keys[snap.Clients[2].IP]; found {
		t.Fatal("incomplete sweep can resolve previous findings")
	}
	if _, found := keys[snap.Clients[3].IP]; !found {
		t.Fatal("finished sweep cannot resolve previous findings on a partially assessed host")
	}
}

// TestEnrichSiteAndProfilesMatchesDeviceChildrenForOfflineExport verifies that
// CLI enrichment attaches child devices owned by a UniFi infrastructure device
// (such as a UDM Pro / UNVR recorder) so offline topology exports match the
// live dashboard.
func TestEnrichSiteAndProfilesMatchesDeviceChildrenForOfflineExport(t *testing.T) {
	dir := t.TempDir()
	invPath := filepath.Join(dir, "nvr.yaml")
	invYAML := `parent_mac: "aa:00:00:00:00:01"
devices:
  - id: "cam-front"
    name: "Front Porch Camera"
    category: "camera"
    role: "PoE Security Camera"
`
	if err := os.WriteFile(invPath, []byte(invYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	snap := &unifi.Snapshot{
		Site: "default",
		Devices: []unifi.Device{
			{MAC: "aa:00:00:00:00:01", IP: "10.0.1.1", Name: "UDM-Pro Protect", Model: "UDM-Pro", Type: "udm"},
		},
	}
	devChildren := enrichSiteAndProfiles(snap, nil, config.NetworkConfig{
		BridgeInventories: []config.BridgeInventoryConfig{
			{Format: "nvr", Path: invPath},
		},
	})
	if len(devChildren["aa:00:00:00:00:01"]) != 1 || devChildren["aa:00:00:00:00:01"][0].Name != "Front Porch Camera" {
		t.Fatalf("expected offline CLI enrichment to match recorder child camera, got %+v", devChildren)
	}
}

// TestWatchSessionPreservesUnavailableSettingsAcrossTransientOutage verifies
// that a transient rest/setting failure in `uniblue watch` carries forward the
// last-known SecuritySettings so UB-UNIFI-SSH-PASSWORD and UB-UNIFI-UPNP-ENABLED
// are neither dropped from persisted state nor re-alerted upon recovery.
func TestWatchSessionPreservesUnavailableSettingsAcrossTransientOutage(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	cfg := config.Default()
	cfg.State.Path = statePath

	makeHealthySnap := func() *unifi.Snapshot {
		return &unifi.Snapshot{
			Site: "default",
			SecuritySettings: &unifi.SiteSecuritySettings{
				SSHEnabled:           true,
				SSHPasswordAuth:      true,
				SSHPasswordAuthKnown: true,
				UPnPEnabled:          true,
			},
			Visibility: &unifi.SiteVisibility{
				SettingsAvailable: true,
				WLANsAvailable:    true,
			},
		}
	}
	makeOutageSnap := func() *unifi.Snapshot {
		return &unifi.Snapshot{
			Site:             "default",
			SecuritySettings: nil,
			Visibility: &unifi.SiteVisibility{
				SettingsAvailable: false,
				WLANsAvailable:    true,
			},
		}
	}

	var cycle int
	var sentDiffs []risk.Diff
	var logBuf bytes.Buffer
	var sess *watchSession
	sess = &watchSession{
		cfg:    cfg,
		minSev: checks.SeverityMedium,
		logger: slog.New(slog.NewTextHandler(&logBuf, nil)),
		scanFn: func(context.Context) (*scanResult, error) {
			cycle++
			var snap *unifi.Snapshot
			if cycle == 2 {
				snap = makeOutageSnap()
			} else {
				snap = makeHealthySnap()
			}
			sess.adoptTelemetry(snap)
			rep := risk.Evaluate(snap, nil, cfg.Network)
			return &scanResult{snap: snap, netCfg: cfg.Network, report: rep}, nil
		},
		sendWithIDFn: func(_ context.Context, _, _ string, diff risk.Diff) error {
			sentDiffs = append(sentDiffs, diff)
			return nil
		},
		loadFn: risk.LoadState,
		saveFn: risk.SaveState,
	}

	// Cycle 1: baseline establishes UB-UNIFI-SSH-PASSWORD and UB-UNIFI-UPNP-ENABLED.
	sess.runCycle(context.Background())
	if len(sentDiffs) != 1 {
		t.Fatalf("cycle 1: expected 1 initial alert batch, got %d", len(sentDiffs))
	}
	hasSSH, hasUPnP := false, false
	for _, f := range sentDiffs[0].NewFindings {
		if f.CheckID == "UB-UNIFI-SSH-PASSWORD" {
			hasSSH = true
		}
		if f.CheckID == "UB-UNIFI-UPNP-ENABLED" {
			hasUPnP = true
		}
	}
	if !hasSSH || !hasUPnP {
		t.Fatalf("cycle 1: expected both UB-UNIFI-SSH-PASSWORD and UB-UNIFI-UPNP-ENABLED, got %+v", sentDiffs[0].NewFindings)
	}

	// Cycle 2: transient rest/setting failure must preserve both findings in state.
	sess.runCycle(context.Background())
	if len(sentDiffs) != 1 {
		t.Fatalf("cycle 2: expected no alert during transient settings outage, got %d", len(sentDiffs))
	}
	persisted, err := risk.LoadState(statePath)
	if err != nil {
		t.Fatalf("LoadState after cycle 2: %v", err)
	}
	keptSSH, keptUPnP := false, false
	for k := range persisted.Findings {
		if strings.HasPrefix(k, "UB-UNIFI-SSH-PASSWORD|") {
			keptSSH = true
		}
		if strings.HasPrefix(k, "UB-UNIFI-UPNP-ENABLED|") {
			keptUPnP = true
		}
	}
	if !keptSSH || !keptUPnP {
		t.Fatalf("cycle 2 dropped settings findings from persisted state during transient outage: %+v", persisted.Findings)
	}

	// Cycle 3: rest/setting recovers; must NOT re-alert on already-known findings.
	sess.runCycle(context.Background())
	if len(sentDiffs) != 1 {
		t.Fatalf("cycle 3 re-alerted after transient settings outage recovery: sentDiffs=%+v", sentDiffs)
	}
}

// TestCVEHistoryFromOfflineSync exercises the CLI against cached archives and
// checks that refreshing a high-profile product leaves the alert baseline intact.
func TestCVEHistoryFromOfflineSync(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	cache := filepath.Join(dir, "cache")
	feeds := filepath.Join(cache, "feeds")
	if err := os.MkdirAll(feeds, 0o755); err != nil {
		t.Fatal(err)
	}
	const baseline = "existing alert baseline"
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("uniblue-state.json", baseline)
	write(filepath.Join(cache, "stats.json"), "{}")
	now := time.Now().UTC()
	year := now.Year()
	date := now.Format(time.DateOnly)
	write(filepath.Join(cache, "kev.json"), fmt.Sprintf(`{"vulnerabilities":[{"cveID":"CVE-%d-1234","dateAdded":%q}]}`, year, date))
	for y := year - 2; y <= year; y++ {
		feed := fmt.Sprintf(`{"vulnerabilities":[{"cve":{"id":"CVE-%d-1234","published":"%s","metrics":{"cvssMetricV40":[{"cvssData":{"baseScore":9.5,"vectorString":"CVSS:4.0/AV:N/PR:N/UI:P"}}]},"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:example:portal:*"}]}]}]}}]}`, y, date)
		if y == year-1 {
			feed = strings.ReplaceAll(feed, date, fmt.Sprintf("%d-01-01", y))
			feed = strings.ReplaceAll(feed, ":portal:", ":other:")
		}
		if y == year-2 {
			feed = fmt.Sprintf(`{"vulnerabilities":[{"cve":{"id":"CVE-%d-2222","published":"%d-01-01"}}]}`, y, y)
		}
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write([]byte(feed)); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(feeds, fmt.Sprintf("nvdcve-2.0-%d.json.gz", y)), buf.String())
	}
	var out bytes.Buffer
	if err := run([]string{"cve", "sync", "-cache", cache, "-since", fmt.Sprint(year - 2)}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run([]string{"cve", "history", "-cache", cache, "example", "portal"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"high-profile target", "CISA KEV: 1 (latest addition " + date + ")", "1y AV:N High/Critical: 1",
		"3y AV:N High/Critical: unavailable", "5y AV:N High/Critical: unavailable", fmt.Sprintf("%d NVD CPE coverage 0/1", year-2)} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in history:\n%s", want, &out)
		}
	}
	out.Reset()
	if err := run([]string{"cve", "history", "-cache", cache, "opaque", "sensor"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "unknown (opaque firmware - not evidence of safety)") {
		t.Fatalf("opaque history: %s", &out)
	}
	raw, err := os.ReadFile("uniblue-state.json")
	if err != nil || string(raw) != baseline {
		t.Fatalf("alert baseline after cache commands: %q, %v", raw, err)
	}
	if _, err := os.Stat("uniblue-state.json.pending-webhooks.json"); !os.IsNotExist(err) {
		t.Fatalf("unexpected alert queue after cache commands: %v", err)
	}
}

// TestActionQueueBenefits verifies that CLI action lanes label downstream
// protected assets explicitly so they are not confused with the port subject.
func TestActionQueueBenefits(t *testing.T) {
	const title = "Secure outdoor port 13 on Garden (feeds U7 Outdoor)"
	r := blast.Report{Actions: []blast.Action{{
		Title: title, Lane: blast.LaneReduceExposure, HighestTierReduced: blast.P3, Benefits: []string{"Recorder", "Indoor AP"},
	}}}
	for _, printQueue := range []func(io.Writer, blast.Report){printBlast, printActionQueueSummary} {
		var out strings.Builder
		printQueue(&out, r)
		if !strings.Contains(out.String(), "[Medium] "+title+" (helps protect Recorder, Indoor AP)") {
			t.Errorf("missing labeled benefits in action lane:\n%s", out.String())
		}
	}
}

// TestServiceSettingQueue verifies that multiple SSH weak-algorithm findings on
// one port bundle into a single ranked CLI entry while keeping distinct
// individual action titles and IDs in the full Blast report.
func TestServiceSettingQueue(t *testing.T) {
	cl := unifi.Client{Name: "Heatpump", MAC: "02:00:00:00:00:09", IP: "192.0.2.9"}
	profiles := []probe.HostProfile{{Client: cl, ProbeIP: cl.IP, Services: []probe.Service{{
		Protocol: "ssh", Port: 22, Findings: []probe.ServiceFinding{
			{ID: "ssh-weak-mac", Severity: "low"}, {ID: "ssh-weak-kex", Severity: "medium"}, {ID: "ssh-weak-cipher", Severity: "medium"},
		},
	}}}}
	r := blast.Evaluate(blast.Input{Findings: checks.FindingsFromProfiles(profiles, nil)})
	const title = "Review Heatpump on port 22"
	var members []string
	for _, setting := range []struct{ id, title string }{
		{"CIPHER", "Weak SSH Cipher"}, {"KEX", "Weak SSH Key Exchange"}, {"MAC", "Weak SSH MAC"},
	} {
		id := "act:check:NERVA-SSH-WEAK-" + setting.id + ":" + cl.MAC + ":tcp/22"
		members = append(members, id)
		if !slices.ContainsFunc(r.Actions, func(a blast.Action) bool {
			return a.ID == id && a.Title == title+" ("+setting.title+")" && a.HighestTierReduced == ""
		}) {
			t.Fatalf("missing individual remedy %s: %+v", id, r.Actions)
		}
	}
	bundle := r.Actions[0]
	if bundle.ID != "act:check-service:"+cl.MAC+":tcp/22" || bundle.HighestTierReduced == "" ||
		bundle.Title != title+" (3 settings)" || bundle.Reason != "Weak SSH Cipher, Weak SSH Key Exchange, Weak SSH MAC" ||
		!slices.Equal(bundle.BundledActions, members) {
		t.Fatal(bundle)
	}
	var summary, detail strings.Builder
	printActionQueueSummary(&summary, r)
	printBlast(&detail, r)
	if !strings.Contains(summary.String(), "Reduce exposure (1):") {
		t.Fatal(summary.String())
	}
	for _, out := range []string{summary.String(), detail.String()} {
		if strings.Count(out, "] "+title) != 1 || !strings.Contains(out, "] "+bundle.Title) {
			t.Fatal(out)
		}
	}
}

// inventoryConfig provides incomplete honeypot settings, a probe-eligible sensor
// and an empty CVE cache. The controller withholds firewall rules.
func inventoryConfig(t *testing.T) (string, string) {
	t.Helper()
	t.Setenv("UNIBLUE_UNIFI_URL", "")
	sensor := httptest.NewUnstartedServer(http.NotFoundHandler())
	sensor.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			t.Error("sensor received a connection without usable honeypot settings")
		}
	}
	sensor.Start()
	t.Cleanup(sensor.Close)
	addr := sensor.Listener.Addr().(*net.TCPAddr)
	ctrl := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" && !(r.Method == "POST" && strings.Contains(r.URL.Path, "/system-log/")) {
			t.Errorf("unexpected controller write: %s %s", r.Method, r.URL.Path)
		}
		switch {
		case r.URL.Path == "/proxy/network/integration/v1/sites":
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"site","name":"Default","internalReference":"default"}]}`)
		case strings.HasSuffix(r.URL.Path, "/clients"):
			fmt.Fprintf(w, `{"count":3,"totalCount":3,"data":[
				{"id":"sensor","name":"Sensor","ipAddress":%q,"networkId":"iot","type":"WIRED"},
				{"id":"honeypot","ipAddress":"192.0.2.10"},{"id":"excluded","ipAddress":"192.0.2.11"}]}`, addr.IP.String())
		case strings.HasSuffix(r.URL.Path, "/rest/setting"):
			io.WriteString(w, `{"data":[{"key":"ips","honeypot_enabled":true,"honeypot":[{"ip_address":"192.0.2.10"},{"network_id":"iot"}]}]}`)
		case strings.HasSuffix(r.URL.Path, "/networks"):
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"iot","name":"IoT"}]}`)
		case strings.HasSuffix(r.URL.Path, "/firewall/policies"):
			http.Error(w, "unavailable", http.StatusForbidden)
		default:
			io.WriteString(w, `{"count":0,"totalCount":0,"data":[]}`)
		}
	}))
	t.Cleanup(ctrl.Close)
	dir := t.TempDir()
	path := filepath.Join(dir, "site.yaml")
	state := filepath.Join(dir, "state.json")
	cfg := "unifi:\n  url: " + ctrl.URL + "\n  api_key: example\n  insecure_skip_verify: true\nstate:\n  path: " + state + "\n"
	cfg += "cve:\n  cache_dir: " + filepath.Join(dir, "cve") + "\n"
	cfg += fmt.Sprintf("scan:\n  ports: [%d]\n", addr.Port)
	cfg += "network:\n  exclude_ips: [192.0.2.11]\n"
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "cve", "vendors"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cve", "stats.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	return path, state
}

// TestStaticHTMLStdout checks that shell redirection captures a complete report
// and that topology can skip correlation even when a local index is available.
func TestStaticHTMLStdout(t *testing.T) {
	path, _ := inventoryConfig(t)
	t.Chdir(filepath.Dir(path))
	for _, tc := range []struct {
		args      []string
		cveLoaded bool
	}{
		{[]string{"demo", "-out", "-"}, true},
		{[]string{"topology", "-config", path, "-no-probe", "-out", "-"}, true},
		{[]string{"topology", "-config", path, "-no-probe", "-out", "-", "-no-cve"}, false},
	} {
		var out bytes.Buffer
		if err := run(tc.args, &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		html := strings.TrimSpace(out.String())
		if !strings.HasPrefix(html, "<!doctype html>") || !strings.HasSuffix(html, "</html>") ||
			!strings.Contains(html, fmt.Sprintf(`"cve_loaded":%t`, tc.cveLoaded)) {
			t.Errorf("%v did not write a standalone HTML report with cve_loaded=%t", tc.args, tc.cveLoaded)
		}
	}
	if _, err := os.Stat("-"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected file for stdout destination: %v", err)
	}
	export := filepath.Join(filepath.Dir(path), "topology.html")
	if err := run([]string{"topology", "-config", path, "-no-probe", "-no-cve", "-out", export}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(export)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatalf("topology export is not private: %v, %v", info, err)
	}
}

// TestCanceledProbeReports cancels each command after inventory collection and
// before its first probe finishes. Neither report should claim success.
func TestCanceledProbeReports(t *testing.T) {
	for _, args := range [][]string{{"inventory", "-probe", "-json"}, {"cve", "explore"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			listener := httptest.NewUnstartedServer(http.NotFoundHandler())
			listener.Config.ConnState = func(_ net.Conn, s http.ConnState) {
				if s == http.StateNew {
					cancel()
				}
			}
			listener.Start()
			defer listener.Close()
			ctrl := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/sites"):
					io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`)
				case strings.HasSuffix(r.URL.Path, "/clients"):
					io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"local","ipAddress":"127.0.0.1","type":"WIRED"}]}`)
				case strings.HasSuffix(r.URL.Path, "/rest/setting"):
					io.WriteString(w, `{"data":[{"key":"ips","honeypot_enabled":false}]}`)
				default:
					io.WriteString(w, `{"count":0,"totalCount":0,"data":[]}`)
				}
			}))
			defer ctrl.Close()
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "vendors"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "stats.json"), []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "config.yaml")
			raw := fmt.Sprintf("unifi:\n  url: %s\n  api_key: local\nscan:\n  ports: [%d]\ncve:\n  cache_dir: %s\n", ctrl.URL, listener.Listener.Addr().(*net.TCPAddr).Port, dir)
			if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			var err error
			if args[0] == "inventory" {
				err = runInventory(ctx, append(args[1:], "-config", path), &out, io.Discard)
			} else {
				err = runCVEExplore(ctx, []string{"-config", path}, &out, io.Discard)
			}
			if !errors.Is(err, context.Canceled) || out.Len() != 0 {
				t.Fatalf("canceled probe wrote %d bytes and returned %v", out.Len(), err)
			}
		})
	}
}

// TestBlastShadowCommand exercises both output modes against a controller that
// provides inventory while withholding firewall rules.
func TestBlastShadowCommand(t *testing.T) {
	path, state := inventoryConfig(t)
	args := []string{"blast", "-config", path, "-no-probe", "-no-cve"}
	var out bytes.Buffer
	if err := run(args, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Fix now", "Reduce exposure", "Verify", "Device internet access"} {
		if !strings.Contains(out.String(), want) {
			t.Fatal(out.String())
		}
	}
	out.Reset()
	if err := run(append(args, "-json"), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var report blast.Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || len(report.Actions) == 0 {
		t.Fatalf("missing JSON assessment: %v %s", err, out.Bytes())
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("shadow command changed scan state: %v", err)
	}
}

// TestCLIOverrideSidecar checks that each invocation reads the current policy
// and that a corrupt file stops evaluations, including the watch loop.
func TestCLIOverrideSidecar(t *testing.T) {
	path, state := inventoryConfig(t)
	sidecar := overrides.SidecarPath(state)
	for _, tier := range []string{"crown", "disposable"} {
		if err := overrides.SaveFile(sidecar, overrides.File{AssetTiers: []overrides.AssetTierOverride{{Host: "sensor", Tier: tier}}}); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := runBlast(t.Context(), []string{"-config", path, "-no-probe", "-no-cve", "-json"}, &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		var report blast.Report
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(report.Simulation.Nodes, func(n blast.SimNode) bool { return n.ID == "sensor" && n.Tier == tier }) {
			t.Fatalf("expected tier %s in blast inventory: %+v", tier, report.Simulation.Nodes)
		}
	}
	if err := os.WriteFile(sidecar, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, command := range map[string]func(context.Context, []string, io.Writer, io.Writer) error{
		"scan": runScan, "watch": runWatch, "topology": runTopology, "blast": runBlast, "ports": runPorts,
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		err := command(ctx, []string{"-config", path}, io.Discard, io.Discard)
		cancel()
		if !errors.Is(err, errLoadOverrides) || !strings.Contains(err.Error(), sidecar) {
			t.Errorf("%s: expected corrupt sidecar error, got %v", name, err)
		}
	}
}

// TestWatchStartupErrors stops watch before any controller request on a corrupt or null
// baseline or a missing SSH audit key, and leaves the state file untouched.
func TestWatchStartupErrors(t *testing.T) {
	t.Setenv("UNIBLUE_UNIFI_URL", "")
	t.Setenv("UNIBLUE_WEBHOOK_URL", "")
	for _, tc := range []struct{ name, state, want string }{
		{"corrupt state", "{", "parse state"},
		{"null state", "null", "expected a JSON object, got null"},
		{"missing audit key", `{"findings":{}}`, "read ssh public key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var polls atomic.Int32
			ctrl := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				polls.Add(1)
				if strings.HasSuffix(r.URL.Path, "/sites") {
					io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`)
					return
				}
				io.WriteString(w, `{"count":0,"totalCount":0,"data":[]}`)
			}))
			defer ctrl.Close()
			dir := t.TempDir()
			path, state := filepath.Join(dir, "config.yaml"), filepath.Join(dir, "state.json")
			cfg := "unifi:\n  url: " + ctrl.URL + "\n  api_key: fixture\nstate:\n  path: " + state + "\n"
			badPath := state
			if tc.name == "missing audit key" {
				badPath = filepath.Join(dir, "missing.pub")
				cfg += "scan:\n  ssh_key_audit:\n    usernames: [audit]\n    public_key_files: [" + badPath + "]\n"
			}
			if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(state, []byte(tc.state), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			err := runWatch(ctx, []string{"-config", path}, io.Discard, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), badPath) {
				t.Errorf("want %q error naming %s; got %v", tc.want, badPath, err)
			}
			if tc.name == "corrupt state" && (err == nil || !strings.Contains(err.Error(), "reset")) {
				t.Errorf("missing explicit reset instruction: %v", err)
			}
			if raw, err := os.ReadFile(state); err != nil || string(raw) != tc.state || polls.Load() != 0 {
				t.Errorf("state=%q err=%v controller requests=%d", raw, err, polls.Load())
			}
		})
	}
}

// TestWatchControllerPinStorage stops watch on an unusable trust record before any
// request reaches the controller, but keeps watching through an unreachable controller.
func TestWatchControllerPinStorage(t *testing.T) {
	ctrl := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("request reached controller despite unsafe pin storage")
	}))
	t.Cleanup(ctrl.Close)
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = ctrl.URL, "fixture"
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cfg.UniFi.PinPath, 0700); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	w := &watchSession{cfg: cfg, logger: slog.New(slog.NewTextHandler(&logs, nil)), loadFn: risk.LoadState}
	w.scanFn = func(ctx context.Context) (*scanResult, error) {
		return executeCycle(ctx, cfg, nil, w, w.prevState, false)
	}
	err := w.runCycle(t.Context())
	var fileErr *os.PathError
	if !errors.As(err, &fileErr) || fileErr.Path != cfg.UniFi.PinPath || !errors.Is(err, os.ErrPermission) {
		t.Errorf("unsafe pin: want filesystem error for %s, got %v", cfg.UniFi.PinPath, err)
	}
	ctrl.Close()
	if err := w.runCycle(t.Context()); err != nil || !strings.Contains(logs.String(), "connection refused") {
		t.Fatalf("unreachable controller: err=%v logs=%s", err, &logs)
	}
}

// TestWatchFindingProbeAddress checks finding alerts and severity across repeated
// profiles, changes of probe address, and expiry of unresolved observations.
func TestWatchFindingProbeAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const a, b = "fd00::a", "fd00::b"
		cl := unifi.Client{MAC: "02:00:00:00:00:50", IPv6: []string{a, b}}
		other := unifi.Client{MAC: "02:00:00:00:00:51", IPv6: []string{a}}
		key := "NERVA-SMB-V1-ENABLED|" + cl.MAC + "|445|smb-v1"
		cycle := &scanResult{snap: &unifi.Snapshot{Clients: []unifi.Client{cl, other}}}
		cfg := config.Default()
		cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
		var sent []risk.Diff
		w := &watchSession{cfg: cfg, logger: slog.New(slog.NewTextHandler(io.Discard, nil)), minSev: checks.SeverityHigh,
			loadFn: risk.LoadState, saveFn: risk.SaveState,
			scanFn:       func(context.Context) (*scanResult, error) { return cycle, nil },
			sendWithIDFn: func(_ context.Context, _, _ string, d risk.Diff) error { sent = append(sent, d); return nil },
		}
		run := func(ip string, at time.Time, severity, wantSeverity, wantChange string, wantSeen time.Time) {
			t.Helper()
			service := func(level string) []probe.Service {
				return []probe.Service{{Port: 445, Protocol: "smb", Transport: "tcp", Findings: []probe.ServiceFinding{{ID: "smb-v1-enabled", Severity: level}}}}
			}
			hp := probe.HostProfile{Client: cl, ProbeIP: ip, ScannedAt: at, SweepComplete: true}
			if severity != "" {
				hp.Services = service(severity)
			}
			older := hp
			older.ScannedAt, older.Services = at.Add(-time.Hour), service("high")
			cycle.profiles = []probe.HostProfile{hp, older, {Client: other, ProbeIP: a, ScannedAt: time.Now(), SweepComplete: true}}
			var cached []checks.Finding
			if len(sent) == 0 {
				check := &checks.Check{ID: "cached-smb", Property: "smb-v1", Severity: checks.SeverityHigh,
					Preconditions: checks.Preconditions{ServiceProtoAny: []string{"smb"}}, Probe: checks.ProbeSpec{Type: "observe"}}
				cached = checks.NewRunner([]*checks.Check{check}, 1).RunHost(t.Context(), older)
				if len(cached) != 1 {
					t.Fatalf("expected one cached passive finding, got %v", cached)
				}
			}
			cycle.report.Findings = append(cached, checks.FindingsFromProfiles(cycle.profiles, cached)...)
			// A new forward makes watch deliver the diff even when the finding is unchanged
			i := len(sent)
			cycle.snap.PortForwards = []unifi.PortForward{{Enabled: true, Proto: "tcp", DstPort: fmt.Sprint(8000 + i), FwdIP: "192.0.2.1", FwdPort: "80"}}
			if err := w.runCycle(t.Context()); err != nil || len(sent) != i+1 {
				t.Fatalf("scan at %s: err=%v, deliveries=%d", ip, err, len(sent))
			}
			d := sent[i]
			sev, retained := w.prevState.Findings[key]
			if len(d.NewFindings) > 1 || (len(d.NewFindings) == 1) != (wantChange == "new") || len(d.EscalatedFindings) != 0 || slices.Contains(d.ResolvedKeys, key) != (wantChange == "resolved") ||
				retained != (wantSeverity != "") || retained && sev.String() != wantSeverity || !w.prevState.FindingLastSeen[key].Equal(wantSeen) {
				t.Fatalf("scan at %q: new=%v escalated=%v resolved=%v retained=%t severity=%s seen=%v", ip, d.NewFindings, d.EscalatedFindings, d.ResolvedKeys, retained, sev, w.prevState.FindingLastSeen[key])
			}
		}
		first := time.Now().UTC()
		run(a, first, "critical", "critical", "new", first)
		time.Sleep(6 * 24 * time.Hour)
		run(a, first, "critical", "critical", "", first)
		w.stateLoaded = false
		second := time.Now().UTC()
		run(b, second, "", "critical", "", first)
		run(a, first.Add(-time.Hour), "", "critical", "", first)
		run(b, second, "medium", "critical", "", second)
		w.stateLoaded = false
		run(a, first, "critical", "critical", "", second)
		time.Sleep(time.Second)
		run("fd00:0:0:0:0:0:0:a", time.Now(), "", "medium", "", second)
		time.Sleep(2 * 24 * time.Hour)
		run(a, first, "critical", "medium", "", second)
		run(b, time.Now(), "", "", "resolved", time.Time{})
		run("", time.Now(), "high", "high", "new", time.Now())
		unresolved := time.Now().UTC()
		time.Sleep(time.Second)
		run("", unresolved, "high", "high", "", unresolved)
		time.Sleep(8 * 24 * time.Hour)
		run("", unresolved, "high", "", "resolved", time.Time{})

		// A fresh profile can contain an older advertisement or cached authentication answer
		seen := time.Now().UTC().Add(-time.Hour)
		hp := probe.HostProfile{Client: cl, ProbeIP: b, ScannedAt: time.Now(),
			SSH:          &probe.SSHInfo{Port: 22, NoneAuthAccepted: true, AuthObservedAt: seen},
			MDNSServices: []probe.MDNSService{{Port: 443, Type: "_https._tcp", TargetIPs: []string{a}, ObservedAt: &seen}},
		}
		check := &checks.Check{ID: "advertised", Severity: checks.SeverityHigh,
			Preconditions: checks.Preconditions{MDNSTypeAny: []string{"_https._tcp"}}, Probe: checks.ProbeSpec{Type: "observe"}}
		cycle.profiles = []probe.HostProfile{hp}
		cycle.report.Findings = append(checks.NewRunner([]*checks.Check{check}, 1).RunHost(t.Context(), hp), checks.FindingsFromProfiles(cycle.profiles, nil)...)
		st := buildCycleState(nil, cycle, risk.ProbedHosts(cycle.snap.Clients, cycle.profiles), new(risk.Diff))
		if len(st.Findings) != 2 {
			t.Fatalf("expected the advertised service and SSH finding, got %v", st.Findings)
		}
		for key, at := range st.FindingLastSeen {
			if !at.Equal(seen) {
				t.Errorf("fresh profile re-dated %s to %v, want %v", key, at, seen)
			}
		}
	})
}

// TestWatchExactCVEAlerts follows a gateway firmware match through quiet seeding, a new
// advisory, cache loss, a restart, and KEV promotion. A burst of 151 advisories then
// splits into two deliveries, and the baseline advances only once both arrive.
func TestWatchExactCVEAlerts(t *testing.T) {
	ctrl := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/sites"):
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`)
		case strings.HasSuffix(r.URL.Path, "/devices"):
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"d1","macAddress":"02:00:00:00:00:01","ipAddress":"192.0.2.1","name":"Gateway","model":"UCG-Ultra","state":"ONLINE","firmwareVersion":"5.1.10","firmwareUpdatable":false}]}`)
		default:
			io.WriteString(w, `{"count":0,"totalCount":0,"data":[]}`)
		}
	}))
	defer ctrl.Close()
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = ctrl.URL, "fixture"
	cfg.UniFi.InsecureSkipVerify = true
	cfg.State.Path, cfg.CVE.CacheDir = filepath.Join(t.TempDir(), "state.json"), t.TempDir()
	shards := filepath.Join(cfg.CVE.CacheDir, "vendors")
	if err := os.Mkdir(shards, 0700); err != nil {
		t.Fatal(err)
	}
	stats := filepath.Join(cfg.CVE.CacheDir, "stats.json")
	writeCache := func(records ...cve.Record) {
		t.Helper()
		if err := os.WriteFile(stats, []byte(`{"vendor_count":1}`), 0600); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if err := json.NewEncoder(gz).Encode(records); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(shards, "ui.json.gz"), buf.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	old := cve.Record{ID: "CVE-2026-55111", Severity: checks.SeverityHigh, CVSS: 7.5,
		Matches: []cve.CPEMatch{{Part: "o", Vendor: "ui", Product: "unifi_cloud_gateway_ultra_firmware", EndExcl: "5.1.15"}}}
	added := old
	added.ID, added.KEV = "CVE-2026-55112", true
	var sent []risk.CVEAlert
	w := &watchSession{cfg: cfg, logger: slog.New(slog.NewTextHandler(io.Discard, nil)), minSev: checks.SeverityHigh,
		loadFn: risk.LoadState, saveFn: risk.SaveState,
		sendWithIDFn: func(_ context.Context, _, _ string, d risk.Diff) error {
			sent = append(sent, d.NewCVEs...)
			return nil
		},
	}
	w.scanFn = func(ctx context.Context) (*scanResult, error) {
		return executeCycle(ctx, cfg, nil, w, w.prevState, true)
	}
	run := func() *risk.State {
		t.Helper()
		if err := w.runCycle(t.Context()); err != nil {
			t.Fatal(err)
		}
		st, err := risk.LoadState(cfg.State.Path)
		if err != nil || st == nil {
			t.Fatalf("missing scan baseline: %v", err)
		}
		return st
	}
	writeCache(old)
	st := run()
	if len(st.ExactCVEs) != 1 || len(sent) != 0 {
		t.Errorf("quiet seed: exact_cves=%v alerts=%+v", st.ExactCVEs, sent)
	}
	writeCache(old, added)
	st = run()
	if len(sent) != 1 || sent[0].CVEID != added.ID || !sent[0].KEV || sent[0].MinFixedVersion != "5.1.15" {
		t.Fatalf("new exact advisory: got %+v", sent)
	}
	if err := os.Remove(stats); err != nil {
		t.Fatal(err)
	}
	const key = "02:00:00:00:00:01|unifi gateway (ucg-ultra)|5.1.10|CVE-2026-55112"
	if missed := run(); missed.ExactCVEs[key] != "high|kev" || !missed.ExactCVELastSeen[key].Equal(st.ExactCVELastSeen[key]) {
		t.Fatalf("cache outage changed the observation: %v %v", missed.ExactCVEs, missed.ExactCVELastSeen)
	}
	w.stateLoaded = false
	old.KEV = true
	writeCache(old, added)
	run()
	run()
	if len(sent) != 2 || sent[1].CVEID != old.ID || !sent[1].KEV {
		t.Fatalf("expected just the KEV promotion after restart: %+v", sent)
	}
	burst := []cve.Record{old, added}
	for i := range 151 {
		r := added
		r.ID = fmt.Sprintf("CVE-2026-%05d", 60000+i)
		burst = append(burst, r)
	}
	writeCache(burst...)
	var ids []string
	w.sendWithIDFn = func(_ context.Context, id, _ string, d risk.Diff) error {
		ids = append(ids, id)
		if got := len(d.NewCVEs); len(ids) == 1 && got != 150 || len(ids) > 1 && got != 1 {
			t.Fatalf("batch %d has %d CVEs", len(ids), got)
		}
		if len(ids) == 2 {
			return errors.New("receiver unavailable")
		}
		return nil
	}
	if st := run(); len(st.ExactCVEs) != 2 {
		t.Fatalf("partial delivery advanced baseline to %d CVEs", len(st.ExactCVEs))
	}
	if st := run(); len(st.ExactCVEs) != 153 || len(ids) != 3 || ids[0] == ids[1] || ids[1] != ids[2] {
		t.Fatal("missing or duplicate batch delivery after retry")
	}
}

// TestWatchControllerConnections looks up the site on every poll and closes all
// controller connections afterwards, including after a failed site lookup.
func TestWatchControllerConnections(t *testing.T) {
	var open, lookups atomic.Int32
	closed := make(chan struct{}, 1)
	ctrl := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/sites") {
			if lookups.Add(1) == 3 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`)
			return
		}
		io.WriteString(w, `{"count":0,"totalCount":0,"data":[]}`)
	}))
	ctrl.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			open.Add(1)
		case http.StateClosed:
			open.Add(-1)
			select {
			case closed <- struct{}{}:
			default:
			}
		}
	}
	ctrl.StartTLS()
	defer ctrl.Close()
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = ctrl.URL, "fixture"
	cfg.UniFi.InsecureSkipVerify = true
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	w := &watchSession{cfg: cfg}
	for poll := int32(1); poll <= 3; poll++ {
		_, err := executeCycle(t.Context(), cfg, nil, w, nil, false)
		if poll < 3 && err != nil || poll == 3 && (err == nil || !strings.Contains(err.Error(), "403")) {
			t.Fatalf("poll %d: unexpected scan result: %v", poll, err)
		}
		if got := lookups.Load(); got != poll {
			t.Fatalf("poll %d: got %d site lookups", poll, got)
		}
		deadline := time.After(2 * time.Second)
		for open.Load() != 0 {
			select {
			case <-closed:
			case <-deadline:
				t.Fatalf("poll %d left %d controller connections open", poll, open.Load())
			}
		}
	}
}

// TestWatchActionBaselineUpgrade runs a legacy baseline through a restart, a
// newly observed service and a VLAN rename using the watch notification path.
func TestWatchActionBaselineUpgrade(t *testing.T) {
	cfg := config.Default()
	cfg.State.Path = filepath.Join(t.TempDir(), "uniblue-state.json")
	if err := os.WriteFile(cfg.State.Path, []byte(`{"findings":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	cl := unifi.Client{MAC: "02:00:00:00:00:01", IP: "192.0.2.10", NetworkName: "Sensors"}
	action := blast.Action{ID: "act:check:service:" + cl.MAC + ":23", Title: "Restrict service", Lane: blast.LaneFixNow, HighestTierReduced: blast.P2}
	var exposed bool
	var sent []risk.Diff
	w := &watchSession{
		cfg: cfg, logger: slog.New(slog.NewTextHandler(io.Discard, nil)), minSev: checks.SeverityInfo,
		loadFn: risk.LoadState, saveFn: risk.SaveState,
		sendWithIDFn: func(_ context.Context, _, _ string, d risk.Diff) error { sent = append(sent, d); return nil },
		scanFn: func(context.Context) (*scanResult, error) {
			snap := &unifi.Snapshot{Clients: []unifi.Client{cl}}
			report := blast.Report{}
			raw := []checks.Finding{{CheckID: "existing", Client: cl, Port: 80, BaseSeverity: checks.SeverityMedium}}
			if exposed {
				raw = append(raw, checks.Finding{CheckID: "service", Client: cl, Port: 23, BaseSeverity: checks.SeverityHigh})
				report.Actions = []blast.Action{action}
			}
			return &scanResult{snap: snap, profiles: []probe.HostProfile{{Client: cl}}, netCfg: cfg.Network,
				report: risk.Evaluate(snap, raw, cfg.Network), blast: &report, cveLoaded: true}, nil
		},
	}
	w.runCycle(t.Context())
	st, err := risk.LoadState(cfg.State.Path)
	if err != nil || st == nil || st.ScoringVersion != risk.CurrentScoringVersion || st.Actions == nil || len(sent) != 0 {
		t.Fatalf("upgrade state=%+v err=%v alerts=%+v", st, err, sent)
	}
	w.stateLoaded = false
	exposed = true
	w.runCycle(t.Context())
	if len(sent) != 1 || len(sent[0].NewActions) != 1 || sent[0].NewActions[0].ID != action.ID || len(sent[0].NewFindings) != 0 {
		t.Fatalf("new exposure alerts = %+v", sent)
	}
	st, err = risk.LoadState(cfg.State.Path)
	if err != nil || st == nil || st.Actions[action.ID] != "P2" || st.ActionLastSeen[action.ID].IsZero() {
		t.Fatalf("exposure baseline=%+v err=%v", st, err)
	}
	cl.NetworkName = "Building automation"
	w.runCycle(t.Context())
	if len(sent) != 1 {
		t.Fatalf("VLAN rename triggered alerts: %+v", sent[1:])
	}
}

// TestSSHProbeSummary identifies the credential-free observation in redirected output.
func TestSSHProbeSummary(t *testing.T) {
	var out bytes.Buffer
	printLocalSSHKeyAudit(&out, []probe.HostProfile{{SSH: &probe.SSHInfo{NoneAuthAccepted: true}}})
	if !strings.Contains(out.String(), "SSH auth probe") || strings.Contains(out.String(), "key audit") {
		t.Fatal(out.String())
	}
}

// TestCheckTestScanSettings loads standalone safety settings without controller
// credentials and rejects unknown keys before creating a fingerprinter.
func TestCheckTestScanSettings(t *testing.T) {
	t.Setenv("UNIBLUE_UNIFI_URL", "")
	dir := t.TempDir()
	t.Chdir(dir)
	fp, err := checkTestFingerprinter(t.Context(), "config.yaml", false, nil, time.Second, unifi.Client{})
	if err != nil || fp.DisableSSHAuthProbe {
		t.Fatal("default scan settings", err)
	}
	path := filepath.Join(dir, "scan-settings.yaml")
	if _, err := checkTestFingerprinter(t.Context(), path, true, nil, time.Second, unifi.Client{}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing explicit scan settings: got %v, want file not found", err)
	}
	const settings = `scan:
  disable_ssh_auth_probe: true
overrides:
  probe_opt_outs:
    - {host: 127.0.0.1, transport: tcp, port: 22, mode: skip-active-probe}
`
	if err := os.WriteFile(path, []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	fp, err = checkTestFingerprinter(t.Context(), path, true, nil, time.Second, unifi.Client{})
	if err != nil || !fp.DisableSSHAuthProbe {
		t.Fatal("SSH opt-out", err)
	}
	for _, tc := range []struct{ key, typo string }{
		{"disable_ssh_auth_probe", "disable_ssh_auth_probes"},
		{"probe_opt_outs", "probe_opt_out"},
	} {
		if err := os.WriteFile(path, []byte(strings.Replace(settings, tc.key, tc.typo, 1)), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := checkTestFingerprinter(t.Context(), path, true, nil, time.Second, unifi.Client{})
		if err == nil || !strings.Contains(err.Error(), "field "+tc.typo+" not found") {
			t.Errorf("misspelled %s: got %v, want unknown field %s", tc.key, err, tc.typo)
		}
	}
}

// TestCheckTestControllerSettings checks authorization to construct a fingerprinter
// without probing a host. The default file and environment select a controller too.
func TestCheckTestControllerSettings(t *testing.T) {
	ctrl := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/proxy/network/integration/v1/sites":
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`)
		case "/proxy/network/api/s/default/rest/setting":
			w.WriteHeader(http.StatusForbidden)
		default:
			t.Errorf("unexpected controller request: %s", r.URL.Path)
		}
	}))
	defer ctrl.Close()
	t.Chdir(t.TempDir())
	t.Setenv("UNIBLUE_UNIFI_URL", "")
	t.Setenv("UNIBLUE_UNIFI_API_KEY", "fixture")
	t.Setenv("UNIBLUE_UNIFI_INSECURE_SKIP_VERIFY", "true")
	if err := os.WriteFile("config.yaml", []byte("unifi: {url: "+ctrl.URL+"}"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"explicit", "implicit", "environment"} {
		if source == "environment" {
			t.Chdir(t.TempDir())
			t.Setenv("UNIBLUE_UNIFI_URL", ctrl.URL)
		}
		fp, err := checkTestFingerprinter(t.Context(), "config.yaml", source == "explicit", nil, time.Second, unifi.Client{IP: "192.0.2.9"})
		if fp != nil || err == nil || !strings.Contains(err.Error(), "403") {
			t.Errorf("%s: want settings denial without a fingerprinter, got %v, %v", source, fp != nil, err)
		}
	}
}

// TestCLIInventoryFallback verifies that commands warn on stderr only when they
// skip requested probes and keep the inventory report on stdout.
func TestCLIInventoryFallback(t *testing.T) {
	path, _ := inventoryConfig(t)
	for _, tc := range []struct {
		args []string
		key  string
		warn bool
	}{
		{[]string{"inventory", "-probe"}, "profiles", true}, {[]string{"inventory"}, "profiles", false},
		{[]string{"blast"}, "actions", true}, {[]string{"blast", "-no-probe"}, "actions", false},
		{[]string{"topology"}, "vlans", true}, {[]string{"topology", "-no-probe"}, "vlans", false},
		{[]string{"cve", "explore"}, "products", true},
	} {
		var out, stderr bytes.Buffer
		if err := run(append(tc.args, "-config", path, "-json"), &out, &stderr); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		var result map[string]json.RawMessage
		if err := json.Unmarshal(out.Bytes(), &result); err != nil || result[tc.key] == nil {
			t.Errorf("%v: missing %s in JSON output: %v", tc.args, tc.key, err)
		}
		if strings.Contains(stderr.String(), "honeypot settings are unavailable. Using inventory only.") != tc.warn {
			t.Errorf("%v: want inventory warning %v, got %q", tc.args, tc.warn, &stderr)
		}
	}
}

// TestInventoryWhenProbeSettingsUnavailable keeps passive findings and omits
// excluded clients and known honeypots from scan profiles, not from inventory.
func TestInventoryWhenProbeSettingsUnavailable(t *testing.T) {
	path, _ := inventoryConfig(t)
	var out bytes.Buffer
	if err := runScan(t.Context(), []string{"-json", "-config", path}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var scan struct {
		Report   risk.Report
		Profiles []probe.HostProfile
	}
	if err := json.Unmarshal(out.Bytes(), &scan); err != nil {
		t.Fatal(err)
	}
	if scan.Report.ClientCount != 3 || len(scan.Profiles) != 1 || scan.Profiles[0].Client.ID != "sensor" || !scan.Profiles[0].ScannedAt.IsZero() || scan.Profiles[0].AssessmentComplete {
		t.Fatalf("want 3 inventory clients and one unassessed profile, got %d, %+v", scan.Report.ClientCount, scan.Profiles)
	}
	cfg, err := config.Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	observe := &checks.Check{ID: "fixture-observation", Claim: checks.ClaimAssetIdentity, Probe: checks.ProbeSpec{Type: "observe"}}
	cycle, err := executeCycle(t.Context(), cfg, []*checks.Check{observe}, &watchSession{cfg: cfg}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(cycle.report.Findings, func(f checks.Finding) bool { return f.CheckID == observe.ID && f.Client.ID == "sensor" }) {
		t.Fatal("inventory-only watch omitted the passive observation")
	}
}

// TestCheckTestProbeOptOuts loads both policy sources relative to a standalone
// config and exercises them on a target with only an IP address.
func TestCheckTestProbeOptOuts(t *testing.T) {
	t.Setenv("UNIBLUE_UNIFI_URL", "")
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	dir := t.TempDir()
	path := filepath.Join(dir, "standalone.yaml")
	data := `state: {path: baseline.json}
network: {exclude_ips: ["127.0.0.1"]}
overrides:
  probe_opt_outs:
    - {host: "::ffff:127.0.0.1", transport: tcp, port: 22, mode: skip-ssh-auth}
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	sidecar := overrides.SidecarPath(filepath.Join(dir, "baseline.json"))
	if err := overrides.SaveFile(sidecar, overrides.File{ProbeOptOuts: []overrides.ProbeOptOut{
		{Host: "02:00:00:00:00:99", IP: "127.0.0.1", Transport: "tcp", Port: port, Mode: "skip-active-probe"},
	}}); err != nil {
		t.Fatal(err)
	}
	fp, err := checkTestFingerprinter(t.Context(), path, true, []int{port}, time.Second, unifi.Client{IP: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	hp := fp.FingerprintAll(t.Context(), []unifi.Client{{IP: "127.0.0.1"}})[0]
	if !hp.HasPort(port) || !hp.IsActiveProbeOptedOut("tcp", port) || !hp.IsSSHAuthOptedOut(22) || hp.IsActiveProbeOptedOut("tcp", 22) {
		t.Fatalf("standalone probe policy: %+v", hp)
	}
	r := checks.NewRunner([]*checks.Check{{ID: "tcp", Probe: checks.ProbeSpec{Type: "tcp", Port: port, Timeout: time.Second}}}, 1)
	if got := r.RunHost(t.Context(), hp); len(got) != 0 {
		t.Fatalf("standalone check reached opted-out listener: %+v", got)
	}
	// Verify newSiteFingerprinter wires merged probe opt-outs across CLI commands.
	merged := overrides.Merge(nil, overrides.File{ProbeOptOuts: []overrides.ProbeOptOut{
		{Host: "127.0.0.1", Transport: "tcp", Port: port, Mode: "skip-active-probe"},
	}}, overrides.Aliases{})
	siteFP := newSiteFingerprinter([]int{port}, config.Default().Scan, nil, nil, merged)
	siteHP := siteFP.FingerprintHost(t.Context(), unifi.Client{IP: "127.0.0.1"})
	if !siteHP.IsActiveProbeOptedOut("tcp", port) {
		t.Fatalf("newSiteFingerprinter did not apply probe opt-out: %+v", siteHP.ProbeOptOuts)
	}
	// Without a config file, the sidecar beside the default state path still applies.
	t.Chdir(t.TempDir())
	if err := overrides.SaveFile(overrides.SidecarPath(config.Default().State.Path), overrides.File{ProbeOptOuts: []overrides.ProbeOptOut{
		{Host: "02:00:00:00:00:99", IP: "127.0.0.1", Transport: "tcp", Port: port, Mode: "skip-active-probe"},
	}}); err != nil {
		t.Fatal(err)
	}
	if fp, err = checkTestFingerprinter(t.Context(), "config.yaml", false, []int{port}, time.Second, unifi.Client{}); err != nil {
		t.Fatal(err)
	}
	if hp := fp.FingerprintAll(t.Context(), []unifi.Client{{IP: "127.0.0.1"}})[0]; !hp.IsActiveProbeOptedOut("tcp", port) {
		t.Fatalf("check test without a config file ignored the sidecar: %+v", hp.ProbeOptOuts)
	}
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(data, "skip-ssh-auth", "typo")), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := checkTestFingerprinter(t.Context(), path, true, nil, time.Second, unifi.Client{}); err == nil {
		t.Fatal("invalid standalone probe policy was accepted")
	}
}

func TestOverrideQueueOutput(t *testing.T) {
	r := blast.Report{Actions: []blast.Action{{Title: "Update service", Lane: blast.LaneFixNow, HighestTierReduced: blast.P2, OverrideID: "patch", DriftReasons: []string{"New CVE detected: CVE-2026-1234"}}},
		SuppressedActions: []blast.SuppressedAction{{Disposition: "accept"}, {Disposition: "false-positive"}},
		Simulation:        &blast.Simulation{ExcludedFalsePositiveCount: 2}}
	for _, full := range []bool{false, true} {
		var out bytes.Buffer
		if full {
			printBlast(&out, r)
		} else {
			printReport(&out, &unifi.Snapshot{}, risk.Report{}, &r, nil, nil, nil, false)
		}
		for _, want := range []string{"1 accepted, 1 false positive, 1 drifted", "[DRIFTED] Update service", "New CVE detected: CVE-2026-1234"} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("missing %q in %s", want, out.String())
			}
		}
		if full && !strings.Contains(out.String(), "2 excluded Blast edges") {
			t.Fatal(out.String())
		}
	}
	r.Actions = nil
	var out bytes.Buffer
	printReport(&out, &unifi.Snapshot{}, risk.Report{}, &r, nil, nil, nil, false)
	if !strings.Contains(out.String(), "1 accepted, 1 false positive, 0 drifted") {
		t.Fatal("missing all-suppressed summary")
	}
}

func TestWatchSessionRiskOverrides(t *testing.T) {
	cl := unifi.Client{MAC: "02:00:00:00:00:10", IP: "10.0.10.10", Hostname: "web", NetworkID: "lan", NetworkName: "LAN"}
	pfRestricted := unifi.PortForward{ID: "web", Name: "web", Enabled: true, Proto: "tcp", DstPort: "443", FwdIP: cl.IP, FwdPort: "443", Src: "203.0.113.1"}
	pfPublic := pfRestricted
	pfPublic.Src = "any"
	rules := []overrides.RiskOverride{{ID: "act:wan-pf:web", Disposition: overrides.DispositionAccept, Source: overrides.SourceConfig}}
	makeCycle := func(pf unifi.PortForward, prev *risk.State) *scanResult {
		snap := &unifi.Snapshot{Site: "default", Clients: []unifi.Client{cl}, PortForwards: []unifi.PortForward{pf}}
		finding := checks.Finding{CheckID: "UB-UNIFI-PORTFWD", Property: "portfwd:web", Client: cl, Port: 443, EffectiveSeverity: checks.SeverityHigh}
		report := risk.Report{Findings: []checks.Finding{finding}}
		b := blast.Report{Actions: []blast.Action{{ID: "act:wan-pf:web", Title: "Close web forward", Lane: blast.LaneFixNow, HighestTierReduced: blast.P2}}}
		ev := overrides.ApplyRisks(&b, prev, overrides.EvaluateInput{
			Merged: overrides.Merged{Risks: rules}, Snapshot: snap, Findings: report.Findings, Report: report,
		})
		return &scanResult{snap: snap, report: report, blast: &b, riskEval: ev}
	}

	var saved *risk.State
	var alerts []risk.Diff
	cycleNum := 0
	var session *watchSession
	session = &watchSession{
		cfg:    &config.Config{State: config.StateConfig{Path: filepath.Join(t.TempDir(), "state.json")}},
		minSev: checks.SeverityLow,
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		loadFn: func(string) (*risk.State, error) {
			return &risk.State{ScoringVersion: risk.CurrentScoringVersion, Findings: map[string]checks.Severity{}, PortForwards: map[string]string{}, Actions: map[string]string{}}, nil
		},
		saveFn:       func(_ string, st *risk.State) error { saved = st; return nil },
		sendWithIDFn: func(_ context.Context, _, _ string, diff risk.Diff) error { alerts = append(alerts, diff); return nil },
		scanFn: func(context.Context) (*scanResult, error) {
			cycleNum++
			if cycleNum == 1 {
				return makeCycle(pfRestricted, session.prevState), nil
			}
			return makeCycle(pfPublic, session.prevState), nil
		},
	}

	// Cycle 1: active override suppresses findings, port forwards, and actions while saving its baseline.
	if err := session.runCycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 0 {
		t.Fatalf("active override alerted on cycle 1: %+v", alerts)
	}
	if saved == nil || saved.RiskOverrideBaselines["act:wan-pf:web"].ExposureScope != "wan-restricted" {
		t.Fatalf("watch did not persist risk override baseline: %+v", saved)
	}
	if len(saved.Findings) != 0 || len(saved.PortForwards) != 0 || len(saved.Actions) != 0 {
		t.Fatalf("suppressed keys leaked into watch state: %+v", saved)
	}

	// Cycle 2: widening the forward drifts the override and alerts with [DRIFTED] + drift reason.
	if err := session.runCycle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || len(alerts[0].NewActions) != 1 || !strings.Contains(alerts[0].NewActions[0].Title, "[DRIFTED]") || !strings.Contains(alerts[0].NewActions[0].Reason, "Exposure widened from wan-restricted to wan") {
		t.Fatalf("drifted override alert missing details: %+v", alerts)
	}
}

// TestWatchGlobalSwitchACLRefresh applies carried settings to the current
// switch inventory after a settings outage, even as the custom table changes.
func TestWatchGlobalSwitchACLRefresh(t *testing.T) {
	prev := &unifi.Snapshot{CollectedAt: time.Now(), SecuritySettings: &unifi.SiteSecuritySettings{Dot1XEnabled: new(true), DeviceIsolationNetworkIDs: []string{"office"}}}
	next := &unifi.Snapshot{
		Visibility:        &unifi.SiteVisibility{SwitchACLsAvailable: true},
		Devices:           []unifi.Device{{MAC: "02:00:00:00:00:a1", SupportsGlobalACLs: new(true)}},
		SwitchACLCoverage: &unifi.SwitchACLCoverage{Status: "complete"},
		SwitchACLs:        []unifi.SwitchACL{{ID: "custom", Index: 20}},
	}
	preserveUnavailableWatchTelemetry(cloneWatchTelemetrySnapshot(prev), next, 0)
	if len(next.SwitchACLs) != 2 ||
		!unifi.IsGlobalSwitchACL(next.SwitchACLs[1]) || next.SwitchACLs[1].Index != 21 {
		t.Fatalf("missing built-in after watch refresh: %+v", next.SwitchACLs)
	}
	if !next.SecuritySettings.PortAuthenticationEnabled() {
		t.Fatal("watch lost last-known site 802.1X enablement")
	}
}

// TestWatchDeviceLock checks that a profile outage cannot restore a removed binding.
func TestWatchDeviceLock(t *testing.T) {
	prev := &unifi.Snapshot{Devices: []unifi.Device{{MAC: "00:00:5e:00:53:01", Ports: []unifi.SwitchPort{{
		PortIdx: 1, ProfileManaged: true, PortConfID: "profile", TrustedPortMAC: "00:00:5e:00:53:ab", TrustedPortStatus: "untrusted",
	}}}}}
	next := &unifi.Snapshot{Devices: []unifi.Device{{MAC: prev.Devices[0].MAC, Ports: []unifi.SwitchPort{{PortIdx: 1, ProfileManaged: true, PortConfID: "profile"}}}}, Visibility: &unifi.SiteVisibility{}}
	preserveUnavailableWatchTelemetry(prev, next, 0)
	if port := next.Devices[0].Ports[0]; port.DeviceLocked() || port.TrustedPortStatus != "" {
		t.Fatalf("watch restored device-lock telemetry during a profile outage: %+v", port)
	}
}

// TestPublishedOverrideCommands runs scan and ports against a mock controller with an accepted
// jack and forward. The covered findings leave the open lists and the alert text, inventory
// rows name their decisions, and neither command writes state.
func TestPublishedOverrideCommands(t *testing.T) {
	t.Setenv("UNIBLUE_UNIFI_URL", "")
	const mac = "02:00:00:00:00:02"
	const jack = "act:port-ext:" + mac + ":2"
	const forward = "act:wan-pf:pf1"
	ctrl := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/sites"):
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`)
		case strings.HasSuffix(r.URL.Path, "/devices"):
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"sw","macAddress":"02:00:00:00:00:02","model":"USW","name":"Switch","state":"ONLINE"}]}`)
		case strings.HasSuffix(r.URL.Path, "/stat/device"):
			io.WriteString(w, `{"data":[{"mac":"02:00:00:00:00:02","type":"usw","model":"USW","name":"Switch","port_table":[{"port_idx":2,"enable":true,"up":false}]}]}`)
		case strings.HasSuffix(r.URL.Path, "/clients"):
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"server","macAddress":"02:00:00:00:00:03","ipAddress":"192.0.2.3","type":"WIRED"}]}`)
		case strings.HasSuffix(r.URL.Path, "/rest/portforward"):
			io.WriteString(w, `{"data":[{"_id":"pf1","name":"Public HTTPS","enabled":true,"proto":"tcp","dst_port":"443","fwd_port":"443","fwd":"192.0.2.3"}]}`)
		case strings.HasSuffix(r.URL.Path, "/rest/setting"):
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			io.WriteString(w, `{"count":0,"totalCount":0,"data":[]}`)
		}
	}))
	defer ctrl.Close()
	dir := t.TempDir()
	path, state := filepath.Join(dir, "site.yaml"), filepath.Join(dir, "state.json")
	cfg := fmt.Sprintf(`unifi:
  url: %s
  api_key: fixture
  insecure_skip_verify: true
state:
  path: %s
network:
  physical_ports: [{device: '%s', port: 2, zone: unused}]
overrides:
  risks:
    - {id: '%s', disposition: accept, reason: reviewed}
    - {id: '%s', disposition: accept, reason: reviewed}
`, ctrl.URL, state, mac, jack, forward)
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	type row struct {
		CheckID   string `json:"check_id"`
		Overrides []overrides.RiskOverride
	}
	type report struct {
		Findings   []row
		Suppressed []row                   `json:"suppressed_findings"`
		WAN        []row                   `json:"wan_surface"`
		Switches   []struct{ Ports []row } `json:"switch_ports"`
	}
	for _, tc := range []struct {
		name string
		run  func(context.Context, []string, io.Writer, io.Writer) error
	}{{"scan", runScan}, {"ports", runPorts}} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := tc.run(t.Context(), []string{"-config", path, "-json"}, &buf, io.Discard); err != nil {
				t.Fatal(err)
			}
			var data struct {
				report
				Report   report
				Switches []struct{ Ports []row } `json:"switches"`
			}
			if err := json.Unmarshal(buf.Bytes(), &data); err != nil {
				t.Fatal(err)
			}
			r := data.report
			r.Switches = data.Switches
			if tc.name == "scan" {
				r = data.Report
				if len(r.WAN) != 1 || len(r.WAN[0].Overrides) != 1 || r.WAN[0].Overrides[0].ID != forward {
					t.Errorf("unmarked WAN inventory: %+v", r.WAN)
				}
			}
			if len(r.Switches) != 1 || len(r.Switches[0].Ports) != 1 || len(r.Switches[0].Ports[0].Overrides) != 1 || r.Switches[0].Ports[0].Overrides[0].ID != jack {
				t.Errorf("unmarked jack: %+v", r.Switches)
			}
			for _, id := range []string{"UB-UNIFI-PORT-EXT-UNUSED-OPEN", "UB-UNIFI-PORTFWD"} {
				if tc.name == "ports" && id == "UB-UNIFI-PORTFWD" {
					continue
				}
				if slices.ContainsFunc(r.Findings, func(f row) bool { return f.CheckID == id }) || !slices.ContainsFunc(r.Suppressed, func(f row) bool {
					return f.CheckID == id && len(f.Overrides) == 1 && f.Overrides[0].Reason == "reviewed"
				}) {
					t.Errorf("finding %s not partitioned: %+v", id, r)
				}
			}
			buf.Reset()
			if err := tc.run(t.Context(), []string{"-config", path}, &buf, io.Discard); err != nil {
				t.Fatal(err)
			}
			label := "[accepted: " + jack + "]"
			if tc.name == "scan" {
				label = "[accepted: " + forward + "]"
			}
			if text := buf.String(); !strings.Contains(text, "Suppressed by risk overrides: ") || !strings.Contains(text, label) || strings.Contains(text, "[HIGH] UB-UNIFI-PORT-EXT-UNUSED-OPEN") {
				t.Errorf("text lacks the suppression count or %s, or lists the covered alert: %s", label, text)
			}
		})
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("unexpected state file: %v", err)
	}
}

// TestPortsDeviceLockColumn distinguishes the two lock types and a reported mismatch.
func TestPortsDeviceLockColumn(t *testing.T) {
	const mac = "00:00:5e:00:53:ab"
	ports := []risk.SwitchPortView{
		{PortIdx: 1, PortSecurity: true, TrustedPortMAC: mac, TrustedPortStatus: "trusted"},
		{PortIdx: 2, PortSecurity: true, TrustedPortMAC: mac, TrustedPortStatus: "untrusted"},
		{PortIdx: 3, PortSecurityUnknown: true},
		{PortIdx: 4, PortSecurity: true},
		{PortIdx: 5},
		{PortIdx: 6, PortSecurity: true, Dot1XCtrl: "mac_based", Dot1XSiteEnabled: true},
		{PortIdx: 7, Dot1XCtrl: "auto", PortSecurityUnknown: true},
	}
	var out bytes.Buffer
	printSwitchPorts(&out, "test", []risk.SwitchDeviceView{{Ports: ports}}, nil)
	if !strings.Contains(out.String(), "DEVICE LOCK") {
		t.Fatal(out.String())
	}
	var locks []string
	for line := range strings.SplitSeq(out.String(), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 3 && strings.HasPrefix(fields[0], "#") {
			locks = append(locks, fields[3])
		}
	}
	if !slices.Equal(locks, []string{"UNIFI", "UNIFI!", "unknown", "MAC", "off", "802.1X", "unknown"}) {
		t.Fatal(out.String())
	}
}

// TestWatchClassicForwardOutage retains a classic exposure until a successful read removes it.
func TestWatchClassicForwardOutage(t *testing.T) {
	w := &watchSession{cfg: config.Default()}
	f := unifi.PortForward{ID: "rdp", Name: "Remote desktop", Enabled: true, Proto: "tcp", FwdIP: "192.0.2.9", FwdPort: "3389", DstPort: "3389"}
	nat := unifi.NATRule{Type: "DNAT", WANIngress: new(true), PortForward: unifi.PortForward{
		ID: "other", Enabled: true, Proto: "tcp", FwdIP: "192.0.2.10", FwdPort: "5000", DstPort: "5000"}}
	const classicKey = "UB-UNIFI-PORTFWD|portfwd:rdp|3389"
	var confirmed time.Time
	for _, tc := range []struct {
		step                                  string
		available, classic, custom            bool
		wantRows, wantKeys, wantNew, resolved int
	}{
		{"initial read", true, true, false, 1, 1, 0, 0},
		{"outage with new DNAT", false, false, true, 2, 2, 1, 0},
		{"restart during outage with DNAT removal", false, false, false, 0, 1, 0, 1},
		{"continued outage", false, false, false, 0, 1, 0, 0},
		{"same forward recovered", true, true, false, 1, 1, 0, 0},
		{"confirmed removal", true, false, false, 0, 0, 0, 1},
		{"outage after removal", false, false, false, 0, 0, 0, 0},
	} {
		if tc.step == "restart during outage with DNAT removal" {
			w = &watchSession{cfg: w.cfg, prevState: w.prevState}
		}
		snap := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{PortForwardsAvailable: tc.available, NATRulesAvailable: true}}
		if tc.classic {
			snap.PortForwards = []unifi.PortForward{f}
		}
		if tc.custom {
			snap.NATRules = []unifi.NATRule{nat}
		}
		w.adoptTelemetry(snap)
		report := risk.Evaluate(snap, nil, w.cfg.Network)
		diff := risk.ComputeDiff(w.prevState, snap, report, w.cfg.Network)
		w.prevState = risk.BuildStateWithPrev(w.prevState, snap, report, w.cfg.Network, nil)
		if seen := w.prevState.FindingLastSeen[classicKey]; tc.classic {
			confirmed = seen
		} else if !tc.available && tc.wantKeys > 0 && (seen.IsZero() || !seen.Equal(confirmed)) {
			t.Errorf("%s: classic forward last seen %v, want %v", tc.step, seen, confirmed)
		}
		if len(report.WANSurface) != tc.wantRows || len(w.prevState.PortForwards) != tc.wantKeys || snap.Visibility.PortForwardsAvailable != tc.available ||
			len(diff.NewPortForwards) != tc.wantNew || len(diff.ResolvedKeys) != tc.resolved {
			t.Errorf("%s: %d WAN rows, %d baseline forwards, available %t, new %v, resolved %v", tc.step, len(report.WANSurface), len(w.prevState.PortForwards), snap.Visibility.PortForwardsAvailable, diff.NewPortForwards, diff.ResolvedKeys)
		}
	}
}

// TestWatchNATOutage keeps the forwarding baseline across failed polls but accepts a confirmed removal.
func TestWatchNATOutage(t *testing.T) {
	r := unifi.NATRule{Type: "DNAT", PortForward: unifi.PortForward{ID: "svc", Enabled: true, FwdIP: "192.0.2.9", FwdPort: "443"}}
	w := &watchSession{cfg: config.Default()}
	previous := &unifi.Snapshot{CollectedAt: time.Now(), Visibility: &unifi.SiteVisibility{NATRulesAvailable: true}, NATRules: []unifi.NATRule{r}}
	w.adoptTelemetry(previous)
	baseline := risk.BuildState(previous, risk.Report{}, config.NetworkConfig{})
	for _, available := range []bool{false, false, true} {
		next := &unifi.Snapshot{CollectedAt: previous.CollectedAt.Add(time.Minute), Visibility: &unifi.SiteVisibility{NATRulesAvailable: available}}
		w.adoptTelemetry(next)
		if !next.Visibility.NATRulesAvailable || (len(next.AllWANForwards()) == 1) == available {
			t.Fatalf("available=%t rules=%v", available, next.NATRules)
		}
		if diff := risk.ComputeDiff(baseline, next, risk.Report{}, config.NetworkConfig{}); len(diff.NewPortForwards) != 0 {
			t.Fatal(diff)
		}
		baseline = risk.BuildState(next, risk.Report{}, config.NetworkConfig{})
		previous = next
	}
}

// TestExecuteCycleNATGrace scores the same DNS evidence through clean, cached,
// expired and first-poll NAT reads at the default watch interval.
func TestExecuteCycleNATGrace(t *testing.T) {
	var status atomic.Int32
	ctrl := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/nat"):
			if code := status.Load(); code != http.StatusOK {
				http.Error(w, "unavailable", int(code))
				return
			}
			io.WriteString(w, `[]`)
		case strings.HasSuffix(r.URL.Path, "/sites"):
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`)
		case strings.HasSuffix(r.URL.Path, "/clients"):
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"resolver","macAddress":"02:00:00:00:00:53","ipAddress":"127.0.0.1","ipv6Addresses":["fd00::53"]}]}`)
		case strings.HasSuffix(r.URL.Path, "/networks"):
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"lan","name":"Office"}]}`)
		case strings.HasSuffix(r.URL.Path, "/firewall/zones"):
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"internal","name":"Internal","networkIds":["lan"]}]}`)
		case strings.HasSuffix(r.URL.Path, "/stat/sta"):
			io.WriteString(w, `{"data":[{"mac":"02:00:00:00:00:53","network_id":"lan"}]}`)
		case strings.HasSuffix(r.URL.Path, "/rest/setting"):
			io.WriteString(w, `{"data":[{"key":"usg","upnp_enabled":false},{"key":"ips","honeypot_enabled":false}]}`)
		case strings.HasSuffix(r.URL.Path, "/rest/networkconf"):
			if status.Load() == http.StatusServiceUnavailable {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			io.WriteString(w, `{"data":[{"_id":"lan","name":"Office","purpose":"corporate","upnp_lan_enabled":false}]}`)
		default:
			io.WriteString(w, `{"count":0,"totalCount":0,"data":[]}`)
		}
	}))
	defer ctrl.Close()
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = ctrl.URL, "fixture"
	cfg.UniFi.InsecureSkipVerify = true
	cfg.Scan.Interval = 15 * time.Minute
	cfg.Scan.Ports = []int{1}
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	cfg.Network.PassiveFlowsPath = filepath.Join(t.TempDir(), "flows.json")
	if err := os.WriteFile(cfg.Network.PassiveFlowsPath, []byte(`[{"local_ip":"fd00::53","port":53,"transport":"udp","protocol":"dns"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	evidence := []*checks.Check{{ID: "UB-0010", Title: "Recursive DNS", Severity: checks.SeverityLow, Claim: checks.ClaimConfirmedPermission,
		Preconditions: checks.Preconditions{ServiceProtoAny: []string{"dns"}}, Probe: checks.ProbeSpec{Type: "observe", Match: checks.MatchSpec{EvidenceSummary: "Recorded DNS recursion"}}}}
	cycle := func(w *watchSession, code int, available bool) risk.Diff {
		t.Helper()
		status.Store(int32(code))
		scan, err := executeCycle(t.Context(), cfg, evidence, w, w.prevState, false)
		if err != nil {
			t.Fatal(err)
		}
		s := scan.snap
		if s.Visibility.NATRulesAvailable != available {
			t.Fatalf("NATRulesAvailable = %t, want %t", s.Visibility.NATRulesAvailable, available)
		}
		if code == http.StatusServiceUnavailable && (s.Networks[0].UPnPLanEnabled == nil || *s.Networks[0].UPnPLanEnabled) {
			t.Fatal(s.Networks)
		}
		if got := risk.NewOracle(s, scan.netCfg).PrivateLANListener(s.Clients[0], "fd00::53", "udp", 53); got != available {
			t.Fatalf("private listener=%v, networks=%+v, client=%+v, paths=%+v", got, s.Networks, s.Clients[0], risk.NewOracle(s, scan.netCfg).Internet(s.Clients[0], "udp", 53, "ipv6"))
		}
		i := slices.IndexFunc(scan.report.Findings, func(f checks.Finding) bool { return f.CheckID == "UB-0010" })
		wantSeverity := checks.SeverityLow
		if available {
			wantSeverity = checks.SeverityInfo
		}
		if i < 0 || scan.report.Findings[i].EffectiveSeverity != wantSeverity {
			t.Fatal(scan.report.Findings)
		}
		if verify := slices.ContainsFunc(scan.blast.Actions, func(a blast.Action) bool { return a.ID == "act:verify:wan-nat:site" }); verify == available {
			t.Fatal(scan.blast.Actions)
		}
		diff := risk.ComputeDiff(w.prevState, s, scan.report, scan.netCfg)
		w.prevState = buildCycleState(w.prevState, scan, risk.ProbedHosts(s.Clients, scan.profiles), &diff)
		return diff
	}
	watch := watchSession{cfg: cfg}
	cycle(&watch, http.StatusOK, true)
	now := watch.lastNATOK
	cleanAt := now.Add(-16 * time.Minute)
	watch.lastNATOK = cleanAt
	for range 2 {
		d := cycle(&watch, http.StatusServiceUnavailable, true)
		if watch.lastNATOK != cleanAt || len(d.NewActions)+len(d.EscalatedActions)+len(d.ResolvedActionIDs)+len(d.EscalatedFindings) != 0 {
			t.Fatal(d)
		}
	}
	watch.lastNATOK = now.Add(-31 * time.Minute)
	cycle(&watch, http.StatusServiceUnavailable, false)
	cycle(&watch, http.StatusOK, true)
	cycle(&watchSession{cfg: cfg}, http.StatusForbidden, false)

	t.Run("saved scan with DNS probe disabled", func(t *testing.T) {
		const key = "UB-0010|02:00:00:00:00:53|53|dns-open-recursion|udp"
		const absent = "other|02:00:00:00:00:53|8000"
		seen := time.Now().UTC().Add(-time.Hour)
		if err := risk.SaveState(cfg.State.Path, &risk.State{ScoringVersion: risk.CurrentScoringVersion, UpdatedAt: seen,
			Findings: map[string]checks.Severity{key: checks.SeverityLow, absent: checks.SeverityHigh},
		}); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "site.yaml")
		settings := fmt.Sprintf(`unifi: {url: %s, api_key: fixture, insecure_skip_verify: true}
state: {path: %s}
scan: {ports: [1]}
network: {passive_flows_path: %s}
overrides:
  probe_opt_outs: [{host: '02:00:00:00:00:53', transport: udp, port: 53, mode: skip-active-probe}]
`, ctrl.URL, cfg.State.Path, cfg.Network.PassiveFlowsPath)
		if err := os.WriteFile(path, []byte(settings), 0600); err != nil {
			t.Fatal(err)
		}
		if err := runScan(t.Context(), []string{"-config", path, "-save-state", "-no-cve"}, io.Discard, io.Discard); err != nil {
			t.Fatal(err)
		}
		st, err := risk.LoadState(cfg.State.Path)
		if err != nil {
			t.Fatal(err)
		}
		if _, kept := st.Findings[absent]; kept || st.Findings[key] != checks.SeverityLow || !st.FindingLastSeen[key].Equal(seen) {
			t.Fatalf("saved findings %v, last seen %v", st.Findings, st.FindingLastSeen)
		}
	})
}

// TestWatchNetworkAndACLGrace follows a legacy-only VPN and a custom ACL
// through missed reads, recovery, cache expiry and confirmed deletion.
func TestWatchNetworkAndACLGrace(t *testing.T) {
	var outage, removed atomic.Bool
	ctrl := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if outage.Load() && (strings.HasSuffix(path, "/rest/networkconf") || strings.HasSuffix(path, "/acl-rules")) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		switch {
		case strings.HasSuffix(path, "/sites"):
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`)
		case strings.HasSuffix(path, "/networks"):
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"lan","name":"Office","management":"THIRD_PARTY_GATEWAY"}]}`)
		case strings.HasSuffix(path, "/networks/lan"):
			io.WriteString(w, `{"id":"lan"}`)
		case !removed.Load() && strings.HasSuffix(path, "/rest/networkconf"):
			io.WriteString(w, `{"data":[{"_id":"lan","name":"Office","purpose":"vlan-only"},
				{"_id":"vpn","name":"Branch","purpose":"remote-user-vpn","vpn_type":"l2tp-server","l2tp_allow_weak_ciphers":true}]}`)
		case !removed.Load() && strings.HasSuffix(path, "/acl-rules"):
			io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"acl","index":1,"type":"MAC","action":"BLOCK","enabled":true}]}`)
		default:
			io.WriteString(w, `{"count":0,"totalCount":0,"data":[]}`)
		}
	}))
	defer ctrl.Close()
	cfg := config.Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = ctrl.URL, "fixture"
	cfg.UniFi.InsecureSkipVerify = true
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	cfg.Scan.Interval = 30 * time.Minute
	w := &watchSession{cfg: cfg}
	cycle := func(wantVPN, wantRule, wantCoverage bool) {
		t.Helper()
		scan, err := executeCycle(t.Context(), cfg, nil, w, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		s := scan.snap
		if len(s.Networks) == 0 || !s.Networks[0].IsThirdPartyGateway() ||
			slices.ContainsFunc(scan.report.Findings, func(f checks.Finding) bool { return f.CheckID == "UB-UNIFI-VPN-WEAK-L2TP" && f.Property == "vpn:vpn" }) != wantVPN ||
			slices.ContainsFunc(s.SwitchACLs, func(a unifi.SwitchACL) bool { return a.ID == "acl" && a.Action == "BLOCK" }) != wantRule ||
			s.Visibility.SwitchACLsAvailable != wantCoverage || s.SwitchACLTableAvailable() != wantCoverage {
			t.Fatalf("networks=%+v, findings=%+v, ACLs=%+v, coverage=%+v", s.Networks, scan.report.Findings, s.SwitchACLs, s.SwitchACLCoverage)
		}
	}
	outage.Store(true)
	cycle(false, false, false)
	outage.Store(false)
	cycle(true, true, true)
	clean := time.Now().Add(-40 * time.Minute)
	w.lastNetworkOK, w.lastACLOK = clean, clean
	outage.Store(true)
	for range 2 {
		cycle(true, true, true)
		if w.lastNetworkOK != clean || w.lastACLOK != clean {
			t.Fatal("a failed poll renewed the grace window")
		}
	}
	w.lastACLOK = time.Now().Add(-45 * time.Minute)
	cycle(true, false, false)
	w.lastNetworkOK = time.Now().Add(-45 * time.Minute)
	cycle(false, false, false)
	outage.Store(false)
	cycle(true, true, true)
	removed.Store(true)
	cycle(false, false, true)
}

// TestWatchEnrichmentGrace keeps inventory through the next scheduled poll
// and drops it fifteen minutes later, even after an intervening failed poll.
func TestWatchEnrichmentGrace(t *testing.T) {
	cfg := config.Default()
	cfg.Scan.Interval = 30 * time.Minute
	w := watchSession{cfg: cfg}
	outage := func() *unifi.Snapshot {
		return &unifi.Snapshot{
			Visibility: &unifi.SiteVisibility{MissingFeeds: []string{"switch-ports (HTTP 503)", "client-enrichment (HTTP 503)"}},
			Devices:    []unifi.Device{{ID: "sw"}},
			Clients:    []unifi.Client{{MAC: "02-00-00-00-00-AB", ID: "integration"}},
		}
	}
	clean := outage()
	clean.Visibility.MissingFeeds = nil
	clean.CollectedAt = time.Now().Add(-cfg.Scan.Interval - 14*time.Minute)
	clean.Devices[0].Ports = []unifi.SwitchPort{{PortIdx: 1}}
	clean.Clients[0] = unifi.Client{MAC: "02:00:00:00:00:ab", ID: "station", SwitchPort: 1}
	w.adoptTelemetry(clean)
	for range 2 {
		s := outage()
		w.adoptTelemetry(s)
		if len(s.Devices[0].Ports) != 1 || s.Clients[0].ID != "station" || s.Clients[0].SwitchPort != 1 ||
			w.lastSwitchPortsOK != clean.CollectedAt || w.lastClientEnrichOK != clean.CollectedAt {
			t.Fatal("lost enrichment or extended grace after a failed poll", s)
		}
	}
	w.lastSwitchPortsOK = time.Now().Add(-cfg.Scan.Interval - 15*time.Minute)
	w.lastClientEnrichOK = w.lastSwitchPortsOK
	s := outage()
	w.adoptTelemetry(s)
	if len(s.Devices[0].Ports) != 0 || s.Clients[0].ID != "integration" || s.Clients[0].SwitchPort != 0 ||
		!w.lastSwitchPortsOK.IsZero() || !w.lastClientEnrichOK.IsZero() {
		t.Fatal("expired enrichment survived its grace window", s)
	}
}

// TestWatchGuestPolicyOutage keeps the CLI's guest allowances and Device Isolation
// through failed polls until the next scheduled poll plus 15m, then drops both.
func TestWatchGuestPolicyOutage(t *testing.T) {
	w := &watchSession{cfg: config.Default()}
	w.cfg.Scan.Interval = 30 * time.Minute
	first := &unifi.Snapshot{CollectedAt: time.Now(), Visibility: &unifi.SiteVisibility{SettingsAvailable: true, ActiveObjectPolicies: 2},
		SecuritySettings: &unifi.SiteSecuritySettings{GuestAccessPresent: true, GuestPreAuthSubnets: []string{"192.0.2.3"}, DeviceIsolationNetworkIDs: []string{"iot"}}}
	w.adoptTelemetry(first)
	for _, elapsed := range []time.Duration{time.Minute, 44 * time.Minute, 45 * time.Minute} {
		s := &unifi.Snapshot{CollectedAt: first.CollectedAt.Add(elapsed), Visibility: &unifi.SiteVisibility{MissingFeeds: []string{"object-oriented-network-configs (HTTP 503)"}},
			FirewallPolicies: []unifi.FirewallPolicy{{Name: "Pre-Authorization Allowances", Origin: "SYSTEM_DEFINED", Action: "ALLOW", Enabled: true,
				Source: unifi.PolicyEndpoint{ZoneName: "Hotspot"}, Destination: unifi.PolicyEndpoint{AnyTarget: true}}}}
		unifi.SyncGuestAccessPolicies(s)
		w.adoptTelemetry(s)
		if s.SecuritySettings.HasDeviceIsolation("iot") != (elapsed < 45*time.Minute) {
			t.Fatalf("after %s: Device Isolation %v", elapsed, s.SecuritySettings.DeviceIsolationNetworkIDs)
		}
		p := s.FirewallPolicies[0]
		if elapsed == 45*time.Minute {
			if p.UnsupportedReason != "guest_access settings unavailable" || len(p.Destination.IPs) != 0 {
				t.Fatal("stale guest allowances", p)
			}
		} else if s.Visibility.ActiveObjectPolicies != 2 || !slices.Equal(p.Destination.IPs, first.SecuritySettings.GuestPreAuthSubnets) || p.UnsupportedReason != "" || !p.Enabled || p.Destination.AnyTarget {
			t.Fatal(s.Visibility, p)
		}
	}
	empty := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{SettingsAvailable: true}, SecuritySettings: &unifi.SiteSecuritySettings{GuestAccessPresent: true}}
	w.adoptTelemetry(empty)
	if empty.Visibility.ActiveObjectPolicies != 0 || len(empty.SecuritySettings.GuestPreAuthSubnets) != 0 {
		t.Fatal(empty)
	}
}

// TestWatchGatewayPolicyGrace checks the scheduled interval, repeated failures and guest settings changes.
func TestWatchGatewayPolicyGrace(t *testing.T) {
	cfg := config.Default()
	cfg.Scan.Interval = 30 * time.Minute
	w := watchSession{cfg: cfg}
	outage := func() *unifi.Snapshot {
		return &unifi.Snapshot{Visibility: &unifi.SiteVisibility{SettingsAvailable: true},
			SecuritySettings: &unifi.SiteSecuritySettings{GuestAccessPresent: true, GuestPreAuthSubnets: []string{"192.0.2.2"}}}
	}
	failed := outage()
	w.adoptTelemetry(failed)
	if failed.Visibility.GatewayPoliciesAvailable || !w.lastPolicyOK.IsZero() {
		t.Fatal("startup outage accepted")
	}
	clean := outage()
	clean.CollectedAt = time.Now().Add(-40 * time.Minute)
	clean.Visibility.GatewayPoliciesAvailable = true
	clean.SecuritySettings.GuestPreAuthSubnets = []string{"192.0.2.1"}
	clean.Zones = []unifi.FirewallZone{{ID: "guest", Name: "Hotspot"}}
	clean.FirewallPolicies = []unifi.FirewallPolicy{{Name: "Pre-Authorization Allowances", Origin: "SYSTEM_DEFINED", Action: "ALLOW", Enabled: true,
		Source: unifi.PolicyEndpoint{ZoneName: "Hotspot"}, Destination: unifi.PolicyEndpoint{AnyTarget: true}}}
	unifi.SyncGuestAccessPolicies(clean)
	w.adoptTelemetry(clean)
	for range 2 {
		s := outage()
		w.adoptTelemetry(s)
		if w.lastPolicyOK != clean.CollectedAt || !s.Visibility.GatewayPoliciesAvailable || len(s.Zones) != 1 || len(s.FirewallPolicies) != 1 ||
			!slices.Equal(s.FirewallPolicies[0].Destination.IPs, s.SecuritySettings.GuestPreAuthSubnets) ||
			!slices.Equal(clean.FirewallPolicies[0].Destination.IPs, clean.SecuritySettings.GuestPreAuthSubnets) {
			t.Fatal(s)
		}
	}
	w.lastPolicyOK = time.Now().Add(-45 * time.Minute)
	expired := outage()
	w.adoptTelemetry(expired)
	if expired.Visibility.GatewayPoliciesAvailable || len(expired.FirewallPolicies)+len(expired.Zones) != 0 {
		t.Fatal(expired)
	}
}

// TestCLIHoneypotExclusion checks both controller-backed inventory scans and a
// standalone check directed at an equivalent spelling of the honeypot address.
func TestCLIHoneypotExclusion(t *testing.T) {
	t.Setenv("UNIBLUE_UNIFI_URL", "")
	var accepted atomic.Int32
	trap := httptest.NewUnstartedServer(http.NotFoundHandler())
	trap.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			accepted.Add(1)
		}
	}
	trap.Start()
	defer trap.Close()
	port := trap.Listener.Addr().(*net.TCPAddr).Port
	cl := unifi.Client{IP: "127.0.0.1", IPv6: []string{"2001:0db8::1"}}
	prev := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{SettingsAvailable: true, ControllerVersion: "11.0.104"},
		SecuritySettings: &unifi.SiteSecuritySettings{HoneypotEnabled: true, HoneypotIPs: []string{"2001:db8::1"}, MDNSEnabledFor: "none", IGMPSnoopingFor: "all"}}
	next := &unifi.Snapshot{Visibility: new(unifi.SiteVisibility), Networks: []unifi.Network{{ID: "net"}}}
	preserveUnavailableWatchTelemetry(cloneWatchTelemetrySnapshot(prev), next, 0)
	if next.Visibility.ControllerVersion != "11.0.104" || next.Networks[0].MDNSReflectorEnabled == nil || *next.Networks[0].MDNSReflectorEnabled || next.Networks[0].IGMPSnooping == nil || !*next.Networks[0].IGMPSnooping {
		t.Fatal(next)
	}
	fp := newSiteFingerprinter([]int{port}, config.Default().Scan, nil, next, overrides.Merged{})
	if got := fp.FingerprintAll(t.Context(), []unifi.Client{cl}); len(got) != 0 {
		t.Fatal(got)
	}
	if hp := fp.FingerprintHost(t.Context(), cl); hp.EffectiveProbeIP() != "" || !hp.ScannedAt.IsZero() {
		t.Fatal(hp)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/proxy/network/integration/v1/sites", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"count":1,"totalCount":1,"data":[{"id":"site","name":"Default","internalReference":"lab"}]}`)
	})
	mux.HandleFunc("/proxy/network/api/s/lab/rest/setting", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"data":[{"key":"ips","honeypot_enabled":true,"honeypot":[{"ip_address":"::ffff:127.0.0.1"}]}]}`)
	})
	ctrl := httptest.NewTLSServer(mux)
	defer ctrl.Close()
	path := filepath.Join(t.TempDir(), "site.yaml")
	if err := os.WriteFile(path, []byte("unifi:\n  url: "+ctrl.URL+"\n  api_key: fixture\n  insecure_skip_verify: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := checkTestFingerprinter(t.Context(), path, true, []int{port}, time.Second, cl); err == nil || err.Error() != "Skipped (UniFi Honeypot IP)" {
		t.Fatal(err)
	}
	if accepted.Load() != 0 {
		t.Fatalf("honeypot received %d connections", accepted.Load())
	}
}
