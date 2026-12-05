// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/notify"
	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/unifi"
)

// TestWatchRetriesSnapshotBeforeNewFindings queues a second finding behind a failing
// delivery and fails one save. Each delivery keeps its own payload and ID, the disk
// keeps only acknowledged findings, and a restart reports the unacknowledged one again.
func TestWatchRetriesSnapshotBeforeNewFindings(t *testing.T) {
	var sentIDs []string
	var sentDiffs []risk.Diff
	cycle := 0
	snap := &unifi.Snapshot{
		Site: "default",
		Clients: []unifi.Client{
			{MAC: "aa:bb:cc:dd:ee:01", Name: "Laptop", IP: "192.168.1.20", NetworkName: "Main"},
		},
	}
	f1 := checks.Finding{
		CheckID:           "UB-0001",
		Title:             "RDP Forward",
		Client:            snap.Clients[0],
		Port:              3389,
		BaseSeverity:      checks.SeverityHigh,
		EffectiveSeverity: checks.SeverityHigh,
	}
	f2 := checks.Finding{
		CheckID:           "UB-0002",
		Title:             "SMB Forward",
		Client:            snap.Clients[0],
		Port:              445,
		BaseSeverity:      checks.SeverityCritical,
		EffectiveSeverity: checks.SeverityCritical,
	}
	session := &watchSession{
		cfg:    &config.Config{State: config.StateConfig{Path: filepath.Join(t.TempDir(), "state.json")}},
		minSev: checks.SeverityMedium,
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		scanFn: func(context.Context) (*scanResult, error) {
			cycle++
			if cycle == 1 {
				return &scanResult{snap: snap, report: risk.Report{ClientCount: 1, Findings: []checks.Finding{f1}}}, nil
			}
			return &scanResult{snap: snap, report: risk.Report{ClientCount: 1, Findings: []checks.Finding{f1, f2}}}, nil
		},
		sendWithIDFn: func(_ context.Context, id, _ string, diff risk.Diff) error {
			sentIDs = append(sentIDs, id)
			sentDiffs = append(sentDiffs, diff)
			switch len(sentIDs) {
			case 1, 2, 4, 5:
				return &notify.HTTPStatusError{StatusCode: 503}
			}
			return nil
		},
		loadFn: risk.LoadState, saveFn: func(path string, st *risk.State) error {
			if cycle == 2 {
				return os.ErrPermission
			}
			return risk.SaveState(path, st)
		},
	}

	// The second scan queues the next finding while the first alert still fails
	for range 3 {
		if err := session.runCycle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(sentIDs) != 4 || sentIDs[0] == "" || sentIDs[0] != sentIDs[1] || sentIDs[0] != sentIDs[2] || sentIDs[3] == "" || sentIDs[3] == sentIDs[0] {
		t.Fatalf("want three attempts at the first alert and one at the next; got %q", sentIDs)
	}
	if err := session.runCycle(t.Context()); err != nil || len(sentIDs) != 5 || sentIDs[4] != sentIDs[3] {
		t.Fatalf("storage recovery with blocked delivery: attempts=%v, err=%v", sentIDs, err)
	}
	st, err := risk.LoadState(session.cfg.State.Path)
	if err != nil || st == nil || len(st.Findings) != 1 || st.Findings["UB-0001|aa:bb:cc:dd:ee:01|3389"] != checks.SeverityHigh {
		t.Errorf("partial drain: want only the acknowledged finding on disk, got %+v (err %v)", st, err)
	}
	restarted := &watchSession{cfg: session.cfg, minSev: session.minSev, logger: session.logger, scanFn: session.scanFn,
		sendWithIDFn: session.sendWithIDFn, loadFn: risk.LoadState, saveFn: risk.SaveState}
	if err := restarted.runCycle(t.Context()); err != nil || len(sentDiffs) != 6 {
		t.Fatalf("restart: got %d deliveries, want 6 (err %v)", len(sentDiffs), err)
	}
	for i, want := range []string{f1.CheckID, f1.CheckID, f1.CheckID, f2.CheckID, f2.CheckID, f2.CheckID} {
		if findings := sentDiffs[i].NewFindings; len(findings) != 1 || findings[0].CheckID != want {
			t.Fatalf("delivery %d: want only %s, got %+v", i, want, findings)
		}
	}
}

// TestWatchRetriesTransientForwards keeps alerts for two forwards that vanish during a
// webhook outage, then delivers them in order with stable IDs while a poll fails.
func TestWatchRetriesTransientForwards(t *testing.T) {
	cfg := config.Default()
	cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
	snap := &unifi.Snapshot{Site: "default"}
	var scanErr, sendErr error
	var deliveries, ids []string
	w := &watchSession{
		cfg: cfg, logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		scanFn: func(context.Context) (*scanResult, error) {
			return &scanResult{snap: snap}, scanErr
		},
		sendWithIDFn: func(_ context.Context, id, site string, d risk.Diff) error {
			if len(d.NewPortForwards) != 1 {
				t.Fatalf("expected one forward per delivery, got %+v", d)
			}
			ids = append(ids, id)
			deliveries = append(deliveries, site+"/"+d.NewPortForwards[0].ID)
			return sendErr
		},
		loadFn: risk.LoadState, saveFn: risk.SaveState,
	}
	run := func() {
		t.Helper()
		if err := w.runCycle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	run()
	sendErr = errors.New("temporary 503")
	for i, id := range []string{"first", "later"} {
		pf := unifi.PortForward{ID: id, Enabled: true, Proto: "tcp", DstPort: []string{"443", "8443"}[i], FwdIP: "192.0.2.9", FwdPort: "443"}
		snap = &unifi.Snapshot{Site: id, PortForwards: []unifi.PortForward{pf}}
		run()
	}
	snap = &unifi.Snapshot{Site: "default"}
	run()
	if got := strings.Join(deliveries, ","); got != "first/first,first/first,first/first" {
		t.Fatalf("failed, changed, and empty polls: %s", got)
	}
	scanErr, sendErr = errors.New("temporary controller outage"), nil
	run()
	scanErr = nil
	run()
	if got := strings.Join(deliveries, ","); got != "first/first,first/first,first/first,first/first,later/later" {
		t.Fatalf("recovery: %s", got)
	}
	if ids[0] == "" || ids[0] != ids[1] || ids[1] != ids[2] || ids[2] != ids[3] || ids[4] == ids[0] || ids[4] == "" {
		t.Fatalf("retry or follow-up identity changed: %q", ids)
	}
}

// TestWatchStopsOnPermanentWebhookRejection stops watch on a 413 for a fresh alert and
// a 422 for a retry after 429, without saving the baseline or scanning again.
func TestWatchStopsOnPermanentWebhookRejection(t *testing.T) {
	for _, codes := range [][]int{{413}, {429, 422}} {
		t.Run(fmt.Sprint(codes), func(t *testing.T) {
			cfg := config.Default()
			cfg.State.Path = filepath.Join(t.TempDir(), "state.json")
			if err := risk.SaveState(cfg.State.Path, &risk.State{ScoringVersion: risk.CurrentScoringVersion}); err != nil {
				t.Fatal(err)
			}
			original, err := os.ReadFile(cfg.State.Path)
			if err != nil {
				t.Fatal(err)
			}
			var scans, sends int
			w := watchSession{cfg: cfg, logger: slog.New(slog.NewTextHandler(io.Discard, nil)), loadFn: risk.LoadState, saveFn: risk.SaveState,
				scanFn: func(context.Context) (*scanResult, error) {
					scans++
					return &scanResult{snap: &unifi.Snapshot{}, report: risk.Report{Findings: []checks.Finding{{CheckID: "fixture", EffectiveSeverity: checks.SeverityHigh}}}}, nil
				},
				sendWithIDFn: func(context.Context, string, string, risk.Diff) error {
					code := codes[sends]
					sends++
					return fmt.Errorf("send: %w", &notify.HTTPStatusError{StatusCode: code})
				},
			}
			for i, code := range codes {
				err := w.runCycle(t.Context())
				if i < len(codes)-1 {
					if err != nil {
						t.Fatalf("transient HTTP %d stopped watch: %v", code, err)
					}
					continue
				}
				var status *notify.HTTPStatusError
				if !errors.As(err, &status) || status.StatusCode != code || !strings.Contains(err.Error(), "permanent") {
					t.Errorf("permanent HTTP %d: watch returned %v", code, err)
				}
			}
			if raw, err := os.ReadFile(cfg.State.Path); err != nil || !bytes.Equal(raw, original) || scans != 1 || sends != len(codes) {
				t.Fatalf("after rejection: scans=%d sends=%d unchanged=%t err=%v", scans, sends, bytes.Equal(raw, original), err)
			}
		})
	}
}

func TestCheckLegacyCWDStateFailsFastWhenMissingTargetAndCWDExists(t *testing.T) {
	cwd := t.TempDir()
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(cwd); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })

	if err := os.WriteFile(filepath.Join(cwd, "uniblue-state.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgStatePath := filepath.Join(t.TempDir(), "uniblue-state.json")

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	if err := checkLegacyCWDState(logger, cfgStatePath); err == nil {
		t.Fatal("expected checkLegacyCWDState to fail fast when only legacy CWD state file exists")
	}
	out := buf.String()
	if !strings.Contains(out, "legacy_cwd_state") || !strings.Contains(out, cfgStatePath) {
		t.Fatalf("expected startup warning naming both resolved state_path and legacy CWD state file, got: %q", out)
	}
}

// TestCustomStateFileCanStartAlongsideLegacyBaseline verifies that a custom
// state.path configured for another site is not blocked by an unrelated
// uniblue-state.json file in the current working directory.
func TestCustomStateFileCanStartAlongsideLegacyBaseline(t *testing.T) {
	cwd := t.TempDir()
	t.Chdir(cwd)
	if err := os.WriteFile("uniblue-state.json", []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "second-site.json")
	cfgPath := filepath.Join(cwd, "second-site.yaml")
	raw := "unifi:\n  url: https://127.0.0.1\n  api_key: test-only\nstate:\n  path: " + target + "\n"
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath, true)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.State.ExplicitPath || cfg.State.Path != target {
		t.Fatalf("expected explicit state path %q, got path=%q explicit=%v", target, cfg.State.Path, cfg.State.ExplicitPath)
	}
	if err := checkLegacyCWDState(nil, cfg.State.Path); err != nil {
		t.Fatalf("explicit separate state path should not be rejected: %v", err)
	}
}

// TestWatchRetriesOriginalDeliveryAfterCounterUpdate verifies that volatile
// client telemetry updates (LastSeen, TxBytes) between retry cycles do not
// mint a new webhook-id for the same underlying alert diff.
func TestWatchRetriesOriginalDeliveryAfterCounterUpdate(t *testing.T) {
	var sentIDs []string
	failFirst := true
	snap := &unifi.Snapshot{
		Site: "default",
		Clients: []unifi.Client{
			{MAC: "00:00:5e:00:53:11", Name: "Laptop", IP: "192.0.2.20", NetworkName: "Main"},
		},
	}
	finding := checks.Finding{
		CheckID:           "UB-0001",
		Title:             "Test Finding",
		Client:            snap.Clients[0],
		Port:              80,
		BaseSeverity:      checks.SeverityHigh,
		EffectiveSeverity: checks.SeverityHigh,
	}
	session := &watchSession{
		cfg:    &config.Config{State: config.StateConfig{Path: filepath.Join(t.TempDir(), "state.json")}},
		minSev: checks.SeverityMedium,
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		scanFn: func(context.Context) (*scanResult, error) {
			return &scanResult{snap: snap, report: risk.Report{ClientCount: 1, Findings: []checks.Finding{finding}}}, nil
		},
		sendWithIDFn: func(_ context.Context, id, _ string, diff risk.Diff) error {
			if len(diff.NewFindings) != 1 || diff.NewFindings[0].Client.TxBytes != 0 || diff.NewFindings[0].Client.LastSeen != 0 {
				t.Fatalf("delivery contains different observations: %+v", diff.NewFindings)
			}
			sentIDs = append(sentIDs, id)
			if failFirst {
				failFirst = false
				return errors.New("temporary webhook outage")
			}
			return nil
		},
		loadFn: func(string) (*risk.State, error) { return nil, nil },
		saveFn: func(string, *risk.State) error { return nil },
	}

	session.runCycle(context.Background())
	finding.Client.LastSeen++
	finding.Client.TxBytes++
	session.runCycle(context.Background())

	if len(sentIDs) != 2 {
		t.Fatalf("expected 2 delivery attempts, got %d (%+v)", len(sentIDs), sentIDs)
	}
	if sentIDs[0] == "" || sentIDs[0] != sentIDs[1] {
		t.Fatalf("expected watch retry to preserve identical webhook-id, got %q then %q", sentIDs[0], sentIDs[1])
	}
	if len(session.pending) != 0 {
		t.Fatalf("expected no pending alerts after delivery, got %d", len(session.pending))
	}
}
