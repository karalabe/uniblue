// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Command uniblue is a blue-team security engine for UniFi networks.
// It pulls live topology from a local UniFi controller, gently fingerprints
// LAN hosts, runs declarative community-submitted checks, scores risk and
// counterfactual blast-radius actions (`blast`), serves a live event-driven
// web UI and offline demo (`serve`/`demo`), and maintains offline NVD+KEV
// (`cve`) and IEEE OUI (`oui`) caches.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	builtinchecks "github.com/karalabe/uniblue/checks"
	classifydata "github.com/karalabe/uniblue/classify"
	"github.com/karalabe/uniblue/fingerprints"
	"github.com/karalabe/uniblue/internal/blast"
	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/classify"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/cve"
	"github.com/karalabe/uniblue/internal/notify"
	"github.com/karalabe/uniblue/internal/oui"
	"github.com/karalabe/uniblue/internal/overrides"
	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/risk"
	"github.com/karalabe/uniblue/internal/server"
	"github.com/karalabe/uniblue/internal/topology"
	"github.com/karalabe/uniblue/internal/unifi"
	"gopkg.in/yaml.v3"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "uniblue: %v\n", err)
		os.Exit(1)
	}
}

// run dispatches CLI subcommands so main remains tiny and easily testable.
func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stderr)
		return errors.New("missing subcommand")
	}

	// Cancel gracefully on SIGINT/SIGTERM so active scans finish or abort cleanly.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch args[0] {
	case "blast":
		return runBlast(ctx, args[1:], stdout, stderr)
	case "scan":
		return runScan(ctx, args[1:], stdout, stderr)
	case "watch":
		return runWatch(ctx, args[1:], stdout, stderr)
	case "serve":
		return runServe(ctx, args[1:], stdout, stderr)
	case "demo":
		return runDemo(ctx, args[1:], stdout, stderr)
	case "inventory":
		return runInventory(ctx, args[1:], stdout, stderr)
	case "ports":
		return runPorts(ctx, args[1:], stdout, stderr)
	case "topology":
		return runTopology(ctx, args[1:], stdout, stderr)
	case "check":
		return runCheck(ctx, args[1:], stdout, stderr)
	case "cve":
		return runCVE(ctx, args[1:], stdout, stderr)
	case "oui":
		return runOUI(ctx, args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

// printUsage writes top-level command help to w.
func printUsage(w io.Writer) {
	fmt.Fprintln(w, `UniBlue - Blue-Team Security Engine for UniFi Networks

Usage:
  uniblue <command> [flags]

Commands:
  blast       Show which network changes would reduce exposure
  scan        Run a single UniFi + LAN security scan and print prioritized findings
  watch       Continuously scan on an interval and notify only on new/escalated changes
  serve       Run live event-driven monitor (5s poll / WebSocket) with built-in web UI
  demo        Run built-in web UI seeded with a realistic offline demo network
  inventory   Fetch and display UniFi clients, devices, VLANs, and port forwards
  ports       Map physical switch ports, external equipment, and perimeter security
  topology    Generate an interactive offline HTML topology report or JSON summary
  check       Validate or test declarative YAML checks against a single host
  cve         Sync, search, and match a local NVD + CISA KEV cache against your LAN
  oui         Sync and query the official IEEE MAC OUI registries (MA-L, MA-M, MA-S)`)
}

// runScan executes one complete UniFi sync, gentle host probe, check pass,
// blast-radius evaluation, and (when a local CVE cache exists) rolled-up CVE
// correlation, printing a unified executive summary to stdout.
func runScan(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "config.yaml", "path to UniBlue YAML config file")
	jsonOut := fs.Bool("json", false, "output report as JSON")
	saveState := fs.Bool("save-state", false, "persist scan baseline to configured state.path")
	noCVE := fs.Bool("no-cve", false, "skip local CVE cache rollup even if synced")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath, flagPassed(fs, "config"))
	if err != nil {
		return err
	}
	if *saveState {
		if err := verifyStatePathWritable(cfg.State.Path); err != nil {
			return fmt.Errorf("state path %q is not writable (set state.path to a writable file): %w", cfg.State.Path, err)
		}
	}
	checkList, err := loadAllChecks(cfg.Scan.ChecksDir)
	if err != nil {
		return err
	}

	prev, _ := risk.LoadState(cfg.State.Path)
	cycle, err := executeCycle(ctx, cfg, checkList, nil, prev, !*noCVE)
	if err != nil {
		return err
	}

	if *saveState {
		if !cfg.State.ExplicitPath {
			warnLegacyCWDState(slog.New(slog.NewTextHandler(stderr, nil)), cfg.State.Path)
		}
		var diff risk.Diff
		st := buildCycleState(prev, cycle, risk.ProbedHosts(cycle.snap.Clients, cycle.profiles), &diff)
		if err := risk.SaveState(cfg.State.Path, st); err != nil {
			return err
		}
	}

	report := cycle.riskEval.ProjectReport(cycle.report)
	cves := cycle.riskEval.ProjectCVEs(cycle.exactCVEs, cycle.potentialCVEs)
	if *jsonOut {
		out := map[string]any{
			"report":                    report,
			"blast":                     cycle.blast,
			"profiles":                  cycle.profiles,
			"service_coverage":          probe.ComputeServiceCoverage(cycle.profiles),
			"cve_correlated":            cycle.cveLoaded,
			"exact_cves":                cves.Exact,
			"potential_cves":            cves.Potential,
			"suppressed_exact_cves":     cves.SuppressedExact,
			"suppressed_potential_cves": cves.SuppressedPotential,
		}
		if len(cycle.riskEval.Rules) > 0 {
			out["risk_overrides"] = cycle.riskEval
		}
		return writeJSON(stdout, out)
	}
	printReport(stdout, cycle.snap, report, cycle.blast, cycle.profiles, cves.Exact, cves.Potential, cycle.cveLoaded)
	if n := len(report.SuppressedFindings) + len(cves.SuppressedExact) + len(cves.SuppressedPotential); n > 0 {
		fmt.Fprintf(stdout, "\nSuppressed by risk overrides: %d finding(s), %d exact-version CVE rollup(s), %d patch verification rollup(s)\n",
			len(report.SuppressedFindings), len(cves.SuppressedExact), len(cves.SuppressedPotential))
	}
	printLocalSSHKeyAudit(stdout, cycle.profiles)
	return nil
}

// runBlast evaluates reachability and ranks hypothetical network changes without
// modifying scan state or controller settings.
func runBlast(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("blast", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "config.yaml", "path to the UniBlue configuration")
	asJSON := fs.Bool("json", false, "print the full report as JSON")
	noProbe := fs.Bool("no-probe", false, "use controller and passive inventory only")
	compromise := fs.String("compromise", "", "assess loss of an AP, switch, gateway, or controller by name or MAC")
	noCVE := fs.Bool("no-cve", false, "skip the local vulnerability cache")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected blast argument %q", fs.Arg(0))
	}
	cfg, err := config.Load(*path, flagPassed(fs, "config"))
	if err != nil {
		return err
	}
	list, err := loadAllChecks(cfg.Scan.ChecksDir)
	if err != nil {
		return err
	}
	snap, netCfg, merged, err := fetchConfiguredSnapshot(ctx, cfg)
	if err != nil {
		return err
	}

	prev, _ := risk.LoadState(cfg.State.Path)
	var profiles []probe.HostProfile
	var probed int
	if !*noProbe && probeSettingsAvailable(snap, stderr) {
		fp := newSiteFingerprinter(mergePorts(cfg.Scan.Ports, list), cfg.Scan, netCfg.ExcludedSet(), snap, merged)
		if err := fp.SetSSHKeyAudit(cfg.Scan.SSHKeyAudit); err != nil {
			return err
		}
		if prev != nil {
			fp.SetPreviousSSHHostKeys(prev.SSHHostKeys)
		}
		fp.SetHostPortHints(checks.PlanHostPorts(snap.Clients, list, snap.PortHintsByIP()))
		profiles = fp.FingerprintAll(ctx, snap.Clients)
		probed = len(profiles)
	} else {
		profiles = inventoryProfiles(snap.Clients)
	}
	children := enrichSiteAndProfiles(snap, profiles, netCfg)
	profiles = server.AppendDeviceChildProfiles(snap, profiles, children)
	ctrlURL, err := url.Parse(cfg.UniFi.URL)
	if err != nil {
		return err
	}
	in := blast.Input{Snapshot: snap, Profiles: profiles, NetCfg: netCfg, ControllerHost: ctrlURL.Hostname()}
	if *compromise != "" {
		if err := ctx.Err(); err != nil {
			return err
		}
		result, err := blast.EvaluateInfraCompromise(in, *compromise)
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(stdout, result)
		}
		printInfraBlast(stdout, result)
		return nil
	}
	in.Checks = list
	result, _, _, err := assessBlast(ctx, cfg, in, probed, prev, merged, !*noCVE, stderr)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(stdout, result)
	}
	printBlast(stdout, result)
	printLocalSSHKeyAudit(stdout, profiles)
	return nil
}

// assessBlast runs the checks and evaluates the Blast queue with risk decisions applied.
// Profiles past the first probed entries receive only passive checks. It also returns the
// raw risk report and the risk evaluation.
func assessBlast(ctx context.Context, cfg *config.Config, in blast.Input, probed int, prev *risk.State, merged overrides.Merged, includeCVE bool, stderr io.Writer) (blast.Report, risk.Report, *overrides.RiskEvaluation, error) {
	snap, profiles, netCfg, list := in.Snapshot, in.Profiles, in.NetCfg, in.Checks
	prev.CompareSSHHostKeys(profiles)
	findings := checks.NewRunner(list, cfg.Scan.Concurrency).RunAll(ctx, profiles[:probed])
	// Inventory-only clients and bridge parents qualify only for passive checks
	if inventory := profiles[probed:]; len(inventory) > 0 {
		passive := checks.NewRunner(checks.ObservationChecks(list), cfg.Scan.Concurrency)
		findings = append(findings, passive.RunAll(ctx, inventory)...)
	}
	if err := ctx.Err(); err != nil {
		return blast.Report{}, risk.Report{}, nil, err
	}
	findings = append(findings, checks.FindingsFromProfiles(profiles, findings)...)
	base := risk.Evaluate(snap, findings, netCfg, profiles...)
	in.Findings = findings
	in.Isolation, in.SwitchPorts = base.Isolation, base.SwitchPorts
	if includeCVE {
		var err error
		var signals []blast.TargetSignal
		if in.CVEMatches, signals, err = localCVEMatchesAndSignals(cfg, snap, profiles); err != nil {
			fmt.Fprintln(stderr, "Local vulnerability cache unavailable; skipping CVE matches.")
		} else {
			in.TargetSignals = signals
		}
	}
	var warnings []string
	in.Assets, warnings = classify.ResolveAssets(snap, profiles, netCfg.Assets)
	for _, msg := range warnings {
		fmt.Fprintln(stderr, msg)
	}
	result := blast.Evaluate(in)
	eval := overrides.ApplyRisks(&result, prev, overrides.EvaluateInput{
		Merged: merged, Snapshot: snap, Profiles: profiles, Findings: findings, Report: base, CVEMatches: in.CVEMatches,
	})
	return result, base, eval, nil
}

// printLocalSSHKeyAudit displays opt-in SSH PK_OK audit details only when
// writing to an interactive terminal. Redirected pipes/logs receive only a
// privacy-safe summary count so key-to-host maps are never captured in logs.
func printLocalSSHKeyAudit(w io.Writer, profiles []probe.HostProfile) {
	isTTY := false
	if f, ok := w.(*os.File); ok {
		if st, err := f.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
			isTTY = true
		}
	}
	if !isTTY {
		invitedHosts, noneHosts := 0, 0
		for _, hp := range profiles {
			if hp.SSH == nil || hp.SSH.CanaryFalsePositive {
				continue
			}
			if hp.SSH.NoneAuthAccepted {
				noneHosts++
			} else if len(hp.SSH.AcceptedKeys) > 0 {
				invitedHosts++
			}
		}
		if noneHosts > 0 {
			fmt.Fprintf(w, "\nSSH auth probe: %d host(s) accepted login without credentials.\n", noneHosts)
		}
		if invitedHosts > 0 {
			fmt.Fprintf(w, "\nSSH key audit: %d host(s) invited configured public keys (run in an interactive terminal to view key details).\n", invitedHosts)
		}
		return
	}
	headerPrinted := false
	ensureHeader := func() {
		if !headerPrinted {
			fmt.Fprintln(w, "\nSSH key audit (local only, omitted from JSON and webhooks)")
			headerPrinted = true
		}
	}
	for _, hp := range profiles {
		s := hp.SSH
		if s == nil {
			continue
		}
		name := hp.Client.DisplayName()
		if s.CanaryFalsePositive {
			ensureHeader()
			fmt.Fprintf(w, "  %s (port %d): server accepted a random canary key; key matches discarded.\n", name, s.Port)
			continue
		}
		for _, k := range s.AcceptedKeys {
			ensureHeader()
			if k.Method == "none" {
				fmt.Fprintf(w, "  %s (port %d): accepted unauthenticated 'none' login for user %q.\n", name, s.Port, k.Username)
			} else {
				fmt.Fprintf(w, "  %s (port %d): user %q invited %s (%s, %s) - %s\n", name, s.Port, k.Username, k.KeyLabel, k.Fingerprint, k.Algorithm, k.Note)
			}
		}
		if s.BruteForceProtected {
			ensureHeader()
			fmt.Fprintf(w, "  %s (port %d): connection rate-limited or dropped during audit (stopped early).\n", name, s.Port)
		}
	}
}

// printInfraBlast formats an infrastructure compromise report, printing the
// compromise effects and per-leg transport survival verdicts, with shared
// caveats printed once below the legs.
func printInfraBlast(w io.Writer, r blast.InfraReport) {
	fmt.Fprintf(w, "%s compromise: %s\n", r.Scope, r.Target)
	for _, effect := range r.Effects {
		fmt.Fprintln(w, effect)
	}
	if r.HostedOn != "" {
		fmt.Fprintln(w, "Controller runs on:", r.HostedOn)
	}
	for _, row := range []struct {
		label  string
		values []string
	}{
		{"Controller manages", r.Manages}, {"Downstream devices", r.Downstream}, {"Routed VLANs", r.RoutedVLANs}, {"Affected clients", r.Clients},
	} {
		if len(row.values) > 0 {
			fmt.Fprintf(w, "%s: %s\n", row.label, strings.Join(row.values, ", "))
		}
	}
	if len(r.Ports) > 0 {
		fmt.Fprintln(w, "Switch ports:", r.Ports)
	}
	if r.Scope == "AP" || r.Scope == "Switch" {
		nets := strings.Join(r.UplinkVLANs, ", ")
		if r.UplinkUnknown {
			if nets != "" {
				nets += ", other VLANs unknown"
			} else {
				nets = "unknown"
			}
		} else if nets == "" {
			nets = "none"
		}
		fmt.Fprintf(w, "%s uplink carries VLANs: %s\n", r.Scope, nets)
	}
	if len(r.Legs) == 0 {
		fmt.Fprintln(w, "No service observations were available on the affected paths.")
	}
	var blindSpots []string
	for _, l := range r.Legs {
		endpoint := l.Address
		if l.Port > 0 {
			endpoint = strings.TrimSpace(fmt.Sprintf("%s %s/%d", endpoint, l.Transport, l.Port))
		}
		fmt.Fprintf(w, "\n%s -> %s (%s) %s\n  %s. Reachability: %s. Transport: %s.\n", l.From, l.To, l.Protocol, endpoint, l.Path, l.Reachability, l.Class)
		fmt.Fprintf(w, "  Confidentiality: %s. Integrity: %s. Availability: %s.\n  %s\n", l.Confidentiality, l.Integrity, l.Availability, l.Note)
		if l.Wireless != "" {
			fmt.Fprintln(w, " ", l.Wireless)
		}
		for _, v := range []blast.TransportVerdict{l.Confidentiality, l.Integrity, l.Availability} {
			if spots := v.BlindSpots(); len(spots) != 0 {
				blindSpots = spots
			}
		}
	}
	if len(blindSpots) != 0 {
		fmt.Fprintln(w, "\nLimits of every resilient verdict above")
		for _, item := range blindSpots {
			fmt.Fprintln(w, "-", item)
		}
	}
}

// humanPriority maps a blast action's lane or priority tier (P1-P5 or verify)
// to the plain-English urgency label shared by CLI output and the web dashboard.
func humanPriority(a blast.Action) string {
	if a.Lane == blast.LaneVerify {
		return "Verify"
	}
	switch a.HighestTierReduced {
	case blast.P1:
		return "Urgent"
	case blast.P2:
		return "High"
	case blast.P3:
		return "Medium"
	case blast.P4, blast.P5:
		return "Low"
	default:
		return "Optional"
	}
}

// printOverrideSummary counts dispositions in the displayed action queue.
func printOverrideSummary(w io.Writer, r blast.Report, graph bool) {
	var accepted, falsePos, drifted, acceptedEdges, excluded int
	for _, row := range r.SuppressedActions {
		if row.Disposition == string(overrides.DispositionFalsePositive) {
			falsePos++
		} else {
			accepted++
		}
	}
	for _, a := range r.Actions {
		if a.OverrideID != "" {
			drifted++
		}
	}
	if graph && r.Simulation != nil {
		acceptedEdges, excluded = r.Simulation.AcceptedEdgeCount, r.Simulation.ExcludedFalsePositiveCount
	}
	if accepted+falsePos+drifted+acceptedEdges+excluded > 0 {
		fmt.Fprintf(w, "Risk overrides: %d accepted, %d false positive, %d drifted", accepted, falsePos, drifted)
		if graph {
			if acceptedEdges > 0 {
				fmt.Fprintf(w, ", %d accepted Blast edges", acceptedEdges)
			}
			fmt.Fprintf(w, ", %d excluded Blast edges", excluded)
		}
		fmt.Fprintln(w)
	}
}

// actionTitle keeps the reason for re-escalation beside the ranked remedy.
func actionTitle(a blast.Action) string {
	if a.OverrideID != "" {
		return "[DRIFTED] " + a.Title + " - " + strings.Join(a.DriftReasons, ". ")
	}
	return a.Title
}

// printBlast formats the counterfactual exposure report: a top-3 summary of
// highest-impact changes, each action lane capped at 5 rows (pointing to -json
// for the full list), and the Device internet access (r.Cloud) egress section.
func printBlast(w io.Writer, r blast.Report) {
	fmt.Fprintln(w, "Network exposure review")
	printOverrideSummary(w, r, true)
	var top []blast.Action
	for _, a := range r.Actions {
		if a.HighestTierReduced == "" {
			continue
		}
		top = append(top, a)
		if len(top) == 3 {
			break
		}
	}
	if len(top) > 0 {
		fmt.Fprintln(w, "\nHighest-impact changes")
		for _, a := range top {
			hp := ""
			if a.HighProfile {
				hp = " [frequently targeted]"
			}
			if len(a.Benefits) > 0 {
				fmt.Fprintf(w, "  %-6s  %s%s (helps protect %s)\n", humanPriority(a), actionTitle(a), hp, strings.Join(a.Benefits, ", "))
			} else {
				fmt.Fprintf(w, "  %-6s  %s%s\n", humanPriority(a), actionTitle(a), hp)
			}
		}
	}
	for _, group := range []struct {
		lane blast.Lane
		name string
	}{{blast.LaneFixNow, "Fix now"}, {blast.LaneReduceExposure, "Reduce exposure"}, {blast.LaneVerify, "Verify"}} {
		fmt.Fprintf(w, "\n%s\n", group.name)
		items := summaryLaneActions(r.Actions, group.lane)
		for _, a := range items[:min(5, len(items))] {
			fmt.Fprintf(w, "  [%s] %s", humanPriority(a), actionTitle(a))
			if a.HighProfile {
				fmt.Fprint(w, " [frequently targeted]")
			}
			if len(a.Benefits) > 0 {
				fmt.Fprintf(w, " (helps protect %s)", strings.Join(a.Benefits, ", "))
			}
			fmt.Fprintf(w, "\n    %s\n", a.Reason)
			if len(a.BreaksApproved) > 0 {
				fmt.Fprintf(w, "    Note: would interrupt approved path(s): %s.\n", strings.Join(a.BreaksApproved, ", "))
			}
		}
		if len(items) == 0 {
			fmt.Fprintln(w, "  None.")
		} else if len(items) > 5 {
			fmt.Fprintf(w, "  ...and %d more (run with -json to inspect all).\n", len(items)-5)
		}
	}
	fmt.Fprintln(w, "\nDevice internet access")
	if len(r.Cloud) == 0 {
		fmt.Fprintln(w, "  No clients found.")
	}
	for _, c := range r.Cloud {
		fmt.Fprintf(w, "  %s: %s - %s\n", c.Name, c.State, c.Reason)
	}
}

// runWatch runs watchSession.runCycle immediately and then on cfg.Scan.Interval,
// persisting baseline state to cfg.State.Path (default uniblue-state.json) and
// sending webhook alerts only when meaningful changes occur.
func runWatch(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "config.yaml", "path to UniBlue YAML config file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath, flagPassed(fs, "config"))
	if err != nil {
		return err
	}
	if err := verifyStatePathWritable(cfg.State.Path); err != nil {
		return fmt.Errorf("state path %q is not writable (set state.path to a writable file): %w", cfg.State.Path, err)
	}
	checkList, err := loadAllChecks(cfg.Scan.ChecksDir)
	if err != nil {
		return err
	}
	notifier, err := notify.New(cfg.Notify)
	if err != nil {
		return err
	}
	if audit := cfg.Scan.SSHKeyAudit; audit.Active() {
		if _, err := probe.LoadSSHPublicKeys(audit.PublicKeyFiles); err != nil {
			return err
		}
	}
	minSev, err := checks.ParseSeverity(cfg.Notify.MinSeverity)
	if err != nil {
		return err
	}

	logger := slog.New(slog.NewTextHandler(stdout, nil))
	if !cfg.State.ExplicitPath {
		if err := checkLegacyCWDState(logger, cfg.State.Path); err != nil {
			return err
		}
	}
	logger.Info("starting uniblue watch",
		"site", cfg.UniFi.Site,
		"interval", cfg.Scan.Interval,
		"checks", len(checkList),
		"state_path", cfg.State.Path,
	)

	var session *watchSession
	session = &watchSession{
		cfg:    cfg,
		minSev: minSev,
		logger: logger,
		scanFn: func(ctx context.Context) (*scanResult, error) {
			return executeCycle(ctx, cfg, checkList, session, session.prevState, true)
		},
		sendWithIDFn: notifier.SendWithID,
		loadFn:       risk.LoadState,
		saveFn:       risk.SaveState,
	}

	// Run one pass immediately, then repeat on a ticker until cancelled.
	if err := session.runCycle(ctx); err != nil {
		return err
	}
	ticker := time.NewTicker(cfg.Scan.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			logger.Info("stopping uniblue watch")
			return nil
		case <-ticker.C:
			if err := session.runCycle(ctx); err != nil {
				return err
			}
		}
	}
}

// watchSession keeps the baseline, pending deliveries and last available telemetry
// across watch cycles. A runtime write failure leaves delivery running from memory.
type watchSession struct {
	cfg                *config.Config
	minSev             checks.Severity
	logger             *slog.Logger
	prevState          *risk.State
	lastSnap           *unifi.Snapshot
	lastNATOK          time.Time
	lastPolicyOK       time.Time
	lastNetworkOK      time.Time
	lastACLOK          time.Time
	lastSwitchPortsOK  time.Time
	lastClientEnrichOK time.Time
	stateLoaded        bool

	// pending queues alerting scans in order. Each batch keeps its message ID across
	// retries until the receiver acknowledges it.
	pending []watchNotification

	// unsaved holds the newest acknowledged baseline until a save succeeds.
	unsaved *risk.State

	// lastChecks holds check evidence per endpoint, since the state file stores only
	// finding keys, severities and confirmation times.
	lastChecks map[watchEndpoint][]checks.Finding

	// Injectable scan, notification, and state-persistence hooks wired to live
	// implementations in runWatch and stubbed in unit tests.
	scanFn       func(ctx context.Context) (*scanResult, error)
	sendWithIDFn func(ctx context.Context, id, site string, diff risk.Diff) error
	loadFn       func(path string) (*risk.State, error)
	saveFn       func(path string, st *risk.State) error
}

// watchNotification holds one alerting scan's undelivered batches and the baseline
// to save once the receiver acknowledges the last of them.
type watchNotification struct {
	// ID identifies the first unsent batch across retries.
	ID string `json:"id"`
	// Site names the controller site that produced the alert.
	Site string `json:"site"`
	// Batches holds the payloads in delivery order.
	Batches []risk.Diff `json:"batches"`
	// Baseline includes the alerting scan and any quiet scans before the next alert.
	Baseline *risk.State `json:"baseline"`
}

// maxWatchQueueBytes bounds the on-disk notification queue before decoding it.
const maxWatchQueueBytes = 64 << 20

// maxWatchQueue bounds the number of alerting scans awaiting delivery.
const maxWatchQueue = 64

// queuePath locates pending notifications beside the watch baseline.
func (w *watchSession) queuePath() string { return w.cfg.State.Path + ".watch-queue.json" }

// savePending records the remaining deliveries and their baselines before sending a batch
// or accepting another scan during an outage.
func (w *watchSession) savePending() error {
	path := w.queuePath()
	raw, err := json.Marshal(w.pending)
	if err != nil {
		return err
	}
	if len(raw) > maxWatchQueueBytes {
		return errors.New("watch notification queue exceeds 64 MiB")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".watch-queue-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	return err
}

// runCycle queues a new scan's alerts behind undelivered ones. A restart resumes the
// queue with the latest scan baseline before scanning again.
func (w *watchSession) runCycle(ctx context.Context) error {
	if !w.stateLoaded {
		prev, err := w.loadFn(w.cfg.State.Path)
		if err != nil {
			return fmt.Errorf("cannot load watch baseline: %w; repair the state file or move it aside to reset the baseline", err)
		}
		w.prevState = prev
		path := w.queuePath()
		if f, err := os.Open(path); err == nil {
			raw, err := io.ReadAll(io.LimitReader(f, maxWatchQueueBytes+1))
			f.Close()
			if err != nil {
				return fmt.Errorf("read watch notification queue %q: %w", path, err)
			}
			if len(raw) > maxWatchQueueBytes || json.Unmarshal(raw, &w.pending) != nil || len(w.pending) == 0 || len(w.pending) > maxWatchQueue {
				return fmt.Errorf("invalid watch notification queue %q", path)
			}
			for i, msg := range w.pending {
				if msg.ID == "" || len(msg.Batches) == 0 || msg.Baseline == nil {
					return fmt.Errorf("invalid watch notification queue %q", path)
				}
				if prev != nil && prev.UpdatedAt.After(msg.Baseline.UpdatedAt) {
					w.pending[i].Baseline = prev
				}
			}
			w.prevState = w.pending[len(w.pending)-1].Baseline
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("open watch notification queue %q: %w", path, err)
		}
		w.stateLoaded = true
	}

	// Retry deliveries and saves before scanning, so a controller outage cannot hold them back
	if len(w.pending) > 0 || w.unsaved != nil {
		if err := w.deliverAndCheckpoint(ctx); err != nil {
			return err
		}
	}
	if len(w.pending) == maxWatchQueue {
		w.logger.Warn("notification queue full; deferring scan until delivery resumes", "pending", len(w.pending))
		return nil
	}
	retryBlocked := len(w.pending) > 0
	cycle, err := w.scanFn(ctx)
	if err != nil {
		if _, trust := errors.AsType[*unifi.ControllerTrustError](err); trust || errors.Is(err, errLoadOverrides) || errors.Is(err, errScanSetup) {
			return err
		}
		if ctx.Err() == nil {
			w.logger.Error("scan cycle failed", "err", err)
		}
		return nil
	}
	snap, report := cycle.snap, cycle.report

	if w.prevState.NeedsScoringRebaseline() {
		w.logger.Info("upgrading scoring baseline silently", "version", risk.CurrentScoringVersion)
	}
	coverage := risk.ProbedHosts(snap.Clients, cycle.profiles)
	diff := risk.ComputeDiffWithProbed(w.prevState, snap, report, cycle.netCfg, coverage)
	nextState := buildCycleState(w.prevState, cycle, coverage, &diff)
	w.logger.Info("scan cycle complete",
		"new_actions", len(diff.NewActions),
		"escalated_actions", len(diff.EscalatedActions),
		"resolved_actions", len(diff.ResolvedActionIDs),
		"clients", report.ClientCount,
		"findings", len(cycle.riskEval.ProjectReport(report).Findings),
		"new", len(diff.NewFindings),
		"escalated", len(diff.EscalatedFindings),
		"resolved", len(diff.ResolvedKeys),
		"new_trusted_clients", len(diff.NewTrustedClients),
		"new_port_forwards", len(diff.NewPortForwards),
		"new_cves", len(diff.NewCVEs),
	)

	if diff.HasAlerts(w.minSev) {
		w.pending = append(w.pending, watchNotification{ID: notify.NewWebhookID(), Site: snap.Site, Batches: notify.SplitCVEs(diff), Baseline: nextState})
	} else if retryBlocked {
		// A quiet scan can still resolve a finding while the receiver is unavailable
		w.pending[len(w.pending)-1].Baseline = nextState
	}
	w.prevState = nextState
	if retryBlocked {
		if err := w.savePending(); err != nil {
			w.logger.Error("failed to save notification queue; retaining it in memory", "err", err)
		}
		return nil
	}
	return w.deliverAndCheckpoint(ctx)
}

// deliverAndCheckpoint sends queued batches in order and checkpoints acknowledged scans.
// A transient delivery failure waits for the next cycle. A permanent rejection stops watch.
func (w *watchSession) deliverAndCheckpoint(ctx context.Context) error {
	for {
		if len(w.pending) == 0 {
			w.unsaved = w.prevState
		}
		if w.unsaved != nil {
			if err := w.saveFn(w.cfg.State.Path, w.unsaved); err != nil {
				w.logger.Error("failed to persist state; retaining updated baseline in memory", "path", w.cfg.State.Path, "err", err)
			} else {
				w.unsaved = nil
				if len(w.pending) == 0 {
					if err := os.Remove(w.queuePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
						w.logger.Error("failed to remove acknowledged notification queue", "err", err)
					}
				}
			}
		}
		if len(w.pending) == 0 {
			return nil
		}
		if err := w.savePending(); err != nil {
			w.logger.Error("failed to save notification queue; retaining it in memory", "err", err)
		}
		msg := &w.pending[0]
		if err := w.sendWithIDFn(ctx, msg.ID, msg.Site, msg.Batches[0]); err != nil {
			var status *notify.HTTPStatusError
			if errors.As(err, &status) && status.Permanent() {
				return fmt.Errorf("notification permanently rejected by receiver: %w", status)
			}
			w.logger.Error("failed to send notification; retaining it for retry", "pending", len(w.pending), "err", err)
			return nil
		}
		if len(msg.Batches) > 1 {
			msg.Batches[0] = risk.Diff{}
			msg.Batches = msg.Batches[1:]
			msg.ID = notify.NewWebhookID()
			continue
		}
		w.unsaved = msg.Baseline
		w.pending[0] = watchNotification{}
		w.pending = w.pending[1:]
	}
}

// adoptTelemetry applies the last clean observations before probing or scoring.
func (w *watchSession) adoptTelemetry(snap *unifi.Snapshot) {
	now := time.Now()
	w.lastNATOK = snap.PreserveUnavailableNATForInterval(w.lastSnap, w.lastNATOK, now, w.cfg.Scan.Interval)
	w.lastPolicyOK = snap.PreserveUnavailableGatewayPoliciesForInterval(w.lastSnap, w.lastPolicyOK, now, w.cfg.Scan.Interval)
	w.lastSwitchPortsOK = snap.PreserveUnavailableDeviceEnrichment(w.lastSnap, w.lastSwitchPortsOK, now, w.cfg.Scan.Interval)
	w.lastClientEnrichOK = snap.PreserveUnavailableClientEnrichment(w.lastSnap, w.lastClientEnrichOK, now, w.cfg.Scan.Interval)
	w.lastACLOK = snap.PreserveUnavailableSwitchACLs(w.lastSnap, w.lastACLOK, now, w.cfg.Scan.Interval)
	preserveUnavailableWatchTelemetry(w.lastSnap, snap, w.cfg.Scan.Interval)
	w.lastNetworkOK = snap.PreserveUnavailableNetworks(w.lastSnap, w.lastNetworkOK, now, w.cfg.Scan.Interval)
	w.lastSnap = cloneWatchTelemetrySnapshot(snap)
}

// watchEndpoint keys retained check evidence, so evidence never follows a client to
// another probe address, network or VLAN.
type watchEndpoint struct {
	mac, ip, networkID, networkName, vlan string
}

// assessChecks adds earlier evidence from the same endpoint when a recheck cannot
// resolve it. A recent stored key for an inconclusive check suppresses checks it
// supersedes without adding evidence to the report.
func (w *watchSession) assessChecks(ctx context.Context, r *checks.Runner, profiles []probe.HostProfile) ([]checks.Finding, risk.InconclusiveEndpoints) {
	if w.prevState != nil {
		r.SetPreviousFindings(w.prevState.Findings)
	}
	results := r.AssessAll(ctx, profiles)
	if ctx.Err() != nil {
		return nil, nil
	}
	now := time.Now()
	for key, findings := range w.lastChecks {
		w.lastChecks[key] = slices.DeleteFunc(findings, func(f checks.Finding) bool {
			return risk.FindingExpired(f.ConfirmedAt, now)
		})
	}
	next := make(map[watchEndpoint][]checks.Finding)
	seenMAC, seenIP := make(map[string]bool), make(map[string]bool)
	unresolved := make(risk.InconclusiveEndpoints)
	var all []checks.Finding
	for i, hp := range profiles {
		cl := hp.Client
		key := watchEndpoint{strings.ToLower(cl.MAC), hp.EffectiveProbeIP(), cl.NetworkID, cl.NetworkName, cl.VLAN}
		findings := results[i].Findings
		if key.ip != "" {
			seenMAC[key.mac], seenIP[key.ip] = true, true
			stored := w.prevState.RecentFindingKeys(results[i].InconclusiveKeys, key.ip, now)
			findings = results[i].WithPrevious(w.lastChecks[key], stored, hp)
			if len(findings) > 0 {
				next[key] = findings
			}
			for _, f := range findings {
				if f.RecheckInconclusive {
					unresolved.Add(f.Key(), key.ip)
				}
			}
			for _, k := range results[i].InconclusiveKeys {
				unresolved.Add(k, key.ip)
			}
		}
		all = append(all, findings...)
	}
	// Keep evidence of absent endpoints unreported until their MAC or address appears elsewhere
	for key, findings := range w.lastChecks {
		if len(findings) != 0 && (key.mac == "" || !seenMAC[key.mac]) && !seenIP[key.ip] {
			next[key] = findings
		}
	}
	w.lastChecks = next
	return all, unresolved
}

// preserveUnavailableWatchTelemetry carries forward classic port forwards, security
// settings, LAN UPnP settings, WLANs and switch port profiles across controller outages.
func preserveUnavailableWatchTelemetry(prevSnap, nextSnap *unifi.Snapshot, interval time.Duration) {
	if prevSnap == nil || nextSnap == nil || nextSnap.Visibility == nil {
		return
	}
	nextSnap.PreserveUnavailablePortForwards(prevSnap)
	nextSnap.PreserveUnavailableUPnP(prevSnap)
	nextSnap.PreserveUnavailablePolicySettings(prevSnap, interval)
	if !nextSnap.Visibility.WLANsAvailable && len(nextSnap.WLANs) == 0 && len(prevSnap.WLANs) > 0 {
		nextSnap.WLANs = append([]unifi.WLANConfig(nil), prevSnap.WLANs...)
	}
	if !nextSnap.Visibility.PortProfilesAvailable && len(prevSnap.Devices) > 0 && len(nextSnap.Devices) > 0 {
		prevPorts := make(map[string]unifi.SwitchPort)
		for _, d := range prevSnap.Devices {
			dmac := strings.ToLower(strings.TrimSpace(d.MAC))
			for _, p := range d.Ports {
				prevPorts[fmt.Sprintf("%s|%d", dmac, p.PortIdx)] = p
			}
		}
		for di := range nextSnap.Devices {
			dmac := strings.ToLower(strings.TrimSpace(nextSnap.Devices[di].MAC))
			for pi := range nextSnap.Devices[di].Ports {
				p := &nextSnap.Devices[di].Ports[pi]
				if old, ok := prevPorts[fmt.Sprintf("%s|%d", dmac, p.PortIdx)]; ok {
					if p.ProfileManaged {
						p.RestorePortProfile(old)
						continue
					}
					if p.OpMode == "" && old.OpMode != "" {
						p.OpMode = old.OpMode
					}
					if p.Forward == "" && old.Forward != "" {
						p.Forward = old.Forward
					}
					if p.TaggedVLANMgmt == "" && old.TaggedVLANMgmt != "" {
						p.TaggedVLANMgmt = old.TaggedVLANMgmt
					}
					if p.NativeNetworkName == "" && old.NativeNetworkName != "" {
						p.NativeNetworkName = old.NativeNetworkName
						if p.NativeNetworkID == "" {
							p.NativeNetworkID = old.NativeNetworkID
						}
					}
				}
			}
		}
	}
}

// cloneWatchTelemetrySnapshot retains the controller observations needed by the
// next watch poll before probing and scoring can change the current inventory.
func cloneWatchTelemetrySnapshot(snap *unifi.Snapshot) *unifi.Snapshot {
	if snap == nil {
		return nil
	}
	cp := &unifi.Snapshot{
		CollectedAt:       snap.CollectedAt,
		Site:              snap.Site,
		Clients:           slices.Clone(snap.Clients),
		Networks:          slices.Clone(snap.Networks),
		SwitchACLs:        slices.Clone(snap.SwitchACLs),
		SwitchACLCoverage: snap.SwitchACLCoverage,
		PortForwards:      slices.Clone(snap.PortForwards),
		NATRules:          slices.Clone(snap.NATRules),
		Zones:             slices.Clone(snap.Zones),
		FirewallPolicies:  slices.Clone(snap.FirewallPolicies),
	}
	if snap.Visibility != nil {
		visibility := *snap.Visibility
		cp.Visibility = &visibility
	}
	if snap.SecuritySettings != nil {
		sec := *snap.SecuritySettings
		sec.HoneypotIPs = append([]string(nil), snap.SecuritySettings.HoneypotIPs...)
		sec.GuestPreAuthSubnets = slices.Clone(sec.GuestPreAuthSubnets)
		sec.GuestPreAuthDomains = slices.Clone(sec.GuestPreAuthDomains)
		sec.GuestRestrictedSubnets = slices.Clone(sec.GuestRestrictedSubnets)
		cp.SecuritySettings = &sec
	}
	if len(snap.WLANs) > 0 {
		cp.WLANs = append([]unifi.WLANConfig(nil), snap.WLANs...)
	}
	if len(snap.Devices) > 0 {
		cp.Devices = make([]unifi.Device, len(snap.Devices))
		for i, d := range snap.Devices {
			cp.Devices[i] = d
			if len(d.Ports) > 0 {
				cp.Devices[i].Ports = make([]unifi.SwitchPort, len(d.Ports))
				copy(cp.Devices[i].Ports, d.Ports)
			}
		}
	}
	return cp
}

// runInventory connects to UniFi and prints the discovered networks, zones,
// UniFi infrastructure uplinks, deterministically classified clients, and port forwards.
func runInventory(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "config.yaml", "path to UniBlue YAML config file")
	jsonOut := fs.Bool("json", false, "output inventory snapshot as JSON")
	withProbe := fs.Bool("probe", false, "also probe LAN ports to enrich device classification with protocol proof")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath, flagPassed(fs, "config"))
	if err != nil {
		return err
	}
	snap, netCfg, merged, err := fetchConfiguredSnapshot(ctx, cfg)
	if err != nil {
		return err
	}

	var profiles []probe.HostProfile
	if *withProbe && probeSettingsAvailable(snap, stderr) {
		checkList, err := loadAllChecks(cfg.Scan.ChecksDir)
		if err != nil {
			return err
		}
		scanPorts := mergePorts(cfg.Scan.Ports, checkList)
		fp := newSiteFingerprinter(scanPorts, cfg.Scan, netCfg.ExcludedSet(), snap, merged)
		fp.SetHostPortHints(snap.PortHintsByIP())
		profiles = fp.FingerprintAll(ctx, snap.Clients)
	} else {
		profiles = inventoryProfiles(snap.Clients)
	}
	enrichSiteAndProfiles(snap, profiles, netCfg)

	ouiDB := oui.New("")
	_ = ouiDB.Load()
	classifier, err := classify.Load(classifydata.BuiltinFS, ouiDB)
	if err != nil {
		return err
	}
	classes, index := classifier.ClassifyAll(snap, profiles)
	if err := ctx.Err(); err != nil {
		return err
	}

	if *jsonOut {
		return writeJSON(stdout, map[string]any{
			"snapshot":         snap,
			"profiles":         profiles,
			"service_coverage": probe.ComputeServiceCoverage(profiles),
			"classifications":  index,
		})
	}
	printInventory(stdout, snap, classes)
	return nil
}

// runCheck handles `uniblue check validate` and `uniblue check test`.
func runCheck(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: uniblue check <validate|test> [flags]")
	}
	switch args[0] {
	case "validate":
		return runCheckValidate(args[1:], stdout, stderr)
	case "test":
		return runCheckTest(ctx, args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown check subcommand %q (want validate or test)", args[0])
	}
}

// runCheckValidate loads and validates all built-in checks plus an optional
// local directory of community checks, failing with a non-zero exit code on any
// schema or safety violation.
func runCheckValidate(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("check validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "optional directory of extra YAML checks to validate")
	if err := fs.Parse(args); err != nil {
		return err
	}

	list, err := loadAllChecks(*dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Validated %d checks successfully:\n", len(list))
	for _, chk := range list {
		fmt.Fprintf(stdout, "  %-14s [%-8s] %s (%s)\n", chk.ID, chk.Severity, chk.Title, chk.Source)
	}
	return nil
}

// runCheckTest fingerprints and runs checks against a single LAN IP without
// needing UniFi credentials, making it easy to develop and verify new checks.
func runCheckTest(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("check test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "config.yaml", "path to scan settings (a configured controller must supply honeypot settings before probing)")
	target := fs.String("target", "", "target LAN IP address to test")
	hostname := fs.String("hostname", "", "optional target hostname for hostname-gated checks")
	mac := fs.String("mac", "", "optional target MAC address for MAC/OUI-gated checks")
	ouiVendor := fs.String("oui", "", "optional target hardware OUI vendor string for oui_contains checks")
	dir := fs.String("dir", "", "optional directory of extra YAML checks")
	checkID := fs.String("check", "", "optional single check ID to run (e.g., UB-0003)")
	timeout := fs.Duration("timeout", 3*time.Second, "per-probe timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*target) == "" {
		return errors.New("check test requires -target <ip>")
	}

	list, err := loadAllChecks(*dir)
	if err != nil {
		return err
	}
	if *checkID != "" {
		var filtered []*checks.Check
		for _, chk := range list {
			if strings.EqualFold(chk.ID, *checkID) {
				filtered = append(filtered, chk)
			}
		}
		if len(filtered) == 0 {
			return fmt.Errorf("check %q not found", *checkID)
		}
		list = filtered
	}

	targetCl := buildCheckTestClient(*target, *hostname, *mac, *ouiVendor)
	ports := checks.PlanGlobalPorts(config.DefaultPorts, list)
	fp, err := checkTestFingerprinter(ctx, *cfgPath, flagPassed(fs, "config"), ports, *timeout, targetCl)
	if err != nil {
		return err
	}
	fp.SetHostPortHints(checks.PlanHostPorts([]unifi.Client{targetCl}, list, nil))
	profiles := fp.FingerprintAll(ctx, []unifi.Client{targetCl})
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(profiles) == 0 {
		fmt.Fprintf(stderr, "Warning: target %q was refused by the local-IP probe guard (must be a private, ULA, CGNAT, link-local, or loopback IP address).\n", targetCl.IP)
		return fmt.Errorf("check test: target %q is not an allowed local/private IP address", targetCl.IP)
	}
	profile := profiles[0]

	fmt.Fprintf(stdout, "Target: %s | Open ports: %v\n", *target, profile.OpenPorts)
	for port, banner := range profile.HTTP {
		fmt.Fprintf(stdout, "  HTTP(%d): status=%d server=%q title=%q\n", port, banner.StatusCode, banner.Server, banner.Title)
	}

	runner := checks.NewRunner(list, 1)
	assessment := runner.AssessHost(ctx, profile)
	if err := ctx.Err(); err != nil {
		return err
	}
	singleCheck := *checkID != "" && len(list) == 1
	if len(assessment.Findings) == 0 {
		if singleCheck && list[0].Preconditions.DiscoveryOnly && !assessment.Attempted {
			fmt.Fprintln(stdout, "Discovery-only check not evaluated on this target.")
		} else {
			fmt.Fprintln(stdout, "No findings matched.")
		}
		reportUnevaluableCheckHints(stderr, list, targetCl, singleCheck)
		return nil
	}
	for _, f := range assessment.Findings {
		fmt.Fprintf(stdout, "[%s] %s (%s) on port %d: %s\n",
			strings.ToUpper(f.EffectiveSeverity.String()), f.CheckID, f.Title, f.Port, f.Evidence)
	}
	if !singleCheck {
		reportUnevaluableCheckHints(stderr, list, targetCl, false)
	}
	return nil
}

// checkTestFingerprinter applies standalone scan settings and per-port opt-outs.
// A configured controller must supply current honeypot settings before probing.
func checkTestFingerprinter(ctx context.Context, cfgPath string, configExplicit bool, ports []int, timeout time.Duration, target unifi.Client) (*probe.Fingerprinter, error) {
	cfg := config.Default()
	raw, err := os.ReadFile(cfgPath)
	if err == nil {
		if err := cfg.DecodeYAML(raw); err != nil {
			return nil, fmt.Errorf("parse scan settings: %w", err)
		}
		if err := cfg.Network.ValidateExcludeIPs(); err != nil {
			return nil, err
		}
		if err := cfg.Overrides.Validate(cfg.Network); err != nil {
			return nil, err
		}
		if cfg.State.Path == "" {
			cfg.State.Path = config.Default().State.Path
		}
		if !filepath.IsAbs(cfg.State.Path) {
			cfg.State.Path = filepath.Join(filepath.Dir(cfgPath), cfg.State.Path)
		}
	} else if !errors.Is(err, os.ErrNotExist) || configExplicit {
		return nil, err
	}
	var honeypots []string
	if cfg.UniFi.URL != "" || os.Getenv("UNIBLUE_UNIFI_URL") != "" {
		cfg, err = config.Load(cfgPath, configExplicit)
		if err != nil {
			return nil, err
		}
		controller, err := unifi.New(cfg.UniFi)
		if err != nil {
			return nil, err
		}
		honeypots, err = controller.FetchActiveHoneypotIPs(ctx)
		if err != nil {
			return nil, fmt.Errorf("read UniFi honeypot exclusions: %w", err)
		}
	}
	_, merged, err := loadEffectiveNetworkConfig(cfg, nil)
	if err != nil {
		return nil, err
	}
	// An explicitly targeted lab host may be excluded from routine inventory scans.
	if reason := probe.ClientExclusionReason(target, nil, honeypots); reason != "" {
		return nil, errors.New(reason)
	}
	fp := probe.NewFingerprinter(ports, 1, timeout, nil, honeypots...)
	fp.SetProbeOptOuts(merged.ProbeOptOutLookup())
	fp.DisableSSHAuthProbe = cfg.Scan.DisableSSHAuthProbe
	fp.SetCachedDiscovery(&probe.LANDiscovery{})
	return fp, nil
}

// buildCheckTestClient constructs the target Client for `check test`, resolving
// hardware OUI vendor metadata from the local IEEE/built-in OUI database when
// -mac is supplied so oui_contains preconditions can be evaluated.
func buildCheckTestClient(target, hostname, mac, ouiOverride string) unifi.Client {
	cl := unifi.Client{
		IP:       strings.TrimSpace(target),
		Hostname: strings.TrimSpace(hostname),
		MAC:      config.CanonicalMAC(mac),
		OUI:      strings.TrimSpace(ouiOverride),
	}
	if cl.OUI == "" && cl.MAC != "" {
		ouiDB := oui.New("")
		_ = ouiDB.Load()
		cl.OUI = ouiDB.Lookup(cl.MAC).Vendor
	}
	return cl
}

// reportUnevaluableCheckHints writes concise stderr guidance whenever selected
// checks require metadata (hostname, MAC, OUI, or LAN multicast discovery) that
// is unavailable in the current single-target `check test` invocation.
func reportUnevaluableCheckHints(stderr io.Writer, list []*checks.Check, target unifi.Client, singleCheck bool) {
	var needHostname, needMAC, needOUI, needDiscovery int
	for _, chk := range list {
		if chk.Preconditions.HostnameRegex != "" && target.Hostname == "" {
			needHostname++
		}
		if len(chk.Preconditions.MACPrefix) > 0 && target.MAC == "" {
			needMAC++
		}
		if len(chk.Preconditions.OUIContains) > 0 && target.OUI == "" {
			needOUI++
		}
		if len(chk.Preconditions.MDNSTypeAny) > 0 ||
			chk.Preconditions.UPnPDeviceRegex != "" ||
			chk.Preconditions.UPnPServiceRegex != "" ||
			chk.Preconditions.WSTypeRegex != "" {
			needDiscovery++
		}
	}

	if singleCheck {
		if needHostname > 0 {
			fmt.Fprintln(stderr, "Note: this check requires hostname_regex; pass -hostname <name> to evaluate it.")
		}
		if needMAC > 0 {
			fmt.Fprintln(stderr, "Note: this check requires mac_prefix; pass -mac <mac> to evaluate it.")
		}
		if needOUI > 0 {
			if target.MAC == "" {
				fmt.Fprintln(stderr, "Note: this check requires oui_contains; pass -mac <mac> (with synced OUI cache) or -oui <vendor> to evaluate it.")
			} else {
				fmt.Fprintln(stderr, "Note: this check requires oui_contains, but no OUI vendor was resolved for -mac; run `uniblue oui sync` or pass -oui <vendor>.")
			}
		}
		if needDiscovery > 0 {
			fmt.Fprintln(stderr, "Note: this check requires LAN multicast discovery (mDNS/UPnP/WS-Discovery), which single-target `check test` does not broadcast.")
		}
		return
	}

	var notes []string
	if needHostname > 0 {
		notes = append(notes, fmt.Sprintf("%d hostname-gated (pass -hostname <name>)", needHostname))
	}
	if needMAC > 0 {
		notes = append(notes, fmt.Sprintf("%d MAC-gated (pass -mac <mac>)", needMAC))
	}
	if needOUI > 0 {
		notes = append(notes, fmt.Sprintf("%d OUI-gated (pass -mac <mac> or -oui <vendor>)", needOUI))
	}
	if needDiscovery > 0 {
		notes = append(notes, fmt.Sprintf("%d LAN-discovery-gated (mDNS/UPnP/WS-Discovery skipped in single-target mode)", needDiscovery))
	}
	if len(notes) > 0 {
		fmt.Fprintf(stderr, "Note: unevaluable checks skipped due to missing metadata: %s.\n", strings.Join(notes, "; "))
	}
}

// buildCycleState prepares the next persisted scan baseline for both
// `uniblue scan -save-state` and `uniblue watch`, suppressing overridden keys
// and retaining risk override baselines alongside Blast action history.
func buildCycleState(prev *risk.State, cycle *scanResult, coverage *risk.ProbeCoverage, diff *risk.Diff) *risk.State {
	snap := cycle.snap
	nextState := risk.BuildStateWithPrev(prev, snap, cycle.report, cycle.netCfg, coverage)
	server.ApplyExactCVEsToDiff(diff, prev, nextState, snap, coverage.HostKeys(), cycle.cveMatches, cycle.exactCVEs, cycle.cveLoaded)
	if cycle.riskEval != nil {
		cycle.riskEval.SuppressDiff(diff, nextState, snap)
		nextState.RiskOverrideBaselines = cycle.riskEval.NextBaselines
	}
	if cycle.blast != nil {
		nextState.Actions, nextState.ActionLastSeen, nextState.ActionPeakAt, nextState.CarriedActions, nextState.ActionAssets, nextState.KnownClientIPs = server.ApplyBlastActionsToDiff(diff, prev, snap, *cycle.blast, coverage.HostKeys(), diff.NewCVEs, cycle.cveLoaded)
	}
	return nextState
}

// A scanResult keeps the evaluated snapshot and its effective configuration
// together so reporting, notifications, and baseline updates use the same rules.
type scanResult struct {
	merged        overrides.Merged
	riskEval      *overrides.RiskEvaluation
	snap          *unifi.Snapshot
	netCfg        config.NetworkConfig
	profiles      []probe.HostProfile
	report        risk.Report
	blast         *blast.Report
	cveMatches    []cve.Match
	exactCVEs     []cve.ProductSummary
	potentialCVEs []cve.ProductSummary
	cveLoaded     bool
}

// errLoadOverrides distinguishes invalid local policy from a transient scan failure in watch mode.
var errLoadOverrides = errors.New("load network overrides")

// errScanSetup marks controller client and SSH audit key failures that retrying cannot fix.
var errScanSetup = errors.New("configure scan")

// loadEffectiveNetworkConfig resolves both sources of owner decisions against
// the current snapshot. Watch reads the sidecar anew on each scan.
func loadEffectiveNetworkConfig(cfg *config.Config, snap *unifi.Snapshot) (config.NetworkConfig, overrides.Merged, error) {
	var ui overrides.File
	if cfg.State.Path != "" {
		var err error
		ui, err = overrides.LoadFile(overrides.SidecarPath(cfg.State.Path))
		if err != nil {
			return config.NetworkConfig{}, overrides.Merged{}, fmt.Errorf("%w: %w", errLoadOverrides, err)
		}
	}
	merged := overrides.Merge(cfg, ui, overrides.AliasesFromSnapshot(snap))
	return overrides.EffectiveNetworkConfig(cfg.Network, merged), merged, nil
}

// fetchSnapshot reads the controller inventory before watch mode restores
// station IDs used by per-host overrides.
func fetchSnapshot(ctx context.Context, cfg config.UniFiConfig) (*unifi.Snapshot, error) {
	ctrl, err := unifi.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errScanSetup, err)
	}
	defer ctrl.CloseIdleConnections()
	return ctrl.FetchSnapshot(ctx)
}

// fetchConfiguredSnapshot pairs the freshly fetched inventory with its effective
// network configuration and per-host overrides before any CLI consumer starts probing or reporting.
func fetchConfiguredSnapshot(ctx context.Context, cfg *config.Config) (*unifi.Snapshot, config.NetworkConfig, overrides.Merged, error) {
	snap, err := fetchSnapshot(ctx, cfg.UniFi)
	if err != nil {
		return nil, config.NetworkConfig{}, overrides.Merged{}, err
	}
	netCfg, merged, err := loadEffectiveNetworkConfig(cfg, snap)
	if err != nil {
		return nil, config.NetworkConfig{}, overrides.Merged{}, err
	}
	return snap, netCfg, merged, nil
}

// watchAuditedSSHHostKeys caches opt-in SSH key audit outcomes for unchanged
// host keys during this process so periodic watch scans replay findings without
// sending repeat PK_OK queries.
var watchAuditedSSHHostKeys = new(probe.SSHKeyAuditCache)

// executeCycle evaluates findings and blast radius from one snapshot and one
// set of overrides, preserving unavailable telemetry from the previous scan.
func executeCycle(ctx context.Context, cfg *config.Config, checkList []*checks.Check, watch *watchSession, prev *risk.State, includeCVE bool) (*scanResult, error) {
	snap, err := fetchSnapshot(ctx, cfg.UniFi)
	if err != nil {
		return nil, err
	}
	if watch != nil {
		watch.adoptTelemetry(snap)
	}
	netCfg, merged, err := loadEffectiveNetworkConfig(cfg, snap)
	if err != nil {
		return nil, err
	}

	var profiles []probe.HostProfile
	runnable := checkList
	if snap.HoneypotSettingsAvailable() {
		scanPorts := mergePorts(cfg.Scan.Ports, checkList)
		fp := newSiteFingerprinter(scanPorts, cfg.Scan, netCfg.ExcludedSet(), snap, merged)
		if err := fp.SetSSHKeyAudit(cfg.Scan.SSHKeyAudit); err != nil {
			return nil, fmt.Errorf("%w: %w", errScanSetup, err)
		}
		if prev != nil {
			fp.SetPreviousSSHHostKeys(prev.SSHHostKeys)
		}
		fp.SetAuditedSSHHostKeys(watchAuditedSSHHostKeys)
		fp.SetHostPortHints(checks.PlanHostPorts(snap.Clients, checkList, snap.PortHintsByIP()))
		fp.CheckPortHints = prev.CheckPortHints(checkList, time.Now())
		profiles = fp.FingerprintAll(ctx, snap.Clients)
	} else {
		excluded, honeypots := netCfg.ExcludedSet(), snap.ActiveHoneypotIPs()
		profiles = make([]probe.HostProfile, 0, len(snap.Clients))
		for _, cl := range snap.Clients {
			if probe.ClientExclusionReason(cl, excluded, honeypots) == "" {
				profiles = append(profiles, probe.HostProfile{Client: cl})
			}
		}
		runnable = checks.ObservationChecks(checkList)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Attach owner-supplied site supplement, bridge/NVR inventories, and passive
	// service/flow records through the same helper used across all CLI modes.
	devChildren := enrichSiteAndProfiles(snap, profiles, netCfg)

	runner := checks.NewRunner(runnable, cfg.Scan.Concurrency)
	var rawFindings []checks.Finding
	var unresolved risk.InconclusiveEndpoints
	if watch == nil {
		if prev != nil {
			runner.SetPreviousFindings(prev.Findings)
		}
		unresolved = make(risk.InconclusiveEndpoints)
		now := time.Now()
		for i, assessment := range runner.AssessAll(ctx, profiles) {
			hp := profiles[i]
			ip := hp.EffectiveProbeIP()
			stored := prev.RecentFindingKeys(assessment.InconclusiveKeys, ip, now)
			rawFindings = append(rawFindings, assessment.WithPrevious(nil, stored, hp)...)
			for _, k := range assessment.InconclusiveKeys {
				unresolved.Add(k, ip)
			}
		}
	} else {
		rawFindings, unresolved = watch.assessChecks(ctx, runner, profiles)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Attach SSH host-key change and reuse signals onto profiles first so
	// FindingsFromProfiles collects both noise-filtered Nerva protocol findings
	// and SSH profile findings alongside the YAML check results.
	keys := prev.CompareSSHHostKeys(profiles)
	rawFindings = append(rawFindings, checks.FindingsFromProfiles(profiles, rawFindings)...)

	report := risk.Evaluate(snap, rawFindings, netCfg, profiles...)
	report.InconclusiveKeys = unresolved
	report.SSHHostKeys = keys

	// Optionally correlate detected software against the local offline CVE
	// cache when synced, plus collect high-profile target velocity signals for
	// the 3-lane action queue without altering finding severities.
	var exactCVEs, potentialCVEs []cve.ProductSummary
	var rawCVEMatches []cve.Match
	var targetSignals []blast.TargetSignal
	cveLoaded := false
	if includeCVE {
		if matches, signals, err := localCVEMatchesAndSignals(cfg, snap, profiles); err == nil {
			cveLoaded = true
			rawCVEMatches = matches
			targetSignals = signals
			for _, s := range cve.RollupMatches(matches) {
				if s.Confidence == cve.ConfidenceExact {
					exactCVEs = append(exactCVEs, s)
				} else {
					potentialCVEs = append(potentialCVEs, s)
				}
			}
		}
	}
	ctrlHost := ""
	if u, err := url.Parse(cfg.UniFi.URL); err == nil {
		ctrlHost = u.Hostname()
	}
	blastProfiles := server.AppendDeviceChildProfiles(snap, profiles, devChildren)
	blastRep, _ := server.EvaluateSiteBlast(snap, blastProfiles, rawFindings, report, netCfg, checkList, rawCVEMatches, targetSignals, ctrlHost)
	riskEval := overrides.ApplyRisks(&blastRep, prev, overrides.EvaluateInput{
		Merged: merged, Snapshot: snap, Profiles: blastProfiles, Findings: rawFindings, Report: report, CVEMatches: rawCVEMatches,
	})
	return &scanResult{
		snap: snap, netCfg: netCfg, profiles: profiles, report: report, blast: &blastRep, merged: merged, riskEval: riskEval,
		cveMatches: rawCVEMatches, exactCVEs: exactCVEs, potentialCVEs: potentialCVEs, cveLoaded: cveLoaded,
	}, nil
}

// inventoryProfiles keeps controller clients available for passive enrichment
// without marking them as scanned.
func inventoryProfiles(clients []unifi.Client) []probe.HostProfile {
	profiles := make([]probe.HostProfile, len(clients))
	for i, cl := range clients {
		profiles[i].Client = cl
	}
	return profiles
}

// probeSettingsAvailable warns when a command must use inventory instead of active probes.
func probeSettingsAvailable(snap *unifi.Snapshot, stderr io.Writer) bool {
	if !snap.HoneypotSettingsAvailable() {
		fmt.Fprintln(stderr, "Warning: UniFi honeypot settings are unavailable. Using inventory only.")
		return false
	}
	return true
}

// siteSubnets parses all configured IPv4 and IPv6 network prefixes from snap so
// CLI scans permit probing hosts on routed public LAN blocks and site IPv6 GUAs.
func siteSubnets(snap *unifi.Snapshot) []netip.Prefix {
	if snap == nil {
		return nil
	}
	var out []netip.Prefix
	for _, n := range snap.Networks {
		for _, p := range n.Prefixes() {
			out = append(out, p.Masked())
		}
	}
	return out
}

// newSiteFingerprinter constructs a Fingerprinter pre-populated with site
// IPv4/IPv6 subnets, gateway mDNS reflector IPs, and merged per-port probe opt-outs.
func newSiteFingerprinter(ports []int, scan config.ScanConfig, excluded map[string]struct{}, snap *unifi.Snapshot, merged overrides.Merged) *probe.Fingerprinter {
	fp := probe.NewFingerprinter(ports, scan.Concurrency, scan.Timeout, excluded, snap.ActiveHoneypotIPs()...)
	fp.SetProbeOptOuts(merged.ProbeOptOutLookup())
	fp.DisableSSHAuthProbe = scan.DisableSSHAuthProbe
	if snap != nil {
		fp.SetInfrastructure(snap.Devices)
	}
	fp.SetAllowedSubnets(siteSubnets(snap))
	fp.SetTrustedReflectors(snap.ReflectorIPs())
	return fp
}

// checkLegacyCWDState fails fast when the resolved state.path does not exist
// yet while a legacy ./uniblue-state.json exists in the current working
// directory at a different location, preventing an upgrade from silently
// creating an empty baseline and firing a full re-alert storm.
func checkLegacyCWDState(logger *slog.Logger, resolvedPath string) error {
	legacyAbs, found := detectLegacyCWDState(resolvedPath)
	if !found {
		return nil
	}
	if logger != nil {
		logger.Warn("configured state file does not exist yet while a legacy state file exists in the current working directory; move it or set state.path explicitly to preserve baseline history",
			"state_path", resolvedPath,
			"legacy_cwd_state", legacyAbs,
		)
	}
	return fmt.Errorf("state path %q does not exist yet while legacy state file %q exists in the current working directory (move it to %q or set state.path explicitly to avoid re-alerting existing findings)", resolvedPath, legacyAbs, resolvedPath)
}

// warnLegacyCWDState emits a warning when a legacy ./uniblue-state.json exists
// at a different location than resolvedPath.
func warnLegacyCWDState(logger *slog.Logger, resolvedPath string) {
	legacyAbs, found := detectLegacyCWDState(resolvedPath)
	if !found || logger == nil {
		return
	}
	logger.Warn("configured state file does not exist yet while a legacy state file exists in the current working directory; set state.path explicitly or move it to preserve baseline history",
		"state_path", resolvedPath,
		"legacy_cwd_state", legacyAbs,
	)
}

// detectLegacyCWDState reports whether resolvedPath targets the default
// uniblue-state.json filename at a non-existent location while a legacy
// ./uniblue-state.json file exists in the current working directory.
func detectLegacyCWDState(resolvedPath string) (string, bool) {
	if filepath.Base(resolvedPath) != "uniblue-state.json" {
		return "", false
	}
	if _, err := os.Stat(resolvedPath); err == nil {
		return "", false
	}
	legacy := "uniblue-state.json"
	if _, err := os.Stat(legacy); err != nil {
		return "", false
	}
	absResolved, err1 := filepath.Abs(resolvedPath)
	absLegacy, err2 := filepath.Abs(legacy)
	if err1 == nil && err2 == nil && absResolved == absLegacy {
		return "", false
	}
	return absLegacy, true
}

// verifyStatePathWritable creates parent directories if needed and writes+removes
// a tiny probe file so unwritable state paths fail fast at startup instead of
// silently causing repeated alert storms every watch interval.
func verifyStatePathWritable(path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	if dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(dir, ".uniblue-write-check-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}

// enrichSiteAndProfiles merges owner-supplied site supplements (switch ACLs,
// proxy routes, tunnels, dynamic NAT mappings, backups), bridge/NVR child
// inventories, and passive service/flow observations onto snap and profiles.
// It returns child devices matched to UniFi infrastructure devices (e.g., UDM
// Pro or UNVR running UniFi Protect) keyed by lowercase device MAC so offline
// exports render identical enrolled children to the live dashboard.
// Load errors are surfaced in snap.Visibility.MissingFeeds rather than ignored.
func enrichSiteAndProfiles(snap *unifi.Snapshot, profiles []probe.HostProfile, netCfg config.NetworkConfig) map[string][]probe.ChildDevice {
	if snap != nil && strings.TrimSpace(netCfg.SiteSupplementPath) != "" {
		_ = unifi.ApplySiteSupplement(snap, netCfg.SiteSupplementPath)
	}
	var devChildren map[string][]probe.ChildDevice
	for _, bi := range netCfg.BridgeInventories {
		if strings.TrimSpace(bi.Path) == "" {
			continue
		}
		children, err := probe.LoadBridgeInventory(probe.BridgeInventorySpec{
			Format:       bi.Format,
			Path:         bi.Path,
			ParentIP:     bi.ParentIP,
			ParentMAC:    bi.ParentMAC,
			ParentRole:   bi.ParentRole,
			ObservedFrom: bi.ObservedFrom,
		})
		if err != nil {
			unifi.RecordMissingFeed(snap, fmt.Sprintf("bridge-inventory (%s: %v)", bi.Path, err))
			continue
		}
		if len(children) > 0 {
			probe.AttachBridgeChildren(profiles, children)
			if snap != nil && len(snap.Devices) > 0 {
				for mac, list := range probe.MatchDeviceBridgeChildren(snap.Devices, children) {
					if devChildren == nil {
						devChildren = make(map[string][]probe.ChildDevice)
					}
					for _, ch := range list {
						dup := false
						for _, ex := range devChildren[mac] {
							if ex.ID == ch.ID {
								dup = true
								break
							}
						}
						if !dup {
							devChildren[mac] = append(devChildren[mac], ch)
						}
					}
				}
			}
		}
	}
	if strings.TrimSpace(netCfg.PassiveFlowsPath) != "" {
		flows, err := probe.LoadPassiveFlows(netCfg.PassiveFlowsPath)
		if err != nil {
			unifi.RecordMissingFeed(snap, fmt.Sprintf("passive-flows (%s: %v)", netCfg.PassiveFlowsPath, err))
		} else if len(flows) > 0 {
			probe.ApplyPassiveFlows(profiles, flows)
		}
	}
	return devChildren
}

// localCVEMatchesAndSignals returns endpoint-bound CVE matches alongside
// high-confidence target velocity signals from the local cache.
func localCVEMatchesAndSignals(cfg *config.Config, snap *unifi.Snapshot, profiles []probe.HostProfile) ([]cve.Match, []blast.TargetSignal, error) {
	cache := cve.NewCache(cfg.CVE.CacheDir)
	if _, err := cache.Stats(); err != nil {
		return nil, nil, err
	}
	identifier, err := cve.LoadFingerprinter(fingerprints.BuiltinFS)
	if err != nil {
		return nil, nil, err
	}
	products := identifier.Identify(snap, profiles)
	matches, err := cache.MatchProducts(products, cve.MatchOptions{
		MinSeverity: checks.SeverityHigh,
	})
	if err != nil {
		return nil, nil, err
	}
	signals := server.CollectTargetSignals(cache, products, time.Now().UTC())
	return matches, signals, nil
}

// mergePorts returns the bounded global baseline TCP port list combining
// basePorts with only those loaded checks that require global TCP probing
// (excluding passive, UDP-only, discovery-only, and identity-gated checks).
func mergePorts(basePorts []int, list []*checks.Check) []int {
	return checks.PlanGlobalPorts(basePorts, list)
}

// loadAllChecks loads the embedded built-in checks and optionally merges checks
// from an external local directory.
func loadAllChecks(extraDir string) ([]*checks.Check, error) {
	builtins, err := checks.LoadFromFS(builtinchecks.BuiltinFS)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(extraDir) == "" {
		return checks.Merge(builtins)
	}
	custom, err := checks.LoadFromDir(extraDir)
	if err != nil {
		return nil, err
	}
	return checks.Merge(builtins, custom)
}

// summaryLaneActions returns the actions for a single CLI lane, omitting
// zero-credit individual remedies that are already represented by a bundle in
// the same lane so human summaries show one entry per bundled fix.
func summaryLaneActions(actions []blast.Action, lane blast.Lane) []blast.Action {
	bundled := make(map[string]bool)
	for _, a := range actions {
		if a.Lane == lane {
			for _, id := range a.BundledActions {
				bundled[id] = true
			}
		}
	}
	var items []blast.Action
	for _, a := range actions {
		if a.Lane == lane && (a.HighestTierReduced != "" || a.OverrideID != "" || !bundled[a.ID]) {
			items = append(items, a)
		}
	}
	return items
}

// printActionQueueSummary prints a concise 3-lane action queue overview at the
// top of `uniblue scan` while keeping all detailed check sections intact below.
func printActionQueueSummary(w io.Writer, r blast.Report) {
	fmt.Fprintln(w, "0. Recommended Action Queue (highest-impact changes first):")
	printOverrideSummary(w, r, false)
	for _, group := range []struct {
		lane  blast.Lane
		title string
	}{
		{blast.LaneFixNow, "Fix now"},
		{blast.LaneReduceExposure, "Reduce exposure"},
		{blast.LaneVerify, "Verify"},
	} {
		items := summaryLaneActions(r.Actions, group.lane)
		if len(items) == 0 {
			continue
		}
		fmt.Fprintf(w, "  %s (%d):\n", group.title, len(items))
		for _, a := range items[:min(5, len(items))] {
			prefix := "[" + humanPriority(a) + "]"
			extra := ""
			if len(a.Benefits) > 0 {
				extra = " (helps protect " + strings.Join(a.Benefits, ", ") + ")"
			}
			if a.HighProfile {
				extra += " [frequently targeted]"
			}
			fmt.Fprintf(w, "    %s %s%s\n", prefix, actionTitle(a), extra)
			if len(a.BreaksApproved) > 0 {
				fmt.Fprintf(w, "      Note: would interrupt approved path(s): %s.\n", strings.Join(a.BreaksApproved, ", "))
			}
		}
		if len(items) > 5 {
			fmt.Fprintf(w, "    ...and %d more (run `uniblue blast -json` to inspect all).\n", len(items)-5)
		}
	}
}

// printReport renders a unified, operator-ready security summary combining
// the 3-lane counterfactual action queue, confirmed live check findings,
// exact-version CVE rollups, classified WAN exposure, version-unknown patch
// checks, and clean-posture statistics.
func printReport(w io.Writer, snap *unifi.Snapshot, report risk.Report, blastRep *blast.Report, profiles []probe.HostProfile, exactCVEs, potentialCVEs []cve.ProductSummary, cveLoaded bool) {
	fmt.Fprintf(w, "UniBlue Security Summary | Site: %s (%s) | Clients: %d | UniFi Gear: %d | Networks: %d\n\n",
		snap.Site, snap.ControllerType, report.ClientCount, report.UniFiDeviceCount, len(snap.Networks))

	if blastRep != nil && (len(blastRep.Actions) > 0 || len(blastRep.SuppressedActions) > 0) {
		printActionQueueSummary(w, *blastRep)
		fmt.Fprintln(w)
	}

	// 1. Confirmed Actionable LAN Findings (active checks + exact-version CVEs).
	var activeChecks []checks.Finding
	var firmwareFindings []checks.Finding
	for _, f := range report.Findings {
		if f.IsInventoryOnly() {
			continue
		}
		switch f.CheckID {
		case "UB-UNIFI-PORTFWD":
			// Shown cleanly in the dedicated WAN Surface section below.
		case "UB-UNIFI-FIRMWARE":
			firmwareFindings = append(firmwareFindings, f)
		default:
			activeChecks = append(activeChecks, f)
		}
	}

	fmt.Fprintf(w, "1. Confirmed LAN Exposures (%d check(s), %d exact-version CVE rollup(s)):\n", len(activeChecks), len(exactCVEs))
	if len(activeChecks) == 0 && len(exactCVEs) == 0 {
		fmt.Fprintln(w, "  None detected.")
	} else {
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "  SEVERITY\tSOURCE\tHOST\tIP:PORT\tVLAN\tVERIFIED FINDING")
		for _, f := range activeChecks {
			ipPort := f.Client.IP
			if f.Port > 0 {
				ipPort = fmt.Sprintf("%s:%d", f.Client.IP, f.Port)
			}
			vlan := f.Client.NetworkName
			if vlan == "" {
				vlan = "-"
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
				strings.ToUpper(f.EffectiveSeverity.String()), f.CheckID, f.Client.DisplayName(), ipPort, vlan, f.Title)
		}
		for _, s := range exactCVEs {
			vlan := s.Product.VLAN
			if vlan == "" {
				vlan = "-"
			}
			fmt.Fprintf(tw, "  %s\tCVE-EXACT\t%s\t%s\t%s\t%s\n",
				strings.ToUpper(s.MaxSeverity.String()), s.Product.HostName, s.Product.HostIP, vlan, s.Headline())
		}
		_ = tw.Flush()

		fmt.Fprintln(w, "\n  Verified Proof & Remediation:")
		for _, f := range activeChecks {
			fmt.Fprintf(w, "  - [%s] %s on %s (%s)\n",
				strings.ToUpper(f.EffectiveSeverity.String()), f.CheckID, f.Client.DisplayName(), f.Client.IP)
			fmt.Fprintf(w, "    Proof:       %s\n", f.Evidence)
			if len(f.RiskReasons) > 0 {
				fmt.Fprintf(w, "    BlastRadius: %s\n", strings.Join(f.RiskReasons, "; "))
			}
			if f.Remediation.Summary != "" {
				fmt.Fprintf(w, "    Action:      %s\n", strings.TrimSpace(f.Remediation.Summary))
			}
		}
		for _, s := range exactCVEs {
			fmt.Fprintf(w, "  - [%s] %s on %s (%s): %s (top: %s)\n",
				strings.ToUpper(s.MaxSeverity.String()), s.Product.Label, s.Product.HostName, s.Product.HostIP, s.Headline(), strings.Join(s.TopCVEs, ", "))
		}
	}

	// 2. Classified WAN Surface (separating dangerous forwards from expected P2P/VPN).
	if snap.Visibility.WANForwardInventoryComplete() {
		fmt.Fprintf(w, "\n2. WAN Exposure Surface (%d enabled forward(s)):\n", len(report.WANSurface))
		if len(report.WANSurface) == 0 {
			fmt.Fprintln(w, "  No active WAN port forwards.")
		}
	} else {
		fmt.Fprintln(w, "\n2. WAN Exposure Surface (incomplete):")
		fmt.Fprintln(w, "  Some port forwards or custom NAT rules may be missing.")
	}
	if len(report.WANSurface) > 0 {
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "  SEVERITY\tCLASS\tRULE\tWAN -> TARGET\tHOST\tASSESSMENT")
		for _, a := range report.WANSurface {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s:%s -> %s:%s\t%s\t%s\n",
				strings.ToUpper(a.Severity.String()),
				a.Class,
				a.Forward.Name,
				a.Forward.Proto, a.Forward.DstPort, a.Forward.FwdIP, a.Forward.FwdPort,
				a.Client.DisplayName(),
				a.RuleName+inventoryDecisionLabel(a.Overrides),
			)
		}
		_ = tw.Flush()
	}

	// 3. Rolled-up Patch Verification Reminders.
	if cveLoaded && len(potentialCVEs) > 0 {
		type hostProduct struct{ ip, label string }
		products := make(map[hostProduct]struct{})
		for _, s := range potentialCVEs {
			products[hostProduct{s.Product.HostIP, s.Product.Label}] = struct{}{}
		}
		fmt.Fprintf(w, "\n3. Patch Verification (%d product(s)):\n", len(products))
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "  STATUS\tHOST\tVLAN\tSUMMARY\tTOP CVES")
		for _, s := range potentialCVEs {
			vlan := s.Product.VLAN
			if vlan == "" {
				vlan = "-"
			}
			fmt.Fprintf(tw, "  VERIFY\t%s (%s)\t%s\t%s\t%s\n",
				s.Product.HostName, s.Product.HostIP,
				vlan,
				s.Headline(),
				strings.Join(s.TopCVEs, ", "),
			)
		}
		_ = tw.Flush()
	}

	// 4. Network Posture & Clean Summary.
	fmt.Fprintln(w, "\n4. Posture & Clean Baseline:")
	for _, n := range report.PostureNotes {
		fmt.Fprintf(w, "  - [%s] %s\n    %s\n", strings.ToUpper(n.Severity.String()), n.Title, n.Detail)
	}
	for _, f := range firmwareFindings {
		fmt.Fprintf(w, "  - [LOW] %s: %s\n", f.Title, f.Evidence)
	}
	clean, total, unknown := report.CleanUniFiDevices, report.UniFiDeviceCount, report.UnknownFirmwareDevices
	switch {
	case total == 0:
		fmt.Fprintln(w, "  - UniFi Infrastructure: no devices reported")
	case clean == total:
		fmt.Fprintf(w, "  - [OK] UniFi Infrastructure: %d/%d device(s) up to date\n", clean, total)
	default:
		fmt.Fprintf(w, "  - UniFi Infrastructure: %d/%d device(s) up to date, %d with an update available, %d with unknown status\n", clean, total, total-clean-unknown, unknown)
	}
	probedCount, partial := 0, 0
	for _, hp := range profiles {
		if hp.AssessmentComplete {
			probedCount++
		} else if !hp.ScannedAt.IsZero() {
			partial++
		}
	}
	skippedCount := max(0, report.ClientCount-probedCount-partial)
	if partial > 0 || (skippedCount > 0 && probedCount == 0) {
		fmt.Fprintf(w, "  - [INCOMPLETE] LAN Clients: %d of %d active hosts passed; %d partially assessed, %d skipped or excluded\n", report.CleanClients, report.ClientCount, partial, skippedCount)
	} else if skippedCount > 0 {
		fmt.Fprintf(w, "  - [OK] LAN Clients:          %d/%d probed host(s) passed (%d skipped/excluded)\n", report.CleanClients, probedCount, skippedCount)
	} else {
		fmt.Fprintf(w, "  - [OK] LAN Clients:          %d/%d active host(s) passed with zero unauthenticated services exposed\n", report.CleanClients, report.ClientCount)
	}
	if !cveLoaded {
		fmt.Fprintln(w, "  - [TIP] Run `uniblue cve sync` once to include offline NVD+KEV correlation in `uniblue scan`.")
	}
}

// printInventory renders the UniFi snapshot tables cleanly for `uniblue inventory`.
func printInventory(w io.Writer, snap *unifi.Snapshot, classes []classify.Result) {
	count := "incomplete"
	if snap.Visibility.WANForwardInventoryComplete() {
		count = fmt.Sprint(len(snap.AllWANForwards()))
	}
	fmt.Fprintf(w, "UniFi Site: %s (%s) | Clients: %d | Devices: %d | Networks: %d | Zones: %d | Port Forwards: %s\n\n",
		snap.Site, snap.ControllerType, len(snap.Clients), len(snap.Devices), len(snap.Networks), len(snap.Zones), count)

	if len(snap.Networks) > 0 {
		clientsPerNet := make(map[string]int, len(snap.Networks))
		for _, cl := range snap.Clients {
			if cl.NetworkName != "" {
				clientsPerNet[strings.ToLower(cl.NetworkName)]++
			}
		}
		fmt.Fprintln(w, "Networks & Topology:")
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tVLAN\tZONE\tPURPOSE\tISOLATED\tSUBNET\tCLIENTS")
		for _, n := range snap.Networks {
			zone := n.ZoneName
			if zone == "" {
				zone = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%v\t%s\t%d\n",
				n.Name, n.VLAN, zone, n.Purpose, n.IsolationEnabled, n.Subnet, clientsPerNet[strings.ToLower(n.Name)])
		}
		_ = tw.Flush()
		fmt.Fprintln(w)
	}

	if len(snap.Devices) > 0 {
		fmt.Fprintln(w, "UniFi Infrastructure:")
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "DEVICE\tMODEL\tIP\tFIRMWARE\tUPLINK")
		for _, d := range snap.Devices {
			uplink := "-"
			if d.UplinkName != "" {
				uplink = d.UplinkName
				if d.UplinkPort > 0 {
					uplink = fmt.Sprintf("%s (port %d)", d.UplinkName, d.UplinkPort)
				}
			}
			ver := d.Version
			if d.Upgradable {
				ver += " (update)"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", d.Name, d.Model, d.IP, ver, uplink)
		}
		_ = tw.Flush()
		fmt.Fprintln(w)
	}

	devNameByMAC := make(map[string]string, len(snap.Devices))
	for _, d := range snap.Devices {
		if d.MAC != "" {
			devNameByMAC[strings.ToLower(d.MAC)] = d.Name
		}
	}

	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "CLIENT\tIP\tVLAN\tCATEGORY\tROLE\tVENDOR\tLINK")
	for i, cl := range snap.Clients {
		res := classes[i]
		vendor := res.Vendor
		if vendor == "" {
			vendor = "-"
		}
		link := "Wi-Fi"
		if cl.IsWired {
			link = "Wired"
			if cl.SwitchPort > 0 {
				sw := devNameByMAC[cl.SwitchMAC]
				if sw != "" {
					link = fmt.Sprintf("%s:%d", sw, cl.SwitchPort)
				} else {
					link = fmt.Sprintf("port %d", cl.SwitchPort)
				}
			}
		} else if cl.ESSID != "" {
			link = "Wi-Fi:" + cl.ESSID
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			cl.DisplayName(), cl.IP, cl.NetworkName, res.Category, res.Role, vendor, link)
	}
	_ = tw.Flush()

	if len(snap.AllWANForwards()) > 0 {
		fmt.Fprintln(w, "\nPort Forwards:")
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tENABLED\tPROTO\tWAN PORT\tTARGET\tSRC")
		for _, pf := range snap.AllWANForwards() {
			fmt.Fprintf(tw, "%s\t%v\t%s\t%s\t%s:%s\t%s\n",
				pf.Name, pf.Enabled, pf.Proto, pf.DstPort, pf.FwdIP, pf.FwdPort, pf.Src)
		}
		_ = tw.Flush()
	}
}

// writeJSON encodes v as pretty-printed JSON to w.
func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// runCVE dispatches `uniblue cve <sync|explore|search|show|history>` subcommands.
func runCVE(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: uniblue cve <sync|explore|search|show|history> [flags]")
	}
	switch args[0] {
	case "sync":
		return runCVESync(ctx, args[1:], stdout, stderr)
	case "explore":
		return runCVEExplore(ctx, args[1:], stdout, stderr)
	case "history":
		return runCVEHistory(args[1:], stdout, stderr)
	case "search":
		return runCVESearch(ctx, args[1:], stdout, stderr)
	case "show":
		return runCVEShow(ctx, args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown cve subcommand %q (want sync, explore, search, show, or history)", args[0])
	}
}

// flagPassed reports whether the named flag was explicitly supplied on the
// command line to fs.
func flagPassed(fs *flag.FlagSet, name string) bool {
	passed := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			passed = true
		}
	})
	return passed
}

// resolveCVECacheDir resolves the local CVE cache directory, honoring an
// explicit -cache flag first, then cve.cache_dir from config.yaml (parsed
// without requiring UniFi credentials or validating unrelated fields), and
// finally cve.DefaultCacheDir(). If configExplicit is true and cfgPath cannot
// be read or parsed, an error is returned instead of silently falling back.
func resolveCVECacheDir(flagDir, cfgPath string, configExplicit bool) (string, error) {
	if strings.TrimSpace(flagDir) != "" {
		return strings.TrimSpace(flagDir), nil
	}
	if trimmed := strings.TrimSpace(cfgPath); trimmed != "" {
		raw, err := os.ReadFile(trimmed)
		if err != nil {
			if configExplicit || !errors.Is(err, os.ErrNotExist) {
				return "", fmt.Errorf("read config %q: %w", trimmed, err)
			}
			return cve.DefaultCacheDir(), nil
		}
		var partial struct {
			CVE struct {
				CacheDir string `yaml:"cache_dir"`
			} `yaml:"cve"`
		}
		if err := yaml.Unmarshal(raw, &partial); err != nil {
			return "", fmt.Errorf("parse config %q: %w", trimmed, err)
		}
		if dir := strings.TrimSpace(partial.CVE.CacheDir); dir != "" {
			return dir, nil
		}
	}
	return cve.DefaultCacheDir(), nil
}

// runCVESync downloads CISA KEV and NVD JSON 2.0 yearly feeds into the local
// vendor-sharded cache and prints storage and timing metrics.
func runCVESync(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("cve sync", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "config.yaml", "optional UniBlue YAML config file (used for cve.cache_dir)")
	cacheDir := fs.String("cache", "", "local CVE cache directory (overrides config)")
	since := fs.Int("since", 2002, "earliest NVD year to download (2002 = full database)")
	force := fs.Bool("force", false, "re-download and re-index even if feeds are unchanged")
	if err := fs.Parse(args); err != nil {
		return err
	}

	resolvedDir, err := resolveCVECacheDir(*cacheDir, *cfgPath, flagPassed(fs, "config"))
	if err != nil {
		return err
	}
	cache := cve.NewCache(resolvedDir)
	stats, err := cache.Sync(ctx, cve.SyncOptions{
		SinceYear: *since,
		Force:     *force,
		Progress: func(msg string) {
			fmt.Fprintln(stderr, msg)
		},
	})
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "\nCVE Cache Ready (%s)\n", cache.Dir())
	fmt.Fprintf(stdout, "  Total CVEs parsed:    %d (%d with CPEs)\n", stats.TotalCVEs, stats.IndexedCPECVEs)
	fmt.Fprintf(stdout, "  Vendor shards:        %d\n", stats.VendorCount)
	fmt.Fprintf(stdout, "  CISA KEV catalog:     %d\n", stats.KEVCount)
	fmt.Fprintf(stdout, "  Raw NVD feeds size:   %.1f MB\n", float64(stats.RawFeedBytes)/(1024*1024))
	fmt.Fprintf(stdout, "  Compiled index size:  %.1f MB\n", float64(stats.IndexBytes)/(1024*1024))
	fmt.Fprintf(stdout, "  Elapsed:              %.1fs\n", float64(stats.ElapsedMS)/1000)
	return nil
}

// runCVEExplore fingerprints UniFi gear and active LAN hosts, maps them to
// canonical products, and matches them against the local CVE cache.
func runCVEExplore(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("cve explore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "config.yaml", "path to UniBlue YAML config file")
	cacheDir := fs.String("cache", "", "local CVE cache directory (overrides config)")
	minSevStr := fs.String("min-severity", "high", "minimum CVE severity (info, low, medium, high, critical)")
	limit := fs.Int("limit", 40, "max potential (version-unknown) CVEs to print")
	jsonOut := fs.Bool("json", false, "output matches as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *limit < 0 {
		return fmt.Errorf("cve explore: -limit must be >= 0 (got %d)", *limit)
	}

	cfg, err := config.Load(*cfgPath, flagPassed(fs, "config"))
	if err != nil {
		return err
	}
	minSev, err := checks.ParseSeverity(*minSevStr)
	if err != nil {
		return err
	}
	dir := *cacheDir
	if dir == "" {
		dir = cfg.CVE.CacheDir
	}
	cache := cve.NewCache(dir)
	stats, err := cache.Stats()
	if err != nil {
		return fmt.Errorf("cve cache not ready at %q: %w", cache.Dir(), err)
	}

	snap, netCfg, merged, err := fetchConfiguredSnapshot(ctx, cfg)
	if err != nil {
		return err
	}

	var profiles []probe.HostProfile
	if probeSettingsAvailable(snap, stderr) {
		fp := newSiteFingerprinter(cfg.Scan.Ports, cfg.Scan, netCfg.ExcludedSet(), snap, merged)
		profiles = fp.FingerprintAll(ctx, snap.Clients)
	} else {
		profiles = inventoryProfiles(snap.Clients)
	}

	identifier, err := cve.LoadFingerprinter(fingerprints.BuiltinFS)
	if err != nil {
		return err
	}
	products := identifier.Identify(snap, profiles)

	matches, err := cache.MatchProducts(products, cve.MatchOptions{
		MinSeverity: minSev,
	})
	if err := ctx.Err(); err != nil {
		return err
	}
	if err != nil {
		return err
	}

	if *jsonOut {
		return writeJSON(stdout, map[string]any{
			"cache_stats": stats,
			"products":    products,
			"matches":     matches,
		})
	}

	fmt.Fprintf(stdout, "UniBlue CVE Explorer | Cache: %d CVEs (%d KEV) | Detected Products: %d\n\n",
		stats.TotalCVEs, stats.KEVCount, len(products))

	// Show every fingerprinted software/hardware item so operators can audit
	// exactly what UniBlue detected on their LAN.
	fmt.Fprintln(stdout, "Detected Software & Hardware:")
	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST\tIP\tVLAN\tPRODUCT\tVERSION\tSOURCE")
	for _, p := range products {
		ver := p.Version
		if ver == "" {
			ver = "(unknown)"
		}
		vlan := p.VLAN
		if vlan == "" {
			vlan = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", p.HostName, p.HostIP, vlan, p.Label, ver, p.Source)
	}
	_ = tw.Flush()

	var exact, ambiguous, potential []cve.Match
	for _, m := range matches {
		switch m.Confidence {
		case cve.ConfidenceExact:
			exact = append(exact, m)
		case cve.ConfidenceVersionAmbiguous:
			ambiguous = append(ambiguous, m)
		default:
			potential = append(potential, m)
		}
	}

	fmt.Fprintf(stdout, "\nExact Version CVE Matches (%d):\n", len(exact))
	if len(exact) == 0 {
		fmt.Fprintln(stdout, "  None detected for observed exact versions.")
	} else {
		printCVEMatchTable(stdout, exact, len(exact))
	}

	if len(ambiguous) > 0 {
		fmt.Fprintf(stdout, "\nDistro / Appliance-Packaged Software (Verify Backported Patches, %d):\n", len(ambiguous))
		printCVEMatchTable(stdout, ambiguous, len(ambiguous))
	}
	fmt.Fprintf(stdout, "\nPotential Product Matches (%d total, showing up to %d):\n", len(potential), *limit)
	if len(potential) == 0 {
		fmt.Fprintln(stdout, "  None.")
	} else {
		printCVEMatchTable(stdout, potential, *limit)
	}
	return nil
}

// runCVEHistory prints historical CVE, CISA KEV, 1/3/5-year network High/Critical
// velocity, and NVD CPE coverage statistics for a single vendor:product pair
// using only the local offline CVE cache.
func runCVEHistory(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("cve history", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "config.yaml", "optional UniBlue config for cve.cache_dir")
	cacheDir := fs.String("cache", "", "local CVE cache directory (overrides config)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var vendor, product string
	switch fs.NArg() {
	case 1:
		v, p, ok := strings.Cut(strings.TrimSpace(fs.Arg(0)), ":")
		if !ok {
			return errors.New("usage: uniblue cve history [-cache <dir>] <vendor> <product> (or <vendor>:<product>)")
		}
		vendor, product = strings.TrimSpace(v), strings.TrimSpace(p)
	case 2:
		vendor, product = strings.TrimSpace(fs.Arg(0)), strings.TrimSpace(fs.Arg(1))
	default:
		return errors.New("usage: uniblue cve history [-cache <dir>] <vendor> <product> (or <vendor>:<product>)")
	}
	if vendor == "" || product == "" || strings.ContainsAny(vendor+product, "*") {
		return errors.New("history requires a specific vendor and product")
	}
	dir, err := resolveCVECacheDir(*cacheDir, *cfgPath, flagPassed(fs, "config"))
	if err != nil {
		return err
	}
	h, err := cve.NewCache(dir).ProductVelocity(cve.Product{
		Vendors: []string{vendor}, Products: []string{product}, HighConfidence: true,
	}, time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s:%s  %s\n", vendor, product, h.Class)
	fmt.Fprintf(stdout, "Historical CVEs: %d\nCISA KEV: %d", h.TotalCVEs, h.KEVCount)
	if h.LatestKEV != "" {
		fmt.Fprintf(stdout, " (latest addition %s)", h.LatestKEV)
	}
	fmt.Fprintf(stdout, ", %d linked to ransomware\n", h.RansomwareCount)
	for _, years := range []int{1, 3, 5} {
		count, covered := h.NetworkHigh[years]
		if covered {
			fmt.Fprintf(stdout, "%dy AV:N High/Critical: %d\n", years, count)
		} else {
			fmt.Fprintf(stdout, "%dy AV:N High/Critical: unavailable (incomplete coverage)\n", years)
		}
	}
	for _, year := range h.IncompleteYears {
		c := h.YearCoverage[year]
		if c.Total == 0 {
			fmt.Fprintf(stdout, "%s NVD CPE coverage unavailable\n", year)
		} else {
			fmt.Fprintf(stdout, "%s NVD CPE coverage %d/%d (%.1f%%, below 60%%)\n", year, c.WithCPE, c.Total, 100*float64(c.WithCPE)/float64(c.Total))
		}
	}
	return nil
}

// runCVESearch performs an offline search across the local CVE cache.
func runCVESearch(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("cve search", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "config.yaml", "optional UniBlue YAML config file (used for cve.cache_dir)")
	cacheDir := fs.String("cache", "", "local CVE cache directory (overrides config)")
	vendor := fs.String("vendor", "", "restrict search to one CPE vendor shard")
	kevOnly := fs.Bool("kev", false, "show only CISA KEV actively exploited CVEs")
	minSevStr := fs.String("min-severity", "low", "minimum severity (info, low, medium, high, critical)")
	limit := fs.Int("limit", 30, "maximum number of results")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *limit < 0 {
		return fmt.Errorf("cve search: -limit must be >= 0 (got %d)", *limit)
	}

	minSev, err := checks.ParseSeverity(*minSevStr)
	if err != nil {
		return err
	}
	query := strings.Join(fs.Args(), " ")
	if query == "" && *vendor == "" && !*kevOnly {
		return errors.New("cve search requires a query, -vendor, or -kev")
	}

	resolvedDir, err := resolveCVECacheDir(*cacheDir, *cfgPath, flagPassed(fs, "config"))
	if err != nil {
		return err
	}
	cache := cve.NewCache(resolvedDir)
	recs, err := cache.Search(ctx, query, cve.SearchOptions{
		Vendor:      *vendor,
		KEVOnly:     *kevOnly,
		MinSeverity: minSev,
		Limit:       *limit,
	})
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Found %d CVE(s) (limit %d):\n\n", len(recs), *limit)
	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "CVE\tSEV\tCVSS\tKEV\tPUBLISHED\tSUMMARY")
	for _, r := range recs {
		kev := ""
		if r.KEV {
			kev = "KEV"
		}
		summary := r.Description
		if len(summary) > 95 {
			summary = summary[:92] + "..."
		}
		fmt.Fprintf(tw, "%s\t%s\t%.1f\t%s\t%s\t%s\n",
			r.ID, strings.ToUpper(r.Severity.String()), r.CVSS, kev, r.Published, summary)
	}
	_ = tw.Flush()
	return nil
}

// runCVEShow prints full cached details and affected CPE version ranges for a
// single CVE identifier without hitting the network.
func runCVEShow(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("cve show", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "config.yaml", "optional UniBlue YAML config file (used for cve.cache_dir)")
	cacheDir := fs.String("cache", "", "local CVE cache directory (overrides config)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: uniblue cve show [-cache <dir>] <CVE-ID>")
	}

	resolvedDir, err := resolveCVECacheDir(*cacheDir, *cfgPath, flagPassed(fs, "config"))
	if err != nil {
		return err
	}
	cache := cve.NewCache(resolvedDir)
	rec, err := cache.LookupCVE(ctx, fs.Arg(0))
	if err != nil {
		return err
	}

	kevTag := "no"
	if rec.KEV {
		kevTag = "YES (CISA Known Exploited)"
	}
	fmt.Fprintf(stdout, "%s\n", rec.ID)
	fmt.Fprintf(stdout, "  Severity:   %s (CVSS %.1f)\n", strings.ToUpper(rec.Severity.String()), rec.CVSS)
	fmt.Fprintf(stdout, "  Published:  %s\n", rec.Published)
	fmt.Fprintf(stdout, "  CISA KEV:   %s\n", kevTag)
	fmt.Fprintf(stdout, "  Summary:    %s\n", rec.Description)

	if len(rec.Matches) > 0 {
		fmt.Fprintf(stdout, "\nAffected CPE Ranges (%d):\n", len(rec.Matches))
		for _, m := range rec.Matches {
			bounds := formatCPERange(m)
			if m.NeedsContext {
				bounds += " (requires platform verification)"
			}
			fmt.Fprintf(stdout, "  - %s:%s %s\n", m.Vendor, m.Product, bounds)
		}
	}
	return nil
}

// formatCPERange renders a CPE match's exact version or bounds compactly.
func formatCPERange(m cve.CPEMatch) string {
	if m.Version != "" {
		return "== " + m.Version
	}
	var parts []string
	if m.StartIncl != "" {
		parts = append(parts, ">= "+m.StartIncl)
	}
	if m.StartExcl != "" {
		parts = append(parts, "> "+m.StartExcl)
	}
	if m.EndIncl != "" {
		parts = append(parts, "<= "+m.EndIncl)
	}
	if m.EndExcl != "" {
		parts = append(parts, "< "+m.EndExcl)
	}
	if len(parts) == 0 {
		return "(all versions)"
	}
	return strings.Join(parts, ", ")
}

// printCVEMatchTable renders a compact, readable table of CVE matches.
func printCVEMatchTable(w io.Writer, matches []cve.Match, maxRows int) {
	if maxRows < 0 {
		maxRows = 0
	}
	if len(matches) > maxRows {
		matches = matches[:maxRows]
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "CVE\tSEV\tCVSS\tKEV\tHOST\tPRODUCT\tSUMMARY")
	for _, m := range matches {
		kev := ""
		if m.Record.KEV {
			kev = "KEV"
		}
		prod := m.Product.Label
		if m.Product.Version != "" {
			prod = fmt.Sprintf("%s %s", prod, m.Product.Version)
		}
		if m.ClientOnly {
			prod += " (client tools)"
		}
		summary := m.Record.Description
		if len(summary) > 78 {
			summary = summary[:75] + "..."
		}
		fmt.Fprintf(tw, "%s\t%s\t%.1f\t%s\t%s (%s)\t%s\t%s\n",
			m.Record.ID,
			strings.ToUpper(m.Record.Severity.String()),
			m.Record.CVSS,
			kev,
			m.Product.HostName,
			m.Product.HostIP,
			prod,
			summary,
		)
	}
	_ = tw.Flush()
}

// runOUI dispatches `uniblue oui <sync|lookup>` for managing the local official
// IEEE MAC OUI database (MA-L 24-bit, MA-M 28-bit, MA-S 36-bit, and IAB).
func runOUI(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: uniblue oui <sync|lookup> [flags]")
	}
	switch args[0] {
	case "sync":
		fs := flag.NewFlagSet("oui sync", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cacheDir := fs.String("cache", oui.DefaultCacheDir(), "local IEEE OUI cache directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		db := oui.New(*cacheDir)
		meta, err := db.Sync(ctx, func(msg string) {
			fmt.Fprintln(stderr, msg)
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "\nIEEE OUI Cache Ready (%s)\n", db.Dir())
		fmt.Fprintf(stdout, "  MA-L (24-bit):  %d\n", meta.MALCount)
		fmt.Fprintf(stdout, "  MA-M (28-bit):  %d\n", meta.MAMCount)
		fmt.Fprintf(stdout, "  MA-S/IAB (36b): %d\n", meta.MASCount)
		fmt.Fprintf(stdout, "  Total entries:  %d (%.1f KB compiled)\n", meta.TotalEntries, float64(meta.CompiledBytes)/1024)
		return nil

	case "lookup":
		fs := flag.NewFlagSet("oui lookup", flag.ContinueOnError)
		fs.SetOutput(stderr)
		cacheDir := fs.String("cache", oui.DefaultCacheDir(), "local IEEE OUI cache directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return errors.New("usage: uniblue oui lookup <mac> [mac...]")
		}
		db := oui.New(*cacheDir)
		if err := db.Load(); err != nil {
			return err
		}
		for _, mac := range fs.Args() {
			res := db.Lookup(mac)
			vendor := res.Vendor
			if vendor == "" {
				vendor = "(unknown)"
			}
			fmt.Fprintf(stdout, "%-20s %-8s %-10s %s (local=%v, virtual=%v)\n",
				mac, res.Registry, res.Prefix, vendor, res.IsLocallyAdministered, res.IsVirtual)
		}
		return nil

	default:
		return fmt.Errorf("unknown oui subcommand %q (want sync or lookup)", args[0])
	}
}

// runTopology builds a deterministic network topology & security presentation
// model from UniFi zones, VLANs, switch ports, LLDP uplinks, IEEE OUI data, and
// (unless -no-probe is set) gentle service fingerprinting, then outputs either
// a self-contained offline interactive HTML snapshot (-out), JSON, or a concise
// terminal placement summary.
func runTopology(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("topology", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "config.yaml", "path to UniBlue YAML config file")
	outPath := fs.String("out", "", "path to write self-contained interactive HTML report (use '-' for stdout)")
	jsonOut := fs.Bool("json", false, "output topology model as JSON")
	noProbe := fs.Bool("no-probe", false, "skip active LAN port probing (classify from UniFi + IEEE OUI only)")
	noCVE := fs.Bool("no-cve", false, "skip local CVE cache correlation in the HTML report")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath, flagPassed(fs, "config"))
	if err != nil {
		return err
	}
	snap, netCfg, merged, err := fetchConfiguredSnapshot(ctx, cfg)
	if err != nil {
		return err
	}

	var profiles []probe.HostProfile
	var rawFindings []checks.Finding
	var devChildren map[string][]probe.ChildDevice
	checkList, err := loadAllChecks(cfg.Scan.ChecksDir)
	if err != nil {
		return err
	}
	if !*noProbe && probeSettingsAvailable(snap, stderr) {
		scanPorts := mergePorts(cfg.Scan.Ports, checkList)
		fp := newSiteFingerprinter(scanPorts, cfg.Scan, netCfg.ExcludedSet(), snap, merged)
		fp.SetHostPortHints(checks.PlanHostPorts(snap.Clients, checkList, snap.PortHintsByIP()))
		profiles = fp.FingerprintAll(ctx, snap.Clients)
		if err := ctx.Err(); err != nil {
			return err
		}
		devChildren = enrichSiteAndProfiles(snap, profiles, netCfg)
		runner := checks.NewRunner(checkList, cfg.Scan.Concurrency)
		rawFindings = runner.RunAll(ctx, profiles)
		if err := ctx.Err(); err != nil {
			return err
		}
		rawFindings = append(rawFindings, checks.FindingsFromProfiles(profiles, rawFindings)...)
	} else {
		profiles = inventoryProfiles(snap.Clients)
		devChildren = enrichSiteAndProfiles(snap, profiles, netCfg)
		runner := checks.NewRunner(checks.ObservationChecks(checkList), cfg.Scan.Concurrency)
		rawFindings = runner.RunAll(ctx, profiles)
		if err := ctx.Err(); err != nil {
			return err
		}
		rawFindings = append(rawFindings, checks.FindingsFromProfiles(profiles, rawFindings)...)
	}

	ouiDB := oui.New("")
	_ = ouiDB.Load()
	classifier, err := classify.Load(classifydata.BuiltinFS, ouiDB)
	if err != nil {
		return err
	}
	classes, _ := classifier.ClassifyAll(snap, profiles)
	model := topology.Build(snap, classes, netCfg)
	if err := ctx.Err(); err != nil {
		return err
	}

	if *jsonOut {
		return writeJSON(stdout, model)
	}
	if *outPath != "" {
		// Assemble a full StateSnapshot (risk report, optional local CVE rollup,
		// enriched client views, device children, and blast-radius assessment) so
		// the static offline HTML export matches the live web dashboard.
		report := risk.Evaluate(snap, rawFindings, netCfg, profiles...)
		var exactCVEs, potentialCVEs []cve.ProductSummary
		var exportCVEs []cve.Match
		var exportSignals []blast.TargetSignal
		cveLoaded := false
		if !*noCVE {
			if matches, signals, err := localCVEMatchesAndSignals(cfg, snap, profiles); err == nil {
				cveLoaded = true
				exportCVEs, exportSignals = matches, signals
				for _, s := range cve.RollupMatches(matches) {
					if s.Confidence == cve.ConfidenceExact {
						exactCVEs = append(exactCVEs, s)
					} else {
						potentialCVEs = append(potentialCVEs, s)
					}
				}
			}
		}

		profileByMAC := make(map[string]probe.HostProfile, len(profiles))
		for _, hp := range profiles {
			k := strings.ToLower(hp.Client.MAC)
			if k == "" {
				k = hp.Client.PrimaryIP()
			}
			profileByMAC[k] = hp
		}
		excluded, honeypots := netCfg.ExcludedSet(), snap.ActiveHoneypotIPs()
		clientViews := make([]server.ClientView, 0, len(snap.Clients))
		for i, cl := range snap.Clients {
			k := strings.ToLower(cl.MAC)
			if k == "" {
				k = cl.PrimaryIP()
			}
			cv := server.ClientView{
				Client:      cl,
				Class:       classes[i],
				MaxSeverity: "clean",
			}
			if reason := probe.ClientExclusionReason(cl, excluded, honeypots); reason != "" {
				cv.Skipped, cv.SkipReason = true, reason
			} else if hp, ok := profileByMAC[k]; ok {
				cv.OpenPorts = hp.OpenPorts
				cv.AssessmentComplete = hp.AssessmentComplete
				if !hp.ScannedAt.IsZero() {
					ts := hp.ScannedAt
					cv.LastScannedAt = &ts
				}
			}
			clientViews = append(clientViews, cv)
		}
		now := time.Now().UTC()
		viewModel := server.BuildPresentationModel(snap, report, netCfg, model, clientViews, exactCVEs, potentialCVEs, profiles)
		server.AttachDeviceChildren(viewModel, devChildren)
		ctrlHost := ""
		if u, err := url.Parse(cfg.UniFi.URL); err == nil {
			ctrlHost = u.Hostname()
		}
		blastProfiles := server.AppendDeviceChildProfiles(snap, profiles, devChildren)
		blastRep, infraReps := server.EvaluateSiteBlast(snap, blastProfiles, rawFindings, report, netCfg, checkList, exportCVEs, exportSignals, ctrlHost)
		prev, _ := risk.LoadState(cfg.State.Path)
		riskEval := overrides.ApplyRisks(&blastRep, prev, overrides.EvaluateInput{
			Merged: merged, Snapshot: snap, Profiles: blastProfiles, Findings: rawFindings, Report: report, CVEMatches: exportCVEs,
		})
		server.AttachBlast(viewModel, blastRep, infraReps)
		server.AttachOverrides(viewModel, snap, cfg.Network, profiles, merged, riskEval, false)
		stateSnap := server.StateSnapshot{
			StartedAt:      now,
			UpdatedAt:      now,
			LastFullScanAt: now,
			EventMode:      "static-export",
			Site:           snap.Site,
			ControllerType: snap.ControllerType,
			ScannerIPs:     snap.ScannerIPs,
			CVELoaded:      cveLoaded,
			Report:         report,
			ExactCVEs:      exactCVEs,
			PotentialCVEs:  potentialCVEs,
			Topology:       model,
			Clients:        clientViews,
			View:           viewModel,
		}
		stateSnap.ProjectRisks(riskEval)
		var buf strings.Builder
		if err := server.RenderStaticHTML(&buf, stateSnap); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if *outPath == "-" {
			_, err := io.WriteString(stdout, buf.String())
			return err
		}
		if err := os.WriteFile(*outPath, []byte(buf.String()), 0o600); err != nil {
			return fmt.Errorf("write topology html %q: %w", *outPath, err)
		}
		fmt.Fprintf(stdout, "Wrote interactive offline topology report to %s (%d VLANs, %d clients, %d UniFi devices)\n",
			*outPath, len(model.VLANs), model.ClientCount, model.DeviceCount)
		return nil
	}

	// Print a compact terminal topology placement summary when -out is omitted.
	fmt.Fprintf(stdout, "UniFi Topology | Site: %s | VLANs: %d | Clients: %d | Devices: %d\n\n",
		model.Site, len(model.VLANs), model.ClientCount, model.DeviceCount)
	if len(merged.Risks)+len(merged.PhysicalLocations)+len(merged.ProbeOptOuts)+len(merged.AssetTiers) > 0 {
		fmt.Fprintf(stdout, "Overrides: %d risk, %d physical location, %d probe opt-out, %d asset tier\n", len(merged.Risks), len(merged.PhysicalLocations), len(merged.ProbeOptOuts), len(merged.AssetTiers))
	}
	for _, vg := range model.VLANs {
		fmt.Fprintf(stdout, "%s (VLAN %s · %s · zone=%s · %d client(s))\n",
			vg.Name, vg.VLAN, vg.Subnet, vg.ZoneName, len(vg.Clients))
		if len(vg.Clients) == 0 {
			fmt.Fprintln(stdout, "  (empty)")
			continue
		}
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		for _, cl := range vg.Clients {
			note := cl.PlacementReason
			if note == "" {
				note = cl.Class.Role
			}
			fmt.Fprintf(tw, "  %-8s\t%-10s\t%s\t%s\t%s\n",
				strings.ToUpper(string(cl.Placement)), cl.Class.Category, cl.Name, cl.IP, note)
		}
		_ = tw.Flush()
	}
	fmt.Fprintln(stdout, "\nTip: pass -out topology.html to export a self-contained interactive HTML report.")
	return nil
}

// runServe starts UniBlue's live event-driven monitoring server, reacting to
// UniFi client joins/leaves/moves and firewall changes in real time (via native
// WebSocket on cookie auth or fast 5s delta polling on API key auth) while
// serving a lightweight live web UI and JSON/SSE API.
func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "config.yaml", "path to UniBlue YAML config file")
	listen := fs.String("listen", "127.0.0.1:8080", "HTTP listen address for the built-in web UI")
	poll := fs.Duration("poll", 5*time.Second, "UniFi topology delta poll interval (when WebSocket is unavailable)")
	reconcile := fs.Duration("reconcile", 30*time.Minute, "periodic full LAN reconciliation interval")
	cveRefresh := fs.Duration("cve-refresh", 1*time.Hour, "background NVD+KEV CVE cache sync and refresh interval (0 to disable auto-sync)")
	noCVE := fs.Bool("no-cve", false, "skip local CVE cache correlation even if synced")
	demo := fs.Bool("demo", false, "serve built-in offline demo network (no UniFi controller needed)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *demo {
		return runDemo(ctx, []string{"-listen", *listen}, stdout, stderr)
	}

	cfg, err := config.Load(*cfgPath, flagPassed(fs, "config"))
	if err != nil {
		return err
	}
	if err := verifyStatePathWritable(cfg.State.Path); err != nil {
		return fmt.Errorf("state path %q is not writable (set state.path to a writable file): %w", cfg.State.Path, err)
	}
	checkList, err := loadAllChecks(cfg.Scan.ChecksDir)
	if err != nil {
		return err
	}
	scanPorts := mergePorts(cfg.Scan.Ports, checkList)

	logger := slog.New(slog.NewTextHandler(stdout, nil))
	if !cfg.State.ExplicitPath {
		if err := checkLegacyCWDState(logger, cfg.State.Path); err != nil {
			return err
		}
	}
	eng, err := server.NewEngine(cfg, checkList, scanPorts, server.Options{
		ListenAddr:         *listen,
		PollInterval:       *poll,
		ReconcileInterval:  *reconcile,
		SkipCVE:            *noCVE,
		CVERefreshInterval: *cveRefresh,
		Logger:             logger,
	})
	if err != nil {
		return err
	}
	if err := eng.Start(ctx); err != nil {
		return err
	}
	return eng.Serve(ctx)
}

// runDemo serves UniBlue's web dashboard seeded with a realistic, completely
// offline synthetic UniFi network (or exports it as static HTML with -out) so
// operators and contributors can preview the UI or capture demo screenshots
// without connecting to a real UniFi controller.
func runDemo(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:8080", "HTTP listen address for the built-in demo web UI")
	outPath := fs.String("out", "", "path to write a self-contained static demo HTML file (use '-' for stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	logOutput := stdout
	if *outPath == "-" {
		logOutput = stderr
	}
	logger := slog.New(slog.NewTextHandler(logOutput, nil))
	eng, err := server.NewDemoEngine(server.Options{
		ListenAddr: *listen,
		Logger:     logger,
	})
	if err != nil {
		return err
	}
	if *outPath != "" {
		if *outPath == "-" {
			return server.RenderStaticHTML(stdout, eng.Snapshot())
		}
		f, err := os.Create(*outPath)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := server.RenderStaticHTML(f, eng.Snapshot()); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Wrote static UniBlue demo HTML to %s\n", *outPath)
		return nil
	}
	return eng.Serve(ctx)
}

// runPorts connects to UniFi, maps every switch/gateway/In-Wall AP physical
// port (link state, VLAN tagging, PoE, MAC lock, connected peers, and
// external-world perimeter zoning), and prints a security-annotated port table.
func runPorts(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("ports", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "config.yaml", "path to UniBlue YAML config file")
	jsonOut := fs.Bool("json", false, "output physical port analysis as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath, flagPassed(fs, "config"))
	if err != nil {
		return err
	}
	snap, netCfg, merged, err := fetchConfiguredSnapshot(ctx, cfg)
	if err != nil {
		return err
	}

	// Applying risk decisions takes the passive checks and Blast evaluation, which send no
	// probes and write no state
	var report risk.Report
	if len(merged.Risks) == 0 {
		report = risk.Evaluate(snap, nil, netCfg)
	} else {
		list, err := loadAllChecks(cfg.Scan.ChecksDir)
		if err != nil {
			return err
		}
		profiles := inventoryProfiles(snap.Clients)
		children := enrichSiteAndProfiles(snap, profiles, netCfg)
		profiles = server.AppendDeviceChildProfiles(snap, profiles, children)
		u, err := url.Parse(cfg.UniFi.URL)
		if err != nil {
			return err
		}
		prev, _ := risk.LoadState(cfg.State.Path)
		_, raw, eval, err := assessBlast(ctx, cfg, blast.Input{Snapshot: snap, NetCfg: netCfg, Profiles: profiles, Checks: list, ControllerHost: u.Hostname()}, 0, prev, merged, true, stderr)
		if err != nil {
			return err
		}
		report = eval.ProjectReport(raw)
	}
	var portFindings []checks.Finding
	for _, f := range report.Findings {
		if strings.HasPrefix(f.CheckID, "UB-UNIFI-PORT-") {
			portFindings = append(portFindings, f)
		}
	}

	var covered []risk.SuppressedFinding
	for _, f := range report.SuppressedFindings {
		if strings.HasPrefix(f.CheckID, "UB-UNIFI-PORT-") {
			covered = append(covered, f)
		}
	}
	if *jsonOut {
		return writeJSON(stdout, map[string]any{
			"site":                snap.Site,
			"switches":            report.SwitchPorts,
			"suppressed_findings": covered,
			"findings":            portFindings,
			"posture_notes":       report.PostureNotes,
		})
	}
	printSwitchPorts(stdout, snap.Site, report.SwitchPorts, portFindings)
	if len(covered) != 0 {
		// The switch tables end with a blank line, but the alert list does not
		if len(portFindings) != 0 {
			fmt.Fprintln(stdout)
		}
		fmt.Fprintf(stdout, "Suppressed by risk overrides: %d physical port finding(s)\n", len(covered))
	}
	return nil
}

// inventoryDecisionLabel names the decisions covering an inventory row. The row keeps its
// observed status, so the label shows that the risk is assessed rather than fixed.
func inventoryDecisionLabel(rules []risk.Decision) string {
	if len(rules) == 0 {
		return ""
	}
	var labels []string
	for _, r := range rules {
		state := "accepted"
		if r.Disposition == string(overrides.DispositionFalsePositive) {
			state = "false positive"
		}
		labels = append(labels, state+": "+r.ID)
	}
	return " [" + strings.Join(labels, "; ") + "]"
}

// printSwitchPorts renders a concise physical port allocation & security table
// for every UniFi switch, gateway, and In-Wall AP.
func printSwitchPorts(w io.Writer, site string, switches []risk.SwitchDeviceView, findings []checks.Finding) {
	var total, active, inactiveOpen, disabled, external, atRisk int
	for _, sw := range switches {
		total += sw.TotalPorts
		active += sw.ActivePorts
		inactiveOpen += sw.InactiveEnabledPorts
		disabled += sw.DisabledPorts
		external += sw.ExternalPorts
		atRisk += sw.AtRiskPorts
	}
	fmt.Fprintf(w, "UniBlue Switch Port Map | Site: %s | Devices: %d | Ports: %d total (%d active, %d unused-open, %d disabled) | External: %d | At-Risk: %d\n\n",
		site, len(switches), total, active, inactiveOpen, disabled, external, atRisk)

	for _, sw := range switches {
		extTag := ""
		if sw.ExternalDevice {
			extTag = fmt.Sprintf(" [EXTERNAL EQUIPMENT (%s)]", sw.ZoneSource)
		}
		uplink := "Root Gateway"
		if sw.UplinkName != "" {
			uplink = sw.UplinkName
			if sw.UplinkPort > 0 {
				uplink = fmt.Sprintf("%s Port %d", sw.UplinkName, sw.UplinkPort)
			}
		}
		fmt.Fprintf(w, "%s (%s · %s)%s | Uplink: %s | %d active, %d unused-open, %d disabled\n",
			sw.Name, sw.Model, sw.IP, extTag, uplink, sw.ActivePorts, sw.InactiveEnabledPorts, sw.DisabledPorts)

		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "  PORT\tSTATE\tZONE\tNATIVE VLAN\tTAGGED\tDEVICE LOCK\tPOE\tPEER(S)\tSTATUS")
		for _, p := range sw.Ports {
			state := "INACTIVE"
			switch p.State {
			case "active":
				if p.Speed >= 1000 {
					state = fmt.Sprintf("UP %dG", p.Speed/1000)
				} else if p.Speed > 0 {
					state = fmt.Sprintf("UP %dM", p.Speed)
				} else {
					state = "UP"
				}
			case "disabled":
				state = "DISABLED"
			}
			vlan := p.NativeVLAN
			if vlan == "" {
				vlan = "-"
			}
			deviceLock := "off"
			switch {
			case p.TrustedPortMAC != "":
				deviceLock = "UNIFI"
				if p.TrustedPortStatus != "" && p.TrustedPortStatus != "trusted" {
					deviceLock = "UNIFI!"
				}
			case p.Dot1XSiteEnabled && p.PortSecurity && !p.MACRestriction && (p.Dot1XCtrl == "auto" || p.Dot1XCtrl == "mac_based"):
				deviceLock = "802.1X"
			case p.PortSecurityUnknown:
				deviceLock = "unknown"
			case p.PortSecurity:
				deviceLock = "MAC"
			}
			poe := "-"
			if p.PoEEnabled {
				if p.PoEPower != "" {
					poe = p.PoEPower + "W"
				} else {
					poe = "ON"
				}
			}
			peerStr := "-"
			if len(p.Peers) > 0 {
				parts := make([]string, 0, len(p.Peers))
				for _, peer := range p.Peers {
					if peer.IP != "" {
						parts = append(parts, fmt.Sprintf("%s (%s)", peer.Name, peer.IP))
					} else {
						parts = append(parts, peer.Name)
					}
				}
				peerStr = strings.Join(parts, ", ")
			} else if p.Label != "" {
				peerStr = p.Label
			}
			status := strings.ToUpper(p.Status)
			if len(p.Issues) > 0 {
				status = fmt.Sprintf("%s: %s", status, strings.Join(p.Issues, "; "))
			}
			fmt.Fprintf(tw, "  #%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				p.PortIdx, state, strings.ToUpper(p.Zone), vlan, p.TaggedPolicy, deviceLock, poe, peerStr, status+inventoryDecisionLabel(p.Overrides))
		}
		_ = tw.Flush()
		fmt.Fprintln(w)
	}

	if len(findings) > 0 {
		fmt.Fprintf(w, "Physical Port Security Alerts (%d):\n", len(findings))
		for _, f := range findings {
			fmt.Fprintf(w, "  - [%s] %s: %s\n", strings.ToUpper(f.EffectiveSeverity.String()), f.CheckID, f.Title)
			fmt.Fprintf(w, "    Proof:  %s\n", f.Evidence)
			fmt.Fprintf(w, "    Action: %s\n", f.Remediation.Summary)
		}
	}
}
