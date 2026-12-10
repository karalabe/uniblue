// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package checks

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/unifi"
)

const (
	// maxProbeBodyBytes caps HTTP response reads during active probe verification so
	// large pages never consume excessive memory.
	maxProbeBodyBytes = 64 * 1024

	// maxProbeHeaderBytes caps HTTP response headers, which Go otherwise accepts up to 10 MiB.
	maxProbeHeaderBytes = 64 * 1024

	// maxBannerReadBytes caps the initial bytes read from a raw TCP service banner.
	maxBannerReadBytes = 2048
)

// SwitchPortRef identifies a physical socket independently of any attached host.
type SwitchPortRef struct {
	// SwitchMAC is the normalized MAC address of the owning switch.
	SwitchMAC string `json:"switch_mac"`

	// PortIdx is the one-based physical port number on the switch.
	PortIdx int `json:"port_idx"`
}

// Finding records a confirmed security issue discovered on a specific LAN host.
type Finding struct {
	// CheckID is the identifier of the check that triggered (e.g., "UB-0003").
	CheckID string `json:"check_id"`

	// AffectedClientMACs lists concrete client endpoints of permitted peer paths.
	AffectedClientMACs []string `json:"affected_client_macs,omitempty"`

	// AffectedSwitchPorts lists the wired sockets an isolation or unused-port finding applies to.
	AffectedSwitchPorts []SwitchPortRef `json:"affected_switch_ports,omitempty"`

	// Title summarizes the detected exposure or vulnerability.
	Title string `json:"title"`

	// CVE carries an official CVE ID when applicable.
	CVE string `json:"cve,omitempty"`

	// Category groups findings by bug class (e.g., "unauth-control").
	Category string `json:"category"`

	// ClaimKind distinguishes asset identity, advertised service, observed
	// service, configured access, and confirmed permission evidence.
	ClaimKind ClaimKind `json:"claim_kind,omitempty"`

	// Property identifies the specific security property proven (e.g.,
	// "tls-protocol", "tls-cert", "smb-v1", "smb-signing", "auth-anon").
	Property string `json:"property,omitempty"`

	// Transport records the L4 transport ("tcp" or "udp") associated with Port.
	Transport string `json:"transport,omitempty"`

	// ObservedIPs identifies the target addresses supporting this finding.
	// A non-nil empty slice explicitly marks the target address as unresolved,
	// whereas nil means target addresses were omitted (for example in legacy
	// records or controller findings).
	ObservedIPs []string `json:"observed_ips,omitzero"`

	// EndpointTimes dates passive evidence that may predate the profile containing it.
	EndpointTimes map[string]time.Time `json:"-"`

	// BaseSeverity is the check's intrinsic severity before UniFi topology scoring.
	BaseSeverity Severity `json:"base_severity"`

	// EffectiveSeverity is the final severity after VLAN and WAN adjustments.
	EffectiveSeverity Severity `json:"effective_severity"`

	// RiskReasons lists human-readable explanations for any severity adjustments.
	RiskReasons []string `json:"risk_reasons,omitempty"`

	// Client identifies the affected host from the UniFi snapshot.
	Client unifi.Client `json:"client"`

	// Port is the TCP/UDP transport port or physical switch-port index where the
	// issue was observed (0 for pure posture findings).
	Port int `json:"port,omitempty"`

	// Observation carries probe fields for evaluation during this scan.
	Observation Observation `json:"-"`

	// Grants records permissions established directly by a protocol probe.
	Grants []GrantSpec `json:"-"`

	// Evidence summarizes what the probe observed without leaking redacted secrets.
	Evidence string `json:"evidence"`

	// ConfirmedAt dates the observation, including a match derived from a cached profile.
	// Findings derived from the current controller snapshot leave it zero.
	ConfirmedAt time.Time `json:"-"`

	// RecheckInconclusive marks evidence kept from an earlier scan because the
	// latest sweep or check reached no verdict for this endpoint.
	RecheckInconclusive bool `json:"recheck_inconclusive,omitempty"`

	// Remediation provides practical guidance and suggested UniFi actions.
	Remediation Remediation `json:"remediation"`
}

// EndpointIPs returns the addresses eligible for correlation with a WAN forward.
// When ObservedIPs is non-nil (including an explicitly empty slice for an
// unresolved endpoint), it is returned verbatim; legacy records with nil
// ObservedIPs fall back to the client's sole inventory IP when unambiguous.
func (f Finding) EndpointIPs() []string {
	if f.ObservedIPs != nil {
		return f.ObservedIPs
	}
	if ips := f.Client.AllIPs(); len(ips) == 1 {
		return ips
	}
	return nil
}

// Key returns a stable deduplication key identifying this finding across scans.
func (f Finding) Key() string {
	hostID := f.Client.MAC
	if hostID == "" {
		hostID = f.Client.IP
	}
	base := fmt.Sprintf("%s|%s|%d", f.CheckID, hostID, f.Port)
	if p := strings.TrimSpace(f.Property); p != "" {
		base += "|" + p
	}
	if t := strings.ToLower(strings.TrimSpace(f.Transport)); t != "" && t != "tcp" {
		base += "|" + t
	}
	return base
}

// EffectiveTransport returns the normalized transport protocol ("tcp" or "udp")
// for this finding. For legacy records without Transport set, well-known UDP
// probe ports (623, 161, 5351, 5683) infer "udp" and all others default to "tcp".
func (f Finding) EffectiveTransport() string {
	if t := strings.ToLower(strings.TrimSpace(f.Transport)); t != "" {
		return t
	}
	if f.Port == 623 || f.Port == 161 || f.Port == 5351 || f.Port == 5683 {
		return "udp"
	}
	return "tcp"
}

// IsInventoryOnly reports whether this finding establishes only asset identity
// or service visibility at informational severity without asserting a policy
// violation or unauthorized permission.
func (f Finding) IsInventoryOnly() bool {
	// Risk scoring downgrades private LAN-only recursive DNS resolvers (UB-0010)
	// to SeverityInfo + ClaimServiceObserved while keeping their original BaseSeverity.
	if f.BaseSeverity != SeverityInfo && !(f.CheckID == "UB-0010" && f.EffectiveSeverity == SeverityInfo && f.ClaimKind == ClaimServiceObserved) {
		return false
	}
	switch f.ClaimKind {
	case ClaimAssetIdentity, ClaimServiceAdvertised, ClaimServiceObserved:
		return true
	default:
		return false
	}
}

// ObservationChecks selects checks that run without contacting the host.
func ObservationChecks(list []*Check) []*Check {
	var passive []*Check
	for _, c := range list {
		if c.Probe.Type == "observe" {
			passive = append(passive, c)
		}
	}
	return passive
}

// Runner executes validated declarative Checks against HostProfiles using a
// bounded channel worker pool.
type Runner struct {
	// checks is the validated set of checks to evaluate.
	checks []*Check
	// needsProof identifies checks whose replacement must verify a permission.
	needsProof map[string]bool

	// previous indexes persisted finding ports by host for missed passive selectors.
	previous map[string]map[string]checkPort

	// concurrency limits how many hosts are checked simultaneously.
	concurrency int

	// httpClient enforces redirect suppression and local-LAN TLS handling for
	// every HTTP probe.
	httpClient *http.Client

	// onProgress receives optional per-host progress updates during RunAll.
	onProgress func(done, total int, host string)
}

// SetProgressFunc registers an optional callback invoked as each host finishes
// check evaluation inside RunAll.
func (r *Runner) SetProgressFunc(fn func(done, total int, host string)) {
	r.onProgress = fn
}

// SetPreviousFindings supplies only historical keys, never evidence for a fresh finding.
func (r *Runner) SetPreviousFindings(keys map[string]Severity) {
	r.previous = make(map[string]map[string]checkPort)
	for key := range keys {
		id, rest, _ := strings.Cut(key, "|")
		host, rest, ok := strings.Cut(rest, "|")
		port, _, _ := strings.Cut(rest, "|")
		if n, err := strconv.Atoi(port); ok && err == nil && n >= 0 && n <= 65535 {
			if r.previous[host] == nil {
				r.previous[host] = make(map[string]checkPort)
			}
			r.previous[host][key] = checkPort{id, n}
		}
	}
}

// NewRunner constructs a Runner for the provided checks and worker count.
func NewRunner(list []*Check, concurrency int) *Runner {
	if concurrency <= 0 {
		concurrency = 8
	}
	needsProof := make(map[string]bool)
	for _, chk := range list {
		if slices.ContainsFunc(chk.Grants, func(g GrantSpec) bool { return g.Basis == BasisProven }) {
			needsProof[chk.ID] = true
		}
	}
	return &Runner{
		checks:      list,
		needsProof:  needsProof,
		concurrency: concurrency,
		httpClient: &http.Client{
			Transport: &http.Transport{
				DisableKeepAlives:      true,
				MaxResponseHeaderBytes: maxProbeHeaderBytes,
				IdleConnTimeout:        5 * time.Second,
				TLSClientConfig: &tls.Config{
					InsecureSkipVerify: true, //nolint:gosec // local LAN appliances routinely use self-signed certificates
					// Allow TLS 1.0+ and legacy cipher suites so HTTP checks can still
					// inspect older embedded web UIs (iLO, iDRAC, printers, NAS).
					MinVersion:   tls.VersionTLS10,
					CipherSuites: allLegacyTLSCipherSuites(),
				},
			},
			// Never follow redirects: prevents a hostile or misconfigured device
			// from bouncing a probe off the LAN to an external internet host.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// RunAll returns sorted positive findings for a stateless scan.
func (r *Runner) RunAll(ctx context.Context, profiles []probe.HostProfile) []Finding {
	var all []Finding
	for _, result := range r.AssessAll(ctx, profiles) {
		all = append(all, result.Findings...)
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].EffectiveSeverity != all[j].EffectiveSeverity {
			return all[i].EffectiveSeverity > all[j].EffectiveSeverity
		}
		if all[i].Client.IP != all[j].Client.IP {
			return all[i].Client.IP < all[j].Client.IP
		}
		if all[i].CheckID != all[j].CheckID {
			return all[i].CheckID < all[j].CheckID
		}
		if all[i].Port != all[j].Port {
			return all[i].Port < all[j].Port
		}
		if a, b := all[i].Client.PrimaryIP(), all[j].Client.PrimaryIP(); a != b {
			return a < b
		}
		if all[i].Client.MAC != all[j].Client.MAC {
			return all[i].Client.MAC < all[j].Client.MAC
		}
		return all[i].Client.ID < all[j].Client.ID
	})
	return all
}

// AssessAll checks hosts concurrently and returns their assessments in input order.
// Callers that update a baseline must discard the results if ctx is canceled.
func (r *Runner) AssessAll(ctx context.Context, profiles []probe.HostProfile) []HostAssessment {
	defer r.httpClient.CloseIdleConnections()
	all := make([]HostAssessment, len(profiles))
	if len(profiles) == 0 || len(r.checks) == 0 {
		return all
	}

	workers := r.concurrency
	if len(profiles) < workers {
		workers = len(profiles)
	}

	jobs := make(chan int)
	results := make(chan int, workers)
	done := make(chan struct{}, workers)

	// Each worker handles one host at a time so probes against a single fragile
	// embedded device remain sequential and gentle.
	for range workers {
		go func() {
			defer func() { done <- struct{}{} }()
			for i := range jobs {
				all[i] = r.AssessHost(ctx, profiles[i])
				results <- i
			}
		}()
	}

	go func() {
		for range workers {
			<-done
		}
		close(results)
	}()

	go func() {
		defer close(jobs)
		for i := range profiles {
			select {
			case <-ctx.Done():
				return
			case jobs <- i:
			}
		}
	}()

	completed := 0
	for i := range results {
		completed++
		if r.onProgress != nil {
			r.onProgress(completed, len(profiles), profiles[i].Client.DisplayName())
		}
	}
	return all
}

// defaultUDPProbePorts maps UDP probe types that can run with port == 0 to
// their protocol default port so per-port opt-outs apply even when a check
// omits an explicit port.
var defaultUDPProbePorts = map[string]int{
	"coap":          5683,
	"dns-recursion": 53,
	"ipmi":          623,
	"lifx":          56700,
	"natpmp":        5351,
	"nbns":          137,
	"ntp":           123,
	"pcp":           5351,
	"snmp":          161,
	"stun":          3478,
}

// effectiveProbePort returns port when explicit, or the default UDP port for
// UDP probe types that fall back to a well-known destination when port == 0.
func effectiveProbePort(probeType string, port int) int {
	if port > 0 {
		return port
	}
	return defaultUDPProbePorts[strings.ToLower(strings.TrimSpace(probeType))]
}

// checkPort identifies one check on one port of the assessed host.
type checkPort struct {
	id   string
	port int
}

// probeVerdict separates conclusive results from an incomplete exchange, which
// cannot resolve an earlier finding.
type probeVerdict uint8

const (
	noMatch probeVerdict = iota
	match
	inconclusive
)

// checkOutcome records a verdict and the check and finding key it tests.
type checkOutcome struct {
	probeVerdict
	key   string
	check *Check
}

// checkVerdicts indexes per-port outcomes within a host assessment.
type checkVerdicts map[checkPort]checkOutcome

// findingKey identifies the property and transport of a check on this endpoint.
func (chk *Check) findingKey(cl unifi.Client, port int) string {
	return (Finding{Client: cl, CheckID: chk.ID, Port: port, Property: chk.Property, Transport: chk.DefaultTransport()}).Key()
}

// record never replaces a match, since one port can satisfy several selectors.
func (v checkVerdicts) record(chk *Check, cl unifi.Client, port int, verdict probeVerdict) {
	k := checkPort{chk.ID, port}
	if v[k].probeVerdict == match {
		return
	}
	v[k] = checkOutcome{verdict, chk.findingKey(cl, port), chk}
}

// missingSelector records eligible ports before an active check loses its passive trigger.
// An empty port list means the prior advertisement supplied the destination port.
type missingSelector struct {
	check *Check
	ports []int
}

// HostAssessment records current matches and the outcome of each assessed check and port.
type HostAssessment struct {
	// Attempted reports whether at least one check ran past its selectors and probe guards.
	Attempted bool
	// Findings contains only positive matches from this scan.
	Findings []Finding
	// InconclusiveKeys contains stable finding keys for checks without a current verdict.
	InconclusiveKeys []string
	// NegativeKeys identifies the checks this assessment resolves at the probe address.
	NegativeKeys []string
	// verdicts holds the outcome per assessed check and port, so WithPrevious can
	// distinguish a check that did not run from a negative one.
	verdicts checkVerdicts
	// missing records active checks skipped because their passive selector did not match.
	missing map[string]missingSelector
	// needsProof shares the runner's grant requirements for superseded checks.
	needsProof map[string]bool
}

// missingCheck returns the skipped active check if the previous endpoint is still eligible.
func (a HostAssessment) missingCheck(k checkPort, key string, hp probe.HostProfile) *Check {
	s, ok := a.missing[k.id]
	if !ok || len(s.ports) > 0 && !slices.Contains(s.ports, k.port) {
		return nil
	}
	if s.check.DefaultTransport() == "tcp" && hp.SweepComplete && !hp.HasPort(k.port) && !hp.UnverifiedTCPPorts[k.port] {
		return nil
	}
	if key != s.check.findingKey(hp.Client, k.port) {
		return nil
	}
	return s.check
}

// WithPrevious keeps each earlier finding whose check was inconclusive, or did not
// run because fingerprinting did not finish or the port is an open raw print,
// opted-out or connect-only port. A finding kept for an inconclusive check also
// drops fresh matches of the checks it supersedes. The caller supplies only
// findings for the same client, network and probe address. When evidence is absent,
// a stored key for an inconclusive check can suppress a generic match but never adds a finding.
func (a HostAssessment) WithPrevious(previous []Finding, stored map[string]bool, hp probe.HostProfile) []Finding {
	findings := slices.Clone(a.Findings)
	superseded := make(map[checkPort]bool)
	if len(stored) != 0 {
		for k, v := range a.verdicts {
			if v.probeVerdict != inconclusive || v.check == nil || len(v.check.Supersedes) == 0 || !stored[v.key] || slices.ContainsFunc(previous, func(f Finding) bool { return f.Key() == v.key }) {
				continue
			}
			// A stored HTTP match proves a read only if a required payload check accepts only 2xx
			proven := v.check.Claim == ClaimConfirmedPermission && v.check.Probe.Type == "http" && slices.ContainsFunc(v.check.Probe.httpSteps(), func(s HTTPStepSpec) bool {
				return s.verifiesRead() && len(s.Match.Status) != 0 && !slices.ContainsFunc(s.Match.Status, func(code int) bool { return code < 200 || code >= 300 })
			})
			a.suppress(superseded, v.check, k.port, proven)
		}
	}
	for _, f := range previous {
		k := checkPort{f.CheckID, f.Port}
		v, tested := a.verdicts[k]
		chk := v.check
		if tested {
			if v.probeVerdict != inconclusive {
				continue
			}
		} else if chk = a.missingCheck(k, f.Key(), hp); chk == nil && hp.SweepComplete {
			protected := hp.HasPort(f.Port) && (hp.IsRawPrintPort(f.Port) || hp.IsActiveProbeOptedOut(f.EffectiveTransport(), f.Port))
			if !protected && !slices.Contains(hp.ConnectOnlyPorts, f.Port) {
				continue
			}
		}
		if chk != nil {
			a.suppress(superseded, chk, f.Port, f.Observation.Level == ObsPrivilegeVerified)
		}
		f.Client = hp.Client
		f.RecheckInconclusive = true
		findings = append(findings, f)
	}
	return slices.DeleteFunc(findings, func(f Finding) bool { return superseded[checkPort{f.CheckID, f.Port}] })
}

// suppress applies the unconditional replacements validated by Merge. A replacement
// for a proven grant also needs a response that verifies a permission.
func (a HostAssessment) suppress(matches map[checkPort]bool, chk *Check, port int, proven bool) {
	for _, id := range chk.Supersedes {
		if proven || !a.needsProof[id] {
			matches[checkPort{id, port}] = true
		}
	}
}

// RunHost returns only current positive matches for a stateless scan.
func (r *Runner) RunHost(ctx context.Context, hp probe.HostProfile) []Finding {
	return r.AssessHost(ctx, hp).Findings
}

// AssessHost evaluates eligible checks sequentially and records their per-port outcomes.
func (r *Runner) AssessHost(ctx context.Context, hp probe.HostProfile) HostAssessment {
	defer r.httpClient.CloseIdleConnections()
	result := HostAssessment{verdicts: make(checkVerdicts), needsProof: r.needsProof}
	// Track (checkID|port) pairs superseded by more specific device checks on
	// the same host so operators aren't shown redundant generic warnings.
	superseded := make(map[checkPort]bool)
	possible := hp
	if len(hp.UnverifiedTCPPorts) > 0 {
		possible.OpenPorts = slices.Clone(hp.OpenPorts)
		for port := range hp.UnverifiedTCPPorts {
			possible.OpenPorts = append(possible.OpenPorts, port)
		}
	}

	for _, chk := range r.checks {
		if ctx.Err() != nil {
			break
		}
		ports, gate := matchPreconditions(chk, hp, result.verdicts)
		discovered := gate == match && chk.Probe.Type != "observe" && chk.Probe.Port == 0 && len(chk.Preconditions.PortsAny)+len(chk.Preconditions.PortsAll) == 0
		eligible, missed := ports, gate == inconclusive || discovered
		if len(hp.UnverifiedTCPPorts) > 0 && !isNonTCPProbe(chk.Probe.Type) && len(chk.Preconditions.PortsAny)+len(chk.Preconditions.PortsAll) > 0 {
			// Unverified ports may keep a stored result but cannot authorize a request
			var possibleGate probeVerdict
			possibleVerdicts := make(checkVerdicts)
			eligible, possibleGate = matchPreconditions(chk, possible, possibleVerdicts)
			missed = possibleGate != noMatch
			for k, outcome := range possibleVerdicts {
				if outcome.probeVerdict == inconclusive {
					eligible = append(eligible, k.port)
					missed = true
				}
			}
			// Another selector port can still satisfy the gate for the same pinned probe
			if pin := chk.Probe.Port; pin != 0 && slices.Contains(eligible, pin) {
				k := checkPort{chk.ID, pin}
				if result.verdicts[k].probeVerdict == noMatch {
					delete(result.verdicts, k)
				}
			}
		}
		if missed {
			if result.missing == nil {
				result.missing = make(map[string]missingSelector)
			}
			s := missingSelector{chk, eligible}
			if discovered {
				// The other ports this check used before may lack their advertisements
				s.ports = nil
			}
			result.missing[chk.ID] = s
		}
		if gate != match {
			continue
		}
		for _, port := range ports {
			if ctx.Err() != nil {
				break
			}
			obs := Observation{Level: probeCapabilities[chk.Probe.Type].MaxLevel}
			var evidence string
			var verdict probeVerdict
			if chk.Probe.Type == "observe" {
				var matched bool
				evidence, matched = probeObserve(chk, hp, port)
				if matched {
					verdict = match
				}
				if chk.Claim == ClaimAssetIdentity {
					obs.Level = ObsIdentity
				}
			} else {
				effPort := effectiveProbePort(chk.Probe.Type, port)
				// A port that the runner may not probe keeps its earlier evidence. ComfoConnect
				// also sends a UDP discovery request to its TCP service port.
				if hp.IsRawPrintPort(effPort) || hp.IsActiveProbeOptedOut(chk.DefaultTransport(), effPort) ||
					chk.Probe.Type == "comfoconnect" && hp.IsActiveProbeOptedOut("udp", effPort) {
					result.verdicts.record(chk, hp.Client, port, inconclusive)
					continue
				}
				targetIP := hp.EffectiveProbeIP()
				if targetIP == "" {
					continue
				}
				evidence, verdict = r.executeProbeProfile(ctx, chk, hp, targetIP, effPort, &obs)
			}
			result.Attempted = true
			result.verdicts.record(chk, hp.Client, port, verdict)
			if verdict == match {
				confirmed := time.Now().UTC()
				if chk.Probe.Type == "observe" && !hp.ScannedAt.IsZero() {
					confirmed = hp.ScannedAt
				}
				// Static coverage holds only when the response supports the replacement grants
				result.suppress(superseded, chk, port, obs.Level == ObsPrivilegeVerified)
				claim := chk.Claim
				if chk.Probe.Type == "coap" && claim == ClaimConfirmedPermission && obs.Level == ObsService {
					claim = ClaimServiceObserved
				}
				for _, ep := range findingEndpoints(chk, hp, port) {
					result.Findings = append(result.Findings, Finding{
						CheckID:           chk.ID,
						Title:             chk.Title,
						CVE:               chk.CVE,
						Category:          chk.Category,
						ClaimKind:         claim,
						Property:          chk.Property,
						Transport:         ep.transport,
						ObservedIPs:       ep.ips,
						EndpointTimes:     ep.times,
						BaseSeverity:      chk.Severity,
						EffectiveSeverity: chk.Severity,
						Client:            hp.Client,
						Port:              port,
						Evidence:          evidence,
						ConfirmedAt:       confirmed,
						Observation:       obs,
						Remediation:       chk.Remediation,
					})
				}
			}
		}
	}

	// A specific match also resolves the generic checks it supersedes on that port
	for key := range superseded {
		result.verdicts[key] = checkOutcome{probeVerdict: noMatch}
	}
	result.Findings = slices.DeleteFunc(result.Findings, func(f Finding) bool { return superseded[checkPort{f.CheckID, f.Port}] })
	host := hp.Client.MAC
	if host == "" {
		host = hp.Client.IP
	}
	for key, k := range r.previous[host] {
		if _, decided := result.verdicts[k]; !decided {
			if chk := result.missingCheck(k, key, hp); chk != nil {
				result.verdicts.record(chk, hp.Client, k.port, inconclusive)
			} else if hp.SweepComplete && !hp.HasPort(k.port) && !hp.UnverifiedTCPPorts[k.port] && slices.ContainsFunc(r.checks, func(chk *Check) bool {
				return chk.ID == k.id && chk.DefaultTransport() == "tcp" && chk.findingKey(hp.Client, k.port) == key
			}) {
				result.NegativeKeys = append(result.NegativeKeys, key)
			}
		}
	}
	for _, outcome := range result.verdicts {
		if outcome.probeVerdict == inconclusive {
			result.InconclusiveKeys = append(result.InconclusiveKeys, outcome.key)
		} else if outcome.probeVerdict == noMatch && outcome.key != "" {
			result.NegativeKeys = append(result.NegativeKeys, outcome.key)
		}
	}
	return result
}

// matchPreconditions selects eligible ports. An inconclusive result identifies an active
// check missing a passive selector and never authorizes a request.
func matchPreconditions(chk *Check, hp probe.HostProfile, verdicts checkVerdicts) ([]int, probeVerdict) {
	allowUDPPortMatch := isNonTCPProbe(chk.Probe.Type) && chk.Probe.Type != "observe"

	// Match open ports first since it is the cheapest filter and also selects
	// which concrete ports the verification probe should target.
	for _, p := range chk.Preconditions.PortsAll {
		if !hostHasObservedPort(hp, p, allowUDPPortMatch) {
			return nil, noMatch
		}
	}
	var matchedPorts []int
	for _, p := range chk.Preconditions.PortsAny {
		if hostHasObservedPort(hp, p, allowUDPPortMatch) {
			matchedPorts = append(matchedPorts, p)
		}
	}
	// For UDP probes that declare both ports_any and service_proto_any (such as
	// STUN/TURN), either an observed port or a matching passive-flow protocol
	// satisfies the trigger so UDP-only servers work without TCP open ports.
	portsOrServiceProto := allowUDPPortMatch && len(chk.Preconditions.PortsAny) > 0 && len(chk.Preconditions.ServiceProtoAny) > 0
	if !portsOrServiceProto && len(chk.Preconditions.PortsAny) > 0 && len(matchedPorts) == 0 {
		return nil, noMatch
	}
	if len(matchedPorts) == 0 && len(chk.Preconditions.PortsAll) > 0 {
		matchedPorts = append(matchedPorts, chk.Preconditions.PortsAll...)
	}

	if !matchesClientIdentity(chk, hp.Client) {
		return nil, noMatch
	}

	// Match passive mDNS / DNS-SD service preconditions.
	var missing bool
	var discoveredPorts []int
	if len(chk.Preconditions.MDNSTypeAny) > 0 {
		mdnsMatched := false
		for _, svc := range hp.MDNSServices {
			if !matchesMDNSService(chk, svc) {
				continue
			}
			mdnsMatched = true
			if svc.Port > 0 {
				discoveredPorts = append(discoveredPorts, svc.Port)
			}
		}
		if !mdnsMatched {
			missing = true
		}
	}

	// Match passive SSDP / UPnP device and service preconditions.
	matchUPnP := chk.compiled.upnpDevice != nil || chk.compiled.upnpService != nil
	if matchUPnP {
		upnpMatched := false
		for _, dev := range hp.UPnPDevices {
			if !matchesUPnPDevice(chk, dev) {
				continue
			}
			upnpMatched = true
			if dev.Port > 0 {
				discoveredPorts = append(discoveredPorts, dev.Port)
			}
		}
		if !upnpMatched {
			missing = true
		}
	}

	// Match passive WS-Discovery (ONVIF / WSD) preconditions.
	if chk.compiled.wsType != nil {
		wsMatched := false
		for _, rec := range hp.WSDiscovery {
			if !matchesWSRecord(chk, rec) {
				continue
			}
			wsMatched = true
			discoveredPorts = append(discoveredPorts, rec.Ports...)
		}
		if !wsMatched {
			missing = true
		}
	}

	// Match Nerva-detected or passive-flow application-layer protocol names.
	if len(chk.Preconditions.ServiceProtoAny) > 0 {
		svcMatched := false
		for _, svc := range hp.Services {
			for _, want := range chk.Preconditions.ServiceProtoAny {
				if strings.EqualFold(svc.Protocol, want) {
					svcMatched = true
					if svc.Port > 0 {
						discoveredPorts = append(discoveredPorts, svc.Port)
					}
					break
				}
			}
		}
		if !svcMatched && (!portsOrServiceProto || len(matchedPorts) == 0) {
			missing = true
		}
	}
	if missing && chk.Probe.Type == "observe" {
		return nil, noMatch
	}

	// A definitive response with a mismatched status, title, or Server header contradicts
	// an earlier match. A missing or temporary response leaves it inconclusive, as does a
	// body read error when the title is still needed.
	if chk.compiled.httpTitle != nil || chk.compiled.httpServer != nil || len(chk.Preconditions.HTTPStatusAny) > 0 {
		var webPorts []int
		pinnedVerdict := noMatch
		for _, p := range matchedPorts {
			v := matchHTTPBanner(chk, hp.HTTP[p])
			if v == match || v == inconclusive && missing && hp.HasPort(p) {
				webPorts = append(webPorts, p)
				continue
			}
			if hp.HasPort(p) {
				if chk.Probe.Port == 0 {
					verdicts.record(chk, hp.Client, p, v)
				} else if v == inconclusive {
					pinnedVerdict = inconclusive
				}
			}
		}
		if len(webPorts) == 0 {
			if pin := chk.Probe.Port; pin != 0 && (isNonTCPProbe(chk.Probe.Type) || hp.HasPort(pin)) {
				verdicts.record(chk, hp.Client, pin, pinnedVerdict)
			}
			return nil, noMatch
		}
		matchedPorts = webPorts
	}
	if missing {
		if chk.Probe.Port != 0 {
			return []int{chk.Probe.Port}, inconclusive
		}
		return matchedPorts, inconclusive
	}

	if len(matchedPorts) == 0 && len(discoveredPorts) > 0 {
		seen := make(map[int]struct{}, len(discoveredPorts))
		for _, p := range discoveredPorts {
			if _, dup := seen[p]; !dup {
				seen[p] = struct{}{}
				matchedPorts = append(matchedPorts, p)
			}
		}
	}

	// When a host already exposed a base VNC port (5900/5901), also probe any
	// higher display ports (5902..5919) discovered by Fingerprinter.walkVNCDisplays.
	if chk.Probe.Type == "vnc" && len(matchedPorts) > 0 {
		seen := make(map[int]struct{}, len(matchedPorts))
		for _, p := range matchedPorts {
			seen[p] = struct{}{}
		}
		for _, p := range hp.OpenPorts {
			if p >= 5900 && p <= 5919 {
				if _, dup := seen[p]; !dup {
					seen[p] = struct{}{}
					matchedPorts = append(matchedPorts, p)
				}
			}
		}
	}

	// Allow probe.port to pin a single specific port once preconditions pass.
	if chk.Probe.Port > 0 {
		return []int{chk.Probe.Port}, match
	}
	if len(matchedPorts) == 0 && (chk.Probe.Type == "observe" || isNonTCPProbe(chk.Probe.Type)) {
		matchedPorts = []int{0}
	}
	// SSDP can identify the device but cannot establish an active probe's listener
	if matchUPnP && chk.Probe.Type != "observe" {
		needsUDP := allowUDPPortMatch || chk.Probe.Type == "comfoconnect"
		var openUDP map[int]bool
		if needsUDP {
			target, err := netip.ParseAddr(hp.EffectiveProbeIP())
			if err != nil {
				return nil, inconclusive
			}
			ip := target.Unmap().String()
			openUDP = make(map[int]bool)
			for _, s := range hp.Services {
				if strings.EqualFold(s.Transport, "udp") && hp.ServiceIP(s) == ip &&
					(s.State == probe.ServiceStateObservedProtocol || s.State == probe.ServiceStateTLSUnknownApp) {
					openUDP[s.Port] = true
				}
			}
		}
		matchedPorts = slices.DeleteFunc(matchedPorts, func(port int) bool {
			return (!allowUDPPortMatch && !hp.HasPort(port)) || (needsUDP && !openUDP[effectiveProbePort(chk.Probe.Type, port)])
		})
		if len(matchedPorts) == 0 {
			return nil, inconclusive
		}
	}
	if len(matchedPorts) == 0 {
		return nil, noMatch
	}
	return matchedPorts, match
}

// matchHTTPBanner evaluates the observed response against the check's HTTP selectors.
func matchHTTPBanner(chk *Check, banner probe.HTTPBanner) probeVerdict {
	status := chk.Preconditions.HTTPStatusAny
	if banner.StatusCode <= 0 || temporaryHTTPStatus(banner.StatusCode, status) {
		return inconclusive
	}
	if len(status) > 0 && !intInSlice(banner.StatusCode, status) ||
		chk.compiled.httpServer != nil && !chk.compiled.httpServer.MatchString(banner.Server) {
		return noMatch
	}
	if chk.compiled.httpTitle != nil && !chk.compiled.httpTitle.MatchString(banner.Title) {
		if banner.BodyIncomplete && banner.Title == "" {
			return inconclusive
		}
		return noMatch
	}
	return match
}

// matchesMDNSService reports whether a single passive mDNS service record
// satisfies chk's mDNS type and positive/negative TXT regex preconditions.
// Untrusted third-party reflected advertisements are ignored so a forged mDNS
// packet from another LAN host cannot attach mDNS-gated findings to a victim.
func matchesMDNSService(chk *Check, svc probe.MDNSService) bool {
	if svc.Withdrawn || (svc.Reflected && !svc.TrustedReflector) {
		return false
	}
	typeOK := false
	for _, want := range chk.Preconditions.MDNSTypeAny {
		if strings.EqualFold(svc.Type, want) {
			typeOK = true
			break
		}
	}
	if !typeOK {
		return false
	}
	if chk.compiled.mdnsTXT != nil {
		txtOK := false
		for _, kv := range svc.TXT {
			if chk.compiled.mdnsTXT.MatchString(kv) {
				txtOK = true
				break
			}
		}
		if !txtOK {
			return false
		}
	}
	if chk.compiled.mdnsTXTNot != nil {
		for _, kv := range svc.TXT {
			if chk.compiled.mdnsTXTNot.MatchString(kv) {
				return false
			}
		}
	}
	return true
}

// matchesUPnPDevice reports whether a single UPnP/SSDP device record satisfies
// chk's UPnP device and service regex preconditions.
func matchesUPnPDevice(chk *Check, dev probe.UPnPDevice) bool {
	if chk.compiled.upnpDevice != nil {
		combined := strings.Join([]string{dev.ST, dev.DeviceType, dev.Manufacturer, dev.ModelName, dev.ModelNumber, dev.Server}, " ")
		if !chk.compiled.upnpDevice.MatchString(combined) {
			return false
		}
	}
	if chk.compiled.upnpService != nil {
		svcOK := false
		for _, st := range dev.ServiceTypes {
			if chk.compiled.upnpService.MatchString(st) {
				svcOK = true
				break
			}
		}
		if !svcOK && !chk.compiled.upnpService.MatchString(dev.ST) {
			return false
		}
	}
	return true
}

// matchesWSRecord reports whether a single WS-Discovery record satisfies chk's
// WS-Discovery type/scope regex precondition.
func matchesWSRecord(chk *Check, rec probe.WSDiscoveryRecord) bool {
	if chk.compiled.wsType == nil {
		return true
	}
	combined := strings.Join(append(append([]string(nil), rec.Types...), rec.Scopes...), " ")
	return chk.compiled.wsType.MatchString(combined)
}

// executeProbe runs the verification probe for a single check against ip:port.
func (r *Runner) executeProbe(ctx context.Context, chk *Check, ip string, port int) (string, bool) {
	ev, verdict := r.executeProbeProfile(ctx, chk, probe.HostProfile{}, ip, port, &Observation{})
	return ev, verdict == match
}

// executeProbeProfile runs the verification probe for a single check against
// ip:port with access to already-fingerprinted host metadata (such as TLS state).
func (r *Runner) executeProbeProfile(ctx context.Context, chk *Check, hp probe.HostProfile, ip string, port int, obs *Observation) (string, probeVerdict) {
	probeCtx, cancel := context.WithTimeout(ctx, chk.Probe.Timeout)
	defer cancel()
	if chk.Probe.Type == "http" {
		return r.probeHTTP(probeCtx, hp, ip, port, chk, obs)
	}
	ev, matched := r.probeProtocol(probeCtx, chk, ip, port, obs)
	if matched {
		return ev, match
	}
	// A TCP probe that runs out its window is inconclusive, but UDP silence is a negative
	deadline, _ := probeCtx.Deadline()
	if obs.incomplete || ctx.Err() != nil || chk.DefaultTransport() != "udp" && !time.Now().Before(deadline) {
		return "", inconclusive
	}
	return "", noMatch
}

// probeProtocol runs a protocol-specific check within its response window.
func (r *Runner) probeProtocol(probeCtx context.Context, chk *Check, ip string, port int, obs *Observation) (string, bool) {
	switch chk.Probe.Type {
	case "tcp":
		return probeTCP(probeCtx, ip, port, chk, obs)
	case "telnet":
		return probeTelnet(probeCtx, ip, port, obs)
	case "mqtt":
		return probeMQTT(probeCtx, ip, port, obs)
	case "modbus":
		return probeModbus(probeCtx, ip, port, obs)
	case "rtsp":
		return probeRTSP(probeCtx, ip, port, obs)
	case "vnc":
		return probeVNC(probeCtx, ip, port, obs)
	case "avr":
		return probeDenonMarantzAVR(probeCtx, ip, port, obs)
	case "comfoconnect":
		return probeComfoConnect(probeCtx, ip, port, obs)
	case "eth-rpc":
		return r.probeEthereumRPC(probeCtx, ip, port, obs)
	case "adb":
		return probeADB(probeCtx, ip, port, obs)
	case "rdp-nla":
		return probeRDPNoNLA(probeCtx, ip, port, obs)
	case "ftp-anon":
		return probeFTPAnonymous(probeCtx, ip, port, obs)
	case "esfile":
		return r.probeESFileExplorer(probeCtx, ip, port, obs)
	case "redis":
		return probeRedisUnauth(probeCtx, ip, port, obs)
	case "snmp":
		return probeSNMPReadOnly(probeCtx, ip, port, chk.Probe.Community, obs)
	case "tls-legacy":
		return probeTLSLegacy(probeCtx, ip, port, obs)
	case "memcached":
		return probeMemcached(probeCtx, ip, port, obs)
	case "rsync":
		return probeRsync(probeCtx, ip, port, obs)
	case "mpd":
		return probeMPD(probeCtx, ip, port, obs)
	case "kasa":
		return probeKasa(probeCtx, ip, port, obs)
	case "coap":
		return probeCoAP(probeCtx, ip, port, obs)
	case "natpmp":
		return probeNATPMP(probeCtx, ip, port, obs)
	case "ipp":
		return r.probeIPP(probeCtx, ip, port, obs)
	case "ipmi":
		return probeIPMI(probeCtx, ip, port, obs)
	case "bitcoin-p2p":
		return probeBitcoinP2P(probeCtx, ip, port, obs)
	case "bitcoin-rpc":
		return r.probeBitcoinRPC(probeCtx, ip, port, obs)
	case "eth-engine":
		return r.probeEthEngineAPI(probeCtx, ip, port, obs)
	case "nut":
		return probeNUT(probeCtx, ip, port, obs)
	case "lifx":
		return probeLIFX(probeCtx, ip, port, obs)
	case "pjlink":
		return probePJLink(probeCtx, ip, port, obs)
	case "nbns":
		return probeNBNS(probeCtx, ip, port, obs)
	case "pcp":
		return probePCP(probeCtx, ip, port, obs)
	case "dns-recursion":
		return probeDNSRecursion(probeCtx, ip, port, obs)
	case "ntp":
		return probeNTP(probeCtx, ip, port, obs)
	case "stun":
		return probeSTUN(probeCtx, ip, port, obs)
	default:
		return "", false
	}
}

type findingEndpoint struct {
	transport string
	ips       []string
	times     map[string]time.Time
}

// observationIPs intersects explicit target addresses and family with the
// client inventory. Family alone identifies a target only if exactly one
// client address qualifies.
func observationIPs(cl unifi.Client, family string, targets []string) []string {
	family = strings.ToLower(strings.TrimSpace(family))
	ips := []string{}
	for _, raw := range cl.AllIPs() {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if (family == "ipv4" && !addr.Is4()) || (family == "ipv6" && !addr.Is6()) {
			continue
		}
		if len(targets) > 0 && !slices.ContainsFunc(targets, func(target string) bool {
			a, err := netip.ParseAddr(target)
			return err == nil && a.Unmap() == addr
		}) {
			continue
		}
		if !slices.Contains(ips, addr.String()) {
			ips = append(ips, addr.String())
		}
	}
	if len(targets) == 0 && len(ips) != 1 {
		return []string{}
	}
	return ips
}

// findingEndpoints resolves the (transport, ObservedIPs) tuples that a matched
// check emits on hp: active probes yield a single endpoint using EffectiveProbeIP,
// while passive "observe" checks group matching mDNS, service, UPnP, and
// WS-Discovery observations by transport (preserving non-nil empty IP slices
// when an address cannot be resolved unambiguously).
func findingEndpoints(chk *Check, hp probe.HostProfile, port int) []findingEndpoint {
	if chk.Probe.Type != "observe" {
		ips := []string{}
		if addr, err := netip.ParseAddr(hp.EffectiveProbeIP()); err == nil {
			ips = append(ips, addr.Unmap().String())
		}
		return []findingEndpoint{{transport: chk.DefaultTransport(), ips: ips}}
	}
	byTransport := make(map[string]findingEndpoint)
	add := func(transport, family string, targets []string, observed *time.Time) {
		if transport == "" {
			transport = chk.DefaultTransport()
		}
		transport = strings.ToLower(transport)
		// Keep an explicitly empty observation when the address is unresolved.
		ep := byTransport[transport]
		ep.transport = transport
		if ep.ips == nil {
			ep.ips = []string{}
		}
		for _, ip := range observationIPs(hp.Client, family, targets) {
			if !slices.Contains(ep.ips, ip) {
				ep.ips = append(ep.ips, ip)
			}
			at := hp.ScannedAt
			if observed != nil {
				at = *observed
			}
			if at.After(ep.times[ip]) {
				if ep.times == nil {
					ep.times = make(map[string]time.Time)
				}
				ep.times[ip] = at
			}
		}
		byTransport[transport] = ep
	}
	for _, md := range hp.MDNSServices {
		if md.Port == port && matchesMDNSService(chk, md) {
			targets := md.TargetIPs
			if !md.Reflected && md.ResponderIP != "" && len(targets) == 0 {
				targets = []string{md.ResponderIP}
			}
			add(md.Transport, md.AddressFamily, targets, md.ObservedAt)
		}
	}
	for _, svc := range hp.Services {
		if svc.Port == port && slices.ContainsFunc(chk.Preconditions.ServiceProtoAny, func(want string) bool {
			return strings.EqualFold(want, svc.Protocol)
		}) {
			add(svc.Transport, svc.AddressFamily, []string{hp.ServiceIP(svc)}, svc.ObservedAt)
		}
	}
	if chk.compiled.upnpDevice != nil || chk.compiled.upnpService != nil {
		for _, dev := range hp.UPnPDevices {
			if dev.Port == port && matchesUPnPDevice(chk, dev) {
				add("tcp", dev.AddressFamily, nil, dev.ObservedAt)
			}
		}
	}
	if chk.compiled.wsType != nil {
		for _, rec := range hp.WSDiscovery {
			if slices.Contains(rec.Ports, port) && matchesWSRecord(chk, rec) {
				add("tcp", rec.AddressFamily, nil, rec.ObservedAt)
			}
		}
	}
	if len(byTransport) == 0 {
		ips := []string{}
		if hp.HasPort(port) && (len(chk.Preconditions.PortsAny) > 0 || len(chk.Preconditions.PortsAll) > 0) {
			ips = observationIPs(hp.Client, "", []string{hp.EffectiveProbeIP()})
		}
		return []findingEndpoint{{transport: chk.DefaultTransport(), ips: ips}}
	}
	var endpoints []findingEndpoint
	for _, ep := range byTransport {
		endpoints = append(endpoints, ep)
	}
	sort.Slice(endpoints, func(i, j int) bool { return endpoints[i].transport < endpoints[j].transport })
	return endpoints
}

// probeTCP confirms that ip:port accepts a TCP connection and optionally
// verifies a read-only server banner against probe.match.banner_regex.
func probeTCP(ctx context.Context, ip string, port int, chk *Check, obs *Observation) (string, bool) {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", false
	}
	defer conn.Close()

	if chk.Probe.Match.bannerPattern == nil {
		return fmt.Sprintf("TCP port %d accepted connection", port), true
	}

	// Read up to maxBannerReadBytes within a short deadline for banner matching.
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(deadline)
	}
	buf := make([]byte, maxBannerReadBytes)
	n, _ := conn.Read(buf)
	if n == 0 || !chk.Probe.Match.bannerPattern.Match(buf[:n]) {
		return "", false
	}
	obs.Fields = map[string]string{"banner_matched": "true"}
	return fmt.Sprintf("TCP port %d banner matched check signature", port), true
}

// probeHTTP executes strictly read-only, target-IP-only HTTP request(s) against
// ip:port. Multi-step probes require every step to match sequentially under the
// check's shared context deadline.
func (r *Runner) probeHTTP(ctx context.Context, hp probe.HostProfile, ip string, port int, chk *Check, obs *Observation) (string, probeVerdict) {
	endpoint := inferHTTPScheme(hp, port, chk) + "://" + net.JoinHostPort(ip, strconv.Itoa(port))
	obs.Level = ObsService
	var evidence []string
	steps := chk.Probe.httpSteps()
	if len(steps) == 0 {
		return "", noMatch
	}
	for i := range steps {
		ev, verdict := r.probeHTTPStep(ctx, endpoint, &steps[i], chk, obs)
		if verdict != match {
			return "", verdict
		}
		evidence = append(evidence, ev)
	}
	return strings.Join(evidence, ". "), match
}

// probeHTTPStep evaluates one HTTP step across its configured path candidates,
// aborting immediately on transport errors or unexpected 401/403 challenges.
func (r *Runner) probeHTTPStep(ctx context.Context, endpoint string, step *HTTPStepSpec, chk *Check, obs *Observation) (string, probeVerdict) {
	isMultiStep := chk.Probe.Steps != nil
	m := &step.Match
	// Negative assertions, and regex or JSON matches in multi-step probes, need the whole
	// body so a truncated response cannot spoof them. Single-request probes otherwise
	// accept a bounded prefix, so embedded devices with sloppy HTTP framing still match.
	needsFullBody := m.bodyNotPattern != nil || len(m.BodyNotContains) > 0 || slices.ContainsFunc(m.JSONMatch, func(p JSONPredicate) bool {
		return p.NotEquals != "" || p.Exists != nil && !*p.Exists
	}) || isMultiStep && (m.bodyPattern != nil || len(m.JSONMatch) > 0)
	readLimit := int64(maxProbeBodyBytes)
	if needsFullBody {
		// Distinguish an exact fit from a response cut off at the size limit
		readLimit++
	}
	miss := noMatch
	for _, path := range step.httpPaths() {
		if ctx.Err() != nil {
			return "", inconclusive
		}
		req, err := http.NewRequestWithContext(ctx, step.Method, endpoint+path, nil)
		if err != nil {
			return "", inconclusive
		}
		req.Header.Set("User-Agent", "UniBlue-Checker/0.1")
		for hk, hv := range step.RequestHeaders {
			req.Header.Set(hk, hv)
		}

		resp, err := r.httpClient.Do(req)
		if err != nil {
			return "", inconclusive
		}

		// Stop trying alternate paths if the service explicitly challenged authentication.
		challenge := resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden
		if challenge && !intInSlice(resp.StatusCode, m.Status) {
			_ = resp.Body.Close()
			return "", miss
		}
		if temporaryHTTPStatus(resp.StatusCode, m.Status) {
			_ = resp.Body.Close()
			miss = inconclusive
			continue
		}
		if !m.matchesHTTPHeaders(resp) {
			_ = resp.Body.Close()
			continue
		}
		bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, readLimit))
		_ = resp.Body.Close()
		incompleteBody := err != nil || ctx.Err() != nil || len(bodyBytes) > maxProbeBodyBytes ||
			step.Method == http.MethodHead || resp.StatusCode == http.StatusPartialContent
		if incompleteBody && m.forbidsBodyPrefix(bodyBytes) {
			continue
		}
		if isMultiStep && err != nil {
			return "", inconclusive
		}
		if needsFullBody && incompleteBody {
			miss = inconclusive
			continue
		}
		// Stage extracted JSONPath fields in a temporary map so a non-matching
		// fallback path candidate never leaks partial fields into obs.Fields.
		fields := make(map[string]string)
		matched := m.matchesHTTPBody(bodyBytes, fields)
		if (isMultiStep || needsFullBody) && ctx.Err() != nil {
			return "", inconclusive
		}
		if !matched {
			if incompleteBody || (!needsFullBody && len(bodyBytes) == maxProbeBodyBytes && resp.ContentLength != maxProbeBodyBytes) {
				miss = inconclusive
			}
			continue
		}
		if obs.Fields == nil {
			obs.Fields = make(map[string]string)
		}
		obs.Fields["status"] = strconv.Itoa(resp.StatusCode)
		// When successive steps inspect the same path, its last observation wins,
		// including a successful check that the path has disappeared.
		for _, pred := range m.JSONMatch {
			if value, found := fields[pred.Path]; found {
				obs.Fields[pred.Path] = value
			} else {
				delete(obs.Fields, pred.Path)
			}
		}
		if chk.Claim == ClaimConfirmedPermission && resp.StatusCode >= 200 && resp.StatusCode < 300 && step.verifiesRead() {
			obs.Level = ObsPrivilegeVerified
		}
		evidence := fmt.Sprintf("%s returned HTTP %d", step.Method, resp.StatusCode)
		if m.EvidenceSummary != "" {
			evidence = fmt.Sprintf("%s (%s)", m.EvidenceSummary, evidence)
		}
		return evidence, match
	}
	return "", miss
}

// inferHTTPScheme resolves whether an HTTP probe should speak "http" or "https"
// by honoring explicit probe.scheme first, then fingerprinted HTTP banner or
// Nerva service TLS state, and finally well-known TLS management/web ports.
func inferHTTPScheme(hp probe.HostProfile, port int, chk *Check) string {
	if chk != nil && chk.Probe.Scheme != "" {
		return chk.Probe.Scheme
	}
	if banner, ok := hp.HTTP[port]; ok {
		if s := strings.ToLower(strings.TrimSpace(banner.Scheme)); s == "http" || s == "https" {
			return s
		}
	}
	for _, svc := range hp.Services {
		if svc.Port == port && (svc.TLS || strings.EqualFold(svc.Protocol, "https")) {
			return "https"
		}
	}
	switch port {
	case 443, 636, 993, 995, 5986, 8006, 8007, 8443, 9443, 10443, 16993, 16995:
		return "https"
	default:
		return "http"
	}
}

// temporaryHTTPStatus reports a rate limit or gateway failure that the check does
// not accept as a match.
func temporaryHTTPStatus(code int, accepted []int) bool {
	return (code == http.StatusTooManyRequests || code >= 502 && code <= 504) && !slices.Contains(accepted, code)
}

// protocolBody returns a bounded HTTP 200 body. A transport error, a temporary
// status or a body cut off at limit marks the observation incomplete.
func (r *Runner) protocolBody(req *http.Request, limit int64, obs *Observation) []byte {
	resp, err := r.httpClient.Do(req)
	if err != nil {
		obs.incomplete = true
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		obs.incomplete = temporaryHTTPStatus(resp.StatusCode, nil)
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	obs.incomplete = err != nil || int64(len(body)) == limit && resp.ContentLength != limit
	return body
}

// matchesHTTPHeaders evaluates predicates that do not depend on the response body.
func (m *MatchSpec) matchesHTTPHeaders(resp *http.Response) bool {
	if len(m.Status) > 0 && !intInSlice(resp.StatusCode, m.Status) {
		return false
	}
	for _, h := range m.HeadersAbsent {
		if len(resp.Header.Values(h)) != 0 {
			return false
		}
	}
	for _, h := range m.HeadersPresent {
		if resp.Header.Get(h) == "" {
			return false
		}
	}
	for h, substr := range m.HeaderContains {
		if !strings.Contains(strings.ToLower(resp.Header.Get(h)), strings.ToLower(substr)) {
			return false
		}
	}
	return true
}

// forbidsBodyPrefix reports whether an observed literal rules out this path even
// if the response continues. Regular expressions can depend on the end of the body.
func (m *MatchSpec) forbidsBodyPrefix(body []byte) bool {
	return slices.ContainsFunc(m.BodyNotContains, func(s string) bool { return bytes.Contains(body, []byte(s)) })
}

// matchesHTTPBody evaluates the payload predicates without retaining body content.
func (m *MatchSpec) matchesHTTPBody(bodyBytes []byte, fields map[string]string) bool {
	body := string(bodyBytes)
	for _, needle := range m.BodyContainsAll {
		if !strings.Contains(body, needle) {
			return false
		}
	}
	if len(m.BodyContainsAny) > 0 {
		found := false
		for _, needle := range m.BodyContainsAny {
			if strings.Contains(body, needle) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if m.forbidsBodyPrefix(bodyBytes) {
		return false
	}
	if m.bodyPattern != nil && !m.bodyPattern.MatchString(body) {
		return false
	}
	if m.bodyNotPattern != nil && m.bodyNotPattern.MatchString(body) {
		return false
	}
	return matchJSONPredicates(bodyBytes, m.JSONMatch, fields)
}

// hostHasObservedPort reports whether port was observed on hp via TCP open
// ports or, when allowUDP is true for non-TCP probes, via passive/Nerva
// services or non-withdrawn mDNS advertisements.
func hostHasObservedPort(hp probe.HostProfile, port int, allowUDP bool) bool {
	if hp.HasPort(port) {
		return true
	}
	if !allowUDP {
		return false
	}
	for _, svc := range hp.Services {
		if svc.Port == port {
			return true
		}
	}
	for _, md := range hp.MDNSServices {
		if !md.Withdrawn && md.Port == port {
			return true
		}
	}
	return false
}

// probeMQTT sends a minimal MQTT 3.1.1 CONNECT packet with no credentials and
// checks whether the broker responds with CONNACK return code 0 (Accepted).
// It immediately sends DISCONNECT to leave the broker in a clean state.
func probeMQTT(ctx context.Context, ip string, port int, obs *Observation) (string, bool) {
	conn, err := dialWithContextDeadline(ctx, ip, port)
	if err != nil {
		return "", false
	}
	defer conn.Close()

	// Unique 12-byte ephemeral client ID: "uniblue-" + 4 random hex chars
	// so UniBlue never evicts an active client sharing a static ID.
	clientID := "uniblue-" + randomShortHex()
	remLen := byte(10 + 2 + len(clientID))
	connectPkt := make([]byte, 0, int(remLen)+2)
	connectPkt = append(connectPkt,
		0x10, remLen,
		0x00, 0x04, 'M', 'Q', 'T', 'T',
		0x04,       // Protocol level 3.1.1
		0x02,       // Clean Session, no username/password
		0x00, 0x0A, // Keep alive 10s
		0x00, byte(len(clientID)),
	)
	connectPkt = append(connectPkt, []byte(clientID)...)
	if _, err := conn.Write(connectPkt); err != nil {
		return "", false
	}

	// Read the 4-byte CONNACK packet: [0x20, 0x02, ackFlags, returnCode].
	resp := make([]byte, 4)
	if _, err := io.ReadFull(conn, resp); err != nil {
		obs.incomplete = true
		return "", false
	}
	if resp[0] != 0x20 || resp[1] != 0x02 || resp[3] != 0x00 {
		return "", false
	}

	// Gracefully disconnect so the broker does not keep a stale client session.
	_, _ = conn.Write([]byte{0xE0, 0x00})
	obs.Fields = map[string]string{"connack": strconv.Itoa(int(resp[3]))}
	return "MQTT broker accepted anonymous CONNECT (CONNACK code 0)", true
}

// probeModbus sends a strictly read-only Modbus TCP "Read Device Identification"
// (FC 43 / MEI 14) request and verifies that the device replies with a valid
// Modbus TCP header (matching transaction ID and protocol ID 0x0000). Even a
// Modbus exception response proves an unauthenticated Modbus slave is active.
func probeModbus(ctx context.Context, ip string, port int, obs *Observation) (string, bool) {
	conn, err := dialWithContextDeadline(ctx, ip, port)
	if err != nil {
		return "", false
	}
	defer conn.Close()

	// MBAP header (7 bytes) + Read Device Identification PDU (4 bytes):
	//   Transaction ID: 0x1337
	//   Protocol ID:    0x0000 (Modbus)
	//   Length:         0x0005 (Unit ID + 4-byte PDU)
	//   Unit ID:        0x01
	//   Function Code:  0x2B (43 - Encapsulated Interface Transport)
	//   MEI Type:       0x0E (14 - Read Device Identification)
	//   Read Code:      0x01 (Basic device identification)
	//   Object ID:      0x00 (VendorName)
	req := []byte{
		0x13, 0x37,
		0x00, 0x00,
		0x00, 0x05,
		0x01,
		0x2B, 0x0E, 0x01, 0x00,
	}
	if _, err := conn.Write(req); err != nil {
		return "", false
	}

	// Read the 7-byte MBAP header plus at least 1 function code byte.
	header := make([]byte, 8)
	if _, err := io.ReadFull(conn, header); err != nil {
		return "", false
	}
	txID := binary.BigEndian.Uint16(header[0:2])
	protoID := binary.BigEndian.Uint16(header[2:4])
	length := binary.BigEndian.Uint16(header[4:6])
	fc := header[7]

	if txID != 0x1337 || protoID != 0x0000 || length < 2 {
		return "", false
	}
	// Accept either a normal response (0x2B) or a standard Modbus exception
	// (0xAB = 0x2B | 0x80), both of which prove an active unauthenticated slave.
	if fc != 0x2B && fc != 0xAB {
		return "", false
	}
	obs.Fields = map[string]string{"function_code": strconv.Itoa(int(fc))}
	return fmt.Sprintf("Modbus TCP slave responded without authentication (function code 0x%02X)", fc), true
}

// rtspResponse holds the response fields used to verify anonymous stream metadata.
// headIncomplete and bodyIncomplete mark a response cut short, and headLimit marks
// a head that hit the size or field limit, which a reconnect cannot fix.
type rtspResponse struct {
	statusCode       int
	headIncomplete   bool
	headLimit        bool
	hasAuthChallenge bool
	publicHeader     string
	body             string
	bodyIncomplete   bool
}

// probeRTSP sends a read-only RTSP OPTIONS request followed by a read-only
// DESCRIBE request (Accept: application/sdp) and reports an unauthenticated
// media server only when DESCRIBE returns 200 OK with SDP and no
// WWW-Authenticate challenge.
func probeRTSP(ctx context.Context, ip string, port int, obs *Observation) (string, bool) {
	conn, err := dialWithContextDeadline(ctx, ip, port)
	if err != nil {
		return "", false
	}
	defer conn.Close()

	hostPort := net.JoinHostPort(ip, strconv.Itoa(port))
	optReq := fmt.Sprintf("OPTIONS rtsp://%s/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: UniBlue/0.1\r\n\r\n", hostPort)
	if _, err := io.WriteString(conn, optReq); err != nil {
		return "", false
	}

	reader := bufio.NewReader(conn)
	optResp, ok := readRTSPResponse(ctx, conn, reader, false)
	if !ok || optResp.statusCode != 200 || optResp.hasAuthChallenge {
		obs.incomplete = optResp.headIncomplete || optResp.statusCode == 453 || optResp.statusCode == 503
		return "", false
	}
	if optResp.bodyIncomplete {
		obs.incomplete = true
		return "", false
	}

	// Many password-protected cameras and RTSP servers answer OPTIONS 200 OK
	// without WWW-Authenticate and only enforce auth on DESCRIBE/SETUP/PLAY.
	descReq := fmt.Sprintf("DESCRIBE rtsp://%s/ RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\nUser-Agent: UniBlue/0.1\r\n\r\n", hostPort)
	descResp, ok := sendRTSPDescribe(ctx, conn, reader, ip, port, descReq)
	if !ok || descResp.statusCode != 200 || descResp.hasAuthChallenge {
		obs.incomplete = descResp.headIncomplete || descResp.statusCode == 453 || descResp.statusCode == 503
		return "", false
	}
	if !hasSDPMedia(descResp.body, descResp.bodyIncomplete) {
		obs.incomplete = descResp.bodyIncomplete
		return "", false
	}
	obs.Fields = map[string]string{"describe_status": strconv.Itoa(descResp.statusCode)}
	if optResp.publicHeader != "" {
		return fmt.Sprintf("RTSP DESCRIBE returned 200 OK with SDP without authentication (Public: %s)", optResp.publicHeader), true
	}
	return "RTSP DESCRIBE returned 200 OK with SDP without authentication", true
}

// hasSDPMedia requires an SDP version line and a complete media declaration in the body prefix.
// When the body is truncated, an unterminated last line may be cut short and does not count.
func hasSDPMedia(body string, truncated bool) bool {
	version, body, ok := strings.Cut(body, "\n")
	if !ok || strings.TrimSuffix(version, "\r") != "v=0" {
		return false
	}
	for {
		var line string
		line, body, ok = strings.Cut(body, "\n")
		if !ok && truncated || len(line) < 2 || line[0] < 'a' || line[0] > 'z' || line[1] != '=' {
			return false
		}
		if line[0] != 'm' {
			continue
		}
		// The media line names the medium, port, transport, and at least one format
		fields := strings.Fields(line)
		if len(fields) < 4 || len(fields[0]) == len("m=") {
			return false
		}
		port, count, multi := strings.Cut(fields[1], "/")
		if multi {
			n, err := strconv.ParseUint(count, 10, 16)
			if err != nil || n == 0 {
				return false
			}
		}
		_, err := strconv.ParseUint(port, 10, 16)
		return err == nil
	}
}

// sendRTSPDescribe sends an RTSP DESCRIBE request on conn and retries once on a
// fresh connection if the write fails or the connection ends before a complete head.
func sendRTSPDescribe(ctx context.Context, conn net.Conn, reader *bufio.Reader, ip string, port int, req string) (rtspResponse, bool) {
	if _, err := io.WriteString(conn, req); err == nil {
		if resp, ok := readRTSPResponse(ctx, conn, reader, true); ok || !resp.headIncomplete || resp.headLimit {
			return resp, ok
		}
	}
	// Some RTSP servers close the TCP connection after OPTIONS; reconnect once
	// for the read-only DESCRIBE probe.
	conn2, err := dialWithContextDeadline(ctx, ip, port)
	if err != nil {
		return rtspResponse{headIncomplete: true}, false
	}
	defer conn2.Close()
	if _, err := io.WriteString(conn2, req); err != nil {
		return rtspResponse{headIncomplete: true}, false
	}
	return readRTSPResponse(ctx, conn2, bufio.NewReader(conn2), true)
}

// readRTSPResponse requires a complete RTSP head within 8 KiB and 64 header fields.
// It reads up to 4 KiB of body separately from the header budget.
func readRTSPResponse(ctx context.Context, conn net.Conn, reader *bufio.Reader, wantBody bool) (rtspResponse, bool) {
	var head [8 * 1024]byte
	used := 0
	readLine := func() (string, bool) {
		start := used
		for used < len(head) {
			b, err := reader.ReadByte()
			if err != nil {
				break
			}
			head[used] = b
			used++
			if b == '\n' {
				return strings.TrimSuffix(string(head[start:used-1]), "\r"), true
			}
		}
		return "", false
	}
	statusLine, ok := readLine()
	if !ok {
		return rtspResponse{headIncomplete: true, headLimit: used == len(head)}, false
	}
	statusLine = strings.TrimSpace(statusLine)
	if !strings.HasPrefix(statusLine, "RTSP/1.") {
		return rtspResponse{}, false
	}
	fields := strings.Fields(statusLine)
	if len(fields) < 2 {
		return rtspResponse{}, false
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil {
		return rtspResponse{}, false
	}

	resp := rtspResponse{statusCode: code}
	contentLen := -1
	for count := 0; ; count++ {
		line, ok := readLine()
		if !ok {
			return rtspResponse{headIncomplete: true, headLimit: used == len(head)}, false
		}
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if count >= 64 {
			return rtspResponse{headIncomplete: true, headLimit: true}, false
		}
		if !ok || strings.TrimSpace(name) == "" {
			return rtspResponse{}, false
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "www-authenticate":
			resp.hasAuthChallenge = true
		case "public":
			resp.publicHeader = strings.TrimSpace(value)
		case "content-length":
			n, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil || n < 0 || contentLen >= 0 {
				return rtspResponse{}, false
			}
			contentLen = n
		}
	}

	const maxBody = 4 * 1024
	if contentLen > 0 {
		body := make([]byte, min(contentLen, maxBody))
		n, err := io.ReadFull(reader, body)
		resp.bodyIncomplete = err != nil || n < contentLen
		if wantBody {
			resp.body = string(body[:n])
		}
	} else if contentLen < 0 && wantBody && resp.statusCode == 200 {
		// Some cameras omit Content-Length and keep the connection open after DESCRIBE
		shortDeadline := time.Now().Add(150 * time.Millisecond)
		if dl, ok := ctx.Deadline(); ok && dl.Before(shortDeadline) {
			shortDeadline = dl
		}
		_ = conn.SetReadDeadline(shortDeadline)
		buf := make([]byte, maxBody)
		n, err := io.ReadFull(reader, buf)
		resp.body = string(buf[:n])
		resp.bodyIncomplete = err != io.EOF && err != io.ErrUnexpectedEOF
	}
	return resp, true
}

// telnetShellPrompt matches a user and host or a working directory on the last banner line.
var telnetShellPrompt = regexp.MustCompile(`^(?:[\w.-]+@[\w.-]+:[^\s#$]+|\[[\w.-]+@[\w.-]+ [^\s\]#$]+\]|[~/][^\s#$]*[ \t]+)[#$]$`)

// probeTelnet declines IAC option negotiations and classifies the banner. It does not
// send commands or test shell access.
func probeTelnet(ctx context.Context, ip string, port int, obs *Observation) (string, bool) {
	conn, err := dialWithContextDeadline(ctx, ip, port)
	if err != nil {
		return "", false
	}
	defer conn.Close()

	// Give the daemon up to ~1s to send IAC negotiations and a greeting banner
	// without stalling the full probe timeout on silent services.
	shortDeadline := time.Now().Add(1200 * time.Millisecond)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(shortDeadline) {
		shortDeadline = ctxDeadline
	}
	_ = conn.SetReadDeadline(shortDeadline)

	var text bytes.Buffer
	buf := make([]byte, 512)
	for text.Len() < 512 {
		n, readErr := conn.Read(buf)
		if n > 0 {
			reply, cleaned := stripTelnetIAC(buf[:n])
			if len(reply) > 0 {
				_, _ = conn.Write(reply)
			}
			text.Write(cleaned)
			// Stop early once we see a recognizable prompt.
			lower := strings.ToLower(text.String())
			if strings.Contains(lower, "login:") || strings.Contains(lower, "password:") || strings.Contains(lower, "username:") {
				break
			}
		}
		if readErr != nil {
			break
		}
	}

	raw := strings.TrimRight(text.String(), "\r\n\t ")
	banner := compactASCII(raw, 120)
	lower := strings.ToLower(raw)
	switch {
	case banner == "":
		obs.Fields = map[string]string{"prompt": "silent"}
		return "Telnet port 23 accepted connection (silent/no banner; likely custom cleartext control protocol)", true
	case strings.Contains(lower, "login:") || strings.Contains(lower, "username:") || strings.Contains(lower, "password:"):
		obs.Fields = map[string]string{"prompt": "login"}
		return fmt.Sprintf("cleartext Telnet login prompt observed (%q)", banner), true
	case telnetShellPrompt.MatchString(raw[strings.LastIndexAny(raw, "\r\n")+1:]):
		obs.Fields = map[string]string{"prompt": "shell"}
		return "Telnet banner ends in a shell prompt; command access not tested", true
	default:
		obs.Fields = map[string]string{"prompt": "banner"}
		return fmt.Sprintf("cleartext Telnet banner observed (%q)", banner), true
	}
}

// stripTelnetIAC parses RFC 854 Telnet IAC (0xFF) negotiation triplets,
// generating polite WONT/DONT refusals so standard telnetd proceeds to emit its
// login/shell banner, and returning the remaining printable payload bytes.
func stripTelnetIAC(data []byte) (reply []byte, cleaned []byte) {
	const (
		iac  = 255
		will = 251
		wont = 252
		do   = 253
		dont = 254
		sb   = 250
		se   = 240
	)
	for i := 0; i < len(data); {
		if data[i] != iac {
			cleaned = append(cleaned, data[i])
			i++
			continue
		}
		if i+1 >= len(data) {
			break
		}
		cmd := data[i+1]
		switch cmd {
		case will, wont, do, dont:
			if i+2 >= len(data) {
				return reply, cleaned
			}
			opt := data[i+2]
			if cmd == do {
				reply = append(reply, iac, wont, opt)
			} else if cmd == will {
				reply = append(reply, iac, dont, opt)
			}
			i += 3
		case sb:
			// Skip subnegotiation payload through IAC SE.
			i += 2
			for i+1 < len(data) && !(data[i] == iac && data[i+1] == se) {
				i++
			}
			i += 2
		default:
			i += 2
		}
	}
	return reply, cleaned
}

// probeDenonMarantzAVR sends a strictly read-only status query ("PW?\r",
// Power State query) to a Denon/Marantz AVR Telnet control port. Receiving
// "PWON" or "PWSTANDBY" confirms unauthenticated control access without
// changing power, volume, or input state.
func probeDenonMarantzAVR(ctx context.Context, ip string, port int, obs *Observation) (string, bool) {
	conn, err := dialWithContextDeadline(ctx, ip, port)
	if err != nil {
		return "", false
	}
	defer conn.Close()

	if _, err := io.WriteString(conn, "PW?\r"); err != nil {
		return "", false
	}

	buf := make([]byte, 128)
	n, _ := conn.Read(buf)
	if n == 0 {
		return "", false
	}
	resp := compactASCII(string(buf[:n]), 80)
	if strings.Contains(resp, "PWON") || strings.Contains(resp, "PWSTANDBY") {
		obs.Fields = map[string]string{"power_reply": resp}
		return fmt.Sprintf("confirmed unauthenticated AVR control via read-only query PW? -> %q", resp), true
	}
	return "", false
}

// probeComfoConnect sends a strictly read-only 2-byte unicast UDP discovery
// beacon after checking TCP reachability. Neither operation starts a control
// session or tests the registration PIN.
func probeComfoConnect(ctx context.Context, ip string, port int, obs *Observation) (string, bool) {
	// First confirm TCP port 56747 is listening.
	tcpConn, err := dialWithContextDeadline(ctx, ip, port)
	if err != nil {
		return "", false
	}
	_ = tcpConn.Close()

	// TCP reachability is the only evidence if unicast discovery fails.
	tcpOnly := fmt.Sprintf("TCP:%d open (UDP discovery unconfirmed). PIN and control authorization untested", port)

	// Send unicast read-only UDP discovery request (protobuf SearchGatewayRequest = 0x0a 0x00).
	udpConn, err := (&net.Dialer{}).DialContext(ctx, "udp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return tcpOnly, true
	}
	defer udpConn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = udpConn.SetDeadline(deadline)
	}
	if _, err := udpConn.Write([]byte{0x0a, 0x00}); err == nil {
		buf := make([]byte, 256)
		if n, readErr := udpConn.Read(buf); readErr == nil && n >= 8 {
			obs.Fields = map[string]string{"discovery_reply": "true"}
			return fmt.Sprintf("TCP:%d open (%d-byte UDP discovery reply). PIN and control authorization untested", port, n), true
		}
	}
	return tcpOnly, true
}

// probeVNC completes the read-only RFB initialization handshake when security
// type 1 ("None") is offered: it selects None, confirms SecurityResult == 0
// (authentication genuinely bypassed), sends ClientInit with shared=1 so any
// active viewer is never disconnected, and reads ServerInit to report the exact
// exposed desktop name and framebuffer dimensions, without sending input or
// reading screen pixels.
func probeVNC(ctx context.Context, ip string, port int, obs *Observation) (string, bool) {
	conn, err := dialWithContextDeadline(ctx, ip, port)
	if err != nil {
		return "", false
	}
	defer conn.Close()

	// Step 1: Read the 12-byte RFB server version banner (e.g., "RFB 003.008\n").
	version := make([]byte, 12)
	if _, err := io.ReadFull(conn, version); err != nil {
		return "", false
	}
	if !bytes.HasPrefix(version, []byte("RFB ")) || version[11] != '\n' {
		return "", false
	}

	// Negotiate RFB 3.8 if supported, otherwise echo the server's 3.3/3.7 version.
	isRFB33 := bytes.HasPrefix(version, []byte("RFB 003.003"))
	isRFB37 := bytes.HasPrefix(version, []byte("RFB 003.007"))
	clientVer := []byte("RFB 003.008\n")
	if isRFB33 {
		clientVer = []byte("RFB 003.003\n")
	} else if isRFB37 {
		clientVer = []byte("RFB 003.007\n")
	}
	if _, err := conn.Write(clientVer); err != nil {
		return "", false
	}

	// Step 2: Confirm security type 1 ("None") is offered and accepted.
	if isRFB33 {
		sec := make([]byte, 4)
		if _, err := io.ReadFull(conn, sec); err != nil {
			return "", false
		}
		if binary.BigEndian.Uint32(sec) != 1 {
			return "", false
		}
	} else {
		countBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, countBuf); err != nil || countBuf[0] == 0 {
			return "", false
		}
		types := make([]byte, int(countBuf[0]))
		if _, err := io.ReadFull(conn, types); err != nil {
			return "", false
		}
		hasNone := false
		for _, t := range types {
			if t == 1 {
				hasNone = true
				break
			}
		}
		if !hasNone {
			return "", false
		}
		// Select security type 1 (None).
		if _, err := conn.Write([]byte{0x01}); err != nil {
			return "", false
		}
		// RFB 3.8 sends a 4-byte SecurityResult (0 = OK); reject false positives
		// where the server advertised None in its list but fails SecurityResult.
		if !isRFB37 {
			secRes := make([]byte, 4)
			if _, err := io.ReadFull(conn, secRes); err != nil {
				return "", false
			}
			if binary.BigEndian.Uint32(secRes) != 0 {
				return "", false
			}
		}
	}

	obs.Fields = map[string]string{"security_type": "none"}
	// Step 3: Send ClientInit with shared-flag=1 (never kicks off active sessions)
	// and read ServerInit to identify which VM or desktop is actually exposed.
	// ServerInit fixed header: 2B width + 2B height + 16B pixel-format + 4B name-length = 24 bytes.
	initHdr := make([]byte, 24)
	_, err = conn.Write([]byte{0x01})
	if err == nil {
		_, err = io.ReadFull(conn, initHdr)
	}
	if err != nil {
		if isRFB33 || isRFB37 {
			// These versions omit SecurityResult, so admission is still unknown
			obs.incomplete = true
			return "", false
		}
		obs.Fields["session_accepted"] = "true"
		return "confirmed passwordless VNC access (RFB SecurityResult=OK)", true
	}
	obs.Level = ObsAuthVerified
	obs.Fields["session_accepted"] = "true"
	width := binary.BigEndian.Uint16(initHdr[0:2])
	height := binary.BigEndian.Uint16(initHdr[2:4])
	nameLen := binary.BigEndian.Uint32(initHdr[20:24])

	var desktopName string
	if nameLen > 0 && nameLen <= 256 {
		nameBuf := make([]byte, nameLen)
		if _, err := io.ReadFull(conn, nameBuf); err == nil {
			desktopName = compactASCII(string(nameBuf), 80)
		}
	}

	if desktopName != "" {
		return fmt.Sprintf("confirmed passwordless VNC session: desktop %q (%dx%d, RFB None)", desktopName, width, height), true
	}
	return fmt.Sprintf("confirmed passwordless VNC session (%dx%d, RFB None)", width, height), true
}

// probeEthereumRPC sends a strictly read-only JSON-RPC "web3_clientVersion"
// query to confirm an unauthenticated Ethereum Execution RPC endpoint and
// identify the exact client software (e.g., Geth, Reth, Nethermind, Besu).
func (r *Runner) probeEthereumRPC(ctx context.Context, ip string, port int, obs *Observation) (string, bool) {
	targetURL := fmt.Sprintf("http://%s/", net.JoinHostPort(ip, strconv.Itoa(port)))
	payload := `{"jsonrpc":"2.0","method":"web3_clientVersion","params":[],"id":1}`

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, strings.NewReader(payload))
	if err != nil {
		return "", false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "UniBlue-Checker/0.1")

	bodyBytes := r.protocolBody(req, 4096, obs)
	var rpcResp struct {
		Result string `json:"result"`
	}
	if err := json.Unmarshal(bodyBytes, &rpcResp); err != nil || strings.TrimSpace(rpcResp.Result) == "" {
		return "", false
	}
	obs.Fields = map[string]string{"client_version": rpcResp.Result}
	return fmt.Sprintf("confirmed unauthenticated Ethereum JSON-RPC: web3_clientVersion -> %q", compactASCII(rpcResp.Result, 96)), true
}

// probeADB sends a strictly read-only ADB CNXN handshake packet to TCP port
// 5555 and checks whether the target accepts the session directly with CNXN
// (no RSA key authentication required). When the device responds with AUTH,
// the connection is closed immediately without sending any key so no on-screen
// prompt is ever triggered on Android TV / Fire TV devices.
func probeADB(ctx context.Context, ip string, port int, obs *Observation) (string, bool) {
	conn, err := dialWithContextDeadline(ctx, ip, port)
	if err != nil {
		return "", false
	}
	defer conn.Close()

	const (
		adbCmdCNXN    uint32 = 0x4E584E43 // "CNXN" in little-endian
		adbVersion    uint32 = 0x01000000
		adbMaxPayload uint32 = 0x00004000
	)
	payload := []byte("host::\x00")
	var checksum uint32
	for _, b := range payload {
		checksum += uint32(b)
	}

	pkt := make([]byte, 24+len(payload))
	binary.LittleEndian.PutUint32(pkt[0:4], adbCmdCNXN)
	binary.LittleEndian.PutUint32(pkt[4:8], adbVersion)
	binary.LittleEndian.PutUint32(pkt[8:12], adbMaxPayload)
	binary.LittleEndian.PutUint32(pkt[12:16], uint32(len(payload)))
	binary.LittleEndian.PutUint32(pkt[16:20], checksum)
	binary.LittleEndian.PutUint32(pkt[20:24], adbCmdCNXN^0xffffffff)
	copy(pkt[24:], payload)

	if _, err := conn.Write(pkt); err != nil {
		return "", false
	}

	hdr := make([]byte, 24)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return "", false
	}
	respCmd := binary.LittleEndian.Uint32(hdr[0:4])
	respLen := binary.LittleEndian.Uint32(hdr[12:16])
	respMagic := binary.LittleEndian.Uint32(hdr[20:24])
	if respMagic != respCmd^0xffffffff || respCmd != adbCmdCNXN {
		return "", false
	}

	// Read the device identity banner (e.g., "device::ro.product.model=...") if present.
	var banner string
	if respLen > 0 && respLen <= 4096 {
		buf := make([]byte, respLen)
		if _, err := io.ReadFull(conn, buf); err == nil {
			banner = compactASCII(string(buf), 100)
		}
	}
	obs.Fields = map[string]string{"command": "CNXN"}
	if banner != "" {
		return fmt.Sprintf("confirmed unauthenticated ADB shell access (CNXN accepted without AUTH: %q)", banner), true
	}
	return "confirmed unauthenticated ADB shell access (CNXN accepted without AUTH)", true
}

// probeRDPNoNLA sends a read-only TPKT + X.224 Connection Request with an
// RDP_NEG_REQ offering PROTOCOL_RDP | PROTOCOL_SSL (0x00000001, no CredSSP/NLA).
// Servers enforcing Network Level Authentication reply with TYPE_RDP_NEG_FAILURE
// (0x03) and HYBRID_REQUIRED_BY_SERVER; servers with NLA disabled (including
// TLS-required SecurityLayer=2 servers) accept PROTOCOL_SSL (0x01) or
// PROTOCOL_RDP (0x00). If a legacy server refuses SSL with
// SSL_NOT_ALLOWED_BY_SERVER (0x02) or SSL_CERT_NOT_ON_SERVER (0x03), the probe
// retries once offering only PROTOCOL_RDP (0x00000000).
func probeRDPNoNLA(ctx context.Context, ip string, port int, obs *Observation) (string, bool) {
	const (
		rdpProtoRDP               uint32 = 0x00000000
		rdpProtoSSL               uint32 = 0x00000001
		rdpFailSSLRequired        uint32 = 0x00000001
		rdpFailSSLNotAllowed      uint32 = 0x00000002
		rdpFailSSLCertNotOnServer uint32 = 0x00000003
	)

	ev, matched, failCode := probeRDPWithProtocol(ctx, ip, port, rdpProtoSSL, obs)
	if matched {
		return ev, true
	}
	if failCode == rdpFailSSLNotAllowed || failCode == rdpFailSSLCertNotOnServer {
		ev, matched, _ = probeRDPWithProtocol(ctx, ip, port, rdpProtoRDP, obs)
		return ev, matched
	}
	// SSL_REQUIRED_BY_SERVER (0x01) needs no retry because rdpProtoSSL already offered TLS.
	_ = rdpFailSSLRequired
	return "", false
}

// probeRDPWithProtocol sends one TPKT + X.224 Connection Request carrying an
// RDP_NEG_REQ for requestedProto and returns either a confirmed NLA-disabled
// match or any TYPE_RDP_NEG_FAILURE code returned by the server.
func probeRDPWithProtocol(ctx context.Context, ip string, port int, requestedProto uint32, obs *Observation) (string, bool, uint32) {
	conn, err := dialWithContextDeadline(ctx, ip, port)
	if err != nil {
		return "", false, 0
	}
	defer conn.Close()

	// 19-byte TPKT + X.224 CR + 8-byte RDP_NEG_REQ.
	req := []byte{
		0x03, 0x00, 0x00, 0x13, // TPKT v3, reserved 0, total length 19
		0x0e,       // X.224 length indicator (14 bytes follow)
		0xe0,       // X.224 Connection Request (CR)
		0x00, 0x00, // DST-REF
		0x00, 0x00, // SRC-REF
		0x00,       // Class 0
		0x01, 0x00, // TYPE_RDP_NEG_REQ (0x01), flags (0x00)
		0x08, 0x00, // length = 8 (little-endian)
		0x00, 0x00, 0x00, 0x00, // requestedProtocols (filled below)
	}
	binary.LittleEndian.PutUint32(req[15:19], requestedProto)
	if _, err := conn.Write(req); err != nil {
		return "", false, 0
	}

	// Read TPKT 4-byte header first, then the remaining payload (bounded to 512B).
	tpkt := make([]byte, 4)
	if _, err := io.ReadFull(conn, tpkt); err != nil {
		return "", false, 0
	}
	if tpkt[0] != 0x03 || tpkt[1] != 0x00 {
		return "", false, 0
	}
	totalLen := int(binary.BigEndian.Uint16(tpkt[2:4]))
	if totalLen < 11 || totalLen > 512 {
		return "", false, 0
	}
	body := make([]byte, totalLen-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return "", false, 0
	}
	// body[1] must be X.224 Connection Confirm (0xD0).
	if len(body) < 7 || body[1] != 0xd0 {
		return "", false, 0
	}
	// If the server omitted RDP_NEG_RSP entirely, it accepted legacy RDP security.
	if len(body) == 7 {
		obs.Fields = map[string]string{"selected_protocol": "rdp"}
		return "RDP server accepted legacy PROTOCOL_RDP without Network Level Authentication (no RDP_NEG_RSP)", true, 0
	}
	// Otherwise inspect the 8-byte RDP_NEG_RSP / RDP_NEG_FAILURE block at body[7:].
	if len(body) < 15 {
		return "", false, 0
	}
	negType := body[7]
	if negType == 0x03 { // TYPE_RDP_NEG_FAILURE
		return "", false, binary.LittleEndian.Uint32(body[11:15])
	}
	if negType != 0x02 { // 0x02 = TYPE_RDP_NEG_RSP
		return "", false, 0
	}
	selectedProto := binary.LittleEndian.Uint32(body[11:15])
	switch selectedProto {
	case 0x00000000:
		obs.Fields = map[string]string{"selected_protocol": "rdp"}
		return "RDP server accepted standard PROTOCOL_RDP with Network Level Authentication (NLA) disabled", true, 0
	case 0x00000001:
		obs.Fields = map[string]string{"selected_protocol": "tls"}
		return "RDP server accepted TLS-only PROTOCOL_SSL with Network Level Authentication (NLA) disabled", true, 0
	default:
		return "", false, 0
	}
}

// probeFTPAnonymous checks whether an FTP daemon accepts anonymous login
// ("USER anonymous" / "PASS uniblue@local") and immediately sends QUIT so no
// files are listed or modified.
func probeFTPAnonymous(ctx context.Context, ip string, port int, obs *Observation) (string, bool) {
	conn, err := dialWithContextDeadline(ctx, ip, port)
	if err != nil {
		return "", false
	}
	defer conn.Close()

	code, greeting, ok := readFTPResponse(conn, obs)
	if !ok || code != 220 {
		return "", false
	}

	if _, err := io.WriteString(conn, "USER anonymous\r\n"); err != nil {
		return "", false
	}
	code, _, ok = readFTPResponse(conn, obs)
	if !ok {
		return "", false
	}
	if code == 331 {
		if _, err := io.WriteString(conn, "PASS uniblue@local\r\n"); err != nil {
			return "", false
		}
		code, _, ok = readFTPResponse(conn, obs)
		if !ok {
			return "", false
		}
	}
	if code != 230 {
		return "", false
	}
	_, _ = io.WriteString(conn, "QUIT\r\n")
	obs.Fields = map[string]string{"login_code": "230"}
	return fmt.Sprintf("FTP server accepted anonymous login (230 OK; banner %q)", compactASCII(greeting, 80)), true
}

// readFTPResponse returns the numeric code and text of a complete reply line.
// A read error or an exhausted reply budget leaves the check inconclusive.
func readFTPResponse(conn io.Reader, obs *Observation) (int, string, bool) {
	br := bufio.NewReader(io.LimitReader(conn, 16*1024))
	for range 256 {
		line, err := br.ReadString('\n')
		if err != nil {
			obs.incomplete = true
			return 0, "", false
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) < 3 {
			continue
		}
		code, err := strconv.Atoi(line[:3])
		if err != nil {
			continue
		}
		if len(line) == 3 || line[3] == ' ' {
			return code, strings.TrimSpace(line[3:]), true
		}
	}
	obs.incomplete = true
	return 0, "", false
}

// probeESFileExplorer sends a strictly read-only {"command":"getDeviceInfo"}
// request to TCP port 59777 to confirm CVE-2019-6447 (ES File Explorer's
// unauthenticated local HTTP server on Android) without listing files or apps.
func (r *Runner) probeESFileExplorer(ctx context.Context, ip string, port int, obs *Observation) (string, bool) {
	targetURL := fmt.Sprintf("http://%s/", net.JoinHostPort(ip, strconv.Itoa(port)))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, strings.NewReader(`{"command":"getDeviceInfo"}`))
	if err != nil {
		return "", false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "UniBlue-Checker/0.1")

	bodyBytes := r.protocolBody(req, 4096, obs)
	var info struct {
		Name    string `json:"name"`
		Model   string `json:"model"`
		Version string `json:"version"`
		SDK     string `json:"sdk"`
	}
	if err := json.Unmarshal(bodyBytes, &info); err != nil {
		return "", false
	}
	if info.Model == "" && info.SDK == "" {
		return "", false
	}
	obs.Fields = make(map[string]string)
	if info.Model != "" {
		obs.Fields["model"] = info.Model
	}
	if info.SDK != "" {
		obs.Fields["sdk"] = info.SDK
	}
	return fmt.Sprintf("confirmed ES File Explorer CVE-2019-6447 unauthenticated HTTP server (model=%q, android=%q)",
		compactASCII(info.Model, 48), compactASCII(info.Version, 16)), true
}

// probeRedisUnauth sends a single read-only RESP "PING\r\n" command and checks
// for "+PONG\r\n", confirming Redis accepts commands without authentication.
func probeRedisUnauth(ctx context.Context, ip string, port int, obs *Observation) (string, bool) {
	conn, err := dialWithContextDeadline(ctx, ip, port)
	if err != nil {
		return "", false
	}
	defer conn.Close()

	if _, err := io.WriteString(conn, "PING\r\n"); err != nil {
		return "", false
	}
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil && n == 0 {
		return "", false
	}
	if strings.HasPrefix(string(buf[:n]), "+PONG") {
		obs.Fields = map[string]string{"reply": "PONG"}
		return "Redis server replied +PONG to unauthenticated PING (no requirepass/ACL)", true
	}
	return "", false
}

// compactASCII strips control bytes, collapses whitespace, and caps length so
// device banners render cleanly in reports without terminal escape injection.
func compactASCII(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' {
			b.WriteByte(' ')
		} else if r >= 0x20 && r <= 0x7E {
			b.WriteRune(r)
		}
	}
	clean := strings.Join(strings.Fields(b.String()), " ")
	if len(clean) > maxLen {
		return clean[:maxLen-3] + "..."
	}
	return clean
}

// dialWithContextDeadline dials a TCP address and applies the context's
// deadline to all subsequent reads and writes on the connection.
func dialWithContextDeadline(ctx context.Context, ip string, port int) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	return conn, nil
}

// intInSlice reports whether target is present in values.
func intInSlice(target int, values []int) bool {
	for _, v := range values {
		if v == target {
			return true
		}
	}
	return false
}
