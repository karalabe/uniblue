// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package server runs UniBlue as a live, event-driven security daemon with a
// lightweight built-in web UI, Server-Sent Events (SSE) stream, and targeted
// per-host live scanning whenever clients join, move, or policies change.
package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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
	"github.com/karalabe/uniblue/internal/topology"
	"github.com/karalabe/uniblue/internal/unifi"
)

const (
	// maxEventHistory caps the in-memory ring buffer of live events shown in the UI.
	maxEventHistory = 200

	// defaultJoinDebounce gives newly connected clients a few seconds to finish
	// DHCP and bring up listening services before UniBlue probes them.
	defaultJoinDebounce = 3 * time.Second

	// defaultBootRetryDelay schedules one quiet follow-up probe for newly joined
	// or replugged hosts that initially show zero open ports while still booting.
	defaultBootRetryDelay = 15 * time.Second

	// maxInterruptedScanRetries limits consecutive full-scan retries after a poll interruption.
	maxInterruptedScanRetries = 3

	// maxHostGapRetries limits retries of one host scan interrupted by controller polls.
	maxHostGapRetries = 3

	// defaultLeaveGrace avoids flapping offline/online alerts when Wi-Fi clients
	// briefly sleep or roam between APs. Wired clients evict immediately on leave
	// or physical switch port link-down.
	defaultLeaveGrace = 60 * time.Second

	// ipv4FlapWindow limits how long a previous address can identify a bridge.
	ipv4FlapWindow = 15 * time.Minute

	// maxClientIPv4s separates small bridges from clients cycling through leases.
	maxClientIPv4s = 8

	// maxCoalescedEventsPerBatch caps how many live events can be merged into
	// a single queued live-event batch during extended webhook outages.
	maxCoalescedEventsPerBatch = 200

	// exactCVETransientGrace retains exact CVE baseline keys across brief banner
	// misses or single hourly CVE sync hiccups (exceeding both the default 30m
	// full-scan interval and 1h CVE refresh interval) so known CVEs do not flap.
	exactCVETransientGrace = 2 * time.Hour

	// exactCVEOfflineTTL bounds how long exact CVE baseline keys are carried
	// forward for offline or unprobed hosts before aging out.
	exactCVEOfflineTTL = 7 * 24 * time.Hour

	// maxTransient4xxRetries bounds retries for non-permanent 4xx webhook
	// rejections (such as 401/403/404 during proxy restarts, clock skew, or
	// secret rotation) so brief receiver glitches recover without stalling the
	// queue for 24 hours.
	maxTransient4xxRetries = 5

	// webhookShutdownGrace gives an already-started in-flight webhook POST a
	// brief grace window to finish cleanly when the engine context cancels so
	// completed deliveries are removed from disk and not duplicated on restart.
	webhookShutdownGrace = 2 * time.Second
)

// errScanInterruptedByPoll reports that a controller poll invalidated an active sweep.
var errScanInterruptedByPoll = errors.New("controller poll interrupted active scan")

// Options tunes the live server daemon's polling, reconciliation, and HTTP settings.
type Options struct {
	// ListenAddr is the TCP address for the built-in web UI and API (e.g., "127.0.0.1:8080").
	ListenAddr string

	// PollInterval sets how often UniFi topology deltas are polled when WebSocket
	// push is unavailable (e.g., Integration API v1). Defaults to 5 seconds.
	PollInterval time.Duration

	// ReconcileInterval sets how often a full LAN re-probe runs to catch newly
	// opened ports on already-connected hosts. Defaults to 30 minutes.
	ReconcileInterval time.Duration

	// SkipCVE disables local NVD+KEV correlation even when a cache exists.
	SkipCVE bool

	// CVERefreshInterval sets how often Start automatically downloads/refreshes
	// the local NVD+KEV cache in the background (when > 0 and SkipCVE is false).
	// When 0, only an already-present local cache is loaded without network sync.
	CVERefreshInterval time.Duration

	// APIToken optionally requires Authorization: Bearer <token> or session cookie on /api/v1/* endpoints.
	APIToken string

	// AllowedHosts optionally whitelists additional reverse-proxy Host / Origin
	// values (merged with UNIBLUE_ALLOWED_HOSTS).
	AllowedHosts []string

	// Logger receives structured daemon logs.
	Logger *slog.Logger
}

// LiveEvent represents one real-time network or security event streamed to the
// web UI over SSE and kept in the recent event history.
type LiveEvent struct {
	// ID is a monotonically increasing event sequence number.
	ID int64 `json:"id"`

	// Time is the UTC timestamp when the event occurred.
	Time time.Time `json:"time"`

	// Type categorizes the event (e.g., "startup", "client_joined",
	// "client_moved", "client_left", "host_scanned", "finding_new",
	// "policy_changed", "port_poe_tamper", "wifi_evil_twin", "scan_complete").
	Type string `json:"type"`

	// Severity ranks visual emphasis ("info", "low", "medium", "high", "critical").
	Severity string `json:"severity"`

	// Host identifies the involved client or gateway, if applicable.
	Host string `json:"host,omitempty"`

	// IP is the host IP address, if applicable.
	IP string `json:"ip,omitempty"`

	// LogID identifies the original controller row shared with the 24-hour history.
	LogID string `json:"log_id,omitempty"`

	// DstIP identifies the destination reported by the controller.
	DstIP string `json:"dst_ip,omitempty"`

	// Policy names the firewall policy responsible for a logged block.
	Policy string `json:"policy,omitempty"`

	// Count is the number of controller hits represented by a grouped event.
	Count int `json:"count,omitempty"`

	// FirstHit records the earliest hit in a group so Activity can include earlier controller history.
	FirstHit time.Time `json:"first_hit,omitzero"`

	// SubjectID links this event directly to a typed PresentationModel entity
	// (e.g., "host:<mac>", "port:<mac>/<idx>", "dev:<mac>") for one-click drilldown.
	SubjectID string `json:"subject_id,omitempty"`

	// Summary is a concise human-readable description of the event.
	Summary string `json:"summary"`
}

// ClientView merges UniFi client metadata, deterministic classification, open
// ports, and finding count for fast rendering in the web UI.
type ClientView struct {
	// Client is the live UniFi client record.
	Client unifi.Client `json:"client"`

	// Class is the deterministic hardware/protocol classification.
	Class classify.Result `json:"class"`

	// OpenPorts lists TCP ports confirmed open during the latest probe.
	OpenPorts []int `json:"open_ports,omitempty"`

	// FindingCount is the number of open findings on this host.
	FindingCount int `json:"finding_count"`

	// MaxSeverity is the highest open finding severity on this host, or "clean".
	MaxSeverity string `json:"max_severity"`

	// LastScannedAt records when this host was last actively probed.
	LastScannedAt *time.Time `json:"last_scanned_at,omitempty"`

	// AssessmentComplete reports whether the current evidence supports a completed assessment.
	AssessmentComplete bool `json:"assessment_complete"`

	// Skipped is true when this host is intentionally excluded or unprobeable
	// (e.g., in network.exclude_ips, no IP, or public non-local IP) so the UI
	// never treats it as permanently pending assessment.
	Skipped bool `json:"skipped,omitempty"`

	// SkipReason explains why active probing was skipped for this host.
	SkipReason string `json:"skip_reason,omitempty"`
}

// StateSnapshot is the complete, immutable read model served by GET /api/v1/state
// and rendered by the live web dashboard.
type StateSnapshot struct {
	// StartedAt records when `uniblue serve` booted.
	StartedAt time.Time `json:"started_at"`

	// UpdatedAt records when state last changed.
	UpdatedAt time.Time `json:"updated_at"`

	// LastFullScanAt records when the latest full LAN reconciliation finished.
	LastFullScanAt time.Time `json:"last_full_scan_at"`

	// LastScanError records the most recent full-scan error (cleared only when
	// a full scan succeeds) so the UI can surface errors instead of stalling on
	// the initial progress splash.
	LastScanError string `json:"last_scan_error,omitempty"`

	// EventMode describes the active UniFi ingestion or export mode
	// ("websocket", "poll-<interval>", "demo", or "static-export").
	EventMode string `json:"event_mode"`

	// Scanning reports whether a full or targeted probe is currently running.
	Scanning bool `json:"scanning"`

	// ScanProgress reports live per-stage progress while a full baseline or
	// manual rescan is executing, or nil when idle.
	ScanProgress *ScanProgress `json:"scan_progress,omitempty"`

	// Site is the UniFi site name.
	Site string `json:"site"`

	// ControllerType is the detected UniFi API flavor.
	ControllerType string `json:"controller_type"`

	// ScannerIPs lists the local addresses used to identify scanner notices in controller history.
	ScannerIPs []string `json:"scanner_ips,omitempty"`

	// CVELoaded reports whether local NVD+KEV correlation is active.
	CVELoaded bool `json:"cve_loaded"`

	// Report holds the latest risk-scored findings, WAN surface, and posture notes.
	Report risk.Report `json:"report"`

	// ExactCVEs holds rolled-up exact-version CVE matches that no decision covers.
	ExactCVEs []cve.ProductSummary `json:"exact_cves,omitempty"`

	// PotentialCVEs holds rolled-up patch verification reminders that no decision covers.
	PotentialCVEs []cve.ProductSummary `json:"potential_cves,omitempty"`

	// SuppressedExactCVEs holds rolled-up exact-version CVE matches that decisions cover.
	SuppressedExactCVEs []overrides.SuppressedProduct `json:"suppressed_exact_cves,omitempty"`

	// SuppressedPotentialCVEs holds rolled-up patch verification reminders that decisions cover.
	SuppressedPotentialCVEs []overrides.SuppressedProduct `json:"suppressed_potential_cves,omitempty"`

	// Topology holds the pure structural topology & placement model.
	Topology *topology.Model `json:"topology,omitempty"`

	// Clients holds the enriched per-client table for the web UI.
	Clients []ClientView `json:"clients,omitempty"`

	// Events holds the most recent live events (newest first).
	Events []LiveEvent `json:"events,omitempty"`

	// View holds the pre-evaluated single-source-of-truth UI presentation model
	// (entities, verdicts, fix-next queue, physical blueprint, logical lanes).
	View *PresentationModel `json:"view,omitempty"`
}

// ProjectRisks moves the findings and CVE rollups that eval covers to their suppressed lists,
// marks covered inventory rows, and recounts each client's open findings and highest severity.
func (s *StateSnapshot) ProjectRisks(eval *overrides.RiskEvaluation) {
	s.Report = eval.ProjectReport(s.Report)
	cves := eval.ProjectCVEs(s.ExactCVEs, s.PotentialCVEs)
	s.ExactCVEs, s.PotentialCVEs = cves.Exact, cves.Potential
	s.SuppressedExactCVEs, s.SuppressedPotentialCVEs = cves.SuppressedExact, cves.SuppressedPotential
	type assessment struct {
		count    int
		severity checks.Severity
	}
	byHost := make(map[string]assessment)
	for _, f := range s.Report.Findings {
		k := clientKey(f.Client)
		if k == "" || f.CheckID == "UB-UNIFI-PORTFWD" || f.CheckID == "UB-UNIFI-FIRMWARE" || f.IsInventoryOnly() {
			continue
		}
		a := byHost[k]
		byHost[k] = assessment{a.count + 1, max(a.severity, f.EffectiveSeverity)}
	}
	for i := range s.Clients {
		cv := &s.Clients[i]
		a := byHost[clientKey(cv.Client)]
		cv.FindingCount, cv.MaxSeverity = a.count, "clean"
		if a.count > 0 {
			cv.MaxSeverity = a.severity.String()
		}
	}
}

// ScanProgress reports live step-by-step progress while a full LAN baseline or
// manual rescan is executing so the UI can display an accurate progress bar.
type ScanProgress struct {
	// Phase identifies the active stage ("topology", "discovery", "probing",
	// "fingerprinting", "fingerprinting-fallback", "checks", "evaluating").
	Phase string `json:"phase"`

	// Label is a plain-English description of the active stage.
	Label string `json:"label"`

	// Completed is the number of items (hosts or open ports) finished in the current stage.
	Completed int `json:"completed"`

	// Total is the total number of items (hosts or open ports) in the current stage.
	Total int `json:"total"`

	// CurrentHost is the most recently completed host or host:port label, if any.
	CurrentHost string `json:"current_host,omitempty"`

	// Percent is the overall 0..100 completion estimate across all stages.
	Percent int `json:"percent"`

	// Initial is true during the first baseline scan before LastFullScanAt is set.
	Initial bool `json:"initial"`

	// StageTotals retains the total item count for each completed or active scan
	// stage (keyed by Phase) so the UI can keep displaying finished counters.
	StageTotals map[string]int `json:"stage_totals,omitempty"`
}

// missingClient records a client that disappeared from UniFi's active list
// while waiting out the leave grace window to avoid Wi-Fi sleep flapping.
type missingClient struct {
	client unifi.Client
	since  time.Time
}

// clientAttachment identifies the network and physical connection on which a
// scan or address change was observed. Network names alone need not be unique.
type clientAttachment struct {
	networkID, vlan, networkName string
	wired                        bool
	apMAC, switchMAC             string
	switchPort                   int
}

// attachmentOf normalizes controller MAC formats so a spelling change cannot
// turn a return to a known address into a move.
func attachmentOf(cl unifi.Client) clientAttachment {
	return clientAttachment{
		networkID: cl.NetworkID, vlan: cl.VLAN, networkName: cl.NetworkName,
		wired: cl.IsWired, apMAC: config.CanonicalMAC(cl.APMAC),
		switchMAC: config.CanonicalMAC(cl.SwitchMAC), switchPort: cl.SwitchPort,
	}
}

// sameNetwork reports whether two observations place a client on the same
// network. AP, switch port and medium change on every Wi-Fi roam, so they only
// qualify an address change and never make a move on their own.
func sameNetwork(a, b unifi.Client) bool {
	return a.NetworkID == b.NetworkID && a.VLAN == b.VLAN && a.NetworkName == b.NetworkName
}

// clientIPv4History records address changes on one attachment. A return to a recent
// address distinguishes an oscillating bridge from a single DHCP renewal.
type clientIPv4History struct {
	attachment clientAttachment
	seen       map[string]time.Time
	lastReturn time.Time
	// scans records finding coverage that left a sibling's positive profile selected.
	scans map[netip.Addr]siblingScan
}

// siblingScan keeps the date and unresolved checks without retaining another host profile.
type siblingScan struct {
	at           time.Time
	inconclusive []string
}

// expire forgets old leases so an address reused later starts a new episode.
func (h *clientIPv4History) expire(now time.Time) {
	if !h.lastReturn.IsZero() && now.Sub(h.lastReturn) > ipv4FlapWindow {
		h.lastReturn = time.Time{}
	}
	maps.DeleteFunc(h.seen, func(_ string, seen time.Time) bool { return now.Sub(seen) > ipv4FlapWindow })
	maps.DeleteFunc(h.scans, func(ip netip.Addr, _ siblingScan) bool { _, ok := h.seen[ip.String()]; return !ok })
}

// hostScanTask describes a targeted single-host probe queued on client join,
// physical port link-up, policy change, or manual UI rescan.
type hostScanTask struct {
	client       unifi.Client
	retryOnEmpty bool
	quietOnEmpty bool
	// gapRetries counts retries scheduled after a controller poll interrupts this task.
	gapRetries int
}

// portLiveState captures the previous link and security configuration of a
// single physical switch port so pollDelta can emit real-time link/config events.
type portLiveState struct {
	*unifi.SwitchPort
	DeviceMAC    string
	DeviceName   string
	DeviceIP     string
	Zone         string
	PortSecurity bool
	// lockUnknown reports an unverified effective lock, from an unknown MAC restriction or
	// unresolved authentication. The embedded PortSecurityUnknown covers the restriction only.
	lockUnknown  bool
	HasUniFiPeer bool
	// detailMissing marks a link-only observation from a poll that missed the switch-ports
	// feed, so its settings are unconfirmed.
	detailMissing bool
	// confirmed is the last detailed observation of this socket while polls stay link-only,
	// so the next detailed poll compares against it.
	confirmed *portLiveState
	// policy is the last port whose profile settings were confirmed. Polls that cannot confirm
	// them carry it forward, so profile edits compare confirmed settings only.
	policy *unifi.SwitchPort
	// vlans is the last confirmed port whose VLAN references were resolved with the site's
	// network aliases, since unresolved references are not comparable.
	vlans *unifi.SwitchPort
	// aliasesMissing marks a poll without network aliases, whose native VLAN label may hold
	// an unresolved legacy ID.
	aliasesMissing bool
}

type hostRescanStatus int

const (
	hostRescanQueued hostRescanStatus = iota
	hostRescanNotFound
	hostRescanQueueFull
)

// pendingWebhook is one queued outbound webhook delivery tracked in memory.
// seq is a monotonic in-memory handle used by drainWebhooks to locate and
// remove a batch safely even if lower-priority entries are evicted ahead of it,
// whereas id is the stable UUID sent as the webhook idempotency header and
// preserved across retries and restarts.
type pendingWebhook struct {
	seq         uint64
	id          string
	site        string
	diff        risk.Diff
	attempts    int
	nextAttempt time.Time
	queuedAt    time.Time
}

// persistedWebhook is the on-disk JSON representation of pendingWebhook stored
// in the sibling .pending-webhooks.json outbox across daemon restarts.
type persistedWebhook struct {
	ID          string    `json:"id"`
	Site        string    `json:"site"`
	Diff        risk.Diff `json:"diff"`
	Attempts    int       `json:"attempts"`
	NextAttempt time.Time `json:"next_attempt"`
	QueuedAt    time.Time `json:"queued_at,omitempty"`
}

// Outbox bounds and coalescing defaults for asynchronous webhook delivery.
const (
	maxPendingWebhooks           = 64
	maxWebhookRetries            = 288
	maxWebhookAge                = 24 * time.Hour
	defaultWebhookCoalesceWindow = 15 * time.Second
)

// Engine coordinates UniFi event ingestion, targeted single-host live checks,
// periodic full reconciliation, webhook alerting, and SSE broadcasting.
type Engine struct {
	cfg            *config.Config
	overrides      *overrides.Store
	opts           Options
	demoMode       bool
	demoCVEMatches []cve.Match
	demoSignals    []blast.TargetSignal
	demoCtrlHost   string
	ctrl           *unifi.Controller
	checkList      []*checks.Check
	scanPorts      []int
	classifier     *classify.Classifier
	cveCache       *cve.Cache
	cveIdent       *cve.Fingerprinter
	velocityMemo   map[string]cve.TargetVelocity
	velocityMemoAt time.Time
	velocityGen    uint64
	notifier       *notify.Notifier
	minNotify      checks.Severity
	logger         *slog.Logger

	startedAt time.Time
	eventMode string
	eventSeq  atomic.Int64

	// pollMu serializes UniFi delta polls so concurrent websocket + ticker polls
	// never apply an older snapshot on top of a newer one.
	pollMu sync.Mutex

	// overrideMu serializes API edits from ownership checks through publication.
	overrideMu sync.Mutex

	// recomputeMu guards capture, policy edits and commit, and the fields below
	// up to revision.
	recomputeMu sync.Mutex
	// requested numbers publication requests. published is the newest request
	// that a committed publication covers.
	requested, published uint64
	// fullScanRequest is the newest full scan's request, so the publication that
	// covers it completes the baseline.
	fullScanRequest uint64
	// pendingEvents, pendingPush and pendingRechecks hold the live events, webhook
	// events and endpoint verdicts that the next committed publication consumes.
	pendingEvents   []LiveEvent
	pendingPush     []risk.AlertEvent
	pendingRechecks []risk.FindingRecheck
	// stopping is set once shutdown flushes pending webhook events, so later
	// rankings commit nothing.
	stopping bool
	// revision changes when a publication or policy edit supersedes a ranking.
	revision uint64
	// rankMu admits one scan or poll ranking. Decision edits rank independently.
	rankMu sync.Mutex
	// beforeBlast optionally pauses an evaluation in tests.
	beforeBlast func()

	// fullScanMu serializes full scans executed on their own goroutine.
	fullScanMu sync.Mutex

	// webhookMu guards the asynchronous webhook delivery, coalescing & retry queue
	// so slow or failing webhook endpoints never stall recomputeMu or pollDelta.
	webhookMu             sync.Mutex
	pendingWebhooks       []pendingWebhook
	webhookSeq            uint64
	webhookRunning        bool
	webhookRetryBase      time.Duration
	webhookCoalesceWindow time.Duration
	coalesceGen           uint64
	coalesceCancel        context.CancelFunc
	coalescedSite         string
	coalescedEvents       []risk.AlertEvent

	// authLimiter throttles repeated failed API/dashboard auth attempts per IP.
	authLimiter authFailureLimiter

	// sessions tracks active per-login random HttpOnly session cookies.
	sessions sessionStore

	// cveSyncFn optionally overrides cve.Cache.Sync in tests.
	cveSyncFn func(ctx context.Context, cache *cve.Cache) (*cve.CacheStats, error)

	// mu protects the live state maps and the published StateSnapshot.
	mu                 sync.RWMutex
	snap               *unifi.Snapshot
	lastCompleteVPN    *unifi.SystemHealth
	lastCompleteVPNAt  time.Time
	lastNATOK          time.Time
	lastPolicyOK       time.Time
	lastACLOK          time.Time
	lastRogueAPsOK     time.Time
	lastNetworkOK      time.Time
	lastSwitchPortsOK  time.Time
	lastClientEnrichOK time.Time
	deltaGen           uint64
	profilesByMAC      map[string]probe.HostProfile
	findingsByMAC      map[string][]checks.Finding
	inconclusiveByMAC  map[string]map[string]bool
	ipv4ByMAC          map[string]*clientIPv4History
	missingClients     map[string]missingClient
	lastPorts          map[string]portLiveState
	anomalies          *anomalyTracker
	lastClasses        classify.Results
	policyBaseline     signatureBaseline
	zoneBaseline       signatureBaseline
	aclBaseline        signatureBaseline
	networkBaseline    signatureBaseline
	lastForwards       map[string][]unifi.PortForward
	baselineComplete   bool
	lastScanError      string
	lastDiscovery      *probe.LANDiscovery
	lastDiscoveryAt    time.Time
	prevRiskState      *risk.State
	lastScan           *scanEvidence
	lastRawBlast       blast.Report
	lastRawFindings    []checks.Finding
	lastReport         risk.Report
	lastBlastProfiles  []probe.HostProfile
	lastCVEMatches     []cve.Match
	lastMerged         overrides.Merged
	lastRiskEval       *overrides.RiskEvaluation
	auditedSSHHosts    *probe.SSHKeyAuditCache
	events             []LiveEvent
	current            StateSnapshot
	scanProgress       *ScanProgress
	lastProgressEmit   time.Time
	activeScans        atomic.Int32
	fullRescanCh       chan string
	hostScanCh         chan hostScanTask
	subMu              sync.Mutex
	subscribers        map[chan LiveEvent]struct{}

	// lastProbeGap marks the last controller observation that could not authorize probes.
	lastProbeGap time.Time

	// probeBlocked suspends queued scans until a fresh controller read authorizes them.
	probeBlocked bool
	// parkedScans holds one rescan per client while workers lack probe authority.
	parkedScans map[string]hostScanTask
}

// NewEngine initializes all UniBlue components (UniFi client, checks, IEEE OUI
// classifier, optional CVE cache, and webhook notifier) for live server mode.
func NewEngine(cfg *config.Config, checkList []*checks.Check, scanPorts []int, opts Options) (*Engine, error) {
	if opts.PollInterval <= 0 {
		opts.PollInterval = 5 * time.Second
	}
	if opts.ReconcileInterval <= 0 {
		opts.ReconcileInterval = 30 * time.Minute
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}

	ctrl, err := unifi.New(cfg.UniFi)
	if err != nil {
		return nil, err
	}
	notifier, err := notify.New(cfg.Notify)
	if err != nil {
		return nil, err
	}
	minSev, err := checks.ParseSeverity(cfg.Notify.MinSeverity)
	if err != nil {
		return nil, err
	}

	ouiDB := oui.New("")
	_ = ouiDB.Load()
	classifier, err := classify.Load(classifydata.BuiltinFS, ouiDB)
	if err != nil {
		return nil, err
	}

	var cveCache *cve.Cache
	var cveIdent *cve.Fingerprinter
	if !opts.SkipCVE {
		cache := cve.NewCache(cfg.CVE.CacheDir)
		if _, err := cache.Stats(); err == nil {
			if ident, err := cve.LoadFingerprinter(fingerprints.BuiltinFS); err == nil {
				cveCache = cache
				cveIdent = ident
			}
		}
	}

	var store *overrides.Store
	if cfg.State.Path != "" {
		store, err = overrides.OpenStore(overrides.SidecarPath(cfg.State.Path))
		if err != nil {
			return nil, err
		}
	}
	prevState, _ := risk.LoadState(cfg.State.Path)

	return &Engine{
		cfg:                   cfg,
		overrides:             store,
		opts:                  opts,
		ctrl:                  ctrl,
		checkList:             checkList,
		scanPorts:             scanPorts,
		classifier:            classifier,
		cveCache:              cveCache,
		cveIdent:              cveIdent,
		notifier:              notifier,
		minNotify:             minSev,
		logger:                opts.Logger,
		startedAt:             time.Now().UTC(),
		profilesByMAC:         make(map[string]probe.HostProfile),
		findingsByMAC:         make(map[string][]checks.Finding),
		missingClients:        make(map[string]missingClient),
		lastPorts:             make(map[string]portLiveState),
		anomalies:             newAnomalyTracker(),
		prevRiskState:         prevState,
		auditedSSHHosts:       new(probe.SSHKeyAuditCache),
		webhookCoalesceWindow: defaultWebhookCoalesceWindow,
		fullRescanCh:          make(chan string, 1),
		hostScanCh:            make(chan hostScanTask, 64),
		subscribers:           make(map[chan LiveEvent]struct{}),
	}, nil
}

// effectiveNetworkConfig resolves the current dashboard and YAML rules against
// the same inventory that will be used to evaluate ports and asset tiers.
func (e *Engine) effectiveNetworkConfig(snap *unifi.Snapshot) (config.NetworkConfig, overrides.Merged) {
	var ui overrides.File
	if e.overrides != nil {
		ui = e.overrides.Snapshot()
	}
	merged := overrides.Merge(e.cfg, ui, overrides.AliasesFromSnapshot(snap))
	return overrides.EffectiveNetworkConfig(e.cfg.Network, merged), merged
}

// Start authenticates with UniFi, fetches an immediate UniFi topology snapshot
// so the web UI can render clients, VLANs, and firewall findings right away,
// and spawns background goroutines for the initial LAN probe baseline, event
// ingestion (WebSocket + configurable delta polling on e.opts.PollInterval),
// targeted per-host scanning, and periodic full reconciliation.
func (e *Engine) Start(ctx context.Context) error {
	if err := e.ctrl.Login(ctx); err != nil {
		return err
	}
	if e.ctrl.SupportsWebSocket() {
		e.eventMode = "websocket"
	} else {
		e.eventMode = fmt.Sprintf("poll-%s", e.opts.PollInterval)
	}

	e.emit(LiveEvent{
		Type:     "startup",
		Severity: "info",
		Summary:  fmt.Sprintf("UniBlue live monitor started (mode=%s, poll=%s)", e.eventMode, e.opts.PollInterval),
	})

	// Fetch UniFi topology synchronously (~15ms on LAN) so the web UI renders
	// clients, VLANs, and firewall posture immediately before LAN probing ends.
	snap, err := e.ctrl.FetchSnapshot(ctx)
	if err != nil {
		return err
	}
	netCfg, _ := e.effectiveNetworkConfig(snap)
	initPorts := snapshotPortStates(snap, netCfg)
	snap.Clients = filterOfflineWiredClients(snap.Clients, initPorts)
	e.mu.Lock()
	e.adoptSnapshotLocked(snap, time.Now())
	e.updateForwardBaseline(snap)
	e.updatePolicyBaseline(snap)
	e.lastPorts = initPorts
	e.anomalies.Seed(snap, e.lastPorts, time.Now().UTC())
	e.mu.Unlock()
	// Publish initial UniFi topology immediately WITHOUT diffing/notifying/saving
	// state, so existing host findings in uniblue-state.json are preserved until
	// the initial baseline probe finishes.
	e.recomputeAndPublish(ctx, false, nil)

	// Start single-host live scan worker pool (bounded by 2 workers to stay gentle).
	for range 2 {
		go e.hostScanWorker(ctx)
	}

	// Start single-flight full-scan worker so live delta polling continues
	// uninterrupted even while a multi-minute full LAN scan is running.
	go e.fullScanLoop(ctx, time.After)

	// Start event ingestion (WebSocket push when supported, plus delta polling on e.opts.PollInterval).
	if e.ctrl.SupportsWebSocket() {
		go e.websocketLoop(ctx)
	}
	// Queue the full LAN baseline probe asynchronously so Serve binds immediately.
	e.setScanProgress(&ScanProgress{
		Phase:   "topology",
		Label:   "Preparing initial network checkup...",
		Total:   len(snap.Clients),
		Percent: 4,
		Initial: true,
	})
	e.queueFullRescan("initial baseline")
	go e.pollAndReconcileLoop(ctx)
	e.resumePendingWebhooks(ctx)
	if !e.opts.SkipCVE && e.opts.CVERefreshInterval > 0 {
		go e.cveSyncLoop(ctx)
	}
	return nil
}

// cveSyncLoop keeps the local offline NVD+KEV cache populated and fresh in the
// background so long-running deployments (including Docker/Unraid) get CVE
// matching automatically without manual `uniblue cve sync` runs or restarts.
func (e *Engine) cveSyncLoop(ctx context.Context) {
	interval := e.opts.CVERefreshInterval
	if interval <= 0 {
		return
	}
	cache := cve.NewCache(e.cfg.CVE.CacheDir)

	initialDelay := time.Duration(0)
	if st, err := cache.Stats(); err == nil && st.VendorCount > 0 && !st.SyncedAt.IsZero() {
		age := time.Since(st.SyncedAt)
		if age < 0 {
			initialDelay = 0
		} else if age < interval {
			initialDelay = interval - age
		}
	}

	retryBackoff := 2 * time.Minute
	const maxRetryBackoff = 30 * time.Minute

	timer := time.NewTimer(initialDelay)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		syncFn := e.cveSyncFn
		if syncFn == nil {
			syncFn = func(sctx context.Context, c *cve.Cache) (*cve.CacheStats, error) {
				return c.Sync(sctx, cve.SyncOptions{})
			}
		}

		prevStats, _ := cache.Stats()
		e.mu.RLock()
		alreadyLoaded := e.cveCache != nil && e.cveIdent != nil
		e.mu.RUnlock()

		if !alreadyLoaded {
			e.logger.Info("syncing local NVD + CISA KEV CVE cache", "dir", e.cfg.CVE.CacheDir)
		} else {
			e.logger.Debug("checking local NVD + CISA KEV CVE cache for updates", "dir", e.cfg.CVE.CacheDir)
		}
		next := interval
		stats, syncErr := syncFn(ctx, cache)
		if syncErr != nil {
			if ctx.Err() != nil {
				return
			}
			e.logger.Warn("background CVE cache sync failed; will retry", "err", syncErr, "retry_in", retryBackoff)
			next = retryBackoff
			retryBackoff = min(2*retryBackoff, maxRetryBackoff)
			if alreadyLoaded {
				timer.Reset(next)
				continue
			}
			// A failed refresh can restore the previous index before contacting upstream
			var err error
			if stats, err = cache.Stats(); err != nil {
				timer.Reset(next)
				continue
			}
		} else {
			retryBackoff = 2 * time.Minute
			if alreadyLoaded && !cveStatsChanged(prevStats, stats) {
				e.logger.Debug("local CVE cache already up to date")
				timer.Reset(interval)
				continue
			}
		}

		ident, err := cve.LoadFingerprinter(fingerprints.BuiltinFS)
		if err != nil {
			e.logger.Warn("failed to load CVE fingerprinter after sync", "err", err)
			timer.Reset(next)
			continue
		}

		e.mu.Lock()
		e.cveCache = cache
		e.cveIdent = ident
		e.velocityMemo = nil
		e.velocityMemoAt = time.Time{}
		e.velocityGen++
		e.mu.Unlock()

		var totalCVEs, vendors, kevs int
		if stats != nil {
			totalCVEs = stats.TotalCVEs
			vendors = stats.VendorCount
			kevs = stats.KEVCount
		}
		e.logger.Info("local CVE cache ready", "cves", totalCVEs, "vendors", vendors, "kev", kevs)
		var events []LiveEvent
		if syncErr == nil {
			events = []LiveEvent{{
				Type:     "cve_synced",
				Severity: "info",
				Summary:  fmt.Sprintf("CVE cache updated (%d CVEs across %d vendors, %d KEV)", totalCVEs, vendors, kevs),
			}}
		}
		e.recomputeAndPublish(ctx, false, events)
		timer.Reset(next)
	}
}

// cveStatsChanged reports whether a completed CVE cache sync modified any feed
// counts, KEV or yearly feed digests, or sync timestamp relative to prev.
func cveStatsChanged(prev, cur *cve.CacheStats) bool {
	if prev == nil || cur == nil {
		return prev != cur
	}
	if prev.TotalCVEs != cur.TotalCVEs ||
		prev.IndexedCPECVEs != cur.IndexedCPECVEs ||
		prev.VendorCount != cur.VendorCount ||
		prev.KEVCount != cur.KEVCount ||
		prev.KEVSHA != cur.KEVSHA ||
		!prev.SyncedAt.Equal(cur.SyncedAt) {
		return true
	}
	if len(prev.YearSHAs) != len(cur.YearSHAs) {
		return true
	}
	for k, v := range prev.YearSHAs {
		if cur.YearSHAs[k] != v {
			return true
		}
	}
	return false
}

// Snapshot returns a thread-safe copy of the latest StateSnapshot for HTTP handlers.
func (e *Engine) Snapshot() StateSnapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp := e.current
	cp.Scanning = e.activeScans.Load() > 0 || (e.scanProgress != nil && e.scanProgress.Initial)
	cp.LastScanError = e.lastScanError
	if e.scanProgress != nil {
		sp := *e.scanProgress
		cp.ScanProgress = &sp
	}
	return cp
}

// setScanProgress updates the live scan progress snapshot and broadcasts a
// throttled, non-persisted SSE refresh signal so open dashboards update smoothly
// without cluttering the Activity event history.
func (e *Engine) setScanProgress(p *ScanProgress) {
	now := time.Now().UTC()
	e.mu.Lock()
	prevPhase := ""
	if e.scanProgress != nil {
		prevPhase = e.scanProgress.Phase
	}
	if p == nil {
		e.scanProgress = nil
		e.lastProgressEmit = now
		e.mu.Unlock()
		return
	}
	cp := *p
	// Discard stale out-of-order updates from concurrent workers within the same phase.
	if e.scanProgress != nil && e.scanProgress.Phase == cp.Phase &&
		e.scanProgress.Total == cp.Total && cp.Completed < e.scanProgress.Completed {
		e.mu.Unlock()
		return
	}
	// Clone prior stage totals so each emitted ScanProgress owns an immutable map
	// and retains completed counts across phase transitions and page reloads.
	var totals map[string]int
	if e.scanProgress != nil && len(e.scanProgress.StageTotals) > 0 {
		totals = maps.Clone(e.scanProgress.StageTotals)
	}
	if len(p.StageTotals) > 0 {
		if totals == nil {
			totals = make(map[string]int, len(p.StageTotals)+1)
		}
		maps.Copy(totals, p.StageTotals)
	}
	if cp.Phase != "" && cp.Total >= 0 {
		if totals == nil {
			totals = make(map[string]int, 1)
		}
		totals[cp.Phase] = cp.Total
	}
	cp.StageTotals = totals
	e.scanProgress = &cp
	shouldBroadcast := cp.Phase != prevPhase ||
		(cp.Total > 0 && cp.Completed >= cp.Total) ||
		now.Sub(e.lastProgressEmit) >= 250*time.Millisecond
	if shouldBroadcast {
		e.lastProgressEmit = now
		e.emitTransientLocked(LiveEvent{
			Type:     "scan_progress",
			Severity: "info",
			Time:     now,
			Summary:  cp.Label,
		})
	}
	e.mu.Unlock()
}

// emitTransientLocked fans out a live SSE hint without recording it in e.events.
func (e *Engine) emitTransientLocked(ev LiveEvent) {
	ev.ID = e.eventSeq.Add(1)
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	e.subMu.Lock()
	for ch := range e.subscribers {
		select {
		case ch <- ev:
		default:
		}
	}
	e.subMu.Unlock()
}

// TriggerFullRescan queues an asynchronous full scan if one is not already queued.
func (e *Engine) TriggerFullRescan() {
	if e.demoMode {
		e.emit(LiveEvent{
			Type:     "scan_complete",
			Severity: "info",
			Summary:  "Demo network refreshed (simulated scan, zero packets sent)",
		})
		return
	}
	e.queueFullRescan("manual rescan")
}

func (e *Engine) queueFullRescan(reason string) {
	select {
	case e.fullRescanCh <- reason:
	default:
	}
}

// TriggerHostRescan queues a targeted live probe against a single client
// identified by entity ID ("host:<mac>"), MAC address, or IPv4/IPv6 address.
func (e *Engine) TriggerHostRescan(target string) bool {
	_, st := e.triggerHostRescanStatus(target)
	return st == hostRescanQueued
}

func clientMatchesIdentifier(cl unifi.Client, query string) bool {
	q := strings.TrimSpace(query)
	if q == "" {
		return false
	}
	if strings.EqualFold(hostEntityID(cl), q) {
		return true
	}
	if cl.MAC != "" && config.CanonicalMAC(cl.MAC) == config.CanonicalMAC(q) {
		return true
	}
	if cl.IP != "" && strings.EqualFold(cl.IP, q) {
		return true
	}
	for _, ip := range cl.AllIPs() {
		if strings.EqualFold(ip, q) {
			return true
		}
	}
	return false
}

// triggerHostRescanStatus resolves query against active clients (by entity ID,
// MAC, or IP) and enqueues a targeted host probe; in demo mode it emits a
// simulated event and returns the matched client with hostRescanQueued, or
// returns hostRescanNotFound / hostRescanQueueFull when unavailable.
func (e *Engine) triggerHostRescanStatus(query string) (unifi.Client, hostRescanStatus) {
	q := strings.TrimSpace(query)
	e.mu.RLock()
	var target *unifi.Client
	if e.snap != nil && q != "" {
		for _, cl := range e.snap.Clients {
			if clientMatchesIdentifier(cl, q) {
				cp := cl
				target = &cp
				break
			}
		}
	}
	e.mu.RUnlock()
	if target == nil {
		return unifi.Client{}, hostRescanNotFound
	}
	if e.demoMode {
		e.emit(LiveEvent{
			Type:      "host_scanned",
			Severity:  "info",
			Host:      target.DisplayName(),
			IP:        target.PrimaryIP(),
			SubjectID: hostEntityID(*target),
			Summary:   fmt.Sprintf("Demo host %s (%s) rechecked (simulated, zero packets sent)", target.DisplayName(), target.PrimaryIP()),
		})
		return *target, hostRescanQueued
	}
	select {
	case e.hostScanCh <- hostScanTask{client: *target}:
		e.emit(LiveEvent{
			Type:      "host_scanning",
			Severity:  "info",
			Host:      target.DisplayName(),
			IP:        target.PrimaryIP(),
			SubjectID: hostEntityID(*target),
			Summary:   fmt.Sprintf("Rescanning %s (%s)...", target.DisplayName(), target.PrimaryIP()),
		})
		return *target, hostRescanQueued
	default:
		return *target, hostRescanQueueFull
	}
}

// Subscribe registers an SSE subscriber channel receiving live events.
func (e *Engine) Subscribe() (chan LiveEvent, func()) {
	ch := make(chan LiveEvent, 32)
	e.subMu.Lock()
	e.subscribers[ch] = struct{}{}
	e.subMu.Unlock()
	return ch, func() {
		e.subMu.Lock()
		delete(e.subscribers, ch)
		e.subMu.Unlock()
	}
}

// SubscribeWithReplay atomically registers an SSE subscriber and collects any
// buffered events with ID > lastEventID in chronological (ascending ID) order
// so reconnecting clients never miss events across reconnect boundaries.
func (e *Engine) SubscribeWithReplay(lastEventID int64) ([]LiveEvent, chan LiveEvent, func()) {
	ch := make(chan LiveEvent, 32)
	e.mu.RLock()
	var replay []LiveEvent
	if lastEventID > 0 && len(e.events) > 0 {
		// e.events is stored newest-first; walk backwards to append matching items
		// directly in chronological order.
		for i := len(e.events) - 1; i >= 0; i-- {
			if e.events[i].ID > lastEventID {
				replay = append(replay, e.events[i])
			}
		}
	}
	e.subMu.Lock()
	e.subscribers[ch] = struct{}{}
	e.subMu.Unlock()
	e.mu.RUnlock()

	return replay, ch, func() {
		e.subMu.Lock()
		delete(e.subscribers, ch)
		e.subMu.Unlock()
	}
}

// fullScanLoop runs queued scans sequentially and backs off between retries. After
// three retries interrupted by polls, it waits for a manual or periodic scan.
// Other failures retry automatically until the initial baseline completes.
func (e *Engine) fullScanLoop(ctx context.Context, after func(time.Duration) <-chan time.Time) {
	const initialBackoff = 5 * time.Second
	var retry <-chan time.Time
	var reason string
	backoff := initialBackoff
	interruptedRetries := 0
	for {
		select {
		case <-ctx.Done():
			return
		case reason = <-e.fullRescanCh:
		case <-retry:
		}
		// A queued scan takes the place of any pending retry
		retry = nil
		err := e.runFullScan(ctx, reason)
		if err == nil {
			interruptedRetries = 0
			backoff = initialBackoff
			continue
		}
		if ctx.Err() != nil {
			return
		}
		interrupted := errors.Is(err, errScanInterruptedByPoll)
		if interrupted && interruptedRetries < maxInterruptedScanRetries {
			interruptedRetries++
			e.logger.Warn("retrying interrupted full scan", "reason", reason, "retry_in", backoff)
			reason = "retry after interrupted scan"
		} else {
			e.logger.Error("full scan failed", "reason", reason, "err", err)
			e.mu.Lock()
			e.lastScanError = err.Error()
			e.current.LastScanError = err.Error()
			baselineComplete := e.baselineComplete
			e.emitTransientLocked(LiveEvent{
				Type:     "scan_error",
				Severity: "high",
				Summary:  fmt.Sprintf("Full scan failed (%s): %v", reason, err),
			})
			e.mu.Unlock()
			if interrupted {
				continue
			}
			interruptedRetries = 0
			if baselineComplete {
				continue
			}
			reason = "initial baseline retry"
		}
		retry = after(backoff)
		backoff = min(2*backoff, time.Minute)
	}
}

// pollAndReconcileLoop runs the lightweight UniFi delta check on
// e.opts.PollInterval and triggers periodic full reconciliation on
// e.opts.ReconcileInterval without blocking delta polls on scans.
func (e *Engine) pollAndReconcileLoop(ctx context.Context) {
	pollTicker := time.NewTicker(e.opts.PollInterval)
	defer pollTicker.Stop()
	reconcileTicker := time.NewTicker(e.opts.ReconcileInterval)
	defer reconcileTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-reconcileTicker.C:
			e.queueFullRescan("periodic reconciliation")
		case <-pollTicker.C:
			e.pollDelta(ctx)
		}
	}
}

// shouldTriggerDeltaOnWSEvent selects inventory and configuration notifications
// that can change the live report between scheduled polls.
func shouldTriggerDeltaOnWSEvent(msg string) bool {
	msg = strings.ToLower(msg)
	for _, topic := range []string{"sta", "event", "device", "port", "firewall", "setting", "wlan", "network", "acl", "user", "vpn", "nat"} {
		if strings.Contains(msg, topic) {
			return true
		}
	}
	return false
}

// websocketLoop maintains a reconnecting UniFi WebSocket subscription for
// cookie-authenticated controllers, triggering immediate delta checks on events.
func (e *Engine) websocketLoop(ctx context.Context) {
	evCh := make(chan unifi.Event, 64)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case ev := <-evCh:
				if shouldTriggerDeltaOnWSEvent(ev.Message) {
					e.pollDelta(ctx)
				}
			}
		}
	}()

	backoff := 2 * time.Second
	for ctx.Err() == nil {
		err := e.ctrl.SubscribeEvents(ctx, evCh)
		if ctx.Err() != nil {
			return
		}
		e.logger.Warn("unifi websocket disconnected, reconnecting", "err", err, "backoff", backoff)
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

// pollDeltaTimeout budgets up to forty paced requests and a network round trip.
// A slower poll cadence can absorb additional controller backoff even without
// explicit request pacing. Bound the inputs before multiplying so even very
// large configured delays stay capped.
func (e *Engine) pollDeltaTimeout() time.Duration {
	const floor, ceiling = 15 * time.Second, 2 * time.Minute
	u := e.cfg.UniFi
	budget := min(u.Timeout, ceiling) + 40*min(u.RequestDelay, ceiling/40)
	return min(ceiling, max(floor, budget, e.opts.PollInterval))
}

// pollDelta fetches a fresh UniFi topology snapshot (no LAN probing) and reacts
// immediately to newly appearing clients, IP/VLAN changes, departures, physical
// switch port link transitions, or firewall/port-forward changes. Serialized by
// pollMu so concurrent websocket and ticker polls never apply snapshots out of order.
func (e *Engine) pollDelta(ctx context.Context) {
	e.pollMu.Lock()
	if ctx.Err() != nil {
		e.pollMu.Unlock()
		return
	}

	pollCtx, cancel := context.WithTimeout(ctx, e.pollDeltaTimeout())
	defer cancel()

	snap, err := e.ctrl.FetchSnapshot(pollCtx)
	if err != nil {
		e.controllerUnavailable()
		e.pollMu.Unlock()
		if ctx.Err() == nil {
			e.logger.Warn("unifi delta poll failed", "err", err)
		}
		return
	}

	e.recomputeMu.Lock()
	toScan, events, changed := e.adoptSnapshotDelta(snap, time.Now().UTC())
	e.pollMu.Unlock()
	if changed {
		e.publishLatest(ctx, false, events)
	}
	e.recomputeMu.Unlock()
	// Debounce newly joined or replugged hosts briefly so DHCP & daemons finish starting before probing.
	if len(toScan) > 0 && ctx.Err() == nil {
		go func(targets []hostScanTask) {
			timer := time.NewTimer(defaultJoinDebounce)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			for _, task := range targets {
				select {
				case e.hostScanCh <- task:
				case <-ctx.Done():
					return
				}
			}
		}(toScan)
	}
}

// controllerUnavailable retains the last inventory for display but revokes its probe
// authority. Advancing deltaGen prevents an overlapping full scan from restoring it.
func (e *Engine) controllerUnavailable() {
	e.mu.Lock()
	e.deltaGen++
	e.probeBlocked = true
	e.lastProbeGap = time.Now()
	e.mu.Unlock()
}

// missingProbeSettingsLocked blocks scans and reports whether a settings observation
// invalidated completed sweeps. A failed fetch cannot invalidate a previous result.
func (e *Engine) missingProbeSettingsLocked(snap *unifi.Snapshot, now time.Time) bool {
	e.probeBlocked = true
	e.lastProbeGap = now
	if snap.Visibility != nil && snap.Visibility.SettingsFetchOutage {
		return false
	}
	changed := false
	for k, hp := range e.profilesByMAC {
		changed = changed || hp.AssessmentComplete || hp.SweepComplete
		hp.AssessmentComplete, hp.SweepComplete = false, false
		e.profilesByMAC[k] = hp
	}
	return changed
}

// adoptSnapshotDelta diffs a newly fetched UniFi snapshot against the live state
// under recomputeMu, evicting wired clients on switch link-down even while UniFi
// still caches them. It returns the hosts to rescan, the events for the next
// publication and whether the report needs rebuilding.
func (e *Engine) adoptSnapshotDelta(snap *unifi.Snapshot, now time.Time) ([]hostScanTask, []LiveEvent, bool) {
	var toScan []hostScanTask
	queuedScan := make(map[string]struct{})
	queueScan := func(cl unifi.Client, retryOnEmpty bool) {
		if cl.PrimaryIP() == "" {
			return
		}
		k := clientKey(cl)
		if _, dup := queuedScan[k]; dup {
			return
		}
		queuedScan[k] = struct{}{}
		toScan = append(toScan, hostScanTask{client: cl, retryOnEmpty: retryOnEmpty})
	}

	var pendingEvents []LiveEvent
	changed := false

	e.mu.Lock()
	prevSnap := e.snap
	freshLogs := snap.RecentLogs // before adoption merges in retained rows
	// An 802.1X fallback VLAN's tier depends on its gateway policy. Resolve port
	// locks and live client attachments from the same observation as the report.
	changed = e.adoptSnapshotLocked(snap, now)
	netCfg, _ := e.effectiveNetworkConfig(snap)
	currPorts := snapshotPortStates(snap, netCfg)
	snap.Clients = filterOfflineWiredClients(snap.Clients, currPorts)
	prevClients := make(map[string]unifi.Client)
	prevDrawers := make(map[string]bool)
	if prevSnap != nil {
		for _, cl := range prevSnap.Clients {
			prevClients[clientKey(cl)] = cl
			if cl.MAC == "" {
				prevDrawers[cl.HostEntityID()] = true
			}
		}
	}

	var history map[string]unifi.HistoricalClient
	seenNow := make(map[string]struct{}, len(snap.Clients))
	for _, cl := range snap.Clients {
		k := clientKey(cl)
		seenNow[k] = struct{}{}
		if cl.MAC == "" {
			id := cl.HostEntityID()
			changed = changed || !prevDrawers[id]
			delete(prevDrawers, id)
		}

		// Check whether a Wi-Fi client was merely sleeping within the leave grace window.
		prev, existed := prevClients[k]
		if !existed {
			if mc, wasMissing := e.missingClients[k]; wasMissing {
				prev = mc.client
				existed = true
			}
		}
		if !existed {
			changed = true
			clIP := cl.PrimaryIP()
			summary := fmt.Sprintf("%s joined %s (waiting for IP)", cl.DisplayName(), fallbackVLAN(cl.NetworkName))
			if clIP != "" {
				summary = fmt.Sprintf("%s joined %s (%s); queuing security scan", cl.DisplayName(), fallbackVLAN(cl.NetworkName), clIP)
			}
			pendingEvents = append(pendingEvents, LiveEvent{
				Type:      "client_joined",
				Severity:  "info",
				Host:      cl.DisplayName(),
				IP:        clIP,
				SubjectID: hostEntityID(cl),
				Summary:   summary,
			})
			if e.anomalies != nil {
				if history == nil && len(snap.KnownClients) != 0 {
					history = make(map[string]unifi.HistoricalClient, len(snap.KnownClients))
					for _, hc := range snap.KnownClients {
						history[hc.MAC] = hc
					}
				}
				pendingEvents = append(pendingEvents, e.anomalies.EvaluateClientJoinAnomalies(cl, now, history)...)
			}
			queueScan(cl, true)
		} else if ev := e.updateClientAddress(k, prev, cl, now); ev != nil {
			if ev.Type == "client_moved" {
				changed = true
				if ev.IP != "" {
					ev.Summary += "; queuing security scan"
				}
				queueScan(cl, true)
			}
			pendingEvents = append(pendingEvents, *ev)
		}
		if existed && (prev.ClientType != cl.ClientType ||
			(prev.APMAC != cl.APMAC || prev.ESSID != cl.ESSID) && (e.published < e.requested || peerContainmentApplies(e.current.Report.Isolation, cl)) || prev.IsGuest != cl.IsGuest || prev.Blocked != cl.Blocked ||
			prev.VirtualNetworkOverrideID != cl.VirtualNetworkOverrideID || !equalBool(prev.Authorized, cl.Authorized)) {
			changed = true
		}
		delete(e.missingClients, k)
	}
	changed = changed || len(prevDrawers) != 0

	maps.DeleteFunc(e.parkedScans, func(k string, _ hostScanTask) bool {
		_, present := seenNow[k]
		return !present
	})
	// Evict wired clients immediately on disconnect (they do not Wi-Fi sleep);
	// hold wireless clients briefly in missingClients to avoid sleep/roam flapping.
	for k, prev := range prevClients {
		if _, active := seenNow[k]; active {
			continue
		}
		delete(e.ipv4ByMAC, k)
		if prev.IsWired {
			delete(e.missingClients, k)
			e.forgetHostScan(k)
			changed = true
			prevIP := prev.PrimaryIP()
			pendingEvents = append(pendingEvents, LiveEvent{
				Type:      "client_left",
				Severity:  "info",
				Host:      prev.DisplayName(),
				IP:        prevIP,
				SubjectID: hostEntityID(prev),
				Summary:   fmt.Sprintf("%s left %s (%s)", prev.DisplayName(), fallbackVLAN(prev.NetworkName), prevIP),
			})
			continue
		}
		if _, tracked := e.missingClients[k]; !tracked {
			e.missingClients[k] = missingClient{client: prev, since: now}
		}
	}

	// Evict any wireless client that has stayed absent past defaultLeaveGrace.
	for k, mc := range e.missingClients {
		if now.Sub(mc.since) >= defaultLeaveGrace {
			delete(e.missingClients, k)
			e.forgetHostScan(k)
			changed = true
			mcIP := mc.client.PrimaryIP()
			pendingEvents = append(pendingEvents, LiveEvent{
				Type:      "client_left",
				Severity:  "info",
				Host:      mc.client.DisplayName(),
				IP:        mcIP,
				SubjectID: hostEntityID(mc.client),
				Summary:   fmt.Sprintf("%s left %s (%s)", mc.client.DisplayName(), fallbackVLAN(mc.client.NetworkName), mcIP),
			})
		}
	}

	// Detect WAN port-forward or firewall policy changes only when the
	// respective feed was actually retrieved (so temporary feed denials never
	// emit false policy_changed alerts when the feed disappears and returns).
	fwdEvents := e.updateForwardBaseline(snap)
	if len(fwdEvents) > 0 {
		changed = true
		pendingEvents = append(pendingEvents, fwdEvents...)
		// Probe any active host referenced by an enabled port forward.
		for _, pf := range snap.AllWANForwards() {
			if !pf.Enabled || pf.TargetUnknown || pf.FwdIP == "" {
				continue
			}
			for _, cl := range snap.Clients {
				if clientHasIP(cl, pf.FwdIP) {
					queueScan(cl, false)
					break
				}
			}
		}
	}
	if event := e.updatePolicyBaseline(snap); event != nil {
		changed = true
		pendingEvents = append(pendingEvents, *event)
	}

	// An added or removed socket changes the report but is not a configuration edit
	if prevSnap != nil && len(e.lastPorts) != len(currPorts) {
		changed = true
	}
	if len(e.lastPorts) > 0 {
		for pk, curr := range currPorts {
			prev, existed := e.lastPorts[pk]
			if !existed {
				changed = true
				continue
			}
			outdoor := curr.Zone == "external_uplink" || (curr.Zone == "external" && !curr.IsLAGMember)
			isSensitive := outdoor || curr.Zone == "unused"
			pid := portEntityID(curr.DeviceMAC, curr.PortIdx)
			if !prev.Up && curr.Up {
				changed = true
				sev := "info"
				if isSensitive {
					sev = "critical"
				}
				pendingEvents = append(pendingEvents, LiveEvent{
					Type:      "port_link_up",
					Severity:  sev,
					Host:      fmt.Sprintf("%s Port %d", curr.DeviceName, curr.PortIdx),
					IP:        curr.DeviceIP,
					SubjectID: pid,
					Summary:   fmt.Sprintf("Physical link UP on %s Port %d (%s, zone=%s, VLAN=%s)", curr.DeviceName, curr.PortIdx, curr.Name, curr.Zone, fallbackVLAN(curr.NativeNetworkName)),
				})
				// If a wired client on this access port was never evicted (e.g. a quick
				// unplug/replug between polls), clear its stale profile/findings and
				// queue a fresh scan so patched or swapped hardware is re-verified.
				if isAccessPortZone(curr.Zone) {
					for _, cl := range snap.Clients {
						clIP := cl.PrimaryIP()
						if !cl.IsWired || cl.SwitchMAC == "" || cl.SwitchPort <= 0 || clIP == "" {
							continue
						}
						if portKey(cl.SwitchMAC, cl.SwitchPort) != pk {
							continue
						}
						k := clientKey(cl)
						if _, already := queuedScan[k]; already {
							continue
						}
						e.forgetHostScan(k)
						pendingEvents = append(pendingEvents, LiveEvent{
							Type:      "host_scanning",
							Severity:  "info",
							Host:      cl.DisplayName(),
							IP:        clIP,
							SubjectID: hostEntityID(cl),
							Summary:   fmt.Sprintf("Cable reconnected on %s Port %d; queuing security scan for %s (%s)", curr.DeviceName, curr.PortIdx, cl.DisplayName(), clIP),
						})
						queueScan(cl, true)
					}
				}
			} else if prev.Up && !curr.Up {
				changed = true
				sev := "info"
				if outdoor {
					sev = "high"
				}
				pendingEvents = append(pendingEvents, LiveEvent{
					Type:      "port_link_down",
					Severity:  sev,
					Host:      fmt.Sprintf("%s Port %d", curr.DeviceName, curr.PortIdx),
					IP:        curr.DeviceIP,
					SubjectID: pid,
					Summary:   fmt.Sprintf("Physical link DOWN on %s Port %d (%s, zone=%s)", curr.DeviceName, curr.PortIdx, curr.Name, curr.Zone),
				})
			}
		}
	}
	portEvents, portsChanged := updatePortConfigs(e.lastPorts, currPorts)
	changed = changed || portsChanged
	pendingEvents = append(pendingEvents, portEvents...)

	// Evaluate physical-layer tamper anomalies (PoE drop cable swap, inline hub
	// MAC surge, STP blocking), IoT upload spikes, and site security telemetry
	// (IDS/IPS/Honeypot/Admin logs, Evil-Twin APs, VPN/WAN transitions, config drift).
	if e.anomalies != nil {
		for _, aev := range e.anomalies.EvaluatePortAnomalies(e.lastPorts, currPorts) {
			changed = true
			pendingEvents = append(pendingEvents, aev)
		}
		for _, aev := range e.anomalies.EvaluateIoTUploadSpikes(snap.Clients, e.lastClasses, now) {
			changed = true
			pendingEvents = append(pendingEvents, aev)
		}
		for _, aev := range e.anomalies.EvaluateSiteTelemetry(snap, freshLogs) {
			if aev.Type != "firewall_block" && aev.Type != "scanner_ips_blocked" {
				changed = true
			}
			pendingEvents = append(pendingEvents, aev)
		}
	}
	// A busy firewall can push an older intrusion out of the controller's log window.
	logs := snap.SiteLogs()
	if !changed && prevSnap != nil {
		// A settings outage or recovery changes which 802.1X locks the report can confirm.
		hadSettings := prevSnap.Visibility == nil || prevSnap.Visibility.SettingsAvailable
		hasSettings := snap.Visibility == nil || snap.Visibility.SettingsAvailable
		hadNAT := prevSnap.Visibility == nil || prevSnap.Visibility.NATRulesAvailable
		hasNAT := snap.Visibility == nil || snap.Visibility.NATRulesAvailable
		// Publish a real feed outage once its cached observation expires, and clear
		// that coverage gap on recovery even if the rules themselves did not change.
		missingPolicyFeed := func(v *unifi.SiteVisibility) bool {
			return v != nil && !v.GatewayPoliciesAvailable && slices.ContainsFunc(v.MissingFeeds, unifi.IsGatewayPolicyFeed)
		}
		changed = deviceInventoryChanged(prevSnap.Devices, snap.Devices) || missingPolicyFeed(prevSnap.Visibility) != missingPolicyFeed(snap.Visibility) ||
			siteVisibilityChanged(prevSnap.Visibility, snap.Visibility) || hadNAT != hasNAT || wanScopeChanged(prevSnap, snap) || hadSettings != hasSettings || vpnTelemetryChanged(prevSnap, snap) ||
			prevSnap.HoneypotSettingsAvailable() != snap.HoneypotSettingsAvailable() ||
			!slices.Equal(prevSnap.ScannerIPs, snap.ScannerIPs) || risk.CountPostureLogs(prevSnap.SiteLogs()) != risk.CountPostureLogs(logs)
	}
	e.deltaGen++
	e.lastPorts = currPorts
	// A live event about a pending inventory follows the publication that covers it
	changed = changed || len(pendingEvents) != 0 && e.published < e.requested
	if !changed {
		e.current.ScannerIPs = snap.ScannerIPs
		// Replace only the posture header so existing readers keep their log window.
		if p := e.current.Report.UniFiPosture; p != nil {
			posture := *p
			posture.RecentLogs = logs
			e.current.Report.UniFiPosture = &posture
		}
		for _, ev := range pendingEvents {
			e.emitLocked(ev)
		}
	}
	e.mu.Unlock()
	return toScan, pendingEvents, changed
}

// hostScanWorker processes targeted single-host live probes queued when a
// client joins, reconnects on a switch port, changes IP/VLAN, or is rescanned manually.
func (e *Engine) hostScanWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case task := <-e.hostScanCh:
			e.scanSingleHost(ctx, task)
		}
	}
}

// parkHostScanLocked keeps one pending scan per client while preserving requests
// for a boot retry or a visible result from any task for the same identity.
func (e *Engine) parkHostScanLocked(task hostScanTask) {
	if e.parkedScans == nil {
		e.parkedScans = make(map[string]hostScanTask)
	}
	k := clientKey(task.client)
	if prior, ok := e.parkedScans[k]; ok {
		// Keep the parked client when an older scan returns for a retry
		if task.gapRetries > 0 {
			task, prior = prior, task
		}
		if prior.client.ID == task.client.ID {
			task.retryOnEmpty = task.retryOnEmpty || prior.retryOnEmpty
			task.quietOnEmpty = task.quietOnEmpty && prior.quietOnEmpty
			task.gapRetries = max(task.gapRetries, prior.gapRetries)
		}
	}
	e.parkedScans[k] = task
}

// resumeParkedScansLocked fills available queue slots on recovery and as workers drain them.
func (e *Engine) resumeParkedScansLocked() {
	if e.probeBlocked {
		return
	}
	for k, task := range e.parkedScans {
		select {
		case e.hostScanCh <- task:
			delete(e.parkedScans, k)
		default:
			return
		}
	}
}

// currentScanClient resolves a queued identity and rejects addresses claimed by another row.
func currentScanClient(snap *unifi.Snapshot, queued unifi.Client) (unifi.Client, bool) {
	var current unifi.Client
	key := clientKey(queued)
	if !snap.HoneypotSettingsAvailable() || key == "" || queued.PrimaryIP() == "" || queued.ID == "" && queued.MAC == "" {
		return current, false
	}
	// Station enrichment can carry both attachment and secondary addresses from the cache
	if snap.Visibility.MissingFeed("client-enrichment") {
		return current, false
	}
	found := false
	for _, cl := range snap.Clients {
		if clientKey(cl) == key {
			if found || cl.ID != queued.ID {
				return unifi.Client{}, false
			}
			current, found = cl, true
		} else if cl.ID != "" && cl.ID == queued.ID {
			return unifi.Client{}, false
		}
	}
	if !found {
		return unifi.Client{}, false
	}
	addresses := append(queued.AllIPs(), current.AllIPs()...)
	owned := make(map[netip.Addr]bool, len(addresses))
	for _, ip := range addresses {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return unifi.Client{}, false
		}
		owned[addr.Unmap()] = true
	}
	for _, cl := range snap.Clients {
		if clientKey(cl) == key {
			continue
		}
		for _, ip := range cl.AllIPs() {
			addr, _ := netip.ParseAddr(ip)
			if owned[addr.Unmap()] {
				return unifi.Client{}, false
			}
		}
	}
	return current, true
}

// scanSingleHost runs gentle port probing + Nerva + YAML checks against a single
// host and updates the live state snapshot immediately.
func (e *Engine) scanSingleHost(ctx context.Context, task hostScanTask) {
	e.activeScans.Add(1)
	defer e.activeScans.Add(-1)

	e.mu.Lock()
	if e.probeBlocked {
		e.parkHostScanLocked(task)
		e.mu.Unlock()
		return
	}
	e.resumeParkedScansLocked()
	snap := e.snap
	cl, ok := currentScanClient(snap, task.client)
	if !ok {
		e.mu.Unlock()
		return
	}
	gap := e.lastProbeGap
	hints := snap.PortHintsByIP()
	checkHints := e.prevRiskState.CheckPortHints(e.checkList, time.Now())
	sitePrefixes := snapshotSubnets(snap)
	var prevSSHKeys map[string]string
	var prevFindings map[string]checks.Severity
	if e.prevRiskState != nil {
		prevSSHKeys = e.prevRiskState.SSHHostKeys
		prevFindings = e.prevRiskState.Findings
	}
	devices := snap.Devices
	reflectorIPs := snapshotReflectorIPs(snap)
	cacheTTL := e.opts.ReconcileInterval
	if cacheTTL <= 0 {
		cacheTTL = 30 * time.Minute
	}
	var cachedDisc *probe.LANDiscovery
	if e.lastDiscovery != nil && time.Since(e.lastDiscoveryAt) < cacheTTL {
		cachedDisc = e.lastDiscovery
	}
	e.mu.Unlock()

	netCfg, merged := e.effectiveNetworkConfig(snap)
	excluded := netCfg.ExcludedSet()
	honeypots := snap.ActiveHoneypotIPs()
	if probe.ClientExclusionReason(cl, excluded, honeypots) != "" {
		return
	}
	fp := probe.NewFingerprinter(e.scanPorts, 1, e.cfg.Scan.Timeout, excluded, honeypots...)
	fp.SetProbeOptOuts(merged.ProbeOptOutLookup())
	if err := fp.SetSSHKeyAudit(e.cfg.Scan.SSHKeyAudit); err != nil {
		e.logger.Warn("ssh key audit disabled due to key load error", "err", err)
	}
	fp.SetPreviousSSHHostKeys(prevSSHKeys)
	fp.DisableSSHAuthProbe = e.cfg.Scan.DisableSSHAuthProbe
	fp.SetAuditedSSHHostKeys(e.auditedSSHHosts)
	fp.SetInfrastructure(devices)
	fp.SetAllowedSubnets(sitePrefixes)
	fp.SetTrustedReflectors(reflectorIPs)
	if cachedDisc != nil {
		fp.SetCachedDiscovery(cachedDisc)
	}
	fp.SetHostPortHints(checks.PlanHostPorts([]unifi.Client{cl}, e.checkList, hints))
	fp.CheckPortHints = checkHints
	profiles := fp.FingerprintAll(ctx, []unifi.Client{cl})
	if len(profiles) == 0 {
		return
	}
	hp := profiles[0]
	enrichedSingle := []probe.HostProfile{hp.Clone()}
	attachConfiguredEnrichments(nil, enrichedSingle, netCfg)
	runner := checks.NewRunner(e.checkList, 1)
	runner.SetPreviousFindings(prevFindings)
	assessment := runner.AssessHost(ctx, enrichedSingle[0])

	k := clientKey(cl)
	e.recomputeMu.Lock()
	defer e.recomputeMu.Unlock()
	if e.stopping || ctx.Err() != nil {
		return
	}
	e.mu.Lock()
	stored, selected := false, false
	if e.lastProbeGap != gap {
		if existing := e.profilesByMAC[k]; task.gapRetries < maxHostGapRetries && !existing.ScannedAt.After(hp.ScannedAt) {
			task.gapRetries++
			e.parkHostScanLocked(task)
			// A successful poll can resume scans before this check returns
			e.resumeParkedScansLocked()
		}
	} else if e.snap != nil {
		now := time.Now()
		for _, cur := range e.snap.Clients {
			if clientKey(cur) == k && e.storeHostScan(k, cur, hp, assessment, now) {
				stored = true
				selected = hp.ProbeIP == e.profilesByMAC[k].ProbeIP
				if disc := fp.Discovery(); cachedDisc == nil && disc != nil {
					e.lastDiscovery, e.lastDiscoveryAt = disc, now.UTC()
				}
				break
			}
		}
	}
	e.mu.Unlock()
	if !stored {
		return
	}

	e.publishLatest(ctx, false, nil)
	if !selected || e.stopping || e.lastScan == nil || !slices.ContainsFunc(e.lastScan.profiles, func(p probe.HostProfile) bool {
		return clientKey(p.Client) == k && p.ProbeIP == hp.ProbeIP && p.ScannedAt.Equal(hp.ScannedAt)
	}) {
		return
	}

	// Emit a crisp scan-result event using the freshly evaluated findings
	// (avoids issuing duplicate check probes against the host).
	published := e.Snapshot()
	clIP := cl.PrimaryIP()
	var hostFindings int
	maxSev := checks.SeverityInfo
	partial := len(assessment.InconclusiveKeys) > 0
	for _, f := range published.Report.Findings {
		sameHost := k != "" && clientKey(f.Client) == k
		if !sameHost || f.CheckID == "UB-UNIFI-PORTFWD" || f.CheckID == "UB-UNIFI-FIRMWARE" || f.IsInventoryOnly() {
			continue
		}
		// Evidence kept from an earlier check makes the scan partial rather than an exposure
		if f.RecheckInconclusive {
			partial = true
			continue
		}
		hostFindings++
		maxSev = max(maxSev, f.EffectiveSeverity)
	}
	if !task.quietOnEmpty || len(hp.OpenPorts) > 0 || hostFindings > 0 {
		summary := fmt.Sprintf("Scanned %s (%s): %d open port(s), clean", cl.DisplayName(), clIP, len(hp.OpenPorts))
		switch {
		case partial && hostFindings > 0:
			summary = fmt.Sprintf("Scanned %s (%s): %d exposure(s) detected; other checks inconclusive", cl.DisplayName(), clIP, hostFindings)
		case partial:
			summary = fmt.Sprintf("Scanned %s (%s): partially assessed", cl.DisplayName(), clIP)
		case hostFindings > 0:
			summary = fmt.Sprintf("Scanned %s (%s): %d open port(s), %d exposure(s) detected!",
				cl.DisplayName(), clIP, len(hp.OpenPorts), hostFindings)
		case !hp.AssessmentComplete:
			summary = fmt.Sprintf("Scanned %s (%s): partially assessed", cl.DisplayName(), clIP)
		}
		e.emit(LiveEvent{
			Type:      "host_scanned",
			Severity:  maxSev.String(),
			Host:      cl.DisplayName(),
			IP:        clIP,
			SubjectID: hostEntityID(cl),
			Summary:   summary,
		})
	}

	// Slow-booting embedded or PoE devices often bring up Ethernet link seconds
	// before their application daemons listen. Schedule one quiet follow-up probe
	// when a newly joined or replugged host initially reports zero open ports.
	if task.retryOnEmpty && len(hp.OpenPorts) == 0 && hostFindings == 0 {
		go func(target unifi.Client) {
			timer := time.NewTimer(defaultBootRetryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			select {
			case e.hostScanCh <- hostScanTask{client: target, quietOnEmpty: true}:
			case <-ctx.Done():
			}
		}(cl)
	}
}

// updateClientAddress refreshes inventory metadata and invalidates probe evidence
// on a move. Both polling and full scans can supply the next observation of a
// client. The caller must hold e.mu and supply records for the same client key.
func (e *Engine) updateClientAddress(k string, prev, cl unifi.Client, now time.Time) *LiveEvent {
	var notice *LiveEvent
	if !sameNetwork(prev, cl) || !sameClientStableIP(prev, cl) {
		suppress, first := e.recordIPv4Change(k, prev, cl, now)
		if !suppress {
			e.forgetHostScan(k)
			return &LiveEvent{
				Type:      "client_moved",
				Severity:  "medium",
				Host:      cl.DisplayName(),
				IP:        cl.PrimaryIP(),
				SubjectID: hostEntityID(cl),
				Summary:   fmt.Sprintf("%s changed (%s/%s -> %s/%s)", cl.DisplayName(), prev.PrimaryIP(), fallbackVLAN(prev.NetworkName), cl.PrimaryIP(), fallbackVLAN(cl.NetworkName)),
			}
		}
		if first {
			ips := slices.Sorted(maps.Keys(e.ipv4ByMAC[k].seen))
			notice = &LiveEvent{
				Type:      "client_multi_ip",
				Severity:  "info",
				Host:      cl.DisplayName(),
				IP:        cl.PrimaryIP(),
				SubjectID: hostEntityID(cl),
				Summary:   fmt.Sprintf("%s is sharing multiple IPv4 addresses on %s (%s). Repeated move alerts and rescans are suppressed.", cl.DisplayName(), fallbackVLAN(cl.NetworkName), strings.Join(ips, ", ")),
			}
		}
	}
	if hp, ok := e.profilesByMAC[k]; ok {
		hp.Client = cl
		e.profilesByMAC[k] = hp
	}
	return notice
}

// recordIPv4Change recognizes a bridge only after its MAC returns to a recent
// IPv4 address on the same attachment. Each new address still needs a scan.
// The caller must hold e.mu.
func (e *Engine) recordIPv4Change(k string, prev, cl unifi.Client, now time.Time) (suppress, first bool) {
	prevIP, ip := strings.TrimSpace(prev.IP), strings.TrimSpace(cl.IP)
	prevAddr, _ := netip.ParseAddr(prevIP)
	addr, _ := netip.ParseAddr(ip)
	// Leave grace preserves the old inventory record, but its address predates
	// the disconnect and cannot establish a return on the new connection.
	_, wasMissing := e.missingClients[k]
	attachment := attachmentOf(cl)
	if wasMissing || attachmentOf(prev) != attachment || cl.MAC == "" || !prevAddr.Is4() || !addr.Is4() {
		delete(e.ipv4ByMAC, k)
		return false, false
	}
	h := e.ipv4ByMAC[k]
	if h == nil || h.attachment != attachment {
		h = &clientIPv4History{attachment: attachment, seen: make(map[string]time.Time)}
		if e.ipv4ByMAC == nil {
			e.ipv4ByMAC = make(map[string]*clientIPv4History)
		}
		e.ipv4ByMAC[k] = h
	}
	h.expire(now)
	_, known := h.seen[ip]
	h.seen[prevIP], h.seen[ip] = now, now
	if len(h.seen) > maxClientIPv4s {
		// Resume normal move handling when address churn outgrows a small bridge.
		h.seen = map[string]time.Time{prevIP: now, ip: now}
		clear(h.scans)
		h.lastReturn = time.Time{}
	} else if known {
		first = h.lastReturn.IsZero()
		h.lastReturn = now
		return true, first
	}
	return false, false
}

// hasSibling reports whether the observed address is still a known sibling
// and the live inventory has not assigned it to another client.
func (e *Engine) hasSibling(k string, attachment clientAttachment, ip, sibling string, now time.Time) bool {
	h := e.ipv4ByMAC[k]
	if h == nil || h.attachment != attachment {
		return false
	}
	h.expire(now)
	_, current := h.seen[ip]
	_, observed := h.seen[sibling]
	return current && observed && !h.lastReturn.IsZero() && !slices.ContainsFunc(e.snap.Clients, func(cl unifi.Client) bool {
		return strings.TrimSpace(cl.IP) == sibling && clientKey(cl) != k
	})
}

// forgetHostScan drops the host's profile and findings. Only sibling scans newer
// than the forgotten profile can still recheck its findings. The caller must hold e.mu.
func (e *Engine) forgetHostScan(k string) {
	if h := e.ipv4ByMAC[k]; h != nil {
		at := e.profilesByMAC[k].ScannedAt
		maps.DeleteFunc(h.scans, func(_ netip.Addr, s siblingScan) bool { return !s.at.After(at) })
	}
	delete(e.profilesByMAC, k)
	delete(e.findingsByMAC, k)
	delete(e.inconclusiveByMAC, k)
}

// storeHostScan accepts results for the current address or a confirmed sibling
// on the same attachment. ScannedAt prevents an older scan from replacing one
// that started more recently. An empty or partial scan of a different sibling
// cannot clear findings on the observed endpoint. An inconclusive check on the
// same endpoint keeps its earlier evidence. Without that evidence, a recent stored
// key can still suppress checks it supersedes. The caller holds recomputeMu and e.mu
// and looks up cur by k in the active snapshot.
func (e *Engine) storeHostScan(k string, cur unifi.Client, hp probe.HostProfile, assessment checks.HostAssessment, now time.Time) bool {
	attachment := attachmentOf(cur)
	if currentIP, scannedIP := cur.PrimaryIP(), hp.Client.PrimaryIP(); currentIP == scannedIP {
		if !sameNetwork(cur, hp.Client) {
			return false
		}
	} else if attachment != attachmentOf(hp.Client) || !e.hasSibling(k, attachment, currentIP, scannedIP, now) {
		return false
	}
	var previous []checks.Finding
	stored := e.prevRiskState.WithRechecks(e.pendingRechecks).RecentFindingKeys(assessment.InconclusiveKeys, hp.EffectiveProbeIP(), now)
	unresolved := make(map[string]bool, len(assessment.InconclusiveKeys))
	for _, key := range assessment.InconclusiveKeys {
		unresolved[key] = true
	}
	if existing, ok := e.profilesByMAC[k]; ok {
		if existing.ScannedAt.After(hp.ScannedAt) {
			return false
		}
		if existing.ProbeIP != hp.ProbeIP && len(e.findingsByMAC[k]) > 0 &&
			e.hasSibling(k, attachment, hp.ProbeIP, existing.ProbeIP, now) {
			if !hp.SweepComplete || len(hp.ConnectOnlyPorts) > 0 {
				return false
			}
			if len(assessment.Findings) == 0 && len(checks.FindingsFromProfiles([]probe.HostProfile{hp}, nil)) == 0 {
				if len(hp.ProbeOptOuts) != 0 || len(hp.RawPrintPorts) != 0 {
					return false
				}
				h := e.ipv4ByMAC[k]
				ip := netip.MustParseAddr(hp.ProbeIP)
				if !hp.ScannedAt.After(h.scans[ip].at) {
					return false
				}
				if h.scans == nil {
					h.scans = make(map[netip.Addr]siblingScan)
				}
				h.scans[ip] = siblingScan{hp.ScannedAt, assessment.InconclusiveKeys}
				return true
			}
			if len(assessment.InconclusiveKeys) > 0 {
				return false
			}
		}
		if ip := hp.EffectiveProbeIP(); ip != "" && ip == existing.ProbeIP && !existing.ScannedAt.IsZero() && sameNetwork(hp.Client, existing.Client) {
			previous = slices.Clone(e.findingsByMAC[k])
			if !hp.SweepComplete {
				previous = mergeHostFindings(previous, checks.FindingsFromProfiles([]probe.HostProfile{existing}, previous))
			}
			previous = slices.DeleteFunc(previous, func(f checks.Finding) bool {
				return risk.FindingExpired(f.ConfirmedAt, now)
			})
			// A completed sweep can resolve a key before publication advances the baseline
			if existing.SweepComplete {
				for key := range unresolved {
					if !e.inconclusiveByMAC[k][key] && !slices.ContainsFunc(e.findingsByMAC[k], func(f checks.Finding) bool { return f.Key() == key }) {
						delete(unresolved, key)
						delete(stored, key)
					}
				}
			}
		}
	}
	findings := assessment.WithPrevious(previous, stored, hp)
	// Keep accepted verdicts even if a poll evicts the profile before publication
	for _, key := range assessment.NegativeKeys {
		e.pendingRechecks = append(e.pendingRechecks, risk.FindingRecheck{Key: key, IP: hp.ProbeIP, At: hp.ScannedAt})
	}
	derived := checks.FindingsFromProfiles([]probe.HostProfile{hp}, findings)
	for _, f := range append(slices.Clip(findings), derived...) {
		if f.RecheckInconclusive || f.IsInventoryOnly() || f.ConfirmedAt.IsZero() || !slices.Contains(f.ObservedIPs, hp.ProbeIP) {
			continue
		}
		e.pendingRechecks = append(e.pendingRechecks, risk.FindingRecheck{Key: f.Key(), IP: hp.ProbeIP, At: f.ConfirmedAt, Seen: cmp.Or(f.EndpointTimes[hp.ProbeIP], f.ConfirmedAt)})
	}
	for _, f := range findings {
		if f.RecheckInconclusive {
			unresolved[f.Key()] = true
		}
	}
	hp.Client = cur
	e.profilesByMAC[k] = hp
	e.findingsByMAC[k] = findings
	if len(unresolved) == 0 {
		delete(e.inconclusiveByMAC, k)
	} else {
		if e.inconclusiveByMAC == nil {
			e.inconclusiveByMAC = make(map[string]map[string]bool)
		}
		e.inconclusiveByMAC[k] = unresolved
	}
	return true
}

// mergeHostFindings retains previous positives that an incomplete assessment cannot resolve.
func mergeHostFindings(prior, current []checks.Finding) []checks.Finding {
	for _, f := range current {
		if i := slices.IndexFunc(prior, func(p checks.Finding) bool { return p.Key() == f.Key() }); i >= 0 {
			prior[i] = f
		} else {
			prior = append(prior, f)
		}
	}
	return prior
}

// sameClientStableIP reports whether a and b have the same primary routing
// identity without treating IPv6 temporary privacy-address rotations on a
// dual-stack or IPv6-only host (where a stable IPv4 or non-link-local IPv6
// address remains present) as a client move.
func sameClientStableIP(a, b unifi.Client) bool {
	ipA := strings.ToLower(strings.TrimSpace(a.IP))
	ipB := strings.ToLower(strings.TrimSpace(b.IP))
	if ipA != ipB {
		return false
	}
	if ipA != "" {
		// Both carry the same IPv4 address; rotating temporary IPv6 privacy
		// addresses on the same VLAN is normal and not a client move.
		return true
	}
	// IPv6-only client: if both snapshots carry non-link-local IPv6 addresses
	// and share at least one stable address, a rotating temporary privacy
	// address (even when listed first by UniFi) is not a client move.
	routableV6 := func(cl unifi.Client) map[netip.Addr]struct{} {
		set := make(map[netip.Addr]struct{}, len(cl.IPv6))
		for _, raw := range cl.IPv6 {
			addr, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if !addr.Is6() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
				continue
			}
			set[addr] = struct{}{}
		}
		return set
	}
	setA := routableV6(a)
	setB := routableV6(b)
	if len(setA) > 0 && len(setB) > 0 {
		for addr := range setA {
			if _, ok := setB[addr]; ok {
				return true
			}
		}
		return false
	}
	return strings.EqualFold(strings.TrimSpace(a.PrimaryIP()), strings.TrimSpace(b.PrimaryIP()))
}

func clientHasIP(cl unifi.Client, target string) bool {
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		return false
	}
	for _, ip := range cl.AllIPs() {
		if strings.ToLower(strings.TrimSpace(ip)) == t {
			return true
		}
	}
	return false
}

// runFullScan fetches the UniFi inventory and publishes the sweep results against
// the latest snapshot. It returns errScanInterruptedByPoll when a controller poll
// interrupts an active sweep.
func (e *Engine) runFullScan(ctx context.Context, reason string) error {
	e.fullScanMu.Lock()
	defer e.fullScanMu.Unlock()

	e.activeScans.Add(1)
	defer e.activeScans.Add(-1)

	isInitial := e.Snapshot().LastFullScanAt.IsZero()
	e.setScanProgress(&ScanProgress{
		Phase:   "topology",
		Label:   "Reading UniFi router, switches, cables & firewall rules...",
		Percent: 5,
		Initial: isInitial,
	})

	e.mu.RLock()
	startGen := e.deltaGen
	gap := e.lastProbeGap
	prevSnapHint := e.snap
	checkHints := e.prevRiskState.CheckPortHints(e.checkList, time.Now())
	missingClients := e.missingClientHistoryLocked()
	lastSwitchPortsOK, lastClientEnrichOK := e.lastSwitchPortsOK, e.lastClientEnrichOK
	var prevSSHKeys map[string]string
	var prevFindings map[string]checks.Severity
	if e.prevRiskState != nil {
		prevSSHKeys = e.prevRiskState.SSHHostKeys
		prevFindings = e.prevRiskState.Findings
	}
	e.mu.RUnlock()

	e.logger.Info("starting full scan", "reason", reason)
	snap, err := e.ctrl.FetchSnapshot(ctx)
	if err != nil {
		e.controllerUnavailable()
		e.setScanProgress(nil)
		return err
	}
	observedAt := time.Now().UTC()
	if !snap.HoneypotSettingsAvailable() {
		e.mu.Lock()
		changed := e.deltaGen == startGen && e.missingProbeSettingsLocked(snap, observedAt)
		e.mu.Unlock()
		if changed {
			e.recomputeAndPublish(ctx, false, nil)
		}
	}
	// Retain known NAT targets for probe planning. Adoption evaluates coverage
	// under the lock against the latest committed poll.
	if prevSnapHint != nil && snap.Visibility != nil && !snap.Visibility.NATRulesAvailable {
		snap.NATRules = slices.Clone(prevSnapHint.NATRules)
	}
	// Plan probes and filter disconnected stations using the same attachments
	// that the report will see if this observation is still current.
	snap.PreserveUnavailableDeviceEnrichment(prevSnapHint, lastSwitchPortsOK, observedAt, 0)
	snap.PreserveUnavailableClientEnrichment(prevSnapHint, lastClientEnrichOK, observedAt, 0, missingClients...)
	preserveUnavailableTelemetry(prevSnapHint, snap)
	netCfg, merged := e.effectiveNetworkConfig(snap)
	currPorts := snapshotPortStates(snap, netCfg)
	snap.Clients = filterOfflineWiredClients(snap.Clients, currPorts)
	totalClients := len(snap.Clients)

	var profiles []probe.HostProfile
	var discovery *probe.LANDiscovery
	e.mu.RLock()
	active := snap.HoneypotSettingsAvailable() && e.lastProbeGap == gap
	honeypots := snap.ActiveHoneypotIPs()
	if active && e.deltaGen != startGen {
		honeypots = append(honeypots, e.snap.ActiveHoneypotIPs()...)
	}
	e.mu.RUnlock()
	if active {
		fp := probe.NewFingerprinter(e.scanPorts, e.cfg.Scan.Concurrency, e.cfg.Scan.Timeout, netCfg.ExcludedSet(), honeypots...)
		fp.SetProbeOptOuts(merged.ProbeOptOutLookup())
		if err := fp.SetSSHKeyAudit(e.cfg.Scan.SSHKeyAudit); err != nil {
			e.logger.Warn("ssh key audit disabled due to key load error", "err", err)
		}
		fp.SetPreviousSSHHostKeys(prevSSHKeys)
		fp.SetAuditedSSHHostKeys(e.auditedSSHHosts)
		fp.DisableSSHAuthProbe = e.cfg.Scan.DisableSSHAuthProbe
		fp.SetInfrastructure(snap.Devices)
		fp.SetAllowedSubnets(snapshotSubnets(snap))
		fp.SetTrustedReflectors(snapshotReflectorIPs(snap))
		fp.SetHostPortHints(checks.PlanHostPorts(snap.Clients, e.checkList, snap.PortHintsByIP()))
		fp.CheckPortHints = checkHints
		fp.SetProgressFunc(func(phase string, done, total int, host string) {
			switch phase {
			case "discovery":
				e.setScanProgress(&ScanProgress{
					Phase:   "discovery",
					Label:   "Listening for local service announcements (mDNS & UPnP)…",
					Total:   total,
					Percent: 10,
					Initial: isInitial,
				})
			case "probing":
				pct := 14
				if total > 0 {
					pct = 14 + (done*32)/total
				}
				e.setScanProgress(&ScanProgress{
					Phase:       "probing",
					Label:       fmt.Sprintf("Probing devices for open ports (%d of %d)…", done, total),
					Completed:   done,
					Total:       total,
					CurrentHost: host,
					Percent:     pct,
					Initial:     isInitial,
				})
			case "fingerprinting":
				pct := 46
				label := "Identifying services across discovered ports…"
				if total > 0 {
					pct = 46 + (done*18)/total
					label = fmt.Sprintf("Identifying services across discovered ports (%d of %d)…", done, total)
				}
				e.setScanProgress(&ScanProgress{
					Phase:       "fingerprinting",
					Label:       label,
					Completed:   done,
					Total:       total,
					CurrentHost: host,
					Percent:     pct,
					Initial:     isInitial,
				})
			case "fingerprinting-fallback":
				pct := 64
				label := "Checking unclassified open ports…"
				if total > 0 {
					pct = 64 + (done*4)/total
					label = fmt.Sprintf("Checking unclassified open ports (%d of %d)…", done, total)
				}
				e.setScanProgress(&ScanProgress{
					Phase:       "fingerprinting-fallback",
					Label:       label,
					Completed:   done,
					Total:       total,
					CurrentHost: host,
					Percent:     pct,
					Initial:     isInitial,
				})
			}
		})
		profiles = fp.FingerprintAll(ctx, snap.Clients)
		discovery = fp.Discovery()
	}

	// Run active and passive checks once per full scan on deep-cloned enriched
	// profiles and cache per-host results so subsequent topology/policy-only
	// recomputations require ZERO device network I/O.
	checkList := e.checkList
	if !active {
		checkList = checks.ObservationChecks(checkList)
		excluded, honeypots := netCfg.ExcludedSet(), snap.ActiveHoneypotIPs()
		for _, cl := range snap.Clients {
			if probe.ClientExclusionReason(cl, excluded, honeypots) == "" {
				profiles = append(profiles, probe.HostProfile{Client: cl})
			}
		}
	}
	enriched := make([]probe.HostProfile, len(profiles))
	for i, hp := range profiles {
		enriched[i] = hp.Clone()
	}
	// Checks read only profile enrichment. Each report applies the site supplement to
	// its own copy, since this snapshot becomes the baseline for grace and drift checks.
	attachConfiguredEnrichments(nil, enriched, netCfg)
	runner := checks.NewRunner(checkList, e.cfg.Scan.Concurrency)
	runner.SetPreviousFindings(prevFindings)
	runner.SetProgressFunc(func(done, total int, host string) {
		pct := 68
		if total > 0 {
			pct = 68 + (done*26)/total
		}
		e.setScanProgress(&ScanProgress{
			Phase:       "checks",
			Label:       fmt.Sprintf("Running read-only security checks (%d of %d)…", done, total),
			Completed:   done,
			Total:       total,
			CurrentHost: host,
			Percent:     pct,
			Initial:     isInitial,
		})
	})
	e.setScanProgress(&ScanProgress{
		Phase:   "checks",
		Label:   fmt.Sprintf("Running read-only security checks (0 of %d)…", len(enriched)),
		Total:   len(enriched),
		Percent: 68,
		Initial: isInitial,
	})
	assessments := runner.AssessAll(ctx, enriched)
	if ctx.Err() != nil {
		e.setScanProgress(nil)
		return ctx.Err()
	}

	e.setScanProgress(&ScanProgress{
		Phase:     "evaluating",
		Label:     "Evaluating firewall isolation, risk & security bugs (CVEs)...",
		Completed: totalClients,
		Total:     totalClients,
		Percent:   96,
		Initial:   isInitial,
	})

	// Register this scan's events with its adoption so shutdown can flush them
	e.recomputeMu.Lock()
	defer e.recomputeMu.Unlock()
	if ctx.Err() != nil {
		e.setScanProgress(nil)
		return ctx.Err()
	}
	var scanExtraEvents []LiveEvent
	e.mu.Lock()
	adopted := e.deltaGen == startGen
	if adopted {
		// No live delta arrived while the full scan ran; preserve any telemetry
		// feeds that transiently failed and adopt the full snapshot cleanly.
		incompletePolicy := !snap.SwitchACLTableAvailable() || !snap.NetworkConfigAvailable() || snap.Visibility != nil && !snap.Visibility.GatewayPoliciesAvailable
		e.adoptSnapshotLocked(snap, observedAt)
		if incompletePolicy {
			currPorts = snapshotPortStates(snap, netCfg)
		}
		scanExtraEvents = append(scanExtraEvents, e.updateForwardBaseline(snap)...)
		if event := e.updatePolicyBaseline(snap); event != nil {
			scanExtraEvents = append(scanExtraEvents, *event)
		}
		portEvents, _ := updatePortConfigs(e.lastPorts, currPorts)
		scanExtraEvents = append(scanExtraEvents, portEvents...)
		e.lastPorts = currPorts
	} else if e.snap == nil {
		e.scanProgress = nil
		e.mu.Unlock()
		return errors.New("controller inventory unavailable during full scan")
	} else if snap.HoneypotSettingsAvailable() && gap != e.lastProbeGap {
		e.scanProgress = nil
		e.mu.Unlock()
		return errScanInterruptedByPoll
	}
	activeByKey := make(map[string]unifi.Client, len(e.snap.Clients))
	for _, cl := range e.snap.Clients {
		activeByKey[clientKey(cl)] = cl
	}
	now := time.Now().UTC()
	if adopted {
		// An adopted snapshot may be the only observation of a move or bounce
		// between polls. Its host probes have already run for these addresses.
		if prevSnapHint != nil {
			for _, prev := range prevSnapHint.Clients {
				k := clientKey(prev)
				if cur, active := activeByKey[k]; active {
					if ev := e.updateClientAddress(k, prev, cur, observedAt); ev != nil {
						scanExtraEvents = append(scanExtraEvents, *ev)
					}
				}
			}
		}
		// Evict absent wired clients immediately and wireless clients whose
		// leave-grace window has elapsed, while keeping briefly dozing/roaming
		// Wi-Fi clients intact across full-scan adoption.
		for k, mc := range e.missingClients {
			if cur, stillActive := activeByKey[k]; stillActive {
				if ev := e.updateClientAddress(k, mc.client, cur, observedAt); ev != nil {
					scanExtraEvents = append(scanExtraEvents, *ev)
				}
				delete(e.missingClients, k)
				continue
			}
			if !mc.client.IsWired && now.Sub(mc.since) < defaultLeaveGrace {
				continue
			}
			delete(e.missingClients, k)
			e.forgetHostScan(k)
			mcIP := mc.client.PrimaryIP()
			scanExtraEvents = append(scanExtraEvents, LiveEvent{
				Type:      "client_left",
				Severity:  "info",
				Host:      mc.client.DisplayName(),
				IP:        mcIP,
				SubjectID: hostEntityID(mc.client),
				Summary:   fmt.Sprintf("%s left %s (%s)", mc.client.DisplayName(), fallbackVLAN(mc.client.NetworkName), mcIP),
			})
		}
		for k := range e.profilesByMAC {
			if _, stillActive := activeByKey[k]; !stillActive {
				if _, inGrace := e.missingClients[k]; inGrace {
					continue
				}
				e.forgetHostScan(k)
			}
		}
		for k := range e.findingsByMAC {
			if _, stillActive := activeByKey[k]; !stillActive {
				if _, inGrace := e.missingClients[k]; inGrace {
					continue
				}
				e.forgetHostScan(k)
			}
		}
	}
	// Use the live inventory for pruning even when a poll superseded this scan.
	for k, h := range e.ipv4ByMAC {
		h.expire(now)
		if cur, active := activeByKey[k]; !active || attachmentOf(cur) != h.attachment || len(h.seen) == 0 {
			delete(e.ipv4ByMAC, k)
		}
	}
	for i, hp := range profiles {
		k := clientKey(hp.Client)
		cur, present := activeByKey[k]
		if !present {
			continue
		}
		if active {
			e.storeHostScan(k, cur, hp, assessments[i], now)
		} else if adopted && cur.PrimaryIP() == hp.Client.PrimaryIP() && sameNetwork(cur, hp.Client) {
			// An inventory observation can add positive evidence, not clear an active finding
			if _, ok := e.profilesByMAC[k]; !ok {
				e.profilesByMAC[k] = hp
			}
			e.findingsByMAC[k] = mergeHostFindings(e.findingsByMAC[k], assessments[i].Findings)
		}
	}
	e.lastScanError = ""
	if discovery != nil {
		e.lastDiscovery = discovery
		e.lastDiscoveryAt = time.Now().UTC()
	}
	e.mu.Unlock()

	e.publishLatest(ctx, true, scanExtraEvents)
	if e.stopping {
		return context.Canceled
	}

	e.emit(LiveEvent{
		Type:     "scan_complete",
		Severity: "info",
		Summary:  scanCompleteSummary(reason, e.Snapshot()),
	})
	return nil
}

// scanCompleteSummary counts individual CVEs within each product rollup.
func scanCompleteSummary(reason string, snap StateSnapshot) string {
	clients, findings := snap.Report.ClientCount, len(snap.Report.Findings)
	var exact int
	for _, product := range snap.ExactCVEs {
		exact += product.TotalCVEs
	}
	return fmt.Sprintf("Full scan complete (%s): %d client%s, %d finding%s, %d exact CVE%s",
		reason, clients, pluralS(clients), findings, pluralS(findings), exact, pluralS(exact))
}

// projectSiblingProbeIPs updates the evaluation copy of the inventory and returns the
// projected addresses and their earliest expiry. An empty entry withholds an ambiguous
// address or one no longer in the host's history.
func (e *Engine) projectSiblingProbeIPs(clients []unifi.Client, now time.Time) (map[string]string, time.Time) {
	siblings := make(map[string]string)
	owners := make(map[string]string)
	claim := func(ip, key string) {
		if owner, ok := owners[ip]; ok && owner != key {
			owners[ip] = ""
		} else {
			owners[ip] = key
		}
	}
	for _, cl := range clients {
		k := clientKey(cl)
		current := strings.TrimSpace(cl.IP)
		if current == "" {
			continue
		}
		claim(current, k)
		hp := e.profilesByMAC[k]
		ip := hp.ProbeIP
		if cl.MAC == "" || ip == "" || ip == current || attachmentOf(cl) != attachmentOf(hp.Client) {
			continue
		}
		observed, _ := netip.ParseAddr(ip)
		inventory, _ := netip.ParseAddr(current)
		if observed.Is4() && inventory.Is4() {
			h := e.ipv4ByMAC[k]
			if h == nil || h.attachment != attachmentOf(cl) || now.Sub(h.seen[ip]) > ipv4FlapWindow {
				siblings[k] = ""
				continue
			}
			siblings[k] = ip
			claim(ip, k)
		}
	}
	var earliest time.Time
	for i, cl := range clients {
		k := clientKey(cl)
		ip := siblings[k]
		if ip == "" {
			continue
		}
		if owners[ip] != k {
			siblings[k] = ""
		} else if attachmentOf(cl) == attachmentOf(e.profilesByMAC[k].Client) {
			clients[i].IP = ip
			until := e.ipv4ByMAC[k].seen[ip].Add(ipv4FlapWindow)
			if earliest.IsZero() || until.Before(earliest) {
				earliest = until
			}
		}
	}
	return siblings, earliest
}

// scanEvidence retains the observations from one scan so edits can re-evaluate
// policy without reading controller feeds, enrichment files or CVE shards again.
type scanEvidence struct {
	source, snapshot *unifi.Snapshot
	// projectedUntil limits reuse of sibling addresses between publications.
	projectedUntil        time.Time
	profiles              []probe.HostProfile
	inconclusiveKeys      risk.InconclusiveEndpoints
	coverage              *risk.ProbeCoverage
	findings              []checks.Finding
	sshHostKeys           map[string]string
	deviceChildren        map[string][]probe.ChildDevice
	matches               []cve.Match
	signals               []blast.TargetSignal
	cveLoaded, cveMatched bool
}

// collectScanEvidence takes a private inventory snapshot before enriching the scan.
func (e *Engine) collectScanEvidence() *scanEvidence {
	e.mu.RLock()
	snapPtr := e.snap
	if snapPtr == nil {
		e.mu.RUnlock()
		return nil
	}
	// Shallow-copy Snapshot header so site-supplement enrichment never mutates shared pointers.
	snapCopy := *snapPtr
	snapCopy.Clients = slices.Clone(snapPtr.Clients)
	if snapPtr.Visibility != nil {
		visCopy := *snapPtr.Visibility
		visCopy.MissingFeeds = append([]string(nil), snapPtr.Visibility.MissingFeeds...)
		snapCopy.Visibility = &visCopy
	}
	// Retain briefly sleeping/roaming wireless clients still within their
	// defaultLeaveGrace window so /api/v1/hosts/{id} and the dashboard do not
	// flap them out of existence with transient 404s mid-scan.
	if len(e.missingClients) > 0 {
		seenCl := make(map[string]struct{}, len(snapPtr.Clients))
		for _, cl := range snapPtr.Clients {
			seenCl[clientKey(cl)] = struct{}{}
		}
		for k, mc := range e.missingClients {
			if _, ok := seenCl[k]; !ok {
				snapCopy.Clients = append(snapCopy.Clients, mc.client)
			}
		}
	}
	snap := &snapCopy
	unifi.AssignHostDrawers(snap.Clients)

	// IP-based consumers must resolve the observed endpoint to the same MAC in
	// the inventory, profile and findings. Live rescans still use e.snap.
	siblings, projectedUntil := e.projectSiblingProbeIPs(snap.Clients, time.Now())
	profiles := make([]probe.HostProfile, 0, len(e.profilesByMAC))
	inconclusiveKeys := make(risk.InconclusiveEndpoints)
	var cachedFindings []checks.Finding
	for k, hp := range e.profilesByMAC {
		ip, sibling := siblings[k]
		if sibling {
			if ip == "" {
				continue
			}
			hp.Client.IP = ip
		}
		profiles = append(profiles, hp.Clone())
		for key := range e.inconclusiveByMAC[k] {
			inconclusiveKeys.Add(key, hp.EffectiveProbeIP())
		}
		for _, f := range e.findingsByMAC[k] {
			if sibling {
				f.Client.IP = ip
			}
			cachedFindings = append(cachedFindings, f)
		}
	}
	coverage := risk.ProbedHosts(snapPtr.Clients, profiles)
	coverage.HoldDepartedUntil = e.startedAt.Add(ipv4FlapWindow)
	for _, cl := range snapPtr.Clients {
		if h := e.ipv4ByMAC[clientKey(cl)]; h != nil && h.attachment == attachmentOf(cl) {
			for ip, at := range h.seen {
				coverage.HoldAddressUntil(cl, ip, at.Add(ipv4FlapWindow))
			}
			selected := e.profilesByMAC[clientKey(cl)]
			for ip, scan := range h.scans {
				if ip.String() == selected.ProbeIP && !scan.at.After(selected.ScannedAt) {
					continue
				}
				coverage.ObserveEndpoint(cl, ip, scan.at)
				for _, key := range scan.inconclusive {
					inconclusiveKeys.Add(key, ip.String())
				}
			}
		}
	}
	prevRisk := e.prevRiskState
	cveCache := e.cveCache
	cveIdent := e.cveIdent
	velGen := e.velocityGen
	velMemo := make(map[string]cve.TargetVelocity)
	if !e.velocityMemoAt.IsZero() && time.Since(e.velocityMemoAt) <= time.Hour {
		for k, v := range e.velocityMemo {
			velMemo[k] = v
		}
	}
	e.mu.RUnlock()

	sort.Slice(profiles, func(i, j int) bool {
		return profiles[i].Client.PrimaryIP() < profiles[j].Client.PrimaryIP()
	})
	devChildren := attachConfiguredEnrichments(snap, profiles, e.cfg.Network)

	keys := prevRisk.CompareSSHHostKeys(profiles)
	rawFindings := append([]checks.Finding(nil), cachedFindings...)
	rawFindings = append(rawFindings, checks.FindingsFromProfiles(profiles, rawFindings)...)
	var allCVEMatches []cve.Match
	var targetSignals []blast.TargetSignal
	cveLoaded := false
	cveMatched := false
	if e.demoMode {
		cveLoaded, cveMatched = true, true
		allCVEMatches, targetSignals = e.demoCVEMatches, e.demoSignals
	} else if cveCache != nil && cveIdent != nil {
		cveLoaded = true
		nowVel := time.Now().UTC()
		products := cveIdent.Identify(snap, profiles)
		targetSignals = CollectTargetSignalsCached(cveCache, products, nowVel, velMemo)
		e.mu.Lock()
		if e.velocityGen == velGen && e.cveCache == cveCache {
			e.velocityMemo = velMemo
			if e.velocityMemoAt.IsZero() || nowVel.Sub(e.velocityMemoAt) > time.Hour {
				e.velocityMemoAt = nowVel
			}
		}
		e.mu.Unlock()
		matches, err := cveCache.MatchProducts(products, cve.MatchOptions{
			MinSeverity: checks.SeverityHigh,
		})
		if err == nil {
			// Missing vendor shards yield no matches. Check the cache metadata
			// before treating an empty result as evidence that a CVE cleared.
			_, err = cveCache.Stats()
			cveLoaded = err == nil
		}
		if err != nil {
			e.logger.Warn("failed to match products against local CVE cache; preserving CVE baseline", "err", err)
		} else {
			cveMatched = true
			allCVEMatches = matches
		}
	}
	return &scanEvidence{
		source: snapPtr, snapshot: snap, projectedUntil: projectedUntil, profiles: profiles, coverage: coverage, inconclusiveKeys: inconclusiveKeys,
		sshHostKeys: keys, findings: rawFindings, deviceChildren: devChildren, matches: allCVEMatches, signals: targetSignals,
		cveLoaded: cveLoaded, cveMatched: cveMatched,
	}
}

// recomputeAndPublish merges cached check findings with profile-derived
// findings without issuing any host network I/O, then runs blast-radius risk
// evaluation, CVE rollup, topology construction, and webhook diffing against
// the current in-memory snapshot and host profiles. Any extraEvents (and newly
// detected findings) are broadcast over SSE only after e.current is atomically
// updated so UI clients immediately fetch the fresh snapshot.
func (e *Engine) recomputeAndPublish(ctx context.Context, isFullScan bool, extraEvents []LiveEvent) {
	e.recomputeMu.Lock()
	defer e.recomputeMu.Unlock()
	if ctx.Err() != nil {
		return
	}

	e.publishLatest(ctx, isFullScan, extraEvents)
}

// publishLatest takes the ranking slot before capturing all pending inputs. It enters
// and returns with recomputeMu held. A newer capture can cover a waiting caller.
func (e *Engine) publishLatest(ctx context.Context, isFullScan bool, extraEvents []LiveEvent) {
	e.requested++
	request := e.requested
	e.pendingEvents = append(e.pendingEvents, extraEvents...)
	if isFullScan {
		e.fullScanRequest = request
	}
	// A later poll can move a client off the trusted VLAN that triggered an alert
	if len(extraEvents) != 0 && e.snap != nil && !e.demoMode && e.notifier != nil && e.prevRiskState != nil && (e.baselineComplete || e.fullScanRequest > e.published) {
		netCfg, _ := e.effectiveNetworkConfig(e.snap)
		e.pendingPush = append(e.pendingPush, selectPushWorthyEvents(extraEvents, e.snap, netCfg, e.minNotify)...)
	}
	e.recomputeMu.Unlock()
	e.rankMu.Lock()
	defer e.rankMu.Unlock()
	e.recomputeMu.Lock()
	for !e.stopping && e.published < request {
		e.publishAssessment(ctx, e.collectScanEvidence())
	}
}

// publishAssessment ranks the captured evidence and commits the view, alerts and
// saved baseline. It releases recomputeMu during blast evaluation and returns
// with it held. A ranking superseded meanwhile commits nothing.
func (e *Engine) publishAssessment(ctx context.Context, scan *scanEvidence) {
	capture, extraEvents, pushEvents := e.requested, e.pendingEvents, e.pendingPush
	rechecks := len(e.pendingRechecks)
	isFullScan := e.fullScanRequest > e.published
	var baseNet config.NetworkConfig
	if e.cfg != nil {
		baseNet = e.cfg.Network
	}
	if scan == nil {
		// Edits before the first scan still have a published view and an SSE sequence.
		_, merged := e.effectiveNetworkConfig(nil)
		pm := &PresentationModel{}
		AttachOverrides(pm, nil, baseNet, nil, merged, nil, e.overrides != nil)
		e.mu.Lock()
		e.current.View = pm
		e.lastMerged, e.lastRiskEval = merged, nil
		for _, ev := range extraEvents {
			e.emitLocked(ev)
		}
		e.mu.Unlock()
		e.revision++
		e.published, e.pendingEvents = capture, nil
		return
	}
	e.mu.RLock()
	prevRisk := e.prevRiskState.WithRechecks(e.pendingRechecks)
	baselineReady := e.baselineComplete || isFullScan
	e.mu.RUnlock()

	snap, profiles, rawFindings := scan.snapshot, scan.profiles, scan.findings
	devChildren, coverage := scan.deviceChildren, scan.coverage
	allCVEMatches, targetSignals := scan.matches, scan.signals
	cveMatched, cveLoaded := scan.cveMatched, scan.cveLoaded
	netCfg, merged := e.effectiveNetworkConfig(snap)
	report := risk.Evaluate(snap, rawFindings, netCfg, profiles...)
	report.InconclusiveKeys = scan.inconclusiveKeys
	report.SSHHostKeys = scan.sshHostKeys
	var exactCVEs, potentialCVEs []cve.ProductSummary
	for _, s := range cve.RollupMatches(allCVEMatches) {
		if s.Confidence == cve.ConfidenceExact {
			exactCVEs = append(exactCVEs, s)
		} else {
			potentialCVEs = append(potentialCVEs, s)
		}
	}

	classes := make([]classify.Result, len(snap.Clients))
	var index classify.Results
	if e.classifier != nil {
		classes, index = e.classifier.ClassifyAll(snap, profiles)
	}
	topoModel := topology.Build(snap, classes, netCfg)

	// Build enriched per-client views for the dashboard.
	profileByKey := make(map[string]probe.HostProfile, len(profiles))
	for _, hp := range profiles {
		profileByKey[clientKey(hp.Client)] = hp
	}

	excludedSet := netCfg.ExcludedSet()
	honeypots := snap.ActiveHoneypotIPs()
	sitePrefixes := snapshotSubnets(snap)
	clientViews := make([]ClientView, 0, len(snap.Clients))
	for i, cl := range snap.Clients {
		k := clientKey(cl)
		cv := ClientView{
			Client:      cl,
			Class:       classes[i],
			MaxSeverity: "clean",
		}
		hp, cached := profileByKey[k]
		hasScan := cached && (hp.ProbeIP != "" || !hp.ScannedAt.IsZero())
		if reason := clientSkipReason(cl, excludedSet, sitePrefixes, hasScan, honeypots...); reason != "" {
			cv.Skipped = true
			cv.SkipReason = reason
		} else if cached {
			cv.OpenPorts = hp.OpenPorts
			cv.AssessmentComplete = hp.AssessmentComplete
			if !hp.ScannedAt.IsZero() {
				ts := hp.ScannedAt
				cv.LastScannedAt = &ts
			}
		}
		clientViews = append(clientViews, cv)
	}
	sort.Slice(clientViews, func(i, j int) bool {
		if clientViews[i].Client.NetworkName != clientViews[j].Client.NetworkName {
			return clientViews[i].Client.NetworkName < clientViews[j].Client.NetworkName
		}
		return clientViews[i].Client.PrimaryIP() < clientViews[j].Client.PrimaryIP()
	})

	ctrlHost := e.demoCtrlHost
	if e.cfg != nil && e.cfg.UniFi.URL != "" {
		if u, err := url.Parse(e.cfg.UniFi.URL); err == nil {
			ctrlHost = u.Hostname()
		}
	}
	blastProfiles := AppendDeviceChildProfiles(snap, profiles, devChildren)
	revision := e.revision
	e.recomputeMu.Unlock()
	if e.beforeBlast != nil {
		e.beforeBlast()
	}
	blastRep, infraReps := EvaluateSiteBlast(snap, blastProfiles, rawFindings, report, netCfg, e.checkList, allCVEMatches, targetSignals, ctrlHost)
	e.recomputeMu.Lock()
	if e.stopping || e.revision != revision {
		return
	}
	e.revision++
	// Suppression compacts the action and edge slices and updates node entry exposure.
	// Keep the raw report available to capture a baseline for an already suppressed action.
	evalIn := overrides.EvaluateInput{
		Merged: merged, Snapshot: snap, Profiles: blastProfiles, Findings: rawFindings,
		Report: report, CVEMatches: allCVEMatches, Blast: blastRep,
	}
	if prevRisk != nil {
		evalIn.PrevBaselines, evalIn.KnownOwners = prevRisk.RiskOverrideBaselines, prevRisk.KnownClientIPs
	}
	if len(merged.Risks) > 0 {
		blastRep.Actions = slices.Clone(blastRep.Actions)
		if blastRep.Simulation != nil {
			sim := *blastRep.Simulation
			sim.Edges, sim.Nodes = slices.Clone(sim.Edges), slices.Clone(sim.Nodes)
			blastRep.Simulation = &sim
		}
	}
	riskEval := overrides.EvaluateRisks(evalIn)
	riskEval.ApplyToBlast(&blastRep)

	// Diff against previous baseline for webhook alerting and live finding events
	// ONLY after the initial baseline probe has completed, so restarting `serve`
	// never wipes existing host findings from uniblue-state.json or fires a storm
	// of false "new" alerts. Advance the in-memory and on-disk baseline immediately
	// and dispatch external webhooks asynchronously so a slow or failing webhook
	// never stalls recomputeMu/pollDelta or re-emits finding_new infinitely.
	postEvents := append([]LiveEvent(nil), extraEvents...)
	nextState := prevRisk
	var webhooksToSend []pendingWebhook
	var liveEventsToPush []risk.AlertEvent
	if baselineReady {
		rebaselining := prevRisk.NeedsScoringRebaseline()
		if rebaselining {
			e.logger.Info("upgrading scoring baseline silently", "version", risk.CurrentScoringVersion)
		}
		diff := risk.ComputeDiffWithProbed(prevRisk, snap, report, netCfg, coverage)
		nextState = risk.BuildStateWithPrev(prevRisk, snap, report, netCfg, coverage)
		probedHostKeys := coverage.HostKeys()
		ApplyExactCVEsToDiff(&diff, prevRisk, nextState, snap, probedHostKeys, allCVEMatches, exactCVEs, cveMatched)
		riskEval.SuppressDiff(&diff, nextState, snap)
		nextState.RiskOverrideBaselines = riskEval.NextBaselines
		nextState.Actions, nextState.ActionLastSeen, nextState.ActionPeakAt, nextState.CarriedActions, nextState.ActionAssets, nextState.KnownClientIPs = ApplyBlastActionsToDiff(&diff, prevRisk, snap, blastRep, probedHostKeys, nextState, cveMatched)
		if prevRisk != nil && !rebaselining {
			for _, nf := range diff.NewFindings {
				postEvents = append(postEvents, LiveEvent{
					Type:      "finding_new",
					Severity:  nf.EffectiveSeverity.String(),
					Host:      nf.Client.DisplayName(),
					IP:        nf.Client.PrimaryIP(),
					SubjectID: findingSubjectEntityID(nf, snap),
					Summary:   fmt.Sprintf("New [%s] %s: %s", strings.ToUpper(nf.EffectiveSeverity.String()), nf.CheckID, nf.Title),
				})
			}
		}
		if !e.demoMode && prevRisk != nil && e.notifier != nil {
			if diff.HasAlerts(e.minNotify) {
				diff.Events = append(diff.Events, pushEvents...)
				for _, batch := range notify.SplitCVEs(diff) {
					webhooksToSend = append(webhooksToSend, pendingWebhook{id: notify.NewWebhookID(), site: snap.Site, diff: batch})
				}
			} else if len(pushEvents) > 0 {
				liveEventsToPush = pushEvents
			}
		}
		// Persist any outbound alert batches to disk BEFORE advancing the
		// saved state baseline so a crash or disk write failure never loses
		// an alert. The async drainer starts right after publishing state below.
		webhookPersistOK := true
		if len(webhooksToSend) > 0 {
			if err := e.enqueueWebhooks(ctx, webhooksToSend, false); err != nil {
				webhookPersistOK = false
				nextState = prevRisk.WithPendingResolutions(diff.ResolvedKeys)
				e.logger.Error("failed to persist pending webhooks; retaining previous baseline to prevent alert loss", "err", err)
			}
		}
		if !e.demoMode && webhookPersistOK && e.cfg != nil && e.cfg.State.Path != "" {
			if err := risk.SaveState(e.cfg.State.Path, nextState); err != nil {
				e.logger.Error("failed to persist state baseline", "path", e.cfg.State.Path, "err", err)
			}
		}
	}
	viewModel := BuildPresentationModel(snap, report, netCfg, topoModel, clientViews, exactCVEs, potentialCVEs, profiles)
	AttachDeviceChildren(viewModel, devChildren)
	AttachBlast(viewModel, blastRep, infraReps)
	AttachOverrides(viewModel, snap, baseNet, profiles, merged, riskEval, e.overrides != nil)

	now := time.Now().UTC()
	e.mu.Lock()
	// A concurrent poll may have published newer logs during this assessment.
	// Keep the newer window when its scanner addresses, detections and logged
	// sources still agree with the findings and notes.
	if e.snap != nil && e.snap != scan.source {
		logs := e.snap.SiteLogs()
		if slices.Equal(snap.ScannerIPs, e.snap.ScannerIPs) && risk.CountPostureLogs(report.UniFiPosture.RecentLogs) == risk.CountPostureLogs(logs) {
			report.UniFiPosture.RecentLogs = logs
		}
	}
	if nextState != nil {
		e.prevRiskState = nextState
	}
	e.lastClasses = index
	// Publish the unsuppressed inputs together with the view they produced.
	e.lastScan, e.lastMerged, e.lastRiskEval = scan, merged, riskEval
	e.lastRawBlast, e.lastReport = evalIn.Blast, evalIn.Report
	e.lastBlastProfiles, e.lastRawFindings, e.lastCVEMatches = blastProfiles, rawFindings, allCVEMatches
	lastFull := e.current.LastFullScanAt
	if isFullScan {
		lastFull = now
		e.baselineComplete = true
		e.scanProgress = nil
		e.lastScanError = ""
	}
	eventsCopy := make([]LiveEvent, len(e.events))
	copy(eventsCopy, e.events)
	e.current = StateSnapshot{
		StartedAt:      e.startedAt,
		UpdatedAt:      now,
		LastFullScanAt: lastFull,
		LastScanError:  e.lastScanError,
		EventMode:      e.eventMode,
		Site:           snap.Site,
		ControllerType: snap.ControllerType,
		ScannerIPs:     snap.ScannerIPs,
		CVELoaded:      cveLoaded,
		Report:         report,
		ExactCVEs:      exactCVEs,
		PotentialCVEs:  potentialCVEs,
		Topology:       topoModel,
		Clients:        clientViews,
		Events:         eventsCopy,
		View:           viewModel,
	}
	e.current.ProjectRisks(riskEval)
	for _, ev := range postEvents {
		e.emitLocked(ev)
	}
	e.mu.Unlock()

	if len(webhooksToSend) > 0 {
		e.startWebhookDrainer(ctx)
	} else if len(liveEventsToPush) > 0 {
		e.enqueueLiveEvents(ctx, snap.Site, liveEventsToPush)
	}
	e.published = capture
	e.pendingEvents = slices.Delete(e.pendingEvents, 0, len(extraEvents))
	e.pendingPush = slices.Delete(e.pendingPush, 0, len(pushEvents))
	e.pendingRechecks = slices.Delete(e.pendingRechecks, 0, rechecks)
}

func (e *Engine) pendingWebhooksPath() string {
	if e.cfg == nil {
		return ""
	}
	p := strings.TrimSpace(e.cfg.State.Path)
	if p == "" {
		return ""
	}
	return p + ".pending-webhooks.json"
}

// persistPendingWebhooksLocked atomically writes e.pendingWebhooks to the
// sibling .pending-webhooks.json file (removing the file when the queue empties)
// so unsent alert batches survive daemon restarts. Caller must hold e.webhookMu.
func (e *Engine) persistPendingWebhooksLocked() error {
	path := e.pendingWebhooksPath()
	if path == "" {
		return nil
	}
	if len(e.pendingWebhooks) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			e.logger.Warn("failed to remove empty pending webhooks file", "path", path, "err", err)
			return err
		}
		return nil
	}
	out := make([]persistedWebhook, 0, len(e.pendingWebhooks))
	for _, item := range e.pendingWebhooks {
		out = append(out, persistedWebhook{
			ID:          item.id,
			Site:        item.site,
			Diff:        item.diff,
			Attempts:    item.attempts,
			NextAttempt: item.nextAttempt,
			QueuedAt:    item.queuedAt,
		})
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		e.logger.Error("failed to marshal pending webhooks", "err", err)
		return err
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			e.logger.Error("failed to create pending webhooks directory", "dir", dir, "err", err)
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".pending-webhooks-*.tmp")
	if err != nil {
		e.logger.Error("failed to create pending webhooks temp file", "path", path, "err", err)
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		e.logger.Error("failed to chmod pending webhooks temp file", "path", path, "err", err)
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		cleanup()
		e.logger.Error("failed to write pending webhooks temp file", "path", path, "err", err)
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		e.logger.Error("failed to sync pending webhooks temp file", "path", path, "err", err)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		e.logger.Error("failed to close pending webhooks temp file", "path", path, "err", err)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		e.logger.Error("failed to persist pending webhooks", "path", path, "err", err)
		return err
	}
	return nil
}

// resumePendingWebhooks reloads any undelivered webhook batches saved on disk
// from a prior run, deduplicates them by idempotency ID, enforces the queue
// cap, and starts drainWebhooks if any batches are waiting.
func (e *Engine) resumePendingWebhooks(ctx context.Context) {
	path := e.pendingWebhooksPath()
	var loaded []persistedWebhook
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			if !os.IsNotExist(err) {
				e.logger.Warn("failed to read persisted pending webhooks", "path", path, "err", err)
			}
		} else if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &loaded); err != nil {
				e.logger.Warn("failed to parse persisted pending webhooks", "path", path, "err", err)
			}
		}
	}

	e.webhookMu.Lock()
	defer e.webhookMu.Unlock()
	if len(loaded) > 0 {
		existingIDs := make(map[string]struct{}, len(e.pendingWebhooks))
		for _, item := range e.pendingWebhooks {
			if item.id != "" {
				existingIDs[item.id] = struct{}{}
			}
		}
		now := time.Now().UTC()
		for _, pw := range loaded {
			id := strings.TrimSpace(pw.ID)
			if id == "" {
				id = notify.NewWebhookID()
			}
			if _, dup := existingIDs[id]; dup {
				continue
			}
			queuedAt := pw.QueuedAt
			if queuedAt.IsZero() {
				queuedAt = now
			}
			e.webhookSeq++
			e.pendingWebhooks = append(e.pendingWebhooks, pendingWebhook{
				seq:      e.webhookSeq,
				id:       id,
				site:     pw.Site,
				diff:     pw.Diff,
				attempts: pw.Attempts,
				queuedAt: queuedAt,
			})
			existingIDs[id] = struct{}{}
		}
		if len(e.pendingWebhooks) > maxPendingWebhooks {
			e.pendingWebhooks = e.pendingWebhooks[len(e.pendingWebhooks)-maxPendingWebhooks:]
		}
	}
	if len(e.pendingWebhooks) > 0 && !e.webhookRunning && e.notifier != nil {
		e.webhookRunning = true
		go e.drainWebhooks(ctx)
	}
}

func isLiveEventOnlyDiff(d risk.Diff) bool {
	return len(d.NewActions) == 0 && len(d.EscalatedActions) == 0 &&
		len(d.NewFindings) == 0 &&
		len(d.EscalatedFindings) == 0 &&
		len(d.NewTrustedClients) == 0 &&
		len(d.NewPortForwards) == 0 &&
		len(d.NewCVEs) == 0 &&
		len(d.Events) > 0
}

func isCVEOnlyDiff(d risk.Diff) bool {
	return len(d.NewActions) == 0 && len(d.EscalatedActions) == 0 &&
		len(d.NewFindings) == 0 &&
		len(d.EscalatedFindings) == 0 &&
		len(d.NewTrustedClients) == 0 &&
		len(d.NewPortForwards) == 0 &&
		len(d.Events) == 0 &&
		len(d.NewCVEs) > 0
}

func (e *Engine) enqueueWebhook(ctx context.Context, item pendingWebhook) {
	_ = e.enqueueWebhooks(ctx, []pendingWebhook{item}, true)
}

func (e *Engine) enqueueWebhooks(ctx context.Context, items []pendingWebhook, startDrainer bool) error {
	if len(items) == 0 {
		return nil
	}
	e.webhookMu.Lock()
	defer e.webhookMu.Unlock()
	return e.commitWebhooksLocked(ctx, items, startDrainer)
}

// commitWebhooksLocked stages items (merging any buffered coalesced live events
// into the first batch) and persists the resulting outbox in a single durable
// write. On storage failure, both pendingWebhooks and coalescedEvents remain
// untouched so the caller can retry without losing or duplicating alerts.
func (e *Engine) commitWebhooksLocked(ctx context.Context, items []pendingWebhook, startDrainer bool) error {
	previous, seq := e.pendingWebhooks, e.webhookSeq
	e.pendingWebhooks = append([]pendingWebhook(nil), previous...)
	for i, item := range items {
		if i == 0 && len(e.coalescedEvents) > 0 {
			item.diff.Events = appendUniqueAlertEvents(e.coalescedEvents, item.diff.Events)
		}
		if !e.stageWebhookLocked(item) && i == 0 && len(e.coalescedEvents) != 0 {
			e.pendingWebhooks, e.webhookSeq = previous, seq
			return errors.New("webhook queue has no room for buffered events")
		}
	}
	if err := e.persistPendingWebhooksLocked(); err != nil {
		e.pendingWebhooks, e.webhookSeq = previous, seq
		return err
	}
	if e.coalesceCancel != nil {
		e.coalesceCancel()
		e.coalesceCancel = nil
	}
	e.coalesceGen++
	e.coalescedEvents = nil
	e.coalescedSite = ""
	if startDrainer && !e.webhookRunning && e.notifier != nil {
		e.webhookRunning = true
		go e.drainWebhooks(ctx)
	}
	return nil
}

func (e *Engine) startWebhookDrainer(ctx context.Context) {
	e.webhookMu.Lock()
	if len(e.pendingWebhooks) > 0 && !e.webhookRunning && e.notifier != nil {
		e.webhookRunning = true
		go e.drainWebhooks(ctx)
	}
	e.webhookMu.Unlock()
}

// enqueueWebhookLocked persists a single webhook batch via commitWebhooksLocked.
func (e *Engine) enqueueWebhookLocked(ctx context.Context, item pendingWebhook, startDrainer bool) error {
	return e.commitWebhooksLocked(ctx, []pendingWebhook{item}, startDrainer)
}

// stageWebhookLocked inserts item into the in-memory pendingWebhooks slice
// while enforcing maxPendingWebhooks priority eviction rules and preserving any
// currently in-flight webhook ID at index 0. It reports false when it drops item.
func (e *Engine) stageWebhookLocked(item pendingWebhook) bool {
	if item.id == "" {
		item.id = notify.NewWebhookID()
	}
	if item.queuedAt.IsZero() {
		item.queuedAt = time.Now().UTC()
	}
	if len(e.pendingWebhooks) >= maxPendingWebhooks {
		// Never drop index 0 while drainWebhooks may be actively sending it.
		startIdx := 0
		if e.webhookRunning && len(e.pendingWebhooks) > 1 {
			startIdx = 1
		}
		if isLiveEventOnlyDiff(item.diff) {
			// Prefer merging into an unattempted non-in-flight live-event batch
			// so steady live-event bursts never evict queued diffs and never
			// mutate a batch whose webhook-id was already sent.
			merged := false
			for i := len(e.pendingWebhooks) - 1; i >= startIdx; i-- {
				if e.pendingWebhooks[i].attempts == 0 && isLiveEventOnlyDiff(e.pendingWebhooks[i].diff) && e.pendingWebhooks[i].site == item.site {
					combined := appendUniqueAlertEvents(e.pendingWebhooks[i].diff.Events, item.diff.Events)
					if len(combined) > maxCoalescedEventsPerBatch {
						combined = combined[len(combined)-maxCoalescedEventsPerBatch:]
					}
					e.pendingWebhooks[i].diff.Events = combined
					merged = true
					break
				}
			}
			if merged {
				return true
			}
			// Otherwise evict the oldest non-in-flight live-event batch if one exists;
			// never evict a queued diff/finding batch for a live-event-only batch.
			evictIdx := -1
			for i := startIdx; i < len(e.pendingWebhooks); i++ {
				if isLiveEventOnlyDiff(e.pendingWebhooks[i].diff) {
					evictIdx = i
					break
				}
			}
			if evictIdx < 0 {
				e.logger.Warn("webhook queue full of state-diff alerts; dropping live-event-only batch to preserve queued findings")
				return false
			}
			e.pendingWebhooks = append(e.pendingWebhooks[:evictIdx], e.pendingWebhooks[evictIdx+1:]...)
		} else if isCVEOnlyDiff(item.diff) {
			// Incoming split CVE-only batch: evict a live-event batch first,
			// then an older CVE-only batch, never evicting finding/forward/trusted
			// client batches during a mass CVE update.
			evictIdx := -1
			for i := startIdx; i < len(e.pendingWebhooks); i++ {
				if isLiveEventOnlyDiff(e.pendingWebhooks[i].diff) {
					evictIdx = i
					break
				}
			}
			if evictIdx < 0 {
				for i := startIdx; i < len(e.pendingWebhooks); i++ {
					if isCVEOnlyDiff(e.pendingWebhooks[i].diff) {
						evictIdx = i
						break
					}
				}
			}
			if evictIdx < 0 {
				e.logger.Warn("webhook queue full of higher-priority finding alerts; dropping overflow CVE-only batch")
				return false
			}
			e.pendingWebhooks = append(e.pendingWebhooks[:evictIdx], e.pendingWebhooks[evictIdx+1:]...)
		} else {
			// Incoming finding/forward/trusted-client batch: evict the oldest
			// non-in-flight live-event-only batch first, then CVE-only, else startIdx.
			evictIdx := startIdx
			foundLower := false
			for i := startIdx; i < len(e.pendingWebhooks); i++ {
				if isLiveEventOnlyDiff(e.pendingWebhooks[i].diff) {
					evictIdx = i
					foundLower = true
					break
				}
			}
			if !foundLower {
				for i := startIdx; i < len(e.pendingWebhooks); i++ {
					if isCVEOnlyDiff(e.pendingWebhooks[i].diff) {
						evictIdx = i
						break
					}
				}
			}
			e.pendingWebhooks = append(e.pendingWebhooks[:evictIdx], e.pendingWebhooks[evictIdx+1:]...)
		}
	}
	e.webhookSeq++
	item.seq = e.webhookSeq
	e.pendingWebhooks = append(e.pendingWebhooks, item)
	return true
}

// enqueueLiveEvents buffers high-signal live security events for
// webhookCoalesceWindow so rapid admin/policy edits coalesce into one clean
// webhook delivery, flushing immediately if the window is zero or on shutdown.
func (e *Engine) enqueueLiveEvents(ctx context.Context, site string, events []risk.AlertEvent) {
	if len(events) == 0 || e.notifier == nil {
		return
	}
	e.webhookMu.Lock()
	window := e.webhookCoalesceWindow
	e.coalescedSite = site
	e.coalescedEvents = appendUniqueAlertEvents(e.coalescedEvents, events)
	if window <= 0 {
		if err := e.enqueueWebhookLocked(ctx, pendingWebhook{site: site}, true); err == nil {
			e.webhookMu.Unlock()
			return
		}
		window = time.Second
	}
	if e.coalesceCancel != nil {
		e.webhookMu.Unlock()
		return
	}
	e.coalesceGen++
	gen := e.coalesceGen
	waitCtx, cancel := context.WithCancel(ctx)
	e.coalesceCancel = cancel
	e.webhookMu.Unlock()

	go func() {
		timer := time.NewTimer(window)
		defer timer.Stop()
		defer cancel()
		select {
		case <-timer.C:
			e.flushCoalescedEvents(ctx, gen, true)
		case <-waitCtx.Done():
			// If parent ctx was cancelled (shutdown), persist buffered events to
			// disk without starting a new drainer so restart delivers them.
			if ctx.Err() != nil {
				e.flushCoalescedEvents(ctx, gen, false)
			}
		}
	}()
}

func (e *Engine) flushCoalescedEvents(ctx context.Context, gen uint64, startDrainer bool) {
	e.webhookMu.Lock()
	defer e.webhookMu.Unlock()
	if e.coalesceGen != gen || len(e.coalescedEvents) == 0 {
		return
	}
	e.coalesceCancel = nil
	if err := e.enqueueWebhookLocked(ctx, pendingWebhook{site: e.coalescedSite}, startDrainer); err != nil {
		e.logger.Error("failed to persist buffered webhook events", "err", err)
		if startDrainer && ctx.Err() == nil {
			timer := time.AfterFunc(time.Second, func() { e.flushCoalescedEvents(ctx, gen, ctx.Err() == nil) })
			e.coalesceCancel = func() { timer.Stop() }
		}
	}
}

// splitEventCount strips an existing " (xN)" repetition suffix from a coalesced
// alert summary, returning the base text and its parsed repeat count (default 1).
func splitEventCount(summary string) (string, int) {
	s := strings.TrimSpace(summary)
	if idx := strings.LastIndex(s, " (x"); idx > 0 && strings.HasSuffix(s, ")") {
		numStr := s[idx+3 : len(s)-1]
		if n, err := strconv.Atoi(numStr); err == nil && n > 1 {
			return s[:idx], n
		}
	}
	return s, 1
}

// appendUniqueAlertEvents merges dst and src while collapsing identical
// (type, host, ip, base summary) events into a single entry with an accumulated
// " (xN)" suffix, keeping the highest severity and latest timestamp.
func appendUniqueAlertEvents(dst, src []risk.AlertEvent) []risk.AlertEvent {
	idxByKey := make(map[string]int, len(dst)+len(src))
	counts := make([]int, 0, len(dst)+len(src))
	bases := make([]string, 0, len(dst)+len(src))
	out := make([]risk.AlertEvent, 0, len(dst)+len(src))
	add := func(ev risk.AlertEvent) {
		base, n := splitEventCount(ev.Summary)
		key := ev.Type + "|" + ev.Host + "|" + ev.IP + "|" + base
		if idx, dup := idxByKey[key]; dup {
			counts[idx] += n
			if ev.Severity > out[idx].Severity {
				out[idx].Severity = ev.Severity
			}
			if ev.Time.After(out[idx].Time) {
				out[idx].Time = ev.Time
			}
			out[idx].Summary = fmt.Sprintf("%s (x%d)", bases[idx], counts[idx])
			return
		}
		idxByKey[key] = len(out)
		bases = append(bases, base)
		counts = append(counts, n)
		if n > 1 {
			ev.Summary = fmt.Sprintf("%s (x%d)", base, n)
		} else {
			ev.Summary = base
		}
		out = append(out, ev)
	}
	for _, ev := range dst {
		add(ev)
	}
	for _, ev := range src {
		add(ev)
	}
	return out
}

// ApplyExactCVEsToDiff stores the exact CVE baseline in next and reports new or
// KEV-promoted matches in diff. Callers run it before override and blast suppression,
// which both read diff.NewCVEs. When matching did not run, next keeps the carried
// baseline. An unseeded baseline or a scoring rebaseline fills in without alerts.
func ApplyExactCVEsToDiff(diff *risk.Diff, prev, next *risk.State, snap *unifi.Snapshot, probedHostKeys map[string]struct{}, matches []cve.Match, exactRollups []cve.ProductSummary, matched bool) {
	if !matched {
		return
	}
	var exact []cve.Match
	for _, m := range matches {
		if m.Confidence == cve.ConfidenceExact {
			exact = append(exact, m)
		}
	}
	var alerts []risk.CVEAlert
	alerts, next.ExactCVEs, next.ExactCVELastSeen = diffExactCVEs(prev, snap, probedHostKeys, exact, exactRollups)
	if !prev.NeedsScoringRebaseline() {
		diff.NewCVEs = alerts
	}
}

// diffExactCVEs compares freshly matched exact-version CVEs against the
// previous baseline state, returning newly matched (or newly KEV-promoted)
// CVE alerts, the next persisted ExactCVEs map, and last-seen timestamps.
// Keys are anchored to device MAC addresses when known (falling back to IP
// only when MAC is unavailable) so DHCP renumbering does not cause re-alerts
// while a new host reusing an old IP is alerted cleanly.
func diffExactCVEs(
	prev *risk.State,
	snap *unifi.Snapshot,
	probedHostKeys map[string]struct{},
	exactMatches []cve.Match,
	exactRollups []cve.ProductSummary,
) ([]risk.CVEAlert, map[string]string, map[string]time.Time) {
	now := time.Now().UTC()
	ipToDevKey := make(map[string]string)
	activeKeys := make(map[string]struct{})
	infraKeys := make(map[string]struct{})
	if snap != nil {
		for _, d := range snap.Devices {
			dmac := strings.ToLower(strings.TrimSpace(d.MAC))
			dip := strings.ToLower(strings.TrimSpace(d.IP))
			if dmac != "" {
				activeKeys[dmac] = struct{}{}
				infraKeys[dmac] = struct{}{}
			}
			if dip != "" {
				activeKeys[dip] = struct{}{}
				infraKeys[dip] = struct{}{}
				if dmac != "" {
					ipToDevKey[dip] = dmac
				}
			}
		}
		for _, cl := range snap.Clients {
			cmac := strings.ToLower(strings.TrimSpace(cl.MAC))
			if cmac != "" {
				activeKeys[cmac] = struct{}{}
			}
			for _, ip := range cl.AllIPs() {
				if low := strings.ToLower(strings.TrimSpace(ip)); low != "" {
					activeKeys[low] = struct{}{}
					if cmac != "" {
						ipToDevKey[low] = cmac
					}
				}
			}
		}
	}

	fixedByProd := make(map[string]string, len(exactRollups))
	for _, s := range exactRollups {
		pk := fmt.Sprintf("%s|%s|%s",
			strings.ToLower(strings.TrimSpace(s.Product.HostIP)),
			strings.ToLower(strings.TrimSpace(s.Product.Label)),
			strings.ToLower(strings.TrimSpace(s.Product.Version)),
		)
		if s.MinFixedVersion != "" {
			fixedByProd[pk] = s.MinFixedVersion
		}
	}

	next := make(map[string]string, len(exactMatches))
	nextLastSeen := make(map[string]time.Time, len(exactMatches))
	migratedLegacy := make(map[string]struct{})
	var alerts []risk.CVEAlert
	seeded := prev != nil && prev.ExactCVEs != nil

	for _, m := range exactMatches {
		hostIP := strings.ToLower(strings.TrimSpace(m.Product.HostIP))
		devKey := ipToDevKey[hostIP]
		if devKey == "" {
			devKey = hostIP
		}
		label := strings.ToLower(strings.TrimSpace(m.Product.Label))
		ver := strings.ToLower(strings.TrimSpace(m.Product.Version))
		key := fmt.Sprintf("%s|%s|%s|%s", devKey, label, ver, m.Record.ID)
		legacyKey := fmt.Sprintf("%s|%s|%s|%s", hostIP, label, ver, m.Record.ID)
		status := m.Record.Severity.String()
		if m.Record.KEV {
			status += "|kev"
		}
		next[key] = status
		nextLastSeen[key] = now

		if !seeded {
			continue
		}
		prevStatus, existed := prev.ExactCVEs[key]
		if !existed && legacyKey != key {
			if legStatus, legOK := prev.ExactCVEs[legacyKey]; legOK {
				prevStatus = legStatus
				existed = true
				migratedLegacy[legacyKey] = struct{}{}
			}
		}
		kevPromoted := m.Record.KEV && !strings.HasSuffix(prevStatus, "|kev")
		if existed && !kevPromoted {
			continue
		}
		pk := fmt.Sprintf("%s|%s|%s", hostIP, label, ver)
		alerts = append(alerts, risk.CVEAlert{
			CVEID:           m.Record.ID,
			HostName:        m.Product.HostName,
			HostIP:          m.Product.HostIP,
			VLAN:            m.Product.VLAN,
			Product:         m.Product.Label,
			Version:         m.Product.Version,
			Severity:        m.Record.Severity,
			CVSS:            m.Record.CVSS,
			KEV:             m.Record.KEV,
			WANExposed:      m.Product.WANExposed,
			MinFixedVersion: fixedByProd[pk],
		})
	}

	// Carry forward exact CVE keys for offline/unprobed hosts (up to 7 days)
	// and across brief transient banner misses (up to 2 hours, matching
	// exactCVETransientGrace) so sleeping laptops or flaky probes do not drop
	// and re-alert existing CVEs.
	if seeded {
		for k, v := range prev.ExactCVEs {
			if _, exists := next[k]; exists {
				continue
			}
			if _, migrated := migratedLegacy[k]; migrated {
				continue
			}
			lastSeen := prev.UpdatedAt
			if prev.ExactCVELastSeen != nil {
				if ts, ok := prev.ExactCVELastSeen[k]; ok && !ts.IsZero() {
					lastSeen = ts
				}
			}
			if lastSeen.IsZero() {
				lastSeen = now
			}
			age := now.Sub(lastSeen)
			hostKey, _, _ := strings.Cut(k, "|")
			_, isActive := activeKeys[hostKey]
			_, wasProbed := probedHostKeys[hostKey]
			_, isInfra := infraKeys[hostKey]
			offlineOrUnprobed := !isActive || (probedHostKeys != nil && !wasProbed && !isInfra)
			if (offlineOrUnprobed && age <= exactCVEOfflineTTL) || age <= exactCVETransientGrace {
				next[k] = v
				nextLastSeen[k] = lastSeen
			}
		}
	}

	sort.Slice(alerts, func(i, j int) bool {
		if alerts[i].KEV != alerts[j].KEV {
			return alerts[i].KEV
		}
		if alerts[i].Severity != alerts[j].Severity {
			return alerts[i].Severity > alerts[j].Severity
		}
		if alerts[i].CVSS != alerts[j].CVSS {
			return alerts[i].CVSS > alerts[j].CVSS
		}
		if alerts[i].HostIP != alerts[j].HostIP {
			return alerts[i].HostIP < alerts[j].HostIP
		}
		return alerts[i].CVEID < alerts[j].CVEID
	})
	return alerts, next, nextLastSeen
}

// selectPushWorthyEvents filters live engine events down to high-signal
// security and edge-tamper events worthy of waking an operator or AI agent:
// admin activity, firewall/config drift, internal honeypot hits, physical edge
// tampering (external/unused port link/PoE/config changes and MAC surges),
// evil-twin Wi-Fi SSIDs, and trusted-VLAN wired/Wi-Fi medium swaps.
func selectPushWorthyEvents(events []LiveEvent, snap *unifi.Snapshot, netCfg config.NetworkConfig, minNotify checks.Severity) []risk.AlertEvent {
	if len(events) == 0 {
		return nil
	}
	isSensitivePortSummary := func(summary string) bool {
		low := strings.ToLower(summary)
		return strings.Contains(low, "zone=external") || strings.Contains(low, "zone=unused")
	}
	isTrustedSwap := func(ev LiveEvent) bool {
		if snap == nil {
			return false
		}
		for _, cl := range snap.Clients {
			if (ev.SubjectID != "" && hostEntityID(cl) == ev.SubjectID) ||
				(ev.IP != "" && clientHasIP(cl, ev.IP)) {
				return risk.IsClientOnTrustedVLAN(snap, cl, netCfg)
			}
		}
		return false
	}

	var out []risk.AlertEvent
	for _, ev := range events {
		push := false
		switch ev.Type {
		case "admin_activity", "policy_changed", "config_drift", "honeypot_hit", "wifi_evil_twin", "port_mac_surge":
			push = true
		case "port_poe_tamper":
			push = strings.EqualFold(ev.Severity, "critical") || isSensitivePortSummary(ev.Summary)
		case "port_link_up", "port_link_down", "port_config_changed":
			push = isSensitivePortSummary(ev.Summary)
		case "client_medium_swap":
			push = isTrustedSwap(ev)
		}
		if !push {
			continue
		}
		sev, err := checks.ParseSeverity(ev.Severity)
		if err != nil {
			sev = checks.SeverityMedium
		}
		if sev < minNotify {
			continue
		}
		ts := ev.Time
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		out = append(out, risk.AlertEvent{
			Type:     ev.Type,
			Severity: sev,
			Time:     ts,
			Host:     ev.Host,
			IP:       ev.IP,
			Summary:  ev.Summary,
		})
	}
	return out
}

// drainWebhooks delivers queued webhook batches in FIFO order with exponential
// retry backoff, dropping batches on permanent 4xx errors or after retry/age
// limits and allowing in-flight sends a brief shutdown grace window so
// completed deliveries are removed from disk before exit.
func (e *Engine) drainWebhooks(ctx context.Context) {
	baseDelay := e.webhookRetryBase
	if baseDelay <= 0 {
		baseDelay = 5 * time.Second
	}
	for {
		e.webhookMu.Lock()
		if len(e.pendingWebhooks) == 0 {
			e.webhookRunning = false
			e.webhookMu.Unlock()
			return
		}
		item := e.pendingWebhooks[0]
		e.webhookMu.Unlock()

		if wait := time.Until(item.nextAttempt); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				e.webhookMu.Lock()
				e.webhookRunning = false
				e.webhookMu.Unlock()
				return
			case <-timer.C:
			}
		}
		if ctx.Err() != nil {
			e.webhookMu.Lock()
			e.webhookRunning = false
			e.webhookMu.Unlock()
			return
		}

		// Give an already-started HTTP delivery a brief shutdown grace window so
		// a response completing concurrently with ctx cancellation finishes and
		// removes the batch from disk instead of aborting and resending on restart.
		sendCtx, cancelSend := context.WithCancel(context.Background())
		var graceTimer *time.Timer
		var graceMu sync.Mutex
		stopWatch := context.AfterFunc(ctx, func() {
			graceMu.Lock()
			graceTimer = time.AfterFunc(webhookShutdownGrace, cancelSend)
			graceMu.Unlock()
		})
		err := e.notifier.SendWithID(sendCtx, item.id, item.site, item.diff)
		stopWatch()
		graceMu.Lock()
		if graceTimer != nil {
			graceTimer.Stop()
		}
		graceMu.Unlock()
		cancelSend()

		if err == nil {
			// Always remove a successfully delivered batch even if ctx was
			// cancelled concurrently during shutdown so restart never resends it.
			e.webhookMu.Lock()
			for i := range e.pendingWebhooks {
				if e.pendingWebhooks[i].seq == item.seq {
					e.pendingWebhooks = append(e.pendingWebhooks[:i], e.pendingWebhooks[i+1:]...)
					_ = e.persistPendingWebhooksLocked()
					break
				}
			}
			if ctx.Err() != nil {
				e.webhookRunning = false
				e.webhookMu.Unlock()
				return
			}
			e.webhookMu.Unlock()
			continue
		}
		if ctx.Err() != nil {
			// Leave unsent batches persisted on disk for delivery after restart.
			e.webhookMu.Lock()
			e.webhookRunning = false
			e.webhookMu.Unlock()
			return
		}
		e.webhookMu.Lock()
		idx := -1
		for i := range e.pendingWebhooks {
			if e.pendingWebhooks[i].seq == item.seq {
				idx = i
				break
			}
		}
		var statusErr *notify.HTTPStatusError
		isPermanent := errors.As(err, &statusErr) && statusErr.Permanent()
		isTransient4xx := errors.As(err, &statusErr) && statusErr.TransientClientError()
		if isPermanent {
			e.logger.Error("webhook rejected permanently by receiver; dropping alert batch to prevent queue stall", "status", statusErr.StatusCode, "err", err)
			if idx >= 0 {
				e.pendingWebhooks = append(e.pendingWebhooks[:idx], e.pendingWebhooks[idx+1:]...)
				_ = e.persistPendingWebhooksLocked()
			}
			e.webhookMu.Unlock()
			continue
		}
		item.attempts++
		maxAttempts := maxWebhookRetries
		if isTransient4xx {
			maxAttempts = maxTransient4xxRetries
		}
		expired := item.attempts >= maxAttempts || (!item.queuedAt.IsZero() && time.Since(item.queuedAt) >= maxWebhookAge)
		if expired {
			e.logger.Error("webhook notification failed after retries; dropping alert batch", "attempts", item.attempts, "err", err)
			if idx >= 0 {
				e.pendingWebhooks = append(e.pendingWebhooks[:idx], e.pendingWebhooks[idx+1:]...)
				_ = e.persistPendingWebhooksLocked()
			}
			e.webhookMu.Unlock()
			continue
		}
		shift := item.attempts - 1
		if shift > 10 {
			shift = 10
		}
		delay := baseDelay << shift
		if delay > 5*time.Minute {
			delay = 5 * time.Minute
		}
		item.nextAttempt = time.Now().Add(delay)
		if idx >= 0 {
			e.pendingWebhooks[idx] = item
			_ = e.persistPendingWebhooksLocked()
		}
		e.logger.Error("webhook notification failed; scheduling async retry", "attempt", item.attempts, "retry_in", delay, "err", err)
		e.webhookMu.Unlock()
	}
}

// vpnTelemetryChanged detects updates to Checkup and Blast that can occur without
// a peer event, such as a feed outage or a change to a peer's display name.
func vpnTelemetryChanged(prev, next *unifi.Snapshot) bool {
	if vpnDetailAvailable(prev) != vpnDetailAvailable(next) {
		return true
	}
	a, b := prev.Health, next.Health
	if a == nil || b == nil {
		return a != b
	}
	if a.ActiveVPNUsers != b.ActiveVPNUsers || len(a.VPNConnections) != len(b.VPNConnections) {
		return true
	}
	if slices.Equal(a.VPNConnections, b.VPNConnections) {
		return false
	}
	// The controller can reorder rows and reuse session IDs across VPN protocols.
	counts := make(map[unifi.VPNConnection]int, len(a.VPNConnections))
	for _, peer := range a.VPNConnections {
		counts[peer]++
	}
	for _, peer := range b.VPNConnections {
		if counts[peer] == 0 {
			return true
		}
		counts[peer]--
	}
	return false
}

// missingClientHistoryLocked copies the stations in leave grace so a full scan
// can use their last observations after releasing e.mu.
func (e *Engine) missingClientHistoryLocked() []unifi.Client {
	clients := make([]unifi.Client, 0, len(e.missingClients))
	for _, mc := range e.missingClients {
		clients = append(clients, mc.client)
	}
	return clients
}

// adoptSnapshotLocked retains complete observations during short outages and
// reports changes to network configuration or coverage that need a fresh report.
// The caller holds e.mu so a concurrent scan cannot replace the baseline.
func (e *Engine) adoptSnapshotLocked(next *unifi.Snapshot, now time.Time) bool {
	switchPortsOK := next.PreserveUnavailableDeviceEnrichment(e.snap, e.lastSwitchPortsOK, now, 0)
	clientEnrichOK := next.PreserveUnavailableClientEnrichment(e.snap, e.lastClientEnrichOK, now, 0, e.missingClientHistoryLocked()...)
	e.lastNATOK = next.PreserveUnavailableNAT(e.snap, e.lastNATOK, now)
	e.lastPolicyOK = next.PreserveUnavailableGatewayPolicies(e.snap, e.lastPolicyOK, now)
	e.lastACLOK = next.PreserveUnavailableSwitchACLs(e.snap, e.lastACLOK, now, 0)
	if !next.Visibility.MissingFeed("rogue-aps") {
		e.lastRogueAPsOK = cmp.Or(next.CollectedAt, now)
	} else if e.snap != nil && now.Before(e.lastRogueAPsOK.Add(15*time.Minute)) {
		next.RogueAPs = e.snap.RogueAPs
	}
	preserveUnavailableTelemetry(e.snap, next)
	hadNetworks := e.snap != nil && (e.snap.NetworkConfigAvailable() || !e.lastNetworkOK.IsZero())
	e.lastNetworkOK = next.PreserveUnavailableNetworks(e.snap, e.lastNetworkOK, now, 0)
	hasNetworks := !e.lastNetworkOK.IsZero()
	radioIDs := func(radios []unifi.RogueAP) map[[2]string]int {
		ids := make(map[[2]string]int, len(radios))
		for _, radio := range radios {
			ids[[2]string{radio.BSSID, radio.ESSID}]++
		}
		return ids
	}
	// Expiry or first recovery can change port and peer findings even if every
	// Integration inventory row still has the same identity and device state.
	changed := e.snap != nil && (switchPortsOK.IsZero() != e.lastSwitchPortsOK.IsZero() || clientEnrichOK.IsZero() != e.lastClientEnrichOK.IsZero() ||
		next.SwitchACLTableAvailable() != e.snap.SwitchACLTableAvailable() || hadNetworks != hasNetworks ||
		!maps.Equal(radioIDs(next.RogueAPs), radioIDs(e.snap.RogueAPs)) ||
		next.PolicySelectorsAvailable() != e.snap.PolicySelectorsAvailable() ||
		next.SecuritySettings.ReportsUPnP() != e.snap.SecuritySettings.ReportsUPnP() ||
		next.SecuritySettings.GuestAccessExpired() != e.snap.SecuritySettings.GuestAccessExpired() ||
		next.SecuritySettings.ReportsSSH() != e.snap.SecuritySettings.ReportsSSH() ||
		next.SecuritySettings != nil && e.snap.SecuritySettings != nil && (next.SecuritySettings.SSHPasswordAuthKnown != e.snap.SecuritySettings.SSHPasswordAuthKnown ||
			next.SecuritySettings.SwitchIsolationUnavailable != e.snap.SecuritySettings.SwitchIsolationUnavailable) ||
		next.SwitchACLCoverage != nil && e.snap.SwitchACLCoverage != nil && *next.SwitchACLCoverage != *e.snap.SwitchACLCoverage)
	e.lastSwitchPortsOK, e.lastClientEnrichOK = switchPortsOK, clientEnrichOK
	if next.NetworkConfigAvailable() {
		changed = e.networkBaseline.update(networksConfigSignature(next.Networks)) || changed
	}
	if vpnDetailAvailable(next) {
		e.lastCompleteVPN = next.Health
		e.lastCompleteVPNAt = now
	} else if now.Sub(e.lastCompleteVPNAt) < 15*time.Minute {
		preserveVPNHealth(e.lastCompleteVPN, next)
	}
	if next.HoneypotSettingsAvailable() {
		e.probeBlocked = next.Visibility.MissingFeed("client-enrichment")
		e.resumeParkedScansLocked()
	} else {
		changed = e.missingProbeSettingsLocked(next, now) || changed
	}
	e.snap = next
	return changed
}

// preserveVPNHealth keeps a complete peer list while allowing the current health
// feed to report a higher count or a change in WAN status.
func preserveVPNHealth(prev *unifi.SystemHealth, next *unifi.Snapshot) {
	if prev == nil || (len(prev.VPNConnections) == 0 && prev.ActiveVPNUsers == 0) {
		return
	}
	if next.Health == nil {
		next.Health = &unifi.SystemHealth{}
	}
	next.Health.VPNConnections = slices.Clone(prev.VPNConnections)
	next.Health.ActiveVPNUsers = max(next.Health.ActiveVPNUsers, prev.ActiveVPNUsers, len(next.Health.VPNConnections))
}

// preserveUnavailableTelemetry retains classic port forwards, settings, WLANs, logs
// and profile-governed switch port fields across outages. Direct port changes stay visible.
func preserveUnavailableTelemetry(prevSnap, nextSnap *unifi.Snapshot) {
	if nextSnap == nil || nextSnap.Visibility == nil {
		return
	}
	if nextSnap.Visibility.MissingFeed("system-logs") {
		var retained []unifi.ControllerLogEvent
		if prevSnap != nil {
			retained = prevSnap.RecentLogs
		}
		nextSnap.RecentLogs = mergePartialSystemLogs(nextSnap.RecentLogs, retained, cmp.Or(nextSnap.CollectedAt, time.Now()))
	}
	if prevSnap == nil {
		return
	}
	nextSnap.PreserveUnavailablePortForwards(prevSnap)
	nextSnap.PreserveUnavailableUPnP(prevSnap)
	nextSnap.PreserveUnavailablePolicySettings(prevSnap, 0)
	if !nextSnap.Visibility.WLANsAvailable {
		nextSnap.WLANs = slices.Clone(prevSnap.WLANs)
	}
	preserveUnavailablePortProfiles(prevSnap, nextSnap)
}

// systemLogLimit covers two endpoints of ten 50-row pages each.
const systemLogLimit = 1000

// mergePartialSystemLogs keeps the last rows of a failed log endpoint beside the rows a
// partial poll returned, since a failed fetch does not show that older alerts expired.
// Fresh details win for a repeated event ID, rows without an ID or older than 24h drop,
// and the newest systemLogLimit rows remain.
func mergePartialSystemLogs(fresh, retained []unifi.ControllerLogEvent, now time.Time) []unifi.ControllerLogEvent {
	cutoff := now.Add(-24 * time.Hour)
	seen := make(map[string]bool)
	var merged []unifi.ControllerLogEvent
	for _, window := range [][]unifi.ControllerLogEvent{fresh, retained} {
		start := len(merged)
		for _, ev := range window {
			if ev.ID == "" || seen[ev.ID] || ev.Timestamp.Before(cutoff) {
				continue
			}
			seen[ev.ID] = true
			merged = append(merged, ev)
			if len(merged)-start == systemLogLimit {
				break
			}
		}
	}
	slices.SortStableFunc(merged, func(a, b unifi.ControllerLogEvent) int { return b.Timestamp.Compare(a.Timestamp) })
	if len(merged) > systemLogLimit {
		merged = slices.Delete(merged, systemLogLimit, len(merged))
	}
	return merged
}

// preserveUnavailablePortProfiles fills missing profile fields before switch
// port states are compared or used to filter offline wired clients.
func preserveUnavailablePortProfiles(prevSnap, nextSnap *unifi.Snapshot) {
	if prevSnap == nil || nextSnap == nil || nextSnap.Visibility == nil || nextSnap.Visibility.MissingFeed("switch-ports") {
		return
	}
	if !nextSnap.Visibility.PortProfilesAvailable && len(prevSnap.Devices) > 0 && len(nextSnap.Devices) > 0 {
		prevPorts := make(map[string]unifi.SwitchPort)
		for _, d := range prevSnap.Devices {
			dmac := strings.ToLower(strings.TrimSpace(d.MAC))
			for _, p := range d.Ports {
				prevPorts[portKey(dmac, p.PortIdx)] = p
			}
		}
		for di := range nextSnap.Devices {
			dmac := strings.ToLower(strings.TrimSpace(nextSnap.Devices[di].MAC))
			for pi := range nextSnap.Devices[di].Ports {
				p := &nextSnap.Devices[di].Ports[pi]
				if old, ok := prevPorts[portKey(dmac, p.PortIdx)]; ok {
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

// emit records ev in the recent history buffer and fans it out to all SSE clients.
func (e *Engine) emit(ev LiveEvent) {
	e.mu.Lock()
	e.emitLocked(ev)
	e.mu.Unlock()
}

// logGroup groups policy hits by rule and scanner hits by LAN destination.
type logGroup struct {
	kind, source, detail, summary string
}

// logGroup identifies repetitions without merging unrelated router events.
func (ev LiveEvent) logGroup() logGroup {
	normIP := func(raw string) string {
		if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
			return a.Unmap().String()
		}
		return strings.TrimSpace(raw)
	}
	source := normIP(ev.IP)
	if source == "" {
		source = strings.TrimSpace(ev.Host)
	}
	key := logGroup{kind: ev.Type, source: source, detail: ev.Policy}
	if ev.Type == "scanner_ips_blocked" {
		key.detail = normIP(ev.DstIP)
	} else if key.source == "" || key.detail == "" {
		key.summary = ev.Summary
	}
	return key
}

// mergeLogHits retains the latest description even when a poll delivers hits newest first.
func mergeLogHits(a, b LiveEvent) LiveEvent {
	if b.Time.After(a.Time) {
		a, b = b, a
	}
	first := b.FirstHit
	if first.IsZero() {
		first = b.Time
	}
	if a.FirstHit.IsZero() || first.Before(a.FirstHit) {
		a.FirstHit = first
	}
	a.Count = max(1, a.Count) + max(1, b.Count)
	return a
}

// emitLocked publishes a new immutable history before broadcasting its sequence number.
// Moving an updated log group to the front keeps SSE replay in sequence order.
func (e *Engine) emitLocked(ev LiveEvent) {
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	history := e.events
	if ev.Type == "firewall_block" || ev.Type == "scanner_ips_blocked" {
		key := ev.logGroup()
		for i, prev := range history {
			if prev.logGroup() == key {
				ev = mergeLogHits(ev, prev)
				history = slices.Concat(history[:i], history[i+1:])
				break
			}
		}
	}
	ev.ID = e.eventSeq.Add(1)
	e.events = append([]LiveEvent{ev}, history...)
	if len(e.events) > maxEventHistory {
		e.events = e.events[:maxEventHistory]
	}
	e.current.Events = e.events

	e.subMu.Lock()
	for ch := range e.subscribers {
		select {
		case ch <- ev:
		default:
		}
	}
	e.subMu.Unlock()
}

// clientKey keeps host evidence attached across address changes. A record without a MAC
// falls back to its canonical primary address, so IPv6-only clients keep separate keys.
func clientKey(cl unifi.Client) string {
	if cl.MAC != "" {
		return config.CanonicalMAC(cl.MAC)
	}
	ip := cl.PrimaryIP()
	if addr := serviceAddr(ip); addr.IsValid() {
		return addr.String()
	}
	return ip
}

// attachConfiguredEnrichments merges any owner-provided read-only bridge/NVR
// inventories, passive flow records, and site supplement telemetry without
// network I/O, recording any load errors into snap.Visibility.MissingFeeds.
// Children owned by UniFi infrastructure devices (e.g., UDM Pro / UNVR Protect)
// are returned keyed by lowercase UniFi device MAC.
func attachConfiguredEnrichments(snap *unifi.Snapshot, profiles []probe.HostProfile, netCfg config.NetworkConfig) map[string][]probe.ChildDevice {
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
					devChildren[mac] = append(devChildren[mac], list...)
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

func fallbackVLAN(name string) string {
	if name == "" {
		return "unknown VLAN"
	}
	return name
}

// peerContainmentApplies limits roam-triggered recomputes to networks whose
// peer verdicts depend on the clients sharing an AP or SSID.
func peerContainmentApplies(matrix *risk.IsolationMatrix, cl unifi.Client) bool {
	return matrix != nil && slices.ContainsFunc(matrix.Containment, func(n risk.NetworkContainment) bool {
		return (unifi.Network{ID: n.NetworkID, Name: n.NetworkName}).MatchesIdentity(cl.NetworkID, cl.NetworkName)
	})
}

// equalBool distinguishes an omitted inventory flag from an explicit false.
func equalBool(a, b *bool) bool {
	return a == b || a != nil && b != nil && *a == *b
}

// deviceInventoryChanged refreshes posture when a device joins, leaves, or changes state.
func deviceInventoryChanged(prev, next []unifi.Device) bool {
	if len(prev) != len(next) {
		return true
	}
	byID := make(map[string]unifi.Device, len(prev))
	for _, d := range prev {
		byID[firstStr(d.MAC, d.ID, d.Name)] = d
	}
	for _, d := range next {
		old, ok := byID[firstStr(d.MAC, d.ID, d.Name)]
		if !ok || old.State != d.State || !equalBool(old.Adopted, d.Adopted) || old.Model != d.Model || old.Type != d.Type {
			return true
		}
	}
	return false
}

// wanScopeChanged detects changes to reachability that leave forwarding rules intact.
func wanScopeChanged(prev, next *unifi.Snapshot) bool {
	health := func(s *unifi.Snapshot) *unifi.SystemHealth {
		if s.Health != nil {
			return s.Health
		}
		return &unifi.SystemHealth{}
	}
	a, b := health(prev), health(next)
	return a.WANIP != b.WANIP || !slices.Equal(a.WANInterfaces, b.WANInterfaces)
}

// portForwardSignature includes every normalized field and ignores controller row order.
func portForwardSignature(pfs []unifi.PortForward) string {
	parts := make([]string, 0, len(pfs))
	for _, pf := range pfs {
		data, _ := json.Marshal(pf)
		parts = append(parts, string(data))
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}

// updateForwardBaseline compares each available feed to its own last successful
// observation so a denial cannot remove a rule or hide edits on the other feed.
func (e *Engine) updateForwardBaseline(s *unifi.Snapshot) []LiveEvent {
	if e.lastForwards == nil {
		e.lastForwards = make(map[string][]unifi.PortForward)
	}
	all := s.AllWANForwards()
	var events []LiveEvent
	v := s.Visibility
	for _, feed := range []struct {
		kind      string
		rules     []unifi.PortForward
		available bool
	}{
		{"port-forward", s.PortForwards, v == nil || v.PortForwardsAvailable},
		{"dnat", all[len(s.PortForwards):], v == nil || v.NATRulesAvailable},
	} {
		kind, rules := feed.kind, feed.rules
		if !feed.available {
			continue
		}
		prev, initialized := e.lastForwards[kind]
		if initialized && portForwardSignature(prev) == portForwardSignature(rules) {
			continue
		}
		e.lastForwards[kind] = slices.Clone(rules)
		if !initialized {
			continue
		}
		events = append(events, LiveEvent{Type: "policy_changed", Severity: "high", Summary: "WAN forwarding rules changed"})
		enabled := func(rows []unifi.PortForward) map[string]unifi.PortForward {
			out := make(map[string]unifi.PortForward)
			for _, pf := range rows {
				if pf.Enabled {
					out[firstStr(pf.ID, risk.PortForwardKey(pf))] = pf
				}
			}
			return out
		}
		old, current := enabled(prev), enabled(rules)
		for _, change := range []struct {
			verb        string
			from, other map[string]unifi.PortForward
		}{
			{"added", current, old}, {"removed", old, current},
		} {
			for _, id := range slices.Sorted(maps.Keys(change.from)) {
				if _, exists := change.other[id]; exists {
					continue
				}
				pf := change.from[id]
				events = append(events, LiveEvent{Type: "port_forward_" + change.verb, Severity: "info", IP: pf.FwdIP,
					Summary: fmt.Sprintf("%s %q %s (%s %s to %s:%s)", pf.Label(), pf.Name, change.verb, pf.Proto, pf.DstPort, pf.FwdIP, pf.FwdPort)})
			}
		}
	}
	return events
}

// snapshotSubnets permits probes within each configured or delegated site prefix.
func snapshotSubnets(snap *unifi.Snapshot) []netip.Prefix {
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

// snapshotReflectorIPs collects UniFi gateway LAN interface IPs so passive
// mDNS discovery distinguishes gateway-reflected cross-VLAN announcements from
// third-party LAN spoofing.
func snapshotReflectorIPs(snap *unifi.Snapshot) []string {
	return snap.ReflectorIPs()
}

// clientSkipReason explains why the scanner left a client in inventory only.
func clientSkipReason(cl unifi.Client, excluded map[string]struct{}, allowedSubnets []netip.Prefix, cached bool, honeypots ...string) string {
	if reason := probe.ClientExclusionReason(cl, excluded, honeypots); reason != "" {
		return reason
	}
	// A missing address on this poll does not invalidate a previous scan.
	if cached {
		return ""
	}
	if len(cl.AllIPs()) == 0 {
		return "No IP address reported by UniFi"
	}
	if probe.SelectProbeIP(cl, allowedSubnets) == "" {
		return "Public or out-of-subnet IP address (active probing skipped)"
	}
	return ""
}

// signatureBaseline keeps the last successful observation, including a known empty table.
type signatureBaseline struct {
	value       string
	initialized bool
}

// update compares two successful reads so recovery cannot masquerade as an edit.
func (b *signatureBaseline) update(value string) bool {
	changed := b.initialized && b.value != value
	b.value, b.initialized = value, true
	return changed
}

// updatePolicyBaseline compares each policy feed with its own last successful read.
func (e *Engine) updatePolicyBaseline(s *unifi.Snapshot) *LiveEvent {
	var edits []string
	if s.Visibility == nil || s.Visibility.GatewayPoliciesAvailable {
		observed := s.Visibility == nil || !slices.ContainsFunc(s.Visibility.MissingFeeds, unifi.IsGatewayPolicyFeed)
		if observed && s.PolicySelectorsAvailable() && e.policyBaseline.update(firewallPolicySignature(s.FirewallPolicies)) {
			edits = append(edits, "firewall policies")
		}
		if e.zoneBaseline.update(zonesSignature(s.Zones)) {
			edits = append(edits, "firewall zones")
		}
	}
	if s.SwitchACLTableAvailable() && e.aclBaseline.update(switchACLSignature(s.SwitchACLs)) {
		edits = append(edits, "switch ACLs")
	}
	if len(edits) > 0 {
		summary := strings.Join(edits, " and ")
		if len(edits) > 2 {
			summary = strings.Join(edits[:len(edits)-1], ", ") + ", and " + edits[len(edits)-1]
		}
		return &LiveEvent{Type: "policy_changed", Severity: "high", Summary: "UniFi " + summary + " changed"}
	}
	return nil
}

// firewallPolicySignature includes built-in rules because operators can edit or disable them.
// Compare controller settings before guest allowances narrow the effective rule.
func firewallPolicySignature(pols []unifi.FirewallPolicy) string {
	parts := make([]string, 0, len(pols))
	for _, p := range pols {
		if p.IsAutoPortForward() {
			continue
		}
		p.LoggingEnabled = false
		p.Source.GroupNames, p.Destination.GroupNames = nil, nil
		p.Source.GroupMembers, p.Destination.GroupMembers = nil, nil
		if p.GuestRuleEnabled != nil {
			p.Enabled, p.GuestRuleEnabled = *p.GuestRuleEnabled, nil
			p.Destination.AnyTarget, p.Destination.IPs, p.UnsupportedReason = true, nil, ""
		}
		record, _ := json.Marshal(p)
		parts = append(parts, string(record))
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}

// siteVisibilityChanged detects controller upgrades and changes in feed or policy engine coverage.
func siteVisibilityChanged(prev, next *unifi.SiteVisibility) bool {
	if prev == nil {
		prev = &unifi.SiteVisibility{GatewayPoliciesAvailable: true}
	}
	if next == nil {
		next = &unifi.SiteVisibility{GatewayPoliciesAvailable: true}
	}
	feedNames := func(feeds []string) map[string]bool {
		names := make(map[string]bool, len(feeds))
		for _, feed := range feeds {
			names[unifi.FeedName(feed)] = true
		}
		return names
	}
	return !maps.Equal(feedNames(prev.MissingFeeds), feedNames(next.MissingFeeds)) || prev.EvilTwinCoverageAvailable() != next.EvilTwinCoverageAvailable() || prev.SiteSettingsIncomplete != next.SiteSettingsIncomplete ||
		prev.PortForwardsAvailable != next.PortForwardsAvailable ||
		prev.PolicyInventoryUnavailable("trafficrules") != next.PolicyInventoryUnavailable("trafficrules") ||
		prev.PolicyInventoryUnavailable("object-oriented-network-configs") != next.PolicyInventoryUnavailable("object-oriented-network-configs") ||
		prev.ControllerVersion != next.ControllerVersion || prev.ActiveTrafficRules != next.ActiveTrafficRules || prev.ActiveTrafficAllowRules != next.ActiveTrafficAllowRules ||
		prev.ActiveTrafficRoutes != next.ActiveTrafficRoutes || prev.ActiveObjectPolicies != next.ActiveObjectPolicies ||
		prev.ActiveLegacyFirewallRules != next.ActiveLegacyFirewallRules ||
		(prev.ActiveLegacyFirewallRules > 0 || next.ActiveLegacyFirewallRules > 0) && prev.GatewayPoliciesAvailable != next.GatewayPoliciesAvailable
}

func portKey(mac string, portIdx int) string {
	return fmt.Sprintf("%s|%d", strings.ToLower(strings.TrimSpace(mac)), portIdx)
}

func isAccessPortZone(zone string) bool {
	switch strings.ToLower(strings.TrimSpace(zone)) {
	case "wan", "uplink", "external_uplink":
		return false
	default:
		return true
	}
}

// filterOfflineWiredClients removes wired clients whose physical switch access
// port currently reports link DOWN. UniFi often keeps unplugged wired clients in
// its active client list for several minutes after the Ethernet cable is pulled.
func filterOfflineWiredClients(clients []unifi.Client, ports map[string]portLiveState) []unifi.Client {
	if len(clients) == 0 || len(ports) == 0 {
		return clients
	}
	out := make([]unifi.Client, 0, len(clients))
	for _, cl := range clients {
		if cl.IsWired && cl.SwitchMAC != "" && cl.SwitchPort > 0 {
			if p, known := ports[portKey(cl.SwitchMAC, cl.SwitchPort)]; known && !p.Up && isAccessPortZone(p.Zone) {
				continue
			}
		}
		out = append(out, cl)
	}
	if len(out) != len(clients) {
		unifi.AssignHostDrawers(out)
	}
	return out
}

// snapshotPortStates evaluates physical switch ports from snap into a map
// keyed by "deviceMAC|portIdx" for live link, config, and tamper diffing.
func snapshotPortStates(snap *unifi.Snapshot, netCfg config.NetworkConfig) map[string]portLiveState {
	views, _, _ := risk.AnalyzeSwitchPorts(snap, netCfg, nil, nil)
	out := make(map[string]portLiveState)
	if len(views) == 0 {
		return out
	}
	detailMissing := snap.Visibility.MissingFeed("switch-ports")
	profilesMissing := snap.Visibility != nil && !snap.Visibility.PortProfilesAvailable
	aliasesMissing := snap.Visibility.NetworkEnrichmentUnavailable()
	ports := make(map[string]*unifi.SwitchPort)
	for _, d := range snap.Devices {
		for i := range d.Ports {
			p := &d.Ports[i]
			ports[portKey(d.MAC, p.PortIdx)] = p
		}
	}
	for _, sw := range views {
		swMAC := strings.ToLower(strings.TrimSpace(sw.MAC))
		for _, p := range sw.Ports {
			key := portKey(swMAC, p.PortIdx)
			hasUniFiPeer := false
			for _, peer := range p.Peers {
				if peer.Kind == "device" {
					hasUniFiPeer = true
					break
				}
			}
			state := portLiveState{
				SwitchPort:     ports[key],
				detailMissing:  detailMissing,
				aliasesMissing: aliasesMissing,
				DeviceMAC:      swMAC,
				DeviceName:     sw.Name,
				DeviceIP:       sw.IP,
				Zone:           p.Zone,
				PortSecurity:   p.PortSecurity,
				lockUnknown:    p.PortSecurityUnknown,
				HasUniFiPeer:   hasUniFiPeer,
			}
			if !detailMissing && (!state.ProfileManaged || !profilesMissing) {
				state.policy = state.SwitchPort
				if !aliasesMissing {
					state.vlans = state.SwitchPort
				}
			}
			out[key] = state
		}
	}
	return out
}

// updatePortConfigs reports whether any socket's posture changed and emits edits only
// between confirmed settings. Sockets present in both polls carry their confirmed
// baselines into current through link-only and partial polls.
func updatePortConfigs(previous, current map[string]portLiveState) ([]LiveEvent, bool) {
	var events []LiveEvent
	changed := false
	for key, curr := range current {
		prev, ok := previous[key]
		if !ok {
			continue
		}
		changed = changed || prev.observationsChanged(curr) || len(portPolicyEdits(prev.SwitchPort, prev.SwitchPort, curr.SwitchPort)) > 0
		if curr.detailMissing {
			curr.confirmed = prev.confirmed
			if !prev.detailMissing {
				curr.confirmed = new(prev)
			}
			current[key] = curr
			continue
		}
		if prev.detailMissing {
			if prev.confirmed == nil {
				continue
			}
			prev = *prev.confirmed
		}
		// Carry each baseline through its own outage, so a gap skips only its own comparisons
		policy, vlans := prev.policy, prev.vlans
		if curr.policy == nil {
			curr.policy, policy = policy, nil
		}
		if curr.vlans == nil {
			curr.vlans, vlans = vlans, nil
		}
		current[key] = curr
		edits := portPolicyEdits(policy, vlans, curr.SwitchPort)
		if a, b := prev.SwitchPort, curr.SwitchPort; !a.IsolationUnknown && !b.IsolationUnknown && a.Isolation != b.Isolation {
			edits = append(edits, fmt.Sprintf("isolation=%t->%t", a.Isolation, b.Isolation))
		}
		activeLock := curr.Enabled && curr.Up && curr.TrustedPortMAC != ""
		untrusted := activeLock && curr.TrustedPortStatus != "" && curr.TrustedPortStatus != "trusted"
		lockAlert := activeLock && prev.TrustedPortStatus != curr.TrustedPortStatus && (untrusted || curr.TrustedPortStatus == "trusted" && prev.TrustedPortStatus != "")
		oldNative, oldTagged, tagged := prev.NativeNetworkName, prev.TaggedPolicy(), curr.TaggedPolicy()
		if prev.aliasesMissing && vlans != nil {
			oldNative = vlans.NativeNetworkName
		}
		if oldTagged == "unknown" && policy != nil {
			oldTagged = policy.TaggedPolicy()
		}
		directChanged := prev.Enabled != curr.Enabled || prev.TrustedPortMAC != curr.TrustedPortMAC || lockAlert ||
			(!prev.lockUnknown && !curr.lockUnknown && prev.PortSecurity != curr.PortSecurity)
		nativeChanged := oldNative != curr.NativeNetworkName && (vlans != nil || !prev.aliasesMissing && !curr.aliasesMissing && curr.NativeNetworkName != "")
		taggedChanged := policy != nil && oldTagged != "unknown" && tagged != "unknown" && oldTagged != tagged
		if directChanged || nativeChanged || taggedChanged {
			edits = append(edits, fmt.Sprintf("enabled=%v->%v, VLAN=%s->%s, tagged=%s->%s, lock=%s->%s",
				prev.Enabled, curr.Enabled, fallbackVLAN(oldNative), fallbackVLAN(curr.NativeNetworkName),
				oldTagged, tagged,
				deviceLockLabel(prev.TrustedPortMAC, prev.TrustedPortStatus, prev.PortSecurity, prev.lockUnknown),
				deviceLockLabel(curr.TrustedPortMAC, curr.TrustedPortStatus, curr.PortSecurity, curr.lockUnknown)))
		}
		if len(edits) == 0 {
			continue
		}
		sev := "medium"
		if untrusted {
			sev = "critical"
		} else if curr.Zone == "external_uplink" || curr.Zone == "external" && !curr.IsLAGMember || curr.Zone == "unused" {
			sev = "high"
		}
		events = append(events, LiveEvent{
			Type:      "port_config_changed",
			Severity:  sev,
			Host:      fmt.Sprintf("%s Port %d", curr.DeviceName, curr.PortIdx),
			IP:        curr.DeviceIP,
			SubjectID: portEntityID(curr.DeviceMAC, curr.PortIdx),
			Summary:   fmt.Sprintf("Port config changed on %s Port %d (zone=%s): %s", curr.DeviceName, curr.PortIdx, curr.Zone, strings.Join(edits, ", ")),
		})
	}
	return events, changed || len(events) > 0
}

// observationsChanged detects changes to port roles, coverage and operational risk
// that require a fresh report but do not by themselves confirm a configuration edit.
func (prev portLiveState) observationsChanged(curr portLiveState) bool {
	a, b := prev.SwitchPort, curr.SwitchPort
	highErrors := func(p *unifi.SwitchPort) bool { return p.Enabled && p.Up && p.RXErrors+p.TXErrors >= 1000 }
	multipleMACs := func(p portLiveState) bool {
		return p.MACTableCount > 1 && (p.Zone == "external" || p.Isolation && !p.IsolationUnknown)
	}
	return prev.Zone != curr.Zone || prev.HasUniFiPeer != curr.HasUniFiPeer || prev.STPState != curr.STPState ||
		prev.Enabled != curr.Enabled || a.PoEMode != b.PoEMode || prev.PortSecurity != curr.PortSecurity ||
		prev.TrustedPortMAC != curr.TrustedPortMAC || prev.TrustedPortStatus != curr.TrustedPortStatus ||
		a.NativeNetworkName != b.NativeNetworkName || prev.TaggedPolicy() != curr.TaggedPolicy() ||
		prev.lockUnknown != curr.lockUnknown || a.PortSecurityUnknown != b.PortSecurityUnknown ||
		a.Isolation != b.Isolation || a.IsolationUnknown != b.IsolationUnknown ||
		highErrors(a) != highErrors(b) || multipleMACs(prev) != multipleMACs(curr)
}

// portPolicyEdits lists the edits from the profile baseline policy and the VLAN baseline
// vlans to port b. A nil baseline skips its comparisons. The WAN role follows the native
// network, so it compares only against vlans.
func portPolicyEdits(policy, vlans, b *unifi.SwitchPort) []string {
	var edits []string
	if a := vlans; a != nil {
		if a.VoiceNetworkID != b.VoiceNetworkID || a.VoiceNetworkName != b.VoiceNetworkName {
			edits = append(edits, "voice VLAN changed")
		}
		if a.NativeNetworkID != b.NativeNetworkID || (a.TaggedNetworkIDs == nil) != (b.TaggedNetworkIDs == nil) ||
			!equalPortMembers(a.TaggedNetworkIDs, b.TaggedNetworkIDs) || !equalPortMembers(a.ExcludedNetworkIDs, b.ExcludedNetworkIDs) {
			edits = append(edits, "VLAN membership changed")
		}
	}
	a := policy
	if a == nil {
		return edits
	}
	if (a.STPPortMode != nil && !*a.STPPortMode) != (b.STPPortMode != nil && !*b.STPPortMode) {
		edits = append(edits, "STP setting changed")
	}
	if a.IsMirror() != b.IsMirror() || a.MirrorPortIdx != b.MirrorPortIdx {
		edits = append(edits, "port mirroring changed")
	} else if !strings.EqualFold(a.OpMode, b.OpMode) || a.IsAggregated() != b.IsAggregated() ||
		a.AggregatedBy != b.AggregatedBy || a.IsLAGMember != b.IsLAGMember || a.IsUplink != b.IsUplink || vlans != nil && vlans.IsWAN != b.IsWAN {
		edits = append(edits, "port role changed")
	}
	if !strings.EqualFold(a.Dot1XCtrl, b.Dot1XCtrl) {
		edits = append(edits, "802.1X mode changed")
	}
	if !a.PortSecurityUnknown && !b.PortSecurityUnknown && (a.PortSecurityEnabled != b.PortSecurityEnabled || !equalPortMembers(a.PortSecurityMACs, b.PortSecurityMACs)) {
		edits = append(edits, "MAC restriction changed")
	}
	return edits
}

// equalPortMembers compares normalized membership lists without treating controller
// row order as a change to the effective MAC or VLAN policy.
func equalPortMembers(a, b []string) bool {
	return slices.Equal(a, b) || len(a) == len(b) && slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}
