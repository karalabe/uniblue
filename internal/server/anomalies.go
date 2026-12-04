// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package server

import (
	"cmp"
	"container/list"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/karalabe/uniblue/internal/classify"
	"github.com/karalabe/uniblue/internal/unifi"
)

const (
	// dormantWakeupThreshold flags a historically known MAC that wakes up after
	// being absent for at least 30 days.
	dormantWakeupThreshold = 30 * 24 * time.Hour

	// clientHistoryRetention is how long a client that no poll reports keeps its baseline. It
	// runs well past dormantWakeupThreshold, so a dormant return is still detected.
	clientHistoryRetention = 90 * 24 * time.Hour

	// clientHistoryLimit bounds client baselines under identity churn such as randomized MACs.
	// A larger current inventory raises the limit to fit every reported client.
	clientHistoryLimit = 4096

	// iotUploadSpikeWindow and iotUploadSpikeBytes detect an embedded/IoT
	// appliance uploading >= 50 MiB within a 5-minute window (possible
	// exfiltration or botnet participation) with a 30m per-host alert cooldown.
	iotUploadSpikeWindow   = 5 * time.Minute
	iotUploadSpikeBytes    = 50 << 20 // 50 MiB
	iotUploadAlertCooldown = 30 * time.Minute

	// poeBaselineMinWatts and poeDropMaxWatts detect a powered PoE device (such
	// as an exterior camera drawing ~6-10W) being unplugged and replaced by a
	// non-PoE host/laptop/implant (< 0.5W) even if the attacker clones its MAC.
	poeBaselineMinWatts = 2.0
	poeDropMaxWatts     = 0.5
)

// txSample records a rolling byte baseline for client upload-spike detection.
type txSample struct {
	Bytes     int64
	At        time.Time
	LastAlert time.Time
}

// clientHistory is the join baseline of one client. lastSeen and isWired describe its last
// known connection, while observedAt records the last poll that reported it, for expiry.
type clientHistory struct {
	key        string
	lastSeen   int64
	isWired    bool
	observedAt time.Time
}

// anomalyTracker holds in-memory baselines across poll intervals to detect
// physical tampering, behavioral anomalies, Evil-Twin APs, VPN/WAN transitions,
// controller security logs, and security configuration drift.
type anomalyTracker struct {
	poeBaselineWatts map[string]float64  // devMAC|portIdx -> observed PoE watts baseline
	poeAlertedPorts  map[string]bool     // devMAC|portIdx -> already alerted for current swap
	portMACBaseline  map[string]int      // devMAC|portIdx -> learned normal MAC count
	clientTx         map[string]txSample // mac -> rolling tx baseline
	seenLogIDs       map[string]struct{} // deduplicates v2 system-log events
	seenEvilTwins    map[string]struct{} // bssid -> already alerted
	lastVPNKeys      map[string]unifi.VPNConnection
	lastVPNCount     int
	haveVPNCount     bool
	lastWANIP        string
	lastWANIPs       map[string]string
	lastWANStatus    string
	lastSettingsSig  string
	lastUPnPEnabled  *bool
	lastSSHEnabled   *bool
	lastSSHPassword  *bool
	lastSSHKeyCount  *int
	lastWLANSig      string
	initialized      bool

	// knownHistory indexes client baselines by identity.
	knownHistory map[string]*list.Element
	// historyOrder lists the baselines from least to most recently reported, so expiry and
	// the size limit evict from the front.
	historyOrder list.List
	// historyLimit comes from the last successful known-clients poll, since a poll that misses
	// that feed reports no history rows and would shrink the limit.
	historyLimit int

	// logCutoff is the startup time when the first poll missed a log endpoint. Rows at or
	// before it are history that the endpoint could not return, so they raise no live event.
	logCutoff time.Time
}

func newAnomalyTracker() *anomalyTracker {
	return &anomalyTracker{
		poeBaselineWatts: make(map[string]float64),
		poeAlertedPorts:  make(map[string]bool),
		portMACBaseline:  make(map[string]int),
		knownHistory:     make(map[string]*list.Element),
		historyLimit:     clientHistoryLimit,
		clientTx:         make(map[string]txSample),
		seenLogIDs:       make(map[string]struct{}),
		seenEvilTwins:    make(map[string]struct{}),
	}
}

// Seed initializes baselines from the first UniFi snapshot without firing
// spurious alerts for pre-existing state.
func (a *anomalyTracker) Seed(snap *unifi.Snapshot, ports map[string]portLiveState, now time.Time) {
	if snap == nil {
		return
	}
	for pk, p := range ports {
		if p.detailMissing {
			continue
		}
		if p.PoEPowerWatts >= poeBaselineMinWatts {
			a.poeBaselineWatts[pk] = p.PoEPowerWatts
		}
		if p.Up && p.MACTableCount > 0 {
			a.portMACBaseline[pk] = p.MACTableCount
		}
	}
	a.refreshClientHistory(snap, now)
	for _, cl := range snap.Clients {
		if cl.TxBytes > 0 {
			a.clientTx[clientKey(cl)] = txSample{Bytes: cl.TxBytes, At: now}
		}
	}
	if snap.Visibility.MissingFeed("system-logs") {
		// Log rows carry controller timestamps, so the host clock is only the last resort
		a.logCutoff = cmp.Or(snap.ControllerTime, now)
	}
	for _, ev := range snap.RecentLogs {
		a.seenLogIDs[ev.ID] = struct{}{}
	}
	if snap.Health != nil {
		a.trackWANIPs(snap.Health)
		a.lastWANStatus = snap.Health.WANStatus
		if snap.Visibility == nil || snap.Visibility.HealthAvailable {
			a.lastVPNCount = snap.Health.ActiveVPNUsers
			a.haveVPNCount = true
		}
		// A partial list can omit peers or identify them differently from the full list.
		if vpnDetailAvailable(snap) {
			a.lastVPNKeys = indexVPNConnections(snap.Health.VPNConnections)
		}
	}
	if settingsAvailableForDrift(snap) {
		a.updateSettingsBaseline(snap.SecuritySettings)
	}
	if wlansAvailableForDrift(snap) {
		a.lastWLANSig = wlansOnlySignature(snap.WLANs)
	}
	a.initialized = true
}

// EvaluatePortAnomalies inspects per-port transitions for physical-layer
// tampering (PoE draw drop / MAC-spoofed cable swap, inline hub MAC-table
// surge, and Spanning Tree loop blocking).
func (a *anomalyTracker) EvaluatePortAnomalies(prevPorts, currPorts map[string]portLiveState) []LiveEvent {
	var events []LiveEvent
	for pk, curr := range currPorts {
		prev, existed := prevPorts[pk]
		if curr.detailMissing {
			continue
		}
		if prev.detailMissing {
			if prev.confirmed == nil {
				continue
			}
			prev = *prev.confirmed
		}
		if curr.PoEPowerWatts >= poeBaselineMinWatts {
			// Track active PoE draw smoothly and clear any prior cable-swap latch
			// once a PoE device is drawing power again.
			a.poeBaselineWatts[pk] = curr.PoEPowerWatts
			delete(a.poeAlertedPorts, pk)
		}
		if !existed {
			if curr.Up && curr.MACTableCount > a.portMACBaseline[pk] {
				a.portMACBaseline[pk] = curr.MACTableCount
			}
			continue
		}

		isExternal := curr.Zone == "external" || curr.Zone == "external_uplink"
		isAccess := curr.Zone == "external" || curr.Zone == "internal"

		// 1. PoE cable-swap / tamper detection:
		// A port that previously powered a PoE device (>= 2W, e.g., outdoor camera)
		// is now link UP while drawing < 0.5W (e.g., laptop/implant plugged into the
		// camera cable, potentially spoofing the camera's MAC address). Alert once
		// per transition and then reset the PoE baseline so legitimately replacing
		// a PoE camera with a non-PoE device does not alert forever.
		baseW := a.poeBaselineWatts[pk]
		wasDrawingPoE := prev.PoEPowerWatts >= poeBaselineMinWatts || (!prev.Up && curr.Up && baseW >= poeBaselineMinWatts)
		if curr.Up && baseW >= poeBaselineMinWatts && curr.PoEPowerWatts <= poeDropMaxWatts && wasDrawingPoE && !a.poeAlertedPorts[pk] {
			sev := "high"
			if isExternal {
				sev = "critical"
			}
			events = append(events, LiveEvent{
				Type:     "port_poe_tamper",
				Severity: sev,
				Host:     fmt.Sprintf("%s Port %d", curr.DeviceName, curr.PortIdx),
				IP:       curr.DeviceIP,
				Summary: fmt.Sprintf("Possible physical cable swap on %s Port %d (zone=%s): link is UP with %.2fW PoE draw (baseline %.2fW; PoE device replaced by non-PoE host?)",
					curr.DeviceName, curr.PortIdx, curr.Zone, curr.PoEPowerWatts, baseW),
			})
			a.poeAlertedPorts[pk] = true
			delete(a.poeBaselineWatts, pk)
		}

		// 2. Inline hub / rogue mini-switch detection (MAC table surge):
		// Alert when a non-uplink access port exceeds its learned normal
		// single-MAC baseline and jumps from <= 1 to >= 2 MACs, including
		// across an observed link-down (unplug -> insert inline hub -> replug).
		// Legitimate multi-MAC ports (unmanaged switches, IP phones) are
		// already suppressed by their learned portMACBaseline >= 2.
		learnedBase := a.portMACBaseline[pk]
		if isAccess && curr.Up && !curr.HasUniFiPeer && prev.MACTableCount <= 1 && curr.MACTableCount >= 2 && learnedBase <= 1 {
			sev := "high"
			if isExternal {
				sev = "critical"
			}
			events = append(events, LiveEvent{
				Type:     "port_mac_surge",
				Severity: sev,
				Host:     fmt.Sprintf("%s Port %d", curr.DeviceName, curr.PortIdx),
				IP:       curr.DeviceIP,
				Summary: fmt.Sprintf("MAC table jumped %d -> %d on %s Port %d (zone=%s): possible unauthorized mini-switch, travel router, or inline tap",
					prev.MACTableCount, curr.MACTableCount, curr.DeviceName, curr.PortIdx, curr.Zone),
			})
		}
		if curr.Up && curr.MACTableCount > a.portMACBaseline[pk] {
			a.portMACBaseline[pk] = curr.MACTableCount
		}

		// 3. Spanning Tree (STP) loop blocking transition.
		if (curr.STPState == "discarding" || curr.STPState == "blocking") && prev.STPState != curr.STPState {
			events = append(events, LiveEvent{
				Type:     "port_stp_blocked",
				Severity: "high",
				Host:     fmt.Sprintf("%s Port %d", curr.DeviceName, curr.PortIdx),
				IP:       curr.DeviceIP,
				Summary:  fmt.Sprintf("STP blocked %s Port %d (state=%s): Layer-2 loop or rogue BPDU detected", curr.DeviceName, curr.PortIdx, curr.STPState),
			})
		}
	}
	return events
}

// EvaluateClientJoinAnomalies checks newly joined clients against UniFi's
// historical /rest/user records for dormant-device wakeups (>30d offline) and
// unexpected wired <-> Wi-Fi medium swaps.
func (a *anomalyTracker) EvaluateClientJoinAnomalies(cl unifi.Client, now time.Time, history map[string]unifi.HistoricalClient) []LiveEvent {
	var events []LiveEvent
	key := clientKey(cl)
	var lastSeen int64
	var wired bool
	if entry := a.knownHistory[key]; entry != nil && now.Sub(entry.Value.(*clientHistory).observedAt) <= clientHistoryRetention {
		hc := entry.Value.(*clientHistory)
		lastSeen, wired = hc.lastSeen, hc.isWired
	} else if hc, ok := history[key]; ok && hc.LastSeen > 0 && hc.LastSeen < now.Unix() {
		lastSeen, wired = hc.LastSeen, hc.IsWired
	} else {
		return nil
	}

	if lastSeen > 0 {
		lastTime := time.Unix(lastSeen, 0).UTC()
		if gap := now.Sub(lastTime); gap >= dormantWakeupThreshold {
			days := int(gap.Hours() / 24)
			events = append(events, LiveEvent{
				Type:      "client_dormant_wakeup",
				Severity:  "medium",
				Host:      cl.DisplayName(),
				IP:        cl.PrimaryIP(),
				SubjectID: hostEntityID(cl),
				Summary:   fmt.Sprintf("Dormant device %s (%s) woke up after %d day(s) offline on %s", cl.DisplayName(), cl.MAC, days, fallbackVLAN(cl.NetworkName)),
			})
		}
	}

	if wired != cl.IsWired {
		prevMed, currMed := "Wi-Fi", "Wired"
		if wired {
			prevMed, currMed = "Wired", "Wi-Fi"
		}
		events = append(events, LiveEvent{
			Type:      "client_medium_swap",
			Severity:  "high",
			Host:      cl.DisplayName(),
			IP:        cl.PrimaryIP(),
			SubjectID: hostEntityID(cl),
			Summary:   fmt.Sprintf("Connection medium changed for %s (%s): historically %s, now %s on %s", cl.DisplayName(), cl.MAC, prevMed, currMed, fallbackVLAN(cl.NetworkName)),
		})
	}
	return events
}

// EvaluateIoTUploadSpikes detects sudden high-volume outbound traffic from
// embedded/IoT appliances (cameras, HVAC, printers, smart-home, media devices).
func (a *anomalyTracker) EvaluateIoTUploadSpikes(clients []unifi.Client, classes classify.Results, now time.Time) []LiveEvent {
	maps.DeleteFunc(a.clientTx, func(_ string, s txSample) bool {
		return now.Sub(s.At) > iotUploadSpikeWindow && now.Sub(s.LastAlert) >= iotUploadAlertCooldown
	})
	var events []LiveEvent
	for _, cl := range clients {
		if cl.TxBytes <= 0 {
			continue
		}
		k := clientKey(cl)
		sample, exists := a.clientTx[k]
		if !exists || cl.TxBytes < sample.Bytes {
			// New client or counter reset on reconnect.
			a.clientTx[k] = txSample{Bytes: cl.TxBytes, At: now, LastAlert: sample.LastAlert}
			continue
		}

		// Only evaluate upload spikes on embedded / IoT appliance categories
		// (skip servers, NAS, workstations, phones that legitimately upload bulk data).
		cat := strings.ToLower(string(classes.ForClient(cl).Category))
		if !isApplianceCategory(cat) {
			if now.Sub(sample.At) >= iotUploadSpikeWindow {
				sample.Bytes = cl.TxBytes
				sample.At = now
				a.clientTx[k] = sample
			}
			continue
		}

		delta := cl.TxBytes - sample.Bytes
		elapsed := now.Sub(sample.At)
		if delta >= iotUploadSpikeBytes && elapsed <= iotUploadSpikeWindow {
			if sample.LastAlert.IsZero() || now.Sub(sample.LastAlert) >= iotUploadAlertCooldown {
				mb := float64(delta) / (1024 * 1024)
				clIP := cl.PrimaryIP()
				addrLabel := clIP
				if addrLabel == "" {
					addrLabel = cl.MAC
				}
				events = append(events, LiveEvent{
					Type:     "iot_upload_spike",
					Severity: "high",
					Host:     cl.DisplayName(),
					IP:       clIP,
					Summary:  fmt.Sprintf("IoT upload spike on %s (%s, %s): uploaded %.1f MB in %s", cl.DisplayName(), addrLabel, cat, mb, elapsed.Round(time.Second)),
				})
				sample.LastAlert = now
			}
			sample.Bytes = cl.TxBytes
			sample.At = now
			a.clientTx[k] = sample
		} else if elapsed >= iotUploadSpikeWindow {
			sample.Bytes = cl.TxBytes
			sample.At = now
			a.clientTx[k] = sample
		}
	}
	return events
}

// EvaluateSiteTelemetry detects new UniFi v2 system-log security/admin events,
// new Evil-Twin APs, VPN connect/disconnect sessions, WAN IP/status changes,
// and controller security/Wi-Fi config drift.
func (a *anomalyTracker) EvaluateSiteTelemetry(snap *unifi.Snapshot, freshLogs []unifi.ControllerLogEvent) []LiveEvent {
	if snap == nil {
		return nil
	}
	var events []LiveEvent

	// Group a burst before broadcasting so a single poll prompts one dashboard refresh per group.
	groups := make(map[logGroup]int)
	for _, ev := range freshLogs {
		if ev.ID == "" || !a.logCutoff.IsZero() && !ev.Timestamp.After(a.logCutoff) {
			continue
		}
		if _, seen := a.seenLogIDs[ev.ID]; seen {
			continue
		}
		a.seenLogIDs[ev.ID] = struct{}{}
		ev = snap.SiteLog(ev)
		live := LiveEvent{
			Time:     ev.Timestamp,
			LogID:    ev.ID,
			DstIP:    ev.DstIP,
			Type:     ev.LogKind(),
			Severity: firstStr(ev.Severity, "info"),
			Host:     firstStr(ev.Device, ev.Admin, ev.SrcIP),
			IP:       ev.SrcIP,
			Summary:  firstStr(ev.Message, ev.Title, ev.Event),
		}
		switch live.Type {
		case "ids_threat":
			live.Severity = firstStr(ev.Severity, "high")
		case "scanner_ips_blocked":
			live.Host = firstStr(ev.SrcHost, ev.SrcIP)
			live.Summary = fmt.Sprintf("Gateway IDS/IPS detected a UniBlue scan probe from %s to %s: %s",
				ev.SrcIP, firstStr(ev.DstIP, "an unreported destination"), live.Summary)
		case "firewall_block":
			live.Severity = "info"
			live.Policy = ev.Policy
			// Device often names the gateway that enforced the policy. Only a
			// source address or client name can identify repeated hits by one host.
			live.Host = ev.SrcHost
		case "controller_security":
			live.Type = "controller_log"
		case "":
			live.Type = "controller_log"
			if strings.Contains(ev.Event, "DHCP") || strings.Contains(ev.Event, "LOOP") {
				live.Type = "network_alert"
			}
		}
		if live.Type == "firewall_block" || live.Type == "scanner_ips_blocked" {
			key := live.logGroup()
			if i, ok := groups[key]; ok {
				events[i] = mergeLogHits(events[i], live)
				continue
			}
			groups[key] = len(events)
		}
		events = append(events, live)
	}
	// Once seenLogIDs grows past 2000 entries, reset it to the current poll's
	// freshLogs IDs to bound memory while keeping the active poll window deduplicated.
	if len(a.seenLogIDs) > 2000 {
		a.seenLogIDs = make(map[string]struct{}, len(freshLogs))
		for _, ev := range freshLogs {
			a.seenLogIDs[ev.ID] = struct{}{}
		}
	}

	// 2. Detect new Evil-Twin APs broadcasting one of our site's SSIDs.
	ourSSIDs := make(map[string]struct{}, len(snap.WLANs))
	for _, w := range snap.WLANs {
		if w.Enabled && w.Name != "" {
			ourSSIDs[strings.ToLower(w.Name)] = struct{}{}
		}
	}
	ownedMACs := make(map[string]struct{}, len(snap.Devices))
	for _, d := range snap.Devices {
		if m := strings.ToLower(strings.TrimSpace(d.MAC)); m != "" {
			ownedMACs[m] = struct{}{}
		}
		for _, b := range d.BSSIDs {
			if bm := strings.ToLower(strings.TrimSpace(b)); bm != "" {
				ownedMACs[bm] = struct{}{}
			}
		}
	}
	for _, rap := range snap.RogueAPs {
		if rap.BSSID == "" || rap.ESSID == "" {
			continue
		}
		if _, match := ourSSIDs[strings.ToLower(rap.ESSID)]; !match {
			continue
		}
		if isOwnedRadioBSSID(rap, ownedMACs) {
			continue
		}
		if _, alerted := a.seenEvilTwins[rap.BSSID]; !alerted {
			a.seenEvilTwins[rap.BSSID] = struct{}{}
			events = append(events, LiveEvent{
				Type:     "wifi_evil_twin",
				Severity: "critical",
				Host:     rap.BSSID,
				Summary:  fmt.Sprintf("Evil-Twin Wi-Fi AP detected: foreign BSSID %s (%s) broadcasting your SSID %q (ch %d, %d dBm)", rap.BSSID, rap.OUI, rap.ESSID, rap.Channel, rap.RSSI),
			})
		}
	}

	// 3. Detect WAN failover / public IP rotation and live VPN session connect/disconnect.
	if snap.Health != nil {
		events = append(events, a.trackWANIPs(snap.Health)...)
		if a.lastWANStatus != "" && snap.Health.WANStatus != "" && snap.Health.WANStatus != a.lastWANStatus {
			sev := "info"
			if !strings.EqualFold(snap.Health.WANStatus, "ok") {
				sev = "high"
			}
			events = append(events, LiveEvent{
				Type:     "wan_status_changed",
				Severity: sev,
				Summary:  fmt.Sprintf("Gateway WAN health changed (%s -> %s)", a.lastWANStatus, snap.Health.WANStatus),
			})
		}
		if snap.Health.WANStatus != "" {
			a.lastWANStatus = snap.Health.WANStatus
		}

		detailAvailable := vpnDetailAvailable(snap)
		// The first complete list after a startup outage establishes both VPN baselines.
		hadBaseline := a.lastVPNKeys != nil
		beforePeers := len(events)
		if detailAvailable {
			currVPN := indexVPNConnections(snap.Health.VPNConnections)
			for k, vc := range currVPN {
				if _, existed := a.lastVPNKeys[k]; hadBaseline && !existed {
					events = append(events, LiveEvent{
						Type:     "vpn_connected",
						Severity: "medium",
						Host:     firstStr(vc.User, vc.Name, vc.LocalIP),
						IP:       vc.RemoteIP,
						Summary:  fmt.Sprintf("Remote VPN peer connected: %s (%s, remote=%s, local=%s)", firstStr(vc.User, vc.Name, "VPN user"), vc.Type, vc.RemoteIP, vc.LocalIP),
					})
				}
			}
			for k, vc := range a.lastVPNKeys {
				if _, still := currVPN[k]; !still {
					events = append(events, LiveEvent{
						Type:     "vpn_disconnected",
						Severity: "info",
						Host:     firstStr(vc.User, vc.Name, vc.LocalIP),
						IP:       vc.RemoteIP,
						Summary:  fmt.Sprintf("Remote VPN peer disconnected: %s (%s)", firstStr(vc.User, vc.Name, "VPN user"), vc.Type),
					})
				}
			}
			a.lastVPNKeys = currVPN
		}
		// Some sessions appear only in the health count. Keep tracking that count
		// on older controllers, but preserve a known peer baseline through outages.
		if (snap.Visibility == nil || snap.Visibility.HealthAvailable) && (detailAvailable || len(a.lastVPNKeys) == 0) {
			if a.haveVPNCount && (hadBaseline || !detailAvailable) && len(events) == beforePeers && snap.Health.ActiveVPNUsers != a.lastVPNCount {
				sev := "info"
				verb := "disconnected"
				if snap.Health.ActiveVPNUsers > a.lastVPNCount {
					sev = "medium"
					verb = "connected"
				}
				events = append(events, LiveEvent{
					Type:     "vpn_session_changed",
					Severity: sev,
					Summary:  fmt.Sprintf("Active remote VPN users %s (%d -> %d)", verb, a.lastVPNCount, snap.Health.ActiveVPNUsers),
				})
			}
			a.lastVPNCount = snap.Health.ActiveVPNUsers
			a.haveVPNCount = true
		}
	}

	// 4. Detect controller security setting or Wi-Fi SSID configuration drift,
	// only comparing each feed when it was actually retrieved cleanly so a
	// transient fetch failure never fires false config_drift alerts.
	driftDetected := false
	if settingsAvailableForDrift(snap) {
		driftDetected = a.updateSettingsBaseline(snap.SecuritySettings)
	}
	if wlansAvailableForDrift(snap) {
		sig := wlansOnlySignature(snap.WLANs)
		if a.lastWLANSig != "" && sig != a.lastWLANSig {
			driftDetected = true
		}
		a.lastWLANSig = sig
	}
	if driftDetected {
		events = append(events, LiveEvent{
			Type:     "config_drift",
			Severity: "high",
			Summary:  "UniFi site security settings or Wi-Fi SSID configuration changed; re-auditing posture",
		})
	}

	a.refreshClientHistory(snap, cmp.Or(snap.CollectedAt, time.Now()))
	return events
}

// refreshClientHistory renews every reported client, so a dormant client stays comparable
// while the controller keeps its record. It evicts the least recently reported baselines
// once they pass clientHistoryRetention or exceed historyLimit.
func (a *anomalyTracker) refreshClientHistory(snap *unifi.Snapshot, now time.Time) {
	observe := func(key string, wired bool, lastSeen int64, live bool) {
		if key == "" {
			return
		}
		entry := a.knownHistory[key]
		if entry == nil {
			a.knownHistory[key] = a.historyOrder.PushBack(&clientHistory{key: key, lastSeen: lastSeen, isWired: wired, observedAt: now})
			return
		}
		h := entry.Value.(*clientHistory)
		if live || lastSeen >= h.lastSeen {
			h.lastSeen, h.isWired = lastSeen, wired
		}
		h.observedAt = now
		a.historyOrder.MoveToBack(entry)
	}
	for _, hc := range snap.KnownClients {
		observe(hc.MAC, hc.IsWired, hc.LastSeen, false)
	}
	for _, cl := range snap.Clients {
		lastSeen := cl.LastSeen
		if !a.initialized || lastSeen <= 0 {
			lastSeen = now.Unix()
		}
		observe(clientKey(cl), cl.IsWired, lastSeen, true)
	}
	if !snap.Visibility.MissingFeed("known-clients") {
		a.historyLimit = max(clientHistoryLimit, len(snap.KnownClients)+len(snap.Clients))
	}
	for entry := a.historyOrder.Front(); entry != nil; entry = a.historyOrder.Front() {
		h := entry.Value.(*clientHistory)
		if len(a.knownHistory) <= a.historyLimit && now.Sub(h.observedAt) <= clientHistoryRetention {
			break
		}
		delete(a.knownHistory, h.key)
		a.historyOrder.Remove(entry)
	}
}

// vpnDetailAvailable treats snapshots predating visibility metadata as complete.
func vpnDetailAvailable(snap *unifi.Snapshot) bool {
	return snap.Visibility == nil || snap.Visibility.VPNAvailable
}

// indexVPNConnections keys active VPN sessions by controller session ID (or a
// composite user/remote/local tuple when ID is absent) for connect/disconnect diffing.
func indexVPNConnections(list []unifi.VPNConnection) map[string]unifi.VPNConnection {
	out := make(map[string]unifi.VPNConnection, len(list))
	for _, vc := range list {
		key := firstStr(vc.ID, fmt.Sprintf("%s|%s|%s", vc.User, vc.RemoteIP, vc.LocalIP))
		if key != "" {
			out[key] = vc
		}
	}
	return out
}

// settingsAvailableForDrift requires the same complete observation for both
// seeding and comparison. A REST fallback can report a different multicast scope.
func settingsAvailableForDrift(snap *unifi.Snapshot) bool {
	s := snap.SecuritySettings
	return s != nil && !s.GlobalNetworkOnly && !s.GlobalSwitchSettingsUnknown &&
		(snap.Visibility == nil || snap.Visibility.SettingsAvailable && !snap.Visibility.SiteSettingsIncomplete)
}

// wlansAvailableForDrift skips polls where a temporary loss of network aliases
// can change the IDs reported for SSID and private key assignments.
func wlansAvailableForDrift(snap *unifi.Snapshot) bool {
	v := snap.Visibility
	return v == nil || v.WLANsAvailable && !v.NetworkEnrichmentOutage
}

// updateSettingsBaseline records s and reports whether it differs from the last
// observation. UPnP and SSH compare only across polls that report the setting.
func (a *anomalyTracker) updateSettingsBaseline(s *unifi.SiteSecuritySettings) bool {
	sig := settingsOnlySignature(s)
	changed := a.lastSettingsSig != "" && sig != a.lastSettingsSig
	a.lastSettingsSig = sig
	observe := func(last *bool, known, value bool) *bool {
		if !known {
			return last
		}
		changed = changed || last != nil && *last != value
		return new(value)
	}
	a.lastUPnPEnabled = observe(a.lastUPnPEnabled, s.ReportsUPnP(), s.UPnPEnabled)
	a.lastSSHEnabled = observe(a.lastSSHEnabled, s.ReportsSSH(), s.SSHEnabled)
	a.lastSSHPassword = observe(a.lastSSHPassword, s.SSHPasswordAuthKnown, s.SSHPasswordAuth)
	if s.SSHKeyCountKnown {
		changed = changed || a.lastSSHKeyCount != nil && *a.lastSSHKeyCount != s.SSHKeyCount
		a.lastSSHKeyCount = new(s.SSHKeyCount)
	}
	return changed
}

// settingsOnlySignature computes a deterministic digest string over the site's
// security-relevant controller settings for config_drift detection.
func settingsOnlySignature(s *unifi.SiteSecuritySettings) string {
	if s == nil {
		return ""
	}
	// The collector sorts set-valued settings. Omit the resolved display name
	// so renaming a VLAN does not report a change to the fallback assignment.
	settings := *s
	settings.UPnPEnabled, settings.UPnPEnabledKnown = false, false
	settings.SSHEnabled, settings.SSHEnabledKnown = false, false
	settings.SSHPasswordAuth, settings.SSHPasswordAuthKnown = false, false
	settings.SSHKeyCount = 0
	settings.Dot1XFallbackNetworkName = ""
	settings.EnabledConntrackALGs = slices.Sorted(slices.Values(s.EnabledConntrackALGs))
	record, _ := json.Marshal(settings)
	return string(record)
}

// tableSignature ignores controller row order while preserving duplicate rows.
func tableSignature[T any](rows []T, normalize func(T) T) string {
	parts := make([]string, 0, len(rows))
	for _, row := range rows {
		data, _ := json.Marshal(normalize(row))
		parts = append(parts, string(data))
	}
	slices.Sort(parts)
	return strings.Join(parts, "\n")
}

// zonesSignature treats each zone's network membership as an unordered set.
func zonesSignature(zones []unifi.FirewallZone) string {
	return tableSignature(zones, func(z unifi.FirewallZone) unifi.FirewallZone {
		z.NetworkIDs = slices.Sorted(slices.Values(z.NetworkIDs))
		return z
	})
}

// networksConfigSignature compares configuration independently of current DHCP usage.
func networksConfigSignature(networks []unifi.Network) string {
	return tableSignature(networks, func(n unifi.Network) unifi.Network {
		n.ActiveLeases = 0
		n.DHCPGuardServers = slices.Sorted(slices.Values(n.DHCPGuardServers))
		n.IPv6Subnets = slices.Sorted(slices.Values(n.IPv6Subnets))
		return n
	})
}

// switchACLSignature preserves priority while ignoring the order of selector members.
func switchACLSignature(acls []unifi.SwitchACL) string {
	// Built-in rows depend on optional switch capabilities and network aliases.
	// Their configuration is already covered by settings drift.
	return tableSignature(slices.DeleteFunc(slices.Clone(acls), unifi.IsGlobalSwitchACL), unifi.SwitchACL.SortedSelectors)
}

// wlansOnlySignature computes a sorted, deterministic digest string over the
// site's Wi-Fi SSID security parameters for config_drift detection.
func wlansOnlySignature(wlans []unifi.WLANConfig) string {
	parts := make([]string, 0, len(wlans))
	for _, w := range wlans {
		// AP group membership comes from an optional feed. Losing that feed
		// should not turn an unchanged WLAN configuration into a drift alert.
		w.BroadcastAPMACs = nil
		record, _ := json.Marshal(w)
		parts = append(parts, string(record))
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

// isApplianceCategory reports whether a lowercase classifier category belongs
// to an embedded or IoT appliance class eligible for upload-spike alerting.
func isApplianceCategory(cat string) bool {
	switch cat {
	case "iot", "camera", "printer", "hvac", "smart-home", "media", "appliance", "sensor", "audio", "tv":
		return true
	default:
		return false
	}
}

// isOwnedRadioBSSID reports whether a neighbor AP sighting matches one of our
// own adopted UniFi radios. To prevent OUI or near-MAC spoofing from bypassing
// evil-twin detection, it requires that the controller did not flag the AP as
// rogue, any reported OUI belongs to Ubiquiti, and the exact BSSID appears in
// ownedMACs (adopted device MACs and VAP BSSIDs).
func isOwnedRadioBSSID(rap unifi.RogueAP, ownedMACs map[string]struct{}) bool {
	if rap.IsRogue {
		return false
	}
	if ouiLow := strings.ToLower(strings.TrimSpace(rap.OUI)); ouiLow != "" &&
		!strings.Contains(ouiLow, "ubiquiti") && !strings.Contains(ouiLow, "ubnt") {
		return false
	}
	bssid := strings.ToLower(strings.TrimSpace(rap.BSSID))
	if bssid == "" {
		return false
	}
	_, exact := ownedMACs[bssid]
	return exact
}

func firstStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// trackWANIPs compares like uplinks across polls. The aggregate health field
// can follow failover, so it has its own baseline while slot data is absent.
func (a *anomalyTracker) trackWANIPs(h *unifi.SystemHealth) []LiveEvent {
	var events []LiveEvent
	record := func(name, prev, ip string) {
		if ip != "" && prev != "" && ip != prev {
			events = append(events, LiveEvent{Type: "wan_ip_changed", Severity: "high", Summary: fmt.Sprintf("Gateway %s IP changed (%s -> %s)", name, prev, ip)})
		}
	}
	if len(h.WANInterfaces) == 0 {
		record("WAN", a.lastWANIP, h.WANIP)
		if h.WANIP != "" {
			a.lastWANIP = h.WANIP
		}
		return events
	}
	a.lastWANIP = ""
	if a.lastWANIPs == nil {
		a.lastWANIPs = make(map[string]string)
	}
	for _, w := range unifi.UniqueWANInterfaces(h.WANInterfaces) {
		if w.IP == "" || w.Name == "" {
			continue
		}
		record(w.Name, a.lastWANIPs[w.Name], w.IP)
		a.lastWANIPs[w.Name] = w.IP
	}
	return events
}
