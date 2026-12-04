// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	classifydata "github.com/karalabe/uniblue/classify"
	"github.com/karalabe/uniblue/internal/classify"
	"github.com/karalabe/uniblue/internal/oui"
	"github.com/karalabe/uniblue/internal/unifi"
)

// TestSecuritySettingsDrift detects guest access and switch setting changes while
// a missing or malformed settings row cannot establish a new drift baseline.
func TestSecuritySettingsDrift(t *testing.T) {
	for _, settings := range []unifi.SiteSecuritySettings{
		{BroadcastPing: new(true)}, {AutoUpgradeEnabled: new(false)}, {EnabledConntrackALGs: []string{"ftp", "sip"}},
		{GuestPortalEnabled: true}, {GuestPortalAuth: "password"}, {GuestPortalHasAltAuth: true},
		{GuestPreAuthSubnets: []string{"192.0.2.1"}}, {GuestPreAuthDomains: []string{"portal.example"}},
		{SNMPv1v2Enabled: true}, {SNMPv3Enabled: true}, {SNMPDefaultCommunity: true}, {DNSFiltering: true},
		{IPSEnabledNetworksPresent: true}, {IPSEnabledNetworkIDs: []string{"office"}}, {IPSSuppressedAlerts: 1}, {IPSAllowlistedEntries: 1},
		{WirelessMeshingEnabled: true}, {ElementAdoptEnabled: true}, {ReceiveRedirects: new(false)}, {SynCookies: new(true)}, {SiteMagicEnabled: true},
		{MDNSEnabledFor: "none"}, {MDNSNetworkIDs: []string{"lan"}}, {IGMPSnoopingFor: "some"}, {IGMPSnoopingNetworkIDs: []string{"guest"}},
		{GuestRestrictedSubnets: []string{"192.0.2.0/24"}},
		{Dot1XEnabled: new(true)},
		{Dot1XEnabled: new(false)},
		{Dot1XFallbackNetworkID: "voice"},
		{DHCPSnooping: new(false)},
		{DHCPSnooping: new(true)},
		{STPVersion: "rstp"},
		{DeviceIsolationNetworkIDs: []string{"office"}},
		{SwitchACLExclusions: []string{"02:00:00:00:00:01"}},
		{L3Isolation: []unifi.L3IsolationRule{{SourceNetworkID: "office", DestinationNetworkIDs: []string{"guest"}}}},
	} {
		s := &unifi.Snapshot{SecuritySettings: &unifi.SiteSecuritySettings{}}
		tr := newAnomalyTracker()
		tr.Seed(s, nil, time.Now())
		for _, update := range []struct {
			settings *unifi.SiteSecuritySettings
			drift    bool
		}{{&settings, true}, {nil, false}, {&unifi.SiteSecuritySettings{GlobalSwitchSettingsUnknown: true}, false}, {&settings, false}, {&unifi.SiteSecuritySettings{}, true}} {
			s.SecuritySettings = update.settings
			events := tr.EvaluateSiteTelemetry(s, nil)
			if slices.ContainsFunc(events, func(e LiveEvent) bool { return e.Type == "config_drift" }) != update.drift {
				t.Errorf("settings %+v: events %+v", update.settings, events)
			}
		}
	}
	a := settingsOnlySignature(&unifi.SiteSecuritySettings{DHCPSnooping: new(false)})
	if a != settingsOnlySignature(&unifi.SiteSecuritySettings{DHCPSnooping: new(false)}) ||
		a == settingsOnlySignature(&unifi.SiteSecuritySettings{DHCPSnooping: new(true)}) {
		t.Fatal("DHCP snooping drift must follow the setting value")
	}
}

// TestIPSAllowlistDrift checks that a same-size edit changes the baseline
// while reordered controller responses leave the baseline intact.
func TestIPSAllowlistDrift(t *testing.T) {
	s := &unifi.Snapshot{SecuritySettings: &unifi.SiteSecuritySettings{
		IPSSuppressionKnown: true, IPSAllowlistedEntries: 2,
		IPSAllowlist: []unifi.IPSAllowlistEntry{
			{Mode: "network", Value: "lan", Direction: "both"},
			{Mode: "ip", Value: "192.0.2.10", Direction: "src"},
		},
	}}
	unifi.SyncSiteNetworkSettings(s)
	tr := newAnomalyTracker()
	tr.Seed(s, nil, time.Now())
	for _, edit := range []bool{false, true, false} {
		if edit {
			s.SecuritySettings.IPSAllowlist[0].Direction = "dest"
		}
		slices.Reverse(s.SecuritySettings.IPSAllowlist)
		unifi.SyncSiteNetworkSettings(s)
		events := tr.EvaluateSiteTelemetry(s, nil)
		if edit && (len(events) != 1 || events[0].Type != "config_drift") || !edit && len(events) != 0 {
			t.Fatalf("edit %t: events %+v", edit, events)
		}
	}
}

// TestHoneypotNetworkDrift checks that moving a honeypot changes the settings
// baseline even when the addresses and the number of assignments stay the same.
func TestHoneypotNetworkDrift(t *testing.T) {
	s := &unifi.Snapshot{SecuritySettings: &unifi.SiteSecuritySettings{
		HoneypotEnabled: true, HoneypotNetworkIDs: []string{"lab", "office"},
	}}
	unifi.SyncSiteNetworkSettings(s)
	tr := newAnomalyTracker()
	tr.Seed(s, nil, time.Now())
	for _, poll := range []struct {
		ids   []string
		drift bool
	}{
		{[]string{"office", "lab"}, false},
		{[]string{"office", "guest"}, true},
		{[]string{"guest", "office"}, false},
	} {
		s.SecuritySettings.HoneypotNetworkIDs = poll.ids
		unifi.SyncSiteNetworkSettings(s)
		events := tr.EvaluateSiteTelemetry(s, nil)
		if poll.drift && (len(events) != 1 || events[0].Type != "config_drift") || !poll.drift && len(events) != 0 {
			t.Fatalf("honeypot networks %v: events %+v", poll.ids, events)
		}
	}
}

// TestVPNMergedFeedHiccupsDoNotFlap checks that a partial list from either
// endpoint cannot replace the complete baseline, even if its session IDs differ.
func TestVPNMergedFeedHiccupsDoNotFlap(t *testing.T) {
	v2 := unifi.VPNConnection{ID: "v2-id", User: "alice", Type: "openvpn"}
	legacy := v2
	legacy.ID = "legacy-id"
	wg := unifi.VPNConnection{ID: "wg-id", User: "laptop", Type: "wireguard-server"}
	snapshot := func(available bool, peers ...unifi.VPNConnection) *unifi.Snapshot {
		return &unifi.Snapshot{
			Visibility: &unifi.SiteVisibility{VPNAvailable: available},
			Health:     &unifi.SystemHealth{ActiveVPNUsers: len(peers), VPNConnections: peers},
		}
	}
	complete := snapshot(true, v2, wg)
	legacyOnly := snapshot(false, legacy, wg)
	v2Only := snapshot(false, v2)
	tracker := newAnomalyTracker()
	tracker.Seed(complete, nil, time.Now())
	for i, snap := range []*unifi.Snapshot{legacyOnly, complete, v2Only, complete} {
		if got := tracker.EvaluateSiteTelemetry(snap, nil); len(got) > 0 {
			t.Errorf("poll %d emitted %+v", i, got)
		}
	}
	tracker = newAnomalyTracker()
	tracker.Seed(legacyOnly, nil, time.Now())
	if got := tracker.EvaluateSiteTelemetry(complete, nil); len(got) > 0 {
		t.Errorf("first complete poll after a partial peer list emitted %+v", got)
	}
	tracker = newAnomalyTracker()
	tracker.Seed(snapshot(false), nil, time.Now())
	recovered := snapshot(true, wg)
	if got := tracker.EvaluateSiteTelemetry(recovered, nil); len(got) > 0 {
		t.Errorf("first complete poll after startup emitted %+v", got)
	}
	if got := tracker.EvaluateSiteTelemetry(recovered, nil); len(got) > 0 {
		t.Errorf("unchanged poll after recovery emitted %+v", got)
	}
}

// TestVPNCountAlongsideStablePeer covers sessions that appear only in the
// controller's aggregate count while another peer has individual session details.
func TestVPNCountAlongsideStablePeer(t *testing.T) {
	wg := unifi.VPNConnection{ID: "wg", Type: "wireguard-server"}
	snap := &unifi.Snapshot{
		Health:     &unifi.SystemHealth{ActiveVPNUsers: 1, VPNConnections: []unifi.VPNConnection{wg}},
		Visibility: &unifi.SiteVisibility{VPNAvailable: true, HealthAvailable: true},
	}
	tracker := newAnomalyTracker()
	tracker.Seed(snap, nil, time.Now())
	for _, step := range []struct {
		count int
		peers []unifi.VPNConnection
		event string
	}{
		{2, []unifi.VPNConnection{wg}, "vpn_session_changed"},
		{1, []unifi.VPNConnection{wg}, "vpn_session_changed"},
		{0, nil, "vpn_disconnected"},
		{1, []unifi.VPNConnection{wg}, "vpn_connected"},
	} {
		snap.Health.ActiveVPNUsers, snap.Health.VPNConnections = step.count, step.peers
		if events := tracker.EvaluateSiteTelemetry(snap, nil); len(events) != 1 || events[0].Type != step.event {
			t.Errorf("count %d with %d peers emitted %+v, want %s", step.count, len(step.peers), events, step.event)
		}
	}
}

// TestPreserveUnavailableVPN checks that an incomplete poll retains a private
// copy of the last complete peer list while respecting fresh WAN data and counts.
func TestPreserveUnavailableVPN(t *testing.T) {
	prev := &unifi.Snapshot{
		Health:     &unifi.SystemHealth{WANStatus: "ok", WANIP: "192.0.2.1", ActiveVPNUsers: 2, VPNConnections: []unifi.VPNConnection{{ID: "wg"}}},
		Visibility: &unifi.SiteVisibility{VPNAvailable: true, HealthAvailable: true},
	}
	for _, tc := range []struct {
		name   string
		health *unifi.SystemHealth
		wan    string
		count  int
	}{
		{"missing health", nil, "", 2},
		{"missing peers", &unifi.SystemHealth{WANStatus: "down"}, "down", 2},
		{"higher count", &unifi.SystemHealth{ActiveVPNUsers: 3, VPNConnections: []unifi.VPNConnection{{ID: "partial"}}}, "", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{}, Health: tc.health}
			var e Engine
			e.adoptSnapshotLocked(prev, time.Now())
			e.adoptSnapshotLocked(next, time.Now())
			h := next.Health
			if next.Visibility.VPNAvailable || h == nil || h.WANStatus != tc.wan || h.WANIP != "" || h.ActiveVPNUsers != tc.count || !slices.Equal(h.VPNConnections, prev.Health.VPNConnections) {
				t.Fatalf("preserved health = %+v, visibility = %+v", h, next.Visibility)
			}
			h.VPNConnections[0].ID = "changed"
			if prev.Health.VPNConnections[0].ID != "wg" {
				t.Fatal("snapshot shares its peer list with the previous poll")
			}
		})
	}
}

// TestAnomalyTrackerPortTamperAndBehavioralSignals verifies detection of PoE
// cable swaps, inline hub MAC surges, STP blocking, dormant wakeups, wired/Wi-Fi
// swaps, IoT upload spikes, Evil-Twin APs, WAN/VPN transitions, and config drift.
func TestAnomalyTrackerPortTamperAndBehavioralSignals(t *testing.T) {
	now := time.Now().UTC()
	tr := newAnomalyTracker()

	initialPorts := map[string]portLiveState{
		"sw1|1": {
			DeviceName:    "Core Switch",
			DeviceIP:      "192.168.1.2",
			PortIdx:       1,
			PortName:      "Port 1",
			Zone:          "external",
			Up:            true,
			Enabled:       true,
			PoEPowerWatts: 9.2,
			MACTableCount: 1,
			STPState:      "forwarding",
		},
		"sw1|2": {
			DeviceName:    "Core Switch",
			DeviceIP:      "192.168.1.2",
			PortIdx:       2,
			PortName:      "Port 2",
			Zone:          "internal",
			Up:            true,
			Enabled:       true,
			MACTableCount: 1,
			STPState:      "forwarding",
		},
	}

	initSnap := &unifi.Snapshot{
		Devices: []unifi.Device{{Name: "AP1", MAC: "aa:bb:cc:11:22:33"}},
		WLANs:   []unifi.WLANConfig{{Name: "HomeWiFi", Enabled: true, Security: "wpapsk"}},
		KnownClients: []unifi.HistoricalClient{
			{
				MAC:      "11:22:33:44:55:66",
				Name:     "Old Tablet",
				IsWired:  false,
				LastSeen: now.Add(-45 * 24 * time.Hour).Unix(),
			},
		},
		Clients: []unifi.Client{
			{
				MAC:     "aa:aa:aa:aa:aa:aa",
				IP:      "192.168.1.50",
				Name:    "HVAC Bridge",
				TxBytes: 1 << 20,
			},
		},
		Health: &unifi.SystemHealth{
			WANStatus:      "ok",
			WANIP:          "203.0.113.10",
			ActiveVPNUsers: 0,
		},
		SecuritySettings: &unifi.SiteSecuritySettings{
			SSHEnabledKnown: true,
			IPSMode:         "ips",
		},
		RecentLogs: []unifi.ControllerLogEvent{
			{ID: "old-1", Category: "SECURITY", Event: "THREAT_BLOCKED", Severity: "high", Message: "old"},
		},
	}

	tr.Seed(initSnap, initialPorts, now)

	// 1. Test PoE cable-swap tamper + inline hub MAC surge + STP blocking.
	nextPorts := map[string]portLiveState{
		"sw1|1": {
			DeviceName:    "Core Switch",
			DeviceIP:      "192.168.1.2",
			PortIdx:       1,
			PortName:      "Port 1",
			Zone:          "external",
			Up:            true,
			Enabled:       true,
			PoEPowerWatts: 0.0, // PoE camera replaced by battery laptop!
			MACTableCount: 2,   // and an inline hub!
			STPState:      "forwarding",
		},
		"sw1|2": {
			DeviceName:    "Core Switch",
			DeviceIP:      "192.168.1.2",
			PortIdx:       2,
			PortName:      "Port 2",
			Zone:          "internal",
			Up:            true,
			Enabled:       true,
			MACTableCount: 1,
			STPState:      "discarding",
		},
	}
	portEvs := tr.EvaluatePortAnomalies(initialPorts, nextPorts)
	seenTypes := map[string]string{}
	for _, ev := range portEvs {
		seenTypes[ev.Type] = ev.Severity
	}
	if seenTypes["port_poe_tamper"] != "critical" {
		t.Errorf("expected critical port_poe_tamper, got %v", portEvs)
	}
	if seenTypes["port_mac_surge"] != "critical" {
		t.Errorf("expected critical port_mac_surge, got %v", portEvs)
	}
	if seenTypes["port_stp_blocked"] != "high" {
		t.Errorf("expected high port_stp_blocked, got %v", portEvs)
	}

	// 2. Test dormant wakeup (>30d) + Wi-Fi->Wired medium swap.
	joinEvs := tr.EvaluateClientJoinAnomalies(unifi.Client{
		MAC:         "11:22:33:44:55:66",
		IP:          "192.168.1.77",
		Name:        "Old Tablet",
		IsWired:     true,
		NetworkName: "Default",
	}, now, nil)
	joinTypes := map[string]bool{}
	for _, ev := range joinEvs {
		joinTypes[ev.Type] = true
	}
	if !joinTypes["client_dormant_wakeup"] || !joinTypes["client_medium_swap"] {
		t.Errorf("expected both dormant wakeup and medium swap, got %+v", joinEvs)
	}

	// 3. Test IoT upload spike (>= 50 MB in <= 5m).
	spikeEvs := tr.EvaluateIoTUploadSpikes(
		[]unifi.Client{{
			MAC:     "aa:aa:aa:aa:aa:aa",
			IP:      "192.168.1.50",
			Name:    "HVAC Bridge",
			TxBytes: 70 << 20, // +69 MB in 1 minute
		}},
		map[string]classify.Result{"192.168.1.50": {Category: "iot"}},
		now.Add(1*time.Minute),
	)
	if len(spikeEvs) != 1 || spikeEvs[0].Type != "iot_upload_spike" {
		t.Fatalf("expected iot_upload_spike, got %+v", spikeEvs)
	}

	// 4. Test Evil-Twin AP, WAN IP change, VPN connect, config drift, and new IDS/Admin logs.
	nextSnap := &unifi.Snapshot{
		Devices: initSnap.Devices,
		WLANs:   initSnap.WLANs,
		RogueAPs: []unifi.RogueAP{
			{BSSID: "77:88:99:aa:bb:cc", ESSID: "HomeWiFi", OUI: "Rogue", Channel: 1, RSSI: -50},
		},
		Health: &unifi.SystemHealth{
			WANStatus:      "ok",
			WANIP:          "198.51.100.42",
			ActiveVPNUsers: 1,
			VPNConnections: []unifi.VPNConnection{
				{ID: "wg-1", User: "alice", Type: "wireguard", RemoteIP: "192.0.2.5", LocalIP: "10.9.0.2"},
			},
		},
		SecuritySettings: &unifi.SiteSecuritySettings{
			SSHEnabledKnown: true,
			SSHEnabled:      true,
			IPSMode:         "ips",
		},
	}
	freshLogs := []unifi.ControllerLogEvent{
		{ID: "old-1", Category: "SECURITY", Event: "THREAT_BLOCKED", Severity: "high", Message: "old"},
		{ID: "new-ids-2", Category: "SECURITY", Event: "THREAT_BLOCKED", Severity: "high", Message: "IDS blocked 198.51.100.99"},
		{ID: "block", Category: "SECURITY", SubCategory: "FIREWALL", Policy: "Guest rules", Severity: "high"},
		{ID: "other", Category: "SECURITY", Event: "OTHER", Severity: "low"},
		{ID: "admin:new-3", Category: "ADMIN", Event: "ADMIN_ACCESS", Severity: "medium", Admin: "ops", Message: "ops accessed UniFi"},
	}
	siteEvs := tr.EvaluateSiteTelemetry(nextSnap, freshLogs)
	siteTypes := map[string]bool{}
	for _, ev := range siteEvs {
		siteTypes[ev.Type] = true
		if ev.Type == "firewall_block" && (ev.Severity != "info" || ev.Policy != "Guest rules") {
			t.Errorf("unexpected firewall event: %+v", ev)
		}
		if ev.Type == "controller_log" && ev.Severity != "low" {
			t.Errorf("unexpected controller log severity: %+v", ev)
		}
	}
	for _, wantType := range []string{"ids_threat", "firewall_block", "controller_log", "admin_activity", "wifi_evil_twin", "wan_ip_changed", "vpn_connected", "config_drift"} {
		if !siteTypes[wantType] {
			t.Errorf("missing expected live event %q; got %+v", wantType, siteEvs)
		}
	}
}

// TestSystemLogStartupCutoff distinguishes history omitted at startup from events
// that occur while either log endpoint is unavailable.
func TestSystemLogStartupCutoff(t *testing.T) {
	now := time.Now().UTC()
	old := unifi.ControllerLogEvent{ID: "admin:old", Timestamp: now.Add(-time.Hour), Category: "ADMIN"}
	boundary := unifi.ControllerLogEvent{ID: "boundary", Timestamp: now, Event: "THREAT_DETECTED"}
	first := unifi.ControllerLogEvent{ID: "first", Timestamp: now.Add(time.Second), Event: "THREAT_DETECTED"}
	second := unifi.ControllerLogEvent{ID: "admin:second", Timestamp: now.Add(time.Minute), Category: "ADMIN"}
	partial := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{MissingFeeds: []string{"system-logs (HTTP 503)"}}}
	stale := unifi.ControllerLogEvent{ID: "admin:previous", Timestamp: now.Add(-3 * time.Hour), Category: "ADMIN"}
	for _, tc := range []struct {
		seed       []unifi.ControllerLogEvent
		date, host time.Time
	}{
		{nil, now, now.Add(time.Hour)},
		{[]unifi.ControllerLogEvent{old}, now, now.Add(time.Hour)},
		{[]unifi.ControllerLogEvent{stale}, time.Time{}, now},
	} {
		partial.RecentLogs, partial.ControllerTime = tc.seed, tc.date
		a := newAnomalyTracker()
		a.Seed(partial, nil, tc.host)
		for _, step := range []struct {
			snap *unifi.Snapshot
			logs []unifi.ControllerLogEvent
			want []string
		}{
			{partial, nil, nil},
			{partial, []unifi.ControllerLogEvent{first, boundary}, []string{first.ID}},
			{&unifi.Snapshot{}, []unifi.ControllerLogEvent{second, first, old}, []string{second.ID}},
			{&unifi.Snapshot{}, []unifi.ControllerLogEvent{second, first, boundary, old}, nil},
		} {
			var ids []string
			for _, ev := range a.EvaluateSiteTelemetry(step.snap, step.logs) {
				ids = append(ids, ev.LogID)
			}
			if !slices.Equal(ids, step.want) {
				t.Errorf("seed %v: live IDs = %v, want %v", tc.seed, ids, step.want)
			}
		}
	}
}

// TestUploadSampleRetention keeps useful counter samples and alert cooldowns
// through short gaps, then releases them once neither can affect a comparison.
func TestUploadSampleRetention(t *testing.T) {
	now := time.Now()
	camera := unifi.Client{MAC: "02:00:00:00:00:01", TxBytes: 1 << 20}
	classes := map[string]classify.Result{camera.MAC: {Category: classify.CategoryCamera}}
	a := newAnomalyTracker()
	a.Seed(&unifi.Snapshot{Clients: []unifi.Client{camera}}, nil, now)
	a.EvaluateIoTUploadSpikes(nil, classes, now.Add(2*time.Minute))
	camera.TxBytes += 60 << 20
	if ev := a.EvaluateIoTUploadSpikes([]unifi.Client{camera}, classes, now.Add(5*time.Minute)); len(ev) != 1 || ev[0].Type != "iot_upload_spike" {
		t.Fatalf("spike across a short gap = %+v", ev)
	}
	a.EvaluateIoTUploadSpikes(nil, classes, now.Add(20*time.Minute))
	camera.TxBytes = 1 << 20
	a.EvaluateIoTUploadSpikes([]unifi.Client{camera}, classes, now.Add(21*time.Minute))
	camera.TxBytes += 60 << 20
	if ev := a.EvaluateIoTUploadSpikes([]unifi.Client{camera}, classes, now.Add(22*time.Minute)); len(ev) != 0 {
		t.Fatalf("alert during cooldown: %+v", ev)
	}
	a.EvaluateIoTUploadSpikes(nil, classes, now.Add(36*time.Minute))
	if len(a.clientTx) != 0 {
		t.Fatalf("retained %d expired upload samples", len(a.clientTx))
	}
}

// TestClientHistoryRetention preserves dormant and medium comparisons for returning
// clients and controller history rows, but eventually forgets unreported clients.
func TestClientHistoryRetention(t *testing.T) {
	now := time.Now().UTC()
	local := unifi.Client{MAC: "02:00:00:00:00:01", IsWired: true}
	old := unifi.HistoricalClient{MAC: "02:00:00:00:00:02", IsWired: true, LastSeen: now.Add(-180 * 24 * time.Hour).Unix()}
	a := newAnomalyTracker()
	a.Seed(&unifi.Snapshot{Clients: []unifi.Client{local}, KnownClients: []unifi.HistoricalClient{old}}, nil, now)
	for _, days := range []int{31, 91} {
		at := now.Add(time.Duration(days) * 24 * time.Hour)
		a.EvaluateSiteTelemetry(&unifi.Snapshot{CollectedAt: at, KnownClients: []unifi.HistoricalClient{old}}, nil)
		for _, mac := range []string{local.MAC, old.MAC} {
			var kinds []string
			for _, ev := range a.EvaluateClientJoinAnomalies(unifi.Client{MAC: mac}, at, nil) {
				kinds = append(kinds, ev.Type)
			}
			want := []string{"client_dormant_wakeup", "client_medium_swap"}
			if days == 91 && mac == local.MAC {
				want = nil
			}
			if !slices.Equal(kinds, want) {
				t.Errorf("%s after %dd: events %v, want %v", mac, days, kinds, want)
			}
		}
	}
	if len(a.knownHistory) != 1 {
		t.Fatalf("retained %d client histories, want the controller row only", len(a.knownHistory))
	}
}

// TestClientHistoryInventoryLimit keeps a large current inventory intact, then
// drops the least recently reported identity when the inventory shrinks.
func TestClientHistoryInventoryLimit(t *testing.T) {
	now := time.Now().UTC()
	var history []unifi.HistoricalClient
	for i := range clientHistoryLimit + 1 {
		history = append(history, unifi.HistoricalClient{MAC: fmt.Sprintf("02:00:00:00:%02x:%02x", i>>8, i&255), IsWired: true})
	}
	a := newAnomalyTracker()
	a.Seed(&unifi.Snapshot{KnownClients: history}, nil, now)
	if len(a.knownHistory) != len(history) {
		t.Fatalf("retained %d of %d current clients", len(a.knownHistory), len(history))
	}
	at := now.Add(time.Minute)
	a.EvaluateSiteTelemetry(&unifi.Snapshot{CollectedAt: at, Visibility: &unifi.SiteVisibility{MissingFeeds: []string{"known-clients (HTTP 503)"}}}, nil)
	if events := a.EvaluateClientJoinAnomalies(unifi.Client{MAC: history[0].MAC}, at, nil); len(events) != 1 || events[0].Type != "client_medium_swap" {
		t.Errorf("early client returning during the inventory outage: %v", events)
	}
	a.EvaluateSiteTelemetry(&unifi.Snapshot{CollectedAt: at, KnownClients: history[:1]}, nil)
	if len(a.knownHistory) != clientHistoryLimit {
		t.Fatalf("retained %d histories after inventory shrank, want %d", len(a.knownHistory), clientHistoryLimit)
	}
	for i, want := range []int{1, 0, 1} {
		events := a.EvaluateClientJoinAnomalies(unifi.Client{MAC: history[i].MAC}, at, nil)
		if len(events) != want || want == 1 && events[0].Type != "client_medium_swap" {
			t.Errorf("client %d emitted %v, want %d medium swaps", i, events, want)
		}
	}
}

// TestIoTUploadAcrossStationOutage covers a camera uploading 6 MiB per minute
// whose next real counter observation arrives after two five-minute windows.
func TestIoTUploadAcrossStationOutage(t *testing.T) {
	now := time.Now()
	camera := unifi.Client{MAC: "02:00:00:00:00:01", TxBytes: 1 << 20}
	start := &unifi.Snapshot{Clients: []unifi.Client{camera}}
	classes := map[string]classify.Result{camera.MAC: {Category: classify.CategoryCamera}}
	tr := newAnomalyTracker()
	tr.Seed(start, nil, now)

	outage := &unifi.Snapshot{Clients: []unifi.Client{{MAC: camera.MAC}},
		Visibility: &unifi.SiteVisibility{MissingFeeds: []string{"client-enrichment (HTTP 503)"}}}
	midpoint := now.Add(5 * time.Minute)
	outage.PreserveUnavailableClientEnrichment(start, now, midpoint, 0)
	tr.EvaluateIoTUploadSpikes(outage.Clients, classes, midpoint)
	camera.TxBytes += 60 << 20
	if events := tr.EvaluateIoTUploadSpikes([]unifi.Client{camera}, classes, now.Add(10*time.Minute)); len(events) != 0 {
		t.Fatalf("steady upload during station outage generated %v", events)
	}
}

// TestEvaluateIoTUploadSpikesIPv6OnlyClient verifies that an IPv6-only IoT
// device classified via classify.ClassifyAll triggers iot_upload_spike when it
// uploads 200 MiB within the anomaly window.
func TestEvaluateIoTUploadSpikesIPv6OnlyClient(t *testing.T) {
	ouiDB := oui.New("")
	_ = ouiDB.Load()
	classifier, err := classify.Load(classifydata.BuiltinFS, ouiDB)
	if err != nil {
		t.Fatalf("classify.Load: %v", err)
	}

	now := time.Now().UTC()
	v6IoT := unifi.Client{
		MAC:         "02:aa:bb:cc:dd:66",
		IPv6:        []string{"fd00:20::42"},
		Name:        "shelly-plug-kitchen",
		Hostname:    "shellyplug-s-123456",
		OUI:         "Espressif Inc.",
		NetworkName: "IoT",
		TxBytes:     1 << 20,
	}
	snap := &unifi.Snapshot{
		Site:    "default",
		Clients: []unifi.Client{v6IoT},
	}
	_, classes := classifier.ClassifyAll(snap, nil)
	if got := classes.ForClient(v6IoT); got.Category != classify.CategoryIoT {
		t.Fatalf("expected ClassifyAll to classify IPv6-only client as iot, got %+v (map=%+v)", got, classes)
	}

	tr := newAnomalyTracker()
	tr.Seed(snap, nil, now)

	v6IoTSpiked := v6IoT
	v6IoTSpiked.TxBytes = (1 << 20) + (200 << 20)
	evs := tr.EvaluateIoTUploadSpikes([]unifi.Client{v6IoTSpiked}, classes, now.Add(2*time.Minute))
	if len(evs) != 1 {
		t.Fatalf("expected 1 iot_upload_spike event for IPv6-only IoT client, got %+v", evs)
	}
	if evs[0].Type != "iot_upload_spike" || evs[0].Severity != "high" || evs[0].IP != "fd00:20::42" {
		t.Fatalf("unexpected IPv6-only iot_upload_spike event: %+v", evs[0])
	}
	if !strings.Contains(evs[0].Summary, "fd00:20::42") {
		t.Fatalf("expected IPv6 address in spike summary, got %q", evs[0].Summary)
	}
}

// TestWirelessConfigurationDrift keeps WPA and VLAN changes visible while
// tolerating a missing optional AP group membership feed.
func TestWirelessConfigurationDrift(t *testing.T) {
	w := unifi.WLANConfig{ID: "w", Enabled: true, Name: "Shared", NetworkID: "office", Security: "wpapsk", WPAEnc: "ccmp",
		PPSKEnabled: true, PPSKNetworkIDs: []string{"iot"}, APGroupIDs: []string{"group"}, BroadcastAPMACs: []string{"02:00:00:00:00:01"}}
	base := wlansOnlySignature([]unifi.WLANConfig{w})
	for _, change := range []func(*unifi.WLANConfig){
		func(w *unifi.WLANConfig) { w.WPAEnc = "tkip" },
		func(w *unifi.WLANConfig) { w.PPSKNetworkIDs = []string{"guest"} },
		func(w *unifi.WLANConfig) { w.APGroupIDs = []string{"other"} },
	} {
		changed := w
		change(&changed)
		if wlansOnlySignature([]unifi.WLANConfig{changed}) == base {
			t.Error("configuration change went undetected")
		}
	}
	w.BroadcastAPMACs = nil
	if wlansOnlySignature([]unifi.WLANConfig{w}) != base {
		t.Error("missing optional AP groups triggered drift")
	}
}

// TestUplinkRotationAndUPnPDrift verifies independent WAN baselines and gateway mapping settings.
func TestUplinkRotationAndUPnPDrift(t *testing.T) {
	a := newAnomalyTracker()
	s := &unifi.Snapshot{Health: &unifi.SystemHealth{WANInterfaces: []unifi.WANInterface{
		{Name: "wan", IP: "192.0.2.1"}, {Name: "wan2", IP: "198.51.100.1"},
	}}, SecuritySettings: &unifi.SiteSecuritySettings{UPnPEnabled: true, UPnPSecureMode: true, UPnPWANInterface: "wan"}}
	a.Seed(s, nil, time.Now())
	slices.Reverse(s.Health.WANInterfaces)
	s.Health.WANIP = "203.0.113.1"
	if ev := a.EvaluateSiteTelemetry(s, nil); len(ev) != 0 {
		t.Fatal(ev)
	}
	s.Health.WANInterfaces[0].IP = "198.51.100.2"
	ev := a.EvaluateSiteTelemetry(s, nil)
	if len(ev) != 1 || ev[0].Type != "wan_ip_changed" || !strings.Contains(ev[0].Summary, "wan2") || !strings.Contains(ev[0].Summary, "198.51.100.1 -> 198.51.100.2") {
		t.Fatal(ev)
	}
	for _, set := range []func(){func() { s.SecuritySettings.UPnPSecureMode = false }, func() { s.SecuritySettings.UPnPWANInterface = "wan2" }} {
		set()
		ev = a.EvaluateSiteTelemetry(s, nil)
		if len(ev) != 1 || ev[0].Type != "config_drift" {
			t.Fatal(ev)
		}
		if ev = a.EvaluateSiteTelemetry(s, nil); len(ev) != 0 {
			t.Fatal(ev)
		}
	}
	for _, poll := range []struct{ enabled, known, drift bool }{
		{false, true, true}, {false, false, false}, {false, true, false}, {false, false, false}, {true, true, true},
	} {
		s.SecuritySettings.UPnPEnabled, s.SecuritySettings.UPnPEnabledKnown = poll.enabled, poll.known
		ev := a.EvaluateSiteTelemetry(s, nil)
		if slices.ContainsFunc(ev, func(e LiveEvent) bool { return e.Type == "config_drift" }) != poll.drift {
			t.Errorf("UPnP enabled=%t known=%t: %+v", poll.enabled, poll.known, ev)
		}
	}
}

// TestDuplicateWANSlots keeps a shadow gateway from reporting an IP rotation on every poll.
func TestDuplicateWANSlots(t *testing.T) {
	a := newAnomalyTracker()
	h := &unifi.SystemHealth{WANInterfaces: []unifi.WANInterface{
		{Name: "wan", Up: true, IP: "192.0.2.1"}, {Name: "wan", IP: "192.0.2.2"},
	}}
	for range 2 {
		if ev := a.trackWANIPs(h); len(ev) != 0 {
			t.Fatal(ev)
		}
		slices.Reverse(h.WANInterfaces)
	}
	h.WANInterfaces[0].IP = "192.0.2.3"
	if ev := a.trackWANIPs(h); len(ev) != 1 || !strings.Contains(ev[0].Summary, "192.0.2.1 -> 192.0.2.3") {
		t.Fatal(ev)
	}
}

// TestVPNCountHealthOutage keeps a WAN-only observation from resetting the aggregate baseline.
func TestVPNCountHealthOutage(t *testing.T) {
	now := time.Now()
	good := &unifi.Snapshot{Visibility: &unifi.SiteVisibility{HealthAvailable: true, VPNAvailable: true}, Health: &unifi.SystemHealth{ActiveVPNUsers: 3}}
	a := newAnomalyTracker()
	var e Engine
	e.adoptSnapshotLocked(good, now)
	a.Seed(good, nil, now)
	outage := &unifi.Snapshot{Visibility: new(unifi.SiteVisibility), Health: &unifi.SystemHealth{WANInterfaces: []unifi.WANInterface{{Name: "wan", IP: "192.0.2.1"}}}}
	for _, s := range []*unifi.Snapshot{outage, good} {
		e.adoptSnapshotLocked(s, now.Add(16*time.Minute))
		if ev := a.EvaluateSiteTelemetry(s, nil); len(ev) != 0 || a.lastVPNCount != 3 {
			t.Fatal(ev, a.lastVPNCount)
		}
	}
}

// TestPolicyTableOrder checks equivalent selector and membership orderings without mutating inventory.
func TestPolicyTableOrder(t *testing.T) {
	rule := unifi.SwitchACL{ID: "rule", Index: 1, DeviceMACs: []string{"b", "a"}, NetworkIDs: []string{"z", "y"},
		Source: unifi.PolicyEndpoint{Ports: []int{443, 80}, GroupMembers: map[string][]string{"clients": {"b", "a"}}}}
	other := unifi.SwitchACL{ID: "other"}
	before := switchACLSignature([]unifi.SwitchACL{rule, other})
	if rule.DeviceMACs[0] != "b" || rule.Source.Ports[0] != 443 || rule.Source.GroupMembers["clients"][0] != "b" {
		t.Fatal("signature mutated ACL")
	}
	slices.Reverse(rule.DeviceMACs)
	slices.Reverse(rule.NetworkIDs)
	slices.Reverse(rule.Source.Ports)
	slices.Reverse(rule.Source.GroupMembers["clients"])
	if before != switchACLSignature([]unifi.SwitchACL{other, rule}) {
		t.Fatal("ACL member order changed signature")
	}
	rule.Index++
	if before == switchACLSignature([]unifi.SwitchACL{other, rule}) {
		t.Fatal("ACL priority lost")
	}
	z := unifi.FirewallZone{ID: "one", NetworkIDs: []string{"b", "a"}}
	sig := zonesSignature([]unifi.FirewallZone{z, {ID: "two"}})
	slices.Reverse(z.NetworkIDs)
	if sig != zonesSignature([]unifi.FirewallZone{{ID: "two"}, z}) {
		t.Fatal("zone member order changed signature")
	}
	z.NetworkIDs = z.NetworkIDs[:1]
	if sig == zonesSignature([]unifi.FirewallZone{{ID: "two"}, z}) {
		t.Fatal("zone membership lost")
	}
	settings := &unifi.SiteSecuritySettings{EnabledConntrackALGs: []string{"sip", "ftp"}}
	sig = settingsOnlySignature(settings)
	slices.Reverse(settings.EnabledConntrackALGs)
	if sig != settingsOnlySignature(settings) {
		t.Fatal("ALG enumeration order changed settings")
	}
}
