// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package unifi

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// rawWLAN maps /api/s/<site>/rest/wlanconf entries.
type rawWLAN struct {
	ID            string `json:"_id"`
	Name          string `json:"name"`
	Enabled       bool   `json:"enabled"`
	Security      string `json:"security"`
	WPAMode       string `json:"wpa_mode"`
	WPA3Support   bool   `json:"wpa3_support"`
	PMFMode       string `json:"pmf_mode"`
	L2Isolation   bool   `json:"l2_isolation"`
	IsGuest       bool   `json:"is_guest"`
	NetworkConfID string `json:"networkconf_id"`
	// WPAEnc identifies ciphers allowed by the WLAN.
	WPAEnc string `json:"wpa_enc"`
	// WPA3Transition allows WPA2 fallback.
	WPA3Transition bool `json:"wpa3_transition"`
	// WPA3Enhanced192 enables the 192-bit Enterprise suite.
	WPA3Enhanced192 bool `json:"wpa3_enhanced_192"`
	// OWE enables Enhanced Open on controllers using a separate flag.
	OWE bool `json:"owe"`
	// PPSKEnabled activates per-key network assignments.
	PPSKEnabled bool `json:"private_preshared_keys_enabled"`
	// PrivatePresharedKeys decodes only the network assignment of each key.
	PrivatePresharedKeys []struct {
		// NetworkConfID identifies the network selected by this assignment.
		NetworkConfID string `json:"networkconf_id"`
	} `json:"private_preshared_keys"`
	// APGroupIDs selects groups when the WLAN uses a custom broadcast scope.
	APGroupIDs []string `json:"ap_group_ids"`
	// APGroupMode selects all APs or specific groups.
	APGroupMode string `json:"ap_group_mode"`
}

// rawAPGroup maps a v2 AP group to its inventory members.
type rawAPGroup struct {
	// ID is the group identifier used by WLAN configurations.
	ID string `json:"_id"`
	// Name identifies the built-in All APs group.
	Name string `json:"name"`
	// DeviceMACs lists the physical APs assigned to the group.
	DeviceMACs []string `json:"device_macs"`
}

// rawRogueAP maps /api/s/<site>/stat/rogueap entries.
type rawRogueAP struct {
	BSSID    string `json:"bssid"`
	ESSID    string `json:"essid"`
	APMAC    string `json:"ap_mac"`
	Channel  int    `json:"channel"`
	Band     string `json:"band"`
	Security string `json:"security"`
	OUI      string `json:"oui"`
	// Signal is the signed dBm reading on recent controllers.
	Signal   int   `json:"signal"`
	RSSI     int   `json:"rssi"`
	IsRogue  bool  `json:"is_rogue"`
	IsUBNT   bool  `json:"is_ubnt"`
	IsAdhoc  bool  `json:"is_adhoc"`
	LastSeen int64 `json:"last_seen"`
}

// rawHealth maps /api/s/<site>/stat/health subsystem entries.
type rawHealth struct {
	Subsystem           string `json:"subsystem"`
	Status              string `json:"status"`
	WANIP               string `json:"wan_ip"`
	RemoteUserNumActive int    `json:"remote_user_num_active"`
}

// rawHistoricalUser maps /api/s/<site>/rest/user entries.
type rawHistoricalUser struct {
	MAC string `json:"mac"`
	// UseFixedIP indicates whether the stored fixed address is an active reservation.
	UseFixedIP              bool   `json:"use_fixedip"`
	FixedIP                 string `json:"fixed_ip"`
	Name                    string `json:"name"`
	Hostname                string `json:"hostname"`
	IsWired                 bool   `json:"is_wired"`
	FirstSeen               int64  `json:"first_seen"`
	LastSeen                int64  `json:"last_seen"`
	DisconnectTimestamp     int64  `json:"disconnect_timestamp"`
	LastConnectionNetName   string `json:"last_connection_network_name"`
	LastConnectionNetworkID string `json:"last_connection_network_id"`
}

// rawVPNConnectionsResponse maps GET /v2/api/site/<site>/vpn/connections.
type rawVPNConnectionsResponse struct {
	Connections *[]struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		User     string `json:"user"`
		Username string `json:"username"`
		Type     string `json:"type"`
		RemoteIP string `json:"remote_ip"`
		ClientIP string `json:"client_ip"`
		LocalIP  string `json:"local_ip"`
		IP       string `json:"ip"`
	} `json:"connections"`
}

// rawRemoteUserVPN maps GET /api/s/<site>/stat/remoteuservpn entries, which
// report active remote-access sessions including WireGuard server peers that
// UniFi OS omits from stat/health and /v2/api/site/<site>/vpn/connections.
type rawRemoteUserVPN struct {
	// ID is the controller's session identifier.
	ID string `json:"id"`
	// Name is the connection's display name.
	Name string `json:"name"`
	// Interface names the VPN interface when the controller omits Name.
	Interface string `json:"interface"`
	// User identifies the connected peer or account.
	User string `json:"user"`
	// Username is an alternative spelling of User.
	Username string `json:"username"`
	// VPNType identifies the protocol and may include the server role.
	VPNType string `json:"vpn_type"`
	// Type is the protocol when VPNType is absent.
	Type string `json:"type"`
	// RemoteIP is the peer's address outside the tunnel.
	RemoteIP string `json:"remote_ip"`
	// TunnelIP is the address assigned to the peer inside the VPN.
	TunnelIP string `json:"tunnel_ip"`
	// LocalIP is an alternative spelling of TunnelIP.
	LocalIP string `json:"local_ip"`
	// ClientIP holds the assigned address when tunnel_ip and local_ip are absent.
	ClientIP string `json:"client_ip"`
	// IP is the fallback address for rows without a dedicated tunnel address field.
	IP string `json:"ip"`
	// Up is absent on controllers that only list active sessions.
	Up *vpnUpFlag `json:"up"`
}

// vpnUpFlag accepts the boolean and integer forms of the controller's session flag.
type vpnUpFlag bool

// UnmarshalJSON rejects unknown states so a malformed feed cannot imply a disconnect.
func (up *vpnUpFlag) UnmarshalJSON(raw []byte) error {
	switch string(raw) {
	case "true", "1":
		*up = true
	case "false", "0":
		*up = false
	default:
		return errors.New("invalid VPN up flag")
	}
	return nil
}

// rawSystemLogEntry maps one item from POST /v2/api/site/<site>/system-log/all.
type rawSystemLogEntry struct {
	ID        string `json:"id"`
	Timestamp int64  `json:"timestamp"`
	Category  string `json:"category"`
	// SubCategory identifies the subsystem within the broad SECURITY feed.
	SubCategory string `json:"subcategory"`
	// SubCategoryAlt accepts the subsystem spelling used by other controller versions.
	SubCategoryAlt string `json:"sub_category"`
	// Type carries an event identifier on controllers that report it separately.
	Type       string                     `json:"type"`
	Event      string                     `json:"event"`
	Key        string                     `json:"key"`
	Severity   string                     `json:"severity"`
	TitleRaw   string                     `json:"title_raw"`
	MessageRaw string                     `json:"message_raw"`
	Parameters map[string]json.RawMessage `json:"parameters"`
}

// rawAdminActivityEntry maps one item from POST /v2/api/site/<site>/system-log/admin-activity.
type rawAdminActivityEntry struct {
	ID         string                     `json:"id"`
	Timestamp  int64                      `json:"timestamp"`
	Key        string                     `json:"key"`
	IP         string                     `json:"ip"`
	Platform   string                     `json:"platform"`
	Message    string                     `json:"message"`
	MessageRaw string                     `json:"message_raw"`
	Parameters map[string]json.RawMessage `json:"parameters"`
	Count      int                        `json:"count"`
	Object     string                     `json:"object"`
	Section    string                     `json:"section"`
	Changes    []json.RawMessage          `json:"changes"`
	Target     *struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		Section string `json:"section"`
	} `json:"target"`
	Admin *struct {
		Name string `json:"name"`
	} `json:"admin"`
}

// siteTelemetry bundles best-effort security posture & event data fetched
// concurrently alongside core topology.
type siteTelemetry struct {
	missing        []string
	wlans          []rawWLAN
	wlansOK        bool
	wlansErr       error
	apGroups       []rawAPGroup
	rogueAPs       []rawRogueAP
	settings       *SiteSecuritySettings
	globalSwitch   *rawGlobalSwitch
	settingsOK     bool
	settingsOutage bool
	health         *SystemHealth
	healthOK       bool
	vpnOK          bool
	knownUsers     []rawHistoricalUser
	recentLogs     []ControllerLogEvent
	portConfs      []rawPortConf
	portConfsOK    bool
	portConfsErr   error
}

// fetchSiteTelemetry concurrently retrieves Wi-Fi configs, neighboring rogue APs,
// non-secret security settings, WAN/VPN health, historical clients, switch port
// profiles, and recent controller security/admin logs. Every sub-call is
// best-effort so older controllers or restricted permissions never break core
// snapshot collection.
func (c *Controller) fetchSiteTelemetry(ctx context.Context) siteTelemetry {
	prefix, site := c.sessionPrefixAndSite()
	ref := url.PathEscape(site)
	base := prefix + "/api/s/" + ref + "/"
	wlans := asyncFeed(func() ([]rawWLAN, error) { return getLegacyRows[rawWLAN](ctx, c, base+"rest/wlanconf") })
	groups := asyncFeed(func() ([]rawAPGroup, error) {
		return getJSONArray[rawAPGroup](ctx, c, prefix+"/v2/api/site/"+ref+"/apgroups")
	})
	aps := asyncFeed(func() ([]rawRogueAP, error) { return getLegacyRows[rawRogueAP](ctx, c, base+"stat/rogueap") })
	users := asyncFeed(func() ([]rawHistoricalUser, error) { return getLegacyRows[rawHistoricalUser](ctx, c, base+"rest/user") })
	profiles := asyncFeed(func() ([]rawPortConf, error) { return getLegacyRows[rawPortConf](ctx, c, base+"rest/portconf") })
	settings := asyncFeed(func() ([]map[string]any, error) { return getLegacyRows[map[string]any](ctx, c, base+"rest/setting") })
	health := asyncFeed(func() ([]rawHealth, error) { return getLegacyRows[rawHealth](ctx, c, base+"stat/health") })
	remoteVPN := asyncFeed(func() ([]rawRemoteUserVPN, error) {
		return getLegacyRows[rawRemoteUserVPN](ctx, c, base+"stat/remoteuservpn")
	})
	logs := asyncFeed(func() ([]ControllerLogEvent, error) {
		return c.FetchRecentLogs(ctx, time.Now().UTC().Add(-24*time.Hour))
	})
	var vpn rawVPNConnectionsResponse
	vpnErr := c.getJSON(ctx, prefix+"/v2/api/site/"+ref+"/vpn/connections", &vpn)
	if vpnErr == nil && vpn.Connections == nil {
		vpnErr = errors.New("missing VPN connections array")
	}
	w, r, u, p, s, h, rv, l := <-wlans, <-aps, <-users, <-profiles, <-settings, <-health, <-remoteVPN, <-logs
	// A single feed can cover controllers or roles that only expose one endpoint.
	// A transient failure on either feed leaves the list of peers incomplete.
	v2OK, rvOK := vpnErr == nil, rv.err == nil
	v2Unsup, rvUnsup := isOptionalEndpointUnsupported(vpnErr), isOptionalEndpointUnsupported(rv.err)
	vpnOK := (v2OK || v2Unsup) && (rvOK || rvUnsup) && (v2OK || rvOK)
	t := siteTelemetry{wlans: w.items, wlansOK: w.err == nil, wlansErr: w.err, rogueAPs: r.items, knownUsers: u.items, portConfs: p.items, portConfsOK: p.err == nil, portConfsErr: p.err, recentLogs: l.items, healthOK: h.err == nil && len(h.items) > 0, vpnOK: vpnOK}
	if groups := <-groups; groups.err == nil {
		t.apGroups = groups.items
	}
	t.missing = appendFeedError(t.missing, "rogue-aps", r.err)
	t.missing = appendFeedError(t.missing, "known-clients", u.err)
	t.missing = appendFeedError(t.missing, "health", h.err)
	if !vpnOK {
		t.missing = appendFeedError(t.missing, "vpn-connections", vpnErr)
		t.missing = appendFeedError(t.missing, "remote-user-vpn", rv.err)
	}
	t.missing = appendFeedError(t.missing, "system-logs", l.err)
	t.settingsOutage = errors.Is(s.err, errRelogin) || s.err != nil && !isOptionalEndpointUnsupported(s.err) && !isSessionExpiredError(s.err)
	// Require at least one setting section alongside a nil error: an empty
	// rest/setting array indicates insufficient permissions or an incomplete
	// response rather than all security features being disabled.
	if len(s.items) > 0 && s.err == nil {
		t.settingsOK = true
		t.settings = parseSecuritySettings(s.items)
		var err error
		t.globalSwitch, err = readGlobalSwitch(s.items)
		if err != nil {
			t.settings.GlobalSwitchSettingsUnknown = true
		}
		if !t.settings.HoneypotExclusionsKnown {
			t.missing = append(t.missing, "honeypot-settings (unavailable)")
		}
	}
	if len(h.items) > 0 || v2OK || rvOK {
		t.health = &SystemHealth{}
		for _, row := range h.items {
			switch strings.ToLower(row.Subsystem) {
			case "wan":
				t.health.WANStatus = row.Status
				t.health.WANIP = strings.TrimSpace(row.WANIP)
			case "vpn":
				t.health.ActiveVPNUsers = row.RemoteUserNumActive
			}
		}
		if v2OK {
			for _, v := range *vpn.Connections {
				t.health.VPNConnections = append(t.health.VPNConnections, VPNConnection{
					ID:       strings.TrimSpace(v.ID),
					Name:     strings.TrimSpace(v.Name),
					User:     firstNonEmpty(v.User, v.Username),
					Type:     strings.TrimSpace(v.Type),
					RemoteIP: strings.TrimSpace(v.RemoteIP),
					LocalIP:  firstNonEmpty(v.LocalIP, v.ClientIP, v.IP),
				})
			}
		}
		if rvOK {
			t.health.VPNConnections = mergeRemoteUserVPNs(t.health.VPNConnections, rv.items)
		}
		t.health.ActiveVPNUsers = max(t.health.ActiveVPNUsers, len(t.health.VPNConnections))
	}
	return t
}

const malformedGlobalSwitchFeed = "global-switch-settings (could not decode global_switch in /rest/setting)"

// rawGlobalSwitch retains the controller references until site inventory is available.
type rawGlobalSwitch struct {
	// Dot1XEnabled controls whether per-port authentication modes take effect.
	Dot1XEnabled *bool `json:"-"`
	// Dot1XFallbackNetworkID references the fallback VLAN in the controller inventory.
	Dot1XFallbackNetworkID string `json:"-"`
	// DHCPSnooping is absent when the controller omits the switch setting.
	DHCPSnooping *bool `json:"-"`
	// STPVersion selects the site-wide spanning tree protocol.
	STPVersion string `json:"-"`
	// SwitchExclusions identifies devices exempt from global switch settings.
	SwitchExclusions []string `json:"switch_exclusions"`
	// DeviceIsolation lists legacy network IDs with peer isolation enabled.
	DeviceIsolation []string `json:"acl_device_isolation"`
	// L3Isolation holds the directed source and destination network references.
	L3Isolation []struct {
		// SourceNetwork identifies the originating network.
		SourceNetwork string `json:"source_network"`
		// DestinationNetworks lists the networks blocked from the source.
		DestinationNetworks []string `json:"destination_networks"`
	} `json:"acl_l3_isolation"`
}

// readGlobalSwitch decodes the ACL fields together because an unreadable exclusion
// can change the scope of every ACL. Each advisory setting is optional and independent.
func readGlobalSwitch(rows []map[string]any) (*rawGlobalSwitch, error) {
	for _, row := range rows {
		if row["key"] == "global_switch" {
			raw, err := json.Marshal(row)
			if err != nil {
				return nil, err
			}
			var gs rawGlobalSwitch
			if err := json.Unmarshal(raw, &gs); err != nil {
				return nil, err
			}
			if enabled, ok := row["dot1x_portctrl_enabled"].(bool); ok {
				gs.Dot1XEnabled = &enabled
			}
			gs.Dot1XFallbackNetworkID, _ = row["dot1x_fallback_networkconf_id"].(string)
			if snoop, ok := row["dhcp_snoop"].(bool); ok {
				gs.DHCPSnooping = &snoop
			}
			gs.STPVersion, _ = row["stp_version"].(string)
			return &gs, nil
		}
	}
	return nil, nil
}

// isOptionalEndpointUnsupported recognizes endpoints unavailable for this controller or role.
// A failed relogin wraps both the login failure and the original feed error.
func isOptionalEndpointUnsupported(err error) bool {
	switch e := err.(type) {
	case *httpStatusError:
		return e.status == http.StatusBadRequest || e.status == http.StatusForbidden ||
			e.status == http.StatusNotFound || (e.status == http.StatusUnauthorized && isPermissionDeniedMsg(e.apiMsg))
	case *apiEnvelopeError:
		msg := strings.ToLower(e.msg)
		return isPermissionDeniedMsg(msg) || strings.Contains(msg, "notfound") || strings.Contains(msg, "not found")
	}
	return false
}

// mergeRemoteUserVPNs fills gaps in v2 sessions and appends active peers unique
// to stat/remoteuservpn. Each v2 row can account for only one of those peers.
func mergeRemoteUserVPNs(existing []VPNConnection, rows []rawRemoteUserVPN) []VPNConnection {
	matched := make([]bool, len(existing))
nextRow:
	for _, row := range rows {
		if row.Up != nil && !*row.Up {
			continue
		}
		conn := VPNConnection{
			ID:       strings.TrimSpace(row.ID),
			Name:     firstNonEmpty(row.Name, row.Interface),
			User:     firstNonEmpty(row.User, row.Username),
			Type:     firstNonEmpty(row.VPNType, row.Type),
			RemoteIP: strings.TrimSpace(row.RemoteIP),
			LocalIP:  firstNonEmpty(row.TunnelIP, row.LocalIP, row.ClientIP, row.IP),
		}
		if conn.ID == "" && conn.Name == "" && conn.User == "" && conn.RemoteIP == "" && conn.LocalIP == "" {
			continue
		}
		for i, used := range matched {
			peer := &existing[i]
			if used || !sameVPNSession(*peer, conn) {
				continue
			}
			matched[i] = true
			peer.ID = cmp.Or(peer.ID, conn.ID)
			peer.Name = cmp.Or(peer.Name, conn.Name)
			peer.User = cmp.Or(peer.User, conn.User)
			peer.Type = cmp.Or(peer.Type, conn.Type)
			peer.RemoteIP = cmp.Or(peer.RemoteIP, conn.RemoteIP)
			peer.LocalIP = cmp.Or(peer.LocalIP, conn.LocalIP)
			continue nextRow
		}
		existing = append(existing, conn)
	}
	return existing
}

// sameVPNSession checks for a common session ID or corroborating endpoint and
// user details, since multiple peers can share a public NAT address.
func sameVPNSession(a, b VPNConnection) bool {
	if a.Type != "" && b.Type != "" && vpnFamily(a.Type) != vpnFamily(b.Type) {
		return false
	}
	if a.ID != "" && a.ID == b.ID {
		return true
	}
	localMatch := a.LocalIP != "" && b.LocalIP != "" && sameIP(a.LocalIP, b.LocalIP)
	remoteMatch := a.RemoteIP != "" && b.RemoteIP != "" && sameIP(a.RemoteIP, b.RemoteIP)
	if a.LocalIP != "" && b.LocalIP != "" && !localMatch {
		return false
	}
	if a.RemoteIP != "" && b.RemoteIP != "" && !remoteMatch {
		return false
	}
	if localMatch && remoteMatch {
		return true
	}
	return a.User != "" && strings.EqualFold(a.User, b.User) && (localMatch || remoteMatch)
}

// vpnFamily groups controller-specific type suffixes under their VPN protocol.
func vpnFamily(t string) string {
	t = strings.ToLower(strings.TrimSpace(t))
	for _, family := range []string{"wireguard", "openvpn", "l2tp", "ipsec", "teleport"} {
		if strings.HasPrefix(t, family) {
			return family
		}
	}
	return t
}

// sameIP handles equivalent IPv6 spellings and IPv4-mapped addresses across feeds.
func sameIP(a, b string) bool {
	ipA, errA := netip.ParseAddr(a)
	ipB, errB := netip.ParseAddr(b)
	if errA == nil && errB == nil {
		return ipA.Unmap() == ipB.Unmap()
	}
	return strings.EqualFold(a, b)
}

// FetchRecentLogs queries UniFi's v2 System Log endpoints (system-log/all and
// system-log/admin-activity) concurrently since the given timestamp and returns
// newest-first normalized security and admin events. If one endpoint fails, it
// still returns any events decoded from the other endpoint alongside the joined
// fetch error so callers can preserve partial logs while recording feed gaps.
func (c *Controller) FetchRecentLogs(ctx context.Context, since time.Time) ([]ControllerLogEvent, error) {
	if c.currentControllerType() == "" {
		if err := c.Login(ctx); err != nil {
			return nil, err
		}
	}
	apiPrefix, site := c.sessionPrefixAndSite()
	site = url.PathEscape(site)
	nowMs := time.Now().UTC().UnixMilli()
	fromMs := since.UTC().UnixMilli()
	if fromMs <= 0 || fromMs > nowMs {
		fromMs = nowMs - int64((10 * time.Minute).Milliseconds())
	}

	base := apiPrefix + fmt.Sprintf("/v2/api/site/%s/system-log/", site)
	all := asyncFeed(func() ([]rawSystemLogEntry, error) {
		return fetchLogPages[rawSystemLogEntry](ctx, c, base+"all", fromMs, nowMs)
	})
	admin := asyncFeed(func() ([]rawAdminActivityEntry, error) {
		return fetchLogPages[rawAdminActivityEntry](ctx, c, base+"admin-activity", fromMs, nowMs)
	})
	ar, admr := <-all, <-admin

	var events []ControllerLogEvent
	for _, entry := range ar.items {
		if ev, ok := entry.controllerEvent(); ok {
			events = append(events, ev)
		}
	}
	for _, entry := range admr.items {
		adminName := "admin"
		if entry.Admin != nil && strings.TrimSpace(entry.Admin.Name) != "" {
			adminName = strings.TrimSpace(entry.Admin.Name)
		}
		// Admin-activity records often place actor, source IP, platform,
		// change count, target object, and section on top-level fields rather
		// than inside parameters; backfill any missing template keys before
		// interpolating message templates.
		params := extractLogParams(entry.Parameters)
		if params == nil {
			params = make(map[string]string, 8)
		}
		if params["ADMIN"] == "" {
			params["ADMIN"] = adminName
		}
		if params["IP"] == "" && entry.IP != "" {
			params["IP"] = entry.IP
		}
		if params["PLATFORM"] == "" && entry.Platform != "" {
			params["PLATFORM"] = entry.Platform
		}
		if params["COUNT"] == "" {
			if entry.Count > 0 {
				params["COUNT"] = strconv.Itoa(entry.Count)
			} else if len(entry.Changes) > 0 {
				params["COUNT"] = strconv.Itoa(len(entry.Changes))
			}
		}
		if params["OBJECT"] == "" {
			obj := strings.TrimSpace(entry.Object)
			if obj == "" && entry.Target != nil {
				obj = firstNonEmpty(entry.Target.Name, entry.Target.Type)
			}
			if obj != "" {
				params["OBJECT"] = obj
			}
		}
		if params["SECTION"] == "" {
			sec := strings.TrimSpace(entry.Section)
			if sec == "" && entry.Target != nil {
				sec = strings.TrimSpace(entry.Target.Section)
			}
			if sec != "" {
				params["SECTION"] = sec
			}
		}
		rawMsg := firstNonEmpty(entry.Message, entry.MessageRaw)
		msg := interpolateLogTemplate(rawMsg, params)
		if msg == "" {
			msg = fmt.Sprintf("%s (%s) via %s from %s", adminName, entry.Key, entry.Platform, entry.IP)
		}
		sev := "medium"
		keyUp := strings.ToUpper(entry.Key)
		if strings.Contains(keyUp, "FAIL") || strings.Contains(keyUp, "DELETE") || strings.Contains(keyUp, "SSH") {
			sev = "high"
		}
		adminID := strings.TrimSpace(entry.ID)
		if adminID == "" {
			adminID = stableHashID(fmt.Sprintf("%d|%s|%s|%s|%s", entry.Timestamp, entry.Key, adminName, entry.IP, msg))
		}
		ev := ControllerLogEvent{
			ID:        "admin:" + adminID,
			Timestamp: time.UnixMilli(entry.Timestamp).UTC(),
			Category:  "ADMIN",
			Event:     keyUp,
			Key:       entry.Key,
			Severity:  sev,
			Message:   msg,
			SrcIP:     entry.IP,
			Admin:     adminName,
		}
		ev.Kind = ev.LogKind()
		events = append(events, ev)
	}

	sort.Slice(events, func(i, j int) bool {
		return events[i].Timestamp.After(events[j].Timestamp)
	})
	return events, errors.Join(ar.err, admr.err)
}

// controllerEvent resolves the controller's template and structured fields before
// classifying the log, since some gateways identify policy hits only in prose.
func (entry rawSystemLogEntry) controllerEvent() (ControllerLogEvent, bool) {
	params := extractLogParams(entry.Parameters)
	title := interpolateLogTemplate(entry.TitleRaw, params)
	msg := interpolateLogTemplate(entry.MessageRaw, params)
	if msg == "" {
		msg = title
	}
	ev := ControllerLogEvent{
		ID:          strings.TrimSpace(entry.ID),
		Timestamp:   time.UnixMilli(entry.Timestamp).UTC(),
		Category:    strings.ToUpper(entry.Category),
		SubCategory: strings.ToUpper(firstNonEmpty(entry.SubCategory, entry.SubCategoryAlt)),
		Event:       strings.ToUpper(firstNonEmpty(entry.Event, entry.Type)),
		Key:         entry.Key,
		Title:       title,
		Message:     msg,
		SrcIP:       firstNonEmpty(params["SRC_IP"], params["SOURCE_IP"], params["IP"]),
		DstIP:       firstNonEmpty(params["DST_IP"], params["DEST_IP"], params["DESTINATION_IP"]),
		Device:      firstNonEmpty(params["DEVICE"], params["CONSOLE_NAME"]),
	}
	if entry.Type != "" && !strings.EqualFold(entry.Type, ev.Event) {
		ev.Type = strings.ToUpper(entry.Type)
	}
	ev.Policy = firstNonEmpty(params["FIREWALL_POLICY"], params["POLICY"], params["POLICY_NAME"], params["RULE"], params["RULE_NAME"], params["TRAFFIC_RULE"])
	ev.Kind = ev.LogKind()
	if ev.Kind == "firewall_block" {
		ev.SrcHost = firstNonEmpty(params["SRC_HOST"], params["SRC_NAME"], params["CLIENT_NAME"])
		if host, _, ok := strings.Cut(ev.Message, " was blocked from accessing "); ok && ev.SrcHost == "" {
			ev.SrcHost = host
		}
		if ev.Policy == "" {
			if match := firewallPolicyName.FindStringSubmatch(ev.Message + "\n" + ev.Title); match != nil {
				ev.Policy = strings.TrimSpace(match[1])
			}
		}
	}
	if ev.Kind == "" && !isSecurityRelevantLog(ev, entry.Severity) {
		return ControllerLogEvent{}, false
	}
	if ev.ID == "" {
		identity := fmt.Sprintf("%d|%s|%s|%s", entry.Timestamp, entry.Key, entry.Event, msg)
		if ev.Kind == "firewall_block" || ev.Kind == "ids_threat" {
			// Controllers can log different clients, destinations, or rules with the same summary in one millisecond.
			identity += "|" + ev.SrcIP + "|" + ev.DstIP + "|" + ev.SrcHost + "|" + ev.Policy
		}
		ev.ID = "syslog:" + stableHashID(identity)
	}
	ev.Severity = normalizeLogSeverity(entry.Severity, ev)
	return ev, true
}

func stableHashID(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// postJSON encodes a read-only telemetry query once so retries replay the same payload.
func (c *Controller) postJSON(ctx context.Context, fullPath string, payload any, dst any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return c.queryJSON(ctx, http.MethodPost, fullPath, raw, dst, nil)
}

// FetchActiveHoneypotIPs reads only site settings for a standalone host check.
// A configured controller must supply settings before the check can dial the target.
func (c *Controller) FetchActiveHoneypotIPs(ctx context.Context) ([]string, error) {
	if c.currentControllerType() == "" {
		if err := c.Login(ctx); err != nil {
			return nil, err
		}
	}
	prefix, site := c.sessionPrefixAndSite()
	rows, err := getLegacyRows[map[string]any](ctx, c, prefix+"/api/s/"+url.PathEscape(site)+"/rest/setting")
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, errors.New("site security settings unavailable")
	}
	snap := Snapshot{SecuritySettings: parseSecuritySettings(rows)}
	if !snap.SecuritySettings.HoneypotExclusionsKnown {
		return nil, errors.New("honeypot settings unavailable")
	}
	return snap.ActiveHoneypotIPs(), nil
}

// parseSecuritySettings extracts strictly non-secret security posture flags from
// /rest/setting records. Passwords and password hashes are intentionally ignored.
func parseSecuritySettings(items []map[string]any) *SiteSecuritySettings {
	s := &SiteSecuritySettings{}
	var suppression map[string]any
	var ipsSeen bool
	for _, m := range items {
		key, _ := m["key"].(string)
		switch strings.ToLower(key) {
		case "guest_access":
			readGuestAccess(s, m)
		case "snmp":
			s.SNMPv1v2Enabled = mapBool(m, "enabled")
			s.SNMPv3Enabled = mapBool(m, "enabledV3")
			community := mapString(m, "community")
			s.SNMPDefaultCommunity = strings.EqualFold(community, "public") || strings.EqualFold(community, "private")
		case "connectivity":
			s.WirelessMeshingEnabled = mapBool(m, "enabled")
		case "element_adopt":
			s.ElementAdoptEnabled = mapBool(m, "enabled")
		case "magic_site_to_site_vpn":
			s.SiteMagicEnabled = mapBool(m, "enabled")
		case "global_network":
			s.DefaultSecurityPosture = mapString(m, "default_security_posture")
		case "mdns":
			s.MDNSEnabledFor = networkScope(mapString(m, "enabled_for"))
			s.MDNSNetworkIDs = settingIDs(m, "enabled_for_network_ids")
		case "igmp_snooping":
			s.IGMPSnoopingNetworkIDs = settingIDs(m, "network_ids")
			if enabled := settingBool(m, "enabled"); enabled != nil {
				switch {
				case !*enabled:
					s.IGMPSnoopingFor = "none"
				case len(s.IGMPSnoopingNetworkIDs) > 0:
					s.IGMPSnoopingFor = "some"
				default:
					s.IGMPSnoopingFor = "all"
				}
			}
		case "ips_suppression":
			suppression = m
		case "mgmt":
			s.AutoUpgradeEnabled = settingBool(m, "auto_upgrade")
			s.SSHEnabled, s.SSHEnabledKnown = m["x_ssh_enabled"].(bool)
			s.SSHPasswordAuth, s.SSHPasswordAuthKnown = m["x_ssh_auth_password_enabled"].(bool)
			if keys, ok := m["x_ssh_keys"].([]any); ok {
				s.SSHKeyCount, s.SSHKeyCountKnown = len(keys), true
			}
		case "usg":
			s.ReceiveRedirects = settingBool(m, "receive_redirects")
			s.SynCookies = settingBool(m, "syn_cookies")
			s.BroadcastPing = settingBool(m, "broadcast_ping")
			for _, alg := range []string{"ftp", "gre", "h323", "pptp", "sip", "tftp"} {
				if mapBool(m, alg+"_module") {
					s.EnabledConntrackALGs = append(s.EnabledConntrackALGs, alg)
				}
			}
			s.UPnPWANInterface = mapString(m, "upnp_wan_interface")
			s.UPnPEnabled, s.UPnPEnabledKnown = m["upnp_enabled"].(bool)
			s.UPnPNATPMPEnabled = mapBool(m, "upnp_nat_pmp_enabled")
			s.UPnPSecureMode = mapBool(m, "upnp_secure_mode")
		case "ips":
			// Older controllers embed the allow list here. A separate settings
			// row takes precedence even when it reports an empty list.
			if suppression == nil {
				suppression, _ = m["suppression"].(map[string]any)
			}
			s.IPSMode = strings.ToLower(mapString(m, "ips_mode"))
			enabled, known := m["honeypot_enabled"].(bool)
			hps := settingList(m, "honeypot")
			s.HoneypotEnabled = enabled
			s.HoneypotExclusionsKnown = !ipsSeen && known && (!enabled || len(hps) > 0)
			ipsSeen = true
			s.IPSEnabledNetworksPresent = settingList(m, "enabled_networks") != nil
			s.IPSEnabledNetworkIDs = settingIDs(m, "enabled_networks")
			s.DNSFiltering = dnsFilteringActive(m)
			if len(hps) > 0 {
				for _, hp := range hps {
					hm, _ := hp.(map[string]any)
					ip := mapString(hm, "ip_address")
					addr, _ := netip.ParseAddr(ip)
					addr = addr.Unmap()
					if enabled && (addr.Zone() != "" || !(addr.IsGlobalUnicast() || addr.IsLinkLocalUnicast() || addr.IsLoopback())) {
						s.HoneypotExclusionsKnown = false
					}
					// Keep addresses from both families for host identification.
					// Only IPv4 assignments establish honeypot coverage on a LAN.
					if ip != "" {
						s.HoneypotIPs = append(s.HoneypotIPs, ip)
						if !addr.Is4() {
							continue
						}
					}
					if version := mapString(hm, "version"); version != "" && !strings.EqualFold(version, "v4") {
						continue
					}
					if id := mapString(hm, "network_id"); id != "" {
						s.HoneypotNetworkIDs = append(s.HoneypotNetworkIDs, id)
					}
				}
				sort.Strings(s.HoneypotIPs)
				s.HoneypotNetworkIDs = sortedNonempty(s.HoneypotNetworkIDs)
			}
		case "doh":
			s.DoHState = strings.ToLower(mapString(m, "state"))
		case "teleport":
			s.TeleportEnabled = mapBool(m, "enabled")
		}
	}
	if suppression != nil {
		s.IPSSuppressionKnown = true
		s.IPSSuppressedAlerts = len(settingList(suppression, "alerts"))
		whitelist := settingList(suppression, "whitelist")
		s.IPSAllowlistedEntries = len(whitelist)
		for _, raw := range whitelist {
			if entry, ok := parseIPSAllowlistEntry(raw); ok {
				s.IPSAllowlist = append(s.IPSAllowlist, entry)
			}
		}
	}
	return s
}

// parseIPSAllowlistEntry accepts bare address selectors as bidirectional exceptions.
// For object entries, only a recognized direction can establish an exemption.
func parseIPSAllowlistEntry(raw any) (IPSAllowlistEntry, bool) {
	var entry IPSAllowlistEntry
	switch v := raw.(type) {
	case string:
		entry.Direction, entry.Value = "both", strings.TrimSpace(v)
	case map[string]any:
		entry.Mode = strings.ToLower(mapString(v, "mode"))
		entry.Value = mapString(v, "value")
		switch dir := strings.ToLower(mapString(v, "direction")); dir {
		case "dst":
			entry.Direction = "dest"
		case "src", "dest", "both":
			entry.Direction = dir
		}
	}
	if entry.Direction == "" || entry.Value == "" {
		return IPSAllowlistEntry{}, false
	}
	if entry.Mode == "network" {
		return entry, true
	}
	if entry.Mode == "ip" || entry.Mode == "" {
		if ip, err := netip.ParseAddr(entry.Value); err == nil {
			entry.Mode, entry.Value = "ip", ip.Unmap().String()
			return entry, true
		}
	}
	if entry.Mode == "subnet" || entry.Mode == "" {
		if p, err := netip.ParsePrefix(entry.Value); err == nil {
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			entry.Mode, entry.Value = "subnet", p.Masked().String()
			return entry, true
		}
	}
	return IPSAllowlistEntry{}, false
}

// settingBool preserves the difference between a disabled control and an omitted one.
func settingBool(row map[string]any, key string) *bool {
	if value, ok := row[key].(bool); ok {
		return &value
	}
	return nil
}

func settingList(row map[string]any, key string) []any {
	values, _ := row[key].([]any)
	return values
}

// settingIDs reads network references without retaining unrelated controller data.
func settingIDs(row map[string]any, key string) []string {
	var ids []string
	for _, v := range settingList(row, key) {
		if id, ok := v.(string); ok {
			ids = append(ids, strings.TrimSpace(id))
		}
	}
	return ids
}

// dnsFilteringActive checks the per-network rules because the site toggle can
// remain enabled even when every network selects the "none" filter.
func dnsFilteringActive(ips map[string]any) bool {
	for _, entry := range settingList(ips, "ad_blocking_configurations") {
		row, _ := entry.(map[string]any)
		// Older entries imply activation by assigning the filter to a network.
		enabled := settingBool(row, "enabled")
		if enabled != nil && *enabled || enabled == nil && mapString(row, "network_id") != "" {
			return true
		}
	}
	if !mapBool(ips, "dns_filtering") {
		return false
	}
	filters := settingList(ips, "dns_filters")
	return len(filters) == 0 || slices.ContainsFunc(filters, func(v any) bool {
		row, _ := v.(map[string]any)
		filter := mapString(row, "filter")
		return filter != "" && !strings.EqualFold(filter, "none") ||
			len(settingList(row, "blocked_sites")) > 0 || len(settingList(row, "blocked_tld")) > 0
	})
}

// broadcastAPMACs resolves the entire group selection before using it to exclude APs.
func broadcastAPMACs(w rawWLAN, groups []rawAPGroup) []string {
	if strings.EqualFold(w.APGroupMode, "all") || len(w.APGroupIDs) == 0 {
		return nil
	}
	var found []string
	macs := []string{}
	for _, g := range groups {
		if !slices.Contains(w.APGroupIDs, g.ID) {
			continue
		}
		if g.DeviceMACs == nil {
			return nil
		}
		found = append(found, g.ID)
		for _, addr := range g.DeviceMACs {
			mac := canonicalMAC(strings.TrimSpace(addr))
			if mac == "" {
				return nil
			}
			macs = append(macs, mac)
		}
	}
	for _, id := range w.APGroupIDs {
		if !slices.Contains(found, id) {
			return nil
		}
	}
	return sortedNonempty(macs)
}

// convertWLANs joins WLAN network and broadcast assignments against this site's inventory.
func convertWLANs(raw []rawWLAN, netByID map[string]Network, groups []rawAPGroup) []WLANConfig {
	if len(raw) == 0 {
		return nil
	}
	out := make([]WLANConfig, 0, len(raw))
	for _, w := range raw {
		netID, netName := w.NetworkConfID, ""
		if n, ok := netByID[w.NetworkConfID]; ok {
			netID, netName = n.ID, n.Name
		}
		wlan := WLANConfig{
			ID:              w.ID,
			Name:            strings.TrimSpace(w.Name),
			Enabled:         w.Enabled,
			Security:        strings.ToLower(strings.TrimSpace(w.Security)),
			WPAMode:         strings.ToLower(strings.TrimSpace(w.WPAMode)),
			WPA3Support:     w.WPA3Support,
			WPAEnc:          strings.ToLower(strings.TrimSpace(w.WPAEnc)),
			WPA3Transition:  w.WPA3Transition,
			WPA3Enhanced192: w.WPA3Enhanced192,
			OWE:             w.OWE,
			PPSKEnabled:     w.PPSKEnabled,
			APGroupMode:     strings.ToLower(strings.TrimSpace(w.APGroupMode)),
			BroadcastAPMACs: broadcastAPMACs(w, groups),
			APGroupIDs:      sortedNonempty(w.APGroupIDs),
			PMFMode:         strings.ToLower(strings.TrimSpace(w.PMFMode)),
			L2Isolation:     w.L2Isolation,
			IsGuest:         w.IsGuest,
			NetworkID:       netID,
			NetworkName:     netName,
		}
		wlan.OWE = wlan.EffectiveSecurityClass() == "owe"
		var ids []string
		for _, key := range w.PrivatePresharedKeys {
			ids = append(ids, key.NetworkConfID)
		}
		wlan.setPPSKNetworks(ids, netByID)
		out = append(out, wlan)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// setPPSKNetworks resolves assignments independently of the primary network.
// Retaining unresolved IDs lets callers match clients when network inventory is incomplete.
func (w *WLANConfig) setPPSKNetworks(ids []string, netByID map[string]Network) {
	for _, id := range ids {
		if id == "" {
			w.PPSKNetworksUnknown = w.PPSKEnabled
			continue
		}
		if n, ok := netByID[id]; ok {
			id = n.ID
			w.PPSKNetworkNames = append(w.PPSKNetworkNames, n.Name)
		}
		w.PPSKNetworkIDs = append(w.PPSKNetworkIDs, id)
	}
	if w.PPSKEnabled && len(ids) == 0 {
		w.PPSKNetworksUnknown = true
	}
	w.PPSKNetworkIDs = sortedNonempty(w.PPSKNetworkIDs)
	w.PPSKNetworkNames = sortedNonempty(w.PPSKNetworkNames)
}

func convertRogueAPs(raw []rawRogueAP) []RogueAP {
	if len(raw) == 0 {
		return nil
	}
	out := make([]RogueAP, 0, len(raw))
	for _, r := range raw {
		out = append(out, RogueAP{
			BSSID:    strings.ToLower(strings.TrimSpace(r.BSSID)),
			ESSID:    strings.TrimSpace(r.ESSID),
			APMAC:    strings.ToLower(strings.TrimSpace(r.APMAC)),
			Channel:  r.Channel,
			Band:     r.Band,
			Security: r.Security,
			OUI:      r.OUI,
			RSSI:     signalDBM(r.Signal, r.RSSI),
			IsRogue:  r.IsRogue,
			IsUBNT:   r.IsUBNT,
			IsAdhoc:  r.IsAdhoc,
			LastSeen: r.LastSeen,
		})
	}
	return out
}

// convertHistoricalClients normalizes /rest/user records into HistoricalClient
// entries, keeping the most recent of last_seen and disconnect_timestamp and
// resolving missing network names via netByID.
func convertHistoricalClients(raw []rawHistoricalUser, netByID map[string]Network) []HistoricalClient {
	if len(raw) == 0 {
		return nil
	}
	out := make([]HistoricalClient, 0, len(raw))
	for _, u := range raw {
		mac := strings.ToLower(strings.TrimSpace(u.MAC))
		if mac == "" {
			continue
		}
		lastSeen := u.LastSeen
		if u.DisconnectTimestamp > lastSeen {
			lastSeen = u.DisconnectTimestamp
		}
		netName := strings.TrimSpace(u.LastConnectionNetName)
		if netName == "" && u.LastConnectionNetworkID != "" {
			if n, ok := netByID[u.LastConnectionNetworkID]; ok {
				netName = n.Name
			}
		}
		out = append(out, HistoricalClient{
			MAC:             mac,
			Name:            strings.TrimSpace(u.Name),
			Hostname:        strings.TrimSpace(u.Hostname),
			IsWired:         u.IsWired,
			FirstSeen:       u.FirstSeen,
			LastSeen:        lastSeen,
			LastNetworkName: netName,
		})
	}
	return out
}

// isSecurityRelevantLog retains operational alerts from outside the security and admin feeds.
func isSecurityRelevantLog(e ControllerLogEvent, rawSeverity string) bool {
	ev := e.Event
	key := strings.ToUpper(e.Key)
	sev := strings.ToUpper(rawSeverity)

	for _, kw := range []string{
		"ROGUE", "DHCP", "LOOP",
		"STP", "SPOOF", "CONFLICT", "FAILOVER", "WAN_", "VPN", "TELEPORT",
		"BLOCKED", "BRUTE", "UNAUTHORIZED", "TAMPER",
	} {
		if strings.Contains(ev, kw) || strings.Contains(key, kw) {
			return true
		}
	}
	return sev == "HIGH" || sev == "VERY_HIGH" || sev == "CRITICAL"
}

// extractLogParams decodes raw JSON log parameter values into trimmed strings
// and stores uppercase aliases alongside original keys for template lookup.
func extractLogParams(raw map[string]json.RawMessage) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		val := decodeLogParamValue(v)
		if val == "" {
			continue
		}
		out[k] = val
		if up := strings.ToUpper(k); up != k && out[up] == "" {
			out[up] = val
		}
	}
	return out
}

const maxLogParamDecodeDepth = 8

var (
	logPlaceholderPattern           = regexp.MustCompile(`\{[A-Za-z0-9_]+\}`)
	unresolvedLogPlaceholderPattern = regexp.MustCompile(`\{[A-Z][A-Z0-9_]*\}`)
	beforeLogObject                 = regexp.MustCompile(`(?i)\b(?:to|for|on|from)\s+$`)
	afterLogObject                  = regexp.MustCompile(`(?i)^\s+(?:in|on|to)\b`)
)

// decodeLogParamValue extracts a human-readable string from a raw JSON log
// parameter (string, bool, number, or structured object) with bounded recursion.
func decodeLogParamValue(v json.RawMessage) string {
	return decodeLogParamValueDepth(v, 0)
}

// decodeLogParamValueDepth recursively decodes a JSON log parameter up to
// maxLogParamDecodeDepth, dispatching on the leading token byte for linear work.
func decodeLogParamValueDepth(v json.RawMessage, depth int) string {
	if depth > maxLogParamDecodeDepth {
		return ""
	}
	trimmed := bytes.TrimSpace(v)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	// Dispatch on the leading JSON token byte so each nesting level runs at
	// most one unmarshal pass (O(n) total work instead of O(n^2) on nested JSON).
	switch trimmed[0] {
	case '"':
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			return strings.TrimSpace(s)
		}
	case 't', 'f':
		var b bool
		if err := json.Unmarshal(trimmed, &b); err == nil {
			return strconv.FormatBool(b)
		}
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		var num json.Number
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&num); err == nil && num.String() != "" {
			return num.String()
		}
	case '{':
		var obj struct {
			Name     string          `json:"name"`
			Value    json.RawMessage `json:"value"`
			Label    string          `json:"label"`
			Title    string          `json:"title"`
			IP       string          `json:"ip"`
			Hostname string          `json:"hostname"`
			MAC      string          `json:"mac"`
			Section  string          `json:"section"`
			Object   string          `json:"object"`
			ID       string          `json:"id"`
		}
		if err := json.Unmarshal(trimmed, &obj); err == nil {
			valStr := ""
			if len(obj.Value) > 0 && depth < maxLogParamDecodeDepth {
				valStr = decodeLogParamValueDepth(obj.Value, depth+1)
			}
			return firstNonEmpty(obj.Name, valStr, obj.Label, obj.Title, obj.IP, obj.Hostname, obj.MAC, obj.Section, obj.Object, obj.ID)
		}
	}
	return ""
}

// interpolateLogTemplate substitutes {KEY} placeholders in tmpl in a single
// pass using exact or uppercase lookups in params, stripping any unresolved
// uppercase template placeholders and normalizing residual whitespace.
func interpolateLogTemplate(tmpl string, params map[string]string) string {
	if tmpl == "" {
		return ""
	}
	upper := make(map[string]string, len(params))
	for k, v := range params {
		if v == "" {
			continue
		}
		uk := strings.ToUpper(k)
		if upper[uk] == "" {
			upper[uk] = v
		}
	}
	// Perform a single-pass template replacement so map iteration order has no
	// effect and literal braces inside parameter values (such as hostnames or
	// usernames) are never re-interpolated or stripped.
	stripped := false
	var out strings.Builder
	last := 0
	for _, slot := range logPlaceholderPattern.FindAllStringIndex(tmpl, -1) {
		prefix, tok := tmpl[last:slot[0]], tmpl[slot[0]:slot[1]]
		last = slot[1]
		key := tok[1 : len(tok)-1]
		value := cmp.Or(params[key], upper[strings.ToUpper(key)])
		if value == "" && unresolvedLogPlaceholderPattern.MatchString(tok) {
			stripped = true
			// A missing object leaves its preposition dangling in phrases
			// like "made a change to {OBJECT} in settings".
			if afterLogObject.MatchString(tmpl[last:]) {
				prefix = beforeLogObject.ReplaceAllString(prefix, "")
			}
		} else if value == "" {
			value = tok
		}
		out.WriteString(prefix)
		out.WriteString(value)
	}
	out.WriteString(tmpl[last:])
	if stripped {
		return strings.Join(strings.Fields(out.String()), " ")
	}
	return strings.TrimSpace(out.String())
}

var (
	firewallPolicyName = regexp.MustCompile(`(?i)\bby the (.+?) firewall policy\b`)
	threatIdentifier   = regexp.MustCompile(`THREAT|(?:^|[^A-Z0-9])(?:IPS|IDS)(?:$|[^A-Z0-9])|INTRUSION|MALWARE|ATTACK`)
	firewallIdentifier = regexp.MustCompile(`FIREWALL|TRAFFIC_RULE|POLICY_BLOCK|FW_`)
	firewallPhrase     = regexp.MustCompile(`FIREWALL POLICY|BLOCKED BY FIREWALL|TRAFFIC RULE`)
	threatPhrase       = regexp.MustCompile(`\b(?:IDS|IPS)\b|THREAT|INTRUSION|MALWARE|HONEYPOT`)
)

// LogKind identifies security and admin events even in snapshots saved before Kind
// was recorded. An empty result leaves unrelated operational logs to their consumers.
func (e ControllerLogEvent) LogKind() string {
	if e.Kind != "" {
		return e.Kind
	}
	event := strings.ToUpper(e.Event + " " + e.Key + " " + e.Type)
	sub := strings.ToUpper(e.SubCategory)
	identifiers := event + " " + sub
	threat := strings.EqualFold(e.Category, "THREATS") || threatIdentifier.MatchString(identifiers)
	switch {
	case strings.Contains(identifiers, "HONEYPOT"):
		return "honeypot_hit"
	case strings.EqualFold(e.Category, "ADMIN"):
		return "admin_activity"
	case firewallIdentifier.MatchString(event):
		return "firewall_block"
	case threat:
		return "ids_threat"
	case strings.Contains(sub, "FIREWALL"), strings.Contains(sub, "TRAFFIC_RULE"):
		return "firewall_block"
	}
	// The broad SECURITY category also includes user policies. Strip any user-named
	// policy before scanning for threat words so a name like "Block Malware" stays
	// classified as a firewall policy hit.
	description := strings.ToUpper(e.Title + "\n" + e.Message)
	cleanDesc := firewallPolicyName.ReplaceAllString(description, "by the firewall policy")
	if e.Policy != "" || (firewallPhrase.MatchString(description) && !threatPhrase.MatchString(cleanDesc)) {
		return "firewall_block"
	}
	if strings.EqualFold(e.Category, "SECURITY") {
		return "controller_security"
	}
	return ""
}

// SiteLog applies scanner attribution to a copy so consumers retain the original controller record.
func (s *Snapshot) SiteLog(ev ControllerLogEvent) ControllerLogEvent {
	if len(s.ScannerIPs) == 0 || ev.LogKind() != "ids_threat" {
		return ev
	}
	src, err := netip.ParseAddr(ev.SrcIP)
	if err == nil && slices.Contains(s.ScannerIPs, src.Unmap().String()) && s.internalLogIP(ev.DstIP) {
		ev.Kind = "scanner_ips_blocked"
		ev.Severity = "info"
	}
	return ev
}

// SiteLogs returns the log window used for both display and posture totals.
func (s *Snapshot) SiteLogs() []ControllerLogEvent {
	if len(s.ScannerIPs) == 0 {
		return s.RecentLogs
	}
	logs := slices.Clone(s.RecentLogs)
	for i, ev := range logs {
		logs[i] = s.SiteLog(ev)
	}
	return logs
}

// internalLogIP requires an exact inventory match for publicly routed addresses.
// A site's IPv6 prefix or WAN subnet alone cannot identify a LAN destination.
func (s *Snapshot) internalLogIP(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return true
	}
	matches := func(raw string) bool {
		addr, err := netip.ParseAddr(raw)
		return err == nil && addr.Unmap() == ip
	}
	for _, cl := range s.Clients {
		if matches(cl.IP) || slices.ContainsFunc(cl.IPv6, matches) {
			return true
		}
	}
	return slices.ContainsFunc(s.Devices, func(d Device) bool { return matches(d.IP) })
}

// normalizeLogSeverity reserves the controller's intrusion escalation for actual detections.
func normalizeLogSeverity(rawSev string, ev ControllerLogEvent) string {
	if ev.Kind == "firewall_block" {
		return "info"
	}
	if ev.Kind == "honeypot_hit" || strings.Contains(ev.Event, "ROGUE") {
		return "critical"
	}
	switch strings.ToUpper(strings.TrimSpace(rawSev)) {
	case "CRITICAL", "VERY_HIGH":
		return "critical"
	case "HIGH":
		return "high"
	case "MEDIUM":
		return "medium"
	case "LOW":
		if ev.Kind == "ids_threat" {
			return "medium"
		}
		return "low"
	default:
		if ev.Kind == "ids_threat" {
			return "high"
		}
		return "info"
	}
}

func mapBool(m map[string]any, key string) bool {
	v, _ := m[key].(bool)
	return v
}

func mapString(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return strings.TrimSpace(v)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
