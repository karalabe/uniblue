// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package unifi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/karalabe/uniblue/internal/config"
)

// TestV2ACLValidation exercises malformed rows independently of their enabled flag.
func TestV2ACLValidation(t *testing.T) {
	const row = `{"_id":"acl","enabled":true,"acl_index":0,"type":"IPV4","action":"BLOCK","ip_acl_protocol":"TCP_AND_UDP","specific_enforcers":["02:00:00:00:00:01"],"traffic_source":{"type":"NETWORK","network_ids":["object"]},"traffic_destination":{"type":"IP_OR_SUBNET","ips_or_subnets":["192.0.2.0/24"],"ports":[443]}}`
	nets := aliases{"object": "network"}
	dev := aliases{"02:00:00:00:00:01": "02:00:00:00:00:01"}
	good := decodeV2ACL(json.RawMessage(row), nets, dev)
	if aclCoverage([]SwitchACL{good}, nil).Status != "complete" || good.Index != 0 || good.Protocol != "tcp_udp" || !good.Destination.MatchesPort(443) || !slices.Equal(good.Source.NetworkIDs, []string{"network"}) {
		t.Fatalf("unexpected ACL: %+v", good)
	}
	for _, tc := range []struct{ old, new, field string }{
		{`"enabled":true,`, "", "enabled"}, {`"enabled":true`, `"enabled":false,"new_flag":false`, "new_flag"},
		{`"ports":[443]`, `"ports":[443],"new_filter":[]`, "traffic_destination.new_filter"},
		{`"ports":[443]`, `"ports":[65536]`, "ports"},
		{"192.0.2.0/24", "bad address", "ips_or_subnets"},
		{"02:00:00:00:00:01", "02:00:00:00:00:02", "specific_enforcers"},
		{`["object"]`, `["missing"]`, "network_ids"},
		{`["object"]`, `[]`, "network_ids"},
		{`"type":"NETWORK","network_ids":["object"]`, `"type":"CLIENT_MAC","specific_mac_addresses":[]`, "specific_mac_addresses"},
		{`"TCP_AND_UDP"`, `"QUIC"`, "ip_acl_protocol"},
		{`"IP_OR_SUBNET"`, `"NEXT_TYPE"`, "traffic_destination"},
		{`"acl_index":0,`, "", "acl_index"},
		{`"type":"NETWORK","network_ids":["object"]`, `"type":"CLIENT_MAC","specific_mac_addresses":["invalid"]`, "traffic_source"},
	} {
		got := decodeV2ACL(json.RawMessage(strings.Replace(row, tc.old, tc.new, 1)), nets, dev)
		cov := aclCoverage([]SwitchACL{got}, nil)
		if cov.Status != "partial" || !strings.Contains(cov.Reason, tc.field) {
			t.Errorf("%s: %+v", tc.field, cov)
		}
	}
	var v1 integrationACLRule
	if err := json.Unmarshal([]byte(`{"id":"acl","type":"IPV4","action":"BLOCK","enabled":false,"index":0,"sourceFilter":{"type":"PORTS","portFilter":[443],"newPredicate":true}}`), &v1); err != nil {
		t.Fatal(err)
	}
	if cov := aclCoverage(convertIntegrationACLs([]integrationACLRule{v1}, dev), nil); cov.Status != "partial" || !strings.Contains(cov.Reason, "sourceFilter.newPredicate") {
		t.Fatal(cov)
	}

	// Explicit JSON null on optional fields, device ID enforcers, disabled
	// index-sharing rules, and extra metadata on zones/groups must decode cleanly.
	var v1Null integrationACLRule
	if err := json.Unmarshal([]byte(`{"id":"acl-null","type":"IPV4","action":"BLOCK","enabled":true,"index":0,"description":null,"protocolFilter":null,"sourceFilter":{"type":"ANY"},"destinationFilter":{"type":"ANY"}}`), &v1Null); err != nil {
		t.Fatal(err)
	}
	if cov := aclCoverage(convertIntegrationACLs([]integrationACLRule{v1Null}, dev), nil); cov.Status != "complete" {
		t.Fatalf("expected v1 ACL with null optional fields to be complete, got %+v", cov)
	}

	devWithID := aliases{"02:00:00:00:00:01": "02:00:00:00:00:01", "sw-oid-1": "02:00:00:00:00:01"}
	v2NullAndID := decodeV2ACL(json.RawMessage(`{"_id":"acl-2","description":null,"predefined_id":"tpl-1","enabled":true,"acl_index":0,"type":"IPV4","action":"BLOCK","ip_acl_protocol":"ALL","specific_enforcers":["sw-oid-1"],"mac_acl_network_id":null,"traffic_source":{"type":"ANY","ports":null},"traffic_destination":{"type":"ANY","ports":null}}`), nets, devWithID)
	v2DisabledSameIdx := decodeV2ACL(json.RawMessage(`{"_id":"acl-3","enabled":false,"acl_index":0,"type":"IPV4","action":"ALLOW","ip_acl_protocol":"ALL","traffic_source":{"type":"ANY"},"traffic_destination":{"type":"ANY"}}`), nets, devWithID)
	if cov := aclCoverage([]SwitchACL{v2NullAndID, v2DisabledSameIdx}, nil); cov.Status != "complete" || !slices.Equal(v2NullAndID.DeviceMACs, []string{"02:00:00:00:00:01"}) {
		t.Fatalf("expected v2 ACL with null optionals, predefined_id, device ID enforcer, and disabled same-index peer to be complete, got cov=%+v acl=%+v", cov, v2NullAndID)
	}

	// Null list elements and mismatched selector types in v1 ACLs must degrade to partial.
	for _, badV1 := range []string{
		`{"id":"acl-null-elem","type":"MAC","action":"BLOCK","enabled":true,"index":0,"networkIds":[null],"sourceFilter":{"type":"ANY"},"destinationFilter":{"type":"ANY"}}`,
		`{"id":"acl-mismatch","type":"IPV4","action":"BLOCK","enabled":true,"index":0,"sourceFilter":{"type":"NETWORKS","ipAddressesOrSubnets":["192.0.2.0/24"]},"destinationFilter":{"type":"ANY"}}`,
	} {
		var bad integrationACLRule
		if err := json.Unmarshal([]byte(badV1), &bad); err != nil {
			t.Fatal(err)
		}
		if cov := aclCoverage(convertIntegrationACLs([]integrationACLRule{bad}, dev), nil); cov.Status != "partial" {
			t.Fatalf("expected partial coverage for malformed v1 ACL %s, got %+v", badV1, cov)
		}
	}

	var zoneWithExtra v2Zone
	if err := json.Unmarshal([]byte(`{"_id":"z1","name":"IoT","network_ids":["n1"],"future_meta":"ignored"}`), &zoneWithExtra); err != nil || zoneWithExtra.Name != "IoT" {
		t.Fatalf("v2Zone should ignore unknown metadata keys: err=%v zone=%+v", err, zoneWithExtra)
	}
	var groupWithExtra firewallGroup
	if err := json.Unmarshal([]byte(`{"_id":"g1","group_type":"port-group","group_members":["443"],"future_meta":true}`), &groupWithExtra); err != nil || len(groupWithExtra.Members) != 1 {
		t.Fatalf("firewallGroup should ignore unknown metadata keys: err=%v group=%+v", err, groupWithExtra)
	}
}

// TestV2PolicyProtocol checks numeric aliases and unmodeled protocol selectors.
func TestV2PolicyProtocol(t *testing.T) {
	for _, tc := range []struct{ wire, want, reason string }{
		{"6", "tcp", ""}, {"17", "udp", ""}, {"1", "icmp", ""}, {"58", "icmpv6", ""},
		{"", "", "protocol"}, {"0", "0", "protocol"}, {"ip", "ip", "protocol"}, {"hopopt", "hopopt", "protocol"}, {"IGMP", "igmp", ""},
	} {
		p := (v2Policy{Action: "ALLOW", Family: "IPV4", Protocol: tc.wire, StateType: "ALL", OppositeProtocol: true}).policy(nil, nil, groupIndex{})
		if p.Protocol != tc.want || p.UnsupportedReason != tc.reason || p.ProtocolUnknown != (tc.reason != "") || !p.ProtocolNegated {
			t.Errorf("protocol %q: %+v", tc.wire, p)
		}
	}
	for _, w := range []v2Policy{
		{StateType: "CUSTOM"}, {StateType: "ALL", IPSec: true},
		{StateType: "ALL", ICMP: "ECHO_REQUEST"}, {StateType: "ALL", Schedule: &v2Schedule{}},
	} {
		w.Action, w.Family, w.Protocol = "ALLOW", "IPV4", "0"
		if p := w.policy(nil, nil, groupIndex{}); p.Protocol != "0" || !p.ProtocolUnknown {
			t.Errorf("ambiguous protocol %q with reason %q", p.Protocol, p.UnsupportedReason)
		}
	}
}

// TestPolicySelectorsAndGuestOverrides checks conditional semantics shared by both APIs.
func TestPolicySelectorsAndGuestOverrides(t *testing.T) {
	nets := aliases{"oid": "net"}
	zones := map[string]FirewallZone{"a": {ID: "a", Name: "Hotspot"}, "b": {ID: "b", Name: "External"}}
	var wireGroup firewallGroup
	if err := json.Unmarshal([]byte(`{"_id":"pg","external_id":"list","name":"Ports","group_type":"port-group","group_members":["443","1000-1100"]}`), &wireGroup); err != nil {
		t.Fatal(err)
	}
	g := indexGroups([]firewallGroup{wireGroup, {ID: "ipg", Type: "address-group", Members: []string{"192.0.2.0/24"}}})
	w := v2Policy{Name: "Post-Authorization Restrictions", Action: "BLOCK", Family: "IPV4", Protocol: "all", StateType: "RESPOND_ONLY", Return: true, IPSecType: "MATCH_IP_SEC", Source: v2Endpoint{Target: "ANY", Zone: "a", PortType: "ANY"}, Destination: v2Endpoint{Target: "ANY", Zone: "b", PortType: "ANY"}}
	on := true
	w.Predefined = &on
	p := w.policy(zones, nets, g)
	if p.UnsupportedReason != "" || p.MatchReturnTraffic || !slices.Equal(p.ConnectionStates, []string{"established", "related"}) {
		t.Fatalf("bad conditional semantics: %+v", p)
	}
	w.IPSec = true
	if w.policy(zones, nets, g).UnsupportedReason == "" {
		t.Fatal("lost IPsec constraint")
	}
	w.IPSec = false
	w.ICMP = "ECHO_REQUEST"
	if w.policy(zones, nets, g).UnsupportedReason == "" {
		t.Fatal("lost ICMP constraint")
	}
	snap := &Snapshot{FirewallPolicies: []FirewallPolicy{p}}
	snap.SecuritySettings = parseSecuritySettings([]map[string]any{{"key": "guest_access", "restricted_subnet_12": "198.51.100.0/24", "allowed_subnet_1": "192.0.2.0/24"}})
	SyncGuestAccessPolicies(snap)
	if !slices.Equal(snap.FirewallPolicies[0].Destination.IPs, []string{"198.51.100.0/24"}) {
		t.Fatal(snap.FirewallPolicies)
	}
	snap.FirewallPolicies[0] = p
	snap.SecuritySettings = nil
	SyncGuestAccessPolicies(snap)
	if len(snap.FirewallPolicies[0].Destination.IPs) != 3 {
		t.Fatal(snap.FirewallPolicies)
	}
	snap.FirewallPolicies[0] = p
	snap.SecuritySettings = parseSecuritySettings([]map[string]any{{"key": "guest_access", "restricted_subnet_2": "invalid"}})
	SyncGuestAccessPolicies(snap)
	if snap.FirewallPolicies[0].UnsupportedReason == "" {
		t.Fatal("invalid override became default")
	}
	e := v2Endpoint{Zone: "a", Target: "IP", Subtype: "OBJECT", IPGroup: "ipg", MatchMAC: true, MAC: "02:00:00:00:00:01", PortType: "OBJECT", PortGroup: "pg"}
	match := e.policyEndpoint(zones, nets, g)
	if match.UnsupportedSelector != "" || !match.MatchesPort(1050) || len(match.IPs) != 1 || len(match.MACs) != 1 {
		t.Fatal(match)
	}
	e.OppositeIPs = true
	if e.policyEndpoint(zones, nets, g).UnsupportedSelector == "" {
		t.Fatal("lost mixed negation")
	}
	e = v2Endpoint{Zone: "a", Target: "NETWORK", NetworkIDs: []string{"oid", "missing"}, PortType: "ANY"}
	if ep := e.policyEndpoint(zones, nets, g); ep.UnsupportedSelector != "unresolved networkIds" || len(ep.NetworkIDs) != 0 {
		t.Errorf("partially resolved gateway policy target: %+v", ep)
	}
	var raw integrationFirewallPolicy
	err := json.Unmarshal([]byte(`{"index":0,"enabled":true,"action":{"type":"BLOCK","allowReturnTraffic":true},"ipsecFilter":"MATCH_ENCRYPTED","ipProtocolScope":{"ipVersion":"IPV4","protocolFilter":{"type":"NAMED_PROTOCOL","protocol":{"name":"icmp","typenameFilter":"ECHO_REQUEST"}}},"source":{"trafficFilter":{"type":"IP_ADDRESS","ipAddressFilter":{"items":[{"type":"IP_ADDRESS","value":"192.0.2.1"},{"type":"IP_ADDRESS_RANGE","start":"192.0.2.2","stop":"192.0.2.9"}]},"portFilter":{"items":[{"type":"PORT_NUMBER_RANGE","start":1000,"stop":1100}]}}}}`), &raw)
	if err != nil {
		t.Fatal(err)
	}
	v := convertIntegrationPolicies([]integrationFirewallPolicy{raw}, nil, nil)[0]
	if v.UnsupportedReason == "" || v.MatchReturnTraffic || v.Index != 0 || !v.Source.MatchesPort(1050) || !slices.Contains(v.Source.IPs, "192.0.2.2-192.0.2.9") {
		t.Fatal(v)
	}
}

// TestSourceTelemetry verifies that stored values do not override active discriminators.
func TestSourceTelemetry(t *testing.T) {
	yes, no := true, false
	r := rawPortForward{Src: "192.0.2.1", SrcLimitingEnabled: &no, DestinationIP: "198.51.100.1"}
	if p := convertPortForwards([]rawPortForward{r}, groupIndex{})[0]; p.IsSourceRestricted() || p.SourceUnknown || p.SrcRef != "any" || p.DestinationIP != r.DestinationIP {
		t.Fatal(p)
	}
	r.SrcLimitingEnabled = &yes
	r.SrcLimitingType = "FIREWALL_GROUP"
	r.SrcGroupID = "group"
	if p := convertPortForwards([]rawPortForward{r}, groupIndex{})[0]; !p.SourceUnknown || p.SrcRef != "group:group" {
		t.Fatal("missing group accepted")
	}
	g := indexGroups([]firewallGroup{{ID: "group", Type: "address-group", Members: []string{"192.0.2.2", "192.0.2.1"}}})
	if p := convertPortForwards([]rawPortForward{r}, g)[0]; p.SourceUnknown || !p.IsSourceRestricted() || p.SrcRef != "group:group" || p.Src != "192.0.2.1,192.0.2.2" {
		t.Fatal(p)
	}
	if signalDBM(-64, 32) != -64 || signalDBM(0, -78) != -78 || signalDBM(0, 32) != 0 {
		t.Fatal("bad radio units")
	}
	f := fixedAliases([]rawHistoricalUser{
		{FixedIP: "192.0.2.1", Name: "unique-inactive"},
		{FixedIP: "192.0.2.2", Name: "stale-loser"},
		{UseFixedIP: true, FixedIP: "192.0.2.2", Name: "active-winner"},
		{FixedIP: "192.0.2.3", Name: "dup-a"},
		{FixedIP: "192.0.2.3", Name: "dup-b"},
		{FixedIP: "192.0.2.4", Name: "stale-should-not-win"},
		{UseFixedIP: true, FixedIP: "192.0.2.4", Name: ""},
	})
	if f["192.0.2.1"] != "unique-inactive" || f["192.0.2.2"] != "active-winner" || f["192.0.2.3"] != "" || f["192.0.2.4"] != "" {
		t.Fatalf("unexpected fixedAliases: %+v", f)
	}
	nets := []Network{{ID: "a", Subnet: "192.0.2.0/24"}, {ID: "b", Subnet: "192.0.2.0/24"}}
	c := Client{IP: "192.0.2.3"}
	assignClientNetwork(&c, "", "", nil, nets)
	if c.NetworkID != "" {
		t.Fatal("ambiguous subnet assigned")
	}
	nets[1].Subnet = "192.0.2.0/28"
	assignClientNetwork(&c, "", "", nil, nets)
	if c.NetworkID != "b" {
		t.Fatal("longest prefix lost")
	}
}

// TestReadContracts validates array and pagination integrity and retains successful log pages.
func TestReadContracts(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/null", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "null") })
	mux.HandleFunc("/object", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "{}") })
	mux.HandleFunc("/array", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "[]") })
	mux.HandleFunc("/stalled", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"offset":0,"count":0,"totalCount":5,"data":[]}`)
	})
	shrinkPage0 := 0
	mux.HandleFunc("/shrinking", func(w http.ResponseWriter, r *http.Request) {
		off := r.URL.Query().Get("offset")
		if off == "0" {
			shrinkPage0++
			if shrinkPage0 == 1 {
				fmt.Fprint(w, `{"offset":0,"count":1,"totalCount":2,"data":[{"id":"a"}]}`)
				return
			}
			fmt.Fprint(w, `{"offset":0,"count":1,"totalCount":1,"data":[{"id":"a"}]}`)
			return
		}
		// Collection shrank below offset=1 mid-traversal -> must retry from page 0.
		fmt.Fprint(w, `{"offset":1,"count":0,"totalCount":0,"data":[]}`)
	})
	mux.HandleFunc("/logs", func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			Page int `json:"pageNumber"`
		}
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Error(err)
		}
		if p.Page == 0 {
			fmt.Fprint(w, `{"data":[1],"page_number":0,"total_page_count":2}`)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	c, _ := New(config.UniFiConfig{URL: srv.URL, APIKey: "fixture", InsecureSkipVerify: true})
	ctx := context.Background()
	for _, p := range []string{"/null", "/object"} {
		if _, err := getJSONArray[int](ctx, c, p); err == nil {
			t.Error("accepted", p)
		}
	}
	if v, err := getJSONArray[int](ctx, c, "/array"); err != nil || v == nil {
		t.Fatal(v, err)
	}
	for _, p := range []string{"/stalled", "/object"} {
		if _, err := fetchAllPages[int](ctx, c, p); err == nil {
			t.Error("accepted", p)
		}
	}
	if rows, err := fetchAllPages[struct{ ID string }](ctx, c, "/shrinking"); err != nil || len(rows) != 1 || shrinkPage0 != 2 {
		t.Fatalf("expected shrinking collection to retry and succeed, got rows=%v err=%v page0=%d", rows, err, shrinkPage0)
	}
	items, err := fetchLogPages[int](ctx, c, "/logs", 1, 2)
	var status *httpStatusError
	if !slices.Equal(items, []int{1}) || !errors.As(err, &status) || status.method != http.MethodPost {
		t.Fatal(items, err)
	}
	if _, err := readControllerBody(strings.NewReader(strings.Repeat(" ", maxControllerBodyBytes+1))); err == nil {
		t.Fatal("oversize body accepted")
	}
}

// TestNamedSourceGroups verifies that both policy feeds retain the object name
// with its resolved members. Port groups cannot authorize a source.
func TestNamedSourceGroups(t *testing.T) {
	for _, tc := range []struct {
		target, legacyType, listType, filter, member string
	}{
		{"IP", "address-group", "IPV4_ADDRESSES", "ipAddressFilter", "192.0.2.8"},
		{"MAC", "mac-group", "MAC_ADDRESSES", "macAddressFilter", "02:00:00:00:00:08"},
	} {
		groups := indexGroups([]firewallGroup{{ID: "g", Name: "Admins", Type: tc.legacyType, Members: []string{tc.member}}})
		ep := v2Endpoint{Zone: "z", Target: tc.target, Subtype: "OBJECT", IPGroup: "g", MACGroup: "g", PortType: "ANY"}
		v2 := ep.policyEndpoint(map[string]FirewallZone{"z": {ID: "z", Name: "Office"}}, nil, groups)
		var endpoint integrationPolicyEndpoint
		if err := json.Unmarshal([]byte(`{"trafficFilter":{"`+tc.filter+`":{"trafficMatchingListId":"g"}}}`), &endpoint); err != nil {
			t.Fatal(err)
		}
		var list integrationTrafficMatchingList
		if err := json.Unmarshal([]byte(`{"type":"`+tc.listType+`","name":"Admins","items":[{"value":"`+tc.member+`"}]}`), &list); err != nil {
			t.Fatal(err)
		}
		v1 := convertPolicyEndpoint(endpoint, nil, map[string]integrationTrafficMatchingList{"g": list})
		for _, got := range []PolicyEndpoint{v1, v2} {
			if got.UnsupportedSelector != "" || !slices.Equal(got.GroupNames, []string{"Admins"}) || !slices.Contains(slices.Concat(got.IPs, got.MACs), tc.member) {
				t.Fatalf("%s source group = %+v", tc.target, got)
			}
		}
		ep.IPGroup, ep.MACGroup = "missing", "missing"
		unrelated := firewallGroup{ID: "other", Name: "Other group", Type: tc.legacyType, Members: []string{tc.member}}
		missingID := unrelated
		missingID.ID = ""
		for _, rows := range [][]firewallGroup{nil, {unrelated}, {missingID}} {
			got := ep.policyEndpoint(map[string]FirewallZone{"z": {ID: "z"}}, nil, indexGroups(rows))
			if got.UnsupportedSelector == "" || len(got.IPs)+len(got.MACs)+len(got.GroupNames) != 0 {
				t.Fatalf("missing %s group resolved against %+v: %+v", tc.target, rows, got)
			}
		}
	}
}

// TestEndpointWirePredicates distinguishes empty editor fields from active constraints.
func TestEndpointWirePredicates(t *testing.T) {
	zones := map[string]FirewallZone{"z": {ID: "z"}}
	for _, tc := range []struct{ field, empty, active string }{
		{"regions", "[]", `["US"]`}, {"domains", "[]", `["portal.example"]`},
		{"web_domains", "[]", `["portal.example"]`}, {"apps", "[]", `[{"id":7}]`},
		{"app_ids", "[]", "[7]"}, {"app_category_ids", "[]", "[4]"},
		{"match_opposite_macs", "false", "true"}, {"match_opposite_client_macs", "false", "true"},
		{"ipv6_iid", `""`, `"abcd"`}, {"interface_id", `""`, `"wan"`},
		{"ip_group_ids", "[]", `["missing"]`}, {"port_group_ids", "[]", `["missing"]`}, {"mac_group_ids", "[]", `["missing"]`},
	} {
		for _, val := range []string{"null", tc.empty, tc.active} {
			var ep v2Endpoint
			raw := fmt.Sprintf(`{"zone_id":"z","matching_target":"ANY","port_matching_type":"ANY",%q:%s}`, tc.field, val)
			if err := decodeWireRow([]byte(raw), "endpoint", &ep); err != nil {
				t.Fatal(err)
			}
			got := ep.policyEndpoint(zones, nil, groupIndex{})
			if (got.UnsupportedSelector != "") != (val == tc.active) || (val == tc.active && got.UnsupportedSelector != tc.field) {
				t.Errorf("%s=%s: %+v", tc.field, val, got)
			}
		}
	}
	for _, field := range []string{"regions", "domains", "web_domains", "apps", "app_ids", "app_category_ids", "ipv6_iid", "interface_id"} {
		for _, val := range []string{`null`, `false`, `""`, `[ ]`, `{ }`, `{"new_shape":false}`, `9`} {
			var ep v2Endpoint
			raw := fmt.Sprintf(`{"zone_id":"z","matching_target":"ANY","port_matching_type":"ANY",%q:%s}`, field, val)
			if err := decodeWireRow([]byte(raw), "endpoint", &ep); err != nil {
				t.Fatal(err)
			}
			expected := ""
			if val == `{"new_shape":false}` || val == "9" {
				expected = field
			}
			if got := ep.policyEndpoint(zones, nil, groupIndex{}); got.UnsupportedSelector != expected {
				t.Errorf("%s=%s: %+v", field, val, got)
			}
		}
	}
	for range 32 {
		var ep v2Endpoint
		if err := decodeWireRow([]byte(`{"z_unknown":null,"a_unknown":false}`), "endpoint", &ep); err == nil || err.Error() != "endpoint.a_unknown: unknown field" {
			t.Fatalf("unstable unknown field: %v", err)
		}
	}
}

// TestPolicyGroupUnions requires every address, port and MAC group to resolve.
func TestPolicyGroupUnions(t *testing.T) {
	zones := map[string]FirewallZone{"z": {ID: "z"}}
	groups := indexGroups([]firewallGroup{
		{ID: "a", Type: "address-group", Name: "First", Members: []string{"192.0.2.1"}}, {ID: "b", Type: "address-group", Name: "Second", Members: []string{"192.0.2.2"}},
		{ID: "p", Type: "port-group", Members: []string{"443"}}, {ID: "q", Type: "port-group", Members: []string{"8000-8100"}},
		{ID: "m", Type: "mac-group", Members: []string{"02:00:00:00:00:01"}}, {ID: "n", Type: "mac-group", Members: []string{"02:00:00:00:00:02"}},
	})
	ip := v2Endpoint{Zone: "z", Target: "IP", Subtype: "OBJECT", IPGroup: "a", IPGroups: []string{"a", "b"}, PortType: "OBJECT", PortGroup: "p", PortGroups: []string{"p", "q"}}
	mac := v2Endpoint{Zone: "z", Target: "MAC", Subtype: "OBJECT", MACGroup: "m", MACGroups: []string{"m", "n"}, PortType: "ANY"}
	if got := ip.policyEndpoint(zones, nil, groups); got.UnsupportedSelector != "" || len(got.IPs) != 2 || !got.MatchesPort(443) || !got.MatchesPort(8050) || got.MatchesPort(80) || !slices.Equal(got.GroupMembers["First"], []string{"192.0.2.1"}) {
		t.Fatal(got)
	}
	if got := mac.policyEndpoint(zones, nil, groups); got.UnsupportedSelector != "" || len(got.MACs) != 2 {
		t.Fatal(got)
	}
	for _, field := range []string{"ip_group_id", "mac_group_id", "port_group_id"} {
		bad := ip
		switch field {
		case "ip_group_id":
			bad.IPGroups = []string{"b"}
		case "mac_group_id":
			bad = mac
			bad.MACGroups = []string{"n"}
		case "port_group_id":
			bad.PortGroups = []string{"q"}
		}
		if got := bad.policyEndpoint(zones, nil, groups); got.UnsupportedSelector != "conflicting "+field {
			t.Fatal(field, got)
		}
	}
	for _, id := range []string{"unknown", "wrong type"} {
		badIP, badPort, badMAC := ip, ip, mac
		badIP.IPGroup, badPort.PortGroup, badMAC.MACGroup = "", "", ""
		if id == "unknown" {
			badIP.IPGroups, badPort.PortGroups, badMAC.MACGroups = []string{id}, []string{id}, []string{id}
		} else {
			badIP.IPGroups, badPort.PortGroups, badMAC.MACGroups = []string{"m"}, []string{"a"}, []string{"p"}
		}
		for _, ep := range []v2Endpoint{badIP, badPort, badMAC} {
			if got := ep.policyEndpoint(zones, nil, groups); got.UnsupportedSelector == "" {
				t.Errorf("partial union evaluated: %+v", got)
			}
		}
	}
}

// TestSwitchACLProtocols checks equivalent Integration and v2 ACLs and their class guards.
func TestSwitchACLProtocols(t *testing.T) {
	for _, class := range []string{"IPV4", "IPV6", "MAC"} {
		for _, proto := range []string{"ALL", "TCP", "UDP", "TCP_AND_UDP", "ICMP", "ICMPV6", "UNKNOWN"} {
			for _, action := range []string{"ALLOW", "BLOCK", "REJECT", "DROP"} {
				key := "ip_acl_protocol"
				if class == "IPV6" {
					key = "ipv6_acl_protocol"
				}
				row := fmt.Sprintf(`{"_id":"a","enabled":true,"acl_index":0,"type":%q,"action":%q,%q:%q,"logging":true,"mac_acl_network_ids":null,"traffic_source":{"type":"ANY"},"traffic_destination":{"type":"ANY"}}`, class, action, key, proto)
				v2 := decodeV2ACL([]byte(row), nil, nil)
				v1 := convertIntegrationACLs([]integrationACLRule{{ID: "a", Enabled: new(true), Index: new(0), Type: class, Action: action, ProtocolFilter: []string{proto}}}, nil)[0]
				valid := class != "MAC" && proto != "UNKNOWN" && !(class == "IPV4" && proto == "ICMPV6")
				if (v2.Source.UnsupportedSelector == "") != (valid || class == "MAC" && proto == "ALL") || (v1.Source.UnsupportedSelector == "") != valid || valid && (v1.Protocol != v2.Protocol || v1.Action != v2.Action) {
					t.Errorf("%s %s %s: v2 %+v, v1 %+v", class, proto, action, v2, v1)
				}
			}
		}
	}
	for _, tc := range []struct {
		class, fields, proto string
		ok                   bool
	}{
		{"IPV6", `"ip_acl_protocol":"UDP"`, "udp", true},
		{"IPV6", `"ip_acl_protocol":"TCP","ipv6_acl_protocol":"ICMPV6"`, "icmpv6", true},
		{"IPV4", `"ip_acl_protocol":"TCP","ipv6_acl_protocol":"TCP"`, "", false},
		{"MAC", `"enforce_on_all_switches":false`, "", false},
		{"MAC", `"enforce_on_all_switches":false,"specific_enforcers":["switch"]`, "all", true},
		{"MAC", `"mac_acl_network_id":"n","mac_acl_network_ids":["n","m"]`, "all", true},
		{"MAC", `"mac_acl_network_id":"n","mac_acl_network_ids":["m"]`, "", false},
		{"MAC", `"ip_acl_protocol":"aLl","ipv6_acl_protocol":"all"`, "all", true},
		{"MAC", `"ip_acl_protocol":"","ipv6_acl_protocol":""`, "all", true},
		{"MAC", `"ipv6_acl_protocol":"UDP"`, "", false},
		{"IPV4", `"ip_acl_protocol":"TCP","ipv6_acl_protocol":"ALL"`, "tcp", true},
		{"MAC", `"enforce_on_all_switches":true,"specific_enforcers":["switch","removed"]`, "all", true},
		{"MAC", `"mac_acl_network_id":"n","mac_acl_network_ids":["missing"]`, "", false},
		{"IPV6", `"mac_acl_network_ids":["n"]`, "", false},
	} {
		row := fmt.Sprintf(`{"_id":"a","acl_index":0,"enabled":true,"action":"DROP","type":%q,%s,"traffic_source":{"type":"ANY"},"traffic_destination":{"type":"ANY"}}`, tc.class, tc.fields)
		got := decodeV2ACL([]byte(row), aliases{"n": "N", "m": "M"}, aliases{"switch": "02:00:00:00:00:01"})
		if (aclCoverage([]SwitchACL{got}, nil).Status == "complete") != tc.ok || tc.ok && got.Protocol != tc.proto ||
			strings.Contains(tc.fields, `["m"]`) && got.Source.UnsupportedSelector != "conflicting mac_acl_network_id" ||
			strings.Contains(tc.fields, `"enforce_on_all_switches":true`) && got.DeviceMACs != nil ||
			strings.Contains(tc.fields, `["n","m"]`) && !(slices.Contains(got.NetworkIDs, "N") && slices.Contains(got.NetworkIDs, "M")) {
			t.Errorf("%s: %+v", tc.fields, got)
		}
	}
	for _, tc := range []struct {
		filters []string
		want    string
	}{
		{[]string{"tcp", "udp", "tcp"}, "tcp_udp"}, {[]string{"tcp_udp", "udp"}, "tcp_udp"}, {[]string{"tcp_and_udp"}, "tcp_udp"},
		{[]string{"tcp", "any", "icmp"}, "all"}, {[]string{"icmp", "udp"}, ""}, {[]string{"icmpv6", "icmp"}, ""}, {[]string{"all", "unknown"}, ""},
	} {
		got, ok := integrationACLProtocol(tc.filters, "IPV6")
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("%v = %q, %t", tc.filters, got, ok)
		}
	}
}

// TestIntegrationACLRanges exercises both wire types and malformed or conflicting bounds.
func TestIntegrationACLRanges(t *testing.T) {
	for _, tc := range []struct {
		kind, item, value string
		port              int
		ok                bool
	}{
		{"IP_ADDRESSES", `{"type":"IP_RANGE","start":"192.0.2.1","stop":"192.0.2.5"}`, "192.0.2.1-192.0.2.5", 0, true},
		{"IP_ADDRESSES_OR_SUBNETS", `{"type":"IP_ADDRESS_RANGE","start":"2001:db8::1","stop":"2001:db8::5"}`, "2001:db8::1-2001:db8::5", 0, true},
		{"IP_ADDRESSES", `{"type":"IP_RANGE","start":"192.0.2.6","stop":"192.0.2.1"}`, "", 0, false},
		{"IP_ADDRESSES", `{"type":"IP_RANGE","start":"192.0.2.6","stop":"2001:db8::1"}`, "", 0, false},
		{"IP_ADDRESSES", `{"type":"IP_RANGE","start":1,"stop":5}`, "", 0, false},
		{"PORTS", `{"type":"PORT_NUMBER_RANGE","start":8000,"stop":8100}`, "", 8050, true},
		{"PORTS", `{"type":"PORT_RANGE","start":8000,"end":8100}`, "", 8050, true},
		{"PORTS", `{"type":"PORT_RANGE","start":8000,"stop":8100,"end":8200}`, "", 0, false},
	} {
		var rr integrationACLRule
		class := "IPV4"
		if strings.Contains(tc.value, "2001:") {
			class = "IPV6"
		}
		row := fmt.Sprintf(`{"type":%q,"action":"DROP","enabled":true,"index":0,"id":"a","sourceFilter":{"type":%q,"items":[%s]}}`, class, tc.kind, tc.item)
		if err := json.Unmarshal([]byte(row), &rr); err != nil {
			t.Fatal(err)
		}
		a := convertIntegrationACLs([]integrationACLRule{rr}, nil)[0]
		if (aclCoverage([]SwitchACL{a}, nil).Status == "complete") != tc.ok || tc.value != "" && !slices.Contains(a.Source.IPs, tc.value) || tc.port > 0 && (a.Source.AnyPort || !a.Source.MatchesPort(tc.port) || a.Source.MatchesPort(443)) {
			t.Errorf("%s: %+v", tc.item, a)
		}
		if tc.value != "" {
			if rr.Type == "IPV4" {
				rr.Type = "IPV6"
			} else {
				rr.Type = "IPV4"
			}
			if other := convertIntegrationACLs([]integrationACLRule{rr}, nil); aclCoverage(other, nil).Status != "partial" {
				t.Errorf("accepted wrong-family range: %+v", other)
			}
		}
	}
}

// TestGuestAccessSync covers transitions between missing, empty, resolvable and opaque settings.
func TestGuestAccessSync(t *testing.T) {
	base := FirewallPolicy{Origin: "SYSTEM_DEFINED", Action: "ALLOW", Name: "Pre-Authorization Allowances", Enabled: true,
		Source: PolicyEndpoint{ZoneName: "Hotspot"}, Destination: PolicyEndpoint{AnyTarget: true}}
	snap := &Snapshot{FirewallPolicies: []FirewallPolicy{base}}
	for _, tc := range []struct {
		row     map[string]any
		enabled bool
		reason  string
		ips     []string
	}{
		{nil, true, "guest_access settings unavailable", nil},
		{map[string]any{"key": "guest_access", "allowed_subnet_x": "192.0.2.3"}, false, "", nil},
		{map[string]any{"key": "guest_access", "allowed_subnet_0": "192.0.2.1", "allowed_subnet_11": "2001:db8::/64", "allowed_subnet_1": nil, "allowed_subnet_2": ""}, true, "", []string{"192.0.2.1", "2001:db8::/64"}},
		{map[string]any{"key": "guest_access", "allowed_subnet_1": "portal.example", "allowed_subnet_2": "192.0.2.1"}, true, "domain or invalid", nil},
		{map[string]any{"key": "guest_access", "allowed_subnet_1": 17}, true, "domain or invalid", nil},
	} {
		snap.SecuritySettings = parseSecuritySettings([]map[string]any{tc.row})
		for range 2 {
			SyncGuestAccessPolicies(snap)
			p := snap.FirewallPolicies[0]
			if p.Enabled != tc.enabled || !slices.Equal(p.Destination.IPs, tc.ips) || p.Destination.AnyTarget != (len(tc.ips) == 0) ||
				(tc.reason == "" && p.UnsupportedReason != "") || !strings.Contains(p.UnsupportedReason, tc.reason) {
				t.Errorf("settings %+v: %+v", tc.row, p)
			}
		}
	}
	settings := parseSecuritySettings([]map[string]any{{"key": "guest_access", "restricted_subnet_1": nil, "restricted_subnet_2": "", "restricted_subnet_3": "192.0.2.0/24"}})
	if settings.GuestRestrictionsInvalid || !slices.Equal(settings.GuestRestrictedSubnets, []string{"192.0.2.0/24"}) {
		t.Fatal(settings)
	}
	for _, key := range []string{"voucher_enabled", "payment_enabled", "radius_enabled", "facebook_enabled", "password_enabled"} {
		s := parseSecuritySettings([]map[string]any{{"key": "guest_access", "portal_enabled": true, "auth": "none", key: true, "allowed_subnet_1": "portal.example", "allowed_subnet_2": nil}})
		if !s.GuestAccessPresent || !s.GuestPortalEnabled || s.GuestPortalAuth != "none" || !s.GuestPortalHasAltAuth || s.GuestPreAuthInvalid || !slices.Equal(s.GuestPreAuthDomains, []string{"portal.example"}) {
			t.Fatal(key, s)
		}
	}
	for _, mutate := range []func(*FirewallPolicy){
		func(p *FirewallPolicy) { p.Origin = "USER_DEFINED" }, func(p *FirewallPolicy) { p.Source.ZoneName = "Internal" },
		func(p *FirewallPolicy) { p.Destination.NegateTarget = true }, func(p *FirewallPolicy) { p.Destination.AnyTarget = false },
		func(p *FirewallPolicy) { p.UnsupportedReason = "new predicate" }, func(p *FirewallPolicy) { p.Destination.UnsupportedSelector = "new predicate" },
	} {
		p := base
		mutate(&p)
		snap.FirewallPolicies = []FirewallPolicy{p}
		SyncGuestAccessPolicies(snap)
		if snap.FirewallPolicies[0].GuestRuleEnabled != nil || !snap.FirewallPolicies[0].Enabled {
			t.Fatal(snap.FirewallPolicies)
		}
	}
}

// TestGatewayActionAndIPSecParity keeps inactive IPsec filters distinct from active predicates.
func TestGatewayActionAndIPSecParity(t *testing.T) {
	for _, filter := range []string{"", "none", "NONE", "MATCH_IPSEC", "MATCH_NON_IPSEC"} {
		var rule integrationFirewallPolicy
		if err := json.Unmarshal([]byte(fmt.Sprintf(`{"action":{"type":"DROP"},"ipsecFilter":%q}`, filter)), &rule); err != nil {
			t.Fatal(err)
		}
		p := convertIntegrationPolicies([]integrationFirewallPolicy{rule}, nil, nil)[0]
		want := ""
		if strings.HasPrefix(filter, "MATCH") {
			want = "ipsecFilter"
		}
		if p.Action != "DROP" || p.UnsupportedReason != want {
			t.Fatal(p)
		}
		if err := json.Unmarshal([]byte(`{"ipProtocolScope":{"ipVersion":"IPV4","protocolFilter":{"type":"NAMED_PROTOCOL","protocol":{"name":"ip"}}}}`), &rule); err != nil {
			t.Fatal(err)
		}
		if p := convertIntegrationPolicies([]integrationFirewallPolicy{rule}, nil, nil)[0]; p.Protocol != "ip" || !p.ProtocolUnknown {
			t.Errorf("ip with IPsec filter %q: protocol %q, reason %q", filter, p.Protocol, p.UnsupportedReason)
		}
	}
	w := v2Policy{Action: "DROP", Protocol: "all", StateType: "ALL", Family: "IPV4"}
	if p := w.policy(nil, nil, groupIndex{}); p.Action != "DROP" || p.UnsupportedReason != "" {
		t.Fatal(p)
	}
}
