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
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	builtinchecks "github.com/karalabe/uniblue/checks"
	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/unifi"
)

var updateGolden = flag.Bool("update-golden", false, "update the embedded check grant table")

// TestCheckGrantsGolden pins the capabilities of every embedded check after merge validation.
func TestCheckGrantsGolden(t *testing.T) {
	checks, err := LoadFromFS(builtinchecks.BuiltinFS)
	if err != nil {
		t.Fatal(err)
	}
	merged, err := Merge(checks)
	if err != nil {
		t.Fatal(err)
	}
	var table strings.Builder
	for _, chk := range merged {
		var grants []string
		for _, g := range chk.Grants {
			desc := fmt.Sprintf("%s/%s", g.Effect, g.Basis)
			if g.WhenField != "" {
				desc += " when " + g.WhenField
			}
			if g.Requires != "" {
				desc += " requires " + g.Requires
			}
			if g.Note != "" {
				desc += " (" + g.Note + ")"
			}
			grants = append(grants, desc)
		}
		slices.Sort(grants)
		fmt.Fprintf(&table, "%s -> [%s]\n", chk.ID, strings.Join(grants, " | "))
	}
	const path = "testdata/check_grants.golden"
	if *updateGolden {
		if err := os.WriteFile(path, []byte(table.String()), 0644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if table.String() != string(want) {
		t.Errorf("check grants changed, review the table and regenerate with -update-golden:\n%s", table.String())
	}
}

// TestGrantValidation checks the evidence ceiling and field vocabulary used for each grant.
func TestGrantValidation(t *testing.T) {
	for _, tc := range []struct {
		name, probe string
		grants      []GrantSpec
		want        string
	}{
		{"missing grants", "tcp", nil, "grants required"},
		{"unknown effect", "tcp", []GrantSpec{{Effect: "admin", Basis: BasisImplied}}, "effect"},
		{"unknown basis", "tcp", []GrantSpec{{Effect: GrantControl, Basis: "likely"}}, "basis"},
		{"missing prerequisite", "tcp", []GrantSpec{{Effect: GrantControl, Basis: BasisConditional, Requires: " "}}, "requires"},
		{"tcp proof", "tcp", []GrantSpec{{Effect: GrantPivot, Basis: BasisProven}}, "at most implied"},
		{"passive proof", "observe", []GrantSpec{{Effect: GrantSecrets, Basis: BasisProven}}, "at most implied"},
		{"foreign field", "redis", []GrantSpec{{Effect: GrantRead, Basis: BasisImplied, WhenField: "connack"}}, "when_field"},
		{"compound predicate", "mqtt", []GrantSpec{{Effect: GrantRead, Basis: BasisImplied, WhenField: "connack == 0 || true"}}, "when_field"},
		{"unmatched JSON path", "http", []GrantSpec{{Effect: GrantRead, Basis: BasisImplied, WhenField: "$.unmatched"}}, "when_field"},
		{"HTTP header alone", "http", []GrantSpec{{Effect: GrantRead, Basis: BasisProven}}, "cannot prove read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chk := Check{
				ID: "UB-TEST", Title: "Grant test", Severity: SeverityHigh, Safety: "read-only",
				Preconditions: Preconditions{PortsAny: []int{80}},
				Probe:         ProbeSpec{Type: tc.probe},
				Grants:        tc.grants,
			}
			if tc.probe == "http" {
				chk.Probe.Path = "/"
				chk.Probe.Match.Status = []int{200}
			}
			if err := chk.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Validate() = %v, want %q", err, tc.want)
			}
		})
	}
	// Risk-bearing advertised checks (severity > info) are not inventory-only and require grants.
	highAdv := Check{
		ID: "UB-ADV", Title: "Advertised control", Claim: ClaimServiceAdvertised, Severity: SeverityHigh, Safety: "read-only",
		Preconditions: Preconditions{MDNSTypeAny: []string{"_hap._tcp"}},
		Probe:         ProbeSpec{Type: "observe"},
	}
	if err := highAdv.Validate(); err == nil || !strings.Contains(err.Error(), "grants required") {
		t.Errorf("high-severity advertised check without grants: %v", err)
	}
	// Normalized TLS version and IPMI cipher_zero predicates validate cleanly.
	for _, chk := range []Check{
		{ID: "UB-TLS", Title: "TLS 1.0", Severity: SeverityMedium, Safety: "read-only", Preconditions: Preconditions{PortsAny: []int{443}}, Probe: ProbeSpec{Type: "tls-legacy"}, Grants: []GrantSpec{{Effect: GrantSecrets, Basis: BasisImplied, WhenField: "tls_version == 1.0"}}},
		{ID: "UB-IPMI", Title: "IPMI", Severity: SeverityHigh, Safety: "read-only", Preconditions: Preconditions{PortsAny: []int{623}}, Probe: ProbeSpec{Type: "ipmi"}, Grants: []GrantSpec{{Effect: GrantControl, Basis: BasisImplied, WhenField: "cipher_zero"}}},
	} {
		if err := chk.Validate(); err != nil {
			t.Errorf("%s Validate() = %v", chk.ID, err)
		}
	}
}

// TestSupersededGrants checks that suppression rejects cycles and preserves unconditional effects across check sources.
func TestSupersededGrants(t *testing.T) {
	generic := &Check{ID: "UB-GENERIC", Grants: []GrantSpec{{Effect: GrantRead, Basis: BasisImplied}, {Effect: GrantSecrets, Basis: BasisImplied}}}
	specific := &Check{ID: "UB-SPECIFIC", Supersedes: []string{generic.ID}, Grants: []GrantSpec{{Effect: GrantRead, Basis: BasisImplied}}}
	_, err := Merge([]*Check{specific}, []*Check{generic})
	if err == nil || !strings.Contains(err.Error(), specific.ID) || !strings.Contains(err.Error(), generic.ID) || !strings.Contains(err.Error(), "secrets") {
		t.Fatalf("missing superseded grant: %v", err)
	}
	// Self-supersession and mutual cycles must fail so RunHost never suppresses every finding.
	selfSup := &Check{ID: "UB-SELF", Supersedes: []string{"UB-SELF"}, Grants: []GrantSpec{{Effect: GrantRead, Basis: BasisImplied}}}
	if _, err := Merge([]*Check{selfSup}); err == nil || !strings.Contains(err.Error(), "itself") {
		t.Fatalf("self-supersession should fail: %v", err)
	}
	cycA := &Check{ID: "UB-CYC-A", Supersedes: []string{"UB-CYC-B"}, Grants: []GrantSpec{{Effect: GrantRead, Basis: BasisImplied}}}
	cycB := &Check{ID: "UB-CYC-B", Supersedes: []string{"UB-CYC-A"}, Grants: []GrantSpec{{Effect: GrantRead, Basis: BasisImplied}}}
	if _, err := Merge([]*Check{cycA, cycB}); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("supersedes cycle should fail: %v", err)
	}
	// A conditional when_field grant cannot cover an unconditional superseded grant.
	narrow := &Check{ID: "UB-NARROW", Supersedes: []string{"UB-GENERIC"}, Grants: []GrantSpec{
		{Effect: GrantRead, Basis: BasisImplied},
		{Effect: GrantSecrets, Basis: BasisImplied, WhenField: "$.x == 1"},
	}}
	if _, err := Merge([]*Check{narrow, generic}); err == nil || !strings.Contains(err.Error(), "unconditional") {
		t.Fatalf("conditional grant should not cover unconditional superseded grant: %v", err)
	}
	if _, err := Merge([]*Check{specific}); err == nil || !strings.Contains(err.Error(), "UB-SPECIFIC supersedes unknown check UB-GENERIC") {
		t.Errorf("missing superseded check: %v", err)
	}
	generic.Grants = []GrantSpec{{Effect: GrantRead, Basis: BasisConditional, Requires: "a device login"}}
	specific.Grants = []GrantSpec{{Effect: GrantRead, Basis: BasisConditional, Requires: "an administrator login"}}
	if _, err := Merge([]*Check{specific, generic}); err == nil || !strings.Contains(err.Error(), "does not preserve unconditional read/conditional grant") {
		t.Errorf("narrower prerequisite: %v", err)
	}
	generic.Grants[0].WhenField = "$.x == 1"
	if _, err := Merge([]*Check{specific, generic}); err != nil {
		t.Errorf("observation-gated prerequisite: %v", err)
	}
	for _, tc := range []struct {
		name  string
		prior GrantBasis
		next  GrantSpec
		ok    bool
	}{
		{"weaker evidence", BasisImplied, GrantSpec{Basis: BasisAssumed}, false},
		{"loss of proof", BasisProven, GrantSpec{Basis: BasisImplied}, false},
		{"proof requires privilege verification", BasisImplied, GrantSpec{Basis: BasisProven}, false},
		{"new prerequisite", BasisImplied, GrantSpec{Basis: BasisImplied, Requires: "login"}, false},
		{"narrower network", BasisImplied, GrantSpec{Basis: BasisImplied, SameNetwork: true}, false},
		{"equal evidence", BasisProven, GrantSpec{Basis: BasisProven}, true},
		{"stronger evidence", BasisAssumed, GrantSpec{Basis: BasisImplied}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			generic.Grants = []GrantSpec{{Effect: GrantRead, Basis: tc.prior}}
			tc.next.Effect = GrantRead
			specific.Grants = []GrantSpec{tc.next}
			_, err := Merge([]*Check{specific}, []*Check{generic})
			want := fmt.Sprintf("does not preserve unconditional %s/%s grant", GrantRead, tc.prior)
			if (tc.ok && err != nil) || (!tc.ok && (err == nil || !strings.Contains(err.Error(), want))) {
				t.Fatalf("Merge() = %v, want ok=%v", err, tc.ok)
			}
		})
	}
	for _, chk := range []*Check{generic, specific} {
		chk.Claim = ClaimConfirmedPermission
		chk.Grants = []GrantSpec{{Effect: GrantRead, Basis: BasisProven}}
		chk.Preconditions.PortsAny = []int{80}
		chk.Probe = ProbeSpec{Type: "http", Timeout: time.Second, HTTPStepSpec: HTTPStepSpec{
			Method: "GET", Path: "/" + chk.ID, Match: MatchSpec{Status: []int{200, 404}, BodyContainsAll: []string{"fixture"}},
		}}
	}
	specific.Grants = append(specific.Grants, GrantSpec{Effect: GrantControl, Basis: BasisConditional, WhenField: "status == 201", Requires: "input enabled"})
	for _, status := range []int{200, 404} {
		got := runBuiltinHTTP(t, 80, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/"+specific.ID {
				w.WriteHeader(status)
			}
			io.WriteString(w, "fixture")
		}, generic, specific)
		kept := slices.ContainsFunc(got, func(f Finding) bool { return f.CheckID == generic.ID })
		if kept != (status == 404) {
			t.Errorf("specific response %d: kept proven read=%t", status, kept)
		}
	}
}

// TestGrantObservations exercises multi-step data collection, filtering and transient serialization.
func TestGrantObservations(t *testing.T) {
	chk, err := Parse([]byte(`id: UB-OBS
title: Feature settings
safety: read-only
preconditions: {ports_any: [80]}
probe:
  type: http
  steps:
    - paths: [/old, /settings]
      match:
        status: [200]
        json_match: [{path: $.feature, exists: true}, {path: $.ready, equals: "true"}]
    - path: /mode
      match: {status: [200], json_match: [{path: $.admin, exists: true}]}
grants:
  - {effect: read, basis: proven}
  - {effect: configure, basis: proven, when_field: $.admin == true}
  - {effect: control, basis: implied, when_field: $.feature}
`), "obs.yaml")
	if err != nil {
		t.Fatal(err)
	}
	got := runBuiltinHTTP(t, 80, func(w http.ResponseWriter, r *http.Request) {
		body := map[string]string{
			"/old":      `{"feature":"discard","ready":false}`,
			"/settings": `{"feature":{"private":"value"},"ready":true}`,
			"/mode":     `{"admin":false,"unmatched":"private"}`,
		}
		fmt.Fprint(w, body[r.URL.Path])
	}, chk)
	if len(got) != 1 {
		t.Fatalf("findings = %v", got)
	}
	obs := got[0].Observation
	if obs.Level != ObsPrivilegeVerified || len(obs.Fields) != 4 || obs.Fields["$.ready"] != "true" || obs.Fields["$.admin"] != "false" || obs.Fields["status"] != "200" {
		t.Fatalf("observation = %+v", obs)
	}
	if v, ok := obs.Fields["$.feature"]; !ok || v != "" {
		t.Fatalf("object presence retained contents or failed to match: %q, %t", v, ok)
	}
	if grants := EffectiveGrants(chk, obs); !slices.Equal(grants, []GrantSpec{chk.Grants[0], chk.Grants[2]}) {
		t.Errorf("effective grants = %v", grants)
	}
	if grants := EffectiveGrants(chk, Observation{Level: ObsService}); len(grants) != 0 {
		t.Errorf("service observation yielded proven grants: %v", grants)
	}
	if grants := EffectiveGrants(chk, Observation{}); !slices.Equal(grants, chk.Grants[:1]) {
		t.Errorf("grants without fields = %v", grants)
	}
	with, err := json.Marshal(got[0])
	if err != nil {
		t.Fatal(err)
	}
	got[0].Observation = Observation{}
	without, err := json.Marshal(got[0])
	if err != nil || !bytes.Equal(with, without) || bytes.Contains(bytes.ToLower(with), []byte("observation")) {
		t.Fatalf("observation changed finding JSON: %s (%v)", with, err)
	}
}

// TestHTTPQueryPrivacy checks that findings and errors omit configured request
// targets and YAML values.
func TestHTTPQueryPrivacy(t *testing.T) {
	const key = "synthetic-query-value"
	const path = "/api/" + key + "/status;session=" + key + "?key=" + key
	chk := Check{ID: "UB-TEST", Title: "Status", Safety: "read-only", Claim: ClaimServiceObserved,
		Preconditions: Preconditions{PortsAny: []int{80}},
		Probe:         ProbeSpec{Type: "http", Path: path, Match: MatchSpec{Status: []int{200}}},
	}
	for _, summary := range []string{"", "Status endpoint available"} {
		chk.Probe.Match.EvidenceSummary = summary
		if err := chk.Validate(); err != nil {
			t.Fatal(err)
		}
		got := runBuiltinHTTP(t, 80, func(w http.ResponseWriter, r *http.Request) {
			if r.RequestURI != path {
				w.WriteHeader(http.StatusUnauthorized)
			}
		}, &chk)
		encoded, err := json.Marshal(got)
		if err != nil || len(got) != 1 || !strings.Contains(got[0].Evidence, "GET") || !strings.Contains(got[0].Evidence, "200") ||
			!strings.Contains(got[0].Evidence, summary) || bytes.Contains(encoded, []byte(key)) {
			t.Error("expected method, status and summary without the configured request target")
		}
	}
	chk.Probe.Path = "status?key=" + key
	if err := chk.Validate(); err == nil || !strings.Contains(err.Error(), "relative path") || strings.Contains(err.Error(), key) {
		t.Error("expected a relative path error without the query value")
	}
	if _, err := Parse([]byte("probe:\n  paths: /?key=xyz"), "custom.yaml"); err == nil || !strings.Contains(err.Error(), "line 2") || strings.Contains(err.Error(), "xyz") {
		t.Error("expected a line number without the malformed scalar value")
	}
	if _, err := Parse([]byte("probe:\n  community: !!int "+key), "custom.yaml"); err == nil || !strings.Contains(err.Error(), "YAML") || strings.Contains(err.Error(), key) {
		t.Error("expected a YAML error without the mistagged community")
	}
	if _, err := Parse([]byte("probe:\n  match:\n    "+key+": true"), "custom.yaml"); err == nil || !strings.Contains(err.Error(), "line 3: unknown field in match") || strings.Contains(err.Error(), key) {
		t.Error("expected the unknown field's section and line without its name")
	}
}

// TestValidationSafetyGuardrails verifies that Validate rejects non-read-only
// checks, mutating HTTP methods, external URLs, missing preconditions, and
// oversized probe timeouts.
func TestValidationSafetyGuardrails(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "rejects non-read-only safety",
			yaml: `
id: UB-TEST-01
title: Bad Safety
severity: high
safety: intrusive
preconditions:
  ports_any: [80]
probe:
  type: http
  method: GET
  path: /
`,
		},
		{
			name: "rejects POST http method",
			yaml: `
id: UB-TEST-02
title: Forbidden Method
severity: high
safety: read-only
preconditions:
  ports_any: [80]
probe:
  type: http
  method: POST
  path: /reboot
`,
		},
		{
			name: "rejects external url in path",
			yaml: `
id: UB-TEST-03
title: SSRF Attempt
severity: high
safety: read-only
preconditions:
  ports_any: [80]
probe:
  type: http
  method: GET
  path: https://evil.example/exfil
`,
		},
		{
			name: "requires precondition ports",
			yaml: `
id: UB-TEST-04
title: Missing Ports
severity: low
safety: read-only
probe:
  type: tcp
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.yaml), tc.name); err == nil {
				t.Fatalf("expected Parse to reject %s", tc.name)
			}
		})
	}
}

// TestHTTPCheckExecution verifies end-to-end precondition matching and HTTP
// probe evaluation against a local mock web server.
func TestHTTPCheckExecution(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/system/status" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"fan_speed":3,"bypass_state":"open"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	chk, err := Parse([]byte(`
id: UB-HVAC-001
title: Unauthenticated Ventilation API
grants: [{effect: read, basis: proven}]
category: unauth-control
severity: high
safety: read-only
preconditions:
  ports_any: [`+portStr+`]
  http_title_regex: "(?i)ventilation"
probe:
  type: http
  method: GET
  path: /api/v1/system/status
  match:
    status: [200]
    body_contains_all: ["fan_speed", "bypass_state"]
    headers_absent: ["WWW-Authenticate"]
    redact_body: true
`), "hvac.yaml")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	hp := probe.HostProfile{
		Client:    unifi.Client{IP: "127.0.0.1", MAC: "aa:bb:cc:dd:ee:01", Hostname: "ventilation"},
		OpenPorts: []int{port},
		HTTP: map[int]probe.HTTPBanner{
			port: {Scheme: "http", StatusCode: 200, Title: "AirFlow Ventilation"},
		},
	}

	findings := NewRunner([]*Check{chk}, 2).RunAll(context.Background(), []probe.HostProfile{hp})
	if len(findings) != 1 || findings[0].CheckID != "UB-HVAC-001" {
		t.Fatalf("expected 1 finding for UB-HVAC-001, got %+v", findings)
	}
}

// TestRunAllIPv6HostOrder checks address, MAC and client ID order among findings on the same port.
func TestRunAllIPv6HostOrder(t *testing.T) {
	ports := []int{443, 80}
	chk := &Check{ID: "web", Probe: ProbeSpec{Type: "observe"}, Preconditions: Preconditions{PortsAny: ports}}
	profiles := []probe.HostProfile{
		{Client: unifi.Client{ID: "d", IPv6: []string{"2001:db8::2"}}, OpenPorts: ports},
		{Client: unifi.Client{ID: "a", IPv6: []string{"2001:db8::2"}}, OpenPorts: ports},
		{Client: unifi.Client{ID: "b", MAC: "02:00:00:00:00:02", IPv6: []string{"2001:db8::1"}}, OpenPorts: ports},
		{Client: unifi.Client{ID: "c", MAC: "02:00:00:00:00:01", IPv6: []string{"2001:db8::1"}}, OpenPorts: ports},
	}
	var got []string
	for _, f := range NewRunner([]*Check{chk}, 1).RunAll(t.Context(), profiles) {
		got = append(got, fmt.Sprintf("%d/%s", f.Port, f.Client.ID))
	}
	if want := []string{"80/c", "80/b", "80/a", "80/d", "443/c", "443/b", "443/a", "443/d"}; !slices.Equal(got, want) {
		t.Fatalf("finding order = %v, want %v", got, want)
	}
}

// TestSSDPCheckPortSelection separates advertised ports from confirmed listeners
// when selecting active check targets, including implicit UDP defaults.
func TestSSDPCheckPortSelection(t *testing.T) {
	checks := loadBuiltinMap(t)
	http := checks["UB-2026-0024"]
	observe := checks["UB-2026-0045"]
	pinned := checks["UB-0013"]
	implicit := *pinned
	implicit.Probe.Port = 0
	for _, tc := range []struct {
		name   string
		check  *Check
		device string
		ports  []int
		open   []int
		want   []int
	}{
		{"HTTP advertisement alone", http, "IpBridge", []int{8000}, nil, nil},
		{"HTTP other open port", http, "IpBridge", []int{8000}, []int{80}, nil},
		{"HTTP confirmed listener only", http, "IpBridge", []int{8000, 8080}, []int{8080}, []int{8080}},
		{"passive advertised port", observe, "Victron", []int{8000}, nil, []int{8000}},
		{"passive without LOCATION", observe, "Victron", []int{0}, nil, []int{0}},
		{"UDP cannot use TCP confirmation", &implicit, "InternetGatewayDevice", []int{8000}, []int{8000}, nil},
		{"UDP cannot fall back without evidence", &implicit, "InternetGatewayDevice", []int{0}, nil, nil},
		{"check pins its own UDP port", pinned, "InternetGatewayDevice", []int{8000}, nil, []int{5351}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hp := probe.HostProfile{Client: unifi.Client{IP: "127.0.0.1"}, OpenPorts: tc.open}
			for _, port := range tc.ports {
				hp.UPnPDevices = append(hp.UPnPDevices, probe.UPnPDevice{Server: tc.device, Port: port})
			}
			ports, gate := matchPreconditions(tc.check, hp, nil)
			if (gate == match) != (len(tc.want) > 0) || !slices.Equal(ports, tc.want) {
				t.Errorf("gate %v, ports %v; want %v", gate, ports, tc.want)
			}
		})
	}
	t.Run("UDP listener evidence", func(t *testing.T) {
		hp := probe.HostProfile{
			ProbeIP:     "127.0.0.1",
			UPnPDevices: []probe.UPnPDevice{{ST: "urn:schemas-upnp-org:device:InternetGatewayDevice:1"}},
			Services:    []probe.Service{{IP: "127.0.0.1", Transport: "udp", Port: 5351, State: probe.ServiceStateObservedProtocol}},
		}
		if ports, gate := matchPreconditions(&implicit, hp, nil); gate != match || !slices.Equal(ports, []int{0}) {
			t.Fatalf("confirmed default UDP listener rejected: gate %v, ports %v", gate, ports)
		}
		hp.Services[0].IP = "127.0.0.2"
		if ports, gate := matchPreconditions(&implicit, hp, nil); gate != inconclusive || len(ports) != 0 {
			t.Fatalf("another address supplied UDP evidence: %v", ports)
		}
		hp.Services[0].IP, hp.Services[0].State = hp.ProbeIP, probe.ServiceStateAdvertisedService
		if ports, gate := matchPreconditions(&implicit, hp, nil); gate != inconclusive || len(ports) != 0 {
			t.Fatalf("advertisement supplied UDP evidence: %v", ports)
		}
	})
}

// TestRunHostProbeOptOut checks active and passive checks on the same host,
// including a TCP service whose verification also sends UDP traffic.
func TestRunHostProbeOptOut(t *testing.T) {
	var requests atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	first, second := httptest.NewServer(handler), httptest.NewServer(handler)
	defer first.Close()
	defer second.Close()
	blocked, allowed := first.Listener.Addr().(*net.TCPAddr).Port, second.Listener.Addr().(*net.TCPAddr).Port
	hp := probe.HostProfile{
		Client: unifi.Client{IP: "127.0.0.1"}, OpenPorts: []int{blocked, allowed},
		ProbeOptOuts: []probe.ProbeOptOut{
			{Transport: "tcp", Port: blocked, Mode: probe.ProbeOptOutSkipActiveProbe},
			{Transport: "udp", Port: allowed, Mode: probe.ProbeOptOutSkipActiveProbe},
		},
	}
	runner := NewRunner([]*Check{
		{ID: "http", Preconditions: Preconditions{PortsAny: hp.OpenPorts}, Probe: ProbeSpec{Type: "http", Scheme: "http", Timeout: time.Second,
			HTTPStepSpec: HTTPStepSpec{Method: "GET", Path: "/", Match: MatchSpec{Status: []int{200}}}}},
		{ID: "comfo", Probe: ProbeSpec{Type: "comfoconnect", Port: allowed, Timeout: time.Second}},
		{ID: "passive", Preconditions: Preconditions{PortsAny: []int{blocked}}, Probe: ProbeSpec{Type: "observe"}},
	}, 1)
	got := runner.RunHost(t.Context(), hp)
	if len(got) != 2 || got[0].CheckID != "http" || got[0].Port != allowed ||
		got[1].CheckID != "passive" || got[1].Port != blocked || requests.Load() != 1 {
		t.Fatalf("findings %+v, HTTP requests %d", got, requests.Load())
	}
}

// TestDefaultUDPProbeOptOut exercises a check triggered without a precondition port.
func TestDefaultUDPProbeOptOut(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:5683")
	if errors.Is(err, syscall.EADDRINUSE) {
		t.Skip("loopback CoAP port is in use")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var requests atomic.Int32
	go func() {
		var b [512]byte
		for {
			n, addr, err := pc.ReadFrom(b[:])
			if err != nil {
				return
			}
			requests.Add(1)
			if n >= 4 {
				pc.WriteTo([]byte{0x60, 0x45, b[2], b[3]}, addr)
			}
		}
	}()
	r := NewRunner([]*Check{{ID: "coap", Probe: ProbeSpec{Type: "coap", Timeout: time.Second}}}, 1)
	hp := probe.HostProfile{Client: unifi.Client{IP: "127.0.0.1"},
		ProbeOptOuts: []probe.ProbeOptOut{{Transport: "tcp", Port: 5683, Mode: probe.ProbeOptOutSkipActiveProbe}}}
	if got := r.RunHost(t.Context(), hp); len(got) != 1 || requests.Load() != 1 {
		t.Fatalf("TCP opt-out suppressed UDP discovery: %+v, %d requests", got, requests.Load())
	}
	hp.ProbeOptOuts[0].Transport = "udp"
	hp.ScannedAt = time.Now()
	a := r.AssessHost(t.Context(), hp)
	previous := a.WithPrevious([]Finding{{CheckID: "coap", Transport: "udp", Evidence: "earlier reply"}}, nil, hp)
	if len(a.Findings) != 0 || requests.Load() != 1 || len(previous) != 1 || !previous[0].RecheckInconclusive {
		t.Fatalf("UDP opt-out: fresh %v, previous %v, requests %d", a.Findings, previous, requests.Load())
	}
	for pt := range probeCapabilities {
		if pt != "observe" && isNonTCPProbe(pt) && defaultUDPProbePorts[pt] <= 0 {
			t.Errorf("UDP probe type %q is missing a default port in defaultUDPProbePorts", pt)
		}
	}
}

// TestProtocolProbes verifies read-only TCP/UDP protocol probes (MQTT, Modbus,
// VNC, Telnet, Denon/Marantz AVR, ComfoConnect, Ethereum RPC, ADB, RDP NLA,
// anonymous FTP, ES File Explorer, and Redis) against local mock servers.
func TestProtocolProbes(t *testing.T) {
	t.Run("mqtt anonymous accepted", func(t *testing.T) {
		port, closeFn := startMockTCP(t, func(conn net.Conn) {
			buf := make([]byte, 64)
			_, _ = conn.Read(buf)
			// Reply with MQTT CONNACK accepted (0x20 0x02 0x00 0x00).
			_, _ = conn.Write([]byte{0x20, 0x02, 0x00, 0x00})
		})
		defer closeFn()

		var obs Observation
		if _, ok := probeMQTT(context.Background(), "127.0.0.1", port, &obs); !ok || obs.Fields["connack"] != "0" {
			t.Fatal("expected anonymous MQTT probe to match")
		}
	})

	t.Run("modbus slave responds", func(t *testing.T) {
		port, closeFn := startMockTCP(t, func(conn net.Conn) {
			req := make([]byte, 11)
			if _, err := io.ReadFull(conn, req); err != nil {
				return
			}
			// Echo transaction ID + protocol ID 0x0000 + valid Modbus exception response.
			_, _ = conn.Write([]byte{req[0], req[1], 0x00, 0x00, 0x00, 0x03, 0x01, 0xAB, 0x01})
		})
		defer closeFn()

		if _, ok := probeModbus(context.Background(), "127.0.0.1", port, &Observation{}); !ok {
			t.Fatal("expected Modbus probe to match")
		}
	})

	t.Run("rtsp describe", func(t *testing.T) {
		const sdp = "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=Cam\r\nm=video 0 RTP/AVP 96\r\n"
		const okHead = "RTSP/1.0 200 OK\r\nCSeq: 2\r\n"
		const typed = okHead + "Content-Type: application/sdp\r\n"
		lastLine := strings.TrimSuffix(sdp, "\r\n")
		base := loadBuiltinMap(t)["UB-0044"]
		t.Run("wire budgets", func(t *testing.T) {
			r := strings.NewReader(okHead + "X-Pad: " + strings.Repeat("x", 9*1024))
			if _, ok := readRTSPResponse(t.Context(), nil, bufio.NewReaderSize(r, 32), false); ok || r.Len() < 1024 {
				t.Fatal("unterminated header was accepted or read past the header budget")
			}
			r.Reset(okHead + "Content-Length: 4097\r\n\r\n" + strings.Repeat("x", 4097))
			resp, ok := readRTSPResponse(t.Context(), nil, bufio.NewReader(r), false)
			if !ok || !resp.bodyIncomplete {
				t.Fatal("oversize OPTIONS body left the connection reusable")
			}
			const start = okHead + "Content-Length: 4097\r\nX-Pad: "
			head := start + strings.Repeat("x", 8192-len(start)-4) + "\r\n\r\n"
			body := strings.Repeat("b", 4096)
			reader := bufio.NewReader(strings.NewReader(head + body + "!"))
			resp, ok = readRTSPResponse(t.Context(), nil, reader, true)
			if !ok || resp.body != body {
				t.Fatal("header used up the independent body budget")
			}
			if b, err := reader.ReadByte(); err != nil || b != '!' {
				t.Fatal("read past the body budget")
			}
		})
		for _, tc := range []struct {
			name, reply string
			want        probeVerdict
		}{
			{"overlong header", typed + "X-Pad: " + strings.Repeat("x", 8192) + "\r\n\r\n" + sdp, inconclusive},
			{"64 headers", okHead + strings.Repeat("X: x\r\n", 62) + "Content-Length: " + strconv.Itoa(len(sdp)) + "\r\n\r\n" + sdp, match},
			{"too many headers", typed + strings.Repeat("X: x\r\n", 64) + "\r\n" + sdp, inconclusive},
			{"partial header", okHead + "Content-Length: 2\r", inconclusive},
			{"session limit", "RTSP/1.0 453 Not Enough Bandwidth\r\n\r\n", inconclusive},
			{"unavailable", "RTSP/1.0 503 Service Unavailable\r\n\r\n", inconclusive},
			{"auth challenge", "RTSP/1.0 401 Unauthorized\r\nCSeq: 2\r\nWWW-Authenticate: Digest realm=\"cam\"\r\n\r\n", noMatch},
			{"SDP media type only", typed + "Content-Length: 0\r\n\r\n", noMatch},
			{"incidental version", okHead + "Content-Type: text/plain\r\nContent-Length: 12\r\n\r\nRev=0 ready\n", noMatch},
			{"no media", typed + "Content-Length: 5\r\n\r\nv=0\r\n", noMatch},
			{"no version", typed + "\r\nm=video 0 RTP/AVP 96\r\n", noMatch},
			{"complete last line", typed + "Content-Length: " + strconv.Itoa(len(lastLine)) + "\r\n\r\n" + lastLine, match},
			{"truncated last line", typed + "Content-Length: " + strconv.Itoa(len(sdp)) + "\r\n\r\n" + lastLine, inconclusive},
			{"incomplete media", typed + "\r\nv=0\r\nm=video\r\n", noMatch},
			{"no length", typed + "\r\nv=0\r\ns=" + strings.Repeat("a", 2048) + "\r\nm=video 0 RTP/AVP 96\r\n", match},
			{"no type", okHead + "Content-Length: " + strconv.Itoa(len(sdp)) + "\r\n\r\n" + sdp, match},
		} {
			t.Run(tc.name, func(t *testing.T) {
				port, stop := startMockTCP(t, func(conn net.Conn) {
					br := bufio.NewReader(conn)
					for _, method := range []string{"OPTIONS", "DESCRIBE"} {
						line, err := br.ReadString('\n')
						if err != nil || !strings.HasPrefix(line, method+" ") {
							return
						}
						for line != "\r\n" {
							line, err = br.ReadString('\n')
							if err != nil {
								return
							}
						}
						if method == "OPTIONS" {
							_, _ = io.WriteString(conn, "RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY\r\n\r\n")
						} else {
							_, _ = io.WriteString(conn, tc.reply)
						}
					}
				})
				defer stop()
				chk := *base
				chk.Probe.Port = port
				assessment := NewRunner([]*Check{&chk}, 1).AssessHost(t.Context(), probe.HostProfile{
					Client: unifi.Client{IP: "127.0.0.1", MAC: "02:00:00:00:05:54"}, OpenPorts: []int{554},
				})
				if (len(assessment.Findings) == 1) != (tc.want == match) || (len(assessment.InconclusiveKeys) == 1) != (tc.want == inconclusive) {
					t.Fatalf("RTSP findings = %d, inconclusive keys = %v; want verdict %v", len(assessment.Findings), assessment.InconclusiveKeys, tc.want)
				}
			})
		}
	})

	t.Run("vnc confirmed serverinit", func(t *testing.T) {
		port, closeFn := startMockTCP(t, func(conn net.Conn) {
			_, _ = io.WriteString(conn, "RFB 003.008\n")
			ver := make([]byte, 12)
			if _, err := io.ReadFull(conn, ver); err != nil {
				return
			}
			// 2 security types: VNC Auth (2) and None (1).
			_, _ = conn.Write([]byte{0x02, 0x02, 0x01})
			sel := make([]byte, 1)
			if _, err := io.ReadFull(conn, sel); err != nil || sel[0] != 0x01 {
				return
			}
			// SecurityResult = 0 (OK).
			_, _ = conn.Write([]byte{0x00, 0x00, 0x00, 0x00})
			// Read ClientInit (shared=1).
			ci := make([]byte, 1)
			if _, err := io.ReadFull(conn, ci); err != nil || ci[0] != 0x01 {
				return
			}
			// Send ServerInit with 1024x768 and desktop name "QEMU (Ubuntu)".
			name := "QEMU (Ubuntu)"
			hdr := make([]byte, 24)
			binary.BigEndian.PutUint16(hdr[0:2], 1024)
			binary.BigEndian.PutUint16(hdr[2:4], 768)
			binary.BigEndian.PutUint32(hdr[20:24], uint32(len(name)))
			_, _ = conn.Write(append(hdr, []byte(name)...))
		})
		defer closeFn()

		ev, ok := probeVNC(context.Background(), "127.0.0.1", port, &Observation{})
		if !ok {
			t.Fatal("expected VNC ServerInit probe to match")
		}
		if !strings.Contains(ev, "QEMU (Ubuntu)") || !strings.Contains(ev, "1024x768") {
			t.Fatalf("unexpected VNC evidence: %q", ev)
		}
	})

	t.Run("vnc securityresult rejected", func(t *testing.T) {
		port, closeFn := startMockTCP(t, func(conn net.Conn) {
			_, _ = io.WriteString(conn, "RFB 003.008\n")
			ver := make([]byte, 12)
			_, _ = io.ReadFull(conn, ver)
			_, _ = conn.Write([]byte{0x01, 0x01})
			sel := make([]byte, 1)
			_, _ = io.ReadFull(conn, sel)
			// SecurityResult = 1 (Failed) -> must not report false positive.
			_, _ = conn.Write([]byte{0x00, 0x00, 0x00, 0x01})
		})
		defer closeFn()

		if _, ok := probeVNC(context.Background(), "127.0.0.1", port, &Observation{}); ok {
			t.Fatal("expected failed SecurityResult to reject VNC match")
		}
	})

	t.Run("avr read-only power query", func(t *testing.T) {
		port, closeFn := startMockTCP(t, func(conn net.Conn) {
			buf := make([]byte, 16)
			n, _ := conn.Read(buf)
			if strings.HasPrefix(string(buf[:n]), "PW?") {
				_, _ = io.WriteString(conn, "PWSTANDBY\r")
			}
		})
		defer closeFn()

		ev, ok := probeDenonMarantzAVR(context.Background(), "127.0.0.1", port, &Observation{})
		if !ok || !strings.Contains(ev, "PWSTANDBY") {
			t.Fatalf("expected AVR probe match with PWSTANDBY, got ok=%v ev=%q", ok, ev)
		}
	})

	t.Run("telnet iac negotiation and banner", func(t *testing.T) {
		port, closeFn := startMockTCP(t, func(conn net.Conn) {
			// Send IAC DO ECHO followed by a standard login prompt.
			_, _ = conn.Write([]byte{255, 253, 1})
			reply := make([]byte, 3)
			_, _ = io.ReadFull(conn, reply)
			_, _ = io.WriteString(conn, "RouterOS login: ")
		})
		defer closeFn()

		var obs Observation
		ev, ok := probeTelnet(context.Background(), "127.0.0.1", port, &obs)
		if !ok || obs.Fields["prompt"] != "login" || !strings.Contains(ev, "RouterOS login:") {
			t.Fatalf("expected telnet login banner evidence, got ok=%v ev=%q", ok, ev)
		}
	})

	for _, tc := range []struct{ name, banner, want string }{
		{"decoration", "###\r\n# Authorized use only #\r\n###", "banner"},
		{"prompt in notice", "example: root@camera:~#", "banner"},
		{"BusyBox", "BusyBox built-in shell (ash)\r\n/ # ", "shell"},
		{"user and directory", "root@camera:~#", "shell"},
		{"bracketed prompt", "[guest@host logs]$ ", "shell"},
		{"home directory", "~ $ ", "shell"},
	} {
		t.Run("Telnet/"+tc.name, func(t *testing.T) {
			port, stop := startMockTCP(t, func(c net.Conn) { io.WriteString(c, tc.banner) })
			defer stop()
			var obs Observation
			if _, matched := probeTelnet(t.Context(), "127.0.0.1", port, &obs); !matched || obs.Fields["prompt"] != tc.want {
				t.Errorf("prompt: got %v, want %s", obs.Fields, tc.want)
			}
		})
	}
	for _, version := range []string{"003", "007"} {
		for _, initialized := range []bool{false, true} {
			t.Run(fmt.Sprintf("VNC legacy/%s/init=%t", version, initialized), func(t *testing.T) {
				port, stop := startMockTCP(t, func(c net.Conn) {
					io.WriteString(c, "RFB 003."+version+"\n")
					io.ReadFull(c, make([]byte, 12))
					if version == "003" {
						c.Write([]byte{0, 0, 0, 1})
					} else {
						c.Write([]byte{1, 1})
						io.ReadFull(c, make([]byte, 1))
					}
					io.ReadFull(c, make([]byte, 1))
					if initialized {
						var header [24]byte
						header[1], header[3] = 32, 48
						c.Write(header[:])
					}
				})
				defer stop()
				chk := &Check{ID: "vnc", Probe: ProbeSpec{Type: "vnc", Timeout: time.Second}, Preconditions: Preconditions{PortsAny: []int{port}}}
				a := NewRunner([]*Check{chk}, 1).AssessHost(t.Context(), probe.HostProfile{Client: unifi.Client{IP: "127.0.0.1"}, OpenPorts: []int{port}})
				if initialized {
					if len(a.Findings) != 1 || a.Findings[0].Observation.Fields["session_accepted"] != "true" || !strings.Contains(a.Findings[0].Evidence, "32x48") {
						t.Fatalf("complete ServerInit: %+v", a.Findings)
					}
				} else if len(a.Findings) != 0 || !slices.Equal(a.InconclusiveKeys, []string{fmt.Sprintf("vnc|127.0.0.1|%d", port)}) {
					t.Fatalf("missing ServerInit: findings=%v unresolved=%v", a.Findings, a.InconclusiveKeys)
				}
			})
		}
	}

	t.Run("ethereum json-rpc exposed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":"Geth/v1.15.0-stable/linux-amd64/go1.24.0"}`)
		}))
		defer srv.Close()

		_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
		port, _ := strconv.Atoi(portStr)

		r := NewRunner(nil, 1)
		ev, ok := r.probeEthereumRPC(context.Background(), "127.0.0.1", port, &Observation{})
		if !ok || !strings.Contains(ev, "Geth/v1.15.0") {
			t.Fatalf("expected eth-rpc probe match with Geth version, got ok=%v ev=%q", ok, ev)
		}
	})

	t.Run("adb unauthenticated cnxn accepted", func(t *testing.T) {
		port, closeFn := startMockTCP(t, func(conn net.Conn) {
			hdr := make([]byte, 24)
			if _, err := io.ReadFull(conn, hdr); err != nil {
				return
			}
			// Consume client payload.
			pLen := binary.LittleEndian.Uint32(hdr[12:16])
			if pLen > 0 && pLen < 1024 {
				_, _ = io.ReadFull(conn, make([]byte, pLen))
			}
			banner := []byte("device::ro.product.model=SHIELD Android TV\x00")
			var sum uint32
			for _, b := range banner {
				sum += uint32(b)
			}
			const cmdCNXN uint32 = 0x4E584E43
			resp := make([]byte, 24+len(banner))
			binary.LittleEndian.PutUint32(resp[0:4], cmdCNXN)
			binary.LittleEndian.PutUint32(resp[4:8], 0x01000000)
			binary.LittleEndian.PutUint32(resp[8:12], 0x00004000)
			binary.LittleEndian.PutUint32(resp[12:16], uint32(len(banner)))
			binary.LittleEndian.PutUint32(resp[16:20], sum)
			binary.LittleEndian.PutUint32(resp[20:24], cmdCNXN^0xffffffff)
			copy(resp[24:], banner)
			_, _ = conn.Write(resp)
		})
		defer closeFn()

		ev, ok := probeADB(context.Background(), "127.0.0.1", port, &Observation{})
		if !ok || !strings.Contains(ev, "SHIELD Android TV") {
			t.Fatalf("expected ADB CNXN match with device model, got ok=%v ev=%q", ok, ev)
		}
	})

	t.Run("adb auth challenge rejected cleanly", func(t *testing.T) {
		port, closeFn := startMockTCP(t, func(conn net.Conn) {
			hdr := make([]byte, 24)
			if _, err := io.ReadFull(conn, hdr); err != nil {
				return
			}
			pLen := binary.LittleEndian.Uint32(hdr[12:16])
			if pLen > 0 && pLen < 1024 {
				_, _ = io.ReadFull(conn, make([]byte, pLen))
			}
			const cmdAUTH uint32 = 0x48545541 // "AUTH"
			resp := make([]byte, 24)
			binary.LittleEndian.PutUint32(resp[0:4], cmdAUTH)
			binary.LittleEndian.PutUint32(resp[4:8], 1) // AUTH_TOKEN
			binary.LittleEndian.PutUint32(resp[20:24], cmdAUTH^0xffffffff)
			_, _ = conn.Write(resp)
		})
		defer closeFn()

		if ev, ok := probeADB(context.Background(), "127.0.0.1", port, &Observation{}); ok {
			t.Fatalf("expected ADB AUTH challenge to NOT match unauth check, got ev=%q", ev)
		}
	})

	t.Run("rdp without nla accepted vs nla enforced", func(t *testing.T) {
		// Mock RDP server with NLA disabled (TYPE_RDP_NEG_RSP = 0x02, PROTOCOL_RDP = 0x00).
		portOpen, closeOpen := startMockTCP(t, func(conn net.Conn) {
			req := make([]byte, 19)
			if _, err := io.ReadFull(conn, req); err != nil {
				return
			}
			resp := []byte{
				0x03, 0x00, 0x00, 0x13,
				0x0e, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x02, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
			}
			_, _ = conn.Write(resp)
		})
		defer closeOpen()

		if _, ok := probeRDPNoNLA(context.Background(), "127.0.0.1", portOpen, &Observation{}); !ok {
			t.Fatal("expected RDP server with NLA disabled to match")
		}

		// Mock RDP server enforcing NLA (TYPE_RDP_NEG_FAILURE = 0x03, HYBRID_REQUIRED_BY_SERVER = 0x05).
		portNLA, closeNLA := startMockTCP(t, func(conn net.Conn) {
			req := make([]byte, 19)
			if _, err := io.ReadFull(conn, req); err != nil {
				return
			}
			resp := []byte{
				0x03, 0x00, 0x00, 0x13,
				0x0e, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x03, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x00,
			}
			_, _ = conn.Write(resp)
		})
		defer closeNLA()

		if ev, ok := probeRDPNoNLA(context.Background(), "127.0.0.1", portNLA, &Observation{}); ok {
			t.Fatalf("expected NLA-enforced RDP server NOT to match, got ev=%q", ev)
		}
	})

	t.Run("ftp anonymous login vs auth required", func(t *testing.T) {
		for _, greeting := range []string{strings.Repeat("220-not finished\r\n", 17), "220-" + strings.Repeat("x", 4096)} {
			port, stop := startMockTCP(t, func(conn net.Conn) { io.WriteString(conn, greeting) })
			chk := &Check{ID: "ftp", Preconditions: Preconditions{PortsAny: []int{port}}, Probe: ProbeSpec{Type: "ftp-anon", Timeout: time.Second}}
			hp := probe.HostProfile{Client: unifi.Client{IP: "127.0.0.1"}, OpenPorts: []int{port}, ScannedAt: time.Now()}
			got := NewRunner([]*Check{chk}, 1).AssessHost(t.Context(), hp)
			stop()
			if len(got.Findings) != 0 || !slices.Equal(got.InconclusiveKeys, []string{fmt.Sprintf("ftp|127.0.0.1|%d", port)}) {
				t.Errorf("unfinished FTP greeting: findings %v, unresolved %v", got.Findings, got.InconclusiveKeys)
			}
		}
		portAnon, closeAnon := startMockTCP(t, func(conn net.Conn) {
			br := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "220-Welcome\r\n"+strings.Repeat("  Site policy and anonymous download information.\r\n", 100)+"220 WiFi FTP Server Ready\r\n")
			_, _ = br.ReadString('\n')
			_, _ = io.WriteString(conn, "331 Anonymous login ok\r\n")
			_, _ = br.ReadString('\n')
			_, _ = io.WriteString(conn, "230 Login successful\r\n")
		})
		defer closeAnon()

		chk := &Check{ID: "ftp", Preconditions: Preconditions{PortsAny: []int{portAnon}}, Probe: ProbeSpec{Type: "ftp-anon", Timeout: time.Second}}
		hp := probe.HostProfile{Client: unifi.Client{IP: "127.0.0.1"}, OpenPorts: []int{portAnon}, ScannedAt: time.Now()}
		if got := NewRunner([]*Check{chk}, 1).AssessHost(t.Context(), hp); len(got.Findings) != 1 || got.Findings[0].CheckID != "ftp" {
			t.Fatalf("long FTP greeting: findings %v, unresolved %v", got.Findings, got.InconclusiveKeys)
		}

		portAuth, closeAuth := startMockTCP(t, func(conn net.Conn) {
			br := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "220 Secure FTP\r\n")
			_, _ = br.ReadString('\n')
			_, _ = io.WriteString(conn, "530 Anonymous access denied\r\n")
		})
		defer closeAuth()

		if ev, ok := probeFTPAnonymous(context.Background(), "127.0.0.1", portAuth, &Observation{}); ok {
			t.Fatalf("expected auth-only FTP NOT to match, got ev=%q", ev)
		}
	})

	t.Run("redis pong vs noauth", func(t *testing.T) {
		portOpen, closeOpen := startMockTCP(t, func(conn net.Conn) {
			buf := make([]byte, 16)
			_, _ = conn.Read(buf)
			_, _ = io.WriteString(conn, "+PONG\r\n")
		})
		defer closeOpen()

		if _, ok := probeRedisUnauth(context.Background(), "127.0.0.1", portOpen, &Observation{}); !ok {
			t.Fatal("expected unauth Redis +PONG to match")
		}

		portAuth, closeAuth := startMockTCP(t, func(conn net.Conn) {
			buf := make([]byte, 16)
			_, _ = conn.Read(buf)
			_, _ = io.WriteString(conn, "-NOAUTH Authentication required.\r\n")
		})
		defer closeAuth()

		if ev, ok := probeRedisUnauth(context.Background(), "127.0.0.1", portAuth, &Observation{}); ok {
			t.Fatalf("expected auth-protected Redis NOT to match, got ev=%q", ev)
		}
	})

	t.Run("es file explorer cve-2019-6447", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"name":"Old Android","version":"9","model":"SM-G950F","sdk":"28"}`)
		}))
		defer srv.Close()
		_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
		port, _ := strconv.Atoi(portStr)

		r := NewRunner(nil, 1)
		ev, ok := r.probeESFileExplorer(context.Background(), "127.0.0.1", port, &Observation{})
		if !ok || !strings.Contains(ev, "SM-G950F") {
			t.Fatalf("expected ES File Explorer match with SM-G950F, got ok=%v ev=%q", ok, ev)
		}
	})
}

// TestIoTBuiltinHTTPChecksAuthVsUnauth verifies built-in HTTP appliance checks
// (Shelly Gen2, Transmission, Brother CVE-2024-51977, iOS SSH ports_all, and
// Python SimpleHTTP) match unauthenticated endpoints and reject auth challenges.
func TestIoTBuiltinHTTPChecksAuthVsUnauth(t *testing.T) {
	allChecks, err := LoadFromFS(builtinchecks.BuiltinFS)
	if err != nil {
		t.Fatalf("LoadFromFS: %v", err)
	}
	byID := make(map[string]*Check, len(allChecks))
	for _, c := range allChecks {
		byID[c.ID] = c
	}

	// Verify Shelly Gen2 (UB-2026-0032): matches 200 JSON, rejects 401 Digest.
	t.Run("shelly_gen2_unauth_vs_digest", func(t *testing.T) {
		chk := byID["UB-2026-0032"]
		authEnabled := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/rpc/Shelly.GetConfig" {
				http.NotFound(w, r)
				return
			}
			if authEnabled {
				w.Header().Set("WWW-Authenticate", `Digest realm="shellyplus1"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"sys":{"device":{"fw_id":"1.4.4"}},"wifi":{"sta":{"ssid":"lab"}}}`)
		}))
		defer srv.Close()
		_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
		port, _ := strconv.Atoi(portStr)
		r := NewRunner(nil, 1)

		if _, ok := r.executeProbe(context.Background(), chk, "127.0.0.1", port); !ok {
			t.Fatal("expected unauth Shelly Gen2 to match UB-2026-0032")
		}
		authEnabled = true
		if _, ok := r.executeProbe(context.Background(), chk, "127.0.0.1", port); ok {
			t.Fatal("expected Digest-protected Shelly Gen2 NOT to match UB-2026-0032")
		}
	})

	// Verify Transmission RPC (UB-2026-0069): matches 409+Session-Id, rejects 401.
	t.Run("transmission_409_vs_401", func(t *testing.T) {
		chk := byID["UB-2026-0069"]
		authEnabled := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/transmission/rpc" {
				http.NotFound(w, r)
				return
			}
			if authEnabled {
				w.Header().Set("WWW-Authenticate", `Basic realm="Transmission"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("X-Transmission-Session-Id", "abc123session")
			w.WriteHeader(http.StatusConflict)
		}))
		defer srv.Close()
		_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
		port, _ := strconv.Atoi(portStr)
		r := NewRunner(nil, 1)

		if _, ok := r.executeProbe(context.Background(), chk, "127.0.0.1", port); !ok {
			t.Fatal("expected unauth Transmission 409 to match UB-2026-0069")
		}
		authEnabled = true
		if _, ok := r.executeProbe(context.Background(), chk, "127.0.0.1", port); ok {
			t.Fatal("expected auth-protected Transmission 401 NOT to match UB-2026-0069")
		}
	})

	// The same service response must be unreachable until this port identifies the product.
	for _, tc := range []struct {
		name, id                 string
		port                     int
		banner                   probe.HTTPBanner
		identityPath, identity   string
		servicePath, serviceBody string
	}{
		{"rompager", "UB-2026-0004", 80, probe.HTTPBanner{StatusCode: 200, Server: "RomPager"}, "", "", "/rom-0", "spt.dat"},
		{"brother_cve_2024_51977", "UB-2026-0053", 80, probe.HTTPBanner{}, "/general/status.html", "MFC-L2750DW", "/etc/mnt_info.csv", "Node Name,Model Name,Serial No."},
		{"zoneminder", "UB-2026-0016", 80, probe.HTTPBanner{}, "/zm/", "ZoneMinder", "/zm/api/host/getVersion.json", `{"version":"fixture","apiversion":"fixture"}`},
		{"tasmota", "UB-2026-0033", 80, probe.HTTPBanner{}, "/", "<title>Kitchen Plug Main Menu</title><a href='https://github.com/arendst/Tasmota'>Tasmota 15.1.0 by Theo Arends</a>", "/cm", `{"StatusFWR":{},"StatusNET":{}}`},
		{"kodi", "UB-2026-0068", 8080, probe.HTTPBanner{}, "/", "<title>Chorus</title>", "/jsonrpc", `{"jsonrpc":"2.0","name":"Kodi"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, identified := range []bool{false, true} {
				banner := probe.HTTPBanner{StatusCode: 200, Title: "Smart plug", Server: "GoAhead-Webs"}
				wantFindings := 0
				if identified {
					banner = tc.banner
					wantFindings = 1
				}
				hp := probe.HostProfile{
					Client: unifi.Client{IP: "127.0.0.1"}, OpenPorts: []int{tc.port},
					HTTP: map[int]probe.HTTPBanner{tc.port: banner},
				}
				if identified && tc.identityPath != "" {
					hp.HTTP = nil
				}
				var requested atomic.Bool
				handler := func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case tc.servicePath:
						requested.Store(true)
						_, _ = io.WriteString(w, tc.serviceBody)
					case tc.identityPath:
						if identified {
							_, _ = io.WriteString(w, tc.identity)
							return
						}
						fallthrough
					default:
						_, _ = fmt.Fprintf(w, "Unknown page %s", r.URL.Path)
					}
				}
				got := runProfileHTTP(t, hp, handler, byID[tc.id])
				if requested.Load() != identified || len(got) != wantFindings {
					t.Fatalf("identified=%t: requested %s=%t, findings=%v", identified, tc.servicePath, requested.Load(), got)
				}
				if tc.id == "UB-2026-0053" && identified && got[0].CVE != "" {
					t.Errorf("maintenance headings attributed to %s", got[0].CVE)
				}
			}
		})
	}

	t.Run("public camera login page", func(t *testing.T) {
		c := byID["UB-2026-0013"]
		if !c.IsInventoryOnly() || len(c.Grants) != 0 {
			t.Fatalf("camera identification asserts %s with %d grants", c.Claim, len(c.Grants))
		}
		for _, step := range c.Probe.httpSteps() {
			for _, path := range step.httpPaths() {
				if path != "/" && path != "/doc/page/login.asp" {
					t.Fatal("camera identification includes a non-public request")
				}
			}
		}
		hp := probe.HostProfile{Client: unifi.Client{IP: "127.0.0.1"}, OpenPorts: []int{80}}
		got := runProfileHTTP(t, hp, func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `<script>location.href='/doc/page/login.asp'</script>`)
		}, c)
		if len(got) != 1 || !got[0].IsInventoryOnly() {
			t.Fatalf("expected a camera inventory observation, got %v", got)
		}
		got = runProfileHTTP(t, hp, func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "Inventory includes a Hikvision camera")
		}, c)
		if len(got) != 0 {
			t.Errorf("vendor mention identified as camera: %v", got)
		}
	})

	// Verify ports_all precondition (UB-2026-0073 Jailbroken iOS SSH):
	// requires BOTH 62078 and 22, so neither stock iOS (62078 only) nor Mac/Linux (22 only) triggers.
	t.Run("ports_all_jailbroken_ios", func(t *testing.T) {
		chk := byID["UB-2026-0073"]
		stockIOS := probe.HostProfile{OpenPorts: []int{62078}}
		normalMac := probe.HostProfile{OpenPorts: []int{22}}
		jailbrokenIOS := probe.HostProfile{OpenPorts: []int{22, 62078}}

		if _, gate := matchPreconditions(chk, stockIOS, checkVerdicts{}); gate == match {
			t.Fatal("stock iOS (62078 only) must NOT match jailbreak SSH check")
		}
		if _, gate := matchPreconditions(chk, normalMac, checkVerdicts{}); gate == match {
			t.Fatal("normal Mac/Linux (22 only) must NOT match jailbreak SSH check")
		}
		ports, gate := matchPreconditions(chk, jailbrokenIOS, checkVerdicts{})
		if gate != match || len(ports) != 1 || ports[0] != 22 {
			t.Fatalf("jailbroken iOS (22+62078) expected probe port [22], got gate=%v ports=%v", gate, ports)
		}
	})

	// Verify header_contains matcher (UB-0038 Python SimpleHTTP).
	t.Run("python_simplehttp_header_contains", func(t *testing.T) {
		chk := byID["UB-0038"]
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "SimpleHTTP/0.6 Python/3.12.2")
			_, _ = io.WriteString(w, "<html><title>Directory listing for /</title><body><h1>Directory listing for /</h1></body></html>")
		}))
		defer srv.Close()
		_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
		port, _ := strconv.Atoi(portStr)
		r := NewRunner(nil, 1)

		if _, ok := r.executeProbe(context.Background(), chk, "127.0.0.1", port); !ok {
			t.Fatal("expected Python SimpleHTTP to match UB-0038")
		}
	})
}

// TestFindingsFromProfilesDeduplicationAndNormalization verifies that Nerva
// finding IDs normalize cleanly and skip properties already covered by YAML checks.
func TestFindingsFromProfilesDeduplicationAndNormalization(t *testing.T) {
	profiles := []probe.HostProfile{
		{
			Client: unifi.Client{IP: "10.0.255.0", MAC: "aa:01", Name: "Home Assistant", NetworkName: "Default"},
			Services: []probe.Service{
				{
					Port:            3000,
					Protocol:        "http",
					AnonymousAccess: true,
					Findings: []probe.ServiceFinding{
						{ID: "grafana:10.0.0-anon-access", Severity: "medium", Evidence: "unauth query succeeded"},
					},
				},
				{
					Port:     5900,
					Protocol: "vnc",
					Findings: []probe.ServiceFinding{
						{ID: "vnc-none", Severity: "high", Evidence: "duplicate on port 5900"},
					},
				},
				{Port: 3389, Protocol: "rdp", Findings: []probe.ServiceFinding{{ID: "rdp-nla-disabled", Severity: "medium"}}},
			},
		},
	}

	// Simulate UB-0002 already covering port 5900 on 10.0.255.0.
	existing := []Finding{
		{CheckID: "UB-0002", Client: profiles[0].Client, Port: 5900},
		{CheckID: "UB-0003", Client: profiles[0].Client, Port: 3389},
	}

	got := FindingsFromProfiles(profiles, existing)
	if len(got) != 1 {
		t.Fatalf("expected 1 non-duplicate Nerva finding, got %d: %+v", len(got), got)
	}
	if got[0].CheckID != "NERVA-GRAFANA-ANON-ACCESS" {
		t.Fatalf("expected version-stripped check ID NERVA-GRAFANA-ANON-ACCESS, got %q", got[0].CheckID)
	}
	if got[0].BaseSeverity != SeverityMedium {
		t.Fatalf("expected medium severity, got %v", got[0].BaseSeverity)
	}
	cl := unifi.Client{IP: "192.0.2.60", MAC: "02:00:00:00:00:60"}
	hp := probe.HostProfile{Client: cl, ProbeIP: cl.IP, ScannedAt: time.Now(), Services: []probe.Service{{
		Port: 1883, Protocol: "mqtt", Findings: []probe.ServiceFinding{{ID: "mqtt-no-auth", Severity: "high"}},
	}}}
	prior := Finding{CheckID: "UB-0026", Client: cl, Port: 1883, ConfirmedAt: hp.ScannedAt.Add(-time.Hour)}
	for _, inconclusive := range []bool{false, true} {
		prior.RecheckInconclusive = inconclusive
		newer := FindingsFromProfiles([]probe.HostProfile{hp}, []Finding{prior})
		if inconclusive && len(newer) != 0 || !inconclusive && (len(newer) != 1 || newer[0].CheckID != "NERVA-MQTT-NO-AUTH") {
			t.Errorf("inconclusive=%t: MQTT profile findings %v", inconclusive, newer)
		}
	}
}

// startMockTCP starts a localhost TCP server that handles connections with fn
// and returns its listening port plus a cleanup function.
func startMockTCP(t *testing.T, fn func(net.Conn)) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				fn(c)
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

type stepTransport func(*http.Request) (*http.Response, error)

func (f stepTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestHTTPStepValidation verifies read-only and schema guardrails for probe.steps.
func TestHTTPStepValidation(t *testing.T) {
	const header = "id: UB-TEST-HTTP\ntitle: HTTP step test\ngrants: [{effect: read, basis: implied}]\nsafety: read-only\npreconditions: {ports_any: [80]}\nprobe: "
	const valid = "{path: /info, match: {status: [200]}}"
	inSteps := func(step string) string { return "{type: http, steps: [" + valid + ", " + step + "]}" }

	for _, tc := range []struct{ name, spec, wantErr string }{
		{"forbidden method", inSteps("{method: POST, path: /, match: {status: [200]}}"), "method"},
		{"absolute path", inSteps("{path: 'https://example.org/', match: {status: [200]}}"), "relative path"},
		{"scheme-relative path", inSteps("{paths: [/ok, //example.org], match: {status: [200]}}"), "relative path"},
		{"forbidden header", inSteps("{path: /, request_headers: {Cookie: session}, match: {status: [200]}}"), "allowlist"},
		{"negative matcher only", inSteps("{path: /, match: {headers_absent: [Server]}}"), "positive"},
		{"bare root JSON exists only", inSteps("{path: /, match: {json_match: [{path: '$', exists: true}]}}"), "positive"},
		{"empty steps", "{type: http, steps: []}", "between"},
		{"too many steps", "{type: http, steps: [" + strings.Repeat(valid+", ", maxProbeSteps) + valid + "]}", "between"},
		{"mixed top-level path", "{type: http, path: /, steps: [" + valid + "]}", "combined"},
		{"mixed top-level match", "{type: http, match: {status: [200]}, steps: [" + valid + "]}", "combined"},
		{"non-HTTP probe", "{type: tcp, steps: [" + valid + "]}", "requires probe.type http"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(header+tc.spec), "test.yaml"); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
	// Preserve compatibility for single-request paths with interior "//".
	if _, err := Parse([]byte(header+"{type: http, path: /api//status, match: {status: [200]}}"), "test.yaml"); err != nil {
		t.Fatalf("interior // path should remain valid: %v", err)
	}
}

// TestHTTPStepExecutionAndLegacyFraming checks multi-step matching, body read errors,
// and legacy single-request resilience against truncated embedded HTTP responses.
func TestHTTPStepExecutionAndLegacyFraming(t *testing.T) {
	const header = "id: UB-TEST-HTTP\ntitle: HTTP test\ngrants: [{effect: read, basis: implied}]\nsafety: read-only\npreconditions: {ports_any: [80]}\nprobe: "
	multi, err := Parse([]byte(header+`{type: http, timeout: 100ms, steps: [
		{paths: [/first, /alt], match: {status: [200], body_regex: '^ready', evidence_summary: ready}},
		{method: HEAD, path: /second, match: {status: [200]}}
	]}`), "test.yaml")
	if err != nil {
		t.Fatal(err)
	}

	// Happy path via fallback /alt + shared deadline.
	r := NewRunner(nil, 1)
	var seen []string
	var deadline time.Time
	r.httpClient.Transport = stepTransport(func(req *http.Request) (*http.Response, error) {
		seen = append(seen, req.URL.Path)
		dl, ok := req.Context().Deadline()
		if !ok || (!deadline.IsZero() && !deadline.Equal(dl)) {
			t.Fatalf("missing or mismatched deadline on %s", req.URL.Path)
		}
		deadline = dl
		if req.URL.Path == "/first" {
			return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ready"))}, nil
	})
	if ev, ok := r.executeProbe(t.Context(), multi, "127.0.0.1", 80); !ok || !slices.Equal(seen, []string{"/first", "/alt", "/second"}) || !strings.Contains(ev, "ready") {
		t.Fatalf("multi-step match failed: ok=%t seen=%v ev=%q", ok, seen, ev)
	}

	// Multi-step sequences reject responses whose body read fails mid-stream.
	r.httpClient.Transport = stepTransport(func(req *http.Request) (*http.Response, error) {
		pr, pw := io.Pipe()
		go func() {
			_, _ = io.WriteString(pw, "ready")
			_ = pw.CloseWithError(io.ErrUnexpectedEOF)
		}()
		return &http.Response{StatusCode: 200, Body: io.NopCloser(pr)}, nil
	})
	if _, ok := r.executeProbe(t.Context(), multi, "127.0.0.1", 80); ok {
		t.Fatal("multi-step check must reject truncated body read error")
	}

	// Legacy single-request HTTP check must still match sloppy embedded/BMC responses.
	legacy, err := Parse([]byte(header+`{type: http, path: /, match: {status: [200], body_contains_all: ["MegaRAC"]}}`), "test.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r.httpClient.Transport = stepTransport(func(req *http.Request) (*http.Response, error) {
		pr, pw := io.Pipe()
		go func() {
			_, _ = io.WriteString(pw, "<title>MegaRAC SPx</title>")
			_ = pw.CloseWithError(io.ErrUnexpectedEOF)
		}()
		return &http.Response{StatusCode: 200, Body: io.NopCloser(pr)}, nil
	})
	if _, ok := r.executeProbe(t.Context(), legacy, "127.0.0.1", 80); !ok {
		t.Fatal("legacy single-request HTTP check must still match partial body before EOF error")
	}
}

// TestIncompleteProtocolRead distinguishes short reads, timeouts and temporary HTTP
// refusals from a complete rejection.
func TestIncompleteProtocolRead(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcpPort, closeTCP := startMockTCP(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	defer closeTCP()
	closedPort, closeClosed := startMockTCP(t, func(net.Conn) {})
	defer closeClosed()
	mqtt := func(reply []byte) int {
		p, stop := startMockTCP(t, func(c net.Conn) {
			_, _ = c.Read(make([]byte, 128))
			_, _ = c.Write(reply)
		})
		t.Cleanup(stop)
		return p
	}
	ipp := func(status int) int {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		t.Cleanup(srv.Close)
		return srv.Listener.Addr().(*net.TCPAddr).Port
	}
	for _, tc := range []struct {
		kind string
		port int
		want probeVerdict
	}{
		{"ipmi", udp.LocalAddr().(*net.UDPAddr).Port, noMatch}, {"telnet", tcpPort, match},
		{"mqtt", mqtt([]byte{0x20, 2}), inconclusive}, {"mqtt", mqtt([]byte{0x20, 2, 0, 5}), noMatch},
		{"ipp", ipp(http.StatusTooManyRequests), inconclusive}, {"ipp", ipp(http.StatusServiceUnavailable), inconclusive},
		{"ipp", ipp(http.StatusUnauthorized), noMatch}, {"ipp", closedPort, inconclusive},
	} {
		hp := probe.HostProfile{Client: unifi.Client{IP: "127.0.0.1"}, OpenPorts: []int{tc.port}, ScannedAt: time.Now()}
		chk := &Check{ID: tc.kind, Probe: ProbeSpec{Type: tc.kind, Timeout: 10 * time.Second}, Preconditions: Preconditions{PortsAny: hp.OpenPorts}}
		if tc.kind == "ipmi" {
			chk.Probe.Timeout = 100 * time.Millisecond
		}
		old := Finding{Client: hp.Client, CheckID: chk.ID, Port: tc.port, Evidence: "prior response"}
		result := NewRunner([]*Check{chk}, 1).AssessHost(t.Context(), hp)
		got := result.WithPrevious([]Finding{old}, nil, hp)
		if tc.want == noMatch && len(got) != 0 || tc.want != noMatch && (len(got) != 1 || got[0].RecheckInconclusive != (tc.want == inconclusive)) {
			t.Errorf("%s recheck: %d findings, %d inconclusive keys; want verdict %v", tc.kind, len(got), len(result.InconclusiveKeys), tc.want)
		}
	}
}

// TestMissingHTTPFingerprint distinguishes unavailable HTTP preconditions from
// contradicted ones without sending a request to a port that lacks a fingerprint.
func TestMissingHTTPFingerprint(t *testing.T) {
	chk := loadBuiltinMap(t)["UB-0040"]
	r := NewRunner([]*Check{chk}, 1)
	r.httpClient.Transport = stepTransport(func(req *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected request to %s", req.URL)
		return nil, nil
	})
	for _, tc := range []struct {
		name   string
		banner map[int]probe.HTTPBanner
		carry  bool
	}{
		{"missing banner", nil, true},
		{"missing status", map[int]probe.HTTPBanner{80: {Title: "ESPHome"}}, true},
		{"clean response without title", map[int]probe.HTTPBanner{80: {StatusCode: 200}}, false},
		{"incomplete body without title", map[int]probe.HTTPBanner{80: {StatusCode: 200, BodyIncomplete: true}}, true},
		{"incomplete body with other title", map[int]probe.HTTPBanner{80: {StatusCode: 200, Title: "Other service", BodyIncomplete: true}}, false},
		{"other title", map[int]probe.HTTPBanner{80: {StatusCode: 200, Title: "Other service"}}, false},
		{"gateway unavailable", map[int]probe.HTTPBanner{80: {StatusCode: 503, Title: "Service Unavailable"}}, true},
		{"contradicting status", map[int]probe.HTTPBanner{80: {StatusCode: 401}}, false},
		{"contradicting status with incomplete body", map[int]probe.HTTPBanner{80: {StatusCode: 401, BodyIncomplete: true}}, false},
	} {
		hp := probe.HostProfile{Client: unifi.Client{IP: "127.0.0.1"}, OpenPorts: []int{80, 8080}, HTTP: tc.banner, ScannedAt: time.Now(), SweepComplete: true}
		if hp.HTTP == nil {
			hp.HTTP = make(map[int]probe.HTTPBanner)
		}
		hp.HTTP[8080] = probe.HTTPBanner{StatusCode: 401}
		old := []Finding{{CheckID: chk.ID, Port: 80}, {CheckID: chk.ID, Port: 8080}, {CheckID: chk.ID, Port: 443}}
		a := r.AssessHost(t.Context(), hp)
		var wantKeys []string
		if tc.carry {
			wantKeys = []string{"UB-0040|127.0.0.1|80"}
		}
		if !slices.Equal(a.InconclusiveKeys, wantKeys) {
			t.Errorf("%s: inconclusive keys = %v, want %v", tc.name, a.InconclusiveKeys, wantKeys)
		}
		got := a.WithPrevious(old, nil, hp)
		if tc.carry && (len(got) != 1 || got[0].Port != 80 || !got[0].RecheckInconclusive) || !tc.carry && len(got) != 0 {
			t.Errorf("%s: findings = %+v, want carry on port 80: %t", tc.name, got, tc.carry)
		}
	}
}

// TestHTTPBannerEmptyFields checks Server mismatches and regexes that accept empty fields.
func TestHTTPBannerEmptyFields(t *testing.T) {
	banner := probe.HTTPBanner{StatusCode: 200, BodyIncomplete: true}
	for _, tc := range []struct {
		title, server string
		want          probeVerdict
	}{
		{"Panel", "PanelOS", noMatch},
		{"^$", "^$", match},
	} {
		var chk Check
		chk.compiled.httpTitle = regexp.MustCompile(tc.title)
		chk.compiled.httpServer = regexp.MustCompile(tc.server)
		if got := matchHTTPBanner(&chk, banner); got != tc.want {
			t.Errorf("title pattern %q, Server pattern %q: verdict = %v, want %v", tc.title, tc.server, got, tc.want)
		}
	}
}

// TestHTTPPreconditionHistory checks which findings survive a clean response or an
// unverified listener shared by several checks.
func TestHTTPPreconditionHistory(t *testing.T) {
	checks := loadBuiltinMap(t)
	r := NewRunner([]*Check{checks["UB-2026-0004"], checks["UB-0040"], checks["UB-2026-0035"]}, 1)
	hp := probe.HostProfile{
		Client: unifi.Client{IP: "127.0.0.1"}, OpenPorts: []int{80, 8080}, SweepComplete: true,
		HTTP: map[int]probe.HTTPBanner{80: {StatusCode: 200}, 8080: {StatusCode: 200}},
	}
	old := Finding{Client: hp.Client, CheckID: "UB-2026-0004", Port: 80}
	r.SetPreviousFindings(map[string]Severity{old.Key(): SeverityCritical})
	var requests int
	r.httpClient.Transport = stepTransport(func(req *http.Request) (*http.Response, error) {
		requests++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("<html></html>"))}, nil
	})
	a := r.AssessHost(t.Context(), hp)
	if len(a.InconclusiveKeys) != 0 || len(a.WithPrevious([]Finding{old}, nil, hp)) != 0 || requests != 1 {
		t.Fatalf("clean response: unresolved %v, findings %v, requests %d", a.InconclusiveKeys, a.Findings, requests)
	}

	hp.OpenPorts = []int{8080}
	hp.UnverifiedTCPPorts = map[int]bool{80: true}
	delete(hp.HTTP, 80)
	a = r.AssessHost(t.Context(), hp)
	if !slices.Equal(a.InconclusiveKeys, []string{old.Key()}) || a.Attempted {
		t.Fatalf("unverified port with history: unresolved %v, attempted %t", a.InconclusiveKeys, a.Attempted)
	}
	if got := a.WithPrevious([]Finding{old}, nil, hp); len(got) != 1 || got[0].Key() != old.Key() || !got[0].RecheckInconclusive {
		t.Fatalf("unverified port: retained findings %v, want %s", got, old.Key())
	}
	r.SetPreviousFindings(nil)
	a = r.AssessHost(t.Context(), hp)
	if len(a.InconclusiveKeys) != 0 || a.Attempted || requests != 1 {
		t.Fatalf("unverified port without history: unresolved %v, attempted %t, requests %d", a.InconclusiveKeys, a.Attempted, requests)
	}
}

// TestUnverifiedPortsAll checks that a partially verified port set produces no
// inconclusive keys on a host without previous findings.
func TestUnverifiedPortsAll(t *testing.T) {
	chk := loadBuiltinMap(t)["UB-0040"]
	chk.Preconditions.PortsAll = []int{80, 8080}
	chk.Preconditions.PortsAny = nil
	hp := probe.HostProfile{
		Client: unifi.Client{IP: "127.0.0.1"}, OpenPorts: []int{80}, SweepComplete: true,
		UnverifiedTCPPorts: map[int]bool{8080: true},
	}
	a := NewRunner([]*Check{chk}, 1).AssessHost(t.Context(), hp)
	if len(a.InconclusiveKeys) != 0 || a.Attempted {
		t.Fatalf("unverified required port without history: unresolved %v, attempted %t", a.InconclusiveKeys, a.Attempted)
	}
}

// TestPinnedHTTPPrecondition checks that each alternative HTTP selector gates the
// same finding on the configured probe port.
func TestPinnedHTTPPrecondition(t *testing.T) {
	chk := loadBuiltinMap(t)["UB-2026-0004"]
	chk.Probe.Port = 8443
	r := NewRunner([]*Check{chk}, 1)
	r.httpClient.Transport = stepTransport(func(req *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected request to %s", req.URL)
		return nil, nil
	})
	hp := probe.HostProfile{
		Client: unifi.Client{IP: "127.0.0.1"}, OpenPorts: []int{80, 8080, 8443}, SweepComplete: true,
		HTTP: map[int]probe.HTTPBanner{8080: {StatusCode: 200}},
	}
	old := Finding{Client: hp.Client, CheckID: chk.ID, Port: 8443}
	for _, status := range []int{0, 503, 200} {
		if status == 503 {
			hp.HTTP[80] = probe.HTTPBanner{StatusCode: status, Server: "RomPager"}
		} else if status == 200 {
			hp.HTTP[80] = probe.HTTPBanner{StatusCode: status}
		}
		a := r.AssessHost(t.Context(), hp)
		got := a.WithPrevious([]Finding{old}, nil, hp)
		if status == 200 {
			if len(a.InconclusiveKeys) != 0 || len(got) != 0 {
				t.Errorf("definitive responses: unresolved %v, retained %v", a.InconclusiveKeys, got)
			}
		} else if !slices.Equal(a.InconclusiveKeys, []string{old.Key()}) || len(got) != 1 || got[0].Key() != old.Key() || !got[0].RecheckInconclusive {
			t.Errorf("selector status %d: unresolved %v, retained %v, want %s", status, a.InconclusiveKeys, got, old.Key())
		}
		if a.Attempted {
			t.Errorf("selector status %d authorized the pinned probe", status)
		}
	}
	hp.OpenPorts = []int{8080, 8443}
	hp.UnverifiedTCPPorts = map[int]bool{80: true}
	delete(hp.HTTP, 80)
	r.SetPreviousFindings(map[string]Severity{old.Key(): SeverityCritical})
	if a := r.AssessHost(t.Context(), hp); !slices.Equal(a.InconclusiveKeys, []string{old.Key()}) || a.Attempted {
		t.Errorf("unverified alternative: unresolved %v, attempted %t", a.InconclusiveKeys, a.Attempted)
	}
	hp.OpenPorts = []int{80, 8080}
	hp.UnverifiedTCPPorts = nil
	hp.HTTP[80] = probe.HTTPBanner{StatusCode: 503}
	a := r.AssessHost(t.Context(), hp)
	if got := a.WithPrevious([]Finding{old}, nil, hp); len(got) != 0 || len(a.InconclusiveKeys) != 0 || a.Attempted {
		t.Errorf("closed pinned port: retained %v, unresolved %v, attempted %t", got, a.InconclusiveKeys, a.Attempted)
	}
}

// TestMissingPassiveSelector keeps earlier active evidence without treating a missed
// advertisement as a fresh finding or sending a request without its selector.
func TestMissingPassiveSelector(t *testing.T) {
	const id = "UB-0043"
	chk := loadBuiltinMap(t)[id]
	r := NewRunner([]*Check{chk}, 1)
	r.httpClient.Transport = stepTransport(func(req *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected request to %s", req.URL)
		return nil, nil
	})
	hp := probe.HostProfile{Client: unifi.Client{IP: "127.0.0.1"}, OpenPorts: []int{8080}, ScannedAt: time.Now(), SweepComplete: true}
	old := Finding{CheckID: id, Client: hp.Client, Port: 8080, Evidence: "previous capabilities", ConfirmedAt: time.Now().Add(-time.Hour)}
	closed := old
	closed.Port = 80
	a := r.AssessHost(t.Context(), hp)
	if len(a.Findings) != 0 || len(a.InconclusiveKeys) != 0 {
		t.Fatalf("host without history: fresh=%v inconclusive=%v", a.Findings, a.InconclusiveKeys)
	}
	got := a.WithPrevious([]Finding{old, closed}, nil, hp)
	if len(got) != 1 || got[0].Key() != old.Key() || got[0].Evidence != old.Evidence || got[0].ConfirmedAt != old.ConfirmedAt || !got[0].RecheckInconclusive {
		t.Fatalf("retained findings = %+v, want unchanged evidence on the open port only", got)
	}
	r.SetPreviousFindings(map[string]Severity{old.Key(): SeverityMedium, closed.Key(): SeverityMedium})
	a = r.AssessHost(t.Context(), hp)
	if len(a.Findings) != 0 || !slices.Equal(a.InconclusiveKeys, []string{old.Key()}) {
		t.Fatalf("restart: fresh=%v inconclusive=%v, want only the stored open port key", a.Findings, a.InconclusiveKeys)
	}
	hp.MDNSServices = []probe.MDNSService{{Type: "_uscan._tcp", Port: 8888}}
	r.httpClient.Transport = stepTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Port() != "8888" {
			t.Fatalf("request to a port without an advertisement: %s", req.URL)
		}
		return &http.Response{StatusCode: 401, Body: http.NoBody}, nil
	})
	a = r.AssessHost(t.Context(), hp)
	if len(a.Findings) != 0 || !slices.Equal(a.InconclusiveKeys, []string{old.Key()}) || len(a.WithPrevious([]Finding{old}, nil, hp)) != 1 {
		t.Fatalf("only one advertisement still present: fresh %v, unresolved %v", a.Findings, a.InconclusiveKeys)
	}
	hp.MDNSServices = nil
	chk.Preconditions.PortsAny = []int{old.Port}
	chk.Preconditions.HTTPStatusAny = []int{200}
	hp.HTTP = map[int]probe.HTTPBanner{old.Port: {StatusCode: 401}}
	a = r.AssessHost(t.Context(), hp)
	if got := a.WithPrevious([]Finding{old}, nil, hp); len(got) != 0 || len(a.InconclusiveKeys) != 0 {
		t.Fatalf("a contradicted status retained evidence: %+v, %v", got, a.InconclusiveKeys)
	}
	delete(hp.HTTP, old.Port)
	old.Property = "other"
	r.SetPreviousFindings(map[string]Severity{old.Key(): SeverityMedium})
	a = r.AssessHost(t.Context(), hp)
	if got := a.WithPrevious([]Finding{old}, nil, hp); len(got) != 0 || len(a.InconclusiveKeys) != 0 {
		t.Fatalf("a different property retained evidence: %+v, %v", got, a.InconclusiveKeys)
	}
}

// TestRetainedSupersedes keeps the generic match unless a specific finding survives on its port.
func TestRetainedSupersedes(t *testing.T) {
	hp := probe.HostProfile{Client: unifi.Client{IP: "127.0.0.1"}, OpenPorts: []int{80, 8080}, ScannedAt: time.Now()}
	generic := &Check{ID: "generic", Preconditions: Preconditions{PortsAny: hp.OpenPorts}, Probe: ProbeSpec{Type: "observe"}}
	specific := &Check{ID: "specific", Preconditions: Preconditions{PortsAny: []int{80}}, Supersedes: []string{generic.ID},
		Probe: ProbeSpec{Type: "http", Path: "/", Timeout: time.Second, Match: MatchSpec{Status: []int{200}}}}
	r := NewRunner([]*Check{generic, specific}, 1)
	r.httpClient.Transport = stepTransport(func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF })
	a := r.AssessHost(t.Context(), hp)
	got := a.WithPrevious([]Finding{{CheckID: specific.ID, Port: 80}}, nil, hp)
	if len(got) != 2 || !slices.ContainsFunc(got, func(f Finding) bool { return f.Port == 8080 && f.CheckID == generic.ID }) ||
		!slices.ContainsFunc(got, func(f Finding) bool { return f.Port == 80 && f.CheckID == specific.ID && f.RecheckInconclusive }) {
		t.Errorf("merged findings = %+v", got)
	}
	if len(a.WithPrevious(nil, nil, hp)) != 2 {
		t.Error("inconclusive specific check suppressed a generic match without previous evidence")
	}
	specific.Claim = ClaimConfirmedPermission
	specific.Probe.Method = "GET"
	specific.Probe.Match = MatchSpec{Status: []int{200, 404}, BodyContainsAll: []string{"fixture"}}
	specific.Grants = []GrantSpec{{Effect: GrantRead, Basis: BasisProven}}
	generic.Grants = specific.Grants
	r = NewRunner([]*Check{generic, specific}, 1)
	r.httpClient.Transport = stepTransport(func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF })
	a = r.AssessHost(t.Context(), hp)
	old := Finding{Client: hp.Client, CheckID: specific.ID, Port: 80, Observation: Observation{Level: ObsService}}
	got = a.WithPrevious([]Finding{old}, map[string]bool{old.Key(): true}, hp)
	if len(got) != 3 {
		t.Errorf("retained service-only response suppressed generic evidence: %+v", got)
	}
	got = a.WithPrevious(nil, map[string]bool{old.Key(): true}, hp)
	if len(got) != 2 {
		t.Errorf("severity-only key suppressed a generic grant without proof: %+v", got)
	}
}

// TestSingleStepBodyCompleteness checks which assertions a bounded prefix can establish.
func TestSingleStepBodyCompleteness(t *testing.T) {
	const header = "id: UB-TEST-HTTP\ntitle: HTTP test\ngrants: [{effect: read, basis: implied}]\nsafety: read-only\npreconditions: {ports_any: [80]}\nprobe: "
	for _, tc := range []struct {
		name, method, predicate, body string
		status                        int
		err                           error
		want                          probeVerdict
	}{
		{"complete", "GET", "body_not_contains: [login]", "ready", 200, nil, match},
		{"rate limit", "GET", "body_contains_all: [ready]", "ready", 429, nil, inconclusive},
		{"bad gateway", "GET", "body_contains_all: [ready]", "ready", 502, nil, inconclusive},
		{"unavailable", "GET", "body_contains_all: [ready]", "ready", 503, nil, inconclusive},
		{"gateway timeout", "GET", "body_contains_all: [ready]", "ready", 504, nil, inconclusive},
		{"no body on HEAD", "HEAD", "body_not_contains: [login]", "", 200, nil, inconclusive},
		{"partial representation", "GET", "body_not_regex: login", "ready", 206, nil, inconclusive},
		{"outside returned range", "GET", "body_contains_all: [ready]", "elsewhere", 206, nil, inconclusive},
		{"inside returned range", "GET", "body_contains_all: [ready]", "ready", 206, nil, match},
		{"login before timeout", "GET", "body_not_contains: [login]", "login", 200, context.DeadlineExceeded, noMatch},
		{"exact limit", "GET", "body_not_regex: login", strings.Repeat("x", 64*1024), 200, nil, match},
		{"forbidden suffix", "GET", "body_not_contains: [login]", strings.Repeat("x", 64*1024) + "login", 200, nil, inconclusive},
		{"partial regex", "GET", "body_not_regex: login", "ready", 200, io.ErrUnexpectedEOF, inconclusive},
		{"partial JSON absence", "GET", "json_match: [{path: '$.login', exists: false}]", `{}`, 200, io.ErrUnexpectedEOF, inconclusive},
		{"partial JSON inequality", "GET", "json_match: [{path: '$.mode', not_equals: login}]", `{"mode":"ready"}`, 200, io.ErrUnexpectedEOF, inconclusive},
		{"positive prefix", "GET", "body_contains_all: [ready]", "ready", 200, io.ErrUnexpectedEOF, match},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chk, err := Parse([]byte(header+"{type: http, method: "+tc.method+", path: /, match: {status: [200, 206], "+tc.predicate+"}}"), "test.yaml")
			if err != nil {
				t.Fatal(err)
			}
			r := NewRunner([]*Check{chk}, 1)
			r.httpClient.Transport = stepTransport(func(*http.Request) (*http.Response, error) {
				var body io.Reader = strings.NewReader(tc.body)
				if tc.err != nil {
					body = io.MultiReader(body, iotest.ErrReader(tc.err))
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(body)}, nil
			})
			hp := probe.HostProfile{Client: unifi.Client{IP: "127.0.0.1"}, OpenPorts: []int{80}, ScannedAt: time.Now()}
			result := r.AssessHost(t.Context(), hp)
			got := result.WithPrevious([]Finding{{CheckID: chk.ID, Port: 80}}, nil, hp)
			if len(got) == 0 && tc.want != noMatch || len(got) == 1 && (tc.want == noMatch || got[0].RecheckInconclusive != (tc.want == inconclusive)) || len(got) > 1 {
				t.Errorf("rechecked findings = %+v, want verdict %v", got, tc.want)
			}
		})
	}
}

// TestHTTPResponseHeaderLimit leaves a check inconclusive when the response headers
// exceed maxProbeHeaderBytes.
func TestHTTPResponseHeaderLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		size := 1024
		if r.URL.Path == "/large" {
			size = 64 * 1024
		}
		w.Header().Set("X-Pad", strings.Repeat("x", size))
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	hp := probe.HostProfile{Client: unifi.Client{IP: "127.0.0.1"}, OpenPorts: []int{port}}
	chk := &Check{ID: "status", Preconditions: Preconditions{PortsAny: []int{port}}, Probe: ProbeSpec{Type: "http", Timeout: time.Second,
		HTTPStepSpec: HTTPStepSpec{Method: "GET", Path: "/", Match: MatchSpec{Status: []int{200}}}}}
	r := NewRunner([]*Check{chk}, 1)
	for _, path := range []string{"/small", "/large"} {
		chk.Probe.Path = path
		a := r.AssessHost(t.Context(), hp)
		if (len(a.Findings) != 0) != (path == "/small") || (len(a.InconclusiveKeys) != 0) != (path == "/large") {
			t.Errorf("%s response headers: findings = %d, inconclusive keys = %d", path, len(a.Findings), len(a.InconclusiveKeys))
		}
	}
}

// runBuiltinHTTP redirects connections for port to an ephemeral httptest.Server.
func runBuiltinHTTP(t *testing.T, port int, handler http.HandlerFunc, checks ...*Check) []Finding {
	t.Helper()
	return runProfileHTTP(t, probe.HostProfile{
		Client:    unifi.Client{IP: "127.0.0.1"},
		OpenPorts: []int{port},
	}, handler, checks...)
}

// runProfileHTTP keeps the production port and fingerprint while all requests go to the fixture.
func runProfileHTTP(t *testing.T, hp probe.HostProfile, handler http.HandlerFunc, checks ...*Check) []Finding {
	t.Helper()
	srv := httptest.NewServer(handler)
	defer srv.Close()
	r := NewRunner(checks, 1)
	r.httpClient.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	return r.RunHost(t.Context(), hp)
}

// TestCommunityCheckPrecision verifies Node-RED auth modes, Shelly Gen1 json_match,
// and honest service-observed evidence on MegaRAC and ComfoConnect.
func TestCommunityCheckPrecision(t *testing.T) {
	all := loadBuiltinMap(t)

	t.Run("Node-RED", func(t *testing.T) {
		chks := []*Check{all["UB-2026-0026"], all["UB-2026-0074"], all["UB-2026-0075"]}
		tabFlow := `[{"type":"tab","label":"secret-flow","info":"` + strings.Repeat("x", maxProbeBodyBytes) + `"}]`
		for _, tc := range []struct {
			name         string
			flowsStatus  int
			flowsBody    string
			loginBody    string
			settingsBody string
			wantID       string
			wantSev      Severity
		}{
			{"auth required", 401, "", "", "", "", SeverityInfo},
			{"anon read only", 200, tabFlow, `{"type":"credentials"}`, `{"httpNodeRoot":"/","user":{"anonymous":true,"permissions":"read"}}`, "UB-2026-0074", SeverityHigh},
			{"token-only anon read", 200, tabFlow, `{}`, `{"httpNodeRoot":"/","user":{"anonymous":true,"permissions":"read"}}`, "UB-2026-0074", SeverityHigh},
			{"plugin wildcard", 200, tabFlow, `{"type":"credentials"}`, `{"httpNodeRoot":"/","user":{"permissions":"read"},"plugin":{"user":{"permissions":"*"}}}`, "UB-2026-0074", SeverityHigh},
			{"anon wildcard admin", 200, tabFlow, `{"type":"credentials"}`, `{"httpNodeRoot":"/","user":{"anonymous":true,"permissions":"*"}}`, "UB-2026-0075", SeverityCritical},
			{"anon wildcard admin array", 200, tabFlow, `{"type":"credentials"}`, `{"httpNodeRoot":"/","user":{"anonymous":true,"permissions":["*"]}}`, "UB-2026-0075", SeverityCritical},
			{"wildcard alongside plugin permission", 200, tabFlow, `{}`, `{"httpNodeRoot":"/","user":{"permissions":["plugin:custom","*"]}}`, "UB-2026-0075", SeverityCritical},
			{"permission string resembling an array", 200, tabFlow, `{}`, `{"httpNodeRoot":"/","user":{"permissions":"[\"*\"]"}}`, "UB-2026-0074", SeverityHigh},
			{"no adminAuth", 200, tabFlow, " {}\n", `{"httpNodeRoot":"/","version":"4.0.0"}`, "UB-2026-0026", SeverityCritical},
			{"no adminAuth empty flows", 200, `[]`, `{}`, `{"httpNodeRoot":"/","version":"4.0.0"}`, "UB-2026-0026", SeverityCritical},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := runBuiltinHTTP(t, 1880, func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/flows":
						w.WriteHeader(tc.flowsStatus)
						_, _ = io.WriteString(w, tc.flowsBody)
					case "/auth/login":
						_, _ = io.WriteString(w, tc.loginBody)
					case "/settings":
						_, _ = io.WriteString(w, tc.settingsBody)
					}
				}, chks...)
				if tc.wantID == "" {
					if len(got) != 0 {
						t.Fatalf("expected 0 findings, got %+v", got)
					}
					return
				}
				if len(got) != 1 || got[0].CheckID != tc.wantID || got[0].BaseSeverity != tc.wantSev || strings.Contains(got[0].Evidence, "secret-flow") {
					t.Fatalf("want single %s (%v), got %+v", tc.wantID, tc.wantSev, got)
				}
			})
		}
	})

	t.Run("Shelly Gen1", func(t *testing.T) {
		chk := all["UB-2026-0031"]
		for _, tc := range []struct {
			name   string
			status int
			body   string
			want   bool
		}{
			{"wifi_ap disabled but login enabled", 200, `{"wifi_ap":{"enabled":false},"login":{"enabled":true},"wifi_sta":{}}`, false},
			{"login disabled", 200, `{"wifi_sta":{"ssid":"secret-ssid"},"login":{"enabled":false}}`, true},
			{"auth challenge", 401, `{"wifi_sta":{},"login":{"enabled":false}}`, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := runBuiltinHTTP(t, 80, func(w http.ResponseWriter, r *http.Request) {
					if tc.status == 401 {
						w.Header().Set("WWW-Authenticate", `Basic realm="Shelly"`)
					}
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, tc.body)
				}, chk)
				if (len(got) == 1) != tc.want {
					t.Fatalf("want match=%t, got %+v", tc.want, got)
				}
				if tc.want && strings.Contains(got[0].Evidence, "secret-ssid") {
					t.Fatalf("evidence leaked body: %q", got[0].Evidence)
				}
			})
		}
	})

	t.Run("MegaRAC and ComfoConnect stay actionable service-observed", func(t *testing.T) {
		got := runBuiltinHTTP(t, 80, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "<title>MegaRAC SPx Login</title>")
		}, all["UB-2026-0001"])
		if len(got) != 1 || got[0].ClaimKind != ClaimServiceObserved || got[0].BaseSeverity != SeverityHigh || got[0].IsInventoryOnly() || got[0].CVE != "" {
			t.Fatalf("unexpected MegaRAC finding: %+v", got)
		}

		port, closeTCP := startMockTCP(t, func(net.Conn) {})
		defer closeTCP()
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		defer udp.Close()
		go func() {
			var req [64]byte
			if n, addr, err := udp.ReadFromUDP(req[:]); err == nil && bytes.Equal(req[:n], []byte{0x0a, 0}) {
				_, _ = udp.WriteToUDP([]byte{0x12, 6, 0x0a, 4, 127, 0, 0, 1}, addr)
			}
		}()
		chk := *all["UB-2026-0039"]
		chk.Preconditions.PortsAny = []int{port}
		chk.Probe.Port = port
		chk.Probe.Timeout = 500 * time.Millisecond
		got = NewRunner([]*Check{&chk}, 1).RunHost(t.Context(), probe.HostProfile{
			Client:    unifi.Client{IP: "127.0.0.1", Hostname: "comfoconnect"},
			OpenPorts: []int{port},
		})
		if len(got) != 1 || got[0].ClaimKind != ClaimServiceObserved || got[0].BaseSeverity != SeverityHigh ||
			got[0].IsInventoryOnly() || !strings.Contains(got[0].Evidence, "PIN and control authorization untested") {
			t.Fatalf("unexpected ComfoConnect finding: %+v", got)
		}
	})
}
