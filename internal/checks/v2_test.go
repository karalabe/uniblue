// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package checks

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/karalabe/uniblue/internal/probe"
	"github.com/karalabe/uniblue/internal/unifi"
)

// TestPerHostPortPlannerZeroBloatAt1000Rules verifies that scaling to 1,000
// identity-gated device rules adds zero global TCP ports and targets only matching hosts.
func TestPerHostPortPlannerZeroBloatAt1000Rules(t *testing.T) {
	base := []int{80, 443}
	var rules []*Check
	for i := range 1000 {
		port := 10000 + i
		raw := fmt.Sprintf(`
id: UB-SCALE-%04d
title: Synthetic Specialty Device %d
claim: asset-identity
severity: info
safety: read-only
preconditions:
  ports_any: [%d]
  mac_prefix: ["aa:bb:%02x"]
probe:
  type: tcp
`, i, i, port, i%256)
		chk, err := Parse([]byte(raw), "scale.yaml")
		if err != nil {
			t.Fatalf("Parse synthetic rule %d: %v", i, err)
		}
		rules = append(rules, chk)
	}

	// Adding 1,000 device-specific rules must add zero ports
	// to the global TCP sweep.
	global := PlanGlobalPorts(base, rules)
	if len(global) != 2 || global[0] != 80 || global[1] != 443 {
		t.Fatalf("expected global ports [80 443], got %v", global)
	}

	// An unrelated host gets zero extra ports; a matching MAC gets only its rule's ports.
	clients := []unifi.Client{
		{IP: "192.0.2.10", MAC: "11:22:33:44:55:66"},
		{IP: "192.0.2.20", MAC: "aa:bb:05:11:22:33"},
	}
	hints := PlanHostPorts(clients, rules, nil)
	if len(hints["192.0.2.10"]) != 0 {
		t.Fatalf("unrelated host received unexpected ports: %v", hints["192.0.2.10"])
	}
	if len(hints["192.0.2.20"]) == 0 || hints["192.0.2.20"][0] != 10005 {
		t.Fatalf("matching host did not receive expected port 10005: %v", hints["192.0.2.20"])
	}
}

// TestVendorPortHints verifies that vendor checks add ports only to matching
// clients without removing explicitly configured ports or per-host hints.
func TestVendorPortHints(t *testing.T) {
	const header = "id: UB-VENDOR\ntitle: Vendor service\nsafety: read-only\nclaim: service-observed\nprobe: {type: tcp}\n"
	var rules []*Check
	for _, pre := range []string{
		"{ports_any: [8443, 56747], oui_contains: [acme, zehnder]}",
		"{ports_all: [56748], oui_contains: [zehnder], mac_prefix: ['00:11:22'], hostname_regex: '^vent$'}",
		"{ports_any: [56749], oui_contains: [zehnder], discovery_only: true}",
	} {
		chk, err := Parse([]byte(header+"preconditions: "+pre), "vendor.yaml")
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, chk)
	}
	if got := PlanGlobalPorts([]int{80, 8443}, rules); !slices.Equal(got, []int{80, 8443}) {
		t.Errorf("global ports = %v, want [80 8443]", got)
	}
	clients := []unifi.Client{
		{IP: "192.0.2.1", OUI: "Zehnder Group", MAC: "00:11:22:aa:bb:cc"},
		{IP: "192.0.2.2", OUI: "ZEHNDER", Name: "vent"},
		{IP: "192.0.2.3", OUI: "Other ACME Industries"},
		{IP: "192.0.2.4", OUI: "Other", Hostname: "vent"},
		{IP: "192.0.2.5", MAC: "00:11:22:aa:bb:dd"},
		{IP: "192.0.2.6", OUI: "Zehnder"},
	}
	hints := PlanHostPorts(clients, rules, map[string][]int{"192.0.2.4": {8080}})
	for ip, want := range map[string][]int{
		"192.0.2.1": {8443, 56747, 56748},
		"192.0.2.2": {8443, 56747, 56748},
		"192.0.2.3": {8443, 56747},
		"192.0.2.4": {8080},
		"192.0.2.5": nil,
		"192.0.2.6": {8443, 56747},
	} {
		if !slices.Equal(hints[ip], want) {
			t.Errorf("host hints for %s = %v, want %v", ip, hints[ip], want)
		}
	}
}

// TestRuleEngineObserveJSONAndMultiPath verifies passive observe checks,
// multi-path HTTP fallback with JSONPath predicates, and forbidden header rejection.
func TestRuleEngineObserveJSONAndMultiPath(t *testing.T) {
	// 1. Passive mDNS observe check (unpaired HomeKit sf=1 vs paired sf=0).
	chk, err := Parse([]byte(`
id: UB-TEST-HAP
title: Unpaired HomeKit
severity: high
safety: read-only
preconditions:
  mdns_type_any: ["_hap._tcp"]
  mdns_txt_regex: "(?i)^sf=1$"
probe:
  type: observe
grants:
  - {effect: control, basis: conditional, requires: an attacker pairs with the accessory first}
`), "hap.yaml")
	if err != nil {
		t.Fatalf("Parse observe check: %v", err)
	}
	r := NewRunner([]*Check{chk}, 1)

	paired := probe.HostProfile{
		Client:       unifi.Client{IP: "192.0.2.11"},
		MDNSServices: []probe.MDNSService{{Type: "_hap._tcp", Port: 51826, TXT: []string{"sf=0"}}},
	}
	unpaired := probe.HostProfile{
		Client:       unifi.Client{IP: "192.0.2.12"},
		MDNSServices: []probe.MDNSService{{Type: "_hap._tcp", Port: 51826, TXT: []string{"sf=1"}}},
	}
	if got := r.RunHost(context.Background(), paired); len(got) != 0 {
		t.Fatalf("paired HAP device must not match, got %+v", got)
	}
	if got := r.RunHost(context.Background(), unpaired); len(got) != 1 || got[0].Port != 51826 {
		t.Fatalf("unpaired HAP device expected 1 finding on port 51826, got %+v", got)
	}

	// 2. Multi-path HTTP fallback + JSONPath + body_not_contains.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/missing":
			http.NotFound(w, r)
		case "/v2/info":
			_, _ = io.WriteString(w, `{"api":{"version":"2","auth_en":false}}`)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	httpChk, err := Parse([]byte(`
id: UB-TEST-JSON
title: Multi-Path JSON Check
grants: [{effect: read, basis: proven}]
severity: medium
safety: read-only
preconditions:
  ports_any: [`+portStr+`]
probe:
  type: http
  method: GET
  paths: ["/v1/missing", "/v2/info"]
  request_headers:
    Accept: application/json
  match:
    status: [200]
    body_not_contains: ["Login Required"]
    json_match:
      - path: "$.api.version"
        equals: "2"
      - path: "$.api.auth_en"
        equals: "false"
    evidence_summary: "confirmed auth_en=false via JSONPath"
`), "json.yaml")
	if err != nil {
		t.Fatalf("Parse http json check: %v", err)
	}
	ev, ok := r.executeProbe(context.Background(), httpChk, "127.0.0.1", port)
	if !ok || !strings.Contains(ev, "confirmed auth_en=false") {
		t.Fatalf("expected multi-path JSON match, got ok=%v ev=%q", ok, ev)
	}

	// 3. Reject forbidden HTTP request headers (Authorization / Cookie / Host).
	if _, err := Parse([]byte(`
id: UB-TEST-BADHDR
title: Bad Header
severity: low
safety: read-only
preconditions:
  ports_any: [80]
probe:
  type: http
  method: GET
  path: /
  request_headers:
    Authorization: Bearer leaked
`), "badhdr.yaml"); err == nil {
		t.Fatal("expected Parse to reject Authorization request header")
	}
}

// TestCoAPResourceDiscovery distinguishes a discovery response from a readable listing.
func TestCoAPResourceDiscovery(t *testing.T) {
	const listing = `</sensors/temp>;rt="temperature"`
	builtin := loadBuiltinMap(t)["UB-0018"]
	for _, tc := range []struct {
		name, optionsAndBody string
		listed               bool
	}{
		{"no payload", "", false},
		{"invalid target", "\xff</sensors/room 1>", false},
		{"unclosed attribute", "\xff</sensors/temp>;title=\"temp", false},
		{"explicit other content format", "\xc0\xff" + listing, false},
		{"unknown critical option", "\xd0\x72\xff" + listing, false},
		{"marker inside ETag", "\x45\xff</x>", false},
		{"truncated option", "\xdd", false},
		{"first block with full link", "\xd1\x0a\x08\xff</x>,</very-long", true},
		{"first block with only partial link", "\xd1\x0a\x08\xff</fragment,first", false},
		{"first block ending inside an attribute", "\xd1\x0a\x08\xff</x>;title=\"a,bc", false},
		{"noninitial block", "\xd1\x0a\x10\xff" + listing, false},
		{"reserved block exponent", "\xd1\x0a\x0f\xff" + listing, false},
		{"oversize listing", "\xff" + listing + strings.Repeat(" ", 2048), false},
		{"unquoted media type", "\xff</status>;type=application/json", true},
		{"link format and attributes", "\xc1\x28\xff" + listing + `,</status>;title="Room 1, status";obs`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chk := *builtin
			chk.Probe.Port = startUDPProbeServer(t, func(req []byte) []byte {
				if len(req) < 4 || req[0] != 0x40 || req[1] != 1 || string(req[4:]) != "\xbb.well-known\x04core" {
					t.Errorf("expected tokenless CON GET /.well-known/core, got %x", req)
					return nil
				}
				return append([]byte{0x60, 0x45, req[2], req[3]}, tc.optionsAndBody...)
			})
			hp := probe.HostProfile{Client: unifi.Client{IP: "127.0.0.1"},
				MDNSServices: []probe.MDNSService{{Type: "_coap._udp", Port: 5683}}}
			got := NewRunner([]*Check{&chk}, 1).RunHost(t.Context(), hp)
			if len(got) != 1 {
				t.Fatalf("got %d findings, want one service response", len(got))
			}
			f := got[0]
			grants := EffectiveGrants(&chk, f.Observation)
			level, claim := ObsService, ClaimServiceObserved
			fields := map[string]string{"response_code": "2.05"}
			if tc.listed {
				level, claim = ObsPrivilegeVerified, ClaimConfirmedPermission
				fields["resource_listed"] = "true"
				if len(grants) != 1 || grants[0].Effect != GrantRead || grants[0].Basis != BasisProven {
					t.Errorf("listing grants=%v, want read/proven", grants)
				}
			} else if len(grants) != 0 {
				t.Errorf("unverified listing granted %v", grants)
			}
			if f.Observation.Level != level || f.ClaimKind != claim || !maps.Equal(f.Observation.Fields, fields) || strings.Contains(f.Evidence, "/sensors/") {
				t.Errorf("observation=%+v, claim=%s, evidence=%q; want %s, %s, %v", f.Observation, f.ClaimKind, f.Evidence, level, claim, fields)
			}
		})
	}
}

// TestExtendedReadOnlyProtocolProbes verifies read-only probes for TP-Link Kasa,
// Memcached, rsync, MPD, SNMPv2c, and NAT-PMP against local mocks.
func TestExtendedReadOnlyProtocolProbes(t *testing.T) {
	t.Run("kasa xor get_sysinfo", func(t *testing.T) {
		port, closeFn := startMockTCP(t, func(conn net.Conn) {
			hdr := make([]byte, 4)
			if _, err := io.ReadFull(conn, hdr); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(hdr)
			_, _ = io.ReadFull(conn, make([]byte, n))
			reply := kasaXOREncode([]byte(`{"system":{"get_sysinfo":{"model":"HS110(EU)","sw_ver":"1.2.6"}}}`))
			out := make([]byte, 4+len(reply))
			binary.BigEndian.PutUint32(out[0:4], uint32(len(reply)))
			copy(out[4:], reply)
			_, _ = conn.Write(out)
		})
		defer closeFn()
		ev, ok := probeKasa(context.Background(), "127.0.0.1", port, &Observation{})
		if !ok || !strings.Contains(ev, "HS110(EU)") {
			t.Fatalf("expected Kasa match, got ok=%v ev=%q", ok, ev)
		}
	})

	t.Run("memcached rsync and mpd", func(t *testing.T) {
		mcPort, closeMC := startMockTCP(t, func(conn net.Conn) {
			_, _ = conn.Read(make([]byte, 32))
			_, _ = io.WriteString(conn, "VERSION 1.6.22\r\n")
		})
		defer closeMC()
		if _, ok := probeMemcached(context.Background(), "127.0.0.1", mcPort, &Observation{}); !ok {
			t.Fatal("expected Memcached match")
		}

		rsPort, closeRS := startMockTCP(t, func(conn net.Conn) {
			_, _ = io.WriteString(conn, "@RSYNCD: 31.0\n")
		})
		defer closeRS()
		if _, ok := probeRsync(context.Background(), "127.0.0.1", rsPort, &Observation{}); !ok {
			t.Fatal("expected rsync match")
		}

		mpdPort, closeMPD := startMockTCP(t, func(conn net.Conn) {
			_, _ = io.WriteString(conn, "OK MPD 0.23.5\n")
			buf := make([]byte, 64)
			n, _ := conn.Read(buf)
			if strings.HasPrefix(string(buf[:n]), "status") {
				_, _ = io.WriteString(conn, "volume: 50\nstate: stop\nOK\n")
			}
		})
		defer closeMPD()
		if _, ok := probeMPD(context.Background(), "127.0.0.1", mpdPort, &Observation{}); !ok {
			t.Fatal("expected unauthenticated MPD status match")
		}
	})

	const community = "synthetic-community"
	for _, descr := range []string{"ExampleOS Switch 2.4", "", community} {
		t.Run("snmp v2c get response/"+descr, func(t *testing.T) {
			pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
			if err != nil {
				t.Fatalf("listen udp: %v", err)
			}
			defer pc.Close()
			go func() {
				buf := make([]byte, 1024)
				n, addr, err := pc.ReadFromUDP(buf)
				if err != nil || n < 16 {
					return
				}
				// Extract incoming request-id from the SNMPv2c GetRequest.
				msg, ok := asn1Unwrap(buf[:n], 0x30)
				if !ok {
					return
				}
				_, rest, _ := asn1Next(msg, 0x02)
				_, rest, _ = asn1Next(rest, 0x04)
				pdu, _, _ := asn1Next(rest, 0xa0)
				reqBytes, _, _ := asn1Next(pdu, 0x02)
				reqID := decodeASN1Int(reqBytes)

				vb := asn1Seq(append([]byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}, asn1Wrap(0x04, []byte(descr))...))
				var pduBody bytes.Buffer
				pduBody.Write(asn1Int(reqID))
				pduBody.Write(asn1Int(0))
				pduBody.Write(asn1Int(0))
				pduBody.Write(asn1Seq(vb))
				var resp bytes.Buffer
				resp.Write(asn1Int(1))
				resp.Write(asn1Wrap(0x04, []byte(community)))
				resp.Write(asn1Wrap(0xa2, pduBody.Bytes()))
				_, _ = pc.WriteToUDP(asn1Seq(resp.Bytes()), addr)
			}()

			var obs Observation
			ev, ok := probeSNMPReadOnly(t.Context(), "127.0.0.1", pc.LocalAddr().(*net.UDPAddr).Port, community, &obs)
			value, present := obs.Fields["sys_descr"]
			if !ok || present != (descr != "") || strings.Contains(ev, community) || strings.Contains(value, community) {
				t.Fatal("expected an SNMP match without the configured community in evidence or fields")
			}
		})
	}

	t.Run("natpmp udp", func(t *testing.T) {
		pmpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			t.Fatalf("listen natpmp udp: %v", err)
		}
		defer pmpConn.Close()
		go func() {
			buf := make([]byte, 32)
			_, addr, err := pmpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			// RFC 6886 external address response: ver=0, op=128, result=0, epoch=1, ip=198.51.100.1
			_, _ = pmpConn.WriteToUDP([]byte{0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 198, 51, 100, 1}, addr)
		}()
		if _, ok := probeNATPMP(context.Background(), "127.0.0.1", pmpConn.LocalAddr().(*net.UDPAddr).Port, &Observation{}); !ok {
			t.Fatal("expected NAT-PMP match")
		}
	})
}

// TestNervaDedupPreservesIndependentTLSFinding verifies that a generic TLS
// protocol finding on port 443 does not suppress an expired-certificate finding.
func TestNervaDedupPreservesIndependentTLSFinding(t *testing.T) {
	profiles := []probe.HostProfile{
		{
			Client: unifi.Client{IP: "192.0.2.30", MAC: "aa:bb:cc:00:00:01"},
			Services: []probe.Service{
				{
					Port:     443,
					Protocol: "https",
					TLS:      true,
					Findings: []probe.ServiceFinding{
						{ID: "tls-certificate-expired", Severity: "medium", Evidence: "expired"},
					},
				},
			},
		},
	}
	existing := []Finding{
		{CheckID: "UB-2026-0053", Category: "info-disclosure", Client: profiles[0].Client, Port: 443},
	}
	got := FindingsFromProfiles(profiles, existing)
	if len(got) != 1 || got[0].CheckID != "NERVA-TLS-CERTIFICATE-EXPIRED" {
		t.Fatalf("independent TLS finding on port 443 must be preserved, got %+v", got)
	}
}
