// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package probe

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// TestMDNSPacketParseAndTXTAllowlist verifies RFC 1035 compressed DNS-SD packet
// parsing and filtering of sensitive TXT keys.
func TestMDNSPacketParseAndTXTAllowlist(t *testing.T) {
	// Build a minimal DNS response packet containing PTR, SRV, TXT, and A records
	// with RFC 1035 name compression and verify unsafe TXT keys are dropped.
	var pkt bytes.Buffer
	// Header: ID=0, Flags=0x8400 (response), QD=0, AN=4, NS=0, AR=0
	pkt.Write([]byte{0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00})

	writeName := func(buf *bytes.Buffer, name string) {
		for _, lbl := range bytes.Split([]byte(name), []byte(".")) {
			if len(lbl) == 0 {
				continue
			}
			buf.WriteByte(byte(len(lbl)))
			buf.Write(lbl)
		}
		buf.WriteByte(0)
	}

	// 1. PTR: _hap._tcp.local -> lock._hap._tcp.local
	writeName(&pkt, "_hap._tcp.local")
	var ptrTarget bytes.Buffer
	writeName(&ptrTarget, "lock._hap._tcp.local")
	_ = binary.Write(&pkt, binary.BigEndian, uint16(12)) // PTR
	_ = binary.Write(&pkt, binary.BigEndian, uint16(1))
	_ = binary.Write(&pkt, binary.BigEndian, uint32(120))
	_ = binary.Write(&pkt, binary.BigEndian, uint16(ptrTarget.Len()))
	pkt.Write(ptrTarget.Bytes())

	// 2. SRV: lock._hap._tcp.local -> port 51826, target lock.local
	writeName(&pkt, "lock._hap._tcp.local")
	var srvData bytes.Buffer
	_ = binary.Write(&srvData, binary.BigEndian, uint16(0))     // prio
	_ = binary.Write(&srvData, binary.BigEndian, uint16(0))     // weight
	_ = binary.Write(&srvData, binary.BigEndian, uint16(51826)) // port
	writeName(&srvData, "lock.local")
	_ = binary.Write(&pkt, binary.BigEndian, uint16(33)) // SRV
	_ = binary.Write(&pkt, binary.BigEndian, uint16(1))
	_ = binary.Write(&pkt, binary.BigEndian, uint32(120))
	_ = binary.Write(&pkt, binary.BigEndian, uint16(srvData.Len()))
	pkt.Write(srvData.Bytes())

	// 3. TXT: includes safe "sf=1" and "md=SmartLock" plus sensitive "room=Bedroom" & "token=secret".
	writeName(&pkt, "lock._hap._tcp.local")
	var txtData bytes.Buffer
	for _, s := range []string{"sf=1", "md=SmartLock", "room=Bedroom", "token=secret"} {
		txtData.WriteByte(byte(len(s)))
		txtData.WriteString(s)
	}
	_ = binary.Write(&pkt, binary.BigEndian, uint16(16)) // TXT
	_ = binary.Write(&pkt, binary.BigEndian, uint16(1))
	_ = binary.Write(&pkt, binary.BigEndian, uint32(120))
	_ = binary.Write(&pkt, binary.BigEndian, uint16(txtData.Len()))
	pkt.Write(txtData.Bytes())

	// 4. A: lock.local -> 192.0.2.44
	writeName(&pkt, "lock.local")
	_ = binary.Write(&pkt, binary.BigEndian, uint16(1)) // A
	_ = binary.Write(&pkt, binary.BigEndian, uint16(1))
	_ = binary.Write(&pkt, binary.BigEndian, uint32(120))
	_ = binary.Write(&pkt, binary.BigEndian, uint16(4))
	pkt.Write([]byte{192, 0, 2, 44})

	recs := parseDNSPacket(pkt.Bytes())
	if len(recs) != 4 {
		t.Fatalf("expected 4 DNS records, got %d", len(recs))
	}
	var gotTXT []string
	for _, r := range recs {
		if r.rrType == 16 {
			gotTXT = filterMDNSTXT(r.txt)
		}
	}
	if len(gotTXT) != 2 || gotTXT[0] != "md=SmartLock" || gotTXT[1] != "sf=1" {
		t.Fatalf("unexpected filtered TXT keys: %v (sensitive keys must be stripped)", gotTXT)
	}
}

// TestSameHostURLPort checks which SSDP and WSD URLs supply an advertised port.
func TestSameHostURLPort(t *testing.T) {
	for _, tc := range []struct {
		url  string
		want int
	}{
		{"http://192.0.2.10:49000/description.xml", 49000},
		{"http://192.0.2.10/description.xml", 80},
		{"https://192.0.2.10/description.xml", 443},
		{"http://192.0.2.99:49000/description.xml", 0},
		{"http://user@192.0.2.10/description.xml", 0},
		{"ftp://192.0.2.10/description.xml", 0},
		{"http://192.0.2.10:65536/description.xml", 0},
	} {
		if got := sameHostURLPort(tc.url, "192.0.2.10"); got != tc.want {
			t.Errorf("%s: port %d, want %d", tc.url, got, tc.want)
		}
	}
}

// TestSSDPAdvertisementWithoutPort keeps the notification type and server even
// when an advertisement supplies no same-host description port.
func TestSSDPAdvertisementWithoutPort(t *testing.T) {
	const service = "urn:schemas-upnp-org:service:RenderingControl:1"
	for _, location := range []string{"", "LOCATION: http://player.local/description.xml\r\n"} {
		c := newSSDPCollector(nil, nil)
		c.ingest("127.0.0.1", "NOTIFY * HTTP/1.1\r\n"+location+"NT: "+service+"\r\nSERVER: UPnP/1.0\r\n\r\n")
		devs := c.result()["127.0.0.1"]
		want := UPnPDevice{ST: service, Server: "UPnP/1.0", ServiceTypes: []string{service}, AddressFamily: "ipv4"}
		if len(devs) != 1 || !reflect.DeepEqual(devs[0], want) {
			t.Errorf("%q: advertisements = %+v, want %+v", location, devs, want)
		}
	}
}

// TestWSDProbeMatch verifies extraction of types, scopes, and same-host XAddr ports.
func TestWSDProbeMatch(t *testing.T) {
	wsdXML := `<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">
  <e:Body><d:ProbeMatches><d:ProbeMatch>
    <d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>
    <d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/FrontDoor</d:Scopes>
    <d:XAddrs>http://192.0.2.20:8000/onvif/device_service http://192.0.2.99:9999/evil</d:XAddrs>
  </d:ProbeMatch></d:ProbeMatches></e:Body></e:Envelope>`
	rec, ok := parseWSDProbeMatch([]byte(wsdXML), "192.0.2.20")
	if !ok {
		t.Fatal("expected WS-Discovery ProbeMatch to parse")
	}
	if len(rec.Types) != 2 || rec.Types[1] != "NetworkVideoTransmitter" {
		t.Fatalf("unexpected WSD types: %v", rec.Types)
	}
	if len(rec.Scopes) != 1 {
		t.Fatalf("expected only allowlisted ONVIF type scope (no room/name), got %v", rec.Scopes)
	}
	if len(rec.Ports) != 1 || rec.Ports[0] != 8000 {
		t.Fatalf("expected only same-host port [8000], got %v", rec.Ports)
	}
}

// TestWSDRecordAdmission checks that one reply supplies one bounded set of hints.
func TestWSDRecordAdmission(t *testing.T) {
	const match = `<d:ProbeMatch><d:Types>ws:Printer ws:Printer</d:Types>` +
		`<d:Scopes>onvif://www.onvif.org/type/device onvif://www.onvif.org/type/device</d:Scopes>` +
		`<d:XAddrs>http://192.0.2.20:80/ http://192.0.2.20:81/ http://192.0.2.20:82/ ` +
		`http://192.0.2.20:83/ http://192.0.2.20:84/</d:XAddrs></d:ProbeMatch>`
	const other = `<d:ProbeMatch><d:Types>ws:Scanner</d:Types></d:ProbeMatch>`
	raw := []byte(`<d:ProbeMatches>` + match + other + `</d:ProbeMatches>`)
	rec, ok := parseWSDProbeMatch(raw, "192.0.2.20")
	if !ok || !slices.Equal(rec.Types, []string{"Printer"}) || !slices.Equal(rec.Scopes, []string{"onvif://www.onvif.org/type/device"}) || !slices.Equal(rec.Ports, []int{80, 81, 82, 83}) {
		t.Errorf("expected one device and the first four address hints, got %+v", rec)
	}
	const start = `<ProbeMatches><ProbeMatch>`
	const end = `</ProbeMatch></ProbeMatches>`
	for name, input := range map[string]string{
		"type length":   start + `<Types>` + strings.Repeat("x", 129) + `</Types>` + end,
		"packet budget": strings.Repeat(" ", 8192) + string(raw),
		"XML budget":    start + strings.Repeat("<a/>", 128) + `<Types>Printer</Types>` + end,
		"partial match": start + `<Types>Printer</Types>`,
		"address budget": start + `<XAddrs>unknown unknown unknown unknown</XAddrs>` +
			`<XAddrs>http://192.0.2.20/</XAddrs>` + end,
		"type budget": start + `<Types>` + strings.Repeat("ws: ", 8) + `</Types><Types>Printer</Types>` + end,
		"scope budget": start + `<Scopes>` + strings.Repeat("name ", 8) +
			`</Scopes><Scopes>onvif://www.onvif.org/type/device</Scopes>` + end,
	} {
		if rec, ok := parseWSDProbeMatch([]byte(input), "192.0.2.20"); ok {
			t.Errorf("%s: unexpected admitted match: %+v", name, rec)
		}
	}
}

// TestWSDResponderAdmission checks site filtering, retransmissions, and parse
// attempts per source without opening a socket.
func TestWSDResponderAdmission(t *testing.T) {
	const good = `<ProbeMatches><ProbeMatch><Types>Printer</Types></ProbeMatch></ProbeMatches>`
	type packet struct{ ip, body string }
	packets := []packet{
		{"198.51.100.10", good}, {"10.0.0.10", good}, {"192.0.2.12", good},
		{"192.0.2.10", "<a/>"}, {"192.0.2.10", good}, {"192.0.2.10", good},
		{"192.0.2.11", "<a/>"}, {"192.0.2.11", "<a/>"}, {"192.0.2.11", good},
	}
	read := func(buf []byte) (int, netip.AddrPort, error) {
		if len(packets) == 0 {
			return 0, netip.AddrPort{}, io.EOF
		}
		p := packets[0]
		packets = packets[1:]
		return copy(buf, p.body), netip.AddrPortFrom(netip.MustParseAddr(p.ip), 3702), nil
	}
	out := collectWSD(read, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, map[string]struct{}{"192.0.2.12": {}})
	if len(out) != 1 || len(out["192.0.2.10"]) != 1 || !slices.Equal(out["192.0.2.10"][0].Types, []string{"Printer"}) {
		t.Fatalf("expected one eligible site responder, got %+v", out)
	}
	packets = []packet{{"198.51.100.10", good}, {"10.0.0.10", good}}
	out = collectWSD(read, nil, nil)
	if len(out) != 1 || len(out["10.0.0.10"]) != 1 {
		t.Fatalf("without site prefixes only the default LAN responder should appear, got %+v", out)
	}
	for _, tc := range []struct {
		body              string
		reads, responders int
	}{{"", 512, 0}, {good, 128, 128}} {
		addr := netip.MustParseAddr("10.0.0.1")
		for range tc.reads + 1 {
			packets = append(packets, packet{addr.String(), tc.body})
			addr = addr.Next()
		}
		out := collectWSD(read, nil, nil)
		if len(packets) != 1 || len(out) != tc.responders {
			t.Errorf("want %d reads and %d responders, got %d unread and %d responders", tc.reads, tc.responders, len(packets), len(out))
		}
		packets = nil
	}
}

// TestMDNSRecordLifetimes checks endpoint, service, metadata, and sink evidence
// after individual resource records expire or receive goodbyes.
func TestMDNSRecordLifetimes(t *testing.T) {
	const ip = "192.0.2.20"
	start := time.Unix(0, 0).UTC()
	for _, typ := range []string{"_http._tcp", "_pdl-datastream._tcp"} {
		t.Run(typ, func(t *testing.T) {
			cache := NewDiscoveryCache()
			inst := dnsmessage.MustNewName("Example." + typ + ".local.")
			host := dnsmessage.MustNewName("example.local.")
			srv := &dnsmessage.SRVResource{Port: 8124, Target: host}
			ptr := &dnsmessage.PTRResource{PTR: inst}
			txt := &dnsmessage.TXTResource{TXT: []string{"ty=Example"}}
			ingest := func(name dnsmessage.Name, ttl uint32, body dnsmessage.ResourceBody, at time.Time) {
				t.Helper()
				ingestMDNSRecord(t, cache, ip, name, ttl, body, at)
			}
			owner := dnsmessage.MustNewName(typ + ".local.")
			ingest(host, 120, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 20}}, start)
			ingest(owner, 60, ptr, start)
			ingest(inst, 2, srv, start)
			ingest(inst, 1, txt, start)
			check := func(at time.Time, wantPort int, wantTXT, wantGuard bool) {
				t.Helper()
				cache.PruneExpired(at)
				snap := cache.Snapshot(at)
				services := snap.MDNS[ip]
				if len(services) != 1 || services[0].Port != wantPort || (len(services[0].TXT) != 0) != wantTXT {
					t.Errorf("at %v: services=%+v, want port=%d TXT=%t", at.Sub(start), services, wantPort, wantTXT)
				}
				_, guarded := snap.RawPrintIPs[ip][8124]
				wantHint := wantPort != 0 && typ == "_http._tcp"
				if guarded != wantGuard || slices.Contains(snap.PortsByIP[ip], 8124) != wantHint {
					t.Errorf("at %v: guarded=%t hints=%v, want guard=%t hint=%t", at.Sub(start), guarded, snap.PortsByIP[ip], wantGuard, wantHint)
				}
			}
			sink := typ == "_pdl-datastream._tcp"
			check(start.Add(time.Second), 8124, false, sink)
			ingest(inst, 120, txt, start.Add(time.Second))
			services := cache.Snapshot(start.Add(time.Second)).MDNS[ip]
			if len(services) != 1 || services[0].TTLSeconds != 2 || services[0].ExpiresAt == nil || !services[0].ExpiresAt.Equal(start.Add(2*time.Second)) {
				t.Errorf("TXT refresh changed the advertised SRV lifetime: %+v", services)
			}
			check(start.Add(2*time.Second), 0, true, sink)
			ingest(inst, 30, srv, start.Add(3*time.Second))
			ingest(inst, 0, txt, start.Add(3*time.Second))
			check(start.Add(3*time.Second), 8124, false, sink)
			ingest(inst, 120, txt, start.Add(4*time.Second))
			ingest(owner, 0, ptr, start.Add(4*time.Second))
			ingest(inst, 0, &dnsmessage.SRVResource{Port: 8124, Target: host, Priority: 1}, start.Add(4*time.Second))
			ingest(inst, 0, &dnsmessage.SRVResource{Port: 8124, Target: host, Weight: 2}, start.Add(4*time.Second))
			ingest(inst, 0, &dnsmessage.TXTResource{TXT: []string{"ty=Example", "note=previous"}}, start.Add(4*time.Second))
			check(start.Add(4*time.Second), 8124, true, sink)
			ingest(inst, 0, srv, start.Add(5*time.Second))
			cache.PruneExpired(start.Add(5 * time.Second))
			snap := cache.Snapshot(start.Add(5 * time.Second))
			if len(snap.MDNS[ip]) != 0 || len(snap.RawPrintIPs[ip]) != 0 || len(snap.PortsByIP[ip]) != 0 {
				t.Errorf("TXT alone advertised a withdrawn service: %+v", snap)
			}
		})
	}
}

// ingestMDNSRecord supplies one DNS record to an in-memory cache at the given time.
func ingestMDNSRecord(t *testing.T, cache *DiscoveryCache, ip string, name dnsmessage.Name, ttl uint32, body dnsmessage.ResourceBody, at time.Time) {
	t.Helper()
	packet := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Answers: []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: ttl}, Body: body,
	}}}
	raw, err := packet.Pack()
	if err != nil {
		t.Fatal(err)
	}
	cache.IngestMDNSPacket(raw, ip, "", "", at)
}

// TestCachedMDNSReuse checks the same cached-discovery entry point used by a
// single-host rescan without contacting the host or sleeping until expiry.
func TestCachedMDNSReuse(t *testing.T) {
	const ip = "192.0.2.20"
	for _, tc := range []struct {
		name                string
		ptr, srv, txt, addr uint32
		fresh               bool
	}{
		{"fresh", 120, 120, 120, 120, true}, {"PTR expired", 1, 120, 120, 120, false},
		{"TXT expired", 120, 120, 1, 120, false}, {"SRV expired", 120, 1, 120, 120, false},
		{"address expired", 120, 120, 120, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := NewDiscoveryCache()
			start := time.Now().UTC().Add(-time.Minute)
			inst := dnsmessage.MustNewName("Office._ipp._tcp.local.")
			host := dnsmessage.MustNewName("office.local.")
			ingestMDNSRecord(t, cache, ip, host, tc.addr, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 20}}, start)
			ingestMDNSRecord(t, cache, ip, dnsmessage.MustNewName("_ipp._tcp.local."), tc.ptr, &dnsmessage.PTRResource{PTR: inst}, start)
			ingestMDNSRecord(t, cache, ip, inst, tc.srv, &dnsmessage.SRVResource{Port: 631, Target: host}, start)
			ingestMDNSRecord(t, cache, ip, inst, tc.txt, &dnsmessage.TXTResource{TXT: []string{"ty=Office"}}, start)
			ingestMDNSRecord(t, cache, ip, dnsmessage.MustNewName("Office._pdl-datastream._tcp.local."), tc.srv, &dnsmessage.SRVResource{Port: 9101, Target: host}, start)
			original := cache.Snapshot(start)
			original.WSDiscovery[ip] = []WSDiscoveryRecord{{Ports: []int{8080, 9101}}}
			original.UPnP[ip] = []UPnPDevice{{ModelName: "Office", Port: 8181}}
			original.collectPortHints()
			if !slices.Equal(original.PortsByIP[ip], []int{631, 8080}) {
				t.Errorf("full sweep promoted a sink or SSDP port: %v", original.PortsByIP[ip])
			}
			var fp Fingerprinter
			fp.SetCachedDiscovery(original)
			view := fp.Discovery()
			if tc.fresh {
				if view != original || len(view.MDNS[ip]) != 2 {
					t.Error("a fresh sweep should be reused unchanged")
				}
			} else if len(view.MDNS) != 0 || !slices.Equal(view.PortsByIP[ip], []int{8080}) {
				t.Errorf("after the cutoff only the WSD port hint should remain: mDNS=%+v ports=%v", view.MDNS, view.PortsByIP[ip])
			}
			if !isRawPrintSinkPort(9101, view, ip) || len(view.WSDiscovery[ip]) != 1 || len(view.UPnP[ip]) != 1 || len(original.MDNS[ip]) != 2 || !slices.Equal(original.PortsByIP[ip], []int{631, 8080}) {
				t.Error("reuse must preserve guards, other observations, and the original sweep")
			}
		})
	}
}

// TestRawPrintSinkGuard verifies that fixed raw print ports (9100, 515) and
// mDNS-advertised raw print sinks are protected while regular ports remain allowed.
func TestRawPrintSinkGuard(t *testing.T) {
	disc := &LANDiscovery{
		RawPrintIPs: map[string]map[int]struct{}{
			"192.0.2.50": {9101: {}},
		},
	}
	if !isRawPrintSinkPort(9100, nil, "192.0.2.50") {
		t.Fatal("TCP 9100 must always be protected as a raw print sink")
	}
	if !isRawPrintSinkPort(515, nil, "192.0.2.50") {
		t.Fatal("TCP 515 (LPD) must always be protected as a raw print sink")
	}
	if !isRawPrintSinkPort(9101, disc, "192.0.2.50") {
		t.Fatal("mDNS _pdl-datastream advertised port must be protected as a raw print sink")
	}
	if isRawPrintSinkPort(631, disc, "192.0.2.50") {
		t.Fatal("IPP port 631 should not be blocked by raw print sink guard")
	}
}
