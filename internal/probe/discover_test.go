// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package probe

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"testing"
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
			gotTXT = mergeSafeTXT(nil, r.txt)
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
