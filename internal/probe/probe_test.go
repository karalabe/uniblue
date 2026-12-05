// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package probe

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/unifi"
	"github.com/praetorian-inc/nerva/pkg/plugins"
	"golang.org/x/crypto/ssh"
)

// TestSinkPortProtection checks static serial ports and cached printer guards before any dial.
func TestSinkPortProtection(t *testing.T) {
	cl := unifi.Client{IP: "127.0.0.1", IPv6: []string{"FD00:0:0:0::12"}}
	disc := &LANDiscovery{RawPrintIPs: map[string]map[int]struct{}{"fd00::12": {9201: {}}}}
	fp := NewFingerprinter([]int{9201}, 1, time.Second, nil)
	fp.SetCachedDiscovery(disc)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	hp := fp.FingerprintHost(ctx, cl)
	for _, p := range []int{515, 9100, 6638, 6639, 20108, 9201, 9202} {
		want := p != 9202
		if got := hp.IsRawPrintPort(p); got != want {
			t.Errorf("profile guard on %d = %v, want %v", p, got, want)
		}
		if got := isRawPrintSinkPortAny(p, disc, cl.AllIPs()); got != want {
			t.Errorf("discovery guard on %d = %v, want %v", p, got, want)
		}
	}
}

// TestScopedAddressSafety keeps an interface zone from bypassing a guard on the address.
func TestScopedAddressSafety(t *testing.T) {
	const address = "fe80::12"
	cl := unifi.Client{IP: "127.0.0.1", IPv6: []string{address + "%eth0"}}
	disc := &LANDiscovery{RawPrintIPs: map[string]map[int]struct{}{address: {9201: {}}}}
	fp := NewFingerprinter(nil, 1, time.Second, nil)
	fp.SetCachedDiscovery(disc)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !fp.FingerprintHost(ctx, cl).IsRawPrintPort(9201) || !isRawPrintSinkPortAny(9201, disc, cl.AllIPs()) {
		t.Error("scoped alias lost its raw sink guard")
	}
	if got := ClientExclusionReason(cl, map[string]struct{}{address: {}}, nil); got != "Excluded via network.exclude_ips" {
		t.Errorf("scoped alias exclusion = %q", got)
	}
}

// TestLinkLocalSinkGuard verifies that a printer's advertised IPv6 endpoint remains
// protected without treating its link-local source as authoritative on another interface.
func TestLinkLocalSinkGuard(t *testing.T) {
	cache := NewDiscoveryCache()
	now := time.Now()
	ip := net.ParseIP("fd00::50")
	packet := buildMDNSTestPacket("_pdl-datastream._tcp", "Printer", "printer.local", 9103, 120, nil, ip.To16(), nil)
	cache.IngestMDNSPacket(packet, "fe80::50", "eth0", "", now)
	disc := cache.Snapshot(now)
	if records := disc.MDNS[ip.String()]; len(records) != 1 || !records[0].Reflected || records[0].TrustedReflector {
		t.Fatalf("expected an unverified address association, got %+v", records)
	}
	fp := NewFingerprinter([]int{9103}, 1, time.Second, nil)
	fp.SetCachedDiscovery(disc)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		alias     string
		protected bool
	}{{"FD00::50", true}, {"fd00::51", false}} {
		cl := unifi.Client{IPv6: []string{tc.alias}}
		if hp := fp.FingerprintHost(ctx, cl); hp.IsRawPrintPort(9103) != tc.protected || isRawPrintSinkPortAny(9103, disc, cl.AllIPs()) != tc.protected {
			t.Errorf("raw sink on %s: profile %t, discovery %t, want %t", tc.alias, hp.IsRawPrintPort(9103), isRawPrintSinkPortAny(9103, disc, cl.AllIPs()), tc.protected)
		}
	}
}

// TestIncompletePortSweep checks that a silent cutoff or cancellation never completes a sweep.
func TestIncompletePortSweep(t *testing.T) {
	cl := unifi.Client{IP: "127.0.0.1"}
	fp := NewFingerprinter([]int{21001, 21002, 21003, 21004, 21005, 21006, 21007, 21008, 21009}, 1, time.Nanosecond, nil)
	if hp := fp.FingerprintHost(t.Context(), cl); hp.ScannedAt.IsZero() || hp.SweepComplete || hp.AssessmentComplete {
		t.Error("silent cutoff must retain the scan time without completing the assessment")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if hp := fp.FingerprintHost(ctx, cl); hp.ScannedAt.IsZero() || hp.SweepComplete || hp.AssessmentComplete {
		t.Error("cancelled sweep must retain the scan time without completing the assessment")
	}
}

// TestPrinterEvidenceConfirmsRawPort accepts a printer's panel but not a generic web
// title or relayed advertisement. The print guard sends zero bytes in either case.
func TestPrinterEvidenceConfirmsRawPort(t *testing.T) {
	raw, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9100})
	if err != nil {
		t.Skipf("loopback print port unavailable: %v", err)
	}
	defer raw.Close()
	cl := unifi.Client{IP: "127.0.0.1"}
	for _, tc := range []struct {
		title     string
		confirmed bool
	}{
		{"Printer Web Interface", false},
		{"HP Color LaserJet Pro", true},
	} {
		t.Run(tc.title, func(t *testing.T) {
			ln, err := net.Listen("tcp4", net.JoinHostPort(cl.IP, "8081"))
			if err != nil {
				t.Skipf("loopback port unavailable: %v", err)
			}
			srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, "<title>%s</title>", tc.title)
			})}}
			srv.Start()
			defer srv.Close()
			fp := NewFingerprinter([]int{9100, 8081}, 1, time.Second, nil)
			fp.SetCachedDiscovery(&LANDiscovery{MDNS: map[string][]MDNSService{cl.IP: {{Type: "_ipp._tcp", Port: 631, Reflected: true, ResponderIP: "127.0.0.2"}}}})
			hp := fp.FingerprintAll(t.Context(), []unifi.Client{cl})[0]
			if hp.AssessmentComplete != tc.confirmed || slices.Contains(hp.UnassessedPorts, 9100) == tc.confirmed || !slices.Equal(hp.ConnectOnlyPorts, []int{9100}) {
				t.Errorf("complete=%t, connect-only=%v, unassessed=%v", hp.AssessmentComplete, hp.ConnectOnlyPorts, hp.UnassessedPorts)
			}
			raw.SetDeadline(time.Now().Add(time.Second))
			conn, err := raw.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetReadDeadline(time.Now().Add(time.Second))
			if n, err := conn.Read(make([]byte, 1)); n != 0 || err != io.EOF {
				t.Fatalf("print connection: got %d bytes, %v; want immediate EOF", n, err)
			}
			raw.SetDeadline(time.Now().Add(10 * time.Millisecond))
			if extra, err := raw.Accept(); err == nil {
				extra.Close()
				t.Fatal("print listener received a second connection")
			}
		})
	}
}

// TestIPPPrinterCoverage requires a successful model reply whether or not Nerva
// identifies the listener. The IPP client connects to an ephemeral port.
func TestIPPPrinterCoverage(t *testing.T) {
	const ip = "127.0.0.1"
	const ipp = "application/ipp"
	const end = "\x03"
	const model = "\x04\x41\x00\x16printer-make-and-model\x00\x0bAcme Office"
	const localized = "\x04\x35\x00\x16printer-make-and-model\x00\x11\x00\x02en\x00\x0bAcme Office"
	for _, tc := range []struct {
		name, media, attributes string
		status                  uint16
		httpStatus              int
		requestID               byte
		chunked, confirmed      bool
	}{
		{"not found", ipp, end, 0x0406, 200, 1, false, false},
		{"no model", ipp, end, 0, 200, 1, false, false},
		{"printer", ipp, model + end, 0, 200, 1, false, true},
		{"HTTP failure", ipp, model + end, 0, 503, 1, false, false},
		{"wrong request", ipp, model + end, 0, 200, 2, false, false},
		{"wrong content type", "text/html", model + end, 0, 200, 1, false, false},
		{"no end tag", ipp, model, 0, 200, 1, false, false},
		{"model outside printer group", ipp, "\x01" + model[1:] + end, 0, 200, 1, false, false},
		{"truncated model", ipp, model[:len(model)-4] + end, 0, 200, 1, false, false},
		{"chunked printer", ipp, model + end, 0, 200, 1, true, true},
		{"localized model", ipp, localized + end, 0, 200, 1, true, true},
		{"chunked error", ipp, model + end, 0x0406, 200, 1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/ipp/print" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", tc.media)
				w.WriteHeader(tc.httpStatus)
				if tc.chunked {
					w.(http.Flusher).Flush()
				}
				w.Write([]byte{2, 0, byte(tc.status >> 8), byte(tc.status), 0, 0, 0, tc.requestID})
				io.WriteString(w, tc.attributes)
			}))
			defer srv.Close()
			profiles := []HostProfile{{Client: unifi.Client{IP: ip}, ProbeIP: ip, SweepComplete: true, OpenPorts: []int{631, 9100}, ConnectOnlyPorts: []int{9100}, UnassessedPorts: []int{9100}}}
			if !tc.chunked {
				profiles[0].Services = []Service{{Port: 631, Transport: "tcp", Protocol: "ipp", State: ServiceStateObservedProtocol, IP: ip}}
			}
			fp := NewFingerprinter(nil, 1, time.Second, nil)
			fp.httpClient.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != "127.0.0.1:631" {
					t.Errorf("unexpected HTTP destination %s", addr)
					return nil, net.ErrClosed
				}
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			}
			hp := &profiles[0]
			if tc.chunked && !tc.confirmed {
				fp.verifyIPPPrinter(t.Context(), hp, ip, -1)
			} else {
				fp.enrichAlternatePorts(t.Context(), profiles, time.Second)
			}
			hp.updateSweepCoverage()
			if hp.AssessmentComplete != tc.confirmed || slices.Contains(hp.UnassessedPorts, 9100) == tc.confirmed || !slices.Equal(hp.ConnectOnlyPorts, []int{9100}) {
				t.Fatalf("complete=%t, unassessed=%v, connect-only=%v", hp.AssessmentComplete, hp.UnassessedPorts, hp.ConnectOnlyPorts)
			}
			if tc.confirmed && (len(hp.Services) != 1 || hp.Services[0].Title != "Acme Office") {
				t.Errorf("expected one IPP service with the returned model, got %+v", hp.Services)
			}
		})
	}
	t.Run("guarded IPP port", func(t *testing.T) {
		profiles := []HostProfile{{Client: unifi.Client{IP: ip}, ProbeIP: ip, SweepComplete: true,
			OpenPorts: []int{631, 9100}, RawPrintPorts: []int{631}, UnassessedPorts: []int{631, 9100}}}
		fp := NewFingerprinter(nil, 1, time.Second, nil)
		fp.httpClient.Transport.(*http.Transport).DialContext = func(context.Context, string, string) (net.Conn, error) {
			t.Error("attempted IPP on a guarded listener")
			return nil, net.ErrClosed
		}
		fp.enrichAlternatePorts(t.Context(), profiles, time.Second)
		profiles[0].updateSweepCoverage()
		if profiles[0].AssessmentComplete || !slices.Equal(profiles[0].UnassessedPorts, []int{631, 9100}) {
			t.Error("a guarded IPP port cannot confirm raw print coverage")
		}
	})
}

// TestFingerprintHostAndExclusions verifies open port discovery, exclude_ips
// enforcement, and HTTP landing-page title and header extraction.
func TestFingerprintHostAndExclusions(t *testing.T) {
	// Start a local HTTP listener simulating an embedded ventilation web panel.
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "AirFlow-HTTP/1.0")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><head><title>  AirFlow Pro Ventilation  </title></head><body>ok</body></html>`))
	}))
	defer httpSrv.Close()

	_, portStr, err := net.SplitHostPort(httpSrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	openPort, _ := strconv.Atoi(portStr)

	fp := NewFingerprinter([]int{openPort}, 4, 2*time.Second, map[string]struct{}{
		"127.0.0.2": {},
	})

	clients := []unifi.Client{
		{IP: "127.0.0.1", MAC: "aa:bb:cc:dd:ee:01", Hostname: "hvac"},
		{IP: "127.0.0.2", MAC: "aa:bb:cc:dd:ee:02", Hostname: "excluded"},
	}

	profiles := fp.FingerprintAll(context.Background(), clients)
	if len(profiles) != 1 {
		t.Fatalf("got %d profiles, want 1 (excluded IP should be skipped)", len(profiles))
	}
	if !profiles[0].HasPort(openPort) {
		t.Fatalf("expected port %d to be detected open", openPort)
	}

	// Verify HTTP banner extraction helper directly since httptest picks an
	// ephemeral port outside the fixed well-known HTTP port list.
	banner, ok := fp.fetchHTTPBanner(context.Background(), "http", "127.0.0.1", openPort)
	if !ok {
		t.Fatalf("expected HTTP banner to be fetched")
	}
	if banner.StatusCode != 200 || banner.Server != "AirFlow-HTTP/1.0" || banner.Title != "AirFlow Pro Ventilation" {
		t.Fatalf("unexpected banner: %+v", banner)
	}
}

// TestHTTPBannerBodyIncomplete distinguishes a truncated response from a bounded read.
func TestHTTPBannerBodyIncomplete(t *testing.T) {
	for _, tc := range []struct {
		name       string
		body       string
		length     int
		incomplete bool
	}{
		{"truncated response", "<title>Panel", 100, true},
		{"fingerprint limit", strings.Repeat("x", maxHTTPFingerprintBytes+1), maxHTTPFingerprintBytes + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", strconv.Itoa(tc.length))
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()

			fp := NewFingerprinter(nil, 1, 2*time.Second, nil)
			addr := srv.Listener.Addr().(*net.TCPAddr)
			banner, ok := fp.fetchHTTPBanner(t.Context(), "http", addr.IP.String(), addr.Port)
			if !ok || banner.StatusCode != 200 || banner.Title != "" || banner.BodyIncomplete != tc.incomplete {
				t.Fatalf("got banner %+v, ok %t, want HTTP 200 with empty title and BodyIncomplete %t", banner, ok, tc.incomplete)
			}
		})
	}
}

// TestPreviousPortOverlap checks that history does not hide a listener independently
// found in the current scan. An interrupted sweep does not establish a closed port.
func TestPreviousPortOverlap(t *testing.T) {
	addrInUse := syscall.EADDRINUSE
	if runtime.GOOS == "windows" {
		// Winsock reports WSAEADDRINUSE when a listener holds the port
		addrInUse = syscall.Errno(10048)
	}
	cl := unifi.Client{IP: "127.0.0.1"}
	for _, port := range []string{"5900", "5902"} {
		ln, err := net.Listen("tcp4", net.JoinHostPort(cl.IP, port))
		if errors.Is(err, addrInUse) {
			t.Skipf("VNC display port in use: %v", err)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
	}
	fp := NewFingerprinter([]int{5900}, 1, 50*time.Millisecond, nil)
	for _, hints := range [][]int{nil, {5902}} {
		fp.CheckPortHints = map[string][]int{cl.IP: hints}
		if hp := fp.FingerprintHost(t.Context(), cl); !hp.HasPort(5902) {
			t.Fatalf("history %v hid an independently observed port: %v", hints, hp.OpenPorts)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	fp.CheckPortHints[cl.IP] = []int{5900, 8090}
	hp := fp.FingerprintHost(ctx, cl)
	if !hp.UnverifiedTCPPorts[5900] || !hp.UnverifiedTCPPorts[8090] {
		t.Fatalf("unvisited stored ports were resolved: %v", hp.UnverifiedTCPPorts)
	}
}

// TestActiveProbeOptOut counts connections and bytes on a protected web port
// while a second listener on the host completes normal TLS fingerprinting.
func TestActiveProbeOptOut(t *testing.T) {
	var ln net.Listener
	// Prefer a port that normally gets a dedicated HTTP banner request.
	for _, p := range []string{"8081", "8123", "8000", "8080", "0"} {
		var err error
		ln, err = net.Listen("tcp", net.JoinHostPort("127.0.0.1", p))
		if err == nil {
			break
		}
	}
	if ln == nil {
		t.Fatal("could not listen on loopback")
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	var connections, bytesRead int
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connections++
			c.SetReadDeadline(time.Now().Add(time.Second))
			var b [1]byte
			n, _ := c.Read(b[:])
			bytesRead += n
			c.Close()
		}
	}()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	sibling := srv.Listener.Addr().(*net.TCPAddr).Port
	fp := NewFingerprinter([]int{port, sibling}, 1, time.Second, nil)
	fp.SetProbeOptOuts(func(unifi.Client) []ProbeOptOut {
		return []ProbeOptOut{
			{Transport: " UDP ", Port: port, Mode: ProbeOptOutSkipActiveProbe},
			{Transport: " TCP ", Port: port, Mode: " SKIP-ACTIVE-PROBE "},
			{Port: port, Mode: ProbeOptOutSkipSSHAuth},
			{Port: sibling, Mode: "invalid"}, {Port: 65536, Mode: ProbeOptOutSkipActiveProbe},
		}
	})
	hp := fp.FingerprintAll(t.Context(), []unifi.Client{{IP: "127.0.0.1"}})[0]
	ln.Close()
	<-done
	if connections != 1 || bytesRead != 0 || !hp.HasPort(port) || len(hp.ConnectOnlyPorts) != 0 || len(hp.RawPrintPorts) != 0 {
		t.Fatalf("protected port %d: connections %d, bytes %d, profile %+v", port, connections, bytesRead, hp)
	}
	if !slices.ContainsFunc(hp.Services, func(s Service) bool { return s.Port == sibling && s.TLS }) {
		t.Fatalf("missing sibling TLS observation on port %d: %+v", sibling, hp.Services)
	}
	want := []ProbeOptOut{{"tcp", port, ProbeOptOutSkipActiveProbe}, {"udp", port, ProbeOptOutSkipActiveProbe}}
	if !slices.Equal(hp.ProbeOptOuts, want) {
		t.Fatalf("profile opt-outs = %+v, want %+v", hp.ProbeOptOuts, want)
	}
	clone := hp.Clone()
	clone.ProbeOptOuts[0] = ProbeOptOut{"", port, ProbeOptOutSkipSSHAuth}
	clone.ProbeOptOuts = append(clone.ProbeOptOuts, ProbeOptOut{" TCP ", port, ProbeOptOutSkipActiveProbe})
	if !clone.IsActiveProbeOptedOut(" TcP ", port) || hp.ProbeOptOuts[0].Transport != "tcp" {
		t.Fatal("cloned or duplicate restrictions changed the effective policy")
	}
	if coverage := ComputeServiceCoverage([]HostProfile{hp, clone}); coverage.ProbeOptOutPorts != 4 || coverage.ConnectOnlyPorts != 0 {
		t.Fatalf("coverage counted duplicate restrictions or sink ports: %+v", coverage)
	}
}

// TestShouldKeepNervaFindingFiltersSyntheticHTTPAnonAccess verifies that
// Nerva's synthetic HTTP product-detection anon-access notices are dropped while
// real protocol misconfigurations (such as SMBv1) are kept.
func TestShouldKeepNervaFindingFiltersSyntheticHTTPAnonAccess(t *testing.T) {
	// Synthetic HTTP fingerprinter finding emitted on public /api/health or /login must be dropped.
	synthetic := plugins.SecurityFinding{
		ID:       "grafana:10.0.0-anon-access",
		Severity: plugins.SeverityMedium,
		Evidence: "Successfully queried endpoint without credentials",
	}
	if shouldKeepNervaFinding(synthetic) {
		t.Fatal("expected synthetic HTTP *-anon-access finding to be filtered out")
	}

	// Real verified protocol findings must be retained.
	for _, realFinding := range []plugins.SecurityFinding{
		{ID: "smb-v1-enabled", Severity: plugins.SeverityMedium, Evidence: "SMBv1 negotiate response received"},
		{ID: "ftp-anon-access", Severity: plugins.SeverityHigh, Evidence: "230 Anonymous login ok"},
		{ID: "tls-certificate-expired", Severity: plugins.SeverityLow, Evidence: "expired=2023-01-01"},
	} {
		if !shouldKeepNervaFinding(realFinding) {
			t.Fatalf("expected genuine finding %q to be kept", realFinding.ID)
		}
	}
}

// TestFingerprintingReportsPerPortProgress verifies that Nerva service
// identification and alternate-port fallback emit monotonic per-port progress
// updates naming the active host and port.
func TestFingerprintingReportsPerPortProgress(t *testing.T) {
	// Start an alternate-port SSH banner listener so both Nerva FastMode and the
	// unclassified-port fallback run and emit progress updates.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.9\r\n"))
				time.Sleep(50 * time.Millisecond)
			}(conn)
		}
	}()

	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	altPort, _ := strconv.Atoi(portStr)

	type progressEvent struct {
		phase string
		done  int
		total int
		host  string
	}
	var (
		mu     sync.Mutex
		events []progressEvent
	)
	fp := NewFingerprinter([]int{altPort}, 4, time.Second, nil)
	fp.SetProgressFunc(func(phase string, done, total int, host string) {
		mu.Lock()
		events = append(events, progressEvent{phase: phase, done: done, total: total, host: host})
		mu.Unlock()
	})

	profiles := fp.FingerprintAll(context.Background(), []unifi.Client{
		{IP: "127.0.0.1", MAC: "aa:bb:cc:dd:ee:09", Name: "Lab Box"},
	})
	if len(profiles) != 1 || !profiles[0].HasPort(altPort) {
		t.Fatalf("expected open port %d on Lab Box, got %+v", altPort, profiles)
	}

	mu.Lock()
	defer mu.Unlock()
	wantHostPort := "Lab Box:" + portStr
	sawFPStart, sawFPComplete, sawFBComplete := false, false, false
	lastDone := make(map[string]int)
	for _, ev := range events {
		if prev, ok := lastDone[ev.phase]; ok && ev.done < prev {
			t.Fatalf("phase %q progress went backwards: %d -> %d (%+v)", ev.phase, prev, ev.done, events)
		}
		lastDone[ev.phase] = ev.done
		switch ev.phase {
		case "fingerprinting":
			if ev.done == 0 && ev.total == 1 {
				sawFPStart = true
			}
			if ev.done == 1 && ev.total == 1 && strings.HasPrefix(ev.host, wantHostPort) {
				sawFPComplete = true
			}
		case "fingerprinting-fallback":
			if ev.done == 1 && ev.total == 1 && strings.HasPrefix(ev.host, wantHostPort) {
				sawFBComplete = true
			}
		}
	}
	if !sawFPStart || !sawFPComplete {
		t.Fatalf("expected fingerprinting start and completion for %q, got %+v", wantHostPort, events)
	}
	if !sawFBComplete {
		t.Fatalf("expected fingerprinting-fallback completion for %q, got %+v", wantHostPort, events)
	}
}

// TestSMBNegotiationOnly captures every byte the client sends through connection close.
func TestSMBNegotiationOnly(t *testing.T) {
	for _, tc := range []struct {
		dialect   uint16
		name      string
		encrypted bool
	}{
		{0x0202, "2.0.2", false}, {0x0210, "2.1", false}, {0x0300, "3.0", true}, {0x0302, "3.0.2", true}, {0x0311, "3.1.1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			done := make(chan *SMBInfo, 1)
			go func() { info := negotiateSMB(client, time.Second); client.Close(); done <- info }()
			var frame [4]byte
			if _, err := io.ReadFull(server, frame[:]); err != nil {
				t.Fatal(err)
			}
			size := binary.BigEndian.Uint32(frame[:])
			if size < 110 || size > 512 {
				t.Fatalf("request length %d", size)
			}
			msg := make([]byte, size)
			if _, err := io.ReadFull(server, msg); err != nil {
				t.Fatal(err)
			}
			le := binary.LittleEndian
			if string(msg[:4]) != "\xfeSMB" || le.Uint16(msg[12:]) != 0 || le.Uint32(msg[20:]) != 0 || le.Uint16(msg[64:]) != 36 || le.Uint16(msg[66:]) != 5 {
				t.Fatal("expected a single standalone SMB2 NEGOTIATE")
			}
			reply := make([]byte, 4+128)
			b := reply[4:]
			copy(b, msg[:6])
			le.PutUint32(b[16:], 1)
			le.PutUint16(b[64:], 65)
			le.PutUint16(b[66:], 3)
			le.PutUint16(b[68:], tc.dialect)
			le.PutUint32(b[88:], 0x40)
			if tc.dialect == 0x0311 {
				le.PutUint32(b[88:], 0)
				le.PutUint32(b[124:], 128)
				le.PutUint16(b[70:], 1)
				// Reply with AES-128-GCM (cipher ID 2) to verify non-CCM SMB 3.1.1 servers.
				reply = append(reply, 2, 0, 4, 0, 0, 0, 0, 0, 1, 0, 2, 0)
			}
			binary.BigEndian.PutUint32(reply, uint32(len(reply)-4))
			if _, err := server.Write(reply); err != nil {
				t.Fatal(err)
			}
			if extra, err := io.ReadAll(server); err != nil || len(extra) != 0 {
				t.Fatalf("unexpected follow-up %x (%v)", extra, err)
			}
			info := <-done
			if info == nil || info.Dialect != tc.name || !info.SigningEnabled || !info.SigningRequired || info.EncryptionSupported != tc.encrypted {
				t.Fatal(info)
			}
		})
	}
}

// TestSSHHostKeysBeforeAuth checks key reuse and rotation without contacting an authentication handler.
func TestSSHHostKeysBeforeAuth(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	var auth atomic.Int32
	cfg := &ssh.ServerConfig{ServerVersion: "SSH-2.0-local_fixture", NoClientAuth: true,
		AuthLogCallback: func(ssh.ConnMetadata, string, error) { auth.Add(1) }}
	cfg.AddHostKey(signer)
	var profiles []HostProfile
	for _, mac := range []string{"02:00:00:00:00:11", "02:00:00:00:00:12"} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err == nil {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(3 * time.Second))
				_, _, _, err = ssh.NewServerConn(conn, cfg)
			}
			done <- err
		}()
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		info := observeSSH(conn, port, time.Second)
		conn.Close()
		ln.Close()
		if err := <-done; err == nil {
			t.Fatal("SSH session was established")
		}
		if info == nil || info.Port != port || info.Banner != cfg.ServerVersion || info.HostKeyType != ssh.KeyAlgoED25519 || info.HostKeyFingerprint != ssh.FingerprintSHA256(signer.PublicKey()) {
			t.Fatalf("wrong SSH observation: %+v", info)
		}
		profiles = append(profiles, HostProfile{Client: unifi.Client{MAC: mac}, SSH: info})
	}
	if auth.Load() != 0 {
		t.Fatalf("%d authentication attempts", auth.Load())
	}
	key := profiles[0].Client.MAC + "/" + strconv.Itoa(profiles[0].SSH.Port)
	previous := map[string]string{key: "older fingerprint"}
	next := CompareSSHHostKeys(profiles, previous)
	if !profiles[0].SSH.SharedHostKey || !profiles[1].SSH.SharedHostKey || !profiles[0].SSH.HostKeyChanged || profiles[1].SSH.HostKeyChanged ||
		next[key] != "older fingerprint" || previous[key] != "older fingerprint" {
		t.Fatalf("incorrect key comparison: %+v", next)
	}
}

// TestSSHKeyAuditSafetyAndPrivacy verifies private-key refusal, ephemeral
// canary rejection, hard per-host probe cap, RSA SHA-2 negotiation, and that
// accepted key maps are never serialized into JSON/webhook payloads.
func TestSSHKeyAuditSafetyAndPrivacy(t *testing.T) {
	dir := t.TempDir()
	privFile := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(privFile, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSSHPublicKeys([]string{privFile}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "private key") {
		t.Fatalf("expected private key file to be refused, got %v", err)
	}

	// Generate an RSA key and an Ed25519 key to load from .pub files.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub, err := ssh.NewPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	edPubRaw, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, err := ssh.NewPublicKey(edPubRaw)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "audit.pub")
	if err := os.WriteFile(pubPath, append(ssh.MarshalAuthorizedKey(rsaPub), ssh.MarshalAuthorizedKey(edPub)...), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadSSHPublicKeys([]string{pubPath})
	if err != nil || len(loaded) != 2 {
		t.Fatalf("LoadSSHPublicKeys failed: %v %+v", err, loaded)
	}

	// Host key for local test SSH servers.
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	hostFP := ssh.FingerprintSHA256(hostSigner.PublicKey())

	startServer := func(t *testing.T, acceptAll bool, acceptedFP string, attempts *atomic.Int32) string {
		t.Helper()
		cfg := &ssh.ServerConfig{
			ServerVersion: "SSH-2.0-local_audit",
			PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
				attempts.Add(1)
				if acceptAll || ssh.FingerprintSHA256(key) == acceptedFP {
					return &ssh.Permissions{}, nil
				}
				return nil, fmt.Errorf("rejected")
			},
		}
		cfg.AddHostKey(hostSigner)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(2 * time.Second))
					_, _, _, _ = ssh.NewServerConn(c, cfg)
				}(conn)
			}
		}()
		return ln.Addr().String()
	}

	// 1. Canary false positive on SECOND username: must still discard all positives.
	var canaryConns atomic.Int32
	canaryCfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-local_audit",
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if conn.User() == "bob" {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("rejected")
		},
	}
	canaryCfg.AddHostKey(hostSigner)
	canaryLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { canaryLn.Close() })
	go func() {
		for {
			conn, err := canaryLn.Accept()
			if err != nil {
				return
			}
			canaryConns.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_, _, _, _ = ssh.NewServerConn(c, canaryCfg)
			}(conn)
		}
	}()
	canaryInfo := &SSHInfo{Port: 22, HostKeyFingerprint: hostFP}
	AuditSSHKeys(context.Background(), canaryLn.Addr().String(), loaded[:1], []string{"alice", "bob"}, 3, 2*time.Second, canaryInfo)
	if !canaryInfo.CanaryFalsePositive || len(canaryInfo.AcceptedKeys) != 0 {
		t.Fatalf("per-username canary PK_OK must discard positives: %+v", canaryInfo)
	}

	// 2. Normal server accepting only rsaPub: negotiates rsa-sha2-512/256, respects
	//    strict <= 3 total connection cap (including canary), refuses to run when
	//    HostKeyChanged is set, and never leaks AcceptedKeys into JSON.
	var normalConns atomic.Int32
	rsaFP := ssh.FingerprintSHA256(rsaPub)
	normalAddr := startServer(t, false, rsaFP, &normalConns)
	changedInfo := &SSHInfo{Port: 22, HostKeyFingerprint: hostFP, HostKeyChanged: true}
	AuditSSHKeys(context.Background(), normalAddr, loaded, []string{"alice"}, 3, 2*time.Second, changedInfo)
	if normalConns.Load() != 0 {
		t.Fatalf("changed host key must block audit before connecting, got %d callbacks", normalConns.Load())
	}

	info := &SSHInfo{Port: 22, HostKeyFingerprint: hostFP}
	AuditSSHKeys(context.Background(), normalAddr, loaded, []string{"alice", "bob", "charlie", "dave"}, 3, 2*time.Second, info)
	if info.CanaryFalsePositive || len(info.AcceptedKeys) == 0 {
		t.Fatalf("expected accepted RSA key(s) within cap=3, got %+v", info)
	}
	got := info.AcceptedKeys[0]
	if got.Fingerprint != rsaFP || (got.Algorithm != ssh.KeyAlgoRSASHA512 && got.Algorithm != ssh.KeyAlgoRSASHA256) {
		t.Fatalf("expected RSA SHA-2 PK_OK, got %+v", got)
	}
	rawJSON, err := json.Marshal(HostProfile{Client: unifi.Client{IP: "192.0.2.5"}, SSH: info})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawJSON), rsaFP) || strings.Contains(string(rawJSON), "alice") || strings.Contains(string(rawJSON), "accepted_keys") {
		t.Fatalf("SSH key map leaked into serialized JSON: %s", rawJSON)
	}

	// 3. SMBv1 read-only NEGOTIATE (including signing flags) and malformed/valid SSH KEXINIT parsing.
	c1, s1 := net.Pipe()
	go func() {
		defer s1.Close()
		var hdr [4]byte
		if _, err := io.ReadFull(s1, hdr[:]); err != nil {
			return
		}
		req := make([]byte, binary.BigEndian.Uint32(hdr[:]))
		_, _ = io.ReadFull(s1, req)
		resp := make([]byte, 4+36)
		binary.BigEndian.PutUint32(resp[:4], 36)
		copy(resp[4:8], "\xffSMB")
		resp[8] = 0x72
		resp[36] = 17   // WordCount=17 (NT LM 0.12)
		resp[39] = 0x0c // Signing enabled (0x04) + signing required (0x08)
		_, _ = s1.Write(resp)
	}()
	v1OK, v1SignEn, v1SignReq := negotiateSMBv1(c1, time.Second)
	c1.Close()
	if !v1OK || !v1SignEn || !v1SignReq {
		t.Fatalf("expected negotiateSMBv1 to detect SMBv1 + signing required, got ok=%v en=%v req=%v", v1OK, v1SignEn, v1SignReq)
	}

	// Malformed KEXINIT with large padLen (4+pktLen-padLen < 22) must never panic.
	malformed := make([]byte, 24)
	binary.BigEndian.PutUint32(malformed[:4], 20)
	malformed[4] = 18
	malformed[5] = 20
	if wk, wc, wm := parseServerKexInit(malformed); len(wk)+len(wc)+len(wm) != 0 {
		t.Fatalf("malformed KEXINIT should return empty, got %v %v %v", wk, wc, wm)
	}

	// Build a minimal unencrypted SSH_MSG_KEXINIT packet advertising weak algorithms.
	var payload []byte
	payload = append(payload, 20)
	payload = append(payload, make([]byte, 16)...)
	for _, list := range []string{"diffie-hellman-group1-sha1", "ssh-ed25519", "aes128-cbc", "aes128-cbc", "hmac-sha1", "hmac-sha1"} {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(list)))
		payload = append(payload, l[:]...)
		payload = append(payload, list...)
	}
	pkt := make([]byte, 4+1+len(payload)+4)
	binary.BigEndian.PutUint32(pkt[:4], uint32(1+len(payload)+4))
	pkt[4] = 4
	copy(pkt[5:], payload)
	wk, wc, wm := parseServerKexInit(pkt)
	if len(wk) != 1 || len(wc) != 1 || len(wm) != 1 {
		t.Fatalf("expected weak kex/cipher/mac from KEXINIT, got kex=%v cipher=%v mac=%v", wk, wc, wm)
	}
}

// TestSSHAuthDiscovery counts wire requests across scans, including after key rotation.
func TestSSHAuthDiscovery(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var current atomic.Pointer[ssh.ServerConfig]
	var none, other atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(time.Second))
				ssh.NewServerConn(conn, current.Load())
			}()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	cl := unifi.Client{ID: "fixture", IP: "127.0.0.1"}
	cache := new(SSHKeyAuditCache)
	scan := func(disable bool, infra bool) *SSHInfo {
		fp := NewFingerprinter([]int{port}, 1, time.Second, nil)
		fp.SetAuditedSSHHostKeys(cache)
		fp.DisableSSHAuthProbe = disable
		if infra {
			fp.SetInfrastructure([]unifi.Device{{IP: cl.IP}})
		}
		fp.SetCachedDiscovery(&LANDiscovery{MDNS: map[string][]MDNSService{cl.IP: {{Type: "_ssh._tcp", TargetIPs: []string{cl.IP}, Port: port}}}})
		hp := fp.FingerprintHost(context.Background(), cl)
		return hp.SSH
	}
	for i, method := range []string{"publickey", "password", "keyboard-interactive", "none"} {
		cfg := &ssh.ServerConfig{AuthLogCallback: func(_ ssh.ConnMetadata, m string, _ error) {
			if m == "none" {
				none.Add(1)
			} else {
				other.Add(1)
			}
		}}
		switch method {
		case "none":
			cfg.NoClientAuth = true
		case "publickey":
			cfg.PublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, fmt.Errorf("denied") }
		case "password":
			cfg.PasswordCallback = func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, fmt.Errorf("denied") }
		case "keyboard-interactive":
			cfg.KeyboardInteractiveCallback = func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
				return nil, fmt.Errorf("denied")
			}
		}
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		cfg.AddHostKey(signer)
		current.Store(cfg)
		scan(true, false)
		scan(false, true)
		if none.Load() != int32(i) {
			t.Fatal("disabled or infrastructure scan queried auth")
		}
		for range 2 {
			got := scan(false, false)
			if got.NoneAuthAccepted != (method == "none") || (method != "none" && !slices.Equal(got.AuthMethods, []string{method})) {
				t.Fatalf("%s: %+v", method, got)
			}
		}
		if none.Load() != int32(i+1) || other.Load() != 0 {
			t.Fatalf("%s: none=%d other=%d", method, none.Load(), other.Load())
		}
	}
}

// TestSSHAuthOptOut checks both SSH discovery paths at the authentication handler.
func TestSSHAuthOptOut(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	const banner = "SSH-2.0-optout_fixture"
	listen := func(requests *atomic.Int32) int {
		t.Helper()
		cfg := &ssh.ServerConfig{
			Config:        ssh.Config{MACs: []string{"hmac-sha2-256", "hmac-sha1"}},
			ServerVersion: banner, NoClientAuth: true,
			AuthLogCallback: func(ssh.ConnMetadata, string, error) { requests.Add(1) },
		}
		cfg.AddHostKey(signer)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.SetDeadline(time.Now().Add(time.Second))
				ssh.NewServerConn(c, cfg)
				c.Close()
			}
		}()
		t.Cleanup(func() { ln.Close(); <-done })
		return ln.Addr().(*net.TCPAddr).Port
	}
	var restricted, sibling atomic.Int32
	port, siblingPort := listen(&restricted), listen(&sibling)
	cl := unifi.Client{ID: "fixture", IP: "127.0.0.1"}
	hostKey := ssh.FingerprintSHA256(signer.PublicKey())
	configure := func(p int, advertised bool) *Fingerprinter {
		fp := NewFingerprinter([]int{p}, 1, time.Second, nil)
		fp.SetProbeOptOuts(func(unifi.Client) []ProbeOptOut {
			return []ProbeOptOut{{Port: port, Mode: ProbeOptOutSkipSSHAuth}}
		})
		if advertised {
			fp.SetCachedDiscovery(&LANDiscovery{MDNS: map[string][]MDNSService{
				cl.IP: {{Type: "_ssh._tcp", Port: p, TargetIPs: []string{cl.IP}}},
			}})
		}
		enabled := true
		fp.sshKeyAudit = &config.SSHKeyAuditConfig{Enabled: &enabled, Usernames: []string{"fixture"}}
		fp.sshAuditKeys = []SSHPublicKey{{Key: signer.PublicKey(), Fingerprint: hostKey}}
		return fp
	}
	for _, advertised := range []bool{false, true} {
		fp := configure(port, advertised)
		baseline := sshBaselineKey(HostProfile{Client: cl}, port)
		if advertised {
			// A previous unrestricted scan's evidence must stay in the cache.
			addr := net.JoinHostPort(cl.IP, strconv.Itoa(port))
			fp.auditedSSHHosts.entries = map[sshAuditListener]*SSHKeyAuditCacheEntry{{baseline, addr}: {
				methodsQueried: true, keysAudited: true, expiresAt: time.Now().Add(time.Hour),
				result: SSHInfo{HostKeyFingerprint: hostKey, NoneAuthAccepted: true,
					AuthMethods: []string{"publickey"}, AcceptedKeys: []SSHAcceptedKey{{Username: "fixture"}}},
			}}
		}
		fp.SetProgressFunc(func(phase string, _, _ int, _ string) {
			if phase == "fingerprinting" {
				t.Error("opted-out SSH listener was sent to Nerva")
			}
		})
		hp := fp.FingerprintAll(t.Context(), []unifi.Client{cl})[0]
		s := hp.SSH
		if s == nil || hp.SSHBanner != banner || s.HostKeyFingerprint != hostKey || !slices.Contains(s.WeakMACs, "hmac-sha1") ||
			len(s.AuthMethods) != 0 || s.NoneAuthAccepted || len(s.AcceptedKeys) != 0 || restricted.Load() != 0 {
			t.Fatalf("advertised=%t: SSH %+v, authentication requests %d", advertised, s, restricted.Load())
		}
		fp.SetPreviousSSHHostKeys(map[string]string{baseline: "previous key"})
		fp.auditSSH(t.Context(), &hp)
		if !s.HostKeyChanged || restricted.Load() != 0 {
			t.Fatal("host-key rotation was not recorded locally")
		}
	}
	fp := configure(siblingPort, true)
	fp.SetHostPortHints(map[string][]int{cl.IP: {port}})
	hp := fp.FingerprintAll(t.Context(), []unifi.Client{cl})[0]
	if !hp.HasPort(port) || restricted.Load() != 0 || hp.SSH == nil || hp.SSH.Port != siblingPort ||
		!hp.SSH.NoneAuthAccepted || len(hp.SSH.AcceptedKeys) == 0 || sibling.Load() == 0 {
		t.Fatalf("sibling SSH audit: %+v, authentication requests %d", hp.SSH, sibling.Load())
	}

	// Verify skip-active-probe on an advertised SSH port writes zero bytes (not even SSH KEX).
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rawPort := rawLn.Addr().(*net.TCPAddr).Port
	var rawBytes atomic.Int32
	rawDone := make(chan struct{})
	go func() {
		defer close(rawDone)
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			var b [1]byte
			if n, _ := c.Read(b[:]); n > 0 {
				rawBytes.Add(int32(n))
			}
			_ = c.Close()
		}
	}()
	rawFP := NewFingerprinter([]int{rawPort}, 1, time.Second, nil)
	rawFP.SetCachedDiscovery(&LANDiscovery{MDNS: map[string][]MDNSService{
		cl.IP: {{Type: "_ssh._tcp", Port: rawPort, TargetIPs: []string{cl.IP}}},
	}})
	rawFP.SetProbeOptOuts(func(unifi.Client) []ProbeOptOut {
		return []ProbeOptOut{{Transport: "tcp", Port: rawPort, Mode: ProbeOptOutSkipActiveProbe}}
	})
	rawHP := rawFP.FingerprintAll(t.Context(), []unifi.Client{cl})[0]
	_ = rawLn.Close()
	<-rawDone
	if !rawHP.HasPort(rawPort) || rawHP.SSH != nil || rawBytes.Load() != 0 {
		t.Fatalf("skip-active-probe SSH listener sent %d bytes (SSH=%+v)", rawBytes.Load(), rawHP.SSH)
	}
}

// TestSSHKeyAuditCacheRetention checks that departed listeners cannot grow the cache
// indefinitely or outlive their cooldown under continuing scans.
func TestSSHKeyAuditCacheRetention(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fp := NewFingerprinter(nil, 1, time.Second, nil)
		enabled := true
		// An empty username list yields no audit evidence without contacting a device
		fp.sshKeyAudit = &config.SSHKeyAuditConfig{Enabled: &enabled}
		fp.sshAuditKeys = []SSHPublicKey{{}}
		scan := func(id string) {
			hp := HostProfile{Client: unifi.Client{ID: id}, ProbeIP: "127.0.0.1", SSH: &SSHInfo{HostKeyFingerprint: "observed"}}
			fp.auditSSH(t.Context(), &hp)
		}
		for i := range 4097 {
			scan(strconv.Itoa(i))
		}
		if n := len(fp.auditedSSHHosts.entries); n != 4096 {
			t.Fatalf("retained %d listener cooldowns, want 4096", n)
		}
		time.Sleep(6 * time.Minute)
		scan("current")
		if n := len(fp.auditedSSHHosts.entries); n != 1 {
			t.Fatalf("retained %d listeners after their cooldown, want only the current one", n)
		}
	})
}

// auditTestConn records transport closure without performing an SSH handshake.
type auditTestConn struct {
	ssh.Conn
	closed bool
}

// Close records that the client closes the transport.
func (c *auditTestConn) Close() error { c.closed = true; return nil }

// Wait returns immediately because the fixture has no transport goroutines.
func (c *auditTestConn) Wait() error { return nil }

// TestSSHProbeConnOwnership checks that closing the transport drains pending global requests.
func TestSSHProbeConnOwnership(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := new(auditTestConn)
		chans, reqs := make(chan ssh.NewChannel), make(chan *ssh.Request, 1)
		reqs <- &ssh.Request{Type: "keepalive"}
		close(chans)
		close(reqs)
		if err := closeSSHProbeConn(conn, chans, reqs, nil); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if !conn.closed || len(reqs) != 0 {
			t.Fatalf("transport closed=%t, pending requests=%d", conn.closed, len(reqs))
		}
	})
}

// TestSSHAuthCacheLifetime exercises one listener through a drop, a retry and a policy change.
func TestSSHAuthCacheLifetime(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	hostFP := ssh.FingerprintSHA256(signer.PublicKey())
	var connects, requests atomic.Int32
	cancelled, cancel := context.WithCancel(context.Background())
	defer cancel()
	var drop, allowNone, cancelOnReply, limitAudit atomic.Bool
	drop.Store(true)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connects.Add(1)
			if drop.Load() {
				c.Close()
				continue
			}
			cfg := &ssh.ServerConfig{
				NoClientAuth:     allowNone.Load(),
				PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, fmt.Errorf("denied") },
				AuthLogCallback: func(_ ssh.ConnMetadata, method string, _ error) {
					if method == "none" {
						requests.Add(1)
						if cancelOnReply.Load() {
							cancel()
						}
					}
				}}
			if limitAudit.Load() {
				cfg.PublicKeyCallback = func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
					if ssh.FingerprintSHA256(key) == hostFP {
						// Accept the fixture key, then refuse the next connection in this audit.
						drop.Store(true)
						return &ssh.Permissions{}, nil
					}
					return nil, fmt.Errorf("denied")
				}
			}
			cfg.AddHostKey(signer)
			c.SetDeadline(time.Now().Add(time.Second))
			ssh.NewServerConn(c, cfg)
			c.Close()
		}
	}()
	cache := new(SSHKeyAuditCache)
	port := ln.Addr().(*net.TCPAddr).Port
	scan := func(ctx context.Context, ip string) *SSHInfo {
		fp := NewFingerprinter(nil, 1, time.Second, nil)
		fp.SetAuditedSSHHostKeys(cache)
		hp := HostProfile{Client: unifi.Client{ID: "fixture"}, ProbeIP: ip, SSH: &SSHInfo{HostKeyFingerprint: hostFP, Port: port}}
		fp.auditSSH(ctx, &hp)
		return hp.SSH
	}
	ctx := context.Background()
	const ip = "127.0.0.1"
	scan(ctx, ip)
	entry := cache.entries[sshAuditListener{"fixture/" + strconv.Itoa(port), net.JoinHostPort(ip, strconv.Itoa(port))}]
	if entry == nil || entry.methodsQueried || !entry.retryAfter.After(time.Now()) {
		t.Fatal("drop recorded as a completed answer")
	}
	drop.Store(false)
	scan(ctx, ip)
	if connects.Load() != 1 {
		t.Fatal("rapid rescan retried dropped connection")
	}
	entry.retryAfter = time.Now().Add(-time.Second)
	if got := scan(ctx, ip); !slices.Equal(got.AuthMethods, []string{"password"}) || !entry.methodsQueried || !entry.retryAfter.IsZero() {
		t.Fatal(got)
	}
	allowNone.Store(true)
	if got := scan(ctx, ip); got.NoneAuthAccepted || requests.Load() != 1 {
		t.Fatal("fresh answer re-queried")
	}
	if ttl := time.Until(entry.expiresAt); ttl < 59*time.Minute || ttl > time.Hour {
		t.Fatal(ttl)
	}
	entry.expiresAt = time.Now().Add(-time.Second)
	if got := scan(ctx, ip); !got.NoneAuthAccepted || len(got.AuthMethods) != 0 || requests.Load() != 2 {
		t.Fatal("stale authentication policy", got)
	}
	// The same host and port on IPv6 have no listening server or cached IPv4 answer.
	if got := scan(ctx, "::1"); got.NoneAuthAccepted || len(got.AuthMethods) > 0 {
		t.Fatal(got)
	}
	for _, v := range cache.entries {
		if v != entry && (v.methodsQueried || !v.retryAfter.After(time.Now())) {
			t.Error("dial error should back off")
		}
	}
	if count := len(cache.entries); count != 2 {
		t.Fatal("listener cache entries", count)
	}
	drop.Store(true)
	entry.expiresAt = time.Now().Add(-time.Second)
	before := connects.Load()
	for range 2 {
		if got := scan(ctx, ip); got.NoneAuthAccepted || connects.Load() != before+1 {
			t.Fatal("failed refresh replayed an expired answer or retried during cooldown", got)
		}
	}
	if ttl := time.Until(entry.retryAfter); ttl < 4*time.Minute || ttl > 5*time.Minute {
		t.Fatal("retry cooldown", ttl)
	}
	drop.Store(false)
	allowNone.Store(false)
	cancelOnReply.Store(true)
	entry.retryAfter = time.Time{}
	if got := scan(cancelled, ip); got.NoneAuthAccepted || len(got.AuthMethods) != 0 || !entry.retryAfter.IsZero() || requests.Load() != 3 {
		t.Fatal("cancelled reply was cached", got)
	}
	cancelOnReply.Store(false)
	allowNone.Store(true)
	// A configured key audit performs its own initial none request. Both scanners
	// must use that answer without opening a second method-discovery connection.
	enabled := true
	audit := func(users ...string) *SSHInfo {
		fp := NewFingerprinter(nil, 1, time.Second, nil)
		fp.SetAuditedSSHHostKeys(cache)
		fp.sshKeyAudit = &config.SSHKeyAuditConfig{Enabled: &enabled, Usernames: users}
		fp.sshAuditKeys = []SSHPublicKey{{Key: signer.PublicKey(), Fingerprint: hostFP}}
		hp := HostProfile{Client: unifi.Client{ID: "fixture"}, ProbeIP: ip, SSH: &SSHInfo{HostKeyFingerprint: hostFP, Port: port}}
		fp.auditSSH(ctx, &hp)
		return hp.SSH
	}
	for range 2 {
		if got := audit("fixture"); !got.NoneAuthAccepted || requests.Load() != 4 || !entry.keysAudited {
			t.Fatal("key audit repeated the none request", got)
		}
	}
	allowNone.Store(false)
	limitAudit.Store(true)
	entry.expiresAt = time.Now().Add(-time.Second)
	before = connects.Load()
	for range 2 {
		got := audit("fixture", "second")
		if !got.BruteForceProtected || len(got.AcceptedKeys) != 1 || got.AcceptedKeys[0].Fingerprint != hostFP || connects.Load() != before+2 {
			t.Fatal("rate-limited audit lost its partial answer or retried", got)
		}
	}
	if ttl := time.Until(entry.expiresAt); ttl < 59*time.Minute || ttl > time.Hour {
		t.Fatal("rate-limited audit TTL", ttl)
	}

	// Complete a single-user audit before taking the listener offline.
	drop.Store(false)
	entry.expiresAt = time.Time{}
	cached := audit("fixture")
	if cached.BruteForceProtected || len(cached.AcceptedKeys) != 1 || cached.AcceptedKeys[0].Fingerprint != hostFP || !slices.Contains(cached.AuthMethods, "publickey") {
		t.Fatal("expected an accepted key and advertised methods", cached)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	entry.expiresAt = time.Time{}
	start := time.Now()
	got := audit("fixture")
	if got.BruteForceProtected || len(got.AcceptedKeys) != 0 || len(got.AuthMethods) != 0 || !entry.expiresAt.IsZero() {
		t.Fatal("refused refresh replayed the expired audit or renewed its TTL", got)
	}
	if entry.retryAfter.Before(start.Add(5*time.Minute)) || entry.retryAfter.After(time.Now().Add(5*time.Minute)) {
		t.Fatal("refused refresh retry time", entry.retryAfter)
	}
}
