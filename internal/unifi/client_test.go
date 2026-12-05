// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package unifi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/karalabe/uniblue/internal/config"
)

// TestControllerCertificateTrust loads every setting from YAML as the CLI does. It
// covers the first-use pin in a world-writable directory, a writable record, a pin
// mismatch on REST and WebSocket, the opt-out, and a CA file that must keep the pin.
func TestControllerCertificateTrust(t *testing.T) {
	if _, err := New(config.UniFiConfig{URL: "http://console", APIKey: "fixture", InsecureSkipVerify: true}); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Errorf("cleartext controller: want an HTTPS requirement, got %v", err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
	open := func(options string) *Controller {
		t.Helper()
		raw := "unifi:\n  url: " + srv.URL + "\n  username: reader\n  password: fixture\n" + options
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(path, true)
		if err != nil {
			t.Fatal(err)
		}
		c, err := New(cfg.UniFi)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.httpClient.CloseIdleConnections)
		return c
	}
	get := func(c *Controller) error {
		resp, err := c.httpClient.Get(srv.URL)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get(open("")); err != nil {
		t.Fatal(err)
	}
	pin := filepath.Join(dir, "uniblue-state.json.tls-pin")
	raw, err := os.ReadFile(pin)
	want := fmt.Sprintf("%x\n", sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo))
	if err != nil || string(raw) != want {
		t.Fatalf("first-use pin missing or incorrect: %v", err)
	}
	if err := get(open("")); err != nil {
		t.Fatalf("matching pin: %v", err)
	}
	if err := os.Chmod(pin, 0666); err != nil {
		t.Fatal(err)
	}
	if err := get(open("")); !errors.Is(err, os.ErrPermission) || strings.Contains(err.Error(), "create controller trust record") {
		t.Fatalf("writable trust file: %v", err)
	}
	if err := os.Chmod(pin, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pin, []byte(strings.Repeat("0", 64)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := open("")
	if err := get(c); err == nil || !strings.Contains(err.Error(), pin) || !strings.Contains(err.Error(), strings.TrimSpace(want)) {
		t.Fatalf("REST pin mismatch: %v", err)
	}
	c.controllerType = controllerClassic
	if err := c.SubscribeEvents(t.Context(), nil); err == nil || !strings.Contains(err.Error(), pin) {
		t.Fatalf("WebSocket pin mismatch: %v", err)
	}
	if err := get(open("  insecure_skip_verify: true\n")); err != nil {
		t.Fatalf("explicit opt-out: %v", err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(dir, "console.pem"), ca, 0600); err != nil {
		t.Fatal(err)
	}
	if err := get(open("  ca_file: console.pem\n")); err == nil || !strings.Contains(err.Error(), pin) || !strings.Contains(err.Error(), strings.TrimSpace(want)) {
		t.Fatalf("configured CA silently replaced an existing pin: %v", err)
	}
	if err := os.Remove(pin); err != nil {
		t.Fatal(err)
	}
	if err := get(open("  ca_file: console.pem\n")); err != nil {
		t.Fatalf("configured CA: %v", err)
	}
	t.Run("read-only state directory", func(t *testing.T) {
		if os.Geteuid() <= 0 {
			t.Skip("requires an unprivileged Unix user")
		}
		c := open("")
		if err := os.Remove(pin); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, 0700) })
		if err := get(c); !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), pin) || !strings.Contains(err.Error(), "set state.path") {
			t.Fatalf("read-only directory: want the pin path and remedy, got %v", err)
		}
	})
}

// TestLocalConsoleCertificateIdentity checks local console pins across certificate
// lifetimes, issuer types, hostname mismatches, and configured trust roots.
func TestLocalConsoleCertificateIdentity(t *testing.T) {
	seed := httptest.NewTLSServer(http.NotFoundHandler())
	defer seed.Close()
	const lifetime = 3650 * 24 * time.Hour
	issued := time.Now().Add(-time.Hour)
	expired := issued.Add(-lifetime)
	for _, tc := range []struct {
		name       string
		notBefore  time.Time
		issuedByCA bool
		trust      string
		matchName  bool
		wantError  string
	}{
		{name: "ten-year self-signed", notBefore: issued},
		{name: "ten-year local CA", notBefore: issued, issuedByCA: true},
		{name: "expired local CA", notBefore: expired, issuedByCA: true, wantError: "expired"},
		{name: "expired", notBefore: expired},
		{name: "future", notBefore: time.Now().Add(time.Hour)},
		{name: "expired matching CA file", notBefore: expired, trust: "leaf", matchName: true},
		{name: "expired mismatched CA file", notBefore: expired, trust: "leaf", wantError: "hostname"},
		{name: "expired leaf with same-key CA file", notBefore: expired, trust: "issuer", matchName: true, wantError: "expired"},
		{name: "CA file", notBefore: issued, issuedByCA: true, trust: "issuer", wantError: "hostname"},
		{name: "system roots", notBefore: issued, issuedByCA: true, trust: "system"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.trust == "system" {
				// SetFallbackRoots changes every TLS client in the process
				if os.Getenv("UNIBLUE_TEST_SYSTEM_ROOTS") == "" {
					cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$")
					cmd.Env = append(os.Environ(), "UNIBLUE_TEST_SYSTEM_ROOTS=1", "GODEBUG=x509usefallbackroots=1")
					if out, err := cmd.CombinedOutput(); err != nil {
						t.Fatalf("system roots: %v\n%s", err, out)
					}
					return
				}
				pool := x509.NewCertPool()
				pool.AddCert(seed.Certificate())
				x509.SetFallbackRoots(pool)
			}
			cert := *seed.Certificate()
			key := seed.TLS.Certificates[0].PrivateKey
			issuer := &cert
			cert.IPAddresses = nil
			cert.DNSNames = []string{"xn--bcher-kva.lan"}
			cert.NotBefore, cert.NotAfter = tc.notBefore, tc.notBefore.Add(lifetime)
			if tc.issuedByCA {
				issuer = seed.Certificate()
				leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				cert.RawSubject, cert.Subject.CommonName, cert.IsCA = nil, "console", false
				cert.PublicKey, key = &leafKey.PublicKey, leafKey
			}
			der, err := x509.CreateCertificate(rand.Reader, &cert, issuer, cert.PublicKey, seed.TLS.Certificates[0].PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewUnstartedServer(http.NotFoundHandler())
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
			srv.StartTLS()
			defer srv.Close()
			dir := t.TempDir()
			cfg := config.UniFiConfig{URL: srv.URL, PinPath: filepath.Join(dir, "console.tls-pin")}
			if tc.matchName {
				cfg.URL = "https://bücher.lan"
			}
			switch tc.trust {
			case "leaf", "issuer":
				ca := seed.Certificate().Raw
				if tc.trust == "leaf" {
					ca = der
				}
				cfg.CAFile = filepath.Join(dir, "ca.pem")
				if err := os.WriteFile(cfg.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca}), 0600); err != nil {
					t.Fatal(err)
				}
			case "system":
				if _, err := srv.Certificate().Verify(x509.VerifyOptions{DNSName: "xn--bcher-kva.lan"}); err != nil {
					t.Fatalf("fixture must chain to a system root: %v", err)
				}
			}
			for range 2 {
				c, err := New(cfg)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := c.httpClient.Get(srv.URL)
				if resp != nil {
					resp.Body.Close()
				}
				c.httpClient.CloseIdleConnections()
				switch tc.wantError {
				case "hostname":
					if _, ok := errors.AsType[x509.HostnameError](err); !ok {
						t.Fatalf("CA file with wrong name: want hostname error, got %v", err)
					}
				case "expired":
					if invalid, ok := errors.AsType[x509.CertificateInvalidError](err); !ok || invalid.Reason != x509.Expired {
						t.Fatalf("want expired certificate error, got %v", err)
					}
				default:
					if err != nil {
						t.Fatal(err)
					}
					continue
				}
				if _, err := os.Stat(cfg.PinPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("unexpected trust record: %v", err)
				}
				return
			}
			if b, err := os.ReadFile(cfg.PinPath); err != nil || string(b) != fmt.Sprintf("%x\n", sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)) {
				t.Fatalf("missing or wrong key pin: %v", err)
			}
		})
	}
}

// TestFetchSnapshotUniFiOS verifies UniFi OS cookie login with CSRF propagation
// and legacy REST snapshot assembly under /proxy/network.
func TestFetchSnapshotUniFiOS(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-CSRF-Token", "csrf-123")
		http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "session-ok"})
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/sta", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-CSRF-Token") != "csrf-123" {
			t.Errorf("missing csrf token header")
		}
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[{"mac":"AA:BB:CC:DD:EE:FF","ip":"192.168.20.42","hostname":"ventilation","oui":"AcmeHVAC","network_id":"net-iot","is_wired":true}]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/device", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[{"mac":"11:22:33:44:55:66","ip":"192.168.1.1","name":"UDM-Pro","model":"UDMPRO","type":"udm","version":"4.0.6","upgradable":true,
			"port_table":[{"port_idx":1,"trusted_port_status":"trusted"}],
			"port_overrides":[{"port_idx":1,"trusted_port_mac":"00:00:5E:00:53:AB"}]},
			{"mac":"02:00:00:00:00:ab","type":"uap","uplink":{"type":"wireless"},"vap_table":[{"essid":"Shared","wlanconf_id":"w"}]}]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/rest/wlanconf", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"data":[{"_id":"w","name":"Shared","enabled":true,"security":"wpapsk",
			"private_preshared_keys_enabled":true,"private_preshared_keys":[{"networkconf_id":"net-iot","password":{"discard":true}}],
			"ap_group_ids":["g"],"ap_group_mode":"groups"}]}`)
	})
	mux.HandleFunc("/proxy/network/v2/api/site/default/apgroups", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `[{"_id":"g","device_macs":["02:00:00:00:00:AB"]}]`)
	})
	mux.HandleFunc("/proxy/network/api/s/default/rest/networkconf", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[{"_id":"net-iot","name":"IoT","purpose":"corporate","vlan":20,"ip_subnet":"192.168.20.1/24","dhcpguard_enabled":true,"dhcpd_ip_1":"","dhcpd_ip_2":"192.0.2.2","dhcpd_ip_3":"192.0.2.3","dhcpguard_ip_1":"192.0.2.9"}]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/rest/portforward", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[{"_id":"pf-1","name":"HVAC-Web","enabled":true,"proto":"tcp","dst_port":8080,"fwd":"192.168.20.42","fwd_port":"80","src":"any"}]}`))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	ctrl, err := New(config.UniFiConfig{
		URL:                srv.URL,
		Site:               "default",
		Username:           "uniblue",
		Password:           "secret",
		InsecureSkipVerify: true,
		Timeout:            5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	snap, err := ctrl.FetchSnapshot(context.Background())
	if err != nil {
		t.Fatalf("FetchSnapshot: %v", err)
	}
	if snap.ControllerType != controllerUniFiOS {
		t.Fatalf("controller type = %q, want %q", snap.ControllerType, controllerUniFiOS)
	}
	if len(snap.Devices) != 2 || len(snap.Devices[0].Ports) != 1 {
		t.Fatalf("expected one switch port, got %+v", snap.Devices)
	}
	if p := snap.Devices[0].Ports[0]; p.TrustedPortMAC != "00:00:5e:00:53:ab" || p.TrustedPortStatus != "trusted" || !p.DeviceLocked() {
		t.Fatalf("missing UniFi device lock in session snapshot: %+v", p)
	}
	if !snap.Devices[0].FirmwareStatusKnown || !snap.Devices[0].Upgradable || snap.Devices[1].FirmwareStatusKnown {
		t.Errorf("unexpected firmware status for session devices: %+v", snap.Devices)
	}
	if got := snap.Networks[0].DHCPGuardServers; !slices.Equal(got, []string{"192.0.2.2", "192.0.2.3"}) {
		t.Fatalf("trusted DHCP servers = %v", got)
	}
	if got := snap.Devices[1].UplinkType; got != "wireless" {
		t.Fatalf("AP uplink type = %q, want wireless", got)
	}
	if !snap.Visibility.WLANsAvailable || len(snap.WLANs) != 1 || !snap.WLANs[0].ServesNetwork("net-iot", "IoT") ||
		!slices.Equal(snap.WLANs[0].BroadcastAPMACs, []string{snap.Devices[1].MAC}) ||
		!slices.Equal(snap.Devices[1].BroadcastSSIDs, []string{"Shared"}) || !slices.Equal(snap.Devices[1].BroadcastWLANIDs, []string{"w"}) {
		t.Fatal("cookie session lost WLAN membership or AP scope")
	}
	if len(snap.Clients) != 1 {
		t.Fatalf("clients = %d, want 1", len(snap.Clients))
	}
	cl := snap.Clients[0]
	if cl.MAC != "aa:bb:cc:dd:ee:ff" || cl.NetworkName != "IoT" || cl.VLAN != "20" {
		t.Fatalf("unexpected client resolution: %+v", cl)
	}
	if len(snap.PortForwards) != 1 || !snap.PortForwards[0].ExposesPort(80) {
		t.Fatalf("expected port forward to expose port 80: %+v", snap.PortForwards)
	}
}

// TestFetchSnapshotClassicFallback verifies automatic fallback to /api/login
// when /api/auth/login returns 404 on classic controllers.
func TestFetchSnapshotClassicFallback(t *testing.T) {
	mux := http.NewServeMux()
	// Classic Cloud Key returns 404 for /api/auth/login and uses /api/login instead.
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "unifises", Value: "classic-ok"})
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/s/default/stat/sta", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[{"mac":"00:11:22:33:44:55","ip":"192.168.1.50","hostname":"nas","network":"LAN"}]}`))
	})
	mux.HandleFunc("/api/s/default/stat/device", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
	})
	mux.HandleFunc("/api/s/default/rest/networkconf", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[{"_id":"n1","name":"LAN","purpose":"corporate","vlan":"","dhcpguard_ip_2":"192.0.2.5","dhcpd_ip_1":"","igmp_snooping":false},
			{"_id":"n2","purpose":"corporate"},{"_id":"n3","purpose":"wan","igmp_snooping":false},
			{"_id":"n4","purpose":"remote-user-vpn","igmp_snooping":true}]}`))
	})
	mux.HandleFunc("/api/s/default/rest/portforward", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	ctrl, err := New(config.UniFiConfig{
		URL:                srv.URL,
		Site:               "default",
		Username:           "admin",
		Password:           "secret",
		InsecureSkipVerify: true,
		Timeout:            5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	snap, err := ctrl.FetchSnapshot(context.Background())
	if err != nil {
		t.Fatalf("FetchSnapshot: %v", err)
	}
	if got := snap.Networks[0].DHCPGuardServers; !slices.Equal(got, []string{"192.0.2.5"}) {
		t.Fatalf("alternate trusted DHCP server slots = %v", got)
	}
	for _, n := range snap.Networks {
		raw, err := json.Marshal(n)
		if err != nil {
			t.Fatal(err)
		}
		if n.ID == "n1" {
			if !bytes.Contains(raw, []byte(`"igmp_snooping":false`)) {
				t.Fatal("explicitly disabled LAN snooping was omitted")
			}
		} else if bytes.Contains(raw, []byte(`"igmp_snooping"`)) {
			t.Fatalf("unexpected snooping state on %s", n.ID)
		}
	}
	if snap.ControllerType != controllerClassic {
		t.Fatalf("controller type = %q, want %q", snap.ControllerType, controllerClassic)
	}
	if len(snap.Clients) != 1 || snap.Clients[0].Hostname != "nas" {
		t.Fatalf("unexpected clients: %+v", snap.Clients)
	}
}

// TestFetchSnapshotIntegrationV1 verifies API-key authentication, offset
// pagination, CIDR-based VLAN resolution, and graceful 401 degradation on legacy endpoints.
func TestFetchSnapshotIntegrationV1(t *testing.T) {
	mux := http.NewServeMux()
	checkKey := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("X-API-Key") != "test-api-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		return true
	}

	mux.HandleFunc("/proxy/network/integration/v1/sites", func(w http.ResponseWriter, r *http.Request) {
		if !checkKey(w, r) {
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "route", Value: "one", Path: "/"})
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":1,"totalCount":1,"data":[{"id":"site-uuid-1","name":"Default","internalReference":"default"}]}`))
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/site-uuid-1/clients", func(w http.ResponseWriter, r *http.Request) {
		if !checkKey(w, r) {
			return
		}
		if route, err := r.Cookie("route"); err != nil || route.Value != "one" {
			t.Error("site lookup did not preserve the routing cookie")
		}
		// Simulate two paginated pages to verify offset pagination.
		if r.URL.Query().Get("offset") == "0" {
			_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":1,"totalCount":2,"data":[{"id":"c1","name":"ventilation","type":"WIRED","macAddress":"AA:BB:CC:DD:EE:01","ipAddress":"192.168.20.42"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"offset":1,"limit":200,"count":1,"totalCount":2,"data":[{"id":"c2","name":"workstation","type":"WIRELESS","macAddress":"AA:BB:CC:DD:EE:02","ipAddress":"192.168.1.50"}]}`))
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/site-uuid-1/devices", func(w http.ResponseWriter, r *http.Request) {
		if !checkKey(w, r) {
			return
		}
		io.WriteString(w, `{"count":5,"totalCount":5,"data":[
			{"id":"d1","macAddress":"11:22:33:44:55:66","ipAddress":"192.168.1.1","name":"UDM-Pro","model":"UDMPro","state":"ONLINE","firmwareVersion":"4.1.13","firmwareUpdatable":true},
			{"id":"d2","macAddress":"02:00:00:00:00:02","firmwareUpdatable":false},
			{"id":"d3","macAddress":"02:00:00:00:00:03"},
			{"id":"d4","macAddress":"02:00:00:00:00:04","firmwareVersion":"7.1.26","firmwareUpdatable":null},
			{"id":"d5","macAddress":"02:00:00:00:00:05","firmwareVersion":"7.1.26"}]}`)
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/device", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"data":[{"mac":"11:22:33:44:55:66","version":"4.0.6","upgradable":false},
			{"mac":"02:00:00:00:00:02","version":"7.1.25","upgradable":true},
			{"mac":"02:00:00:00:00:03","upgradable":false},
			{"mac":"02:00:00:00:00:04","version":"7.1.25","upgradable":true}]}`)
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/site-uuid-1/devices/", func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected device detail request: %s", r.URL.Path)
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/site-uuid-1/acl-rules", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"count":2,"totalCount":2,"data":[
			{"id":"unresolved","index":0,"type":"MAC","enabled":true,"action":"BLOCK","networkIds":["missing"]},
			{"id":"mixed","index":1,"type":"MAC","enabled":true,"action":"BLOCK","networkIds":["missing","n2"]}]}`)
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/site-uuid-1/networks", func(w http.ResponseWriter, r *http.Request) {
		if !checkKey(w, r) {
			return
		}
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":2,"totalCount":2,"data":[
			{"id":"n1","name":"Default","vlanId":1,"management":"GATEWAY","ipv4Configuration":{"hostIpAddress":"192.168.1.1","prefixLength":24}},
			{"id":"n2","name":"IoT","vlanId":20,"management":"GATEWAY","ipv4Configuration":{"hostIpAddress":"192.168.20.1","prefixLength":24}}
		]}`))
	})
	// Legacy portforward endpoint returns 401 for integration-scoped API keys;
	// verify UniBlue degrades gracefully without failing the snapshot.
	mux.HandleFunc("/proxy/network/api/s/default/rest/portforward", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/proxy/network/api/s/default/rest/networkconf", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/sta", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"data":[
			{"mac":"AA:BB:CC:DD:EE:01","network_id":"legacy-iot"},
			{"mac":"02:00:00:00:00:03","ip":"192.0.2.3","network_id":"legacy-default","network":"Default"}
		]}`)
	})

	controllerTime := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", controllerTime.Format(http.TimeFormat))
		mux.ServeHTTP(w, r)
	}))
	defer srv.Close()

	ctrl, err := New(config.UniFiConfig{
		URL:                srv.URL,
		Site:               "default",
		APIKey:             "test-api-key",
		InsecureSkipVerify: true,
		Timeout:            5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	snap, err := ctrl.FetchSnapshot(context.Background())
	if err != nil {
		t.Fatalf("FetchSnapshot: %v", err)
	}
	if snap.ControllerType != controllerIntegrationV1 {
		t.Fatalf("controller type = %q, want %q", snap.ControllerType, controllerIntegrationV1)
	}
	if !snap.ControllerTime.Equal(controllerTime) {
		t.Errorf("controller time = %v, want %v", snap.ControllerTime, controllerTime)
	}
	path := filepath.Join(t.TempDir(), "export.json")
	if err := os.WriteFile(path, []byte(`{"switch_acls":[{"id":"unresolved","action":"BLOCK"},{"id":"mixed","action":"BLOCK","network_ids":["n1"]}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ApplySiteSupplement(snap, path); err != nil {
		t.Fatal(err)
	}
	if len(snap.SwitchACLs) != 2 || !slices.Equal(snap.SwitchACLs[1].NetworkIDs, []string{"n2"}) ||
		snap.SwitchACLs[0].Source.UnsupportedSelector != "unresolved ACL network scope" || snap.SwitchACLs[1].Source.UnsupportedSelector != "unresolved ACL network scope" {
		t.Fatalf("export replaced unresolved live network scopes: %+v", snap.SwitchACLs)
	}
	if len(snap.Clients) != 3 {
		t.Fatalf("clients = %d, want two paginated clients and one legacy client", len(snap.Clients))
	}
	if snap.Clients[0].NetworkID != "n2" || snap.Clients[0].NetworkName != "IoT" || snap.Clients[0].VLAN != "20" || !snap.Clients[0].IsWired {
		t.Fatalf("expected subnet-resolved IoT VLAN for client 0, got %+v", snap.Clients[0])
	}
	if snap.Clients[1].NetworkName != "Default" || snap.Clients[1].VLAN != "1" || snap.Clients[1].IsWired {
		t.Fatalf("expected subnet-resolved Default VLAN for client 1, got %+v", snap.Clients[1])
	}
	if cl := snap.Clients[2]; cl.NetworkID != "n1" || cl.VLAN != "1" {
		t.Fatalf("legacy-only client with a network name: %+v", cl)
	}
	if len(snap.Devices) != 5 {
		t.Fatalf("unexpected devices: %+v", snap.Devices)
	}
	for i, want := range []struct {
		version           string
		known, upgradable bool
	}{{"4.1.13", true, true}, {"7.1.25", true, false}, {"", true, false}, {"7.1.26", true, true}, {"7.1.26", false, false}} {
		dev := snap.Devices[i]
		if dev.Version != want.version || dev.Upgradable != want.upgradable || dev.FirmwareStatusKnown != want.known {
			t.Errorf("device %s firmware = (%q, known %t, upgradable %t), want %+v", dev.ID, dev.Version, dev.FirmwareStatusKnown, dev.Upgradable, want)
		}
	}
}

// TestIntegrationPageRowLimit accepts a full page and rejects an extra row even
// when the controller understates the number of rows in its metadata.
func TestIntegrationPageRowLimit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rows  int
		count int
	}{
		{"full", 200, 200},
		{"extra", 201, 201},
		{"understated", 201, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(config.UniFiConfig{URL: "https://unifi", APIKey: "fixture"})
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			c.httpClient.Transport = controllerTransport(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.URL.RawQuery != "offset=0&limit=200" {
					t.Fatalf("unexpected query %q", r.URL.RawQuery)
				}
				fmt.Fprintf(w, `{"offset":0,"count":%d,"totalCount":%d,"data":[%s]}`,
					tc.count, tc.rows, strings.TrimSuffix(strings.Repeat("{},", tc.rows), ","))
			})
			rows, err := fetchAllPages[struct{}](t.Context(), c, "/sites")
			if tc.rows == 200 {
				if err != nil || len(rows) != 200 {
					t.Fatalf("got %d rows, %v; want 200 rows", len(rows), err)
				}
			} else if rows != nil || err == nil || err.Error() != "invalid integration pagination for /sites at offset 0" {
				t.Fatalf("got %d rows, %v; want invalid pagination", len(rows), err)
			}
			if calls != 1 {
				t.Fatalf("requests = %d, want 1", calls)
			}
		})
	}
}

// TestIntegrationPageBudgetAcrossDrift checks that a restarted site listing
// cannot consume a second collection's worth of rows.
func TestIntegrationPageBudgetAcrossDrift(t *testing.T) {
	c, err := New(config.UniFiConfig{URL: "https://unifi", APIKey: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	rows := strings.TrimSuffix(strings.Repeat("{},", 200), ",")
	c.httpClient.Transport = controllerTransport(func(w http.ResponseWriter, r *http.Request) {
		offset := r.URL.Query().Get("offset")
		total := 50_000
		if offset == "49800" {
			total++
		}
		fmt.Fprintf(w, `{"offset":%s,"count":200,"totalCount":%d,"data":[%s]}`, offset, total, rows)
	})
	if err := c.Login(t.Context()); err == nil || !strings.Contains(err.Error(), "integration item limit exceeded") {
		t.Fatalf("want item limit across restarted walks; got %v", err)
	}
}

// TestIntegrationByteBudget counts retry bodies and pages from a restarted site listing.
func TestIntegrationByteBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(config.UniFiConfig{URL: "https://unifi", APIKey: "fixture"})
		if err != nil {
			t.Fatal(err)
		}
		padding := strings.Repeat(" ", 16<<20)
		requests := 0
		c.httpClient.Transport = controllerTransport(func(w http.ResponseWriter, r *http.Request) {
			requests++
			total := 2
			if requests == 2 {
				w.WriteHeader(http.StatusServiceUnavailable)
				io.WriteString(w, padding)
				return
			}
			if requests == 3 {
				total++ // the site listing changed mid-walk
			}
			n, _ := fmt.Fprintf(w, `{"offset":%s,"count":1,"totalCount":%d,"data":[{}]}`, r.URL.Query().Get("offset"), total)
			if requests <= 4 {
				io.WriteString(w, padding[n:])
			}
		})
		if err := c.Login(t.Context()); err == nil || !strings.Contains(err.Error(), "integration byte limit exceeded") || requests != 4 {
			t.Fatalf("site listing used %d requests, want byte limit after one restart: %v", requests, err)
		}
	})
}

// TestSnapshotCachesUnsupportedLegacyFeeds checks that repeated snapshots
// preserve visibility while spending quota only on feeds that can recover.
func TestSnapshotCachesUnsupportedLegacyFeeds(t *testing.T) {
	var deniedLegacy, deniedV1 atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == integrationV1Prefix+"/sites":
			io.WriteString(w, `{"offset":0,"count":1,"totalCount":1,"data":[{"id":"s","internalReference":"default"}]}`)
		case r.URL.Path == integrationV1Prefix+"/sites/s/firewall/zones":
			deniedV1.Add(1)
			w.WriteHeader(http.StatusForbidden)
		case strings.HasPrefix(r.URL.Path, integrationV1Prefix+"/"):
			io.WriteString(w, `{"offset":0,"count":0,"totalCount":0,"data":[]}`)
		default:
			deniedLegacy.Add(1)
			switch {
			case strings.HasSuffix(r.URL.Path, "/stat/sta"):
				w.WriteHeader(http.StatusUnauthorized)
			case strings.HasSuffix(r.URL.Path, "/rest/portconf"):
				w.WriteHeader(http.StatusNotFound)
			default:
				w.WriteHeader(http.StatusForbidden)
			}
		}
	}))

	defer srv.Close()
	c, err := New(config.UniFiConfig{URL: srv.URL, APIKey: "test-key", InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	first, err := c.FetchSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, feed := range []string{"client-enrichment (HTTP 401)", "port-profiles (HTTP 404)", "port-forwards (HTTP 403)", "system-logs (HTTP 403)", "vpn-connections (HTTP 403)", "security-settings (unavailable)"} {
		if !slices.Contains(first.Visibility.MissingFeeds, feed) {
			t.Errorf("missing %q in %v", feed, first.Visibility.MissingFeeds)
		}
	}
	if slices.Contains(first.Visibility.MissingFeeds, "honeypot-settings (unavailable)") {
		t.Error("one denied settings feed counted as two missing feeds")
	}
	before := deniedLegacy.Load()
	second, err := c.FetchSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if before == 0 || deniedLegacy.Load() != before || deniedV1.Load() != 2 {
		t.Errorf("legacy requests %d then %d, integration zone requests %d", before, deniedLegacy.Load(), deniedV1.Load())
	}
	if !slices.Equal(first.Visibility.MissingFeeds, second.Visibility.MissingFeeds) {
		t.Errorf("missing feeds changed from %v to %v", first.Visibility.MissingFeeds, second.Visibility.MissingFeeds)
	}
	if err := c.Login(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.FetchSnapshot(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := deniedLegacy.Load(); got != 2*before {
		t.Errorf("new session made %d legacy requests, want %d", got-before, before)
	}
}

// TestControllerDenialCacheExpires verifies that cached legacy feed denials
// recover automatically once their TTL expires without requiring a restart.
func TestControllerDenialCacheExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(config.UniFiConfig{URL: "https://unifi", APIKey: "test-key"})
		if err != nil {
			t.Fatal(err)
		}
		c.unsupportedPaths = make(map[string]cachedDenial)
		c.reloginSuppressTTL = time.Minute
		var calls atomic.Int32
		code := http.StatusForbidden
		c.httpClient.Transport = controllerTransport(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.WriteHeader(code)
			io.WriteString(w, "{}")
		})
		const path = "/proxy/network/v2/api/site/default/vpn/connections"
		var dst struct{}
		if err := c.getJSON(t.Context(), path, &dst); err == nil {
			t.Fatal("expected HTTP 403 on first call")
		}
		if err := c.getJSON(t.Context(), path, &dst); err == nil {
			t.Fatal("expected cached HTTP 403 before TTL expiry")
		}
		if calls.Load() != 1 {
			t.Fatalf("calls before TTL = %d, want 1", calls.Load())
		}
		code = http.StatusOK
		time.Sleep(time.Minute)
		if err := c.getJSON(t.Context(), path, &dst); err != nil {
			t.Fatalf("expected recovery after TTL expiry, got %v", err)
		}
		if calls.Load() != 2 {
			t.Fatalf("calls after TTL = %d, want 2", calls.Load())
		}
	})
}

// TestControllerBoundedPollAndInFlightCooldown verifies that 429 retries abort
// before consuming a bounded poll deadline and that callers queued behind
// maxControllerConns honor a shared Retry-After raised by in-flight requests.
func TestControllerBoundedPollAndInFlightCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(config.UniFiConfig{URL: "https://unifi"})
		if err != nil {
			t.Fatal(err)
		}
		c.httpClient.Transport = controllerTransport(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusTooManyRequests)
		})
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		start := time.Now()
		var he *httpStatusError
		if err := c.getJSON(ctx, "/sites", &struct{}{}); !errors.As(err, &he) || he.status != http.StatusTooManyRequests {
			t.Fatalf("wanted HTTP 429, got %v", err)
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Errorf("bounded poll waited %s for a 30s Retry-After, want immediate abort", elapsed)
		}
	})

	synctest.Test(t, func(t *testing.T) {
		c, err := New(config.UniFiConfig{URL: "https://unifi"})
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		arrived := make(chan struct{}, maxControllerConns)
		releaseSlot0, releaseOthers := make(chan struct{}), make(chan struct{})
		fifthAt := make(chan time.Time, 1)
		c.httpClient.Transport = controllerTransport(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/fifth" {
				fifthAt <- time.Now()
				io.WriteString(w, "{}")
				return
			}
			if r.URL.Path == "/slot0" && time.Now().Equal(start) {
				arrived <- struct{}{}
				<-releaseSlot0
				w.Header().Set("Retry-After", "5")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			if time.Now().Equal(start) {
				arrived <- struct{}{}
				<-releaseOthers
			}
			io.WriteString(w, "{}")
		})
		done := make(chan error, maxControllerConns+1)
		for i := range maxControllerConns {
			path := "/slot" + string(rune('0'+i))
			go func() { done <- c.getJSON(t.Context(), path, &struct{}{}) }()
		}
		for range maxControllerConns {
			<-arrived
		}
		go func() { done <- c.getJSON(t.Context(), "/fifth", &struct{}{}) }()
		synctest.Wait()
		// Release the throttled request first so its Retry-After deadline is
		// recorded before the other slots free up for the queued caller.
		close(releaseSlot0)
		synctest.Wait()
		close(releaseOthers)
		for range maxControllerConns + 1 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		if gap := (<-fifthAt).Sub(start); gap < 5*time.Second {
			t.Errorf("queued 5th request fired after %s, want >= 5s", gap)
		}
	})
}

// TestControllerPacedCSRFFreshness verifies that a request waiting in pacing
// reads the latest CSRF token after an intervening relogin.
func TestControllerPacedCSRFFreshness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(config.UniFiConfig{URL: "https://unifi", RequestDelay: 100 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		var gotToken string
		c.httpClient.Transport = controllerTransport(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/second" {
				gotToken = r.Header.Get("X-CSRF-Token")
			} else {
				w.Header().Set("X-CSRF-Token", "old-token")
			}
			io.WriteString(w, "{}")
		})
		if err := c.getJSON(t.Context(), "/first", &struct{}{}); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- c.postJSON(t.Context(), "/second", struct{}{}, &struct{}{}) }()
		synctest.Wait()
		c.authMu.Lock()
		c.csrfToken = "fresh-token"
		c.authMu.Unlock()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if gotToken != "fresh-token" {
			t.Errorf("paced POST sent CSRF %q, want %q", gotToken, "fresh-token")
		}
	})
}

// TestSessionCSRFRefreshDuringLogin checks that a response from the old session cannot
// refresh the new token while the controller resolves the site for the new cookie.
func TestSessionCSRFRefreshDuringLogin(t *testing.T) {
	for _, tc := range []struct{ name, token string }{{"token", "second"}, {"no token", ""}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, err := New(config.UniFiConfig{URL: "https://unifi", Site: "default", Username: "reader", Password: "test"})
				if err != nil {
					t.Fatal(err)
				}
				oldStarted, releaseOld := make(chan struct{}), make(chan struct{})
				sitesStarted, releaseSites := make(chan struct{}), make(chan struct{})
				var logins int
				c.httpClient.Transport = controllerTransport(func(w http.ResponseWriter, r *http.Request) {
					cookie, _ := r.Cookie("TOKEN")
					switch r.URL.Path {
					case "/api/auth/login":
						logins++
						http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: fmt.Sprint(logins), Path: "/"})
						if logins == 1 {
							w.Header().Set("X-CSRF-Token", "first")
						} else if tc.token != "" {
							w.Header().Set("X-CSRF-Token", tc.token)
						}
					case "/proxy/network/api/self/sites":
						if cookie != nil && cookie.Value == "2" {
							if got := r.Header.Get("X-CSRF-Token"); got != tc.token {
								t.Errorf("site lookup token = %q, want %q", got, tc.token)
							}
							close(sitesStarted)
							<-releaseSites
						}
					case "/slow":
						close(oldStarted)
						<-releaseOld
						http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "stale", Path: "/"})
						w.Header().Set("X-CSRF-Token", "late-first")
					case "/next":
						if got := r.Header.Get("X-CSRF-Token"); cookie == nil || cookie.Value != "2" || got != tc.token {
							t.Errorf("next request cookie=%v token=%q, want cookie 2 and token %q", cookie, got, tc.token)
						}
						w.Header().Set("X-CSRF-Token", "second-refreshed")
					}
					io.WriteString(w, `{"meta":{"rc":"ok"},"data":[]}`)
				})
				if err := c.Login(t.Context()); err != nil {
					t.Fatal(err)
				}
				oldDone, loginDone := make(chan error, 1), make(chan error, 1)
				go func() { oldDone <- c.getJSON(t.Context(), "/slow", &struct{}{}) }()
				<-oldStarted
				go func() { loginDone <- c.Login(t.Context()) }()
				<-sitesStarted
				close(releaseOld)
				err = <-oldDone
				close(releaseSites)
				if err := errors.Join(err, <-loginDone); err != nil {
					t.Fatal(err)
				}
				if err := c.getJSON(t.Context(), "/next", &struct{}{}); err != nil {
					t.Fatal(err)
				}
				if _, got, _ := c.cookieSession(); got != "second-refreshed" {
					t.Errorf("current session refresh = %q, want second-refreshed", got)
				}
			})
		})
	}
}

// controllerTransport runs the HTTP exchange on the test clock so pacing and
// cooldown assertions do not depend on socket or scheduler latency.
type controllerTransport http.HandlerFunc

// RoundTrip records a complete HTTP response for the controller client.
func (h controllerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec.Result(), nil
}

// TestControllerSharedRetryAfter holds a response until a second caller is
// queued, then checks that both the queued caller and the retry honor the header.
func TestControllerSharedRetryAfter(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const spacing = 50 * time.Millisecond
				c, err := New(config.UniFiConfig{URL: "https://unifi", RequestDelay: spacing, Timeout: 10 * time.Millisecond})
				if err != nil {
					t.Fatal(err)
				}
				start := time.Now()
				arrived, release := make(chan struct{}), make(chan struct{})
				times := make(chan time.Time, 3)
				c.httpClient.Transport = controllerTransport(func(w http.ResponseWriter, r *http.Request) {
					times <- time.Now()
					if r.Method == method && time.Now().Equal(start) {
						close(arrived)
						<-release
						header := "5"
						if method == http.MethodPost {
							header = start.Add(5 * time.Second).UTC().Format(http.TimeFormat)
						}
						w.Header().Set("Retry-After", header)
						w.WriteHeader(http.StatusTooManyRequests)
						return
					}
					io.WriteString(w, "{}")
				})
				request := func(verb string) error {
					var dst struct{}
					if verb == http.MethodPost {
						return c.postJSON(t.Context(), "/logs", struct{}{}, &dst)
					}
					return c.getJSON(t.Context(), "/sites", &dst)
				}
				done := make(chan error, 2)
				go func() { done <- request(method) }()
				<-arrived
				other := http.MethodPost
				if method == http.MethodPost {
					other = http.MethodGet
				}
				go func() { done <- request(other) }()
				synctest.Wait()
				close(release)
				for range 2 {
					if err := <-done; err != nil {
						t.Fatal(err)
					}
				}
				first, next, last := <-times, <-times, <-times
				if next.Sub(first) != 5*time.Second || last.Sub(next) != spacing {
					t.Errorf("request gaps %s, %s; want 5s, %s", next.Sub(first), last.Sub(next), spacing)
				}
			})
		})
	}
}

// TestControllerRetryBudget verifies that 429s back off exponentially, 5xx
// retries stay short, and neither status disables a legacy feed on later polls.
func TestControllerRetryBudget(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		synctest.Test(t, func(t *testing.T) {
			c, err := New(config.UniFiConfig{URL: "https://unifi", APIKey: "test-key"})
			if err != nil {
				t.Fatal(err)
			}
			c.unsupportedPaths = make(map[string]cachedDenial)
			c.rateLimitBase, c.rateLimitMax = time.Millisecond, 6*time.Millisecond
			var starts []time.Time
			code := status
			c.httpClient.Transport = controllerTransport(func(w http.ResponseWriter, _ *http.Request) {
				starts = append(starts, time.Now())
				w.WriteHeader(code)
				io.WriteString(w, "{}")
			})
			const path = "/proxy/network/v2/api/site/default/vpn/connections"
			var dst struct{}
			var he *httpStatusError
			if err := c.getJSON(t.Context(), path, &dst); !errors.As(err, &he) || he.status != status {
				t.Fatalf("wanted HTTP %d, got %v", status, err)
			}
			delays := []time.Duration{250 * time.Millisecond}
			if status == http.StatusTooManyRequests {
				delays = []time.Duration{time.Millisecond, 2 * time.Millisecond, 4 * time.Millisecond, 6 * time.Millisecond}
			}
			if len(starts) != 1+len(delays) {
				t.Fatalf("HTTP %d: %d attempts, want %d", status, len(starts), 1+len(delays))
			}
			for i, delay := range delays {
				maxDelay := delay
				if status == http.StatusTooManyRequests {
					maxDelay = min(c.rateLimitMax, delay+delay/8)
				}
				if gap := starts[i+1].Sub(starts[i]); gap < delay || gap > maxDelay {
					t.Errorf("HTTP %d retry %d waited %s, want [%s, %s]", status, i+1, gap, delay, maxDelay)
				}
			}
			code = http.StatusOK
			if err := c.getJSON(t.Context(), path, &dst); err != nil {
				t.Fatalf("recovered feed: %v", err)
			}
		})
	}
}

// TestParseRetryAfter checks that malformed or extreme headers cannot stall a poll.
func TestParseRetryAfter(t *testing.T) {
	now := time.Unix(0, 0).UTC()
	for header, want := range map[string]time.Duration{
		"": 0, "invalid": 0, "-1": 0, "5": 5 * time.Second, "999999999999999999999": time.Minute,
		now.Add(-time.Hour).Format(http.TimeFormat): 0, now.Add(time.Hour).Format(http.TimeFormat): time.Minute,
	} {
		if got := parseRetryAfter(header, now); got != want {
			t.Errorf("parseRetryAfter(%q) = %s, want %s", header, got, want)
		}
	}
}

// TestControllerPacing checks that concurrent reads get distinct slots and a
// cancelled waiter neither reaches the transport nor delays the remaining reads.
func TestControllerPacing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const delay = 100 * time.Millisecond
		c, err := New(config.UniFiConfig{URL: "https://unifi", RequestDelay: delay})
		if err != nil {
			t.Fatal(err)
		}
		starts := make(chan time.Time, 4)
		c.httpClient.Transport = controllerTransport(func(w http.ResponseWriter, _ *http.Request) {
			starts <- time.Now()
			io.WriteString(w, "{}")
		})
		read := func(ctx context.Context) error { return c.getJSON(ctx, "/sites", &struct{}{}) }
		if err := read(t.Context()); err != nil {
			t.Fatal(err)
		}
		first := <-starts
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 3)
		go func() { done <- read(ctx) }()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) || !time.Now().Equal(first) {
			t.Fatalf("cancelled after %s: %v", time.Since(first), err)
		}
		for range 3 {
			go func() { done <- read(t.Context()) }()
		}
		for i := 1; i <= 3; i++ {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if gap := (<-starts).Sub(first); gap != time.Duration(i)*delay {
				t.Errorf("request %d started after %s", i, gap)
			}
		}
	})
}

// TestPortMatchesSpec verifies single-port, range, and comma-separated UniFi port specs.
func TestPortMatchesSpec(t *testing.T) {
	tests := []struct {
		spec string
		port int
		want bool
	}{
		{"80", 80, true},
		{"80", 443, false},
		{"8000-8010", 8005, true},
		{"8000-8010", 8011, false},
		{"80,443,8080-8082", 8081, true},
	}
	for _, tc := range tests {
		if got := portMatchesSpec(tc.spec, tc.port); got != tc.want {
			t.Errorf("portMatchesSpec(%q, %d) = %v, want %v", tc.spec, tc.port, got, tc.want)
		}
	}
}

// TestFetchSnapshotFirewallVisibilityAndPolicySemantics verifies that HTTP 403
// marks GatewayPoliciesAvailable false while 200 OK preserves rule order, state,
// negation, and unsupported filter markers.
func TestFetchSnapshotFirewallVisibilityAndPolicySemantics(t *testing.T) {
	// Verify Integration v1 HTTP 403 on firewall/policies marks GatewayPoliciesAvailable=false,
	// while a 200 OK response preserves Index, ConnectionStates, MatchReturnTraffic,
	// MatchOpposite negation, and marks unsupported REGION filters instead of AnyTarget=true.
	policiesStatus := http.StatusForbidden
	mux := http.NewServeMux()
	mux.HandleFunc("/proxy/network/integration/v1/sites", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":1,"totalCount":1,"data":[{"id":"site-1","name":"Default","internalReference":"default"}]}`))
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/site-1/clients", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":0,"totalCount":0,"data":[]}`))
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/site-1/devices", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":0,"totalCount":0,"data":[]}`))
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/site-1/networks", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":0,"totalCount":0,"data":[]}`))
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/site-1/firewall/zones", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":2,"totalCount":2,"data":[{"id":"z-guest","name":"Hotspot"},{"id":"z-mgmt","name":"Management"}]}`))
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/site-1/firewall/policies", func(w http.ResponseWriter, r *http.Request) {
		if policiesStatus != http.StatusOK {
			w.WriteHeader(policiesStatus)
			return
		}
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":2,"totalCount":2,"data":[
			{
				"id":"p-neg","name":"Negated IPv6 Allow","enabled":true,"index":10,
				"action":{"type":"ALLOW","allowReturnTraffic":true},
				"connectionStateFilter":["NEW"],
				"ipProtocolScope":{"ipVersion":"IPV6","protocolFilter":{"protocol":{"name":"TCP"}}},
				"source":{"zoneId":"z-guest","trafficFilter":{"type":"IP_ADDRESS","ipAddressFilter":{"matchOpposite":true,"items":[{"value":"2001:db8:50::1"}]}}},
				"destination":{"zoneId":"z-mgmt","trafficFilter":{"type":"REGION"}}
			},
			{
				"id":"p-block","name":"Higher Priority Block","enabled":true,"index":5,
				"action":{"type":"BLOCK"},
				"ipProtocolScope":{"ipVersion":"IPV4","protocolFilter":{"type":"PRESET","preset":"TCP_UDP"}},
				"source":{"zoneId":"z-guest","trafficFilter":{"type":"MAC_ADDRESS","macAddressFilter":"aa:bb:cc:dd:ee:01"}},
				"destination":{"zoneId":"z-mgmt"}
			}
		]}`))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	ctrl, err := New(config.UniFiConfig{URL: srv.URL, Site: "default", APIKey: "k", InsecureSkipVerify: true, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// 1. HTTP 403 on firewall/policies must mark GatewayPoliciesAvailable false.
	snap403, err := ctrl.FetchSnapshot(context.Background())
	if err != nil {
		t.Fatalf("FetchSnapshot(403): %v", err)
	}
	if snap403.Visibility == nil || snap403.Visibility.GatewayPoliciesAvailable {
		t.Fatalf("expected GatewayPoliciesAvailable=false on HTTP 403, got %+v", snap403.Visibility)
	}

	// 2. HTTP 200 OK must mark GatewayPoliciesAvailable true and preserve wire fields.
	policiesStatus = http.StatusOK
	snapOK, err := ctrl.FetchSnapshot(context.Background())
	if err != nil {
		t.Fatalf("FetchSnapshot(200): %v", err)
	}
	if snapOK.Visibility == nil || !snapOK.Visibility.GatewayPoliciesAvailable {
		t.Fatalf("expected GatewayPoliciesAvailable=true on HTTP 200, got %+v", snapOK.Visibility)
	}
	if len(snapOK.FirewallPolicies) != 2 {
		t.Fatalf("expected 2 policies, got %d", len(snapOK.FirewallPolicies))
	}
	p0 := snapOK.FirewallPolicies[0]
	if p0.Index != 10 || !p0.MatchReturnTraffic || len(p0.ConnectionStates) != 1 || p0.ConnectionStates[0] != "new" {
		t.Fatalf("lost policy ordering/state semantics: %+v", p0)
	}
	if !p0.Source.NegateTarget || p0.Destination.AnyTarget || p0.Destination.UnsupportedSelector == "" {
		t.Fatalf("lost negation or unsupported REGION selector: src=%+v dst=%+v", p0.Source, p0.Destination)
	}
	p1 := snapOK.FirewallPolicies[1]
	if len(p1.Source.MACs) != 1 || p1.Source.MACs[0] != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("expected string-valued macAddressFilter to decode cleanly, got %+v", p1.Source)
	}
	if p1.Protocol != "tcp_udp" || p1.UnsupportedReason != "" {
		t.Fatalf("expected PRESET TCP_UDP protocol filter to decode cleanly, got proto=%q unsupported=%q", p1.Protocol, p1.UnsupportedReason)
	}

	// 3. Verify JSON site supplement preserves nested snake_case fields cleanly.
	supPath := filepath.Join(t.TempDir(), "supplement.json")
	supJSON := `{
		"proxy_routes":[{"proxy_ip":"10.0.0.5","hostname":"admin.test","public_exposed":true,"frontend_auth":false,"backend_ip":"10.0.0.6","backend_port":8080,"admin_vhost":true}],
		"dynamic_mappings":[{"protocol":"upnp","transport":"tcp","ext_port":8080,"internal_ip":"10.0.0.9","int_port":8080}]
	}`
	if err := os.WriteFile(supPath, []byte(supJSON), 0o600); err != nil {
		t.Fatalf("write supplement: %v", err)
	}
	if err := ApplySiteSupplement(snapOK, supPath); err != nil {
		t.Fatalf("ApplySiteSupplement: %v", err)
	}
	if len(snapOK.ProxyRoutes) != 1 || !snapOK.ProxyRoutes[0].PublicExposed || snapOK.ProxyRoutes[0].BackendPort != 8080 || snapOK.ProxyRoutes[0].FrontendAuth == nil || *snapOK.ProxyRoutes[0].FrontendAuth {
		t.Fatalf("ApplySiteSupplement dropped ProxyRoute fields: %+v", snapOK.ProxyRoutes)
	}
	if len(snapOK.DynamicMappings) != 1 || snapOK.DynamicMappings[0].InternalIP != "10.0.0.9" || snapOK.DynamicMappings[0].ExtPort != 8080 || snapOK.DynamicMappings[0].IntPort != 8080 {
		t.Fatalf("ApplySiteSupplement dropped DynamicPortMapping fields: %+v", snapOK.DynamicMappings)
	}
}

// TestControllerReloginEnvelopeErrorsAndWSTLS verifies automatic single-flight
// re-login after HTTP 401 or 200 meta.rc=error LoginRequired, rejection of
// non-auth 200 meta.rc=error responses, and WebSocket TLS verification honoring
// insecure_skip_verify=false.
func TestControllerReloginEnvelopeErrorsAndWSTLS(t *testing.T) {
	var logins atomic.Int32
	var expired atomic.Bool
	var returnPermErr atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		n := logins.Add(1)
		w.Header().Set("X-CSRF-Token", "csrf-"+string(rune('0'+n)))
		http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "tok-" + string(rune('0'+n))})
		expired.Store(false)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/sta", func(w http.ResponseWriter, r *http.Request) {
		if expired.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[{"mac":"02:aa:bb:00:00:01","ip":"192.0.2.50","is_wired":true,"tx_bytes":500,"wired-tx_bytes":500,"rx_bytes":800,"wired-rx_bytes":800,"network_id":"n1"}]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/device", func(w http.ResponseWriter, r *http.Request) {
		if expired.Load() {
			_, _ = w.Write([]byte(`{"meta":{"rc":"error","msg":"api.err.LoginRequired"},"data":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/rest/networkconf", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[{"_id":"n1","name":"Main","purpose":"corporate","ip_subnet":"192.0.2.1/24","dhcpd_enabled":true,"dhcpd_start":"192.0.2.100","dhcpd_stop":"192.0.2.150"}]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/rest/portforward", func(w http.ResponseWriter, r *http.Request) {
		if returnPermErr.Load() {
			_, _ = w.Write([]byte(`{"meta":{"rc":"error","msg":"api.err.NoPermission"},"data":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	ctrl, err := New(config.UniFiConfig{
		URL:                srv.URL,
		Site:               "default",
		Username:           "admin",
		Password:           "secret",
		InsecureSkipVerify: true,
		Timeout:            5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	snap1, err := ctrl.FetchSnapshot(context.Background())
	if err != nil {
		t.Fatalf("first FetchSnapshot: %v", err)
	}
	// Static client 192.0.2.50 is outside DHCP pool .100-.150 -> ActiveLeases=0,
	// and wired TxBytes must not double-count tx_bytes + wired-tx_bytes.
	if snap1.Networks[0].ActiveLeases != 0 {
		t.Fatalf("expected 0 DHCP leases for static IP outside pool, got %d", snap1.Networks[0].ActiveLeases)
	}
	if snap1.Clients[0].TxBytes != 500 || snap1.Clients[0].RxBytes != 800 {
		t.Fatalf("expected single wired counter 500/800, got %d/%d", snap1.Clients[0].TxBytes, snap1.Clients[0].RxBytes)
	}

	// Simulate controller reboot invalidating session cookie.
	expired.Store(true)
	if _, err := ctrl.FetchSnapshot(context.Background()); err != nil {
		t.Fatalf("FetchSnapshot after session expiry should auto-relogin: %v", err)
	}
	if logins.Load() < 2 {
		t.Fatalf("expected re-login after expiry, logins=%d", logins.Load())
	}

	// HTTP 200 with meta.rc=error (NoPermission) must return an error, not empty data.
	returnPermErr.Store(true)
	snap, err := ctrl.FetchSnapshot(context.Background())
	if err != nil || snap.Visibility.PortForwardsAvailable || !strings.Contains(strings.Join(snap.Visibility.MissingFeeds, " "), "port-forwards") {
		t.Fatalf("optional feed failure: %v", err)
	}
	var direct apiEnvelope[rawPortForward]
	if err := ctrl.getJSON(context.Background(), "/proxy/network/api/s/default/rest/portforward", &direct); err == nil {
		t.Fatal("expected NoPermission envelope error")
	}

	// WebSocket must reject untrusted self-signed cert when insecure_skip_verify is false.
	strictCtrl, err := New(config.UniFiConfig{
		URL:                srv.URL,
		Site:               "default",
		Username:           "admin",
		Password:           "secret",
		InsecureSkipVerify: false,
		Timeout:            5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New(strict): %v", err)
	}
	strictCtrl.controllerType = controllerUniFiOS
	strictCtrl.apiPrefix = "/proxy/network"
	err = strictCtrl.SubscribeEvents(context.Background(), make(chan Event, 1))
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("expected strict WebSocket TLS error for self-signed cert, got %v", err)
	}
}

// TestPolicyDecodingWideRangesBoundsNegationAndSiteRef verifies wide port
// ranges, MaxInt overflow guards, protocol matchOpposite, reference-only empty
// filters, model-derived device types, display-name site resolution, and
// missing switch-port feed reporting.
func TestPolicyDecodingWideRangesBoundsNegationAndSiteRef(t *testing.T) {
	// Wide port range (>16) and MaxInt overflow bound check.
	ep := convertPolicyEndpoint(integrationPolicyEndpoint{
		ZoneID: "z1",
		TrafficFilter: &integrationTrafficFilter{
			PortFilter: &integrationPortFilter{
				Items: []integrationPortFilterItem{
					{Value: "22"},
					{Start: 400, End: 500},
				},
			},
		},
	}, map[string]string{"z1": "Internal"}, nil)
	if !ep.MatchesPort(22) || !ep.MatchesPort(443) || ep.MatchesPort(80) {
		t.Fatalf("expected wide range 400-500 + 22 to match 22 and 443, got %+v", ep)
	}

	// Overflow / out-of-range port bounds must not loop or produce invalid ports.
	badEp := convertPolicyEndpoint(integrationPolicyEndpoint{
		ZoneID: "z1",
		TrafficFilter: &integrationTrafficFilter{
			IPAddressFilter: &integrationIPAddressFilter{Type: "TRAFFIC_MATCHING_LIST"},
			PortFilter: &integrationPortFilter{
				Items: []integrationPortFilterItem{
					{Start: math.MaxInt - 1, End: math.MaxInt},
				},
			},
		},
	}, map[string]string{"z1": "Internal"}, nil)
	if badEp.UnsupportedSelector == "" {
		t.Fatalf("expected empty reference IPAddressFilter / invalid port range to mark UnsupportedSelector, got %+v", badEp)
	}

	for _, tc := range []struct {
		model string
		want  string
	}{
		{"UXGPRO", "uxg"},
		{"UXG-Lite", "uxg"},
		{"USG-3P", "ugw"},
		{"UGW4", "ugw"},
		{"UDMPRO", "udm"},
		{"Dream Machine Pro", "udm"},
		{"UCG-Ultra", "udm"},
		{"UX", "udm"},
		{"UX7", "udm"},
		{"US8P60", "usw"},
		{"U7-Pro-Max", "uap"},
		{"UCK-G2-Plus", "uck"},
		{"Cloud Key", "uck"},
		{"UNVR-Pro", "nvr"},
		{"ENVR", "nvr"},
	} {
		if got := inferDeviceTypeFromModel(tc.model); got != tc.want {
			t.Fatalf("inferDeviceTypeFromModel(%q) = %q, want %q", tc.model, got, tc.want)
		}
	}

	// Verify fragmented WebSocket text frame reassembly via readWSFrame.
	var wire bytes.Buffer
	// Fragment 1: fin=0, opcode=1, len=4 ("{\"me")
	wire.Write([]byte{0x01, 0x04})
	wire.WriteString(`{"me`)
	// Fragment 2: fin=1, opcode=0, len=3 ("ta}")
	wire.Write([]byte{0x80, 0x03})
	wire.WriteString(`ta}`)
	br := bufio.NewReader(&wire)
	fin1, op1, p1, err := readWSFrame(br)
	if err != nil || fin1 || op1 != 0x1 || string(p1) != `{"me` {
		t.Fatalf("fragment 1 unexpected: fin=%v op=%d p=%q err=%v", fin1, op1, p1, err)
	}
	fin2, op2, p2, err := readWSFrame(br)
	if err != nil || !fin2 || op2 != 0x0 || string(p2) != `ta}` {
		t.Fatalf("fragment 2 unexpected: fin=%v op=%d p=%q err=%v", fin2, op2, p2, err)
	}

	// Display-name site resolution must update c.site to InternalReference for
	// API path routing while keeping Snapshot.Site at the configured display name
	// and reporting missing switch-ports.
	var routedLegacyDevice atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/proxy/network/integration/v1/sites", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":1,"totalCount":1,"data":[{"id":"s-1","name":"Office","internalReference":"office-ref"}]}`))
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/s-1/clients", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":0,"totalCount":0,"data":[]}`))
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/s-1/devices", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":1,"totalCount":1,"data":[{"id":"d1","macAddress":"02:aa:bb:00:00:09","ipAddress":"192.0.2.1","name":"GW","model":"UXGPRO","state":"ONLINE"}]}`))
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/s-1/networks", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":0,"totalCount":0,"data":[]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/office-ref/stat/device", func(w http.ResponseWriter, r *http.Request) {
		routedLegacyDevice.Store(true)
		w.WriteHeader(http.StatusUnauthorized)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	ctrl, err := New(config.UniFiConfig{URL: srv.URL, Site: "Office", APIKey: "k", InsecureSkipVerify: true, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := ctrl.FetchSnapshot(context.Background())
	if err != nil {
		t.Fatalf("FetchSnapshot(Office): %v", err)
	}
	if _, routedSite := ctrl.sessionPrefixAndSite(); routedSite != "office-ref" || !routedLegacyDevice.Load() {
		t.Fatalf("expected legacy API routing via office-ref (routed=%q hit=%v)", routedSite, routedLegacyDevice.Load())
	}
	if snap.Site != "Office" {
		t.Fatalf("expected Snapshot.Site to preserve configured display name Office, got %q", snap.Site)
	}
	if snap.Devices[0].Type != "uxg" {
		t.Fatalf("expected model-derived uxg type, got %q", snap.Devices[0].Type)
	}
	foundMissingPorts := false
	for _, mf := range snap.Visibility.MissingFeeds {
		if strings.HasPrefix(mf, "switch-ports") {
			foundMissingPorts = true
		}
	}
	if !foundMissingPorts {
		t.Fatalf("expected switch-ports missing feed on stat/device 401, got %v", snap.Visibility.MissingFeeds)
	}
}

// TestFailedReloginCoalescedWithCooldown verifies that concurrent 401 failures
// share a single failed re-login attempt within the cooldown window, avoid
// falling back to /api/login on a known UniFi OS console, and return the real
// login error instead of masking it.
func TestFailedReloginCoalescedWithCooldown(t *testing.T) {
	var uosLogins atomic.Int32
	var classicLogins atomic.Int32
	var rejectAll atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		uosLogins.Add(1)
		if rejectAll.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "ok"})
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		classicLogins.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/sta", func(w http.ResponseWriter, r *http.Request) {
		if rejectAll.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	ctrl, err := New(config.UniFiConfig{
		URL:                srv.URL,
		Site:               "default",
		Username:           "uniblue",
		Password:           "secret",
		InsecureSkipVerify: true,
		Timeout:            5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Login(context.Background()); err != nil {
		t.Fatalf("initial Login: %v", err)
	}

	rejectAll.Store(true)
	var wg sync.WaitGroup
	errs := make([]error, 10)
	for i := range errs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var out apiEnvelope[rawClient]
			errs[idx] = ctrl.getJSON(context.Background(), "/proxy/network/api/s/default/stat/sta", &out)
		}(i)
	}
	wg.Wait()

	if uosLogins.Load() != 2 {
		t.Fatalf("expected 1 initial + 1 coalesced failed relogin = 2 login POSTs, got %d", uosLogins.Load())
	}
	if classicLogins.Load() != 0 {
		t.Fatalf("expected 0 classic /api/login fallback POSTs on known UniFi OS console, got %d", classicLogins.Load())
	}
	for i, gotErr := range errs {
		if gotErr == nil || !strings.Contains(gotErr.Error(), "unifi-os login failed") {
			t.Fatalf("caller %d expected real login error, got %v", i, gotErr)
		}
	}
}

// TestPostJSON503Then401ReloginExecutesThirdPost verifies that postJSON performs
// the post-relogin request after a 503 retry encounters 401 instead of exiting
// the retry loop with a nil error and undecoded payload.
func TestPostJSON503Then401ReloginExecutesThirdPost(t *testing.T) {
	var posts atomic.Int32
	var logins atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		logins.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "fresh"})
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/proxy/network/v2/api/site/default/system-log/all", func(w http.ResponseWriter, r *http.Request) {
		switch posts.Add(1) {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			w.WriteHeader(http.StatusUnauthorized)
		default:
			_, _ = w.Write([]byte(`{"data":[{"id":"ev-1","category":"SECURITY","event":"THREAT_BLOCKED"}]}`))
		}
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	ctrl, err := New(config.UniFiConfig{
		URL:                srv.URL,
		Site:               "default",
		Username:           "uniblue",
		Password:           "secret",
		InsecureSkipVerify: true,
		Timeout:            5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Login(context.Background()); err != nil {
		t.Fatalf("Login: %v", err)
	}

	var resp struct {
		Data []rawSystemLogEntry `json:"data"`
	}
	if err := ctrl.postJSON(context.Background(), "/proxy/network/v2/api/site/default/system-log/all", map[string]any{"pageSize": 10}, &resp); err != nil {
		t.Fatalf("postJSON: %v", err)
	}
	if posts.Load() != 3 || logins.Load() != 2 || len(resp.Data) != 1 || resp.Data[0].ID != "ev-1" {
		t.Fatalf("expected 3 POSTs, 2 logins, and 1 decoded entry; got posts=%d logins=%d data=%+v", posts.Load(), logins.Load(), resp.Data)
	}
}

// TestPermissionDenied401AndPersistentWSRejectDoNotStormLogins verifies that
// HTTP 401 with NoPermission does not trigger re-login, and persistent bare
// 401/403 rejections on optional REST endpoints or WebSocket upgrades do not
// mint a fresh session on every poll or redial.
func TestPermissionDenied401AndPersistentWSRejectDoNotStormLogins(t *testing.T) {
	var logins atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		logins.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "tok"})
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/noperm", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"meta":{"rc":"error","msg":"api.err.NoPermission"},"data":[]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/bare401", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/proxy/network/wss/s/default/events", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	ctrl, err := New(config.UniFiConfig{
		URL:                srv.URL,
		Site:               "default",
		Username:           "uniblue",
		Password:           "secret",
		InsecureSkipVerify: true,
		Timeout:            5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Login(context.Background()); err != nil {
		t.Fatalf("Login: %v", err)
	}

	// 1. 401 with NoPermission must trigger 0 re-logins across repeated polls.
	for range 3 {
		var out apiEnvelope[rawClient]
		if err := ctrl.getJSON(context.Background(), "/proxy/network/api/s/default/stat/noperm", &out); err == nil {
			t.Fatal("expected error for NoPermission 401")
		}
	}
	if logins.Load() != 1 {
		t.Fatalf("expected 0 re-logins on 401 NoPermission (total logins=1), got %d", logins.Load())
	}

	// 2. Persistent bare 401 on an optional endpoint triggers at most 1 re-login across 3 polls.
	for range 3 {
		var out apiEnvelope[rawClient]
		if err := ctrl.getJSON(context.Background(), "/proxy/network/api/s/default/stat/bare401", &out); err == nil {
			t.Fatal("expected error for persistent bare 401")
		}
	}
	if logins.Load() != 2 {
		t.Fatalf("expected at most 1 re-login for persistent bare 401 (total logins=2), got %d", logins.Load())
	}

	// 3. Persistent 403 on WebSocket upgrade triggers at most 1 re-login across 3 redials.
	for range 3 {
		if err := ctrl.SubscribeEvents(context.Background(), make(chan Event, 1)); err == nil {
			t.Fatal("expected error for 403 WebSocket rejection")
		}
	}
	if logins.Load() != 3 {
		t.Fatalf("expected at most 1 re-login for persistent 403 WS upgrade (total logins=3), got %d", logins.Load())
	}
}

// TestConvertPolicyEndpointUnrecognizedTypeWithPortSibling verifies that
// unmodeled trafficFilter types (REGION, DOMAIN, APPLICATION) always set
// UnsupportedSelector and AnyTarget=false even when a sibling portFilter decoded.
func TestConvertPolicyEndpointUnrecognizedTypeWithPortSibling(t *testing.T) {
	for _, filterType := range []string{"REGION", "DOMAIN", "APPLICATION"} {
		ep := convertPolicyEndpoint(integrationPolicyEndpoint{
			ZoneID: "z1",
			TrafficFilter: &integrationTrafficFilter{
				Type: filterType,
				PortFilter: &integrationPortFilter{
					Items: []integrationPortFilterItem{{Value: "443"}},
				},
			},
		}, map[string]string{"z1": "Internal"}, nil)
		if ep.UnsupportedSelector == "" || ep.AnyTarget {
			t.Fatalf("filterType=%s with portFilter sibling must mark UnsupportedSelector and AnyTarget=false, got %+v", filterType, ep)
		}
		if !ep.MatchesPort(443) {
			t.Fatalf("filterType=%s should still retain decoded port 443, got %+v", filterType, ep)
		}
	}
}

// TestPortProfilesPrecedenceAndFailureVisibility verifies that setting_preference
// "auto" lets assigned port profiles override stale per-port values, "manual"
// keeps per-port overrides, and failed rest/portconf fetches record
// PortProfilesAvailable=false and a port-profiles MissingFeeds entry.
func TestPortProfilesPrecedenceAndFailureVisibility(t *testing.T) {
	tTrue := true
	tFalse := false
	netByID := map[string]Network{
		"net-lan": {ID: "net-lan", Name: "LAN"},
		"net-iot": {ID: "net-iot", Name: "IoT"},
	}
	portConfs := indexPortConfs([]rawPortConf{
		{
			ID:                  "prof-iot",
			NativeNetworkConfID: "net-iot",
			Forward:             "native",
			PortSecurityEnabled: &tTrue,
			PortSecurityMACs:    []string{"02:aa:bb:cc:dd:ee"},
		},
	})
	rd := rawDevice{
		PortTable: []rawPort{
			{
				PortIdx:             1,
				SettingPreference:   "auto",
				PortConfID:          "prof-iot",
				NativeNetworkConfID: "net-lan",
				Forward:             "all",
				TaggedVLANMgmt:      "auto",
				PortSecurityEnabled: &tFalse,
			},
			{
				PortIdx:             2,
				SettingPreference:   "manual",
				PortConfID:          "prof-iot",
				NativeNetworkConfID: "net-lan",
				Forward:             "all",
				TaggedVLANMgmt:      "auto",
				PortSecurityEnabled: &tFalse,
			},
		},
	}
	ports := convertSwitchPorts(rd, netByID, portConfs, "LAN")
	if len(ports) != 2 {
		t.Fatalf("expected 2 ports, got %d", len(ports))
	}
	if ports[0].NativeNetworkName != "IoT" || ports[0].TaggedVLANMgmt != "block_all" || !ports[0].PortSecurityEnabled {
		t.Fatalf("setting_preference=auto must let port profile override stale per-port values, got %+v", ports[0])
	}
	if ports[1].NativeNetworkName != "LAN" || ports[1].TaggedVLANMgmt != "auto" || ports[1].PortSecurityEnabled {
		t.Fatalf("setting_preference=manual must keep manual per-port values, got %+v", ports[1])
	}

	// Verify rest/portconf failure sets PortProfilesAvailable=false and records MissingFeeds.
	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "tok"})
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/sta", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/device", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/rest/networkconf", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[{"_id":"n1","name":"LAN","purpose":"corporate"}]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/rest/portforward", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/rest/portconf", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"rc":"error","msg":"api.err.NoPermission"},"data":[]}`))
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	ctrl, err := New(config.UniFiConfig{
		URL:                srv.URL,
		Site:               "default",
		Username:           "uniblue",
		Password:           "secret",
		InsecureSkipVerify: true,
		Timeout:            5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := ctrl.FetchSnapshot(context.Background())
	if err != nil {
		t.Fatalf("FetchSnapshot: %v", err)
	}
	if snap.Visibility == nil || snap.Visibility.PortProfilesAvailable {
		t.Fatalf("expected PortProfilesAvailable=false on portconf failure, got %+v", snap.Visibility)
	}
	foundPortConfMissing := false
	for _, mf := range snap.Visibility.MissingFeeds {
		if strings.HasPrefix(mf, "port-profiles") {
			foundPortConfMissing = true
		}
	}
	if !foundPortConfMissing {
		t.Fatalf("expected port-profiles in MissingFeeds, got %v", snap.Visibility.MissingFeeds)
	}
}

// TestInterleavedRESTAndWSAuthRejectDoesNotPingPong verifies that alternating
// persistent bare 401 responses on optional REST paths and persistent 403
// responses on WebSocket upgrades do not invalidate each other's suppression
// and cause continuous re-logins.
func TestInterleavedRESTAndWSAuthRejectDoesNotPingPong(t *testing.T) {
	var logins atomic.Int32
	var allowBare atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		logins.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "tok"})
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/opt1", func(w http.ResponseWriter, r *http.Request) {
		if allowBare.Load() {
			_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/opt2", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/proxy/network/wss/s/default/events", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	ctrl, err := New(config.UniFiConfig{
		URL:                srv.URL,
		Site:               "default",
		Username:           "uniblue",
		Password:           "secret",
		InsecureSkipVerify: true,
		Timeout:            5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Login(context.Background()); err != nil {
		t.Fatalf("Login: %v", err)
	}

	// Interleave REST opt1, WS, REST opt2 across 5 rounds. Each distinct source
	// may trigger at most one re-login (1 initial + 3 = 4 total), never ping-ponging.
	for range 5 {
		var out apiEnvelope[rawClient]
		if err := ctrl.getJSON(context.Background(), "/proxy/network/api/s/default/stat/opt1", &out); err == nil {
			t.Fatal("expected error for opt1 bare 401")
		}
		if err := ctrl.SubscribeEvents(context.Background(), make(chan Event, 1)); err == nil {
			t.Fatal("expected error for WS 403")
		}
		if err := ctrl.getJSON(context.Background(), "/proxy/network/api/s/default/stat/opt2", &out); err == nil {
			t.Fatal("expected error for opt2 bare 401")
		}
	}
	if got := logins.Load(); got != 4 {
		t.Fatalf("expected 4 total logins (1 initial + 1 per persistent source), got %d", got)
	}

	// Once opt1 succeeds, its suppression clears so a future genuine 401 can re-login again.
	allowBare.Store(true)
	var out apiEnvelope[rawClient]
	if err := ctrl.getJSON(context.Background(), "/proxy/network/api/s/default/stat/opt1", &out); err != nil {
		t.Fatalf("expected opt1 to succeed after permission granted: %v", err)
	}
	allowBare.Store(false)
	_ = ctrl.getJSON(context.Background(), "/proxy/network/api/s/default/stat/opt1", &out)
	if got := logins.Load(); got != 5 {
		t.Fatalf("expected cleared opt1 to allow one re-login on later expiry (total=5), got %d", got)
	}
}

// TestReloginCooldownIgnoresCallerTimeoutAndTransientErrors verifies that a
// caller timing out or cancelling during re-login (or a transient 503) does not
// activate the 30s auth-failure cooldown and block subsequent healthy callers.
func TestReloginCooldownIgnoresCallerTimeoutAndTransientErrors(t *testing.T) {
	var loginCalls atomic.Int32
	var slowLogin atomic.Bool
	var return503 atomic.Bool
	var expired atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		loginCalls.Add(1)
		if slowLogin.Load() {
			select {
			case <-time.After(300 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
		}
		if return503.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		expired.Store(false)
		http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "fresh"})
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/sta", func(w http.ResponseWriter, r *http.Request) {
		if expired.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	ctrl, err := New(config.UniFiConfig{
		URL:                srv.URL,
		Site:               "default",
		Username:           "uniblue",
		Password:           "secret",
		InsecureSkipVerify: true,
		Timeout:            5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.transientReloginCooldown = 60 * time.Millisecond
	if err := ctrl.Login(context.Background()); err != nil {
		t.Fatalf("initial Login: %v", err)
	}

	// 1. Caller with a short deadline times out during relogin.
	expired.Store(true)
	slowLogin.Store(true)
	shortCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	var out apiEnvelope[rawClient]
	if err := ctrl.getJSON(shortCtx, "/proxy/network/api/s/default/stat/sta", &out); err == nil {
		t.Fatal("expected timeout error for short-deadline caller")
	}

	// Immediately afterward, a healthy caller must succeed without hitting any cooldown.
	slowLogin.Store(false)
	if err := ctrl.getJSON(context.Background(), "/proxy/network/api/s/default/stat/sta", &out); err != nil {
		t.Fatalf("healthy caller blocked after prior caller timeout: %v", err)
	}

	// 2. Transient HTTP 503 during relogin coalesces a burst of concurrent 401s
	// into one login attempt, then recovers right after the short transient window
	// (without engaging the full 30s credential lockout cooldown).
	expired.Store(true)
	return503.Store(true)
	before503 := loginCalls.Load()
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var tmp apiEnvelope[rawClient]
			_ = ctrl.getJSON(context.Background(), "/proxy/network/api/s/default/stat/sta", &tmp)
		}()
	}
	wg.Wait()
	if delta := loginCalls.Load() - before503; delta != 1 {
		t.Fatalf("expected 6 concurrent 401s on 503 login to coalesce into 1 login attempt, got %d", delta)
	}

	return503.Store(false)
	time.Sleep(80 * time.Millisecond)
	if err := ctrl.getJSON(context.Background(), "/proxy/network/api/s/default/stat/sta", &out); err != nil {
		t.Fatalf("healthy caller blocked after transient 503 burst window expired: %v", err)
	}
}

// TestSnapshotSitePreservesConfiguredDisplayName verifies that Integration v1
// routes legacy endpoints via the site's opaque internalReference while
// reporting the user-configured display site name in Snapshot.Site.
func TestSnapshotSitePreservesConfiguredDisplayName(t *testing.T) {
	var hitOpaqueRef atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/proxy/network/integration/v1/sites", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":1,"totalCount":1,"data":[{"id":"site-uuid-office","name":"Office","internalReference":"x8k2j3l1"}]}`))
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/site-uuid-office/clients", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":0,"totalCount":0,"data":[]}`))
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/site-uuid-office/devices", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":0,"totalCount":0,"data":[]}`))
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/site-uuid-office/networks", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"offset":0,"limit":200,"count":0,"totalCount":0,"data":[]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/x8k2j3l1/rest/portforward", func(w http.ResponseWriter, r *http.Request) {
		hitOpaqueRef.Store(true)
		_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":[]}`))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	ctrl, err := New(config.UniFiConfig{
		URL:                srv.URL,
		Site:               "Office",
		APIKey:             "test-key",
		InsecureSkipVerify: true,
		Timeout:            5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := ctrl.FetchSnapshot(context.Background())
	if err != nil {
		t.Fatalf("FetchSnapshot: %v", err)
	}
	if !hitOpaqueRef.Load() {
		t.Fatal("expected legacy REST call to route via opaque internalReference x8k2j3l1")
	}
	if snap.Site != "Office" {
		t.Fatalf("Snapshot.Site = %q, want Office", snap.Site)
	}
}

// TestFetchRecentLogs verifies classification and template interpolation on both log feeds.
func TestFetchRecentLogs(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/proxy/network/v2/api/site/default/system-log/all", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[
			{"id":"zbf","category":"SECURITY","severity":"LOW","message_raw":"Smart plug A was blocked from accessing Gateway by the DenyIoTToGateway Firewall Policy."},
			{"id":"legacy","category":"SECURITY","subcategory":"FIREWALL","severity":"HIGH","parameters":{"rule_name":{"name":"Block guests"}}},
			{"id":"ids","category":"SECURITY","event":"THREAT_BLOCKED","severity":"INFO","parameters":{"RULE":"Suricata signature"}},
			{"id":"trap","event":"HONEYPOT_TRIGGERED","sub_category":"firewall"},
			{"id":"type","category":"SECURITY","event":"BLOCKED","type":"IPS_DETECTION"},
			{"id":"generic","category":"SECURITY","severity":"LOW"}
		]}`))
	})
	mux.HandleFunc("/proxy/network/v2/api/site/default/system-log/admin-activity", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[
			{
				"id":"adm-1",
				"timestamp":1770000002000,
				"key":"ADMIN_SETTINGS_CHANGED",
				"ip":"10.0.0.5",
				"platform":"web",
				"message":"{ADMIN} made {COUNT} changes to {OBJECT} {SECTION} settings",
				"admin":{"name":"Alice"},
				"parameters":{"COUNT":3,"OBJECT":{"name":"UDM Pro"},"SECTION":"Firewall"}
			},
			{
				"id":"adm-2",
				"timestamp":1770000001000,
				"key":"ADMIN_SETTINGS_CHANGED",
				"ip":"10.0.0.5",
				"platform":"web",
				"message":"{ADMIN} made {COUNT} changes to {OBJECT} {SECTION} settings",
				"admin":{"name":"Bob"},
				"parameters":{"SECTION":"Network"}
			}
		]}`))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	ctrl, err := New(config.UniFiConfig{
		URL:                srv.URL,
		Site:               "default",
		Username:           "viewer",
		Password:           "secret",
		InsecureSkipVerify: true,
		Timeout:            5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	logs, err := ctrl.FetchRecentLogs(context.Background(), time.Unix(1770000000, 0).UTC())
	if err != nil {
		t.Fatalf("FetchRecentLogs: %v", err)
	}
	if len(logs) != 8 {
		t.Fatalf("expected 8 controller log events, got %d (%+v)", len(logs), logs)
	}
	if logs[0].Message != "Alice made 3 changes to UDM Pro Firewall settings" {
		t.Fatalf("unexpected interpolated admin message: %q", logs[0].Message)
	}
	if logs[1].Message != "Bob made changes to Network settings" || strings.Contains(logs[1].Message, "{") {
		t.Fatalf("unexpected fallback admin message with missing params: %q", logs[1].Message)
	}
	want := map[string][4]string{
		"admin:adm-1": {"admin_activity", "medium", "", ""},
		"admin:adm-2": {"admin_activity", "medium", "", ""},
		"zbf":         {"firewall_block", "info", "DenyIoTToGateway", ""},
		"legacy":      {"firewall_block", "info", "Block guests", "FIREWALL"},
		"ids":         {"ids_threat", "high", "Suricata signature", ""},
		"trap":        {"honeypot_hit", "critical", "", "FIREWALL"},
		"type":        {"ids_threat", "high", "", ""},
		"generic":     {"controller_security", "low", "", ""},
	}
	for _, ev := range logs {
		if got := [4]string{ev.Kind, ev.Severity, ev.Policy, ev.SubCategory}; got != want[ev.ID] {
			t.Errorf("%s: got %q, want %q", ev.ID, got, want[ev.ID])
		}
		ev.Kind = ""
		if ev.LogKind() != want[ev.ID][0] {
			t.Errorf("%s: classification with no saved kind = %q", ev.ID, ev.LogKind())
		}
	}
}

// TestAdoptedSSHPasswordSetting preserves the distinction between false and missing telemetry.
func TestAdoptedSSHPasswordSetting(t *testing.T) {
	for _, tc := range []struct {
		value          any
		enabled, known bool
	}{{nil, false, false}, {"false", false, false}, {false, false, true}, {true, true, true}} {
		row := map[string]any{"key": "mgmt"}
		if tc.value != nil {
			row["x_ssh_enabled"] = tc.value
			row["x_ssh_auth_password_enabled"] = tc.value
		}
		s := parseSecuritySettings([]map[string]any{row})
		if s.SSHEnabled != tc.enabled || s.SSHEnabledKnown != tc.known || s.SSHPasswordAuth != tc.enabled || s.SSHPasswordAuthKnown != tc.known {
			t.Fatal(tc, s)
		}
	}
	for _, tc := range []struct {
		keys  any
		count int
		known bool
	}{{nil, 0, false}, {[]any{}, 0, true}, {[]any{map[string]any{}}, 1, true}} {
		s := parseSecuritySettings([]map[string]any{{"key": "mgmt", "x_ssh_keys": tc.keys}})
		if s.SSHKeyCount != tc.count || s.SSHKeyCountKnown != tc.known {
			t.Errorf("SSH keys: got %d known=%v, want %d known=%v", s.SSHKeyCount, s.SSHKeyCountKnown, tc.count, tc.known)
		}
	}
}

// TestSnapshotIPv6Prefixes exercises both network ID namespaces against the
// same gateway inventory, including a delegated VLAN with no active clients.
func TestSnapshotIPv6Prefixes(t *testing.T) {
	mux := http.NewServeMux()
	serve := func(path, body string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) })
	}
	const legacy = "/proxy/network/api/s/default/"
	serve("/api/auth/login", "{}")
	serve(legacy+"stat/sta", `{"data":[{"mac":"02:00:00:00:00:01","network_id":"stale","network":"Static","ipv6_addresses":["fd00:1::5"]}]}`)
	serve(legacy+"rest/networkconf", `{"data":[
		{"_id":"l1","external_id":"v1","name":"Static","ipv6_subnet":"malformed","ipv6_static_subnet":"fd00:1::7/64","ipv6_subnets":["fd00:1::/64","2001:db8:10::/64"]},
		{"_id":"l2","external_id":"v2","name":"Delegated"},
		{"_id":"l3","external_id":"v3","name":"Shared","ipv6_subnet":"fd00:3::/64","ipv6_static_subnet":"2001:db8:3::1/64"},
		{"_id":"l4","external_id":"v4","name":"Shared"}
	]}`)
	serve(legacy+"stat/device", `{"data":[
		{"type":"udm","network_table":[
			{"_id":"l2","name":"Static","ipv6_subnets":["invalid","::/128","::1/128","ff02::/16","fe80::/64","fe00::/8","8000::/1","192.0.2.0/24","2001:db8:2::/64","fd00:2::/64"],"ipv6_subnet":"fd00:2::1/64"},
			{"external_id":"v3","ipv6_static_subnet":"fd00:3::/64"},
			{"name":"sTaTic","ipv6_subnet":"2001:db8:1::/64"},
			{"_id":"stale","name":"Static","ipv6_subnet":"fd00:bad::/64"},
			{"external_id":"stale","name":"Static","ipv6_subnet":"fd00:bad::/64"},
			{"name":"Shared","ipv6_subnet":"fd00:bad::/64"}]},
		{"type":"usw","network_table":[{"_id":"l2","ipv6_subnet":"fd00:bad::/64"}]}
	]}`)
	serve(legacy+"rest/firewallgroup", `{"data":[{"_id":"group","external_id":"group-alias","group_type":"ipv6-address-group",
		"group_members":["2001:db8:2::/64","fc00::/7"]}]}`)
	const v2 = "/proxy/network/v2/api/site/default/"
	serve(v2+"firewall/zone", `[{"_id":"i","name":"Internal"},{"_id":"g","name":"Gateway"}]`)
	serve(v2+"firewall-policies", `[{"_id":"block","index":1,"enabled":true,"action":"BLOCK","ip_version":"IPV6","protocol":"all",
		"connection_state_type":"ALL","source":{"zone_id":"i","matching_target":"IP","matching_target_type":"OBJECT","ip_group_id":"group-alias","port_matching_type":"ANY"},
		"destination":{"zone_id":"g","matching_target":"ANY","port_matching_type":"ANY"}}]`)
	serve(integrationV1Prefix+"/sites", `{"offset":0,"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`)
	const site = integrationV1Prefix + "/sites/site/"
	serve(site+"devices", `{"offset":0,"count":0,"totalCount":0,"data":[]}`)
	serve(site+"clients", `{"offset":0,"count":0,"totalCount":0,"data":[]}`)
	serve(site+"networks", `{"offset":0,"count":4,"totalCount":4,"data":[
		{"id":"v1","name":"Static"},{"id":"v2","name":"Delegated"},{"id":"v3","name":"Shared"},{"id":"v4","name":"Shared"}
	]}`)
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	for _, mode := range []string{"session", "integration"} {
		t.Run(mode, func(t *testing.T) {
			cfg := config.UniFiConfig{URL: server.URL, Site: "default", Username: "reader", Password: "fixture", InsecureSkipVerify: true}
			idPrefix := "l"
			if mode == "integration" {
				cfg.APIKey = "fixture"
				idPrefix = "v"
			}
			ctrl, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			snap, err := ctrl.FetchSnapshot(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(snap.Clients) != 1 || snap.Clients[0].NetworkID != "stale" {
				t.Fatalf("client with a stale network ID: %+v", snap.Clients)
			}
			if mode == "session" {
				if len(snap.FirewallPolicies) != 1 {
					t.Fatalf("got %d session policies, want one IPv6 block", len(snap.FirewallPolicies))
				}
				p := snap.FirewallPolicies[0]
				if p.UnsupportedReason != "" || p.Source.UnsupportedSelector != "" ||
					!slices.Equal(p.Source.IPs, []string{"2001:db8:2::/64", "fc00::/7"}) {
					t.Fatalf("session IPv6 address group: %+v", p)
				}
			}
			want := map[string][]string{
				idPrefix + "1": {"fd00:1::7/64", "2001:db8:10::/64", "2001:db8:1::/64"},
				idPrefix + "2": {"2001:db8:2::/64", "fd00:2::1/64"},
				idPrefix + "3": {"fd00:3::/64", "2001:db8:3::1/64"},
				idPrefix + "4": nil,
			}
			if len(snap.Networks) != len(want) {
				t.Fatalf("got %d networks, want %d", len(snap.Networks), len(want))
			}
			for _, n := range snap.Networks {
				expected, ok := want[n.ID]
				primary := ""
				if len(expected) > 0 {
					primary = expected[0]
				}
				if !ok || n.IPv6Subnet != primary || !slices.Equal(n.IPv6Subnets, expected) {
					t.Errorf("%s: got primary %q and prefixes %v, want %q and %v", n.ID, n.IPv6Subnet, n.IPv6Subnets, primary, expected)
				}
			}
		})
	}
}

// TestGlobalSwitchSnapshots checks the same global settings through both controller APIs.
func TestGlobalSwitchSnapshots(t *testing.T) {
	mux := http.NewServeMux()
	serve := func(path, body string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) })
	}
	const legacy = "/proxy/network/api/s/default/"
	const site = integrationV1Prefix + "/sites/site/"
	serve("/api/auth/login", "{}")
	serve(integrationV1Prefix+"/sites", `{"offset":0,"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`)
	serve(site+"clients", `{"offset":0,"count":0,"totalCount":0,"data":[]}`)
	serve(legacy+"stat/sta", `{"data":[]}`)
	serve(legacy+"stat/device", `{"data":[
		{"mac":"02:00:00:00:00:a1","switch_caps":{"max_global_acls":8,"max_custom_ip_acls":"4","max_custom_mac_acls":{"unexpected":1},"max_l3_intf":4}},
		{"mac":"02-00-00-00-00-A2","switch_caps":{"max_global_acls":8,"max_custom_mac_acls":4}},
		{"mac":"02:00:00:00:00:a3","_id":"excluded","switch_caps":{"max_global_acls":8,"max_l3_intf":4}},
		{"mac":"02:00:00:00:00:a4","model":"USW-Flex-Mini","switch_caps":{}},{"mac":"02:00:00:00:00:a5"},{"mac":"02:00:00:00:00:a6","switch_caps":{"max_global_acls":8,"max_l3_intf":4}}]}`)
	serve(site+"devices", `{"offset":0,"count":6,"totalCount":6,"data":[
		{"macAddress":"02:00:00:00:00:A1"},{"macAddress":"02:00:00:00:00:A2"},{"macAddress":"02:00:00:00:00:A3"},
		{"macAddress":"02:00:00:00:00:A4","model":"USW-Flex-Mini"},{"macAddress":"02:00:00:00:00:A5"},{"macAddress":"02:00:00:00:00:A6"}]}`)
	serve(legacy+"rest/networkconf", `{"data":[{"_id":"old1","external_id":"net1","name":"Guest"},{"_id":"old2","external_id":"net2","name":"IoT"}]}`)
	serve(site+"networks", `{"offset":0,"count":2,"totalCount":2,"data":[{"id":"net1","name":"Guest"},{"id":"net2","name":"IoT"}]}`)
	serve(legacy+"rest/setting", `{"data":[{"key":"mgmt","x_ssh_enabled":true},{"key":"global_switch",
		"dot1x_portctrl_enabled":true,"dot1x_fallback_networkconf_id":"old1","dhcp_snoop":false,"stp_version":"rstp",
		"switch_exclusions":["excluded"," 02-00-00-00-00-A6 ","invalid"],
		"acl_device_isolation":["old2"," old1 ","net1",""," stale "],
		"acl_l3_isolation":[{"source_network":"old2","destination_networks":["old1"]},{"source_network":"net1","destination_networks":["old2"]},
			{"source_network":"old1","destination_networks":[" stale ","net2",""]},{"source_network":"","destination_networks":["old2"]},
			{"source_network":"empty","destination_networks":[]}]}]}`)
	serve(site+"acl-rules", `{"offset":0,"count":1,"totalCount":1,"data":[{"id":"custom","name":"Custom","index":600000000,"enabled":true,"type":"MAC","action":"ALLOW"}]}`)
	serve("/proxy/network/v2/api/site/default/acl-rules", `[{"_id":"custom","name":"Custom","acl_index":600000000,"enabled":true,"type":"MAC","action":"ALLOW","traffic_source":{"type":"ANY"},"traffic_destination":{"type":"ANY"}}]`)
	var malformed, badAdvisory atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if malformed.Load() && r.URL.Path == legacy+"rest/setting" {
			io.WriteString(w, `{"data":[{"key":"global_switch","switch_exclusions":42,"dot1x_portctrl_enabled":true}]}`)
			return
		}
		if badAdvisory.Load() && r.URL.Path == legacy+"rest/setting" {
			io.WriteString(w, `{"data":[{"key":"global_switch","acl_device_isolation":["old1"],"switch_exclusions":["excluded"],"dot1x_portctrl_enabled":"true","dot1x_fallback_networkconf_id":42,"dhcp_snoop":[],"stp_version":false}]}`)
			return
		}
		mux.ServeHTTP(w, r)
	}))

	defer server.Close()
	for _, mode := range []string{"session", "integration"} {
		t.Run(mode, func(t *testing.T) {
			cfg := config.UniFiConfig{URL: server.URL, Site: "default", Username: "reader", Password: "fixture", InsecureSkipVerify: true}
			one, two := "old1", "old2"
			if mode == "integration" {
				cfg.APIKey = "fixture"
				one, two = "net1", "net2"
			}
			c, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			s, err := c.FetchSnapshot(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			for i, want := range [][4]bool{{true, false, true, true}, {true, true, false, false}, {true, false, false, true}, {false, false, false, false}} {
				d := s.Devices[i]
				for j, ptr := range []*bool{d.SupportsGlobalACLs, d.SupportsCustomMACACLs, d.SupportsCustomIPACLs, d.SupportsL3Routing} {
					if ptr == nil || *ptr != want[j] {
						t.Errorf("device %d capability %d: want %t", i, j, want[j])
					}
				}
			}
			if d := s.Devices[4]; d.SupportsGlobalACLs != nil || d.SupportsCustomMACACLs != nil || d.SupportsCustomIPACLs != nil || d.SupportsL3Routing != nil {
				t.Errorf("invented capabilities for %+v", d)
			}
			wantNets := []string{one, two, "stale"}
			wantL3 := []L3IsolationRule{{one, []string{two, "stale"}}, {two, []string{one}}}
			settings := s.SecuritySettings
			if !slices.Contains(s.Visibility.MissingFeeds, "honeypot-settings (unavailable)") || slices.Contains(s.Visibility.MissingFeeds, "security-settings (unavailable)") {
				t.Errorf("missing IPS section with readable settings: %v", s.Visibility.MissingFeeds)
			}
			if settings == nil || !settings.PortAuthenticationEnabled() || settings.Dot1XFallbackNetworkID != one || settings.Dot1XFallbackNetworkName != "Guest" ||
				settings.DHCPSnooping == nil || *settings.DHCPSnooping || settings.STPVersion != "rstp" {
				t.Fatalf("switch port authentication and loop settings: %+v", settings)
			}
			if settings == nil || !settings.SSHEnabled || !slices.Equal(settings.DeviceIsolationNetworkIDs, wantNets) ||
				!slices.Equal(settings.SwitchACLExclusions, []string{"02:00:00:00:00:a3", "02:00:00:00:00:a6"}) || !reflect.DeepEqual(settings.L3Isolation, wantL3) {
				t.Fatalf("global settings: %+v", settings)
			}
			if s.SwitchACLCoverage.Status != "complete" || len(s.SwitchACLs) != 6 || s.SwitchACLs[0].ID != "custom" {
				t.Fatalf("ACLs: %+v, coverage %+v", s.SwitchACLs, s.SwitchACLCoverage)
			}
			global := []string{"02:00:00:00:00:a1", "02:00:00:00:00:a2"}
			for i, acl := range s.SwitchACLs[1:] {
				if acl.Index <= s.SwitchACLs[0].Index || acl.Action != "BLOCK" || !acl.Enabled || acl.Protocol != "all" || !acl.Source.AnyPort || !acl.Destination.AnyPort || acl.Source.AnyTarget || acl.Destination.AnyTarget {
					t.Fatalf("invalid built-in ACL: %+v", acl)
				}
				if i < len(wantNets) {
					net := []string{wantNets[i]}
					if acl.ID != "global-switch:device-isolation:"+net[0] || acl.Name != "Device Isolation (ACL)" || acl.RuleType != "MAC" || acl.IPVersion != "both" ||
						!slices.Equal(acl.NetworkIDs, net) || !slices.Equal(acl.Source.NetworkIDs, net) || !slices.Equal(acl.Destination.NetworkIDs, net) || !slices.Equal(acl.DeviceMACs, global) {
						t.Errorf("device isolation ACL: %+v", acl)
					}
				} else {
					r := wantL3[i-len(wantNets)]
					if acl.ID != "global-switch:l3-isolation:"+r.SourceNetworkID || acl.Name != "L3 Network Isolation (ACL)" || acl.RuleType != "IPV4" || acl.IPVersion != "ipv4" ||
						len(acl.NetworkIDs) != 0 || !slices.Equal(acl.Source.NetworkIDs, []string{r.SourceNetworkID}) || !slices.Equal(acl.Destination.NetworkIDs, r.DestinationNetworkIDs) || !slices.Equal(acl.DeviceMACs, global[:1]) {
						t.Errorf("L3 isolation ACL: %+v", acl)
					}
				}
			}
			badAdvisory.Store(true)
			s, err = c.FetchSnapshot(t.Context())
			badAdvisory.Store(false)
			if err != nil {
				t.Fatal(err)
			}
			if s.SecuritySettings == nil || s.SecuritySettings.Dot1XEnabled != nil || s.SecuritySettings.Dot1XFallbackNetworkID != "" ||
				s.SecuritySettings.DHCPSnooping != nil || s.SecuritySettings.STPVersion != "" ||
				s.SwitchACLCoverage.Status != "complete" || len(s.SwitchACLs) != 2 || !slices.Equal(s.SwitchACLs[1].NetworkIDs, []string{one}) ||
				slices.Contains(s.SwitchACLs[1].DeviceMACs, "02:00:00:00:00:a3") {
				t.Fatalf("malformed advisory affected isolation: %+v, %+v", s.SecuritySettings, s.SwitchACLs)
			}
			malformed.Store(true)
			defer malformed.Store(false)
			s, err = c.FetchSnapshot(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if s.SecuritySettings.Dot1XEnabled != nil || s.SwitchACLCoverage.Status != "partial" || !strings.Contains(s.SwitchACLCoverage.Reason, "global_switch") ||
				!slices.Contains(s.Visibility.MissingFeeds, malformedGlobalSwitchFeed) || len(s.SwitchACLs) != 1 || s.SwitchACLs[0].ID != "custom" {
				t.Fatalf("malformed settings: coverage %+v, missing %v, rules %+v", s.SwitchACLCoverage, s.Visibility.MissingFeeds, s.SwitchACLs)
			}
		})
	}
}

// TestGlobalSwitchACLGuards ensures incomplete coverage or missing hardware
// cannot turn a configured built-in block into a rule for every switch.
func TestGlobalSwitchACLGuards(t *testing.T) {
	var gs rawGlobalSwitch
	if err := json.Unmarshal([]byte(`{"acl_device_isolation":["net"],"acl_l3_isolation":[{"source_network":"net","destination_networks":["other"]}]}`), &gs); err != nil {
		t.Fatal(err)
	}
	for _, coverage := range []*SwitchACLCoverage{nil, {Status: "partial"}, {Status: "unavailable"}, {Status: "complete"}} {
		for _, caps := range []*bool{nil, new(false), new(true)} {
			d := Device{MAC: "02-00-00-00-00-A1", SupportsGlobalACLs: caps}
			s := Snapshot{Devices: []Device{d, d, {MAC: "", SupportsGlobalACLs: new(true)}}, SwitchACLCoverage: coverage}
			applyGlobalSwitchACLs(&s, nil, nil, nil)
			if s.SecuritySettings != nil {
				t.Fatal("absent global settings were allocated")
			}
			applyGlobalSwitchACLs(&s, &gs, nil, nil)
			if !slices.Equal(s.SecuritySettings.DeviceIsolationNetworkIDs, []string{"net"}) || len(s.SecuritySettings.L3Isolation) != 1 {
				t.Fatal("configured settings lost")
			}
			if coverage != nil && coverage.Status == "complete" && caps != nil && *caps {
				if len(s.SwitchACLs) != 1 || s.SwitchACLs[0].Index != 0 || !slices.Equal(s.SwitchACLs[0].DeviceMACs, []string{"02:00:00:00:00:a1"}) {
					t.Fatalf("wrong switch scope: %+v", s.SwitchACLs)
				}
			} else if len(s.SwitchACLs) != 0 {
				t.Fatalf("credited built-ins: %+v", s.SwitchACLs)
			}
		}
	}
	if gs, err := readGlobalSwitch([]map[string]any{{"key": "global_switch", "acl_device_isolation": []string{"net"}, "switch_exclusions": 42}}); err == nil || gs != nil {
		t.Fatal("malformed exclusions should invalidate global switch settings")
	}
	gs.SwitchExclusions = []string{"02-00-00-00-00-A1"}
	s := Snapshot{Devices: []Device{
		{MAC: "02:00:00:00:00:a1", SupportsGlobalACLs: new(true), SupportsL3Routing: new(true)},
		{MAC: "02:00:00:00:00:a2", SupportsGlobalACLs: new(false), SupportsL3Routing: new(true)},
	}, SwitchACLCoverage: &SwitchACLCoverage{Status: "complete"}}
	applyGlobalSwitchACLs(&s, &gs, nil, nil)
	if len(s.SwitchACLs) != 0 {
		t.Fatalf("no eligible switch should never become an all-switch block: %+v", s.SwitchACLs)
	}
	acls := []SwitchACL{{Index: math.MaxInt}, {Index: 2}, {Index: math.MaxInt - 1}, {Index: math.MaxInt}}
	if idx := trailingACLIndex(acls); idx != math.MaxInt || acls[0].Index != idx-1 || acls[1].Index != 2 || acls[2].Index != idx-2 || acls[3].Index != idx-1 {
		t.Fatalf("extreme custom priorities lost their order: %d, %+v", idx, acls)
	}
}

// TestGlobalSwitchExclusionOutage applies Device Isolation only when every switch
// exclusion resolves to one switch, including after a switch-ports outage.
func TestGlobalSwitchExclusionOutage(t *testing.T) {
	const a, b = "02:00:00:00:00:a1", "02:00:00:00:00:a2"
	gs := rawGlobalSwitch{DeviceIsolation: []string{"iot"}, SwitchExclusions: []string{"legacy-b"}}
	snapshot := func(supported *bool) *Snapshot {
		return &Snapshot{Devices: []Device{{MAC: a, SupportsGlobalACLs: supported}, {MAC: b, SupportsGlobalACLs: supported}}, Visibility: &SiteVisibility{SettingsAvailable: true},
			SwitchACLCoverage: &SwitchACLCoverage{Status: "complete"}, SwitchACLs: []SwitchACL{{ID: "custom"}}}
	}
	clean := snapshot(new(true))
	applyGlobalSwitchACLs(clean, &gs, nil, aliases{"legacy-b": b})
	if len(clean.SwitchACLs) != 2 || !slices.Equal(clean.SwitchACLs[1].DeviceMACs, []string{a}) {
		t.Fatal(clean.SwitchACLs)
	}
	ambiguous := snapshot(new(true))
	ids := make(aliases)
	ids.add(a, "legacy-b")
	ids.add(b, "legacy-b")
	applyGlobalSwitchACLs(ambiguous, &gs, nil, ids)
	if len(ambiguous.SwitchACLs) != 1 || ambiguous.SwitchACLCoverage.Status != "partial" {
		t.Error("ambiguous switch exclusion broadened the global rule")
	}
	outage := snapshot(nil)
	outage.Visibility.MissingFeeds = []string{"switch-ports (HTTP 503)"}
	applyGlobalSwitchACLs(outage, &gs, nil, nil)
	now := time.Now()
	outage.PreserveUnavailableDeviceEnrichment(clean, now.Add(-time.Minute), now, 0)
	if len(outage.SwitchACLs) != 1 || outage.SwitchACLs[0].ID != "custom" || outage.SwitchACLCoverage.Status != "partial" {
		t.Fatalf("unresolved exclusion accepted: %+v, %+v", outage.SwitchACLs, outage.SwitchACLCoverage)
	}
}

// TestSupplementKeepsCompleteLiveACLs ignores supplemental ACLs while the live custom
// table is complete, and merges them by rule ID into an unavailable or partial table.
func TestSupplementKeepsCompleteLiveACLs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "supplement.json")
	if err := os.WriteFile(path, []byte(`{"switch_acls":[{"id":"exported-block","action":"BLOCK"},{"id":"global-switch:device-isolation:iot","enabled":true,"action":"BLOCK"}],"backup_status":{"backup_healthy":true}}`), 0600); err != nil {
		t.Fatal(err)
	}
	apply := func(s *Snapshot) {
		t.Helper()
		if err := ApplySiteSupplement(s, path); err != nil {
			t.Fatal(err)
		}
	}
	for _, rows := range [][]SwitchACL{nil, {{ID: "live-allow", Action: "ALLOW"}}} {
		s := &Snapshot{SwitchACLCoverage: &SwitchACLCoverage{Status: "complete"}, SwitchACLs: rows}
		apply(s)
		if !reflect.DeepEqual(rows, s.SwitchACLs) || s.SwitchACLCoverage.Status != "complete" || s.BackupStatus == nil || !s.BackupStatus.BackupHealthy || s.Visibility != nil {
			t.Errorf("complete live ACL table changed: %+v, %+v", s.SwitchACLs, s.Visibility)
		}
		s.SecuritySettings = &SiteSecuritySettings{GlobalSwitchSettingsUnknown: true}
		SyncGlobalSwitchACLs(s)
		apply(s)
		if !reflect.DeepEqual(rows, s.SwitchACLs) || s.SwitchACLCoverage.Status != "partial" || s.Visibility.SwitchACLsSupplemented {
			t.Errorf("supplement replaced a complete custom table during a global settings outage: %+v", s)
		}
	}
	s := &Snapshot{SwitchACLCoverage: &SwitchACLCoverage{Status: "unavailable"}, Visibility: &SiteVisibility{MissingFeeds: []string{"switch-acls (HTTP 503)", "switch-ports (HTTP 503)"}}}
	apply(s)
	if !s.Visibility.SwitchACLsSupplemented || !s.Visibility.SwitchACLsAvailable ||
		!slices.Equal(s.Visibility.MissingFeeds, []string{"switch-ports (HTTP 503)"}) || len(s.SwitchACLs) != 1 || s.SwitchACLs[0].ID != "exported-block" {
		t.Fatalf("missing supplement or its provenance: %+v, %+v", s.Visibility, s.SwitchACLs)
	}
	live := SwitchACL{ID: "live-allow", Name: "Live allow", RuleType: "IPV4", Index: 5, Action: "ALLOW", Enabled: true}
	for id, want := range map[string]string{"unknown": "partial", "exported-block": "complete"} {
		rows := []SwitchACL{live, {ID: id, RuleType: "IPV4", Index: 7, Enabled: true, Source: PolicyEndpoint{UnsupportedSelector: "acl.protocolFilter"}}}
		s := &Snapshot{SwitchACLs: rows, SwitchACLCoverage: aclCoverage(rows, nil)}
		apply(s)
		if s.SwitchACLCoverage.Status != want || !slices.ContainsFunc(s.SwitchACLs, func(r SwitchACL) bool { return reflect.DeepEqual(r, live) }) {
			t.Errorf("partial table with %q: %+v, coverage %+v", id, s.SwitchACLs, s.SwitchACLCoverage)
		}
		if want == "complete" && !slices.ContainsFunc(s.SwitchACLs, func(r SwitchACL) bool {
			return r.ID == id && r.RuleType == "IPV4" && r.Index == 7 && r.Enabled && r.Action == "BLOCK"
		}) {
			t.Errorf("replacement lost live priority: %+v", s.SwitchACLs)
		}
	}
	var v1 integrationACLRule
	if err := json.Unmarshal([]byte(`{"id":"exported-block","enabled":true,"type":"IPV4","action":"BLOCK","sourceFilter":{"type":"ANY"},"destinationFilter":{"type":"ANY"}}`), &v1); err != nil {
		t.Fatal(err)
	}
	v2 := decodeV2ACL(json.RawMessage(`{"_id":"exported-block","enabled":true,"type":"IPV4","action":"BLOCK","ip_acl_protocol":"ALL","traffic_source":{"type":"ANY"},"traffic_destination":{"type":"ANY"}}`), nil, nil)
	for _, row := range append(convertIntegrationACLs([]integrationACLRule{v1}, nil), v2) {
		s := &Snapshot{SwitchACLs: []SwitchACL{live, row}, SwitchACLCoverage: &SwitchACLCoverage{Status: "partial"}}
		apply(s)
		if s.SwitchACLCoverage.Status != "partial" || !strings.Contains(s.SwitchACLCoverage.Reason, "index") {
			t.Errorf("missing live index accepted: %+v", s.SwitchACLCoverage)
		}
	}
	for _, conflict := range []string{`"rule_type":"MAC"`, `"ip_version":"ipv6"`} {
		if err := os.WriteFile(path, []byte(`{"switch_acls":[{"id":"rule","enabled":true,"action":"BLOCK",`+conflict+`}]}`), 0600); err != nil {
			t.Fatal(err)
		}
		rows := []SwitchACL{{ID: "rule", RuleType: "IPV4", IPVersion: "ipv4", Index: 7, Enabled: true, Source: PolicyEndpoint{UnsupportedSelector: "acl.protocolFilter"}}}
		s := &Snapshot{SwitchACLs: rows, SwitchACLCoverage: aclCoverage(rows, nil)}
		apply(s)
		if s.SwitchACLCoverage.Status != "partial" || s.SwitchACLCoverage.Reason != "acl.protocolFilter" {
			t.Errorf("conflicting export %s certified: %+v", conflict, s.SwitchACLCoverage)
		}
	}
	row := decodeV2ACL(json.RawMessage(`{"_id":"rule","acl_index":3,"enabled":true,"type":"IPV4","action":"LOG","ip_acl_protocol":"ALL","traffic_source":{"type":"ANY"},"traffic_destination":{"type":"ANY"}}`), nil, nil)
	if err := os.WriteFile(path, []byte(`{"switch_acls":[{"id":"rule","action":"BLOCK"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	s = &Snapshot{SwitchACLs: []SwitchACL{row}, SwitchACLCoverage: &SwitchACLCoverage{Status: "partial"}}
	apply(s)
	if s.SwitchACLCoverage.Status != "complete" || s.SwitchACLs[0].Action != "BLOCK" {
		t.Errorf("supported export did not fill the unreadable action: %+v", s.SwitchACLCoverage)
	}
	if err := os.WriteFile(path, []byte(`{"switch_acls":[{"id":"rule"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	row.Action = ""
	s = &Snapshot{SwitchACLs: []SwitchACL{row}, SwitchACLCoverage: &SwitchACLCoverage{Status: "partial"}}
	apply(s)
	if s.SwitchACLCoverage.Status != "partial" || s.SwitchACLCoverage.Reason != "acl.action" {
		t.Errorf("export missing action certified: %+v", s.SwitchACLCoverage)
	}
	row = decodeV2ACL(json.RawMessage(`{"_id":"rule","acl_index":3,"enabled":true,"type":"IPV4","action":"BLOCK","ip_acl_protocol":"TCP","traffic_source":{"type":"IP_OR_SUBNET","ips_or_subnets":["192.0.2.1"],"ports":[-1]},"traffic_destination":{"type":"ANY"}}`), nil, nil)
	for _, tc := range []struct{ source, want string }{
		{`"ips":["192.0.2.1"],"ports":[443]`, "complete"}, {`"any_target":true,"ports":[443]`, "partial"},
	} {
		if err := os.WriteFile(path, []byte(`{"switch_acls":[{"id":"rule","action":"BLOCK","protocol":"tcp","source":{`+tc.source+`}}]}`), 0600); err != nil {
			t.Fatal(err)
		}
		s = &Snapshot{SwitchACLs: []SwitchACL{row}, SwitchACLCoverage: aclCoverage([]SwitchACL{row}, nil)}
		apply(s)
		if s.SwitchACLCoverage.Status != tc.want || !slices.Equal(s.SwitchACLs[0].Source.IPs, []string{"192.0.2.1"}) ||
			tc.want == "complete" && !slices.Equal(s.SwitchACLs[0].Source.Ports, []int{443}) {
			t.Errorf("port replacement %s: %+v, coverage %+v", tc.source, s.SwitchACLs[0], s.SwitchACLCoverage)
		}
	}
}

// TestSupplementACLScopes checks scope conflicts and compatible repairs in partial live rows.
func TestSupplementACLScopes(t *testing.T) {
	const mac = "02:00:00:00:aa:01"
	devs := aliases{"switch": mac}
	v2 := func(proto, fields, dst string) SwitchACL {
		return decodeV2ACL([]byte(`{"_id":"rule","acl_index":1,"type":"IPV4","enabled":true,"action":"BLOCK","ip_acl_protocol":"`+proto+`",`+fields+`"traffic_source":{"type":"ANY"},"traffic_destination":`+dst+`}`), aliases{"oid": "office"}, devs)
	}
	const any = `{"type":"ANY"}`
	const enforcers = `"enforce_on_all_switches":false,"specific_enforcers":["missing","switch"],`
	v1 := integrationACLRule{ID: "rule", Type: "IPV4", Enabled: new(true), Index: new(1), Action: "BLOCK", EnforcingDeviceFilter: &integrationDeviceRef{Type: "DEVICES", DeviceIDs: []string{"missing", "switch"}}}
	path := filepath.Join(t.TempDir(), "export.json")
	check := func(live SwitchACL, fields, want string) SwitchACL {
		t.Helper()
		if err := os.WriteFile(path, []byte(`{"switch_acls":[{"id":"rule","action":"`+live.Action+`",`+fields+`}]}`), 0600); err != nil {
			t.Fatal(err)
		}
		s := &Snapshot{SwitchACLs: []SwitchACL{live}, SwitchACLCoverage: aclCoverage([]SwitchACL{live}, nil)}
		if err := ApplySiteSupplement(s, path); err != nil {
			t.Fatal(err)
		}
		if s.SwitchACLCoverage.Status != want || want == "partial" && !reflect.DeepEqual(s.SwitchACLs[0], live) {
			t.Errorf("%s: got %+v, coverage %+v, want %s", fields, s.SwitchACLs[0], s.SwitchACLCoverage, want)
		}
		return s.SwitchACLs[0]
	}
	for _, row := range []SwitchACL{convertIntegrationACLs([]integrationACLRule{v1}, devs)[0], v2("ALL", enforcers, any)} {
		check(row, `"protocol":"all"`, "partial")
		check(row, `"device_macs":["02:00:00:00:aa:02"]`, "partial")
		fixed := check(row, `"protocol":"any","device_macs":["02:00:00:00:AA:01","02:00:00:00:aa:02"]`, "complete")
		if len(fixed.DeviceMACs) != 2 || fixed.Protocol != "all" {
			t.Error(fixed)
		}
	}
	v1.EnforcingDeviceFilter.DeviceIDs, v1.ProtocolFilter = []string{"switch"}, []string{"UNKNOWN"}
	fixed := check(convertIntegrationACLs([]integrationACLRule{v1}, devs)[0], `"protocol":"tcp","device_macs":["02:00:00:00:AA:01"]`, "complete")
	if fixed.Protocol != "tcp" || !slices.Equal(fixed.DeviceMACs, []string{mac}) {
		t.Error(fixed)
	}
	row := v2("TCP", `"ipv6_acl_protocol":"UDP",`, any)
	check(row, `"protocol":"all"`, "partial")
	check(row, `"protocol":"tcp"`, "complete")
	row = v2("TCP", "", `{"type":"NETWORK","network_ids":["missing","oid"],"ports":[443]}`)
	check(row, `"protocol":"tcp","destination":{"network_ids":["other"],"ports":[443]}`, "partial")
	check(row, `"protocol":"tcp","destination":{"any_target":true,"ports":[443]}`, "partial")
	check(row, `"protocol":"tcp","destination":{"network_ids":["office"],"any_port":true}`, "partial")
	check(row, `"protocol":"tcp","destination":{"network_ids":["other","office"],"ports":[443]}`, "complete")
	v1.ProtocolFilter, v1.EnforcingDeviceFilter.DeviceIDs = nil, nil
	check(convertIntegrationACLs([]integrationACLRule{v1}, nil)[0], `"protocol":"all"`, "partial")
	check(v2("ALL", `"enforce_on_all_switches":false,"specific_enforcers":[],`, any), `"protocol":"all"`, "partial")
	v1.EnforcingDeviceFilter, v1.NetworkIDs = nil, []string{""}
	check(convertIntegrationACLs([]integrationACLRule{v1}, nil)[0], `"protocol":"all"`, "partial")
	for _, fields := range []string{`"mac_acl_network_ids":["missing"],`, `"mac_acl_network_id":"oid","mac_acl_network_ids":["other"],`} {
		check(v2("ALL", fields, any), `"protocol":"all"`, "partial")
	}
	for _, tc := range []struct{ dst, exported string }{
		{`{"type":"NETWORK","network_ids":[]}`, `{"any_target":true,"network_ids":["office"],"any_port":true}`},
		{`{"type":"ANY","ports":[-1]}`, `{"any_target":true,"any_port":true,"ports":[53]}`},
		{`{"type":"IP_OR_SUBNET","ips_or_subnets":["192.0.2.1","invalid"]}`, `{"ips":["192.0.2.2"],"any_port":true}`},
		{`{"type":"ANY","ports":[443,-1]}`, `{"any_target":true,"ports":[53]}`},
	} {
		check(v2("ALL", "", tc.dst), `"destination":`+tc.exported, "partial")
	}
	v1.NetworkIDs = nil
	for _, tc := range []struct{ class, dst, exported string }{
		{"MAC", `{"type":"MAC_ADDRESSES","macAddresses":["02:00:00:00:aa:01",""]}`, `{"macs":["02:00:00:00:aa:02"],"any_port":true}`},
		{"IPV4", `{"type":"PORTS","ports":[-1],"items":[{"type":"PORT_NUMBER_RANGE","start":8000,"stop":8010}]}`, `{"any_target":true,"ports":[8000]}`},
		{"IPV4", `{"type":"IP_ADDRESSES","ips":["192.0.2.1"],"ports":[443],"matchOpposite":true}`, `{"ips":["192.0.2.1"],"ports":[443],"negate_target":true}`},
	} {
		v1.Type, v1.DestinationFilter = tc.class, new(integrationACLEndpoint)
		if err := json.Unmarshal([]byte(tc.dst), v1.DestinationFilter); err != nil {
			t.Fatal(err)
		}
		check(convertIntegrationACLs([]integrationACLRule{v1}, nil)[0], `"destination":`+tc.exported, "partial")
	}
	row = decodeV2ACL([]byte(`{"_id":"rule","acl_index":1,"type":"MAC","enabled":true,"action":"BLOCK","mac_acl_network_ids":["missing","oid"],"traffic_source":{"type":"ANY"},"traffic_destination":{"type":"ANY"}}`), aliases{"oid": "office"}, nil)
	fixed = check(row, `"network_ids":["office","other"]`, "complete")
	if !slices.Equal(fixed.NetworkIDs, []string{"office", "other"}) {
		t.Errorf("unresolved network not filled: %v", fixed.NetworkIDs)
	}
	v1 = integrationACLRule{ID: "rule", Type: "IPV4", Enabled: new(true), Index: new(1), Action: "ALLOW", ProtocolFilter: []string{"TCP", "ICMP"}}
	check(convertIntegrationACLs([]integrationACLRule{v1}, nil)[0], `"protocol":"udp"`, "partial")
	scope := []byte(`{"_id":"rule","acl_index":1,"type":"MAC","enabled":true,"action":"BLOCK","mac_acl_network_id":"oid-office","mac_acl_network_ids":["uuid"],"traffic_source":{"type":"ANY"},"traffic_destination":{"type":"ANY"}}`)
	check(decodeV2ACL(scope, aliases{"oid-office": "office", "uuid": "lab"}, nil), `"network_ids":["guest"]`, "partial")
	fixed = check(decodeV2ACL(scope, aliases{"oid-office": "office", "uuid": "office"}, nil), `"network_ids":["office"]`, "complete")
	if !slices.Equal(fixed.NetworkIDs, []string{"office"}) {
		t.Errorf("two aliases for one network changed scope: %v", fixed.NetworkIDs)
	}
}

// TestGlobalSwitchACLSupplement refreshes built-ins after each change to the
// custom table or its coverage and keeps borrowed custom priorities intact.
func TestGlobalSwitchACLSupplement(t *testing.T) {
	s := &Snapshot{
		Devices:           []Device{{MAC: "02:00:00:00:00:a1", SupportsGlobalACLs: new(true), SupportsL3Routing: new(true)}},
		SecuritySettings:  &SiteSecuritySettings{DeviceIsolationNetworkIDs: []string{"a"}, L3Isolation: []L3IsolationRule{{"a", []string{"b"}}}},
		SwitchACLCoverage: &SwitchACLCoverage{Status: "unavailable"},
	}
	path := filepath.Join(t.TempDir(), "supplement.json")
	for _, tc := range []struct {
		data, custom string
		builtIns     int
		index        int
	}{
		{`{"switch_acls":[{"id":"one","index":5}],"switch_acl_coverage":{"status":"partial"}}`, "one", 0, 5},
		{`{"switch_acl_coverage":{"status":"complete"}}`, "one", 2, 5},
		{`{"switch_acls":[{"id":"two","index":9}]}`, "two", 2, 9},
		{`{"switch_acl_coverage":{"status":"partial"}}`, "two", 0, 9},
		{`{"switch_acls":[]}`, "", 2, -1},
	} {
		if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := ApplySiteSupplement(s, path); err != nil {
			t.Fatal(err)
		}
		custom := 0
		for _, acl := range s.SwitchACLs {
			if IsGlobalSwitchACL(acl) {
				if acl.Index != tc.index+1 {
					t.Fatalf("built-in priority %d after %s", acl.Index, tc.data)
				}
			} else {
				custom++
				if acl.ID != tc.custom || acl.Index != tc.index {
					t.Fatalf("unexpected custom rule %+v", acl)
				}
			}
		}
		if (tc.custom != "") != (custom == 1) || len(s.SwitchACLs)-custom != tc.builtIns {
			t.Fatalf("unexpected ACLs after %s: %+v", tc.data, s.SwitchACLs)
		}
		before := slices.Clone(s.SwitchACLs)
		SyncGlobalSwitchACLs(s)
		if !reflect.DeepEqual(before, s.SwitchACLs) {
			t.Fatalf("repeated sync changed the rules after %s", tc.data)
		}
	}
	borrowed := []SwitchACL{{ID: "highest", Index: math.MaxInt}}
	s.SwitchACLs = borrowed
	SyncGlobalSwitchACLs(s)
	if borrowed[0].Index != math.MaxInt || s.SwitchACLs[0].Index != math.MaxInt-1 {
		t.Fatalf("refresh altered the caller's priorities: %v, %v", borrowed, s.SwitchACLs)
	}
}

// TestIntegrationNetworkTagConflict keeps legacy inventory on its own VLAN when a name is reused.
func TestIntegrationNetworkTagConflict(t *testing.T) {
	items := []integrationNetwork{{ID: "current", Name: "Office", VLANID: "20"}}
	legacy := []rawNetwork{{ID: "retired", Name: "Office", VLAN: "10", IPv6Subnet: "2001:db8:10::1/64"}}
	if err := new(Controller).enrichIntegrationNetworks(context.Background(), "", items, legacy, true); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(items[0].collectedIPv6, legacy[0].IPv6Subnet) {
		t.Fatalf("reused name imported prefixes %v", items[0].collectedIPv6)
	}
	ids := networkAliases([]Network{{ID: "current", Name: "Office", VLAN: "20"}}, legacy)
	if id := ids["retired"]; id != "" {
		t.Fatalf("legacy ID resolved to conflicting VLAN %q", id)
	}
}

// TestLocalScannerIPs keeps routed source addresses stable across duplicate interface entries.
func TestLocalScannerIPs(t *testing.T) {
	var addrs []net.Addr
	for _, raw := range []string{"fd00::20/64", "192.0.2.4/24", "::ffff:192.0.2.4/128", "127.0.0.1/8",
		"::1/128", "fe80::1/64", "169.254.1.1/16", "::/128", "0.0.0.0/32", "ff02::1/128"} {
		ip, network, err := net.ParseCIDR(raw)
		if err != nil {
			t.Fatal(err)
		}
		network.IP = ip
		addrs = append(addrs, network)
	}
	if got := localScannerIPs(addrs); !slices.Equal(got, []string{"192.0.2.4", "fd00::20"}) {
		t.Errorf("local scanner IPs = %v", got)
	}
}

// TestIDSLogIdentity preserves concurrent LAN and WAN hits when the controller omits event IDs.
func TestIDSLogIdentity(t *testing.T) {
	entry := rawSystemLogEntry{Category: "THREATS", MessageRaw: "Signature matched"}
	entry.Parameters = map[string]json.RawMessage{"DST_IP": json.RawMessage(`"10.0.0.1"`)}
	lan, _ := entry.controllerEvent()
	entry.Parameters = map[string]json.RawMessage{"DESTINATION_IP": json.RawMessage(`"198.51.100.5"`)}
	wan, _ := entry.controllerEvent()
	if lan.ID == wan.ID || wan.DstIP != "198.51.100.5" {
		t.Fatalf("distinct IPS destinations collapsed: LAN=%+v WAN=%+v", lan, wan)
	}
}

// TestScannerLogDestinations limits attribution to the scanner and a confirmed local destination.
func TestScannerLogDestinations(t *testing.T) {
	snap := Snapshot{
		ScannerIPs: []string{"192.0.2.4"},
		Clients:    []Client{{IPv6: []string{"2001:db8::123"}}},
		Devices:    []Device{{IP: "198.51.100.17"}},
	}
	for _, tc := range []struct {
		dst  string
		scan bool
	}{
		{"", false}, {"100.127.255.255", true}, {"100.128.0.1", false},
		{"fd18::10", true}, {"2001:0DB8::0123", true}, {"2001:db8::124", false},
		{"198.51.100.17", true}, {"198.51.100.18", false}, {"10.invalid", false},
	} {
		ev := ControllerLogEvent{Kind: "ids_threat", SrcIP: "::ffff:192.0.2.4", DstIP: tc.dst, Severity: "high"}
		got := snap.SiteLog(ev)
		if (got.Kind == "scanner_ips_blocked") != tc.scan || (got.Severity == "info") != tc.scan {
			t.Errorf("destination %q: kind=%s severity=%s", tc.dst, got.Kind, got.Severity)
		}
	}
	for _, ev := range []ControllerLogEvent{
		{Kind: "ids_threat", SrcIP: "192.0.2.5", DstIP: "10.0.0.1"},
		{Kind: "honeypot_hit", SrcIP: "192.0.2.4", DstIP: "10.0.0.1"},
	} {
		if snap.SiteLog(ev) != ev {
			t.Errorf("reclassified unrelated event %+v", ev)
		}
	}
}

// TestRemoteUserVPNWireGuardMerge checks the peer list, count and coverage
// reported by a snapshot when each VPN feed is available, unsupported or down.
func TestRemoteUserVPNWireGuardMerge(t *testing.T) {
	v2 := VPNConnection{ID: "ovpn-1", Name: "OpenVPN", User: "alice", Type: "openvpn", LocalIP: "2001:db8::2", RemoteIP: "203.0.113.5"}
	legacy := VPNConnection{ID: "ovpn-dup", Name: "ovpnsrv1", User: "Alice", Type: "openvpn-server", LocalIP: "2001:0db8:0:0::2", RemoteIP: "::ffff:203.0.113.5"}
	laptop := VPNConnection{ID: "wg-1", Name: "wgsrv1", User: "Laptop", Type: "wireguard-server", LocalIP: "192.0.2.2", RemoteIP: "198.51.100.20"}
	second := laptop
	second.ID, second.LocalIP = "wg-2", "192.0.2.3"

	for _, tc := range []struct {
		name       string
		v2, remote int
		remoteErr  string
		peers      []VPNConnection
		available  bool
		missing    []string
	}{
		{"both available", 200, 200, "", []VPNConnection{v2, laptop, second}, true, nil},
		{"remote unsupported", 200, 404, "", []VPNConnection{v2}, true, nil},
		{"v2 forbidden", 403, 200, "", []VPNConnection{laptop, second, legacy}, true, nil},
		{"permission denied with 401", 200, 401, "api.err.NoPermission", []VPNConnection{v2}, true, nil},
		{"session expired with 401", 200, 401, "api.err.LoginRequired", []VPNConnection{v2}, false, []string{"remote-user-vpn (HTTP 401)"}},
		{"permission denied in envelope", 200, 200, "api.err.NoPermission", []VPNConnection{v2}, true, nil},
		{"not found in envelope", 200, 200, "api.err.NotFound", []VPNConnection{v2}, true, nil},
		{"session expired in envelope", 200, 200, "api.err.LoginRequired", []VPNConnection{v2}, false, []string{"remote-user-vpn (api.err.LoginRequired)"}},
		{"remote failure", 200, 500, "", []VPNConnection{v2}, false, []string{"remote-user-vpn (HTTP 500)"}},
		{"both unsupported", 400, 404, "", nil, false, []string{"remote-user-vpn (HTTP 404)", "vpn-connections (HTTP 400)"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(config.UniFiConfig{URL: "https://unifi", APIKey: "test-key"})
			if err != nil {
				t.Fatal(err)
			}
			c.httpClient.Transport = controllerTransport(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == integrationV1Prefix+"/sites":
					io.WriteString(w, `{"offset":0,"count":1,"totalCount":1,"data":[{"id":"s1","internalReference":"default"}]}`)
				case strings.HasPrefix(r.URL.Path, integrationV1Prefix+"/"):
					io.WriteString(w, `{"offset":0,"count":0,"totalCount":0,"data":[]}`)
				case r.URL.Path == "/proxy/network/api/s/default/stat/health":
					io.WriteString(w, `{"data":[{"subsystem":"vpn","remote_user_num_active":0}]}`)
				case r.URL.Path == "/proxy/network/v2/api/site/default/vpn/connections":
					w.WriteHeader(tc.v2)
					io.WriteString(w, `{"connections":[{"id":"ovpn-1","name":"OpenVPN","user":"alice","type":"openvpn","local_ip":"2001:db8::2","remote_ip":"203.0.113.5"}]}`)
				case r.URL.Path == "/proxy/network/api/s/default/stat/remoteuservpn":
					w.WriteHeader(tc.remote)
					if tc.remoteErr != "" {
						fmt.Fprintf(w, `{"meta":{"rc":"error","msg":%q}}`, tc.remoteErr)
						return
					}
					io.WriteString(w, `{"meta":{"rc":"ok"},"data":[
						{"id":"wg-1","interface":"wgsrv1","tunnel_ip":"192.0.2.2","user":"Laptop","remote_ip":"198.51.100.20","vpn_type":"wireguard-server","up":true},
						{"id":"wg-2","interface":"wgsrv1","tunnel_ip":"192.0.2.3","user":"Laptop","remote_ip":"198.51.100.20","vpn_type":"wireguard-server","up":1},
						{"id":"offline-phone","up":false},
						{"id":"offline-tablet","up":0},
						{"id":"ovpn-dup","interface":"ovpnsrv1","tunnel_ip":"2001:0db8:0:0::2","user":"Alice","remote_ip":"::ffff:203.0.113.5","vpn_type":"openvpn-server"}
					]}`)
				default:
					io.WriteString(w, `{"meta":{"rc":"ok"},"data":[]}`)
				}
			})
			snap, err := c.FetchSnapshot(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if snap.Health == nil || snap.Health.ActiveVPNUsers != len(tc.peers) || !slices.Equal(snap.Health.VPNConnections, tc.peers) {
				t.Errorf("health = %+v, want %d peers %+v", snap.Health, len(tc.peers), tc.peers)
			}
			var missing []string
			for _, feed := range snap.Visibility.MissingFeeds {
				if strings.HasPrefix(feed, "vpn-connections") || strings.HasPrefix(feed, "remote-user-vpn") {
					missing = append(missing, feed)
				}
			}
			slices.Sort(missing)
			if snap.Visibility.VPNAvailable != tc.available || !slices.Equal(missing, tc.missing) {
				t.Errorf("VPNAvailable=%t missing=%v, want %t %v", snap.Visibility.VPNAvailable, missing, tc.available, tc.missing)
			}
		})
	}
}

// TestMergeSparseVPNSessions checks that backfilling a v2 peer keeps its
// identity and leaves other sessions behind the same NAT separately visible.
func TestMergeSparseVPNSessions(t *testing.T) {
	got := mergeRemoteUserVPNs([]VPNConnection{
		{Name: "Office", User: "ALICE", RemoteIP: "198.51.100.1"},
		{ID: "shared", Type: "ipsec"},
	}, []rawRemoteUserVPN{
		{ID: "wg-1", Name: "wgsrv1", User: "alice", VPNType: "wireguard-server", TunnelIP: "192.0.2.1", RemoteIP: "198.51.100.1"},
		{ID: "wg-2", User: "alice", VPNType: "wireguard", RemoteIP: "198.51.100.1"},
		{ID: "shared", User: "bob", VPNType: "openvpn"},
		{ID: "shared", Name: "Office IPsec", User: "carol", VPNType: "ipsec-server", RemoteIP: "203.0.113.1"},
	})
	want := []VPNConnection{
		{ID: "wg-1", Name: "Office", User: "ALICE", Type: "wireguard-server", LocalIP: "192.0.2.1", RemoteIP: "198.51.100.1"},
		{ID: "shared", Name: "Office IPsec", User: "carol", Type: "ipsec", RemoteIP: "203.0.113.1"},
		{ID: "wg-2", User: "alice", Type: "wireguard", RemoteIP: "198.51.100.1"},
		{ID: "shared", User: "bob", Type: "openvpn"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("merged sessions = %+v, want %+v", got, want)
	}
}

// TestSwitchPortDeviceLock checks that overrides can change the binding while
// the switch supplies the live trust status, even when a port profile is missing.
func TestSwitchPortDeviceLock(t *testing.T) {
	const mac = "00:00:5e:00:53:ab"
	var rd rawDevice
	err := json.Unmarshal([]byte(`{
		"port_table": [
			{"port_idx":1,"trusted_port_mac":" 00-00-5E-00-53-AB ","trusted_port_status":" Trusted ","port_security_enabled":false},
			{"port_idx":2,"trusted_port_mac":"00:00:5e:00:53:ff","trusted_port_status":"untrusted","portconf_id":"missing"},
			{"port_idx":3,"trusted_port_mac":"00:00:5e:00:53:ab","trusted_port_status":"trusted","portconf_id":"missing"},
			{"port_idx":4,"trusted_port_status":"trusted","portconf_id":"missing"},
			{"port_idx":5,"trusted_port_status":"untrusted","port_security_enabled":true},
			{"port_idx":6,"portconf_id":"missing"},
			{"port_idx":7,"trusted_port_mac":"00:00:5e:00:53:ab"}
		],
		"port_overrides": [
			{"port_idx":1,"name":"Renamed"},
			{"port_idx":2,"trusted_port_mac":"00:00:5E:00:53:AB","trusted_port_status":"trusted"},
			{"port_idx":3,"trusted_port_mac":""},
			{"port_idx":4,"trusted_port_mac":"pending"},
			{"port_idx":7,"trusted_port_status":"trusted"}
		]
	}`), &rd)
	if err != nil {
		t.Fatal(err)
	}
	ports := convertSwitchPorts(rd, nil, nil, "")
	want := []struct {
		mac, status     string
		manual, unknown bool
	}{
		{mac, "trusted", false, false},
		{mac, "untrusted", false, true},
		{"", "", false, true},
		{"", "", false, true},
		{"", "", true, false},
		{"", "", false, true},
		{mac, "", false, false},
	}
	if len(ports) != len(want) {
		t.Fatalf("got %d ports, want %d", len(ports), len(want))
	}
	for i, w := range want {
		p := ports[i]
		if p.TrustedPortMAC != w.mac || p.TrustedPortStatus != w.status || p.PortSecurityEnabled != w.manual ||
			p.PortSecurityUnknown != w.unknown || p.DeviceLocked() != (w.mac != "" || w.manual) {
			t.Errorf("port %d: %+v", p.PortIdx, p)
		}
	}
}

// TestSwitchPortInvalidDeviceLock rejects addresses that cannot identify a single Ethernet device.
func TestSwitchPortInvalidDeviceLock(t *testing.T) {
	for _, mac := range []string{"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "02:00:5e:00:53:ab:cd:ef"} {
		rd := rawDevice{PortTable: []rawPort{{PortIdx: 1, TrustedPortMAC: &mac, TrustedPortStatus: "untrusted"}}}
		port := convertSwitchPorts(rd, nil, nil, "")[0]
		if port.DeviceLocked() || port.TrustedPortMAC != "" || port.TrustedPortStatus != "" {
			t.Errorf("accepted device lock for %s: %+v", mac, port)
		}
	}
}

// TestSwitchPortSettingsPrecedence exercises the shared wire fields in live
// records, manual overrides and profiles, including explicit false settings.
func TestSwitchPortSettingsPrecedence(t *testing.T) {
	var table, override rawPort
	var profile rawPortConf
	for _, wire := range []struct {
		body string
		dst  any
	}{
		{`{"port_idx":1,"enable":true,"portconf_id":"p","dot1x_status":"authorized","dot1x_ctrl":"mac_based","voice_networkconf_id":"live","stp_port_mode":true,"mirror_port_idx":2,"aggregate_num_ports":2}`, &table},
		{`{"port_idx":1,"enable":false,"dot1x_ctrl":"auto","voice_networkconf_id":"override","stp_port_mode":false,"mirror_port_idx":3,"aggregate_num_ports":3}`, &override},
		{`{"_id":"p","dot1x_ctrl":"multi_host","voice_networkconf_id":"profile","stp_port_mode":true,"mirror_port_idx":4,"aggregate_num_ports":4}`, &profile},
	} {
		if err := json.Unmarshal([]byte(wire.body), wire.dst); err != nil {
			t.Fatal(err)
		}
	}
	networks := map[string]Network{"live": {ID: "v2", Name: "Phones"}, "override": {ID: "v3", Name: "VoIP"}, "profile": {ID: "v4", Name: "Voice"}}
	type settings struct {
		mode, voiceID, voiceName string
		stp                      *bool
		source, count            int
	}
	live := settings{"mac_based", "v2", "Phones", new(true), 2, 2}
	manual := settings{"auto", "v3", "VoIP", new(false), 3, 3}
	inherited := settings{"multi_host", "v4", "Voice", new(true), 4, 4}
	for _, tc := range []struct {
		name, pref string
		base, ov   rawPort
		profile    rawPortConf
		want       settings
		enabled    bool
	}{
		{"table only", "manual", table, rawPort{}, profile, live, true},
		{"manual override", "manual", table, override, profile, manual, false},
		{"implicit override", "", table, override, profile, manual, false},
		{"explicit profile", "auto", table, override, profile, inherited, false},
		{"implicit profile defaults", "", rawPort{PortIdx: 1, PortConfID: "p", Dot1XStatus: "authorized"}, rawPort{}, profile, inherited, true},
		{"profile clears stale values", "auto", table, override, rawPortConf{}, settings{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.base.SettingPreference = tc.pref
			device := rawDevice{PortTable: []rawPort{tc.base}, PortOverrides: []rawPort{tc.ov}}
			p := convertSwitchPorts(device, networks, map[string]rawPortConf{"p": tc.profile}, "")[0]
			got := settings{p.Dot1XCtrl, p.VoiceNetworkID, p.VoiceNetworkName, p.STPPortMode, p.MirrorPortIdx, p.AggregateNumPorts}
			if !reflect.DeepEqual(got, tc.want) || p.Enabled != tc.enabled || p.Dot1XStatus != "authorized" || p.IsAggregated() != (tc.want.count > 1) {
				t.Fatalf("effective port: %+v", p)
			}
		})
	}
}

// TestSwitchPortWANAndLAG verifies physical WAN identity even on a down link
// and accepts both forms of aggregated_by within the same inventory response.
func TestSwitchPortWANAndLAG(t *testing.T) {
	var d rawDevice
	if err := json.Unmarshal([]byte(`{
		"wan1":{"port_idx":2,"name":"Fiber","ip":"192.0.2.1","ifname":"eth1","up":true},
		"wan2":{"port_idx":3,"name":"Backup","ifname":"eth2","up":false},
		"port_table":[{"port_idx":1,"network_name":" wAn1 ","aggregated_by":false},
			{"port_idx":2,"network_name":"Fiber"},{"port_idx":3,"network_name":"Backup"},
			{"port_idx":4,"native_networkconf_id":"net1"},{"port_idx":5,"native_networkconf_id":"net2"},
			{"port_idx":6,"op_mode":"aggregate"},{"port_idx":7,"aggregated_by":6},{"port_idx":8,"aggregated_by":true},
			{"port_idx":9,"op_mode":"Mirror","enable":false},{"port_idx":10,"aggregated_by":0},{"port_idx":11,"op_mode":"switch","aggregate_num_ports":3},
			{"port_idx":12,"aggregated_by":"6"},{"port_idx":13,"aggregated_by":"13"}],
		"port_overrides":[{"port_idx":9,"enable":true}]}`), &d); err != nil {
		t.Fatal(err)
	}
	if d.WAN1.PortIdx != 2 || d.WAN2.PortIdx != 3 {
		t.Fatalf("WAN descriptors: %+v %+v", d.WAN1, d.WAN2)
	}
	ports := convertSwitchPorts(d, map[string]Network{"net1": {Name: "Primary ISP", Purpose: "wan"}, "net2": {Name: "Standby ISP", Purpose: "wan2"}}, nil, "LAN")
	for i, p := range ports {
		if p.IsWAN != (i < 5) || p.IsAggregated() != (i >= 5 && i <= 7 || i == 11) || p.IsLAGMember != (i == 6 || i == 7 || i == 11) || p.IsMirror() != (i == 8) || !p.Enabled {
			t.Errorf("unexpected port roles: %+v", p)
		}
		wantPrimary := 0
		if i == 6 || i == 11 {
			wantPrimary = 6
		}
		if p.AggregatedBy != wantPrimary {
			t.Errorf("port #%d primary = %d", p.PortIdx, p.AggregatedBy)
		}
	}
	d.PortTable[1].NativeNetworkConfID = "office"
	d.PortTable[2].NetworkName = " LaN2 "
	ports = convertSwitchPorts(d, map[string]Network{"office": {ID: "office", Name: "Office", Purpose: "corporate"}}, nil, "LAN")
	if ports[1].IsWAN || ports[2].IsWAN || ports[1].NativeNetworkName != "Office" || ports[2].NativeNetworkName != "LAN" {
		t.Fatalf("reassigned WAN ports: %+v", ports[1:3])
	}
}

// TestPortOverridesDuringProfileOutage preserves an explicit unlock and
// administrative disable even when the previous profile still allowed the port.
func TestPortOverridesDuringProfileOutage(t *testing.T) {
	d := rawDevice{PortTable: []rawPort{{PortIdx: 1, PortConfID: "profile", SettingPreference: "auto"}},
		PortOverrides: []rawPort{{PortIdx: 1, Enable: new(true), TrustedPortMAC: new("00:00:5e:00:53:01")}}}
	old := convertSwitchPorts(d, nil, map[string]rawPortConf{"profile": {Dot1XCtrl: "mac_based"}}, "")[0]
	d.PortOverrides[0] = rawPort{PortIdx: 1, Enable: new(false), TrustedPortMAC: new("")}
	next := convertSwitchPorts(d, nil, nil, "")[0]
	next.RestorePortProfile(old)
	if next.Enabled || next.TrustedPortMAC != "" || next.TrustedPortStatus != "" || next.Dot1XCtrl != "mac_based" {
		t.Fatalf("profile restoration lost a direct override: %+v", next)
	}
}

// TestPortProfileRoles keeps direct monitor and aggregate roles through profile
// refreshes and refuses stale authentication settings when the profile is absent.
func TestPortProfileRoles(t *testing.T) {
	profiles := map[string]rawPortConf{"p": {OpMode: "switch", Dot1XCtrl: "mac_based", VoiceNetworkConfID: "old", PoEMode: "auto", STPPortMode: new(true), Isolation: new(true), PortSecurityEnabled: new(true)}}
	for _, mode := range []string{"mirror", "aggregate"} {
		d := rawDevice{PortTable: []rawPort{{PortIdx: 1, PortConfID: "p", SettingPreference: "auto", OpMode: mode, MirrorPortIdx: 7, AggregateNumPorts: 2, Dot1XCtrl: "auto", TrustedPortMAC: new("00:00:5e:00:53:01")}}}
		old := convertSwitchPorts(d, nil, profiles, "")[0]
		if old.OpMode != mode || old.MirrorPortIdx != 7 || old.AggregateNumPorts != 2 || !old.ProfileAuto || old.Dot1XCtrl != "mac_based" {
			t.Fatal(old)
		}
		// A normalized snapshot can report a role change without the raw profile records.
		current := SwitchPort{PortIdx: 1, PortConfID: "p", ProfileManaged: true, ProfileAuto: true, OpMode: "switch"}
		current.RestorePortProfile(old)
		if current.OpMode != "switch" || current.MirrorPortIdx != 0 || current.AggregateNumPorts != 0 {
			t.Fatalf("restored stale %s role on a switch port: %+v", mode, current)
		}
		d.PortTable[0].TrustedPortMAC = nil
		missing := convertSwitchPorts(d, nil, nil, "")[0]
		missing.RestorePortProfile(missing)
		if missing.Dot1XCtrl != "" || !missing.PortSecurityUnknown || missing.DeviceLocked() {
			t.Fatalf("credited an unavailable profile: %+v", missing)
		}
		d.PortTable[0] = rawPort{PortIdx: 1, PortConfID: "p", OpMode: "mirror", Dot1XCtrl: "force_authorized",
			VoiceNetworkConfID: "new", MirrorPortIdx: 4, STPPortMode: new(false), PortSecurityEnabled: new(false), Isolation: new(false)}
		next := convertSwitchPorts(d, nil, nil, "")[0]
		next.RestorePortProfile(old)
		if next.ProfileAuto || next.OpMode != "mirror" || next.MirrorPortIdx != 4 || next.Dot1XCtrl != "force_authorized" ||
			next.PoEMode != "auto" || next.VoiceNetworkID != "new" || next.VoiceNetworkName != "" || *next.STPPortMode || next.PortSecurityEnabled ||
			next.Isolation || next.TrustedPortMAC != "" || next.TrustedPortStatus != "" {
			t.Fatalf("overwrote a direct change during profile outage: %+v", next)
		}
	}
}

// TestGlobalSwitchAdvisoryPresence preserves explicit false and valid siblings
// when another optional setting is malformed or absent.
func TestGlobalSwitchAdvisoryPresence(t *testing.T) {
	for _, enabled := range []any{nil, false, true, "true"} {
		row := map[string]any{"key": "global_switch", "stp_version": "rstp", "dhcp_snoop": true, "dot1x_fallback_networkconf_id": 3}
		if enabled != nil {
			row["dot1x_portctrl_enabled"] = enabled
		}
		gs, err := readGlobalSwitch([]map[string]any{row})
		on, known := enabled.(bool)
		if err != nil || (gs.Dot1XEnabled != nil) != known || known && *gs.Dot1XEnabled != on ||
			gs.DHCPSnooping == nil || !*gs.DHCPSnooping || gs.STPVersion != "rstp" || gs.Dot1XFallbackNetworkID != "" {
			t.Fatalf("enablement %v: %+v, %v", enabled, gs, err)
		}
	}
}

// TestRemovedOverridesDuringProfileOutage compares successive cached refreshes
// with a fresh profile after the switch stops reporting direct restrictions.
func TestRemovedOverridesDuringProfileOutage(t *testing.T) {
	profiles := map[string]rawPortConf{"p": {Forward: "native", OpMode: "switch", PoEMode: "auto"}}
	d := rawDevice{PortTable: []rawPort{{PortIdx: 1, PortConfID: "p", Dot1XCtrl: "mac_based", OpMode: "mirror",
		MirrorPortIdx: 7, VoiceNetworkConfID: "phones", PortSecurityEnabled: new(true), Isolation: new(true)}}}
	old := convertSwitchPorts(d, nil, profiles, "LAN")[0]
	for _, pref := range []string{"", "auto"} {
		d.PortTable[0] = rawPort{PortIdx: 1, PortConfID: "p", SettingPreference: pref, OpMode: "aggregate", AggregateNumPorts: 2}
		want := convertSwitchPorts(d, nil, profiles, "LAN")[0]
		got := convertSwitchPorts(d, nil, nil, "LAN")[0]
		got.RestorePortProfile(old)
		got.RestorePortProfile(old)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("preference %q: restored %+v, fresh %+v", pref, got, want)
		}
		old = got
	}
}

// TestWirelessSnapshot checks both controller paths against the same VLAN and AP
// inventory. The credential fields contain non-string sentinels so accidentally
// decoding them as passwords also fails the test.
func TestWirelessSnapshot(t *testing.T) {
	const base = integrationV1Prefix + "/sites/site"
	const mac = "02:00:00:00:00:ab"
	for _, tc := range []struct {
		name                    string
		legacy, groups, partial bool
	}{
		{name: "legacy enrichment", legacy: true, groups: true},
		{name: "optional groups unsupported", legacy: true},
		{name: "integration detail"},
		{name: "incomplete integration detail", partial: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := func(w http.ResponseWriter, rows ...string) {
				fmt.Fprintf(w, `{"offset":0,"count":%d,"totalCount":%d,"data":[%s]}`, len(rows), len(rows), strings.Join(rows, ","))
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case integrationV1Prefix + "/sites":
					page(w, `{"id":"site","internalReference":"default"}`)
				case base + "/networks":
					page(w, `{"id":"n1","name":"Office","vlanId":1}`, `{"id":"n2","name":"Sensors","vlanId":20}`)
				case base + "/devices":
					page(w, `{"id":"ap","macAddress":"02:00:00:00:00:AB","model":"U7"}`, `{"id":"sw","macAddress":"02:00:00:00:00:01","model":"USW"}`)
				case "/proxy/network/api/s/default/rest/networkconf":
					io.WriteString(w, `{"data":[{"_id":"old1","external_id":"n1","name":"Office"},{"_id":"old2","external_id":"n2","name":"Sensors"}]}`)
				case "/proxy/network/v2/api/site/default/apgroups":
					if tc.groups {
						io.WriteString(w, `[{"_id":"g","device_macs":["02-00-00-00-00-AB","02:00:00:00:00:ab"]}]`)
					} else {
						http.NotFound(w, r)
					}
				case "/proxy/network/api/s/default/stat/device":
					if !tc.legacy {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					io.WriteString(w, `{"data":[{"mac":"02:00:00:00:00:AB","vap_table":[
						{"essid":"Shared","wlanconf_id":"w","bssid":"02:00:00:00:01:AA","is_guest":true},
						{"essid":"Guests","wlanconf_id":"g","up":true,"usage":"GuEsT"},{"essid":"Shared","wlanconf_id":"w","usage":"USER","up":true},{"essid":"Down","up":false},
						{"essid":"Backhaul","usage":"downlink"},{"essid":"Mesh","usage":"mesh"},
						{"essid":"Mesh","usage":"uplink","bssid":"02:00:00:00:01:BB"},{"essid":"","wlanconf_id":"hidden"}]}]}`)
				case "/proxy/network/api/s/default/rest/wlanconf":
					if !tc.legacy {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					io.WriteString(w, `{"data":[{"_id":"w","name":"Shared","enabled":true,"networkconf_id":"old1",
						"security":"wpapsk","wpa_mode":"wpa2","wpa_enc":"CCMP","wpa3_support":true,"wpa3_transition":true,
						"private_preshared_keys_enabled":true,"x_passphrase":{"discard":true},
						"private_preshared_keys":[{"networkconf_id":"old2","password":{"discard":true}},{"networkconf_id":"old2"}],
						"ap_group_ids":["g"],"ap_group_mode":"groups","l2_isolation":true}]}`)
				case base + "/wifi/broadcasts":
					if tc.legacy {
						t.Error("unnecessary broadcast fallback")
					}
					page(w, `{"id":"w","name":"Shared","enabled":true,"network":{"type":"NATIVE"},
						"securityConfiguration":{"type":"WPA2_PERSONAL","presharedKeyNetworkIds":[{"type":"SPECIFIC","networkId":"n2"}]}}`,
						`{"id":"z","name":"Visitors","enabled":true}`)
				case base + "/wifi/broadcasts/w":
					io.WriteString(w, `{"id":"w","clientIsolationEnabled":true,"securityConfiguration":{"type":"WPA2_PERSONAL","pmfMode":"OPTIONAL","passphrase":{"discard":true}},
						"broadcastingDeviceFilter":{"type":"DEVICES","deviceIds":["ap"]}}`)
				case base + "/wifi/broadcasts/z":
					if tc.partial {
						http.NotFound(w, r)
						return
					}
					io.WriteString(w, `{"id":"z","clientIsolationEnabled":false,"network":{"type":"SPECIFIC","networkId":"n2"},
						"securityConfiguration":{"type":"OPEN","encryption":"ENHANCED_OPEN_WITH_TRANSITION"},"hotspotConfiguration":{"type":"CAPTIVE_PORTAL"}}`)
				case base + "/devices/ap":
					if tc.legacy {
						t.Error("unnecessary device detail fallback")
					}
					io.WriteString(w, `{"id":"ap","uplink":{"deviceId":"sw"}}`)
				case base + "/devices/sw":
					io.WriteString(w, `{"id":"sw","interfaces":{"ports":[{"idx":1,"state":"UP","connector":"RJ45","speedMbps":1000,"maxSpeedMbps":2500},{"idx":2,"state":"DOWN","speedMbps":1000}]}}`)
				default:
					if strings.HasPrefix(r.URL.Path, base+"/") {
						page(w)
					} else {
						http.NotFound(w, r)
					}
				}
			}))

			defer srv.Close()
			ctrl, err := New(config.UniFiConfig{URL: srv.URL, Site: "default", APIKey: "test", InsecureSkipVerify: true})
			if err != nil {
				t.Fatal(err)
			}
			s, err := ctrl.FetchSnapshot(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			missing := strings.Join(s.Visibility.MissingFeeds, "|")
			if s.Visibility.WLANsAvailable == tc.partial || strings.Contains(missing, "wlan-config") != tc.partial || strings.Contains(missing, "apgroups") {
				t.Fatalf("unexpected visibility: %+v", s.Visibility)
			}
			if tc.partial {
				if s.WLANs != nil {
					t.Fatalf("incomplete broadcast inventory: %+v", s.WLANs)
				}
				return
			}
			if len(s.WLANs) == 0 || len(s.Devices) != 2 {
				t.Fatal("wireless inventory missing")
			}
			w := s.WLANs[0]
			if w.NetworkID != "n1" || !w.Enabled || !w.L2Isolation || !w.PPSKEnabled || !slices.Equal(w.PPSKNetworkIDs, []string{"n2"}) ||
				!slices.Equal(w.AllNetworkNames(), []string{"Office", "Sensors"}) || !w.ServesNetwork("n2", "") || !w.ServesNetwork("", "sensors") || w.ServesNetwork("n3", "Sensors") {
				t.Fatalf("incorrect WLAN assignments: %+v", w)
			}
			if tc.legacy {
				if w.WPAEnc != "ccmp" || w.EffectiveSecurityClass() != "wpa2-wpa3-psk" || w.APGroupMode != "groups" || !slices.Equal(w.APGroupIDs, []string{"g"}) ||
					!slices.Equal(s.Devices[0].BroadcastSSIDs, []string{"Guests", "Shared"}) || !slices.Equal(s.Devices[0].BroadcastWLANIDs, []string{"g", "w"}) ||
					!slices.Equal(s.Devices[0].BSSIDs, []string{"02:00:00:00:01:aa", "02:00:00:00:01:bb"}) {
					t.Fatal("legacy WLAN or radio metadata lost")
				}
			} else {
				if w.PMFMode != "optional" || w.EffectiveSecurityClass() != "wpa2-psk" || s.Devices[0].UplinkMAC != "02:00:00:00:00:01" || len(s.Devices[1].Ports) != 2 {
					t.Fatal("integration detail metadata lost")
				}
				for i, p := range s.Devices[1].Ports {
					if !p.TaggedVLANUnknown || !p.PortSecurityUnknown || !p.IsolationUnknown || !p.Enabled || p.Up != (i == 0) || p.PortIdx != i+1 {
						t.Errorf("incorrect fallback port: %+v", p)
					}
				}
				ports := s.Devices[1].Ports
				if ports[0].Speed != 1000 || ports[0].MaxSpeedMbps != 2500 || ports[0].Media != "RJ45" || ports[1].Speed != 0 {
					t.Fatalf("incorrect link speeds: %+v", ports)
				}
				if len(s.WLANs) != 2 || w.IsGuest || !s.WLANs[1].IsGuest || !s.WLANs[1].OWE || s.WLANs[1].Security != "owe_transition" {
					t.Fatal("OWE guest detail missing")
				}
			}
			if tc.groups || !tc.legacy {
				if !slices.Equal(w.BroadcastAPMACs, []string{mac}) {
					t.Errorf("broadcast members = %v", w.BroadcastAPMACs)
				}
			} else if w.BroadcastAPMACs != nil {
				t.Error("missing AP groups must leave the scope unknown")
			}
			safe, err := json.Marshal(s)
			if err != nil || bytes.Contains(safe, []byte("discard")) || bytes.Contains(safe, []byte("passphrase")) || bytes.Contains(safe, []byte("private_preshared_keys")) {
				t.Fatal("snapshot must serialize only wireless metadata")
			}
		})
	}
}

// TestWirelessSecurityModes checks legacy wire flags, including controllers
// that signal Enhanced Open without changing the open security value.
func TestWirelessSecurityModes(t *testing.T) {
	for _, tc := range []struct{ wire, class string }{
		{`{"security":"open"}`, "open"},
		{`{"security":"open","owe":true}`, "owe"},
		{`{"security":"owe"}`, "owe"},
		{`{"security":"owe_transition"}`, "owe"},
		{`{"wpa_mode":"owe"}`, "owe"},
		{`{"security":"wep"}`, "wep"},
		{`{"security":"wpapsk","wpa_mode":"wpa1"}`, "wpa1"},
		{`{"security":"wpaeap","wpa_mode":"auto"}`, "wpa1"},
		{`{"security":"wpapsk","wpa_enc":"auto"}`, "wpa2-tkip"},
		{`{"wpa_enc":"tkip"}`, "wpa2-tkip"},
		{`{"security":"wpapsk","wpa_enc":"TKIP"}`, "wpa2-tkip"},
		{`{"security":"wpapsk","wpa_mode":"wpa2","wpa_enc":"ccmp"}`, "wpa2-psk"},
		{`{"security":"wpapsk","wpa_mode":"wpa3","wpa_enc":"auto"}`, "wpa3-psk"},
		{`{"security":"wpaeap","wpa3_enhanced_192":true,"wpa_enc":"tkip"}`, "wpa3-eap"},
		{`{"security":"wpapsk","wpa3_support":true,"wpa3_transition":true,"wpa_enc":"auto"}`, "wpa2-tkip"},
		{`{"security":"wpapsk","wpa_mode":"auto","wpa3_support":true}`, "wpa1"},
		{`{"security":"wpapsk","wpa3_support":true,"wpa3_transition":true}`, "wpa2-wpa3-psk"},
		{`{"security":"wpaeap"}`, "wpa2-eap"},
		{`{"security":"wpaeap","wpa3_support":true,"wpa3_transition":true}`, "wpa2-wpa3-eap"},
		{`{"security":"wpaeap","wpa3_enhanced_192":true}`, "wpa3-eap"},
		{`{}`, "unknown"},
	} {
		var raw rawWLAN
		if err := json.Unmarshal([]byte(tc.wire), &raw); err != nil {
			t.Fatal(err)
		}
		w := convertWLANs([]rawWLAN{raw}, nil, nil)[0]
		if got := w.EffectiveSecurityClass(); got != tc.class || w.OWE != (tc.class == "owe") {
			t.Errorf("%s: class %s, owe %t", tc.wire, got, w.OWE)
		}
	}
}

// TestWLANBroadcastScope verifies that an empty assignment stays distinct from
// unavailable telemetry, including after a saved snapshot is read back.
func TestWLANBroadcastScope(t *testing.T) {
	group := rawAPGroup{ID: "g", Name: "All APs", DeviceMACs: []string{"02-00-00-00-00-AB"}}
	for _, members := range [][]string{{}, group.DeviceMACs} {
		stale := group
		stale.DeviceMACs = members
		for _, wlan := range []rawWLAN{{APGroupMode: "All", APGroupIDs: []string{"g"}}, {}} {
			if macs := broadcastAPMACs(wlan, []rawAPGroup{stale}); macs != nil {
				t.Errorf("all APs restricted to %v", macs)
			}
		}
	}
	for _, tc := range []struct {
		ids    []string
		groups []rawAPGroup
	}{
		{[]string{"g", "missing"}, []rawAPGroup{group}},
		{[]string{"g"}, []rawAPGroup{{ID: "g", DeviceMACs: []string{"invalid"}}}},
		{[]string{"g"}, nil},
	} {
		if got := broadcastAPMACs(rawWLAN{APGroupIDs: tc.ids}, tc.groups); got != nil {
			t.Errorf("incomplete scope must remain unknown: %v", got)
		}
	}
	var raw rawDevice
	if err := json.Unmarshal([]byte(`{"vap_table":[{"essid":"Shared","up":false}]}`), &raw); err != nil {
		t.Fatal(err)
	}
	var d Device
	applyDeviceVAPs(&d, raw)
	group.DeviceMACs = []string{}
	s := Snapshot{Devices: []Device{d}, WLANs: []WLANConfig{{Name: "Shared", BroadcastAPMACs: broadcastAPMACs(rawWLAN{APGroupIDs: []string{"g"}}, []rawAPGroup{group})}}}
	wire, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var saved Snapshot
	if err := json.Unmarshal(wire, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Devices[0].BroadcastSSIDs == nil || saved.WLANs[0].BroadcastAPMACs == nil ||
		saved.WLANs[0].MayBroadcastOn(Device{}, nil) || (WLANConfig{Name: "Shared"}).MayBroadcastOn(saved.Devices[0], nil) {
		t.Fatal("known empty scope expanded after snapshot round trip")
	}
	sameName := []WLANConfig{{ID: "a", Name: "Shared"}, {ID: "b", Name: "Shared"}}
	d = Device{BroadcastWLANIDs: []string{"a"}, BroadcastSSIDs: []string{"Shared"}}
	if !sameName[0].MayBroadcastOn(d, sameName) || sameName[1].MayBroadcastOn(d, sameName) {
		t.Fatal("the AP's WLAN ID must distinguish reused SSID names")
	}
	d.BroadcastWLANIDs = []string{"legacy-id"}
	if !sameName[0].MayBroadcastOn(d, sameName) {
		t.Fatal("unresolved radio ID should allow a name match")
	}
	var old rawDevice
	if err := json.Unmarshal([]byte(`{"vap_table":[{"bssid":"02:00:00:00:01:aa"}]}`), &old); err != nil {
		t.Fatal(err)
	}
	var oldAP Device
	applyDeviceVAPs(&oldAP, old)
	if !sameName[0].MayBroadcastOn(oldAP, sameName) || len(oldAP.BSSIDs) != 1 {
		t.Fatal("BSSID-only telemetry suppressed a possible WLAN")
	}
	w := WLANConfig{NetworkID: "a", NetworkName: "Office", PPSKNetworkIDs: []string{"b"}, PPSKNetworkNames: []string{"Other"}}
	if w.ServesNetwork("b", "Other") || w.ServesNetwork("b", "Office") || !slices.Equal(w.AllNetworkNames(), []string{"Office"}) {
		t.Fatal("disabled private keys or a conflicting primary ID granted an assignment")
	}
}

// TestWLANErrorPrivacy verifies that echoed controller text cannot enter denial
// caches or diagnostics while the transport can still recognize expired logins.
func TestWLANErrorPrivacy(t *testing.T) {
	for _, path := range []string{"/api/s/default/rest/wlanconf", "/integration/v1/sites/s/wifi/broadcasts/id"} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"message":"permission denied: discard-this-field"}`)
		}))

		ctrl, err := New(config.UniFiConfig{URL: srv.URL, APIKey: "test", InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		err = ctrl.getJSON(t.Context(), path, &rawWLAN{})
		srv.Close()
		if err == nil || strings.Contains(err.Error(), "discard-this-field") {
			t.Fatal("unsafe WLAN error")
		}
		err = checkAPIEnvelopeError(path, []byte(`{"meta":{"rc":"error","msg":"LoginRequired discard-this-field"}}`))
		if !isSessionExpiredError(err) || strings.Contains(err.Error(), "discard-this-field") {
			t.Fatal("unsafe WLAN session error")
		}
	}
}

// TestIntegrationWirelessModes verifies the documented broadcast discriminators
// and per-key detail assignments when the list response omits those assignments.
func TestIntegrationWirelessModes(t *testing.T) {
	for _, tc := range []struct {
		security, encryption, class string
	}{
		{"WEP", "", "wep"}, {"WPA1_PERSONAL", "", "wpa1"}, {"WPA1_WPA2_ENTERPRISE", "", "wpa1"},
		{"WPA2_TKIP", "", "wpa2-tkip"}, {"WPA2_ENTERPRISE", "TKIP", "wpa2-tkip"},
		{"OPEN", "", "open"}, {"OPEN", "ENHANCED_OPEN", "owe"},
		{"OPEN", "ENHANCED_OPEN_WITH_TRANSITION", "owe"},
		{"WPA2_PERSONAL", "", "wpa2-psk"}, {"WPA2_WPA3_PERSONAL", "", "wpa2-wpa3-psk"}, {"WPA3_PERSONAL", "", "wpa3-psk"},
		{"WPA2_ENTERPRISE", "", "wpa2-eap"}, {"WPA2_WPA3_ENTERPRISE", "", "wpa2-wpa3-eap"}, {"WPA3_ENTERPRISE", "", "wpa3-eap"},
	} {
		t.Run(tc.security+tc.encryption, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/wifi/broadcasts", func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, `{"offset":0,"count":1,"totalCount":1,"data":[{"id":"w"}]}`)
			})
			mux.HandleFunc("/wifi/broadcasts/w", func(w http.ResponseWriter, r *http.Request) {
				extra := ""
				if tc.security == "WPA2_PERSONAL" {
					extra = `,"presharedKeys":[{"network":{"type":"NATIVE"},"passphrase":{"discard":true}},{"network":{"type":"SPECIFIC","networkId":"unknown"}}]`
				}
				if tc.security == "WPA3_ENTERPRISE" {
					extra = `,"securityMode":"HIGH_SECURITY_192_BIT"`
				}
				fmt.Fprintf(w, `{"id":"w","name":"Shared","enabled":true,"clientIsolationEnabled":false,"securityConfiguration":{"type":%q,"encryption":%q%s}}`, tc.security, tc.encryption, extra)
			})
			srv := httptest.NewTLSServer(mux)
			defer srv.Close()
			ctrl, err := New(config.UniFiConfig{URL: srv.URL, APIKey: "test", InsecureSkipVerify: true})
			if err != nil {
				t.Fatal(err)
			}
			n := Network{ID: "native", Name: "Office", VLAN: "1"}
			rows, ok := ctrl.integrationWLANs(t.Context(), "", map[string]Network{n.ID: n}, []Network{n}, nil)
			if !ok || len(rows) != 1 {
				t.Fatal("broadcast detail unavailable")
			}
			w := rows[0]
			if w.EffectiveSecurityClass() != tc.class || w.WPA3Enhanced192 != (tc.security == "WPA3_ENTERPRISE") || (w.Security == "owe_transition") != (tc.encryption == "ENHANCED_OPEN_WITH_TRANSITION") {
				t.Fatalf("incorrect mode: %+v", w)
			}
			if tc.security == "WPA2_PERSONAL" && (!w.PPSKEnabled || !slices.Equal(w.PPSKNetworkIDs, []string{"native", "unknown"}) || !slices.Equal(w.AllNetworkNames(), []string{"Office"})) {
				t.Fatal("wireless key assignments missing from detail")
			}
		})
	}
}

// TestHiddenPPSKAssignments keeps hidden VLANs distinct from single-passphrase access.
func TestHiddenPPSKAssignments(t *testing.T) {
	for _, raw := range []string{
		`{"private_preshared_keys_enabled":true}`,
		`{"private_preshared_keys_enabled":true,"private_preshared_keys":[]}`,
		`{"private_preshared_keys_enabled":true,"private_preshared_keys":[{}]}`,
	} {
		var wlan rawWLAN
		if err := json.Unmarshal([]byte(raw), &wlan); err != nil {
			t.Fatal(err)
		}
		w := convertWLANs([]rawWLAN{wlan}, nil, nil)[0]
		if !w.PPSKEnabled || !w.PPSKNetworksUnknown || len(w.PPSKNetworkIDs) != 0 {
			t.Fatalf("hidden assignments: %+v", w)
		}
	}
}

// TestIntegrationBroadcastAssignments exercises overview and detail network references.
func TestIntegrationBroadcastAssignments(t *testing.T) {
	for _, tc := range []struct {
		name, vlan, overview, detail string
		enabled, unknown             bool
		want                         []string
	}{
		{"objects and strings", "0", `,"presharedKeyNetworkIds":["a",{"type":"SPECIFIC","networkId":"b"},{"type":"NATIVE"}]`, `,"presharedKeys":[]`, true, false, []string{"a", "b", "lan"}},
		{"hidden overview", "", `,"presharedKeyNetworkIds":[]`, "", true, true, nil},
		{"hidden detail", "1", "", `,"presharedKeys":[]`, true, true, nil},
		{"hidden keys", "", "", `,"presharedKeysEnabled":true`, true, true, nil},
		{"single passphrase", "1", "", "", false, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/wifi/broadcasts", func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, `{"offset":0,"count":1,"totalCount":1,"data":[{"id":"w","name":"Shared","enabled":true,"network":{"type":"NATIVE"},"securityConfiguration":{"type":"WPA2_PERSONAL"%s}}]}`, tc.overview)
			})
			mux.HandleFunc("/wifi/broadcasts/w", func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, `{"id":"w","clientIsolationEnabled":true,"securityConfiguration":{"type":"WPA2_PERSONAL"%s}}`, tc.detail)
			})
			srv := httptest.NewTLSServer(mux)
			defer srv.Close()
			ctrl, err := New(config.UniFiConfig{URL: srv.URL, APIKey: "test", InsecureSkipVerify: true})
			if err != nil {
				t.Fatal(err)
			}
			networks := []Network{{ID: "wan", Purpose: "wan2"}, {ID: "lan", VLAN: tc.vlan}}
			wlans, ok := ctrl.integrationWLANs(t.Context(), "", nil, networks, nil)
			if !ok || len(wlans) != 1 {
				t.Fatalf("incomplete inventory: %+v", wlans)
			}
			w := wlans[0]
			if w.NetworkID != "lan" || w.PPSKEnabled != tc.enabled || w.PPSKNetworksUnknown != tc.unknown || !slices.Equal(w.PPSKNetworkIDs, tc.want) {
				t.Fatalf("incorrect assignments: %+v", w)
			}
		})
	}
}

// TestWANCollections exercises both snapshot collectors with the same gateway
// and NAT inventory. Integration supplies additional uplink names and IDs.
func TestWANCollections(t *testing.T) {
	const api = "/proxy/network/api/s/default/"
	const site = integrationV1Prefix + "/sites/site/"
	rows := map[string]string{
		"/api/auth/login":              "{}",
		integrationV1Prefix + "/sites": `{"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`,
		site + "clients":               `{"count":0,"totalCount":0,"data":[]}`, site + "devices": `{"count":0,"totalCount":0,"data":[]}`,
		site + "networks":          `{"count":3,"totalCount":3,"data":[{"id":"office","name":"Office"},{"id":"iot","name":"IoT"},{"id":"extra","name":"Extra"}]}`,
		site + "wans":              `{"data":[{"id":"w2","name":"Internet 2"},{"id":"w1","name":"Internet 1"}]}`,
		api + "stat/sta":           `{"data":[]}`,
		api + "stat/device":        `{"data":[{"type":"udm","wan1":{"ip":"100.64.1.1","ifname":"eth8","name":"eth8","up":true,"port_idx":9},"wan2":{"ip":"198.51.100.2","up":true,"port_idx":10}}]}`,
		api + "stat/health":        `{"data":[{"subsystem":"wan","status":"ok","wan_ip":"100.64.1.1"}]}`,
		api + "rest/setting":       `{"data":[{"key":"usg","upnp_enabled":true,"upnp_secure_mode":true,"upnp_wan_interface":"wan2"}]}`,
		api + "rest/networkconf":   `{"data":[{"_id":"old","external_id":"office","name":"Office","ip_subnet":"192.0.2.1/24"},{"_id":"iot","name":"IoT","upnp_lan_enabled":true},{"_id":"old-wan","external_id":"w2","name":"Internet 2","purpose":"wan","wan_networkgroup":"WAN2"}]}`,
		api + "rest/firewallgroup": `{"data":[{"_id":"ports","group_type":"port-group","group_members":["443"]}]}`,
		api + "rest/portforward":   `{"data":[{"_id":"web","name":"Website","enabled":true}]}`,
		"/proxy/network/v2/api/site/default/nat": `[
			{"_id":"web","description":"Website","type":"DESTINATION","enabled":true,"in_interface":"wan2","out_interface":"lan","protocol":"tcp","translated_ip":"192.0.2.9","translated_port":8443,"source_filter":{"filter_type":"NETWORK_CONF","network_conf_id":"old"},"destination_filter":{"filter_type":"FIREWALL_GROUPS","port_group_id":"ports"}},
			{"id":"host","type":"DNAT","enabled":true,"in_interface":"old-wan","ip_address":"192.0.2.4","protocol":"all"},
			{"id":"skip","type":"SNAT","enabled":true}]`,
	}
	var failed atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == failed.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		if body, ok := rows[r.URL.Path]; ok {
			io.WriteString(w, body)
			return
		}
		http.NotFound(w, r)
	}))

	defer srv.Close()
	for _, mode := range []string{"session", "integration"} {
		t.Run(mode, func(t *testing.T) {
			failed.Store("")
			cfg := config.UniFiConfig{URL: srv.URL, Site: "default", Username: "reader", Password: "fixture", InsecureSkipVerify: true}
			if mode == "integration" {
				cfg.APIKey = "fixture"
			}
			c, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			s, err := c.FetchSnapshot(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !s.Visibility.NATRulesAvailable || len(s.NATRules) != 3 {
				t.Fatalf("NAT inventory: %+v, %+v", s.NATRules, s.Visibility)
			}
			fs := s.AllWANForwards()
			if len(fs) != 3 || fs[0].ID != "web" || fs[1].ID != "dnat:web" || fs[1].Name != "Website" || fs[1].OutInterface != "lan" || fs[1].FwdPort != "8443" || fs[1].DstPort != "443" || fs[1].Src != "192.0.2.0/24" || !fs[1].ExposesEndpoint(8443, "tcp") || fs[1].ExposesEndpoint(8443, "udp") || s.UniquePortForwardName("Website") {
				t.Fatalf("joined forwards: %+v", fs)
			}
			if f := fs[2]; !strings.EqualFold(f.Interface, "wan2") || f.Kind != "dnat" || f.Name != "host" || f.Src != "any" || !f.AllPorts || f.DstPort != "1-65535" || f.FwdPort != "1-65535" || !f.ExposesEndpoint(65535, "udp") || !f.ExposesEndpoint(1, "tcp") || f.ExposesPort(65536) {
				t.Fatalf("all ports: %+v", f)
			}
			if s.Health == nil || s.Health.WANIP != "100.64.1.1" || s.Health.WANStatus != "ok" || len(s.Health.WANInterfaces) != 2 {
				t.Fatalf("health: %+v", s.Health)
			}
			w := s.Health.WANInterfaces[0]
			if w.Name != "wan" || w.IfName != "eth8" || w.PortIdx != 9 || !w.Up || w.IP != s.Health.WANIP {
				t.Fatal(w)
			}
			if mode == "integration" && (w.NetworkID != "w1" || w.DisplayName != "Internet 1" || s.Health.WANInterfaces[1].NetworkID != "w2") {
				t.Fatal(s.Health.WANInterfaces)
			}
			if s.SecuritySettings == nil || s.SecuritySettings.UPnPWANInterface != "wan2" || !s.SecuritySettings.UPnPSecureMode {
				t.Fatal(s.SecuritySettings)
			}
			for _, n := range s.Networks {
				switch n.Name {
				case "Office":
					if n.UPnPLanEnabled == nil || s.UPnPAppliesToNetwork(n) {
						t.Fatal(n)
					}
				case "IoT":
					if n.UPnPLanEnabled == nil || !s.UPnPAppliesToNetwork(n) {
						t.Fatal(n)
					}
				case "Extra":
					if n.UPnPLanEnabled != nil || !s.UPnPAppliesToNetwork(n) {
						t.Fatal(n)
					}
				}
			}
			for _, dependency := range []string{"rest/firewallgroup", "rest/networkconf"} {
				if mode == "session" && dependency == "rest/networkconf" {
					continue
				}
				failed.Store(api + dependency)
				next, err := c.FetchSnapshot(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if next.Visibility.NATRulesAvailable || next.NATRules != nil {
					t.Fatal(next.NATRules, next.Visibility)
				}
				next.PreserveUnavailableNAT(s, s.CollectedAt, next.CollectedAt)
				if !next.Visibility.NATRulesAvailable || !reflect.DeepEqual(next.AllWANForwards(), fs) {
					t.Fatalf("%s changed a cached rule: %+v", dependency, next.AllWANForwards())
				}
			}
		})
	}
}

// TestNATAvailability distinguishes an unsupported endpoint from every form of lost visibility.
func TestNATAvailability(t *testing.T) {
	for _, status := range []int{200, 404, 405, 501, 401, 403, 429, 500, 502, 503, 0} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if status == 0 {
					<-r.Context().Done()
					return
				}
				w.WriteHeader(status)
				if status == 200 {
					io.WriteString(w, "[]")
				}
			}))

			defer srv.Close()
			c, err := New(config.UniFiConfig{URL: srv.URL, APIKey: "fixture", InsecureSkipVerify: true})
			if err != nil {
				t.Fatal(err)
			}
			c.rateLimitBase, c.rateLimitMax = time.Millisecond, time.Millisecond
			ctx := t.Context()
			if status == 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 20*time.Millisecond)
				defer cancel()
			}
			rows, err := fetchNATRules(ctx, c, "/v2/api/site/default/nat")
			s := &Snapshot{Visibility: new(SiteVisibility)}
			s.applyNAT(feed[rawNATRule]{rows, err}, groupIndex{}, nil, nil, nil, nil)
			want := status == 200 || status == 404 || status == 405 || status == 501
			missing := slices.ContainsFunc(s.Visibility.MissingFeeds, func(m string) bool { return strings.HasPrefix(m, "nat-rules (") })
			if s.Visibility.NATRulesAvailable != want || missing == want || want && (s.NATRules == nil || len(s.NATRules) != 0) {
				t.Fatalf("rules=%v visibility=%+v err=%v", s.NATRules, s.Visibility, err)
			}
		})
	}
}

// TestDNATFilters checks how unresolved selectors propagate through the normalized rule.
func TestDNATFilters(t *testing.T) {
	groups := indexGroups([]firewallGroup{{ID: "a", Type: "address-group", Members: []string{"198.51.100.8"}}, {ID: "p", Type: "port-group", Members: []string{"80", "443"}}, {ID: "blank", Type: "port-group", Members: []string{""}}})
	for _, tc := range []struct {
		label                       string
		src, dst                    rawNATFilter
		target                      string
		wantSrc, wantDst, wantPort  string
		wantSrcPort                 string
		srcUnknown, dstUnknown, all bool
	}{
		{label: "inline", src: rawNATFilter{Type: "ADDRESS_AND_PORT", Address: "198.51.100.0/24"}, dst: rawNATFilter{Type: "ADDRESS_AND_PORT", Address: "203.0.113.1", Port: "80"}, wantSrc: "198.51.100.0/24", wantDst: "203.0.113.1", wantPort: "80"},
		{label: "empty source", src: rawNATFilter{Type: "ADDRESS_AND_PORT"}, wantSrc: "any", all: true},
		{label: "remote port", src: rawNATFilter{Type: "ADDRESS_AND_PORT", Address: "198.51.100.8", Port: "1024-2048"}, wantSrc: "198.51.100.8", wantSrcPort: "1024-2048", all: true},
		{label: "inverted remote port", src: rawNATFilter{Type: "ADDRESS_AND_PORT", Port: "1024-2048", InvertPort: true}, wantSrcPort: "1-1023,2049-65535", all: true},
		{label: "groups", src: rawNATFilter{Type: "FIREWALL_GROUPS", AddressGroup: "a"}, dst: rawNATFilter{Type: "FIREWALL_GROUPS", GroupIDs: []string{"p", "a"}}, wantSrc: "198.51.100.8", wantDst: "198.51.100.8", wantPort: "443,80"},
		{label: "empty port group member", dst: rawNATFilter{Type: "FIREWALL_GROUPS", PortGroup: "blank"}, dstUnknown: true},
		{label: "missing port group", dst: rawNATFilter{Type: "FIREWALL_GROUPS", PortGroup: "missing"}, dstUnknown: true},
		{label: "wrong group type", dst: rawNATFilter{Type: "FIREWALL_GROUPS", AddressGroup: "p"}, dstUnknown: true},
		{label: "partial group", src: rawNATFilter{Type: "FIREWALL_GROUPS", GroupIDs: []string{"a", "missing"}}, srcUnknown: true, all: true},
		{label: "inverted address", src: rawNATFilter{Type: "ADDRESS_AND_PORT", Address: "203.0.113.4", InvertAddress: true}, dst: rawNATFilter{Type: "ADDRESS_AND_PORT", InvertAddress: true}, srcUnknown: true, dstUnknown: true, all: true},
		{label: "inverted port", dst: rawNATFilter{Type: "ADDRESS_AND_PORT", Port: "53", InvertPort: true}, wantPort: "1-52,54-65535"},
		{label: "inverted group", dst: rawNATFilter{Type: "FIREWALL_GROUPS", PortGroup: "p", InvertPort: true}, wantPort: "1-79,81-442,444-65535"},
		{label: "inverted overlapping ranges", dst: rawNATFilter{Type: "ADDRESS_AND_PORT", Port: "65535,1-20,5-50,52-65533", InvertPort: true}, wantPort: "51,65534"},
		{label: "invalid inverted ports", dst: rawNATFilter{Type: "ADDRESS_AND_PORT", Port: "443,bad", InvertPort: true}, dstUnknown: true},
		{label: "missing inverted port", dst: rawNATFilter{Type: "ADDRESS_AND_PORT", InvertPort: true}, dstUnknown: true},
		{label: "invalid selectors", src: rawNATFilter{Type: "ADDRESS_AND_PORT", Address: "invalid"}, dst: rawNATFilter{Type: "ADDRESS_AND_PORT", Port: "65536"}, srcUnknown: true, dstUnknown: true},
		{label: "unknown type", src: rawNATFilter{Type: "FUTURE"}, dst: rawNATFilter{Type: "FUTURE"}, srcUnknown: true, dstUnknown: true},
		{label: "missing network", src: rawNATFilter{Type: "NETWORK_CONF", NetworkID: "missing"}, srcUnknown: true, all: true},
		{label: "invalid translation", target: "invalid", dstUnknown: true, all: true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			ip := tc.target
			if ip == "" {
				ip = "192.0.2.7"
			}
			r := rawNATRule{ID: "test", Type: "DNAT", Enabled: true, IPAddress: ip, Source: tc.src, Destination: tc.dst}
			s := &Snapshot{Visibility: new(SiteVisibility)}
			s.applyNAT(feed[rawNATRule]{items: []rawNATRule{r}}, groups, nil, nil, nil, nil)
			f := s.AllWANForwards()[0]
			if f.SrcPort != tc.wantSrcPort || f.SourceUnknown != tc.srcUnknown || f.TargetUnknown != tc.dstUnknown || f.AllPorts != tc.all || tc.wantSrc != "" && f.Src != tc.wantSrc || f.DestinationIP != tc.wantDst || tc.wantPort != "" && (f.DstPort != tc.wantPort || f.FwdPort != tc.wantPort) {
				t.Fatal(f)
			}
		})
	}
	r := rawNATRule{ID: "translated", Enabled: true, Type: "DNAT", IPAddress: "192.0.2.7", Port: "9443",
		Destination: rawNATFilter{Type: "ADDRESS_AND_PORT", Port: "25", InvertPort: true}}
	snapshot := &Snapshot{Visibility: new(SiteVisibility)}
	snapshot.applyNAT(feed[rawNATRule]{items: []rawNATRule{r}}, groups, nil, nil, nil, nil)
	if f := snapshot.AllWANForwards()[0]; f.DstPort != "1-24,26-65535" || f.FwdPort != "9443" || !f.ExposesPort(9443) || f.ExposesPort(26) {
		t.Errorf("inverted WAN selector with fixed translation: %+v", f)
	}
	r.Port = ""
	snapshot.applyNAT(feed[rawNATRule]{items: []rawNATRule{r}}, groups, nil, nil, nil, nil)
	if f := snapshot.AllWANForwards()[0]; f.ExposesPort(25) || !f.ExposesPort(3389) {
		t.Errorf("preserved backend ports: %+v", f)
	}
	r.Destination.Port = "1-65535"
	snapshot.applyNAT(feed[rawNATRule]{items: []rawNATRule{r}}, groups, nil, nil, nil, nil)
	if fs := snapshot.AllWANForwards(); len(fs) != 0 {
		t.Errorf("empty destination port set publishes a forward: %+v", fs)
	}
	s := &Snapshot{Networks: []Network{{ID: "outside", ZoneName: "External"}, {ID: "uplink", Purpose: "wan-backup"}, {ID: "inside", ZoneName: "Internal"}}}
	for _, iface := range []string{"", "both", "all", "wan", "wan2", "outside", "uplink", "inside", "unknown"} {
		for _, kind := range []string{"DNAT", "DESTINATION", "SNAT", "MASQUERADE"} {
			f := PortForward{ID: "r", Enabled: true, Interface: iface}
			s.NATRules = []NATRule{{PortForward: f, Type: kind}, {PortForward: f, Type: kind, Exclude: true}, {Type: kind}}
			want := (kind == "DNAT" || kind == "DESTINATION") && iface != "inside"
			fs := s.AllWANForwards()
			if len(fs) == 1 && fs[0].TargetUnknown != (iface == "unknown") {
				t.Fatal(fs)
			}
			if got := len(fs); got != 0 && !want || got != 1 && want {
				t.Errorf("%s on %q: %d forwards", kind, iface, got)
			}
		}
	}
}

// TestForwardWANSelection covers both concrete listeners and all-uplink forwards.
func TestForwardWANSelection(t *testing.T) {
	s := &Snapshot{Health: &SystemHealth{WANIP: "10.0.0.1", WANInterfaces: []WANInterface{
		{Name: "wan", DisplayName: "Primary", NetworkID: "p", IP: "100.64.0.1", Up: true},
		{Name: "wan2", DisplayName: "Backup", NetworkID: "b", IP: "198.51.100.2", Up: true},
	}}}
	for _, tc := range []struct {
		iface, ip string
		want      bool
	}{
		{"wan", "", true}, {"Primary", "any", true}, {"p", "", true}, {"wan2", "", false}, {"Backup", "", false}, {"b", "", false},
		{"both", "", false}, {"all", "", false}, {"", "", false}, {"unknown", "", false}, {"wan", "203.0.113.8", false},
		{"wan2", "::1", true}, {"wan2", "169.254.1.1", true}, {"", "fd00::1", true},
	} {
		if got, _ := s.ForwardWANAddressScope(PortForward{Interface: tc.iface, DestinationIP: tc.ip}); got != tc.want {
			t.Errorf("%q %q: got %v", tc.iface, tc.ip, got)
		}
	}

	s.Health.WANInterfaces[1].Up = false
	if nonpublic, _ := s.ForwardWANAddressScope(PortForward{}); !nonpublic {
		t.Fatal("down backup counted as active")
	}
	s.Health.WANInterfaces = nil
	if nonpublic, _ := s.ForwardWANAddressScope(PortForward{}); !nonpublic {
		t.Fatal("lost health fallback")
	}
	for _, listener := range []string{"::", s.Health.WANIP} {
		if _, known := s.ForwardWANAddressScope(PortForward{DestinationIP: listener, FwdIP: "2001:db8::9"}); known {
			t.Errorf("listener %s did not establish the IPv6 WAN address", listener)
		}
	}
	s.Health.WANIP = ""
	if _, known := s.ForwardWANAddressScope(PortForward{}); known {
		t.Fatal("empty inventory classified")
	}
	s.Health.WANInterfaces = []WANInterface{
		{Name: "wan", IP: "fd00::5", Up: true}, {Name: "wan2", Up: true},
	}
	if local, known := s.ForwardWANAddressScope(PortForward{IPVersion: "ipv6"}); local || known {
		t.Errorf("active backup without an address: local=%t known=%t", local, known)
	}
	s.Health.WANInterfaces = []WANInterface{{Name: "wan", IP: "2001:db8::1", Up: true}}
	for _, iface := range []string{"both", "wan2"} {
		if _, known := s.ForwardWANAddressScope(PortForward{Interface: iface, IPVersion: "ipv6"}); known != (iface == "both") {
			t.Errorf("%s forward with only a primary uplink: known=%t", iface, known)
		}
	}
}

// TestNATDependencies verifies that a partial inventory cannot replace a complete rule table.
func TestNATDependencies(t *testing.T) {
	failure := errors.New("unavailable")
	networks := []Network{{ID: "lan", Subnet: "192.0.2.0/24", IPv6Subnet: "2001:db8::/64"}, {ID: "wan-id", ZoneName: "External"}}
	legacy := []rawNetwork{{ID: "external-id", Purpose: "wan", WANNetworkGroup: "WAN2"}, {ID: "old-inside", Purpose: "corporate"}}
	netFilter := rawNATFilter{Type: "NETWORK_CONF", NetworkID: "absent"}
	groupFilter := rawNATFilter{Type: "FIREWALL_GROUPS", GroupIDs: []string{"z", "a"}}
	for _, tc := range []struct {
		label, iface     string
		src, dst         rawNATFilter
		netErr, groupErr error
		missing          string
	}{
		{label: "unknown interface", iface: "new-uplink", netErr: failure, missing: "network-enrichment"},
		{label: "known LAN", iface: "lan", netErr: failure},
		{label: "known WAN", iface: "wan-id", netErr: failure},
		{label: "network source", src: netFilter, netErr: failure, missing: "network-enrichment"},
		{label: "network destination", dst: netFilter, netErr: failure, missing: "network-enrichment"},
		{label: "group source", src: groupFilter, groupErr: failure, missing: "firewall-groups"},
		{label: "group destination", dst: groupFilter, groupErr: failure, missing: "firewall-groups"},
		{label: "independent filter", src: rawNATFilter{Type: "NETWORK_CONF", NetworkID: "lan"}, netErr: failure, groupErr: failure},
	} {
		t.Run(tc.label, func(t *testing.T) {
			s := &Snapshot{Visibility: new(SiteVisibility), Networks: networks}
			independent := rawNATRule{ID: "first", Type: "DNAT", Enabled: true, IPAddress: "192.0.2.7"}
			r := rawNATRule{ID: "second", Type: "DESTINATION", Enabled: true, InInterface: tc.iface, IPAddress: "192.0.2.8", Source: tc.src, Destination: tc.dst}
			for _, active := range []bool{true, false} {
				r.Enabled = active
				excluded := r
				excluded.Enabled, excluded.Exclude = true, true
				outbound := r
				outbound.Enabled, outbound.Type = true, "SNAT"
				s.Visibility = new(SiteVisibility)
				s.applyNAT(feed[rawNATRule]{items: []rawNATRule{independent, r, excluded, outbound}}, groupIndex{}, nil, nil, tc.netErr, tc.groupErr)
				missing := tc.missing != "" && active
				if s.Visibility.NATRulesAvailable == missing || (s.NATRules == nil) != missing {
					t.Fatalf("rules=%+v visibility=%+v", s.NATRules, s.Visibility)
				}
				if missing && !strings.Contains(strings.Join(s.Visibility.MissingFeeds, ","), tc.missing) {
					t.Fatal(s.Visibility.MissingFeeds)
				}
			}
		})
	}
	s := &Snapshot{Visibility: new(SiteVisibility), Networks: networks}
	r := rawNATRule{Type: "DNAT", Enabled: true, IPAddress: "192.0.2.7", IPVersion: " IPV4 ", Source: rawNATFilter{Type: "NETWORK_CONF", NetworkID: "lan"}, Destination: rawNATFilter{Type: "NETWORK_CONF", NetworkID: "external-id"}}
	for _, id := range []string{"external-id", "wan-id"} {
		r.Destination.NetworkID = id
		s.applyNAT(feed[rawNATRule]{items: []rawNATRule{r}}, groupIndex{}, nil, legacy, nil, nil)
		f := s.AllWANForwards()[0]
		if f.ID != "" || f.Kind != "dnat" || f.Src != "192.0.2.0/24" || f.SrcRef != "net:lan" || f.TargetUnknown || f.IPVersion != "ipv4" || id == "external-id" && f.Interface != "wan2" {
			t.Fatal(f)
		}
	}
	r.Source = groupFilter
	r.InInterface = "new-uplink"
	s.applyNAT(feed[rawNATRule]{items: []rawNATRule{r}}, groupIndex{}, nil, legacy, nil, nil)
	if f := s.AllWANForwards()[0]; !f.TargetUnknown || f.SrcRef != "group:a,z" {
		t.Fatal(f)
	}
	// A cached binding keeps its original scope even if a later inventory
	// contains a LAN using the same name.
	next := &Snapshot{Visibility: new(SiteVisibility), Networks: []Network{{ID: "new-uplink"}}}
	next.PreserveUnavailableNAT(s, time.Now(), time.Now())
	if !reflect.DeepEqual(next.AllWANForwards(), s.AllWANForwards()) {
		t.Fatal(next.NATRules)
	}
	r.InInterface = "OLD-Inside"
	s.applyNAT(feed[rawNATRule]{items: []rawNATRule{r}}, groupIndex{}, nil, legacy, nil, nil)
	if len(s.AllWANForwards()) != 0 {
		t.Fatal("legacy-only LAN binding treated as a WAN forward")
	}
}

// TestRedundantGatewayWANSlots exercises a backup gateway and a renamed connection.
func TestRedundantGatewayWANSlots(t *testing.T) {
	configs := []rawNetwork{{ID: "old", Name: "Internet 2", Purpose: "wan"}, {ID: "backup", Name: "Backup", Purpose: "wan", WANNetworkGroup: "WAN2"}}
	devices := []rawDevice{{WAN1: &rawWANPort{}, WAN2: &rawWANPort{IP: "192.0.2.3"}}, {WAN2: &rawWANPort{Up: true, IP: "192.0.2.2"}}}
	for range 2 {
		s := new(Snapshot)
		s.applyWANInterfaces(devices, configs, nil)
		if len(s.Health.WANInterfaces) != 2 || s.Health.WANIP != "192.0.2.2" {
			t.Fatal(s.Health)
		}
		if w := s.Health.WANInterfaces[1]; !w.Up || w.IP != s.Health.WANIP || w.NetworkID != "backup" {
			t.Fatal(w)
		}
		slices.Reverse(devices)
	}
}

// TestPendingGatewayWANSlots keeps the uplinks of pending and unadopted gateways out
// of the site WAN address and slot table.
func TestPendingGatewayWANSlots(t *testing.T) {
	main := rawDevice{Type: "udm", WAN1: &rawWANPort{Up: true, IP: "198.51.100.2"}}
	spare := rawDevice{Type: "uxg", MAC: "02:00:00:00:00:02", WAN1: &rawWANPort{Up: true, IP: "100.64.0.5"}, WAN2: &rawWANPort{Up: true, IP: "100.64.0.6"}}
	for _, tc := range []struct {
		state   *int
		adopted *bool
		devices []Device
	}{
		{new(2), nil, nil}, {nil, new(false), nil},
		{nil, nil, []Device{{MAC: spare.MAC, State: "pending"}}},
	} {
		spare.State, spare.Adopted = tc.state, tc.adopted
		rows := []rawDevice{main, spare}
		for range 2 {
			s := &Snapshot{Devices: tc.devices}
			s.applyWANInterfaces(rows, nil, nil)
			if s.Health == nil || len(s.Health.WANInterfaces) != 1 || s.Health.WANIP != "198.51.100.2" {
				t.Errorf("unexpected site uplinks: %+v", s.Health)
			}
			slices.Reverse(rows)
		}
	}
}

// TestOptionalPolicyFeedAvailability distinguishes unsupported endpoints from unreadable tables.
func TestOptionalPolicyFeedAvailability(t *testing.T) {
	for _, tc := range []struct {
		status      int
		body        string
		wantMissing int
		wantCounts  [5]int
	}{
		{404, "", 0, [5]int{}}, {405, "", 0, [5]int{}}, {501, "", 0, [5]int{}},
		{401, "", 0, [5]int{3, 2, 4, 5, 6}}, {403, "", 0, [5]int{3, 2, 4, 5, 6}},
		{503, "", 4, [5]int{3, 2, 4, 5, 6}}, {200, `{"unexpected":[]}`, 4, [5]int{3, 2, 4, 5, 6}},
		{200, `[]`, 0, [5]int{}},
		{200, `[{"enabled":true,"action":"BLOCK"},null,{"origin":{"type":"user"},"enabled":true,"action":{"type":"new"}},{"enabled":false},{"enabled":null,"action":"BLOCK"},{"action":"BLOCK"},7]`, 0, [5]int{6, 5, 6, 6, 6}},
	} {
		for _, mode := range []string{controllerIntegrationV1, "classic"} {
			t.Run(fmt.Sprintf("%d-%s-%s", tc.status, mode, tc.body), func(t *testing.T) {
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(tc.status)
					if strings.HasSuffix(r.URL.Path, "/firewallrule") && strings.HasPrefix(tc.body, "[") {
						fmt.Fprintf(w, `{"data":%s}`, tc.body)
					} else {
						fmt.Fprint(w, tc.body)
					}
				}))

				defer srv.Close()
				c, err := New(config.UniFiConfig{URL: srv.URL, APIKey: "fixture", InsecureSkipVerify: true})
				if err != nil {
					t.Fatal(err)
				}
				c.controllerType = mode
				vis := new(SiteVisibility)
				c.startPolicyInventory(t.Context()).apply(vis)
				unavailable := tc.wantMissing != 0 || tc.status == 401 || tc.status == 403
				for _, name := range []string{"trafficrules", "object-oriented-network-configs"} {
					if vis.PolicyInventoryUnavailable(name) != unavailable {
						t.Fatalf("%s unavailable = %t, want %t", name, !unavailable, unavailable)
					}
				}
				prev := &SiteVisibility{ActiveTrafficRules: 3, ActiveTrafficAllowRules: 2, ActiveTrafficRoutes: 4, ActiveObjectPolicies: 5, ActiveLegacyFirewallRules: 6}
				vis.preservePolicyCounts(prev)
				got := [5]int{vis.ActiveTrafficRules, vis.ActiveTrafficAllowRules, vis.ActiveTrafficRoutes, vis.ActiveObjectPolicies, vis.ActiveLegacyFirewallRules}
				if got != tc.wantCounts || len(vis.MissingFeeds) != tc.wantMissing {
					t.Fatalf("counts %v, missing %v", got, vis.MissingFeeds)
				}
			})
		}
	}
}

// TestFetchActiveHoneypotIPs checks that only a complete IPS section authorizes probing.
func TestFetchActiveHoneypotIPs(t *testing.T) {
	c, err := New(config.UniFiConfig{URL: "https://unifi", APIKey: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	c.controllerType = controllerIntegrationV1
	const unknown = "honeypot settings unavailable"
	for _, tc := range []struct {
		rows, wantErr string
		wantIPs       []string
	}{
		{`[]`, "site security settings unavailable", nil},
		{`[{"key":"mgmt"}]`, unknown, nil},
		{`[{"key":"ips"}]`, unknown, nil},
		{`[{"key":"ips","honeypot_enabled":true}]`, unknown, nil},
		{`[{"key":"ips","honeypot_enabled":true,"honeypot":[]}]`, unknown, nil},
		{`[{"key":"ips","honeypot_enabled":true,"honeypot":[{"ip_address":"unknown"}]}]`, unknown, nil},
		{`[{"key":"ips","honeypot_enabled":true,"honeypot":[{"ip_address":"192.0.2.1"},{"network_id":"iot"}]}]`, unknown, nil},
		{`[{"key":"ips","honeypot_enabled":true,"honeypot":[{"ip_address":"192.0.2.1"},null]}]`, unknown, nil},
		{`[{"key":"ips","honeypot_enabled":true,"honeypot":[{"ip_address":"::"}]}]`, unknown, nil},
		{`[{"key":"ips","honeypot_enabled":true},{"key":"ips","honeypot_enabled":false}]`, unknown, nil},
		{`[{"key":"ips","honeypot_enabled":false}]`, "", nil},
		{`[{"key":"ips","honeypot_enabled":true,"honeypot":[{"ip_address":"::ffff:192.0.2.9"}]}]`, "", []string{"192.0.2.9"}},
	} {
		c.httpClient.Transport = controllerTransport(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, `{"data":%s}`, tc.rows) })
		ips, err := c.FetchActiveHoneypotIPs(t.Context())
		if !slices.Equal(ips, tc.wantIPs) || (err == nil) != (tc.wantErr == "") || (err != nil && err.Error() != tc.wantErr) {
			t.Errorf("%s: got %v, %v; want %v, %q", tc.rows, ips, err, tc.wantIPs, tc.wantErr)
		}
	}
}

// TestSiteSecuritySettings checks the wire types and keeps credentials out of the snapshot.
func TestSiteSecuritySettings(t *testing.T) {
	decode := func(raw string) *SiteSecuritySettings {
		t.Helper()
		var rows []map[string]any
		if err := json.Unmarshal([]byte(raw), &rows); err != nil {
			t.Fatal(err)
		}
		return parseSecuritySettings(rows)
	}
	for _, tc := range []struct {
		row            string
		enabled, known bool
	}{
		{`{"key":"usg","upnp_secure_mode":true}`, false, false},
		{`{"key":"usg","upnp_enabled":false}`, false, true},
		{`{"key":"usg","upnp_enabled":true}`, true, true},
	} {
		s := decode("[" + tc.row + "]")
		if s.UPnPEnabledKnown != tc.known || s.UPnPEnabled != tc.enabled {
			t.Fatalf("%s: enabled=%t known=%t", tc.row, s.UPnPEnabled, s.UPnPEnabledKnown)
		}
	}
	s := decode(`[{"key":"snmp","enabled":true,"enabledV3":true,"community":" PrIvAtE "},
		{"key":"connectivity","enabled":true},{"key":"element_adopt","enabled":true},
		{"key":"mgmt","auto_upgrade":false},{"key":"magic_site_to_site_vpn","enabled":true},
		{"key":"usg","sip_module":true,"h323_module":true,"pptp_module":true,"ftp_module":true,"tftp_module":true,"gre_module":true,
		 "broadcast_ping":false,"receive_redirects":true,"syn_cookies":false},
		{"key":"ips_suppression","alerts":[{},{}],"whitelist":[{}]},
		{"key":"ips","enabled_networks":[],"honeypot_enabled":true,
		 "honeypot":[{"version":"v4","ip_address":"::ffff:192.0.2.8","network_id":"old"},
		             {"version":"V4","ip_address":"192.0.2.8","network_id":"net"},
		             {"ip_address":"bad","network_id":"invalid"},{"ip_address":"2001:0db8::1","network_id":"v6"},
		             {"version":"v6","network_id":"v6-only"},{"network_id":"deleted"}]}]`)
	if !s.SNMPv1v2Enabled || !s.SNMPv3Enabled || !s.SNMPDefaultCommunity || !s.WirelessMeshingEnabled || !s.ElementAdoptEnabled ||
		!s.SiteMagicEnabled || s.AutoUpgradeEnabled == nil || *s.AutoUpgradeEnabled || s.BroadcastPing == nil || *s.BroadcastPing ||
		s.ReceiveRedirects == nil || !*s.ReceiveRedirects || s.SynCookies == nil || *s.SynCookies ||
		!slices.Equal(s.EnabledConntrackALGs, []string{"ftp", "gre", "h323", "pptp", "sip", "tftp"}) ||
		s.IPSSuppressedAlerts != 2 || s.IPSAllowlistedEntries != 1 || !s.IPSEnabledNetworksPresent || len(s.IPSEnabledNetworkIDs) != 0 {
		t.Fatal(s)
	}
	snap := Snapshot{SecuritySettings: s}
	if !slices.Equal(snap.ActiveHoneypotIPs(), []string{"192.0.2.8", "2001:db8::1"}) {
		t.Fatal(snap.ActiveHoneypotIPs())
	}
	if !slices.Equal(s.HoneypotNetworkIDs, []string{"deleted", "net", "old"}) {
		t.Fatal("parsed honeypot networks", s.HoneypotNetworkIDs)
	}
	snap.Visibility = &SiteVisibility{networkIDs: aliases{"old": "net", "net": "net"}}
	for range 2 {
		SyncSiteNetworkSettings(&snap)
		if !slices.Equal(s.HoneypotNetworkIDs, []string{"deleted", "net"}) || snap.Visibility.SiteSettingsIncomplete {
			t.Fatal("resolved honeypot networks", s.HoneypotNetworkIDs, snap.Visibility)
		}
	}
	snap.Visibility.NetworkEnrichmentOutage = true
	SyncSiteNetworkSettings(&snap)
	if !snap.Visibility.SiteSettingsIncomplete || !slices.Equal(s.HoneypotNetworkIDs, []string{"deleted", "net"}) {
		t.Fatal("unresolved honeypot network during outage", s.HoneypotNetworkIDs, snap.Visibility)
	}
	s.HoneypotEnabled = false
	if len(snap.ActiveHoneypotIPs()) != 0 {
		t.Fatal("disabled honeypot still excludes clients")
	}
	if decode(`[{"key":"ips","enabled_networks":null}]`).IPSEnabledNetworksPresent {
		t.Fatal("null IPS scope was treated as an empty selection")
	}
	for community, want := range map[string]bool{" PUBLIC ": true, "Private": true, "unique-test-credential": false} {
		s := decode(fmt.Sprintf(`[{"key":"snmp","community":%q}]`, community))
		raw, err := json.Marshal(s)
		if err != nil || bytes.Contains(raw, []byte(community)) || s.SNMPDefaultCommunity != want || s.IPSEnabledNetworksPresent ||
			s.ReceiveRedirects != nil || s.SynCookies != nil || s.BroadcastPing != nil || s.AutoUpgradeEnabled != nil {
			t.Fatal("unexpected secret projection or missing telemetry")
		}
	}
	for _, tc := range []struct {
		fields string
		want   bool
	}{
		{`"dns_filtering":true`, true}, {`"dns_filtering":true,"dns_filters":[]`, true},
		{`"dns_filtering":true,"dns_filters":[{"filter":"none","network_id":"office"},{"filter":""}]`, false},
		{`"dns_filtering":true,"dns_filters":[{"filter":"none"},{"filter":"family"}]`, true},
		{`"dns_filtering":false,"dns_filters":[{"filter":"family"}]`, false},
		{`"dns_filtering":true,"dns_filters":[{"filter":"none","blocked_sites":["example.invalid"]}]`, true},
		{`"dns_filtering":true,"dns_filters":[{"blocked_tld":["invalid"]}]`, true},
		{`"dns_filtering":false,"ad_blocking_configurations":[null,{},{"network_id":" "},{"enabled":false,"network_id":"lan"}]`, false},
		{`"ad_blocking_configurations":[{"network_id":"lan"}]`, true},
		{`"ad_blocking_configurations":[{"enabled":false},{"enabled":true}]`, true},
	} {
		if got := decode(`[{"key":"ips",` + tc.fields + `}]`).DNSFiltering; got != tc.want {
			t.Errorf("%s: filtering %t", tc.fields, got)
		}
	}
}

// TestIPSAllowlistSettings checks both controller schemas and the network IDs
// and address selectors that reach posture analysis and drift detection.
func TestIPSAllowlistSettings(t *testing.T) {
	var rows []map[string]any
	if err := json.Unmarshal([]byte(`[
		{"key":"ips","suppression":{"alerts":[{}],"whitelist":["198.51.100.1"]}},
		{"key":"ips_suppression","alerts":[{},{}],"whitelist":[
			{"mode":"ip","direction":" DST ","value":"::ffff:192.0.2.1"},
			{"mode":"ip","direction":"dest","value":"192.0.2.1"},
			{"mode":"ip","direction":"src","value":"192.0.2.1"},
			{"mode":"subnet","direction":"both","value":"192.0.2.7/24"},
			{"mode":"network","direction":"src","value":"old"},
			{"mode":"network","direction":"src","value":"net"},
			{"mode":"network","direction":"src","value":"deleted"},
			"2001:0db8::1", "2001:db8::ff/64", "invalid", {}]}
	]`), &rows); err != nil {
		t.Fatal(err)
	}
	want := []IPSAllowlistEntry{
		{"dest", "ip", "192.0.2.1"}, {"src", "ip", "192.0.2.1"}, {"both", "ip", "2001:db8::1"},
		{"src", "network", "deleted"}, {"src", "network", "net"},
		{"both", "subnet", "192.0.2.0/24"}, {"both", "subnet", "2001:db8::/64"},
	}
	for range 2 {
		s := &Snapshot{Visibility: &SiteVisibility{networkIDs: aliases{"old": "net", "net": "net"}}, SecuritySettings: parseSecuritySettings(rows)}
		for range 2 {
			SyncSiteNetworkSettings(s)
			g := s.SecuritySettings
			if !g.IPSSuppressionKnown || g.IPSSuppressedAlerts != 2 || g.IPSAllowlistedEntries != 11 ||
				!slices.Equal(g.IPSAllowlist, want) || s.Visibility.SiteSettingsIncomplete {
				t.Fatal(g, s.Visibility)
			}
		}
		s.Visibility.NetworkEnrichmentOutage = true
		SyncSiteNetworkSettings(s)
		if !s.Visibility.SiteSettingsIncomplete || !slices.Equal(s.SecuritySettings.IPSAllowlist, want) {
			t.Fatal("unresolved network during outage", s.SecuritySettings, s.Visibility)
		}
		slices.Reverse(rows)
	}
	legacy := parseSecuritySettings(rows[:1])
	if !legacy.IPSSuppressionKnown || legacy.IPSSuppressedAlerts != 1 || legacy.IPSAllowlistedEntries != 1 ||
		!slices.Equal(legacy.IPSAllowlist, []IPSAllowlistEntry{{"both", "ip", "198.51.100.1"}}) {
		t.Fatal(legacy)
	}
	empty := parseSecuritySettings([]map[string]any{{"key": "ips_suppression"}, rows[0]})
	if !empty.IPSSuppressionKnown || empty.IPSAllowlistedEntries != 0 || empty.IPSSuppressedAlerts != 0 || len(empty.IPSAllowlist) != 0 {
		t.Fatal("empty top-level settings inherited a legacy exception", empty)
	}
	if parseSecuritySettings([]map[string]any{{"key": "ips"}}).IPSSuppressionKnown {
		t.Fatal("missing suppression settings treated as an empty list")
	}
}

// TestSyncSiteNetworkSettings checks REST scopes, repeated resolution and an
// independently refreshed v2 setting while the rest/setting feed is unavailable.
func TestSyncSiteNetworkSettings(t *testing.T) {
	var rows []map[string]any
	if err := json.Unmarshal([]byte(`[{"key":"mdns","enabled_for":"some","enabled_for_network_ids":["old","net","old"]},
		{"key":"global_network","default_security_posture":"BLOCK_ALL"},
		{"key":"igmp_snooping","enabled":true,"network_ids":["old"]},{"key":"ips","enabled_networks":["other","old","net"]}]`), &rows); err != nil {
		t.Fatal(err)
	}
	prev := &Snapshot{Visibility: &SiteVisibility{networkIDs: aliases{"old": "net", "net": "net", "other": "other"}, SettingsAvailable: true, ControllerVersion: "v1"},
		Networks: []Network{{ID: "net"}, {ID: "other"}, {ID: "wan", Purpose: "wan"}, {ID: "vpn", Purpose: "remote-user-vpn"}}, SecuritySettings: parseSecuritySettings(rows)}
	for range 2 {
		SyncSiteNetworkSettings(prev)
		g := prev.SecuritySettings
		if g.DefaultSecurityPosture != "BLOCK_ALL" || prev.Visibility.SiteSettingsIncomplete || g.MDNSEnabledFor != "some" || g.IGMPSnoopingFor != "some" || !slices.Equal(g.IPSEnabledNetworkIDs, []string{"net", "other"}) ||
			!slices.Equal(g.MDNSNetworkIDs, []string{"net"}) || !slices.Equal(g.IGMPSnoopingNetworkIDs, []string{"net"}) ||
			!*prev.Networks[0].MDNSReflectorEnabled || prev.Networks[0].IGMPSnooping == nil || !*prev.Networks[0].IGMPSnooping || *prev.Networks[1].MDNSReflectorEnabled ||
			prev.Networks[2].MDNSReflectorEnabled != nil || prev.Networks[1].IGMPSnooping == nil || *prev.Networks[1].IGMPSnooping || prev.Networks[2].IGMPSnooping != nil || prev.Networks[3].IGMPSnooping != nil {
			t.Fatal(g, prev.Networks)
		}
	}
	next := &Snapshot{Visibility: new(SiteVisibility), Networks: []Network{{ID: "net"}, {ID: "new"}}, globalNetwork: &globalNetworkConfig{IGMP: "all"}}
	SyncSiteNetworkSettings(next)
	next.PreserveUnavailablePolicySettings(prev, 0)
	if next.Visibility.ControllerVersion != "v1" || !*next.Networks[0].MDNSReflectorEnabled || *next.Networks[1].MDNSReflectorEnabled ||
		next.Networks[1].IGMPSnooping == nil || !*next.Networks[1].IGMPSnooping || prev.SecuritySettings.IGMPSnoopingFor != "some" || !slices.Equal(next.SecuritySettings.IPSEnabledNetworkIDs, []string{"net", "other"}) {
		t.Fatal(next)
	}
	// The v2 feed and legacy network aliases may both be unavailable while
	// rest/setting still reports a fresh selection using the legacy IDs.
	partial := &Snapshot{globalNetworkUnavailable: true, Visibility: &SiteVisibility{SettingsAvailable: true, networkIDs: aliases{"net": "net"}, MissingFeeds: []string{"network-enrichment (HTTP 503)"}},
		Networks: []Network{{ID: "net"}}, SecuritySettings: &SiteSecuritySettings{IPSEnabledNetworkIDs: []string{"old"}, IGMPSnoopingFor: "none"}}
	partial.PreserveUnavailablePolicySettings(prev, 0)
	if !slices.Equal(partial.SecuritySettings.IPSEnabledNetworkIDs, []string{"net"}) || !*partial.Networks[0].MDNSReflectorEnabled || partial.Networks[0].IGMPSnooping == nil || *partial.Networks[0].IGMPSnooping {
		t.Fatal(partial.SecuritySettings, partial.Networks)
	}
	for _, status := range []int{404, 405, 501, 401, 403, 503} {
		if err := optionalSiteError(&httpStatusError{status: status}); (err != nil) != (status == 503) {
			t.Errorf("status %d: unexpected optional site error %v", status, err)
		}
	}
	if err := optionalSiteError(&apiEnvelopeError{msg: "api.err.NoPermission"}); err != nil {
		t.Errorf("unexpected optional site error for restricted role: %v", err)
	}
}

// TestSiteConfigReloginFailure distinguishes a rejected login from an optional
// telemetry feed that the controller does not expose to the current account.
func TestSiteConfigReloginFailure(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		feedStatus, loginStatus int
		feedMsg                 string
	}{
		{"login unauthorized", 401, 401, "api.err.LoginRequired"},
		{"login not found", 401, 404, "api.err.LoginRequired"},
		{"login unavailable", 401, 502, "api.err.LoginRequired"},
		{"replay still requires login", 401, 200, "api.err.LoginRequired"},
		{"feed unauthorized", 401, 0, "api.err.NoPermission"},
		{"feed not found", 404, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(config.UniFiConfig{URL: "https://unifi", Site: "default", Username: "reader", Password: "test"})
			if err != nil {
				t.Fatal(err)
			}
			var logins atomic.Int32
			c.httpClient.Transport = controllerTransport(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/auth/login":
					if logins.Add(1) == 1 {
						io.WriteString(w, `{}`)
					} else if tc.loginStatus != 0 {
						w.WriteHeader(tc.loginStatus)
					} else {
						t.Error("unexpected relogin for optional feed")
					}
				case "/proxy/network/api/self/sites":
					io.WriteString(w, `{"meta":{"rc":"ok"},"data":[{"_id":"s","name":"default"}]}`)
				case "/proxy/network/v2/api/site/default/vpn/connections":
					io.WriteString(w, `{"connections":[]}`)
				case "/proxy/network/api/s/default/stat/sysinfo", "/proxy/network/v2/api/site/default/global/config/network", "/proxy/network/api/s/default/stat/remoteuservpn":
					w.WriteHeader(tc.feedStatus)
					fmt.Fprintf(w, `{"meta":{"rc":"error","msg":%q},"data":[]}`, tc.feedMsg)
				default:
					http.NotFound(w, r)
				}
			})
			if err := c.Login(t.Context()); err != nil {
				t.Fatal(err)
			}
			s := &Snapshot{Visibility: new(SiteVisibility)}
			c.startSiteConfig(t.Context(), "/proxy/network", "default")(s, nil)
			var want []string
			if tc.loginStatus != 0 {
				status := tc.loginStatus
				if status == http.StatusOK {
					status = tc.feedStatus
				}
				want = []string{fmt.Sprintf("sysinfo (HTTP %d)", status), fmt.Sprintf("global-network (HTTP %d)", status)}
			}
			if !slices.Equal(s.Visibility.MissingFeeds, want) || s.Visibility.SiteSettingsIncomplete != (tc.loginStatus != 0) || s.globalNetworkUnavailable != (tc.loginStatus != 0) {
				t.Errorf("missing=%v incomplete=%t unavailable=%t, want missing=%v and flags %t", s.Visibility.MissingFeeds,
					s.Visibility.SiteSettingsIncomplete, s.globalNetworkUnavailable, want, tc.loginStatus != 0)
			}
			if got := c.fetchSiteTelemetry(t.Context()).vpnOK; got != (tc.loginStatus == 0) {
				t.Errorf("VPN availability = %t after feed HTTP %d, login HTTP %d", got, tc.feedStatus, tc.loginStatus)
			}
		})
	}
	for _, body := range []string{"", `{"meta":{"rc":"error","msg":"api.err.LoginRequired"}}`} {
		c, err := New(config.UniFiConfig{URL: "https://unifi", Site: "default", Username: "reader", Password: "test"})
		if err != nil {
			t.Fatal(err)
		}
		c.httpClient.Transport = controllerTransport(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/proxy/network/api/self/sites" {
				w.WriteHeader(http.StatusUnauthorized)
				io.WriteString(w, body)
			}
		})
		if err := c.Login(t.Context()); !isSessionExpiredError(err) || c.currentAuthEpoch() != 0 {
			t.Errorf("site lookup rejected the new session: body=%q epoch=%d err=%v", body, c.currentAuthEpoch(), err)
		}
	}
}

// TestGatewayFamilies covers both controller type codes and model-only inventory.
func TestGatewayFamilies(t *testing.T) {
	for _, family := range []string{"UDM", "UDR", "UDR7", "UDW", "UCG", "UXG", "UX", "UX7", "UGW", "USG", "EFG", "gateway", "router"} {
		console := !slices.Contains([]string{"UXG", "USG", "UGW", "gateway", "router"}, family)
		for _, d := range []Device{{Type: family}, {Type: "other", Model: family}} {
			if !d.IsGateway() || d.InfraRole() != "Gateway" || d.HostsNetworkController() != console {
				t.Errorf("gateway identification: %+v", d)
			}
		}
	}
	for _, model := range []string{"UX", "UX7"} {
		for _, kind := range []string{"", "udm", "uap", "usw", "uck", "nvr"} {
			d := Device{Type: kind, Model: model}
			role := map[string]string{"": "Gateway", "udm": "Gateway", "uap": "AP", "usw": "Switch", "uck": "Controller", "nvr": "NVR"}[kind]
			if d.InfraRole() != role || d.IsGateway() != (role == "Gateway") || d.HostsNetworkController() != (role == "Gateway" || role == "Controller") {
				t.Errorf("type %q, model %q: role %s, gateway %t, controller %t", kind, model, d.InfraRole(), d.IsGateway(), d.HostsNetworkController())
			}
		}
	}
	for _, d := range []Device{{Type: "nvr"}, {Type: "uck", Model: "UNVR Pro"}, {Model: "ENVR"}} {
		if d.IsGateway() || d.HostsNetworkController() || d.InfraRole() != "NVR" {
			t.Errorf("recorder identification: %+v", d)
		}
	}
}

// TestDeviceState distinguishes an explicit disconnect from a missing state code.
func TestDeviceState(t *testing.T) {
	for _, tc := range []struct {
		code               *int
		state              string
		offline, unadopted bool
	}{
		{nil, "", false, false}, {new(0), "offline", true, false}, {new(1), "online", false, false},
		{new(2), "pending", false, true}, {new(4), "upgrading", false, false}, {new(5), "provisioning", false, false},
		{new(6), "heartbeat_missed", false, false}, {new(7), "adopting", false, true}, {new(9), "inform_error", false, false},
		{new(10), "adoption_failed", true, true}, {new(11), "isolated", false, false}, {new(99), "", false, false},
	} {
		d := Device{State: (rawDevice{State: tc.code}).deviceState()}
		if d.State != tc.state || d.IsOffline() != tc.offline || d.IsUnadopted() != tc.unadopted {
			t.Error(tc, d)
		}
	}
	for raw, want := range map[string]string{
		"UPDATING": "upgrading", "GETTING_READY": "provisioning", "CONNECTION_INTERRUPTED": "heartbeat_missed",
		"PENDING_ADOPTION": "pending", "ADOPTING": "adopting",
	} {
		if got := normalizeDeviceState(raw); got != want {
			t.Errorf("%s normalized to %q, want %q", raw, got, want)
		}
	}
	if !(Device{State: "online", Adopted: new(false)}).IsUnadopted() || (Device{State: "offline", Adopted: new(true)}).IsUnadopted() {
		t.Fatal("incorrect adoption state")
	}
}

// TestStationAndVPNInventory checks both collectors against the same station,
// including legacy IDs, an explicitly false authorization, and a legacy-only VPN.
func TestStationAndVPNInventory(t *testing.T) {
	mux := http.NewServeMux()
	serve := func(path, body string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) })
	}
	const legacy = "/proxy/network/api/s/default/"
	const site = integrationV1Prefix + "/sites/site/"
	serve("/api/auth/login", "{}")
	serve(integrationV1Prefix+"/sites", `{"count":1,"totalCount":1,"data":[{"id":"site","internalReference":"default"}]}`)
	serve(site+"devices", `{"count":2,"totalCount":2,"data":[{"model":"UNVR-Pro","macAddress":"02:00:00:00:00:01","state":"OFFLINE"},
		{"model":"UX7","macAddress":"02:00:00:00:00:04"}]}`)
	var deviceOutage atomic.Bool
	mux.HandleFunc(legacy+"stat/device", func(w http.ResponseWriter, _ *http.Request) {
		if deviceOutage.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, `{"data":[{"model":"UNVR-Pro","type":"uck","mac":"02:00:00:00:00:01","state":0,"adopted":true},
			{"model":"UX7","type":"uap","mac":"02:00:00:00:00:04","adopted":true}]}`)
	})
	serve(legacy+"stat/sta", `{"data":[{"mac":"02:00:00:00:00:02","is_wired":false,"is_guest":true,"authorized":false,"blocked":true,
		"virtual_network_override_enabled":true,"virtual_network_override_id":"local"},
		{"mac":"02:00:00:00:00:03","network_id":"vpn","virtual_network_override_enabled":false,"virtual_network_override_id":"local"}]}`)
	serve(site+"clients", `{"count":2,"totalCount":2,"data":[{"type":"TELEPORT","macAddress":"02:00:00:00:00:02"},{"type":"VPN","macAddress":"02:00:00:00:00:03"}]}`)
	serve(site+"networks", `{"count":1,"totalCount":1,"data":[{"id":"ext","name":"Staff","vlanId":12}]}`)
	serve(legacy+"rest/networkconf", `{"data":[{"_id":"local","external_id":"ext","name":"Staff","vlan":12,"purpose":"vlan-only"},
		{"_id":"vpn","name":"Remote","purpose":"remote-user-vpn","vpn_type":"l2tp-server","l2tp_allow_weak_ciphers":true}]}`)
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	for _, key := range []string{"", "fixture"} {
		c, err := New(config.UniFiConfig{URL: server.URL, Site: "default", Username: "reader", Password: "fixture", APIKey: key, InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		s, err := c.FetchSnapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(s.Devices) != 2 || len(s.Clients) != 2 || len(s.Networks) != 2 {
			t.Fatal(s.Devices, s.Clients, s.Networks)
		}
		if ap := s.Devices[1]; ap.InfraRole() != "AP" || ap.IsGateway() || ap.HostsNetworkController() {
			t.Fatal("wrong role for adopted Express", ap)
		}
		d := s.Devices[0]
		if d.Type != "nvr" || d.Adopted == nil || !*d.Adopted || d.State != "offline" {
			t.Fatal(d)
		}
		id, kind := "local", "wireless"
		if key != "" {
			id, kind = "ext", "teleport"
			deviceOutage.Store(true)
			outage, err := c.FetchSnapshot(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !outage.Visibility.MissingFeed("switch-ports") || !outage.Devices[1].IsGateway() {
				t.Fatal("expected a model-only Express row during stat/device outage")
			}
			outage.PreserveUnavailableDeviceEnrichment(s, s.CollectedAt, outage.CollectedAt, 0)
			if ap := outage.Devices[1]; ap.InfraRole() != "AP" || ap.IsGateway() {
				t.Fatalf("Express lost its adopted role during stat/device outage: %+v", ap)
			}
		}
		a, b := s.Clients[0], s.Clients[1]
		if a.ClientType != kind || a.IsVPNClient() != (key != "") || a.Authorized == nil || *a.Authorized || !a.IsGuest || !a.Blocked || a.NetworkID != id || a.VirtualNetworkOverrideID != id || a.NetworkName != "Staff" || a.VLAN != "12" {
			t.Fatal(a)
		}
		if b.VirtualNetworkOverrideID != "" || b.NetworkID != "vpn" || b.Authorized != nil || b.IsVPNClient() != (key != "") {
			t.Fatal(b)
		}
		if !s.Networks[0].IsThirdPartyGateway() || !s.Networks[0].IsLAN() {
			t.Fatal(s.Networks[0])
		}
		n := s.Networks[1]
		if !n.IsVPN() || n.IsLAN() || n.VPNType != "l2tp-server" || !n.L2TPAllowWeakCiphers {
			t.Fatal(n)
		}
	}
	cl := Client{}
	ids := aliases{"local": "ext", "ext": "ext", "current": "current"}
	(rawClient{NetworkID: "current", VirtualNetworkOverrideEnabled: true, VirtualNetworkOverrideID: "local"}).applyClientNetwork(&cl, ids, []Network{{ID: "ext"}, {ID: "current"}})
	if cl.NetworkID != "current" || cl.VirtualNetworkOverrideID != "ext" {
		t.Fatal(cl)
	}
}

// TestClassicForwardScope checks source coverage and untranslated service ports.
func TestClassicForwardScope(t *testing.T) {
	for _, tc := range []struct {
		src                 string
		restricted, unknown bool
	}{
		{"any", false, false}, {"", false, false}, {"192.0.2.1/0", false, false},
		{"2001:db8::3/0", false, false}, {"0.0.0.0-255.255.255.255", false, false},
		{"192.0.2.1-192.0.2.9", true, false}, {"!203.0.113.8", false, false},
		{"128.0.0.0/1,0.0.0.0/1", false, false}, {"8000::/1,::/1", false, false},
		{"0.0.0.0-127.255.255.254,128.0.0.0/1", true, false},
		{"192.0.2.3,198.51.100.0/24", true, false}, {"not-an-ip", false, true},
		{"::ffff:192.0.2.1-2001:db8::1", false, true},
	} {
		p := convertPortForwards([]rawPortForward{{Enabled: true, Src: tc.src, Proto: "tcp", DstPort: "443"}}, groupIndex{})[0]
		if p.IsSourceRestricted() != tc.restricted || p.SourceUnknown != tc.unknown {
			t.Errorf("source %q: restricted %t, unknown %t", tc.src, p.IsSourceRestricted(), p.SourceUnknown)
		}
	}
	for _, limiter := range []*bool{nil, new(true)} {
		for _, tc := range []struct {
			src     string
			unknown bool
		}{{"192.0.2.1 - 192.0.2.9", false}, {"::ffff:192.0.2.1/80", true}} {
			p := convertPortForwards([]rawPortForward{{Src: tc.src, SrcLimitingEnabled: limiter}}, groupIndex{})[0]
			if p.SourceUnknown != tc.unknown {
				t.Errorf("modern=%t source=%s unknown=%t", limiter != nil, tc.src, p.SourceUnknown)
			}
		}
	}
	p := PortForward{Enabled: true, Proto: "tcp", DstPort: "443", FwdIP: "192.0.2.7"}
	s := &Snapshot{PortForwards: []PortForward{p}}
	if ports := s.PortHintsByIP()[p.FwdIP]; !slices.Equal(ports, []int{443}) {
		t.Errorf("untranslated HTTPS hints: %v", ports)
	}
	if n, ok := p.SingleBackendPort(); !ok || n != 443 || !p.ExposesEndpoint(443, "tcp") || !slices.Equal(p.ExpandFwdPorts(1), []int{443}) {
		t.Error("untranslated HTTPS forward does not match its backend")
	}
	p.TargetUnknown = true
	if p.ExposesEndpoint(443, "tcp") || len(p.ExpandFwdPorts(1)) != 0 {
		t.Error("unresolved forward identifies a listener")
	}
}

// TestThirdPartyGatewayManagement recognizes legacy and Integration network assignments.
func TestThirdPartyGatewayManagement(t *testing.T) {
	for _, raw := range []string{"VLAN-ONLY", "Third-Party", "Third_Party", "THIRD_PARTY_GATEWAY", "Unmanaged"} {
		if !(Network{Purpose: raw}).IsThirdPartyGateway() {
			t.Errorf("missed third-party management %q", raw)
		}
	}
	for _, raw := range []string{"", "gateway", "switch", "corporate"} {
		if (Network{Purpose: raw}).IsThirdPartyGateway() {
			t.Errorf("unexpected third-party management %q", raw)
		}
	}
}
