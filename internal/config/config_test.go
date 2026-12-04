// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// TestExcludeIPsRequiresAddresses verifies that every configured exclusion can match an IP.
func TestExcludeIPsRequiresAddresses(t *testing.T) {
	cfg := Default()
	cfg.UniFi.URL, cfg.UniFi.APIKey = "https://controller.test", "test-key"
	for _, raw := range []string{"", "camera.local", "192.0.2.1:443", "192.0.2.0/24", "fe80::1%eth0", "::", "::ffff:0.0.0.0", "ff02::1", "255.255.255.255"} {
		cfg.Network.ExcludeIPs = []string{raw}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "network.exclude_ips[0]") {
			t.Errorf("exclude_ips %q: got %v, want an address validation error", raw, err)
		}
	}
	cfg.Network.ExcludeIPs = []string{" ::ffff:192.0.2.2 ", "2001:DB8::1"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := cfg.Network.ExcludedSet(); !reflect.DeepEqual(got, map[string]struct{}{"192.0.2.2": {}, "2001:db8::1": {}}) {
		t.Errorf("unexpected exclusion keys %v", got)
	}
}

// TestLoadZeroConfigFromEnv verifies that only an optional missing file permits
// a configuration built solely from environment variables.
func TestLoadZeroConfigFromEnv(t *testing.T) {
	t.Setenv("UNIBLUE_UNIFI_URL", "https://10.0.0.1")
	t.Setenv("UNIBLUE_UNIFI_API_KEY", "test-key")

	path := filepath.Join(t.TempDir(), "config.yaml")
	if _, err := Load(path, true); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("required config file: got %v, want file not found", err)
	}
	cfg, err := Load(path, false)
	if err != nil {
		t.Fatalf("Load env-only config: %v", err)
	}
	if cfg.UniFi.URL != "https://10.0.0.1" || cfg.UniFi.APIKey != "test-key" {
		t.Fatalf("unexpected UniFi config: %+v", cfg.UniFi)
	}
	if len(cfg.Scan.Ports) != len(DefaultPorts) {
		t.Fatalf("got %d default ports, want %d", len(cfg.Scan.Ports), len(DefaultPorts))
	}
}

// TestControllerTLSDefaults checks the certificate policy for the effective
// controller URL, including an environment override of a local YAML URL.
func TestControllerTLSDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.yaml")
	t.Setenv("UNIBLUE_UNIFI_API_KEY", "test-key")
	for _, tc := range []struct {
		host  string
		local bool
	}{
		{"api.ui.com/v1/connector/consoles/abc", false}, {"unifi.local.example", false},
		{"192.0.2.1", false}, {"[2001:db8::1]", false}, {"100.128.0.1", false},
		{"api。ui。com", false}, {"ai.", false}, {"134744072", false},
		{"192.168.1.1", true}, {"10.0.0.1", true}, {"172.16.0.1", true},
		{"localhost.", true}, {"127.0.0.1", true}, {"100.127.255.254", true}, {"169.254.1.1", true},
		{"[fc00::1]", true}, {"[::1]", true}, {"[fe80::1%25en0]", true},
		{"unifi", true}, {"konzolám", true}, {"unifi.local", true}, {"UNIFI.LAN.:8443", true},
		{"unifi.home", true}, {"unifi.home.arpa", true}, {"unifi.internal", true},
		{"unifi.localdomain", true}, {"unifi.localhost", true},
	} {
		t.Run(tc.host, func(t *testing.T) {
			t.Setenv("UNIBLUE_UNIFI_URL", "https://"+tc.host)
			cfg, err := Load(path, false)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.UniFi.InsecureSkipVerify {
				t.Error("certificate verification disabled by default")
			}
			if (cfg.UniFi.PinPath != "") != tc.local {
				t.Errorf("pin path %q for local=%t", cfg.UniFi.PinPath, tc.local)
			}
		})
	}
	for _, tc := range []struct {
		host, yamlSetting, envSetting string
		setEnv                        bool
		want                          bool
	}{
		{"api.ui.com", "", "", false, false}, {"api.ui.com", "true", "", false, true}, {"unifi", "false", "", false, false},
		{"api.ui.com", "false", "true", true, true}, {"unifi", "true", "false", true, false},
		{"unifi", "false", "", true, false}, {"api.ui.com", "", "", true, false},
	} {
		t.Run(tc.host+"/"+tc.yamlSetting+"/"+tc.envSetting, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			raw := "unifi:\n  url: https://unifi.lan\n"
			if tc.yamlSetting != "" {
				raw += "  insecure_skip_verify: " + tc.yamlSetting + "\n"
			}
			if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("UNIBLUE_UNIFI_URL", "https://"+tc.host)
			if tc.setEnv {
				t.Setenv("UNIBLUE_UNIFI_INSECURE_SKIP_VERIFY", tc.envSetting)
			}
			cfg, err := Load(path, true)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.UniFi.InsecureSkipVerify != tc.want {
				t.Errorf("InsecureSkipVerify = %t, want %t", cfg.UniFi.InsecureSkipVerify, tc.want)
			}
		})
	}
	t.Setenv("UNIBLUE_UNIFI_URL", "https://unifi")
	t.Setenv("UNIBLUE_UNIFI_INSECURE_SKIP_VERIFY", "sometimes")
	if _, err := Load(path, false); err == nil || !strings.Contains(err.Error(), "UNIBLUE_UNIFI_INSECURE_SKIP_VERIFY") {
		t.Errorf("invalid TLS override: %v", err)
	}
}

// TestControllerURLDiagnostics rejects malformed URLs and URLs carrying credentials,
// queries, or fragments without echoing any part of them in the error.
func TestControllerURLDiagnostics(t *testing.T) {
	cfg := Default()
	cfg.UniFi.APIKey = "fixture"
	for _, address := range []string{"http://console", "bad://console/?key=marker", "https://reader:marker@console", "https://console:%marker/", "https://console/?key=marker", "https://console/#marker"} {
		cfg.UniFi.URL = address
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "unifi.url") || !strings.Contains(err.Error(), "HTTPS") || strings.Contains(err.Error(), "marker") {
			t.Error("expected an error naming only the controller URL setting and its requirements")
		}
	}
}

// TestControllerRequestDelay checks pacing defaults, precedence, and rejection
// of invalid settings before the controller client is constructed.
func TestControllerRequestDelay(t *testing.T) {
	t.Setenv("UNIBLUE_UNIFI_URL", "https://unifi")
	t.Setenv("UNIBLUE_UNIFI_API_KEY", "test-key")
	for _, tc := range []struct {
		yaml, env, wantErr string
		setEnv             bool
		want               time.Duration
	}{
		{"", "", "", false, 0}, {"500ms", "", "", false, 500 * time.Millisecond},
		{"500ms", "", "", true, 500 * time.Millisecond},
		{"500ms", "2s", "", true, 2 * time.Second}, {"500ms", "0", "", true, 0},
		{"-1s", "", "unifi.request_delay", false, 0}, {"", "-1ms", "unifi.request_delay", true, 0},
		{"", "later", "UNIBLUE_UNIFI_REQUEST_DELAY", true, 0},
	} {
		t.Run(tc.yaml+"/"+tc.env, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if tc.yaml != "" {
				if err := os.WriteFile(path, []byte("unifi:\n  request_delay: "+tc.yaml+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.setEnv {
				t.Setenv("UNIBLUE_UNIFI_REQUEST_DELAY", tc.env)
			}
			cfg, err := Load(path, false)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Load error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.UniFi.RequestDelay != tc.want {
				t.Errorf("RequestDelay = %s, want %s", cfg.UniFi.RequestDelay, tc.want)
			}
		})
	}
}

// TestAssetOverrides checks the YAML representation and validation of exact
// selectors, including aliases that differ only in MAC address punctuation.
func TestAssetOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "assets")
	raw := `
unifi:
  url: https://controller.example
  api_key: test
network:
  assets:
    - mac: "DA-00-00-00-00-01"
      id: Storage-A
      label: Backup NAS
      tier: crown
      consequences: [data, continuity]
      manages: ["0200.0000.0002", Host-B]
      hosts: ["020000000003", Guest-C]
`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	want := []AssetOverride{{
		MAC: "da:00:00:00:00:01", ID: "Storage-A", Label: "Backup NAS", Tier: "crown",
		Consequences: []string{"data", "continuity"},
		Manages:      []string{"02:00:00:00:00:02", "Host-B"}, Hosts: []string{"02:00:00:00:00:03", "Guest-C"},
	}}
	if !reflect.DeepEqual(cfg.Network.Assets, want) {
		t.Fatalf("loaded assets = %+v, want %+v", cfg.Network.Assets, want)
	}
	for _, tc := range []struct {
		name, want string
		assets     []AssetOverride
	}{
		{"missing selector", "requires a MAC or ID", []AssetOverride{{Label: "Server"}}},
		{"invalid MAC with valid ID", `invalid MAC "bad"`, []AssetOverride{{ID: "A", MAC: "bad"}}},
		{"duplicate MAC", `repeats MAC "da:00:00:00:00:01"`, []AssetOverride{{MAC: "da0000000001"}, {MAC: "DA-00-00-00-00-01"}}},
		{"duplicate ID", `repeats ID "A"`, []AssetOverride{{ID: "A"}, {ID: "A", MAC: "da0000000001"}}},
		{"invalid tier", `invalid tier "critical"`, []AssetOverride{{ID: "A", Tier: "critical"}}},
		{"invalid consequence", `invalid consequence "damage"`, []AssetOverride{{ID: "A", Consequences: []string{"data", "damage"}}}},
		{"self manage", "cannot manage or host itself", []AssetOverride{{MAC: "da0000000001", Manages: []string{"DA00.0000.0001"}}}},
		{"self host", "cannot manage or host itself", []AssetOverride{{ID: "Guest-A", Hosts: []string{"Guest-A"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg.Network.Assets = tc.assets
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Validate() = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestLoadInheritsDefaultPortsAndDedupesExtraPorts verifies that omitting scan.ports
// inherits DefaultPorts and merges scan.extra_ports without duplicates.
func TestLoadInheritsDefaultPortsAndDedupesExtraPorts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	raw := `
unifi:
  url: "https://10.0.0.1"
  api_key: "test-key"
scan:
  extra_ports: [8123, 9090, 9090]
`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(path, true)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// 8123 is already in DefaultPorts, 9090 appears twice -> net +1 port.
	if len(cfg.Scan.Ports) != len(DefaultPorts)+1 {
		t.Fatalf("got %d ports (%v), want %d", len(cfg.Scan.Ports), cfg.Scan.Ports, len(DefaultPorts)+1)
	}
}

// TestLoadStrictUnknownFieldsWebhookURLAndMACNormalization verifies that typos
// in YAML keys fail fast, scheme-less webhook URLs are rejected, configured
// MACs in dash/dot/bare forms are canonicalized, and relative state paths
// resolve relative to the config directory.
func TestLoadStrictUnknownFieldsWebhookURLAndMACNormalization(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("UNIBLUE_WEBHOOK_URL", "")
	goodPath := filepath.Join(dir, "good.yaml")
	goodYAML := `
unifi:
  url: "https://192.0.2.1"
  api_key: "k"
network:
  exclude_ips: ["192.0.2.5"]
  external_devices: ["AA-BB-CC-DD-EE-01", "Garage Switch"]
  physical_ports:
    - device: "aabb.ccdd.ee02"
      port: 3
      zone: "external"
      allowed_macs: ["11-22-33-44-55-66", "AABBCCDDEEFF"]
notify:
  webhook_url: "https://hooks.example.test/abc"
`
	if err := os.WriteFile(goodPath, []byte(goodYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(goodPath, true)
	if err != nil {
		t.Fatalf("Load(good): %v", err)
	}
	if cfg.Network.ExternalDevices[0] != "aa:bb:cc:dd:ee:01" || cfg.Network.ExternalDevices[1] != "Garage Switch" {
		t.Fatalf("unexpected external_devices: %+v", cfg.Network.ExternalDevices)
	}
	pr := cfg.Network.PhysicalPorts[0]
	if pr.Device != "aa:bb:cc:dd:ee:02" || pr.AllowedMACs[0] != "11:22:33:44:55:66" || pr.AllowedMACs[1] != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("unexpected normalized physical_ports: %+v", pr)
	}
	if cfg.State.Path != filepath.Join(dir, "uniblue-state.json") {
		t.Fatalf("expected relative state path resolved under config dir, got %q", cfg.State.Path)
	}
	for _, tc := range []struct{ valid, invalid, want string }{
		{"exclude_ips", "exclude_ip", "field exclude_ip not found"},
		{"https://hooks.example.test/abc", "hooks.example.test/abc", "notify.webhook_url must be a valid http(s) URL"},
		{"\nnotify:", "\n---\nnotify:", "expected one YAML document"},
	} {
		path := filepath.Join(dir, "bad.yaml")
		if err := os.WriteFile(path, []byte(strings.Replace(goodYAML, tc.valid, tc.invalid, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path, true); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Load with %q: got %v, want %q", tc.invalid, err, tc.want)
		}
	}
}

// TestValidateDoesNotEchoWebhookURLSecret verifies that invalid notify.webhook_url
// validation errors never print the raw webhook URL or embedded tokens.
func TestValidateDoesNotEchoWebhookURLSecret(t *testing.T) {
	cases := []struct {
		name      string
		rawURL    string
		forbidden []string
	}{
		{
			name:      "schemeless discord webhook",
			rawURL:    "discord.com/api/webhooks/123456789/SUPER_SECRET_TOKEN_ABC",
			forbidden: []string{"SUPER_SECRET_TOKEN_ABC", "123456789", "discord.com"},
		},
		{
			name:      "unsupported scheme slack webhook",
			rawURL:    "ftp://hooks.slack.com/services/T000/B000/SLACK_SECRET_XYZ",
			forbidden: []string{"SLACK_SECRET_XYZ", "hooks.slack.com"},
		},
		{
			name:      "userinfo secret with missing host",
			rawURL:    "https://bot:MY_PASSWORD_999@",
			forbidden: []string{"MY_PASSWORD_999"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.UniFi.URL, cfg.UniFi.APIKey = "https://controller.example", "fixture"
			cfg.Notify.WebhookURL = tc.rawURL
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "notify.webhook_url must be a valid http(s) URL") {
				t.Fatalf("expected invalid webhook URL, got %v", err)
			}
			msg := err.Error()
			for _, secret := range tc.forbidden {
				if strings.Contains(msg, secret) {
					t.Fatalf("validation error leaked secret %q: %s", secret, msg)
				}
			}
		})
	}
}

// TestStatePathResolvesRelativeToConfigDirIgnoringCWD verifies that a relative
// state.path in a config file always resolves relative to that config file's
// directory, never falling back to an unrelated ./uniblue-state.json in the
// current working directory.
func TestStatePathResolvesRelativeToConfigDirIgnoringCWD(t *testing.T) {
	siteA := t.TempDir()
	siteB := t.TempDir()

	siteAState := filepath.Join(siteA, "uniblue-state.json")
	const siteAContent = `{"site":"A","findings":{"keep":true}}`
	if err := os.WriteFile(siteAState, []byte(siteAContent), 0o600); err != nil {
		t.Fatal(err)
	}

	siteBConfig := filepath.Join(siteB, "config.yaml")
	cfgYAML := "unifi:\n  url: https://192.0.2.2\n  api_key: k\n"
	if err := os.WriteFile(siteBConfig, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Chdir(siteA)

	cfg, err := Load(siteBConfig, true)
	if err != nil {
		t.Fatalf("Load(siteB): %v", err)
	}
	wantSiteBState := filepath.Join(siteB, "uniblue-state.json")
	if cfg.State.Path != wantSiteBState {
		t.Fatalf("siteB state.path = %q, want %q (must ignore CWD state file in siteA)", cfg.State.Path, wantSiteBState)
	}

	// Simulate persisting siteB state and verify siteA state stays untouched.
	const siteBContent = `{"site":"B"}`
	if err := os.WriteFile(cfg.State.Path, []byte(siteBContent), 0o600); err != nil {
		t.Fatalf("write siteB state: %v", err)
	}
	gotA, err := os.ReadFile(siteAState)
	if err != nil {
		t.Fatalf("read siteA state: %v", err)
	}
	if string(gotA) != siteAContent {
		t.Fatalf("siteA state was modified: got %q, want %q", string(gotA), siteAContent)
	}
	gotB, err := os.ReadFile(wantSiteBState)
	if err != nil {
		t.Fatalf("read siteB state: %v", err)
	}
	if string(gotB) != siteBContent {
		t.Fatalf("siteB state mismatch: got %q, want %q", string(gotB), siteBContent)
	}
}

// TestLoadWebhookSecretFromYAMLAndEnv verifies notify.webhook_secret parsing
// from YAML and UNIBLUE_WEBHOOK_SECRET environment overrides.
func TestLoadWebhookSecretFromYAMLAndEnv(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	raw := `
unifi:
  url: "https://192.0.2.1"
  api_key: "k"
notify:
  webhook_url: "https://hooks.example.test/uniblue"
  webhook_secret: "whsec_eWFtbC1zZWNyZXQ="
`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath, true)
	if err != nil {
		t.Fatalf("Load(yaml): %v", err)
	}
	if cfg.Notify.WebhookSecret != "whsec_eWFtbC1zZWNyZXQ=" {
		t.Fatalf("expected yaml webhook_secret, got %q", cfg.Notify.WebhookSecret)
	}

	t.Setenv("UNIBLUE_WEBHOOK_SECRET", "env-override-secret")
	t.Setenv("UNIBLUE_WEBHOOK_FORMAT", "json")
	t.Setenv("UNIBLUE_WEBHOOK_MIN_SEVERITY", "high")
	cfgEnv, err := Load(cfgPath, true)
	if err != nil {
		t.Fatalf("Load(env): %v", err)
	}
	if cfgEnv.Notify.WebhookSecret != "env-override-secret" || cfgEnv.Notify.Format != "json" || cfgEnv.Notify.MinSeverity != "high" {
		t.Fatalf("unexpected env notify config: %+v", cfgEnv.Notify)
	}
}

// TestSSHProbeDefaults distinguishes omitted audit settings from an explicit opt-out.
func TestSSHProbeDefaults(t *testing.T) {
	for _, tc := range []struct {
		name, settings     string
		authDisabled, keys bool
	}{
		{"default", "", false, false},
		{"configured", "  ssh_key_audit:\n    public_key_files: [audit.pub]\n    usernames: [admin]\n", false, true},
		{"disabled", "  disable_ssh_auth_probe: true\n  ssh_key_audit:\n    enabled: false\n    public_key_files: [audit.pub]\n", true, false},
		{"explicit", "  ssh_key_audit:\n    enabled: true\n    public_key_files: [audit.pub]\n    usernames: [admin]\n", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "settings")
			if err := os.WriteFile(path, []byte("unifi:\n  url: https://controller.test\n  api_key: test\nscan:\n"+tc.settings), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path, true)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Scan.DisableSSHAuthProbe != tc.authDisabled || cfg.Scan.SSHKeyAudit.Active() != tc.keys {
				t.Fatal("unexpected SSH configuration")
			}
		})
	}
}

// TestApprovedPathScope checks that a zone-wide service can be approved while
// a named policy cannot become a wildcard exception through omitted fields.
func TestApprovedPathScope(t *testing.T) {
	t.Setenv("UNIBLUE_UNIFI_URL", "https://controller.example")
	t.Setenv("UNIBLUE_UNIFI_API_KEY", "test-key")
	path := filepath.Join(t.TempDir(), "config.yaml")
	raw := `network:
  isolation_policy:
    approved_paths:
      - source_zone: Office
        source_ips: [192.0.2.3, "2001:db8::/64"]
        source_macs: ["02-AA-BB-CC-DD-EE"]
        source_group: Admins
        policy_name: Admin SSH
        dest_zone: Sensors
        port: 22
        transport: tcp
`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	ap := cfg.Network.IsolationPolicy.ApprovedPaths[0]
	if ap.SourceMACs[0] != "02:aa:bb:cc:dd:ee" || len(ap.SourceIPs) != 2 || ap.SourceGroup != "Admins" || ap.PolicyName != "Admin SSH" {
		t.Fatal(ap)
	}
	const scope = "approved_paths[0].policy_name requires a port in 1..65535 and tcp or udp transport"
	for _, tc := range []struct {
		path ApprovedPath
		want string
	}{
		{ApprovedPath{SourceIPs: []string{"192.0.2.1/24"}}, ""},
		{ApprovedPath{SourceIPs: []string{"192.0.2.1/200"}}, `approved_paths[0].source_ips contains invalid address or prefix "192.0.2.1/200"`},
		{ApprovedPath{SourceMACs: []string{"02-AA-BB-CC-DD-EE"}}, ""},
		{ApprovedPath{SourceMACs: []string{"typo"}}, `approved_paths[0].source_macs contains invalid MAC "typo"`},
		{ApprovedPath{PolicyName: "Admin SSH", Port: 22, Transport: "tcp"}, ""},
		{ApprovedPath{PolicyName: "Admin SSH"}, scope},
		{ApprovedPath{PolicyName: "Admin SSH", Port: 22}, scope},
		{ApprovedPath{PolicyName: "Admin SSH", Transport: "tcp"}, scope},
	} {
		cfg.Network.IsolationPolicy.ApprovedPaths[0] = tc.path
		err := cfg.Validate()
		if tc.want == "" {
			if err != nil {
				t.Errorf("valid approval %+v: %v", tc.path, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("approval %+v: got %v, want %q", tc.path, err, tc.want)
		}
	}
}

// TestOverrideYAML exercises all four categories through the strict configuration loader.
func TestOverrideYAML(t *testing.T) {
	const document = `
network:
  internal_devices: ["0200.0000.0001", "Garage AP"]
  physical_ports: [{device: "Garage AP", port: 4, zone: external}]
  assets: [{id: Backup, tier: high}]
overrides:
  risks:
    - {id: " act:check:Rule:Backup:22 ", disposition: " AcCePt ", reason: " accepted "}
  physical_locations:
    - {device: "02-00-00-00-00-01", location: indoor}
    - {device: " garage AP ", port: 4, location: " OutDoor ", reason: " driveway "}
  probe_opt_outs:
    - {host: "::ffff:192.0.2.1", transport: " TCP ", port: 2222, mode: " Skip-SSH-Auth "}
    - {host: "2001:0db8::abcd", transport: udp, port: 53, mode: skip-active-probe}
  asset_tiers:
    - {host: " Backup ", tier: " High "}
    - {host: "backup", tier: low}
`
	t.Setenv("UNIBLUE_UNIFI_URL", "https://controller.example")
	t.Setenv("UNIBLUE_UNIFI_API_KEY", "test")
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	o := cfg.Overrides
	if cfg.Network.InternalDevices[0] != "02:00:00:00:00:01" || o.PhysicalLocations[0].Device != cfg.Network.InternalDevices[0] ||
		o.PhysicalLocations[1].Device != "garage AP" || o.PhysicalLocations[1].Location != "outdoor" || o.PhysicalLocations[1].Reason != "driveway" {
		t.Fatal("location selectors", cfg.Network.InternalDevices, o.PhysicalLocations)
	}
	if o.Risks[0] != (RiskOverrideConfig{ID: "act:check:Rule:Backup:22", Disposition: "accept", Reason: "accepted"}) ||
		o.ProbeOptOuts[0] != (ProbeOptOutConfig{Host: "192.0.2.1", Transport: "tcp", Port: 2222, Mode: "skip-ssh-auth"}) ||
		o.ProbeOptOuts[1].Host != "2001:db8::abcd" || o.AssetTiers[0] != (AssetTierOverrideConfig{Host: "Backup", Tier: "high"}) {
		t.Fatalf("unexpected normalized overrides: %+v", o)
	}
	// The JSON representation must also be a valid strict YAML override declaration.
	raw, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	var decoded OverridesConfig
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&decoded); err != nil || !reflect.DeepEqual(decoded, o) {
		t.Fatalf("JSON and YAML override schemas disagree: %s (%v)", raw, err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(document, "mode:", "modes:", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, true); err == nil || !strings.Contains(err.Error(), "modes") {
		t.Fatalf("unknown override field: %v", err)
	}
}

// TestIndividualRiskIDs covers the action shapes emitted by the remediation queue.
func TestIndividualRiskIDs(t *testing.T) {
	for _, id := range []string{
		"act:site-setting:snmp-v1v2", "act:wan-pf:pf-web", "act:gateway-local:r1", "act:published-tunnel:relay:files.example", "act:wifi-security:open:Staff Wi-Fi", "act:wifi-security:weak-cipher:Staff Wi-Fi",
		"act:gateway-local:Secure Shell", "act:gateway-routed:Allow Web",
		"act:dynamic-mapping:pcp:udp:5300:192.0.2.8:53:", "act:dynamic-mapping:upnp:tcp:8080:192.0.2.8:80:203.0.113.5",
		"act:service:host:tcp/502", "act:proxy-route:caddy:nextcloud", "act:proxy-route:Web Proxy:Next Cloud",
		"act:proxy-route:caddy:*.example.com", "act:published-tunnel:cloudflare:*.example.com",
		"act:published-tunnel:Home Tunnel:files.example",
		"act:check:UB-EXAMPLE:02:00:00:00:00:01:5000", "act:check-service:2001:db8::1:tcp/445",
		"act:wan-service:host:tcp/443", "act:patch:CVE-example:host", "act:patch-product:web:host",
		"act:port-ext:switch:3", "act:port-tags:switch:3", "act:wan-pf:" + strings.Repeat("x", 245),
	} {
		if !ValidRiskActionID(id) {
			t.Errorf("rejected individual action %q", id)
		}
	}
	for _, id := range []string{
		"", "act:patch:", "act:check:rule", "act:port-ext::1", "act:patch:rule:", "act:site-setting:*", "act:site-setting:other",
		"act:wan-pf:abc*", "act:wan-pf:a\u2003b", "act:wan-pf:a\x00b", "act:wan-pf:" + strings.Repeat("x", 246),
		"act:wifi-security:", "act:wifi-security:*", "act:wifi-security:bad\nname",
		"act:dynamic-mapping:upnp-1", "act:dynamic-mapping:pcp:udp:5300:", "act:dynamic-mapping:pcp:udp:5300:192.0.2.8:53:*",
		"act:published-tunnel:cloudflare:*", "act:proxy-route:caddy:*.", "act:proxy-route:*:example.com",
		"act:vlan-egress:guest", "act:vlan-ingress:guest", "act:l2-peers:office", "act:move-iot:office",
		"act:port-ext-switch:garage", "act:verify:thing", "act:check-host:rule:host",
		" act:wan-pf:Web", "act:wan-pf:Web ", "act:gateway-local: ", "act:gateway-routed:Allow\tWeb",
		"act:proxy-route:caddy:\nweb", "act:wan-pf:a\rb", "act:service:my host:tcp/502", "act:proxy-route:caddy",
	} {
		if ValidRiskActionID(id) {
			t.Errorf("accepted invalid action %q", id)
		}
	}
}

// TestOverrideValidation rejects ambiguous selectors and conflicting declarations across sections.
func TestOverrideValidation(t *testing.T) {
	n := NetworkConfig{
		ExternalDevices: []string{"Garden AP"}, InternalDevices: []string{"02:00:00:00:00:01"},
		PhysicalPorts: []PhysicalPortRule{{Device: "Switch", Port: 1, Zone: "unused"}, {Device: "Switch", Port: 2, Zone: "internal"}},
		Assets:        []AssetOverride{{ID: "Backup", MAC: "02:00:00:00:00:01", Tier: "high"}},
	}
	risk := RiskOverrideConfig{ID: "act:wan-pf:Web"}
	loc := PhysicalLocationOverrideConfig{Device: "switch", Port: 3, Location: "indoor"}
	probe := ProbeOptOutConfig{Host: "192.0.2.1", Port: 22, Transport: "tcp", Mode: "skip-ssh-auth"}
	tier := AssetTierOverrideConfig{Host: "Backup", Tier: "high"}
	long := strings.Repeat("é", 257)
	const (
		duplicateRisk = "overrides.risks[1]: duplicate override"
		location      = "overrides.physical_locations[0] requires a device, non-negative port, and indoor or outdoor location"
		service       = "overrides.probe_opt_outs[0] requires a host, tcp or udp transport, and port in 1..65535"
		asset         = "overrides.asset_tiers[0] requires a MAC or controller ID and a valid tier"
	)
	for _, tc := range []struct {
		name, want string
		o          OverridesConfig
	}{
		{"distinct risks", "", OverridesConfig{Risks: []RiskOverrideConfig{risk, {ID: "act:wan-pf:dns", Disposition: "false-positive", Reason: strings.Repeat("é", 256)}}}},
		{"duplicate risk", duplicateRisk, OverridesConfig{Risks: []RiskOverrideConfig{risk, {ID: "act:wan-pf:web"}}}},
		{"duplicate TCP check", duplicateRisk, OverridesConfig{Risks: []RiskOverrideConfig{{ID: "act:check:Rule:HOST:tcp/53"}, {ID: "act:check:rule:host:53"}}}},
		{"conflicting UDP check", duplicateRisk, OverridesConfig{Risks: []RiskOverrideConfig{{ID: "act:check:Rule:2001:db8::1:udp/53"}, {ID: "act:check:rule:2001:db8::1:53:udp", Disposition: "false-positive", Reason: "verified"}}}},
		{"invalid disposition", `or disposition "ignore"`, OverridesConfig{Risks: []RiskOverrideConfig{{ID: risk.ID, Disposition: "ignore"}}}},
		{"missing reason", "overrides.risks[0] requires a reason for false-positive", OverridesConfig{Risks: []RiskOverrideConfig{{ID: risk.ID, Disposition: "false-positive", Reason: " "}}}},
		{"long reason", "overrides.risks[0]: reason exceeds 512 bytes", OverridesConfig{Risks: []RiskOverrideConfig{{ID: risk.ID, Reason: long}}}},
		{"matching locations", "", OverridesConfig{PhysicalLocations: []PhysicalLocationOverrideConfig{loc, {Device: "switch", Port: 2, Location: "indoor"}, {Device: "garden ap", Location: "outdoor"}, {Device: "0200.0000.0001", Location: "indoor"}}}},
		{"empty device", location, OverridesConfig{PhysicalLocations: []PhysicalLocationOverrideConfig{{Device: " ", Location: "indoor"}}}},
		{"negative port", location, OverridesConfig{PhysicalLocations: []PhysicalLocationOverrideConfig{{Device: "Switch", Port: -1, Location: "indoor"}}}},
		{"invalid location", location, OverridesConfig{PhysicalLocations: []PhysicalLocationOverrideConfig{{Device: "Switch", Location: "unused"}}}},
		{"duplicate jack", "overrides.physical_locations[1]: duplicate override", OverridesConfig{PhysicalLocations: []PhysicalLocationOverrideConfig{loc, {Device: " SWITCH ", Port: 3, Location: "outdoor"}}}},
		{"external conflict", "network.external_devices conflicts with indoor location", OverridesConfig{PhysicalLocations: []PhysicalLocationOverrideConfig{{Device: "garden ap", Location: "indoor"}}}},
		{"internal conflict", "network.internal_devices conflicts with outdoor location", OverridesConfig{PhysicalLocations: []PhysicalLocationOverrideConfig{{Device: "0200.0000.0001", Location: "outdoor"}}}},
		{"unused jack", `network.physical_ports zone "unused" conflicts with indoor location`, OverridesConfig{PhysicalLocations: []PhysicalLocationOverrideConfig{{Device: "switch", Port: 1, Location: "indoor"}}}},
		{"indoor jack", `network.physical_ports zone "internal" conflicts with outdoor location`, OverridesConfig{PhysicalLocations: []PhysicalLocationOverrideConfig{{Device: "switch", Port: 2, Location: "outdoor"}}}},
		{"distinct services", "", OverridesConfig{ProbeOptOuts: []ProbeOptOutConfig{probe, {Host: "::ffff:192.0.2.1", Port: 22, Transport: "udp", Mode: "skip-active-probe"}}}},
		{"duplicate service", "overrides.probe_opt_outs[1]: duplicate override", OverridesConfig{ProbeOptOuts: []ProbeOptOutConfig{probe, {Host: "::ffff:192.0.2.1", Port: 22, Transport: "tcp", Mode: "skip-active-probe"}}}},
		{"invalid probe host", service, OverridesConfig{ProbeOptOuts: []ProbeOptOutConfig{{Port: 22, Transport: "tcp", Mode: probe.Mode}}}},
		{"invalid transport", service, OverridesConfig{ProbeOptOuts: []ProbeOptOutConfig{{Host: probe.Host, Port: 22, Transport: "sctp", Mode: "skip-active-probe"}}}},
		{"zero port", service, OverridesConfig{ProbeOptOuts: []ProbeOptOutConfig{{Host: probe.Host, Transport: "tcp", Mode: probe.Mode}}}},
		{"large port", service, OverridesConfig{ProbeOptOuts: []ProbeOptOutConfig{{Host: probe.Host, Port: 65536, Transport: "tcp", Mode: probe.Mode}}}},
		{"invalid probe mode", `overrides.probe_opt_outs[0] has invalid mode "skip" for tcp`, OverridesConfig{ProbeOptOuts: []ProbeOptOutConfig{{Host: probe.Host, Port: 22, Transport: "tcp", Mode: "skip"}}}},
		{"SSH on UDP", `overrides.probe_opt_outs[0] has invalid mode "skip-ssh-auth" for udp`, OverridesConfig{ProbeOptOuts: []ProbeOptOutConfig{{Host: probe.Host, Port: 22, Transport: "udp", Mode: probe.Mode}}}},
		{"distinct assets", "", OverridesConfig{AssetTiers: []AssetTierOverrideConfig{tier, {Host: "0200.0000.0002", Tier: "low"}}}},
		{"duplicate asset", "overrides.asset_tiers[1]: duplicate override", OverridesConfig{AssetTiers: []AssetTierOverrideConfig{tier, {Host: "0200.0000.0001", Tier: "high"}}}},
		{"conflicting asset", `overrides.asset_tiers tier "low" conflicts with network.assets tier "high"`, OverridesConfig{AssetTiers: []AssetTierOverrideConfig{{Host: "0200.0000.0001", Tier: "low"}}}},
		{"invalid tier", asset, OverridesConfig{AssetTiers: []AssetTierOverrideConfig{{Host: "server", Tier: "critical"}}}},
		{"empty tier host", asset, OverridesConfig{AssetTiers: []AssetTierOverrideConfig{{Tier: "high"}}}},
		{"IPv4 tier host", asset, OverridesConfig{AssetTiers: []AssetTierOverrideConfig{{Host: "192.0.2.10", Tier: "high"}}}},
		{"IPv6 tier host", asset, OverridesConfig{AssetTiers: []AssetTierOverrideConfig{{Host: "2001:db8::10", Tier: "high"}}}},
		{"mapped IP tier host", asset, OverridesConfig{AssetTiers: []AssetTierOverrideConfig{{Host: "::ffff:192.0.2.10", Tier: "high"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.o.Validate(n)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate: got %v, want %q", err, tc.want)
			}
		})
	}
	for _, tc := range []struct{ distinct, alias string }{{"Hall AP", " gArDen AP "}, {"02-00-00-00-00-02", "02-00-00-00-00-01"}} {
		network := NetworkConfig{ExternalDevices: []string{"Garden AP", "0200.0000.0001"}, InternalDevices: []string{tc.distinct}}
		if err := (&OverridesConfig{}).Validate(network); err != nil {
			t.Fatalf("distinct location for %q: %v", tc.distinct, err)
		}
		network.InternalDevices = []string{tc.alias}
		if err := (&OverridesConfig{}).Validate(network); err == nil || !strings.Contains(err.Error(), "network.internal_devices conflicts with outdoor location") {
			t.Fatalf("conflicting location for %q: got %v, want internal/external conflict", tc.alias, err)
		}
	}
}
