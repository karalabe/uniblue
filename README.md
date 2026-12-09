<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-horizontal-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/logo-horizontal-light.svg">
    <img alt="UniBlue" src="docs/logo-horizontal-light.svg" width="320">
  </picture>
  <br>
  <em>A friendly, read-only security checkup for your UniFi home or office network</em>
</p>

<br>

Most network scanners dump hundreds of cryptic port numbers and leave you guessing what actually matters. **UniBlue** connects to your UniFi gateway, gently checks the devices on your network, and answers in English:

1. **What is on my network?** Every computer, phone, camera, smart-home gadget, switch cable, Wi-Fi network, and even downstream devices hidden behind an NVR or smart-home bridge.
2. **What services do they offer or use?** Real wire-verified services separated cleanly from local announcements (mDNS/UPnP), encrypted sockets, and outbound internet connections.
3. **What actually needs fixing, and how?** Friendly steps in UniFi for open internet doors, exposed outdoor cables, leaky guest/IoT rules (across both IPv4 and IPv6), and known software security bugs.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/how-it-works-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/how-it-works-light.svg">
  <img alt="How UniBlue works" src="docs/how-it-works-light.svg">
</picture>

## Demo

Run `./uniblue demo -listen 127.0.0.1:8080` to explore the demo dashboard, or save an offline copy with `./uniblue demo -out - > demo.html`.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo/checkup-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/demo/checkup-light.png">
  <img alt="UniBlue Network Checkup dashboard" src="docs/demo/checkup-light.png">
</picture>

## What makes UniBlue different?

- **Human-first UI with full technical proof one click away:** The built-in web dashboard organizes your network into six calm tabs: **Checkup**, **House & Cables**, **Blast Radius**, **Devices & Wi-Fi**, **Activity**, and **Overrides**. Click any alert, device, switch port, or isolation check for clear fix steps, with collapsible raw technical details underneath.
- **Blast-radius simulation & What-If fixes:** Trace lateral reach across your VLANs in **Proven**, **Realistic**, or **Worst-Case** mode, and toggle simulatable fixes to see which firewall rule, switch port, or software update cuts the most exposure.
- **UniFi-aware risk scoring:** An exposed service on an isolated IoT VLAN is very different from the same service sitting next to your personal laptop or forwarded to the internet. UniBlue reads your UniFi networks, Firewall Zones, switch ACLs, port forwards and custom DNAT/1:1 NAT rules (distinguishing TCP vs. UDP across single- and dual-WAN gateways), Wi-Fi SSIDs (including PPSK), and switch ports automatically.
- **Honest about what it knows:** UniBlue never flashes a fake green "all clear" while devices are still being checked, never assumes "blocked" when firewall, switch ACL, or third-party gateway telemetry is missing, and never guesses an application name behind opaque TLS or a shared CDN.
- **Gentle and strictly read-only:** UniBlue paces active probes and keeps them read-only so fragile IoT gear stays undisturbed. SSDP discovery records device advertisements without requesting their description URLs. Service identification skips Nerva's HTTP and HTTPS path probes and keeps its misconfiguration checks off, including anonymous database access and default-password attempts. Raw print and serial-bridge ports (`515`, `9100`, `6638`, `6639`, `20108`, and `_pdl-datastream`) are always connect-only with a zero-byte guard. Scans also skip active UniFi Honeypot IPs automatically.
- **124 built-in checks + 170+ protocol recognizers:** Combines Praetorian's `nerva` fingerprinter with 124 declarative YAML checks and wire protocol probes covering smart-home gear, cameras/NVRs, printers, server BMCs, UPSs, projectors, Bitcoin/Ethereum nodes, DNS/NTP/PCP/STUN, and more.

## Quickstart

All you need is your UniFi console URL and a read-only credential. Networks, VLAN isolation tiers, and port hints are discovered automatically.

```sh
# 1. Build UniBlue
go build ./cmd/uniblue

# 2. Copy the example config and set your UniFi console URL (e.g. https://192.168.1.1)
cp config.example.yaml config.yaml

# Option A: Recommended for UDM Pro / Cloud Gateways (works with 2FA)
# In UniFi Network -> Settings -> Control Plane -> Integrations -> Create API Key
export UNIBLUE_UNIFI_API_KEY="your-local-api-key"

# Option B: Classic Cloud Key or local view-only account
# In UniFi Network -> Settings -> Admins & Users -> add a Local-Only View-Only admin
# export UNIBLUE_UNIFI_USERNAME="your-local-readonly-username"
# export UNIBLUE_UNIFI_PASSWORD="your-local-readonly-password"

# 3. Start the live web dashboard at http://127.0.0.1:8080
./uniblue serve -config config.yaml -listen 127.0.0.1:8080
```

You can also skip `config.yaml` entirely by setting `UNIBLUE_UNIFI_URL` and `UNIBLUE_UNIFI_API_KEY`.

Prefer the terminal or scheduled checks? Every feature works from the CLI too:

```sh
# Quick read-only inventory of your UniFi networks & devices (no LAN probing)
./uniblue inventory -config config.yaml

# Full one-shot security checkup in your terminal (add -json for structured output)
./uniblue scan -config config.yaml

# Rank which firewall, port, or update changes cut the most blast radius
./uniblue blast -config config.yaml

# Audit every physical switch port, outdoor cable, and PoE drop
./uniblue ports -config config.yaml

# Export a self-contained offline dashboard (add -no-cve to skip local CVE matching)
./uniblue topology -config config.yaml -out network-checkup.html

# Run quietly in the background and notify only when something new changes
./uniblue watch -config config.yaml
```

## How UniBlue checks your network

### 1. Network isolation & shared services (IPv4 + IPv6)

UniBlue evaluates your UniFi Zone-Based Firewall rules and switch ACLs in order, including the built-in Global Switch Device Isolation and L3 Isolation ACLs and each switch's ACL hardware support, handling IPv4 vs. IPv6, new vs. established return traffic, and gateway vs. L3-switch routing:

- **Approved workflows stay out of your way:** Declare intentional shared paths (such as guests printing to an office IPPS printer on TCP 631, or admin SSH scoped by `source_ips`, `source_macs`, `source_group`, or `policy_name`) in `network.isolation_policy.approved_paths`. UniBlue verifies approved paths work while confirming unapproved ports or sources stay blocked, keeping your action queue clean.
- **Guest Access & separate policy engines:** Models guest reachability from UniFi Pre-Authorization Allowances and Post-Authorization Restrictions (auditing overly broad pre-auth subnets and unauthenticated captive portals), marks third-party gateway (`vlan-only`) networks `unknown` honestly, and lists active Traffic Rules, Traffic Routes, Object-Oriented Network policies, and legacy firewall rules. When an allow-capable Traffic Rule or Object-Oriented policy could open a LAN path, isolation shows `unknown` instead of a false green.
- **Catches subtle leaks:** Spots IPv6 rules that quietly bypass IPv4 blocks (such as a guest network reaching a server BMC over IPv6), separates UDP game forwards from TCP admin services sharing a port number, and marks boundaries `unknown` when switch ACL or firewall feeds stay unavailable past a short grace window.

### 2. Outdoor cables & physical switch ports

UniBlue inspects every switch, gateway, and In-Wall AP port, including link state, PoE wattage, connected devices, MAC port security, 802.1X NAC (including fallback VLANs that land on trusted networks), Voice VLANs, SPAN mirror ports, link aggregation (LAG), per-port and global Spanning Tree (STP), WAN ports (even when renamed), and VLAN tagging (`Block All` vs. `Allow All`):

- **Outdoor switches & feeder cables (`network.external_devices`):** Mark any switch or AP installed outside (garage, shed, exterior wall). UniBlue flags active unused sockets on it **and** traces the indoor feeder cable back to the parent switch so you know whether an outdoor cable carries all of your home networks.
- **Live tamper & health alerts (`uniblue serve`):** Watches for physical link changes, PoE power drops (cable-swap indicator), inline hub MAC-table surges, STP loops, Evil-Twin Wi-Fi SSIDs, dormant devices waking up, wired/Wi-Fi swaps, WAN IP transitions, and UniFi firewall, zone, switch ACL, port-forward/DNAT, or site-setting drift.

### 3. Wi-Fi, WAN exposure & UniFi site posture

UniBlue audits your controller's wireless, WAN, VPN, and site-wide security controls alongside host findings:

- **Firmware status:** In `scan -json`, `report.clean_unifi_devices` counts devices the controller reports as current. Subtract both that count and `report.unknown_firmware_devices` from `report.unifi_device_count` to count devices with a reported update.
- **Wi-Fi security, PPSK & per-AP scoping:** Audits Open, WEP, WPA1/TKIP, OWE, WPA3, and Enterprise SSIDs, resolves multi-VLAN Private Pre-Shared Keys (PPSK) without ever storing passphrases, and maps per-AP broadcast scopes (AP groups and radio VAP tables) to catch cross-SSID Layer-2 leaks on shared VLANs while keeping offline or upgrading APs stable.
- **Port forwards, custom DNAT & dual-WAN:** Evaluates both classic port forwards and UniFi custom DNAT/1:1 NAT rules across single- and dual-WAN gateways (WAN1/WAN2), checking CGNAT and tracking IP changes per WAN interface.
- **Site settings & VPN hygiene:** Audits per-VLAN UPnP (graded by UPnP Secure Mode), community-based SNMPv1/v2c (without storing community strings), device SSH password auth, weak L2TP VPN ciphers, IDS/IPS network coverage (and whether UniBlue's scanner IP is on the UniFi IDS/IPS allow list), Honeypot VLAN coverage, DHCP Guard trusted servers, and cross-VLAN mDNS bridging.
- **Outage-safe polling:** During transient controller outages, keeps using the last good copy of policies, networks, switch ACLs, and device/client details for about 15 minutes after the last successful read (one extra poll interval in `watch`) so temporary API hiccups do not drop findings or trigger false alert storms.

### 4. Blast radius & counterfactual action queue

UniBlue builds a reachability graph from your UniFi policies, port forwards and custom DNAT rules, observed services, and matched CVEs to rank which fixes shrink exposure most:

- **Three simulation modes:** **Proven** (confirmed zero-click takeovers and hardware control), **Realistic** (default; adds conditional control checks, potentially backported critical/KEV CVEs, SMBv1/unsigned SMB, and weak SSH auth/crypto), and **Worst-Case** (adds unversioned or platform-gated critical/KEV CVE assumptions, admin-port credential pivots, compromised-gear client pivots, unverified routes, and non-cascading same-VLAN L2 exposure).
- **What-If fixes & asset value:** Toggle simulatable fixes in the dashboard or pass repeatable `?fix=<action-id>` params to the API to preview exposure cuts. Ranking weighs device value tiers (`network.assets`) and frequently targeted stacks, and flags fixes that would interrupt approved paths.

### 5. Declarative checks & safe protocol probes

Built-in checks live in `checks/generic/` and `checks/community/` and are compiled directly into the binary. You can add your own read-only YAML checks via `scan.checks_dir`:

```sh
# Validate the built-in checks and the YAML checks in ./custom-checks
./uniblue check validate -dir ./custom-checks

# Test the same checks against one device on your LAN
./uniblue check test -target 192.168.1.42 -dir ./custom-checks
```

The default SSH auth probe sends one credential-free authentication request with the username `uniblue` to learn which login methods a listener offers. Fail2ban's `sshd` invalid-user filter may count that request. To turn off the default query, set `scan.disable_ssh_auth_probe` in your configuration.

```yaml
scan:
  disable_ssh_auth_probe: true
```

`uniblue check test` honors `scan.disable_ssh_auth_probe` and per-listener opt-outs from `overrides.probe_opt_outs` and `<state>.overrides.json`. When a controller URL is set in config or the environment, UniBlue reads active Honeypot IPs and refuses to probe them. If the controller does not supply usable honeypot settings, `check test` returns an error without probing the target. It skips `scan.ssh_key_audit`. During full and targeted rescans, an explicitly configured key audit still runs on its selected targets. Those rescans share answers for one hour. After a failed refresh, they wait five minutes before retrying and omit expired authentication evidence.

### 6. Offline security bug (CVE) & hardware vendor databases

UniBlue matches your UniFi firmware and LAN services offline against the official NVD + CISA KEV vulnerability catalog and IEEE MAC vendor tables (~550 KB).

- **Storage & bandwidth:** The first CVE sync downloads ~250 MB of compressed yearly NVD feeds and builds a vendor-sharded local cache (~400 MB on disk total, including the cached yearly feeds so future syncs only re-download changed years).
- **Automatic background refresh:** In `uniblue serve` mode (including Docker/Unraid), the local CVE cache syncs automatically on first startup and checks hourly in the background (`-cve-refresh 1h`, or `0` to disable) by fetching lightweight `.meta` files plus the CISA KEV catalog. Unchanged years are skipped without re-downloading, and new CVEs are re-correlated in memory without rescanning your LAN.

You can also sync or query the databases manually from the CLI:

```sh
# Sync local NVD + CISA KEV vulnerability cache manually (~17s first run, ~1s updates)
./uniblue cve sync

# Match your UniFi gear & LAN hosts against known vulnerabilities
./uniblue cve explore -config config.yaml

# Search or inspect any CVE offline
./uniblue cve search -vendor ui unifi
./uniblue cve show CVE-2026-9773

# Sync official IEEE hardware vendor tables for accurate device classification
./uniblue oui sync
```

### 7. Optional local feeds (NVRs, smart-home bridges, flows & switch ACLs)

Everything works out of the box with just your UniFi console. For deeper visibility into things UniFi cannot see directly, `config.example.yaml` shows how to attach optional read-only local files:

- **`network.bridge_inventories`:** Attach downstream devices reported by an NVR (private-PoE cameras), Zigbee2MQTT, Z-Wave JS, Matter fabric, BLE proxy, or energy gateway as clickable child devices under their parent.
- **`network.passive_flows_path`:** Ingest Zeek `known_services`, IPFIX summaries, or JSON/YAML flow exports to enrich UDP/TLS service visibility and track outbound internet dependencies separately from local listeners.
- **`network.site_supplement_path`:** Supply controller-omitted telemetry such as switch ACL tables, reverse proxy routes, outbound publishing tunnels (Cloudflare Tunnel / Tailscale Funnel), active dynamic NAT leases, and backup freshness.

## Where to run UniBlue

UniBlue is a single unprivileged Go binary (~30-50 MB steady-state RAM, spiking during periodic NVD CVE index rebuilds; pass `-no-cve` or `-cve-refresh 0` on memory-constrained hosts, no root or `CAP_NET_RAW` required), so you can run it on demand or leave it running 24/7:

- **On your laptop:** Fastest way to try UniBlue or run ad-hoc audits (`./uniblue serve`) with zero extra hardware. Monitoring stops when your laptop sleeps or leaves home, and cross-VLAN probes from a workstation can trigger your own UniFi IPS alerts.
- **In a Docker container:** Easy to run 24/7 on a server or NAS with a small volume for `config.yaml`, `state.json`, and the CVE/OUI cache. Use **`macvlan`** for a dedicated static IP and native mDNS/UPnP; default `bridge` blocks multicast and NATs probes behind the host IP, while `host` mode shares the host's IP in UniFi IPS logs.
- **In a VM or Proxmox LXC (recommended):** Gives UniBlue its own static LAN IP, OS isolation, native mDNS/UPnP (plus optional extra VLAN NICs), and clean per-IP UniFi firewall and IPS rules. LXC gives you VM-like networking with container-level memory overhead.
- **On a dedicated machine (Raspberry Pi or mini PC):** A standalone 24/7 appliance plugged into your switch on a fixed IP. Keeps catching cable swaps, new devices, and firewall drift even while your main server or hypervisor is down, at the cost of one more box to maintain.

## Configuration & environment variables

UniBlue can run with a `config.yaml` or purely from environment variables. In Docker/Unraid, mount `/data` so `uniblue-state.json`, its `<state>.overrides.json` sidecar, pending webhooks, and the auto-synced CVE cache (`/data/.cache/uniblue/cve`) persist across container restarts.

| Variable | Requirement | Purpose |
| --- | --- | --- |
| `UNIBLUE_UNIFI_URL` | Required | HTTPS URL of the UniFi controller (e.g., `https://192.168.1.1`) |
| `UNIBLUE_UNIFI_API_KEY` | Required (or login) | UniFi local Integration API key (recommended with 2FA) |
| `UNIBLUE_UNIFI_USERNAME` | Fallback | Local view-only UniFi username (when not using an API key) |
| `UNIBLUE_UNIFI_PASSWORD` | Fallback | Local view-only UniFi password (when not using an API key) |
| `UNIBLUE_UNIFI_SITE` | Optional | UniFi site name or ID (default: `default`) |
| `UNIBLUE_UNIFI_REQUEST_DELAY` | Optional | Delay between UniFi API requests (e.g., `750ms` for Site Manager rate limits; default: `0`) |
| `UNIBLUE_UNIFI_INSECURE_SKIP_VERIFY` | Optional | Set `true` to disable TLS verification (`false` by default). UniBlue verifies the controller certificate. A local console can instead use a first-use public key pin in `<state>.tls-pin`; see `config.example.yaml` |
| `UNIBLUE_API_TOKEN` | Optional | Sets the dashboard token. If unset, UniBlue generates one in `<state>.api-token` for non-loopback listeners or when allowed hosts or trusted proxies are configured |
| `UNIBLUE_ALLOWED_HOSTS` | Optional | Comma-separated reverse-proxy hostnames allowed past DNS-rebinding checks |
| `UNIBLUE_TRUSTED_PROXIES` | Optional | Comma-separated proxy IP addresses or CIDR ranges trusted for `X-Forwarded-For`. Each trusted proxy must overwrite this header with the client address |
| `UNIBLUE_WEBHOOK_URL` | Optional | Outbound alert webhook URL (Hermes, ntfy, Discord, Slack, or custom) |
| `UNIBLUE_WEBHOOK_SECRET` | Optional | Standard Webhooks signing secret (raw secret or padded `whsec_<base64>`) |
| `UNIBLUE_WEBHOOK_FORMAT` | Optional | Payload format: `json` (default), `ntfy`, `discord`, or `slack` |
| `UNIBLUE_WEBHOOK_MIN_SEVERITY` | Optional | Minimum severity to push: `info`, `low`, `medium` (default), `high`, or `critical` |

> On non-loopback listeners (such as `-listen 0.0.0.0:8080`), literal IPs, `localhost`, single-label hostnames, and local suffixes (`.local`, `.lan`, `.home`, `.internal`, `.home.arpa`) are accepted automatically without setting `UNIBLUE_ALLOWED_HOSTS`. On the default loopback listener (`-listen 127.0.0.1:8080`), only loopback `Host` headers are accepted automatically, so set `UNIBLUE_ALLOWED_HOSTS` when proxying a custom hostname from Caddy or nginx on the same host. A listener without a token refuses requests with `Forwarded`, `X-Forwarded-*` or `X-Real-IP` headers. Configure a token for any reverse proxy, even if it sends no forwarding headers. Set `UNIBLUE_API_TOKEN` to a strong random token or use the generated token in the file named in the startup log. With the scratch Docker image, copy that file out with `docker cp CONTAINER:/path/from/startup/log ./dashboard.api-token` and read the local copy privately. Keep the state directory somewhere other users cannot replace or remove its files. Failed token logins are rate-limited per client address (5 failed attempts within 15 minutes triggers a 15-minute lockout, doubling up to 1 hour), while valid browser sessions remain usable and persist alongside `state.json`.

Common `uniblue serve` flags:

```sh
./uniblue serve \
  -config /data/config.yaml \
  -listen 0.0.0.0:8080 \
  -reconcile 30m \
  -cve-refresh 1h   # set 0 to disable auto-sync; pass -no-cve to skip CVE matching
```

An explicit `-config` path must exist, so omit the flag when using only environment variables.

### Overrides

In Checkup, mark an individual action `accept` or `false-positive` to remove it from Top Priorities and silence its webhook alerts. Blast Radius draws accepted paths as dashed lines and keeps them reachable. A false positive requires a reason. Blast Radius excludes those edges from traversal and counts them in the review banner.

`scan`, `ports`, and the HTTP API keep findings and CVEs that active decisions cover out of their open lists. Each covered finding or CVE rollup moves to the matching `suppressed_*` list instead. It names its decisions under `overrides`, each with an `id`, `disposition`, `source`, and `reason`. WAN and switch port inventories keep every observed row and list the decisions covering it under `overrides`. Text output counts the suppressed items and labels covered inventory rows. A product decision covers the host's server advisories and their patch verification, but not advisories for SSH client tools.

UniBlue reopens dashboard and YAML decisions when severity or priority rises, exposure widens to Guest or WAN, a service drops mTLS, a new CVE appears, a patch target's version changes, or a published target changes or expands.

Use device drawers to mark a switch, AP, or jack `indoor` or `outdoor`, set a host's asset value tier, or limit probes on a single listener. Each probe opt-out selects a host, transport, and port. Use `skip-ssh-auth` to skip SSH authentication queries, or `skip-active-probe` to skip application-layer probes on that listener (TCP connect still checks whether the port is open).

The dashboard saves edits atomically to `<state>.overrides.json` with mode `0o600` and leaves `config.yaml` untouched. Config rules take precedence and appear read-only. To manage the rules in Git, use **Export YAML** on the Overrides tab and paste the effective rules into `config.yaml`.

## Integrating with AI agents

Running UniBlue 24/7 pairs naturally with an AI agent (such as Hermes) so you get notified of changes in real time, discuss findings in chat (Telegram, Slack, Discord), and verify fixes automatically:

- **Signed push alerts:** Set `UNIBLUE_WEBHOOK_URL` (`format: "json"`) and `UNIBLUE_WEBHOOK_SECRET`. Each POST uses Standard Webhooks v1 headers (`webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64 HMAC-SHA256>`), with durable retries keeping the same `webhook-id` and fresh timestamps. Agents do not need to poll `/api/v1/state`.
- **On-demand inspection & verification:** Give your agent `UNIBLUE_API_TOKEN` (`Authorization: Bearer <token>`) to check `GET /api/v1/health`, query focused endpoints (`findings`, `cves`, `hosts`, `isolation`, `blast`, `events`), stream `GET /api/v1/events/stream`, and trigger rescans via `POST /api/v1/hosts/{id}/scan` after you approve a fix. The same token can edit local overrides, including false positives and probe opt-outs. It does not grant write access to the UniFi controller.

### HTTP API (`/api/v1`)

All `/api/v1/*` endpoints return JSON (except the SSE stream) and share one error envelope (`{"error": "<code>", "message": "<detail>"}`). When a token is configured or generated, every route except `/api/v1/session` requires `Authorization: Bearer <token>` or a session cookie.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/v1/health` | Lightweight liveness and scan watchdog (`status`, `updated_at`, `last_scan_error`, `scanning`). `finding_count` counts open findings. |
| `GET /api/v1/findings` | Open `findings` and covered `suppressed_findings`. Filters apply to both (`?severity=high&host=<ip\|mac>&category=...`). |
| `GET /api/v1/cves` | Open `exact` and `potential` CVE rollups, plus covered `suppressed_exact` and `suppressed_potential` rollups. A partly covered product appears on both sides. Filters apply to all four (`?host=<ip\|mac>&kev=true&severity=...`). |
| `GET /api/v1/hosts` | Host inventory (`?vlan=<name>&state=exposed\|review\|ok\|unknown&role=...`) |
| `GET /api/v1/hosts/{id}` | Single host or UniFi device detail by entity ID (`host:<mac>` / `dev:<mac>`), MAC, or IPv4/IPv6 (including primary gateway WAN IP) |
| `GET /api/v1/hosts/{id}/blast` | Per-host blast simulation (`?mode=realistic\|proven\|worst`, repeatable `&fix=<action-id>`) with reached paths, L2 exposure, open What-If actions in `relevant_actions`, and matching override decisions in `suppressed_actions` when present |
| `GET /api/v1/devices` | UniFi infrastructure device inventory (gateways, switches, APs, controllers, NVRs), filterable by `?state=&role=` |
| `GET /api/v1/devices/{id}` | Single UniFi device detail by entity ID (`dev:<mac>`), MAC, or LAN or primary WAN IP |
| `GET /api/v1/isolation` | Effective VLAN/zone isolation matrix (`?verdict=violation&source=...&dest=...`) |
| `GET /api/v1/blast` | Prioritized and suppressed actions, exposures, cloud egress, and UniFi gear scopes (`?lane=fix-now\|reduce-exposure\|verify&priority=P1..P5&host=<id\|mac\|ip>&include_simulation=true&include_infra_legs=false`). Set `include_infra_legs=false` to return `omitted_legs` counts instead of individual transport legs. |
| `GET /api/v1/overrides` | Effective overrides, ownership, drift status, and YAML export |
| `PUT /api/v1/overrides/{risks\|physical_locations\|probe_opt_outs\|asset_tiers}` | Create or update one dashboard override. Send the rule as a JSON object in the request body. |
| `DELETE /api/v1/overrides/risks?id=` | Remove the disposition for an action ID |
| `DELETE /api/v1/overrides/physical_locations?device=&port=` | Remove a jack assignment. Omit the port or use zero for a whole device. |
| `DELETE /api/v1/overrides/probe_opt_outs?host=&transport=&port=` | Remove the opt-out for a host listener |
| `DELETE /api/v1/overrides/asset_tiers?host=` | Remove a host's tier assignment |
| `GET /api/v1/events` | Recent live events as JSON (`?since_id=42&type=...&severity=...&limit=50`) |
| `GET /api/v1/events/stream` | Live Server-Sent Events stream. Resume after an event with the `Last-Event-ID` header or `?last_event_id=`. |
| `GET /api/v1/state` | Full atomic snapshot powering the built-in web dashboard. Covered findings and CVEs appear under `report.suppressed_findings`, `suppressed_exact_cves`, and `suppressed_potential_cves`. |
| `POST /api/v1/scans` | Queue a full rescan (or single-host scan with `{"host": "<id\|mac\|ip>"}`) |
| `POST /api/v1/hosts/{id}/scan` | Queue a targeted single-host scan by entity ID, MAC, or IP |
| `GET` / `POST` / `DELETE /api/v1/session` | Check, create (`HttpOnly` cookie), or revoke a browser dashboard session |

### Webhook events

In `json` format, each POST sends `{"version": 1, "id", "timestamp", "site", "summary", "diff"}` filtered by `min_severity` (default `medium`), with `resolved_keys` omitted. Rapid live-event bursts coalesce over 15 seconds into one delivery; new actions, findings, CVEs, trusted devices, and port forwards dispatch immediately and merge any buffered live events.

| Event / Field | Trigger |
| --- | --- |
| `diff.new_actions` | New prioritized remediation in the action queue at or above `min_severity` |
| `diff.escalated_actions` | Existing remediation whose urgency tier increased |
| `diff.new_findings` | New security or posture finding at or above `min_severity` |
| `diff.escalated_findings` | Existing finding whose effective severity increased |
| `diff.new_cves` | Newly matched High/Critical exact CVE or CISA KEV promotion (includes `min_fixed_version`) |
| `diff.new_trusted_clients` | Previously unseen device joining a trusted VLAN |
| `diff.new_port_forwards` | Newly enabled WAN port-forwarding or custom DNAT/1:1 NAT rule |
| `admin_activity` | UniFi console admin logins, account edits, and settings changes |
| `policy_changed` | Firewall policy, zone, switch ACL, or WAN port-forward/DNAT rule set changed |
| `config_drift` | Controller security controls (SSH, SNMP, UPnP, IDS/IPS, Honeypot, DoH, Teleport, Guest Access, global switch/multicast settings) or Wi-Fi security changed |
| `honeypot_hit` | Internal LAN host probed UniFi's internal Honeypot |
| `port_link_up`<br>`port_link_down`<br>`port_config_changed` | Link or port-config changes on ports zoned `external`, `external_uplink`, or `unused` (`port_link_down` on unused ports is `info`, so it only pushes if `min_severity` is `info`) |
| `port_poe_tamper` | PoE device replaced by a non-PoE host on an `external` or `unused` port |
| `port_mac_surge` | Single-MAC access port jumped to 2+ MACs (possible inline hub or tap) |
| `wifi_evil_twin` | Unknown AP broadcasting one of your site's Wi-Fi SSIDs |
| `client_medium_swap` | Trusted-VLAN device switched between wired and Wi-Fi with the same MAC |

> **Kept on the dashboard only (not pushed to webhooks):** WAN IPS/IDS blocked scanner traffic (`ids_threat`), WAN IP/status changes, internal port link/PoE/config flaps, STP blocks, dormant device wakeups, untrusted-VLAN joins or medium swaps, low/info findings, and resolved items.

### Why not run UniBlue inside your agent?

Keeping UniBlue separate from your AI agent container or process is strongly recommended:

- **Blast-radius and credential isolation:** UniBlue needs a UniFi API key and L3 reachability across your VLANs (IoT, servers, cameras, BMCs). An LLM agent has shell, web, and chat access and a much larger prompt-injection surface; co-locating them exposes your UniFi credentials and internal VLANs to the agent.
- **Independent 24/7 uptime:** When you restart your agent, break a skill, or hit an LLM outage, a separate UniBlue container, VM, or appliance keeps monitoring your network and sending fallback alerts uninterrupted.
- **Narrow controller boundary:** Keep UniBlue read-only toward UniFi on its own IP and keep controller changes human-approved on the agent side. Note that `UNIBLUE_API_TOKEN` also authorizes local override edits in UniBlue.

## Controller compatibility

UniBlue automatically detects how to talk to your UniFi console:

- **UniFi Network Integration API v1** (`X-API-Key`, recommended with 2FA): `/proxy/network/integration/v1/...` (with Integration Wi-Fi broadcast and device-detail fallbacks when the API key cannot read the legacy endpoints)
- **UniFi OS** (UDM, UDR, UDW, UCG, UX/UX7, EFG, modern Cloud Keys): `/api/auth/login` + `/proxy/network/...`
- **Classic Network Controller** (older Cloud Key / standalone Network App): `/api/login` + `/api/s/<site>/...`
- **UniFi Site Manager API** (cloud bridge for consoles without local API keys, such as UDR7): set `unifi.url` to `https://api.ui.com/v1/connector/consoles/<console-id>` (find `<console-id>` via `GET https://api.ui.com/v1/hosts` with header `X-API-Key: <cloud-key>`, created at `https://unifi.ui.com/settings/api-keys`) and pass that key via `UNIBLUE_UNIFI_API_KEY`. By default, public hosts require CA and hostname verification against system roots (or `unifi.ca_file`) without key pinning. Set `unifi.request_delay` (e.g., `750ms`) and a slower `-poll` interval (e.g., `-poll 60s`) to stay within Site Manager rate limits.

Standalone UXG and USG gateways are supported through the console or Network App that manages them. Wired and wirelessly meshed UniFi APs (including UX/UX7 adopted as APs), UNVR/ENVR appliances, and third-party gateway deployments (switches and APs without a UniFi gateway) are supported. Ubiquiti's separate **AmpliFi** consumer line (HD, Instant, Alien) is not supported, as it does not run the UniFi Network API.

## Contributing

Pull requests are disabled on this repository. Whether you are a human or an AI agent, please open an issue for everything:

- **Features & bug fixes:** Describe the problem or feature clearly in an issue. UniBlue is built primarily with agents, so implementing changes directly from a well-scoped issue is simpler and faster than reviewing PRs.
- **New checks, device fingerprints & filters:** Open an issue with the relevant context or snippets (for example, the device model, open port/protocol, sample banner or HTTP response, or a draft YAML check snippet) and we will add it to the scanner.

## License

UniBlue is licensed under the [BSD 3-Clause License](LICENSE).
