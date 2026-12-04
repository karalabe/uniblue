# Community Checks

This directory holds declarative, read-only checks for informal LAN and IoT
vulnerabilities: bugs in ventilation units, inverters, IP cameras, printers,
smart relays, and other local appliances that often never receive a formal CVE.

## Safety Rules

Every check submitted here must satisfy the engine's guardrails (verified via
`uniblue check validate`):

1. **Read-only only (`safety: read-only`)**: HTTP checks may only use `GET`,
   `HEAD`, or `OPTIONS`. Never send state-changing or reboot payloads.
2. **Preconditions required**: Include cheap matching rules (`ports_any`,
   `oui_contains`, `http_title_regex`, etc.) so the probe only runs against
   devices that actually look like the target hardware.
3. **Target-IP only**: Paths must be relative (e.g., `/api/status`). External
   URLs and callbacks are rejected by the runner.
4. **Keep evidence free of secrets**: HTTP evidence includes the method, status,
   and optional `evidence_summary`. It never includes the request path or
   response body. Keep credentials out of the summary.

## Testing a New Check Locally

Put your custom YAML checks in a separate directory, such as `./custom-checks`. The binary already includes the checks in `checks/community`.

```sh
uniblue check validate -dir ./custom-checks
uniblue check test -target 192.168.1.42 -dir ./custom-checks
```
