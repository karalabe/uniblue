# UniBlue Agent Guidelines

Always follow these repository rules when working in `uniblue`.

## Commits, Attribution, and Repo Etiquette

- **Subject line:** Use Go-style package prefixes separated by `, ` with a lowercase imperative summary and no trailing period:
  - Example: `risk, unifi: resolve Traffic Matching Lists and partition source subnets`
  - Example: `server: deflake webhook coalescing test window under race detector`
  - Check existing area names with `git log --format=%s`.
- **Commit body:** UniBlue pushes directly to `main`, so commits explain *why* in concise plain prose paragraphs rather than bold-lead release-note bullets. Never include `Generated with` lines, session identifiers, private review numbers (`#86`, `N44`), local review/scratch filenames, batch/round labels, or internal model codenames in commits, code, comments, or tests.
- **Co-author trailers:** Include a `Co-authored-by:` trailer at the bottom of the commit message for every agent that collaborated substantially on the change (and only those that took part), spelled consistently with the repository history:
  - `Co-authored-by: Gemini <gemini@google.com>`
  - `Co-authored-by: Claude <claude@anthropic.com>`
  - `Co-authored-by: Codex <codex@openai.com>`
  - `Co-authored-by: Amp <amp@ampcode.com>`
  - Add any other collaborating agent in the same `Name <email>` format.
- **Explicit permission:** Commit, push, and file or comment on issues in public repositories only when explicitly asked.

## Writing and Typography

- **Present tense everywhere:** Docs, README sections, and comments describe the system as it is now. Never recount past bugs, fixes, dropped drafts, or review iterations; version control keeps history. When behavior changes, rewrite the affected section rather than appending to it.
- **Direct voice:** Use short, clear sentences (around 25 words max), American spelling (`color`, `behavior`, `license`), and precise technical verbs (`reject`, `omit`, `declare`, `verify`, `distinguish`). Avoid filler, emphatic tails (`"and nothing else"`, `"and no other"`, `"at all"`), colon elaboration (`claim: explanation`; use `"so"`, `"since"`, or a second sentence, reserving colons for literals, paths, and lists), `"byte for byte"`, and `"tell"` (`"tells the caller"` -> `"reports"`, `"notifies"`, or `"distinguishes"`).
- **Units on numbers:** Attach duration units (`15s`, `250ms`, `10m`) and percents (`57%`), and separate size units (`4 KiB`, `250 MB`).
- **Strictly plain ASCII hyphens:** Never use en-dashes (`U+2013`) or em-dashes (`U+2014`) in code, comments, UI copy, docs, or commit messages. Use plain ASCII hyphens (`-`) for compounds and ranges, and commas, parentheses, or separate sentences elsewhere.

## Code Comments and Headers

- Every Go source file begins with the standard header (never in YAML, config, or workflow files):
  ```go
  // uniblue: blue-team security engine for UniFi networks
  // Copyright 2026 Péter Szilágyi. All rights reserved.
  //
  // Use of this source code is governed by a BSD-style
  // license that can be found in the LICENSE file.
  ```
- **Three comment shapes:**
  - **Doc comments** on every exported and non-trivial internal type, field, constant, function, and test: placed *above* the item (never trailing end-of-line on struct fields), written in full sentences starting with the Go symbol name, claiming only what the code enforces (name best-effort steps and exceptions explicitly).
  - **Body step notes** separating logical blocks inside longer functions: one sentence without a period (use periods only on multi-sentence notes). No decorative divider banners and no commented-out code.
  - **End-of-line comments:** Short lowercase phrase with no trailing period.
- Wrap comments cleanly around 80-100 columns without 1-2 word orphan last lines. Review and rewrite modified comments before committing so they read naturally in the repository's voice.

## Design, Security, and UniBlue Invariants

- **One way to do a thing:** Avoid redundant aliases and convenience wrappers. Keep single-caller helpers beside their caller, and prefer explicit, readable code over abstraction in security-sensitive logic.
- **Limits before correctness:** Bound untrusted or wire inputs (body sizes, page counts, timeouts, concurrency) before parsing or costly work. Read controller and device values from the API rather than baking assumptions into code.
- **API stability:** Treat removing or renaming JSON/HTTP API fields or changing error codes and semantics as breaking changes. Consumers must tolerate unknown fields and enum values.
- **Secret hygiene:** Never store, serialize, log, or include in errors any controller secrets (PPSK passphrases, SNMP community strings, SSH passwords, API keys). Retain only non-secret booleans or assignments.
- **Outage and drift hygiene:**
  - Gate legacy-to-Integration API fallbacks strictly on permanent unsupported or permission-denied responses (never transient 5xx, 429, or timeouts).
  - Never extend outage grace timestamps (`last*OK`) on failed polls, and keep watch-mode grace windows cadence-aware (`max(interval, 0) + 15m`; `15m` in `serve`).
  - Never hash cross-feed-synthesized rows (`global-switch:*`, guest-narrowed rules, synthetic forwards) into `policy_changed` signatures, and never freeze rolling counters (`TxBytes`/`RxBytes`) across station outages.
- **Honest verdicts:** Never assume `blocked-ok` when switch ACLs, gateway policies, third-party gateway (`vlan-only`) routing, or allow-capable Traffic Rules/Object-Oriented Network policies prevent verification; report `unknown`. Skip pending or unadopted gateways for active gateway posture and site anchoring.
- **Active probe safety:** Preserve raw-print zero-byte guards (`9100`, `515`, `_pdl-datastream`) and automatic exclusion of active UniFi Honeypot IPs across every active probe path.
- **Edit cleanly:** Move code by hand rather than scripting bulk transforms across files, and format only the files your change touched (`gofmt`).

## UI and Demo Assets

- Keep frontend UI work (`internal/server/index.html`, `docs/demo/`) owned by the UI/lead agent rather than backend-only coding passes.
- Whenever `internal/server/index.html`, `internal/server/demo.go`, or any visible Checkup, House & Cables, Blast Radius, Devices & Wi-Fi, Activity, or Overrides UI changes:
  1. Keep `internal/server/demo.go` realistic and aligned with current features.
  2. Regenerate the light and dark retina screenshots in `docs/demo/*.png` (`checkup`, `drawer-fix-steps`, `house-cables`, `blast`, `activity`, `overrides`) via `uniblue demo` so `README.md` and `docs/demo/` never drift out of date.
  3. Visually inspect the regenerated screenshots before committing.

## Testing

- Keep code and tests lean; test behavior where it acts rather than trivial one-line wrappers or constructors.
- Add new tests to existing `*_test.go` files matching the source file rather than creating scattered one-off test files; keep single-test helper types inside the test function.
- Derive expectations from outside the code under test rather than asserting copies of implementation constants or recomputing values through the same helper.
- Base test fixtures on real controller and protocol wire shapes, mutating only what a test case requires.
- Negative tests must assert the specific error, rejection reason, or verdict intended, never a bare `err != nil`.

## Verification Before Committing

- Run `go vet ./...`, `go test -race -count=1 ./...`, and `git diff --check`.
- Confirm zero en-dashes or em-dashes (`U+2013` / `U+2014`) in modified files.
- For changes affecting UniFi API parsing, firewall/isolation evaluation, or dashboard viewmodels, verify end-to-end against valid local live controller configs when present (for example `uniblue topology -config config.yaml -no-probe -out /dev/null`), and rely on mock-controller parity tests for auth modes without live local credentials.

## Repo Hygiene

- Never commit personal LAN IPs, MACs, API keys, `config.yaml`, `config.*.yaml`, `uniblue-state*.json`, `REVIEW*.md`, or local scratch files.
- Keep `.gitignore` and `.dockerignore` aligned so local credentials and runtime state never leak into commits or Docker build contexts.
