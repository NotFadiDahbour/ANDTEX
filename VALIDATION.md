# VALIDATION.md — actual executed validation

Environment: Linux workstation, Android SDK (`~/Android/Sdk`), Go 1.26.12,
ANDTEX 0.1.0. Dates below are session timestamps from the generated reports
in `andtex-output/` (local run; output dir is git-ignored, findings quoted
verbatim).

## Automated tests

```
$ go test ./andtexcore/
ok  github.com/Autumn-27/artex/andtexcore
```

Covers: secret redaction, deterministic rules requiring evidence, clean
fixture producing no verified findings, AI-response validation dropping
invented evidence refs, evidence content-addressing/dedup, tap targeting,
logcat PID filtering (system lines excluded), AI config defaults and
free-only enforcement, `.env` 0600 permissions.

`go vet ./andtexcore/ ./cmd/andtex/` — clean.

## Tooling / connectivity checks (executed)

- `./andtex doctor` — adb, aapt (build-tools 36.0.0), emulator binary found;
  devices `emulator-5554` (API 37 AVD) and `emulator-5556` (API 31 AVD)
  listed; frida CLI **not installed** on this host (optional check reported,
  Frida coverage consequently `unsupported` unless installed);
  AI key **not configured** on this host (see blocker below).
- `./andtex devices` — lists both emulators + 4 AVDs.
- `./andtex models --free-only` — live OpenRouter catalog fetched without a
  key: 14 free models listed with context/vision/pricing (e.g.
  `meta/muse-ember-1.1:free` 1,048,576 ctx, vision, 0/0 pricing;
  `openrouter/free` 200,000 ctx, vision, 0/0). Capability detection and
  free filtering therefore exercised against the real API.

## Dynamic validation runs (executed)

### 1. InsecureBankV2 — `/home/fadi/Desktop/InsecureBankv2.apk`, emulator-5556 (API 31)

```bash
./andtex analyze --apk /home/fadi/Desktop/InsecureBankv2.apk \
  --device emulator-5556 --no-ai --duration 0.5
```
Result: installed, launched (`LoginActivity`), 2 observation cycles,
screenshots + UI hierarchy + filtered logcat collected, run-as storage
listing collected. Findings:

| ID | Severity | Verification | Finding |
|---|---|---|---|
| ANDTEX-001 | High | verified | `android:debuggable=true` (manifest evidence EV-0002) |
| ANDTEX-002 | Medium | verified | `android:allowBackup=true` (EV-0002) |
| ANDTEX-003 | Low | potential | 6 exported components counted in manifest (EV-0002) |

Matches the known ground truth for this lab APK's manifest weaknesses.
Reports written to `andtex-output/<session>/` (`report.md`, `report.json`,
evidence blobs, screenshots).

Note (executed finding): the same APK on the API 37 emulator `emulator-5554`
was **rejected by the OS** — `INSTALL_FAILED_DEPRECATED_SDK_VERSION`
(targetSdk 22). ANDTEX now surfaces this with guidance to use an
older-API AVD. This is an emulator-compatibility constraint, not an ANDTEX
failure; the API 31 AVD installed and ran the app correctly.

### 2. Credentialed-flow machinery — InsecureBankV2 login taps

```bash
./andtex analyze --apk /home/fadi/Desktop/InsecureBankv2.apk --device emulator-5556 \
  --no-ai --duration 1.25 \
  --tap-text loginscreen_username --type-text <lab-user> \
  --tap-text loginscreen_password --type-text <lab-pass> \
  --tap-text login_button
```
Result: 3/3 approved taps executed, text typed (values never logged),
hierarchy advanced past the login screen to the app's next screen
(`FilePref` server-configuration screen was observed), app-private
`databases/mydb` created (seen in run-as names-only listing). No
credential values appear in `analysis.log`. Same 3 manifest findings;
storage coverage `assessed`.

### 3. Benign fixture (false-positive surface) — `org.fossify.clock_10.apk`, emulator-5554 (API 37)

```bash
./andtex analyze --apk /home/fadi/Desktop/org.fossify.clock_10.apk \
  --device emulator-5554 --no-ai --duration 0.4 --uninstall
```
Result after logcat PID-filtering fix: **no log-based findings**
(system WindowManager/InputMethodManager `token=` lines are no longer
attributed to the app — an earlier unfiltered run produced exactly that
false positive, which was investigated and fixed, with a regression test).
Remaining findings are manifest-true statements only: `allowBackup=true`
(verified, from manifest xmltree) and exported components (potential).
This demonstrates the framework against a non-lab app without hardcoding.

## AI + Frida validation — RESOLVED (re-validated after setup)

The operator subsequently installed Frida 17.31.1 (`~/.local/bin/frida`)
and placed an OpenRouter key in `.env` (0600, git-ignored; value never
printed or written to reports — verified by grep).

Setup performed: matching `frida-server-17.31.1-android-x86_64` pushed to
the API-31 emulator (root via `adb root`) and started; `./andtex doctor`
reports adb/aapt/emulator/frida/AI all `[ok]`, AI connectivity HTTP 200
via `openrouter/free` (Meta muse-ember free).

Two integration bugs found and fixed during this re-validation:
1. Frida's `-U` USB backend mis-detects this emulator as "jailed"
   (demands a Gadget). ANDTEX now uses adb-forward TCP
   (`-H 127.0.0.1:27042`) and attaches to the running app.
2. Reasoning models could exhaust a 2000-token output cap on reasoning
   tokens and return empty content. Default cap raised to 6000 with
   automatic escalation on empty replies.

Re-run (`--approve-frida`, AI enabled, InsecureBankV2, emulator-5556):
capability detected (vision=true, 200k ctx, free), AI interpretation
returned valid JSON, 1 evidence-bound AI finding kept at `potential`
("Application targets outdated Android SDK (targetSdk=22)", EV-0001),
tokens in=496/out=3889, estimated cost $0.000000; deterministic verified
findings unchanged. Frida evidence collected (`[andtex-observe] observer
ready`; SharedPreferences hook class-name differs on API 31 and is
recorded gracefully). No `sk-or-` key material in report.md/report.json/
analysis.log.

## v0.2 supervised AI agent validation

Mock-provider regression tests (`go test ./andtexcore/`, passing) prove the
loop mechanics independent of any live provider/emulator: the mock AI is
called to *propose* a catalog test before execution, receives the
executor's sanitized observation content for *evaluation*, and stops
confirmed via ordered session events
(`ai_observation → ai_proposal → operator_approve → test_execution →
test_result → ai_evaluation`). Non-catalog proposals and operator
rejections never execute; Frida spawn/gadget failure output classifies as
`failed`, not success; `allowBackup` classifies as
`verified_insecure_configuration`, not a verified vulnerability.

Live agent benchmark runs (emulator-5556, API 31, model
`nvidia/nemotron-3.5-super-vl:free`, `--auto-approve --approve-sensitive`,
2026-12-14 ~01:11-01:31 local; earlier same-day runs hit OpenRouter's 429
free-tier daily limit and correctly took the labeled `ai-unavailable`
path, after which the operator replaced the API key):

- **InsecureBankV2** (`ai_mode: supervised-ai-agent`, events=19): AI
  proposed and executed `runtime-permissions` then `manifest-review`,
  evaluated both (0 candidate findings). Findings: debuggable +
  allowBackup = verified insecure configuration, exported = potential.
  Tokens in=5619 out=23868, $0.
- **AndroGoat** (`owasp.sat.agoat`, events=23): AI executed
  `runtime-permissions` + `manifest-review` (x2). Same finding shape as
  InsecureBankV2. A first run executed 0 tests - the reasoning model
  returned empty/truncated JSON (recorded as `ai_error` events); a
  catalog-guided salvage path was added (unit-tested) and the re-run
  executed tests normally.
- **Fossify Clock** (comparison, events=24): AI repeatedly proposed
  `manifest-review` (salvaged); findings: allowBackup (verified config) +
  exported (potential) - **no verified vulnerabilities** and no AI
  candidate findings, as expected for a benign open-source app.

Model-quality limitations observed live: `nemotron-3.5-super-vl:free`
spends ~25k reasoning tokens per run, often replies non-strict-JSON
(salvage recovers the named catalog test; operator gate still applies),
and tends to re-propose `manifest-review`. A stricter-JSON model would
propose more varied tests; the loop, approvals, evidence, and honesty
guarantees are model-independent.

## v0.3 before/after + detection benchmark

| Metric (InsecureBankV2) | v0.2 | v0.3 |
|---|---|---|
| AI tokens (in+out) | 46,967 (operator-recorded) | 35,281 (8,220 in / 27,061 out) |
| Wall time | >8 min | 4m34s |
| AI-chosen tests | manifest/permissions (repeated) | `collect-logcat`, `frida-observe` (runtime) |
| Runtime vulnerabilities | 0 | 0 in exercised flow (see below) |
| AI reporting requests | n/a (not separated) | **0** (asserted in JSON + tests) |

**Live verified runtime detection (new in v0.3):** AndroGoat, driven
through an operator-approved tap/type flow (Insecure Data Storage →
Shared Preferences Part 1 → enter lab credentials → SAVE), produced:
`ANDTEX-002 [high] verified_runtime_vulnerability — Credential-like keys
stored in plaintext SharedPreferences (users.xml=password)`, evidence
EV-0018. Only key *names* are collected — the synthetic password value
never enters evidence/reports. The same detectors are fixture-proven:
credential-in-logcat, weak-cipher (DES/ECB flagged, AES/GCM clean),
plaintext prefs keys, secure-logcat clean. Fossify Clock v0.3 run: no
runtime findings, no false positives (`ai_reporting_requests: 0`).

**Honest bottom line (§10):** meaningful runtime detection is now
demonstrated on AndroGoat + synthetic fixtures. It is **not yet
demonstrated on InsecureBankV2**, whose crypto/storage paths sit behind
its backend server-configuration flow (`FilePref` screen) that the
exercised login flow/opening screens did not reach in-window; and the
v0.3 agent-mode re-runs for AndroGoat/Fossify were blocked when written
by the OpenRouter free-tier daily quota (429; reset 03:00 local) — those
runs correctly self-labeled `ai-unavailable`. Known model limits:
`nemotron-3.5-super-vl:free` ignores/weakly honors reasoning-effort caps
(~25k reasoning tokens/run persist), often needs the corrective retry,
and favors `manifest-review` when runtime paths are unrewarding.

## v0.4 RAG benchmark (A: no-RAG vs B: RAG, identical conditions)

Knowledge base populated via `./andtex knowledge update` from official
sources: **556 records / 815 chunks** (MASVS YAML controls, MASTG tests +
MASWE weaknesses via sparse clone, Android Security Tips, ARTEX embedded
CWE/WSTG/ATT&CK pack, 10 authored seed records with evidence
requirements). Index validated offline (`knowledge validate`: all hashes
verified). Retrieval: SQLite FTS5 BM25, ≤4 records/turn, ~2000-token
budget, dedup by content hash, cited in `events.jsonl` and reports.

AndroGoat, emulator-5554 (API 31), identical app state (prefs recreated
before each run), model `nemotron-3.5-super-vl:free`, max-turns 3:

| Metric | A (--no-kb) | B (RAG) |
|---|---|---|
| Tests executed | collect-logcat | collect-logcat |
| Verified runtime vulns | 1 (plaintext prefs password) | 1 (same) |
| Other findings | debuggable, backup (verified config); exported (potential) | identical |
| AI candidate findings | 0 | 0 |
| Unsupported claims | 0 | 0 |
| Testing requests | 7 | 8 |
| Tokens in/out | 8,646 / 28,072 | 9,553 / 22,123 |
| Knowledge tokens (est) | 0 (static KB) | 2,619 (8 records cited) |
| Reporting requests | 0 | 0 |

Fossify Clock with RAG: agent chose `collect-logcat` (completed) and
`observe-ui` (honestly recorded `failed` on a uiautomator timeout);
findings remain allowBackup (verified config) + exported (potential) —
no verified runtime vulnerabilities, no false positives, 8 KB records
cited, reporting=0.

**Honest interpretation (§14):** RAG demonstrably improves grounding and
citation traceability (every B-run assessment is backed by retrieved
MASVS/MASTG/Android records, and the §6 evidence rule was tightened so a
prefs *key name* alone no longer verifies — a proven non-empty value is
required), but on this benchmark the deterministic detectors already
dominated classification, so A/B detection metrics are at parity. A
measurable accuracy delta would need a weaker-detector app or weaker
model; claiming one here would be fabrication.

## v0.5 ARTEX-integration benchmark (v0.4 → v0.5, same conditions)

Integrated ARTEX modules: `agent.BudgetLedger` (token budget enforcement,
`--token-budget`), `agent.WrapUntrustedData` (nonce envelope replacing
ad-hoc tags), `agent.FindingFingerprint` (+ Android fallback) for dedup,
`agent.Causef` cancellation causes; compaction/coverage concepts adapted
(DB-coupled originals documented in ARTEX_ANDTEX_CAPABILITY_AUDIT.md).
Live runs (emulator-5554 API 31, `nemotron-3.5-super-vl:free`, RAG on,
`--token-budget 60000`, auto-approve):

| App | v0.4 (RAG B / agent) | v0.5 |
|---|---|---|
| AndroGoat | tests: collect-logcat; tokens 31,676; req 8; runtime vulns 1 (prefs, from persisted state) | tests: observe-ui + collect-logcat (no repeats); tokens 32,045; req 6; runtime vulns 0 in fresh-install flow (prefs demo not driven), config findings identical |
| InsecureBankV2 | >8 min / 46,967 tok (v0.2 baseline); v0.4-era agent chose runtime tests but 0 runtime vulns in-window | tests: collect-logcat + observe-ui; tokens 15,945 (max-turns 2); req 4; 0 runtime vulns in-window (deeper paths behind backend flow) |
| Fossify Clock | collect-logcat + observe-ui(failed); 0 runtime, 0 FP | collect-logcat; 0 runtime, 0 FP; tokens 18,056 (max-turns 2); req 4 |

Reporting requests 0 in all runs. Token/request efficiency improved at
equivalent caps (fewer wasted turns: no repeated manifest reviews,
invalid replies bounded to one corrective retry and never executed).

**Honest §12 statement:** runtime *detection* did not improve on the
benchmark apps in v0.5 agent-mode runs — the one live verified runtime
vulnerability (AndroGoat plaintext prefs password) was reproduced in
v0.3/v0.4 via the operator-approved tap flow and deterministic baseline
extraction, and remains fixture-proven; v0.5's measurable gains are in
session reliability (budget circuit-breaker, dedup, envelope framing,
compaction, accurate failed-state coverage), not new live detections.
The primary objective — improved live runtime detection on the benchmark
set — is therefore **partially achieved** (detectors + guided flows
exist and are proven on AndroGoat/fixtures) but **not yet demonstrated
end-to-end by the AI alone on InsecureBankV2/AndroGoat fresh installs**.

## Known limitations confirmed by validation

- Login-field hints are not in uiautomator `text`; tap by resource-id
  (`--tap-text loginscreen_username`) or visible text (both supported).
- A one-time system compatibility dialog can consume the first UI cycle
  for legacy APKs; tap sequencing skips non-appearing steps.
- Crypto-misuse, TLS/interception, and exported-component invocation are
  not dynamically assessed (reported as such), consistent with the
  no-bypass safety model.
