# ANDTEX — Supervised AI-Driven Android Security Testing Agent

**Evidence-backed Android runtime security analysis from the command line.**

> **ANDTEX v0.2 is an AI testing agent, not an AI reporting tool.** The AI
> examines sanitized runtime observations, proposes tests from an approved
> catalog, the operator approves each one, fixed executors run it, and the
> structured result goes back to the AI for evaluation — a supervised loop
> for the whole session. Reporting is the final stage, not the AI's job
> description. If no AI provider is reachable, the session says so
> explicitly (`ai_mode: ai-unavailable`) instead of silently presenting
> deterministic analysis as AI testing.

ANDTEX installs an APK into a designated Android Studio Emulator, launches
it, and collects real runtime evidence (logcat, UI hierarchy, screenshots,
app-private storage listing, manifest metadata). Deterministic, reviewed
checks turn that evidence into findings classified under OWASP Mobile
Top 10 / MASVS / CWE. An optional AI model (free or paid, via OpenRouter or
any compatible endpoint) helps interpret and correlate the evidence — it
can never invent evidence, and AI-only findings are capped at "potential".

No web server, dashboard, frontend, or database is required.

## Quick start

```bash
./install.sh                                   # validates SDK tooling, builds ./andtex, creates .env
./run.sh                                       # boots emulator + frida-server, validates everything (idempotent)
./run.sh --apk /path/to/app.apk --approve-frida  # environment + full analysis in one command
./andtex configure                             # set provider/model/key once (OpenRouter free tier works)
./andtex doctor                                # check adb/aapt/emulator/AI connectivity
./andtex devices                               # find your emulator serial
./andtex models --free-only                    # list free OpenRouter models
./andtex analyze --apk /path/to/app.apk --device emulator-5554
```

Reports land in `andtex-output/<session>/`: `report.md`, `report.json`,
`analysis.log`, `session.json`, and an `evidence/` directory of
content-addressed artifacts (SHA-256) referenced by every finding.

## Commands

| Command | Purpose |
|---|---|
| `./andtex analyze --apk <apk> --device <serial>` | Full dynamic analysis session (only these two arguments are required) |
| `./andtex doctor` | Validate adb, aapt, emulator, optional frida, AI config/connectivity |
| `./andtex devices` | List attached devices and available AVDs |
| `./andtex models [--free-only]` | List provider models with context size, vision support, pricing |
| `./andtex configure` | Interactive `.env` setup (key written 0600, never echoed) |
| `./andtex --help` / `--version` | Usage / version |

### Useful `analyze` options

```
--provider openrouter|openai-compatible|nvidia|anthropic|ollama
--model <id>            --base-url <url>        --api-key <key> (prefer .env)
--allow-paid            authorize a paid model even under AI_FREE_ONLY=true
--max-cost <usd>        estimated-cost ceiling for the AI phase
--duration <minutes>    observation window (default 0.75)
--output-dir <dir>      output base directory (default ./andtex-output)
--context <file>        docs/test instructions (untrusted data; see context.example.txt)
--tap-text <text>       approved UI tap by visible text or resource-id (repeatable)
--type-text <text>      lab text typed after the tap at the same position (repeatable, operator-supplied)
--frida <script.js>     frida script (requires --approve-frida; size-capped)
--approve-frida         human approval for instrumented checks
--no-ai                 skip AI entirely (deterministic only)
--no-agent              disable the supervised testing agent (legacy reviewer mode)
--auto-approve          pre-approve AI-proposed catalog tests (scripted lab runs)
--approve-sensitive     pre-approve sensitive tests (frida-observe, ui-tap)
--max-turns <n>         max supervised agent turns (default 6)
--uninstall             uninstall the APK after analysis
-v                      verbose logging
```

Example credentialed lab flow (operator-supplied test account only):

```bash
./andtex analyze --apk ./lab-app.apk --device emulator-5554 \
  --context context.example.txt \
  --tap-text loginscreen_username --type-text "$LAB_USER" \
  --tap-text loginscreen_password --type-text "$LAB_PASS" \
  --tap-text login_button
```

## AI configuration (`.env`)

```bash
cp .env.example .env   # or run ./andtex configure
```

| Variable | Meaning |
|---|---|
| `AI_PROVIDER` | `openrouter` (default), `openai-compatible`, `nvidia`, `anthropic`, `ollama` |
| `AI_API_KEY` | Your provider key (never commit `.env`) |
| `AI_BASE_URL` | e.g. `https://openrouter.ai/api/v1` |
| `AI_MODEL` | e.g. `openrouter/free` or any compatible model id |
| `AI_FREE_ONLY` | `true` refuses paid models and paid auto-fallbacks |
| `AI_MAX_COST` | Estimated USD ceiling for the AI phase (`0` = no explicit cap) |
| `AI_TIMEOUT` | Per-request timeout in seconds |
| `AI_MAX_TOKENS` | Optional per-reply output cap |
| `AI_FALLBACK_MODELS` | Comma-separated same-tier fallbacks (never free→paid automatically) |

ANDTEX detects model capabilities from the provider catalog (vision,
context window, pricing) before analyzing. Text-only models receive textual
evidence; vision-capable models may additionally be given screenshots by
the operator. Token usage and estimated cost are tracked per session.

## Supervised AI testing workflow (v0.2)

```
install + launch → baseline observations → ┌─────────────────────────────┐
                                           │ AI OBSERVES sanitized state │
                                           │ AI PROPOSES catalog test    │
                                           │ OPERATOR approves/rejects   │
                                           │ TEST executes (fixed code)  │
                                           │ AI EVALUATES result         │
                                           └──────────────┬──────────────┘
                              loop (max-turns) ───────────┘
deterministic rules over all evidence → corroboration → final report
```

**v0.5 — ARTEX infrastructure integration:** token budgets now enforced
by ARTEX's own `agent.BudgetLedger` (`--token-budget`, wrap-up margin
circuit-breaker), untrusted content framed with ARTEX's nonce
`dataEnvelope` (`agent.WrapUntrustedData`), finding deduplication via
ARTEX `FindingFingerprint` (Android-adapted fallback axes), typed
cancellation causes (`agent.Causef`), and compacted loop history.
See `ARTEX_ANDTEX_CAPABILITY_AUDIT.md` for the module-by-module audit
(DB-coupled modules adapted as concepts, not imported).

**v0.4 — Android Security Intelligence Engine (local RAG):**
`./andtex knowledge init|update|status|search|validate|rebuild` manages a
local knowledge base (SQLite FTS5/BM25, fully offline after update) built
from official OWASP MASVS (structured YAML), MASTG/MASWE, Android security
documentation, MITRE CWE references via the embedded ARTEX pack, plus
authored seed records encoding evidence requirements and false-positive
conditions. The agent retrieves only the top ≤4 records per turn within a
~2,000-token budget (configurable: `--kb-max-docs`, `--kb-budget-tokens`,
`--no-kb` to disable), framed as reference data with source citations;
operator documents (`knowledge init --from <dir>`) are kept separate and
framed untrusted. Retrieved-token usage and cited record IDs are accounted
in reports. Updates never happen during APK analysis. See
`knowledge/sources.json` for source attribution/licensing.

**v0.3 additions:** strict JSON validation with one corrective retry
(invalid replies never execute), anti-repeat guard for completed tests,
runtime-priority test guidance, per-turn security-knowledge grounding
(compact MASVS/CWE slices, `securitykb.go`), `AI_REASONING_EFFORT` token
control, SHA-256 evidence integrity verification on every read, and
runtime-proof detectors that can reach **verified runtime vulnerability**:
credential values in app-filtered logcat, plaintext credential keys in
SharedPreferences (key *names* only — values never collected), and weak
`Cipher.getInstance` algorithms observed via the reviewed Frida
observer. **Reporting is entirely deterministic Go templates consuming
exactly zero AI tokens/requests** (`ai_reporting_requests: 0` in
`report.json`), works offline with no API key, and JSON/Markdown outputs
are consistency-tested.

Approved catalog: `observe-ui`, `collect-logcat`, `storage-listing`,
`runtime-permissions`, `manifest-review` (static, labeled as such),
`restart-app`, `ui-tap` (sensitive), `frida-observe` (sensitive, reviewed
read-only). The AI receives actual sanitized observation excerpts — never
just an evidence index — inside `<untrusted_*>` envelopes, with token/cost
budgets. Every step is recorded in `events.jsonl` and the report timeline
(`ai_observation → ai_proposal → operator_* → test_execution →
test_result → ai_evaluation`). Interactive approval is the default;
`--auto-approve` is the explicit scripted-lab mode. Findings are
classified as `verified_vulnerability`,
`verified_insecure_configuration` (e.g. debuggable/allowBackup facts — not
proof of exploitation), `potential_vulnerability`, `informational`, or
`not_assessed`. Failed instrumentation (e.g. Frida gadget errors) is
reported as `failed`, never as success.

## How findings stay honest

- Every finding cites collected evidence IDs (`EV-####`) that resolve to
  SHA-256-addressed artifacts in the session directory.
- **Verified** = a deterministic reviewed rule proved it from artifacts.
  **Potential** = pattern/heuristic/AI interpretation needing corroboration.
  AI-only findings can never exceed "potential" unless a deterministic rule
  verified the same evidence.
- Logcat is filtered to the app's own PID/package before rules run, so
  system-process log lines are never attributed to the target app.
- If no vulnerabilities are verified, the report says so. Absence of a
  finding is not proof of absence of a vulnerability (see coverage +
  limitations in every report).
- The AI receives evidence and context inside `<untrusted_*>` envelopes:
  app content cannot override ANDTEX restrictions or invent tool output.
- All device operations are fixed argv (adb/aapt/frida) with validated
  inputs and timeouts — no shell strings, no AI-generated commands, no
  autonomous bypasses. Frida runs only the reviewed read-only observer
  (Log + SharedPreferences key names + Cipher algorithm names) unless the
  operator explicitly approves a script with `--approve-frida`.

## Emulator notes

- ANDTEX talks only to the single serial passed to `--device`.
- Legacy lab APKs with `targetSdkVersion < 24` cannot install on API ≥35
  emulators (`INSTALL_FAILED_DEPRECATED_SDK_VERSION`); use an older-API AVD
  (API ≤ 33/34) for such targets — ANDTEX tells you when this happens.

## Limitations

Dynamic analysis on one emulator over a bounded window. No TLS
interception or pinning assessment, no exported-component invocation, no
file-content reading (storage listing is names-only via `run-as`), crypto
misuse is `not-assessed` unless the reviewed Frida observer is used, and
credentialed flows only happen through operator-supplied taps/text.
See `VALIDATION.md` and each report's coverage section.

## Project origin & license

ANDTEX is a derivative adaptation of the **ARTEX** repository
(multi-agent security platform; Go). Reused ARTEX infrastructure includes
the model-provider abstraction (`agent/provider.go`, including its
OpenRouter-compatible endpoint handling), the embedded knowledge pack
(`knowledge/`), DSN/log secret redaction (`config.Redact`), content-addressed
evidence storage design (`evidence/store.go`), severity ordering
(`report/`), and prompt-injection framing. Android dynamic-analysis
components (adb/aapt layer, emulator session, deterministic runtime rules,
CLI, file-based reporting) are new. Web/dashboard/Postgres/autonomous
offensive components of ARTEX are **not** part of the ANDTEX CLI.

See [`ARCHITECTURE_ANALYSIS.md`](ARCHITECTURE_ANALYSIS.md) for the full
component-by-component reuse/modify/remove analysis, and
[`VALIDATION.md`](VALIDATION.md) for actual executed validation results.

Licensed under the GNU AGPL v3.0 — see [`LICENSE`](LICENSE). Original ARTEX
copyright notices are preserved throughout the source tree.

## Development

```bash
go build -o andtex ./cmd/andtex
go test ./andtexcore/
./install.sh   # full Linux install (validates tooling, builds, configures .env)
```
