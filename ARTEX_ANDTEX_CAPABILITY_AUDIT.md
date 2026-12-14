# ARTEX ↔ ANDTEX Capability Audit (v0.5)

Verified by inspecting each module's imports/exports. "Integrated" means
ANDTEX calls it at runtime — presence in-tree does not count.

| ARTEX module | Responsibility (verified) | DB-coupled? | ANDTEX status |
|---|---|---|---|
| `agent/provider.go` | Model-provider abstraction, quota transport | No | **Reused since v0.1** (`ConfigFrom`, `NewProvider`, `TestConnection`) |
| `agent/budget.go` | `Budget`/`BudgetLedger` hierarchical token+turn budgets, wrap-up margin, `State()` circuit breaker | No (norma `llm` only) | **Integrated v0.5**: `AIClient.Budget` records every provider call; loop gates on `HardExhausted`/wrap-up margin (`--token-budget`, `AI_TOKEN_BUDGET`) |
| `agent/data_envelope.go` | Code-owned prompt-injection framing with per-message random nonce + marker neutralization | No | **Integrated v0.5**: exported `agent.WrapUntrustedData` added (additive, upstream file); `AIClient.Chat` frames evidence/context through it, replacing ad-hoc tags |
| `agent/cancelcause.go` | Named cancellation causes (`AbortCause`, `Causef`) | No | **Integrated v0.5**: operator interruption recorded as a typed cause event |
| `agent/finding_fingerprint.go` | Deterministic finding fingerprint (class + asset/host + endpoint axes) | Uses `db.RecordFindingInput` type only | **Partially reused v0.5**: called first in `AndroidFingerprint`; falls back to Android-adapted axes (package + class + evidence refs + title) because ARTEX axes are URL-centric |
| `agent/compaction.go` | Cold-graph digest compaction over DB exploration nodes + LLM summaries | **Yes** (`db/digest`, `db.Node`) | Not imported. **Concept adapted** in `agent.go`: compacted prior-result lines + full last result in loop state (history beyond the last turn was previously dropped) |
| `agent/coverage.go`, `agent/coverage_ledger.go` | Asset-coverage flag + ledger writes to Postgres | **Yes** | Not imported. **Concept adapted**: ANDTEX coverage computed from actual catalog test results/evidence kinds, incl. `failed` states |
| `agent/constraints.go` | Renders DB task constraints into planner system prompt | **Yes** | Not imported. Equivalent enforced structurally: fixed catalog + approval gates + tool allowlist |
| `agent/capability.go` | Capability ledger tools (DB-backed) | **Yes** | Not imported. `DetectCapability` (provider catalog) covers model capability |
| `agent/fact_input.go` | `record_fact` tool input schema/repair (pure) | No | Not imported: schema is for ARTEX's fact tool, incompatible shape. ANDTEX strict proposal/evaluation parsing follows the same validate-exact-fields discipline |
| `agent/fact_scope.go` | Fact observation scoping (DB types) | **Yes** | Not imported. Adapted as structured `TestResult` scope (test id, status, evidence refs, observations) |
| `agent/failloop.go` | Repeated-tool-failure detector (engine-internal, unexported detector) | No (but unexported) | Not importable without modifying upstream internals; ANDTEX equivalent: anti-repeat guard + corrective-retry bounds |
| `agent/finding_recorder.go` | DB-bound finding recorder interface | **Yes** | Not imported. ANDTEX evidence store is file-based by design |
| `agent/assembly.go` | Norma tool augmentation/deferred MCP tools | Norma-agent-bound | Not applicable: ANDTEX calls `llm.Provider.Complete` directly, no norma agent runner |
| `knowledge/` (embedded pack) | CWE/WSTG/ATT&CK taxonomy JSON | No | **Reused since v0.1**, now also ingested into the v0.4 RAG index as authoritative records |
| `config.Redact` | DSN/log secret redaction | No | **Reused since v0.1** (per-URL) |
| `llmpolicy/` | Endpoint classification (OpenRouter etc.) | No | Inherited via `agent.Config` provider resolution |

## Decisions

- **Replaced duplicates:** ad-hoc token counters → `agent.BudgetLedger`;
  ad-hoc `<untrusted_*>` tags → ARTEX nonce data envelope; ad-hoc
  duplicate suppression → fingerprint-based dedup (ARTEX primary,
  Android-adapted fallback); ad-hoc cancellation logging → ARTEX
  `AbortCause`.
- **Kept separate (Android-specific):** ADB/aapt allowlisted runner,
  emulator lifecycle, catalog executors, deterministic runtime rules,
  classification taxonomy, SQLite RAG (`andtexcore/kb`), file-based
  evidence/reporting. None of these exist in ARTEX's web/network scope.
- **Explicitly not imported:** anything requiring Postgres, the HTTP
  server, sandbox workers, MITM traffic, or autonomous tool execution.
  ANDTEX security posture (fixed catalog, approval gates, no shell) is
  unchanged and stricter than upstream defaults by design.
