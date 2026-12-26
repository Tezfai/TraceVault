# TraceVault

**Durable Agent Runner & Deterministic Replay System**

> **Core Architectural Principle:**
> **Agents reason and call tools; deterministic capture, durable step checkpoints, and hermetic mock gateways make every run reproducible, diffable, and regression-testable in CI.**

---

## Project Status

**Current Milestone:** **Phase 2 Complete — Hermetic Mock Gateway, RFC 8785 Request Fingerprinting, SSRF Guards & Signed Append-Only Cassette Store Verified.**

- **Completed (Phases 0–2):**
  - Public architecture ([`ARCHITECTURE.md`](ARCHITECTURE.md)), evaluation methodology ([`BENCHMARK.md`](BENCHMARK.md)), zero-secret config template ([`.env.example`](.env.example)), and verified repository exclusions ([`.gitignore`](.gitignore) + `test_gitignore.py`).
  - Python 3.12+ backend (`backend/` managed with `uv`), strict Pydantic v2 fail-closed settings (`LLM_PROVIDER=mock`, `LLM_ALLOW_BILLABLE_RUNS=false`, `LLM_STREAM=false`), RFC 8785 deterministic JSON canonicalizer, and mandatory pre-persistence `RedactionPipeline`.
  - Disposable digest-pinned PostgreSQL 17 setup (`infra/docker-compose.yml`, `infra/postgres/init/01_roles.sql`, `scripts/with_postgres.py`) with separated `tracevault_migrator`, `tracevault_app`, and `tracevault_readonly` roles plus Alembic migrations `0001`–`0002` enforcing append-only immutability on `trace_steps`, `cassettes`, and `cassette_entries` via both `REVOKE UPDATE, DELETE` and `BEFORE UPDATE OR DELETE` triggers.
  - `DeterministicRuntime` (`VirtualClock`, `SeededRandom`, `DeterministicUUIDFactory` with checkpoint snapshot/restore), `DurableRunner` (`@workflow`, step checkpoints, SHA-256 hash chain, crash-resume recovery), FastAPI health/runs/steps/verify and `/api/v1/cassettes` endpoints, and GitHub Actions CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).
  - **Hermetic Mock Gateway & Signed Cassettes:** RFC 8785 HTTP/tool request fingerprinting (stripping volatile/auth headers and query params), post-DNS + redirect-hop SSRF guards with default-deny record allowlists, FIFO stateful replay queues, fail-closed `MockGatewayMissError` with nearest-candidate diff diagnostics, `TraceVaultHttpTransport` (`httpx`), standalone local mock proxy ASGI app, `WebSearchAdapter`/`WikipediaAdapter`/`CodeToolStubAdapter`, content-addressed `HMAC-SHA256` signed JSONL cassettes, and `PostgresCassetteStore`.
- **Next (Phase 3):** Deterministic LLM Gateway (`mock`, `cassette`, seeded `openai`/`ollama`), 4-mode replay/fork engine (`record`/`cassette`/`hybrid`/`fork`), and LangChain / OpenAI Agents SDK adapters.
- **Upcoming:** Structural trace diff engine, `tracevault` CLI & `pytest` plugin (Phase 4), Next.js Web Console (Phase 5), browser HAR replay & opt-in OTel (Phase 6), and reproducible benchmarks (Phase 7).

---

## Why TraceVault Exists

AI agents that invoke LLMs, web search, APIs, or headless browsers are inherently non-deterministic. Sampling variance, changing web results, shifting model backends, timestamps, and network timeouts make reproducing an agent failure—or proving in CI that a prompt or code edit did not regress behavior—nearly impossible without dedicated infrastructure.

TraceVault turns agent executions into durable, hermetically replayable artifacts:

- **Durable Step-by-Step Runner:** Executes agent workflows with persistent per-step checkpoints (`run_id`, `step_index`, `attempt`), crash recovery, and deterministic clock/PRNG/UUID virtualization.
- **Deterministic LLM Controls:** Enforces reproducible request parameters where providers support them (`stream=false`, `temperature=0`, `top_p=1`, fixed `seed`, optional `logit_bias` / constrained decoding, and `system_fingerprint` capture) alongside strict zero-cost cassette stubs for bitwise CI determinism.
- **Hermetic Mock Gateway:** Intercepts external HTTP, search, Wikipedia, code-tool, and browser-fixture calls; records canonicalized request/response cassettes; and fails closed on cache misses during CI replay so tests never leak to the live internet.
- **Append-Only Trace Recording:** Captures every prompt, completion, token count, latency, tool input/output, and state transition in a structured, content-addressed, pre-redacted trace log.
- **Multi-Mode Replay & Time-Travel Forking:** Supports strict cassette replay, hybrid mock-tools + seeded-LLM replay, and step-fork replay (freeze steps `0..k-1` and re-run from step `k` with modified logic or prompts).
- **Trace Diffing ("Git Diff for Agent Traces"):** Aligns baseline and candidate traces to highlight divergent steps, tool-call argument/order changes, output diffs, and latency/token shifts.
- **Regression Test Suites & `pytest` Integration:** Lets developers label expected outputs and structural invariants on golden traces and run deterministic regression suites in local dev and CI.
- **Web Console & CLI:** Inspect runs, browse step waterfalls, review side-by-side trace diffs, manage cassettes, and track regression pass rates.

---

## Execution & Replay Modes

| Mode | LLM Calls | External Tools / Web | Primary Use Case | Determinism Guarantee |
|---|---|---|---|---|
| **`record`** | Live (with `stream=false`, fixed `seed`) | Live / sandboxed via Mock Gateway recorder | Capture new golden traces & cassettes | Best-effort capture (records exact ground truth) |
| **`cassette`** | Replayed from recorded cassette | Replayed hermetically from cassette (fail-closed) | Fast, zero-cost CI unit/regression tests of agent orchestration & parsing logic | **100% deterministic** (bitwise step I/O) |
| **`hybrid`** | Live seeded or local deterministic LLM | Replayed hermetically from cassette (fail-closed) | Prompt changes, model upgrades, and reasoning regression testing without web/API flakiness | High reproducibility (measured statistically; isolated from external network drift) |
| **`fork`** | Frozen for steps `0..k-1`; cassette or seeded LLM from step `k` | Frozen for steps `0..k-1`; hermetic Mock Gateway from step `k` | Fast root-cause debugging and counterfactual testing from the exact failure step | Deterministic prefix + controlled suffix |

---

## Public Documentation Index

| Document | Purpose |
|---|---|
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | System topology, determinism & trust boundaries, record/replay sequence diagrams, data model, and API/CLI/UI surface. |
| [`BENCHMARK.md`](BENCHMARK.md) | Evaluation methodology, determinism tiers (`R0`–`R3`), metric definitions, mutation-based regression catch rate protocol, and results registry. |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Hermetic CI pipeline (Python 3.12 & 3.13, `ruff`, `mypy --strict`, `bandit`, unit tests, and disposable PostgreSQL 17 integration tests). |
| [`.env.example`](.env.example) | Safe environment configuration template with deterministic zero-spend defaults. |

---

## Local Setup & Verification

Prerequisites: **Python 3.12+**, **`uv`**, and **Docker Compose** (for PostgreSQL 17 integration tests).

```bash
# 1. Install locked backend dependencies
cd backend && uv sync --locked

# 2. Run zero-cost static & deterministic unit checks
uv build --wheel
uv run --locked ruff format --check . ../scripts/with_postgres.py
uv run --locked ruff check . ../scripts/with_postgres.py
uv run --locked mypy src tests ../scripts/with_postgres.py
uv run --locked bandit -c pyproject.toml -r src
uv run --locked pytest -v

# 3. Run real disposable PostgreSQL 17 integration tests (from repo root)
cd ..
python3 scripts/with_postgres.py uv run --locked pytest -m integration -v

# 4. Run the FastAPI Control Plane against disposable PostgreSQL 17
python3 scripts/with_postgres.py uv run --locked uvicorn tracevault.api.app:create_app --factory --host 127.0.0.1 --port 8000
```

---

## Determinism Honesty & Responsible Data Hygiene

- **No Overstated Provider Determinism:** Commercial LLM APIs using `seed` and `temperature=0` still exhibit occasional non-determinism across backend hardware/kernel updates. TraceVault separates **hermetic cassette replay (`R3`)** (bitwise deterministic in CI) from **seeded live replay (`R2`)** (measured empirically via repeated trials and `system_fingerprint` drift alerts).
- **Zero Secrets in Cassettes or Traces:** All recorded prompts, headers, tool arguments, and HTTP responses pass through a mandatory pre-persistence redaction pipeline before being written to PostgreSQL or local cassettes. Raw unreviewed recordings remain gitignored by default.
- **Zero Paid Inference in CI:** Routine tests and CI suites default to `LLM_PROVIDER=mock` / `TRACEVAULT_EXECUTION_MODE=cassette` and refuse live billable provider calls unless explicitly enabled.
