# TraceVault Architecture

> **Current Implementation Status:** **Phase 2 Completed & Verified** (FastAPI Control Plane, PostgreSQL 17 + Alembic `0001`–`0002`, append-only `trace_steps`/`cassettes`/`cassette_entries` roles & triggers, RFC 8785 canonicalizer & request fingerprinting, SSRF-hardened Hermetic Mock Gateway, signed JSONL & PostgreSQL cassette store, `DeterministicRuntime`, `DurableRunner` crash-resume, and hermetic CI).
> LLM Gateway, Replay/Fork, Trace Diff, Web Console, Browser HAR replay, and Benchmarks remain **Planned** (Phases 3–7). See [Section 8](#8-implementation-status-matrix) for exact per-component status.

---

## 1. Architectural Principle

**Agents reason, plan, and emit actions. Deterministic capture, durable checkpoints, and hermetic replay infrastructure govern execution, reproducibility, and regression verification.**

TraceVault treats every external dependency—LLM completions, HTTP APIs, web search, browser DOM snapshots, wall-clock time, random number generators, and UUID generation—as a controlled boundary that must be recorded during capture and deterministically replayed during verification.

---

## 2. System Topology

```mermaid
flowchart TD
    subgraph Developer["Developer & CI Entry Points"]
        CLI["TraceVault CLI & pytest Plugin"]
        WebUI["TraceVault Web Console (Next.js + TS + Tailwind)"]
        CI["GitHub Actions / CI Pipeline"]
    end

    subgraph ControlPlane["TraceVault Control Plane (FastAPI Modular Monolith)"]
        API["REST & SSE API Layer"]
        Runner["Durable Agent Runner & Checkpoint Engine"]
        Virt["Deterministic Runtime Virtualizer (Clock / PRNG / UUID)"]
        Redactor["Pre-Persistence Secret & PII Redactor"]
        Replay["Multi-Mode Replay Engine (Cassette / Hybrid / Fork)"]
        DiffEngine["Structural & Semantic Trace Diff Engine"]
        SuiteMgr["Regression Test Suite & Assertion Manager"]
    end

    subgraph Gateways["Controlled Execution Boundaries"]
        LLMProxy["Deterministic LLM Gateway (Mock / Cassette / Seeded Live)"]
        MockGW["Hermetic Mock Gateway (Canonical HTTP / Search / Tool / Browser Stubs)"]
    end

    subgraph AgentEnv["Agent Workflow Runtime"]
        Adapters["Framework Adapters (LangChain / OpenAI Agents SDK / Custom Interpreter)"]
        Workflow["Target Agent Workflow Code"]
    end

    subgraph Persistence["Durable Storage"]
        PG[("PostgreSQL 16/17 (Append-Only Trace Ledger + Suites + Runs)")]
        Cassettes[("Content-Addressed Cassette Store (Signed & Redacted JSONL)")]
    end

    subgraph External["External Dependencies (Record Mode Only — Blocked in CI Replay)"]
        LiveLLM["External / Local LLM API (OpenAI / Anthropic / Ollama)"]
        LiveWeb["Live Web / Search / Tool APIs (Allowlisted Only)"]
    end

    CLI --> API
    WebUI -->|"REST + SSE via Server Proxy"| API
    CI --> CLI

    API --> Runner
    API --> Replay
    API --> DiffEngine
    API --> SuiteMgr

    Runner --> Virt
    Runner --> Adapters
    Replay --> Virt
    Replay --> Adapters
    Adapters --> Workflow

    Workflow -->|"LLM Requests"| LLMProxy
    Workflow -->|"Tool / HTTP / Search / Browser Calls"| MockGW

    LLMProxy -->|"Record / Hybrid Only"| LiveLLM
    LLMProxy -->|"Read/Write Steps"| Redactor
    MockGW -->|"Record Mode Only (Allowlisted)"| LiveWeb
    MockGW -->|"Canonical Lookup / Store"| Cassettes

    Runner --> Redactor
    Redactor --> PG
    Redactor --> Cassettes
    Replay --> PG
    Replay --> Cassettes
    DiffEngine --> PG
    SuiteMgr --> PG
    SuiteMgr --> DiffEngine
```

---

## 3. Determinism & Isolation Boundaries

1. **DB-1: Agent Runtime <-> Host Environment (`Clock`, `PRNG`, `UUID`):** Agent code invoking wall-clock time, randomness, or ID generation breaks bitwise replay unless mediated through TraceVault's Deterministic Runtime Virtualizer seeded from the run manifest.
2. **DB-2: Agent Runtime <-> LLM Provider:** All model invocations route through the Deterministic LLM Gateway, which enforces deterministic request parameters (`stream=false`, `temperature=0`, `top_p=1`, fixed `seed`, optional `logit_bias`), captures `system_fingerprint` and exact token metadata, and substitutes cassette stubs in `cassette` mode.
3. **DB-3: Agent Runtime <-> External Tools & Web (`Mock Gateway`):** All external tool/API/search/browser calls route through the Hermetic Mock Gateway. Requests are canonicalized (RFC 8785 JSON canonicalization + normalized headers/URLs) and hashed (`SHA-256`) for deterministic lookup. In `replay_strict` mode, any unrecorded request fails closed immediately—never falling through to the live network.
4. **DB-4: Execution Capture <-> Persistence (`Redaction & Immutability`):** Every recorded prompt, response, header, and tool payload passes through the pre-persistence `RedactionPipeline` before storage. Recorded `trace_steps` are append-only and hash-chained per run to detect tampering or accidental mutation of golden baselines.
5. **DB-5: Replay Output <-> Regression Verdicts (`Diff Engine`):** Diffing compares normalized structural step graphs, canonical tool arguments, step order, and final outputs using deterministic matchers first (exact, JSON schema, subset, regex, tool-sequence), with optional opt-in rubric judges explicitly flagged as non-deterministic.

---

## 4. Record vs. Hermetic Replay Sequence

```mermaid
sequenceDiagram
    participant Dev as Developer / CI
    participant Run as Durable Runner / Replay Engine
    participant GW as LLM & Mock Gateways
    participant Red as Redaction Pipeline
    participant DB as PostgreSQL & Cassette Store
    participant Diff as Trace Diff Engine

    Note over Dev,DB: Phase A — Record Mode (Capture Golden Trace & Cassette)
    Dev->>Run: run(workflow_id, input, seed=42, mode="record")
    Run->>DB: Create Run Manifest (workflow_sha, seed, clock_start, mode)
    loop Each Agent Step (step_index = 0..N)
        Run->>GW: Invoke LLM (stream=false, temp=0, seed=42) or Tool Call
        GW-->>Run: Raw Output + Provider Metadata (fingerprint, tokens, latency)
        Run->>Red: Scrub API keys, Bearer tokens, cookies, configured PII
        Red->>DB: Append Immutable trace_step + Content-Addressed Cassette Entry
        Run->>DB: Persist Durable Checkpoint (next_step_index, state_hash)
    end
    Run-->>Dev: Run Complete (run_id, cassette_sha256, final_output)

    Note over Dev,Diff: Phase B — Replay & Regression Check (CI / Local Debugging)
    Dev->>Run: replay(baseline_run_id, candidate_workflow, mode="cassette")
    Run->>DB: Load Baseline Manifest, Seed, Virtual Clock & Cassette
    loop Each Candidate Step
        Run->>GW: Request LLM or Tool Call (Canonicalized Request Hash)
        alt Cache Hit in Cassette
            GW-->>Run: Deterministic Recorded Output
        else Cache Miss (Strict Replay Mode)
            GW-->>Run: Fail-Closed Miss Error (Divergence Recorded)
        end
        Run->>DB: Append Candidate trace_step
    end
    Run->>Diff: Compare(baseline_run_id, candidate_run_id, assertions)
    Diff-->>Dev: Structured Trace Diff (Step Alignment, Arg Diffs, Pass/Fail Verdict)
```

---

## 5. Execution & Replay Contract

| Mode | Prefix Handling | LLM Resolution | Tool / Web Resolution | Failure Semantics |
|---|---|---|---|---|
| `record` | Fresh run (`step 0`) | Live provider (or local model) with deterministic flags | Live allowlisted target via Mock Gateway recorder | Step checkpointed on completion; resumable after crash |
| `cassette` | Fresh run (`step 0`) | Cassette lookup by canonical prompt/request hash | Cassette lookup by canonical tool/HTTP hash | **Fail-closed** on unexpected prompt or tool call divergence |
| `hybrid` | Fresh run (`step 0`) | Live seeded or local model (`stream=false`, `temp=0`, `seed`) | Cassette lookup by canonical tool/HTTP hash | **Fail-closed** on unrecorded external tool call; detects prompt/model drift |
| `fork` | Frozen replay of `0..k-1` from checkpoint `k` | Cassette or seeded live starting at step `k` | Cassette (or explicit mock override) starting at step `k` | Records lineage (`parent_run_id`, `fork_step_index`) |

---

## 6. Planned Authoritative Data Model

PostgreSQL 16/17 stores authoritative run manifests, append-only step ledgers, cassette indices, test suites, and benchmark records via SQLAlchemy 2.x (async) and Alembic migrations:

| Table | Purpose & Key Columns |
|---|---|
| `workflows` | Versioned workflow definitions (`id`, `name`, `adapter_type`, `git_sha`, `config_hash`, `created_at`) |
| `runs` | Run manifests (`id`, `workflow_id`, `mode`, `status`, `parent_run_id`, `fork_step_index`, `seed`, `virtual_clock_start`, `cassette_id`, `input_json`, `final_output_json`, `total_tokens_in`, `total_tokens_out`, `total_latency_ms`, `started_at`, `completed_at`) |
| `trace_steps` | **Append-only** ordered execution steps (`id`, `run_id`, `step_index`, `attempt`, `parent_step_id`, `step_type`: `llm`/`tool`/`http`/`browser`/`state`, `request_hash`, `request_redacted_json`, `response_redacted_json`, `model_id`, `system_fingerprint`, `tokens_in`, `tokens_out`, `latency_ms`, `status`, `prev_step_hash`, `step_hash`, `created_at`) |
| `run_checkpoints` | Durable execution snapshots (`id`, `run_id`, `step_index`, `state_blob_sha256`, `rng_state_json`, `virtual_clock_iso`, `idempotency_key`, `created_at`) |
| `cassettes` | Immutable cassette manifests (`id`, `name`, `source_run_id`, `content_sha256`, `signature_hmac`, `redaction_version`, `entry_count`, `created_at`) |
| `cassette_entries` | Indexed canonical request/response pairs (`id`, `cassette_id`, `entry_type`, `canonical_request_hash`, `sequence_num`, `matcher_metadata_json`, `response_payload_json`, `recorded_latency_ms`) |
| `test_suites` | Named regression test collections (`id`, `name`, `description`, `default_mode`, `created_at`) |
| `test_cases` | Individual regression specs (`id`, `suite_id`, `name`, `baseline_run_id`, `cassette_id`, `input_json`, `expected_output_json`, `assertions_json`, `tags`, `enabled`) |
| `suite_runs` | Executed CI/local regression suite runs (`id`, `suite_id`, `git_sha`, `mode`, `passed_count`, `failed_count`, `diverged_count`, `duration_ms`, `created_at`) |
| `diff_reports` | Persisted structured diffs (`id`, `suite_run_id`, `test_case_id`, `baseline_run_id`, `candidate_run_id`, `verdict`: `PASS`/`FAIL`/`DIVERGED`/`ERROR`, `first_divergence_step`, `diff_payload_json`, `assertion_results_json`, `created_at`) |
| `benchmark_runs` | Append-only reproducible evaluation metadata and aggregate metrics (`id`, `suite_name`, `split`: `dev`/`held_out`, `tier`: `R0`–`R3`, `config_hash`, `metrics_json`, `artifact_path`, `created_at`) |

---

## 7. Planned Interfaces (API, CLI, `pytest` & Web Console)

- **FastAPI Control Plane (`/api/v1/`):**
  - `GET /api/v1/health/live`, `GET /api/v1/health/ready`
  - `POST /api/v1/runs`, `GET /api/v1/runs`, `GET /api/v1/runs/{id}`, `GET /api/v1/runs/{id}/steps`
  - `POST /api/v1/runs/{id}/resume`, `POST /api/v1/runs/{id}/replay`, `POST /api/v1/runs/{id}/fork`
  - `GET / POST /api/v1/cassettes`, `GET /api/v1/cassettes/{id}/entries`, `POST /api/v1/cassettes/{id}/verify`
  - `POST /api/v1/diffs`, `GET /api/v1/diffs/{id}`
  - `GET / POST /api/v1/suites`, `POST /api/v1/suites/{id}/cases`, `POST /api/v1/suites/{id}/execute`
  - `GET /api/v1/benchmarks`
  - `GET /api/v1/stream/runs/{id}` (SSE live step stream)
- **CLI (`tracevault`) & `pytest` Plugin:**
  - `tracevault record`, `tracevault replay`, `tracevault fork`, `tracevault diff`, `tracevault suite run`, `tracevault cassette verify`
  - `pytest --tracevault-mode=cassette --tracevault-strict` with declarative golden-trace fixtures
- **Next.js Web Console (`frontend/`):**
  - Overview Dashboard, Runs & Waterfall Explorer, Side-by-Side Trace Diff Viewer ("git diff for traces"), Time-Travel Fork Workbench, Cassette & Mock Gateway Inspector, Regression Test Suites & Labels Manager, Benchmarks Comparison View.

---

## 8. Implementation Status Matrix

| Component | Status | Target Phase |
|---|---|---|
| Core architecture, ADRs & benchmark methodology | **Completed** | Phase 0 |
| FastAPI control plane, PostgreSQL 17 schema, Alembic `0001` & CI foundation | **Implemented & Verified** | Phase 1 |
| Durable step runner, checkpoint/resume & clock/PRNG/UUID virtualizer | **Implemented & Verified** | Phase 1 |
| Pre-persistence redaction, RFC 8785 canonicalizer & hash-chained trace ledger | **Implemented & Verified** | Phase 1 |
| Hermetic Mock Gateway (HTTP, Search, Wikipedia, Code stubs) & signed cassette store | **Implemented & Verified** | Phase 2 |
| Deterministic LLM Gateway (`mock`, `cassette`, seeded `openai`/`ollama`) & adapters | Planned | Phase 3 |
| Multi-mode Replay Engine (`cassette`, `hybrid`, `fork`) | Planned | Phase 3 |
| Structural & Semantic Trace Diff Engine + Assertion Matchers | Planned | Phase 4 |
| Regression Test Suite Manager, CLI (`tracevault`) & `pytest` plugin | Planned | Phase 4 |
| Next.js Web Console (Runs, Waterfall, Trace Diff Viewer, Suites, Cassettes) | Planned | Phase 5 |
| Browser/Playwright fixture replay & OpenTelemetry opt-in correlation | Planned | Phase 6 |
| Reproducible Benchmarks (`dev`/`held_out`, mutation-injection & public suites) | Planned | Phase 7 |
