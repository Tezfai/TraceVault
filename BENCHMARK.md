# TraceVault Evaluation Methodology & Benchmarks

> **Current Status:** **Methodology Defined — Zero Benchmark Runs Executed Yet (Scheduled for Phase 7).**
> All measured results tables below are intentionally empty until verified benchmark runs complete. Published numbers must trace directly to immutable raw JSONL artifacts archived under `benchmarks/results/`.

---

## 1. Evaluation Objective

Provide reproducible, quantitative evidence evaluating TraceVault across four engineering dimensions:

1. **Replay Reproducibility:** How reliably identical agent runs reproduce identical step traces and final outputs across repeated trials (`n >= 10`).
2. **Regression Detection Efficacy:** Whether TraceVault catches **100% of introduced functional, prompt, and tool-contract regressions** on a frozen held-out test set without false-positive test flakiness.
3. **Crash-Recovery Fidelity:** Whether a durable run interrupted mid-execution resumes from its last committed checkpoint with exact state and output equivalence.
4. **Runtime & Storage Overhead:** Latency variance (`p50`/`p95`/`p99`) and mediation overhead introduced by trace recording, redaction, and the Hermetic Mock Gateway.

---

## 2. Comparative Determinism Tiers

Every evaluation workflow is benchmarked across four strictly defined execution tiers:

| Tier ID | Configuration | Description |
|---|---|---|
| **R0** | **Uncontrolled Live Baseline** | Agent executes directly against live LLM endpoints (default sampling) and live/dynamic tool responses with no runtime virtualization or replay harness. |
| **R1** | **Seeded Live Baseline** | Agent invokes live LLM with `stream=false`, `temperature=0`, `top_p=1`, fixed `seed` (and captures `system_fingerprint`), while external tools remain unmocked. |
| **R2** | **Hybrid Replay (TraceVault Mock Gateway + Seeded/Local LLM)** | All external tools, web search, Wikipedia lookups, and clock/RNG/UUID calls are served hermetically from signed TraceVault cassettes (`fail_on_miss=true`), while LLM calls run against seeded live or local deterministic endpoints. |
| **R3** | **Strict Hermetic Cassette Replay (TraceVault CI Mode)** | Both LLM completions and external tool/web responses are replayed hermetically from signed cassettes with virtualized clock/PRNG/UUID; any unexpected prompt or tool divergence fails closed. |

---

## 3. Metrics & Exact Definitions

All metrics are computed deterministically from raw JSONL run logs:

### 3.1 Reproducibility & Correctness Metrics

| Metric | Definition | Ideal Direction |
|---|---|---|
| **Bitwise Replay Reproducibility Rate (BRRR)** | $\frac{\text{Repeat runs producing identical step hashes and final output hash as run 1}}{\text{Total repeat runs } (n \ge 10)}$ | Higher (target: **100%** in R3; measured honestly in R1/R2) |
| **Semantic Replay Reproducibility Rate (SRRR)** | $\frac{\text{Repeat runs passing all canonical structural & expected-output assertions}}{\text{Total repeat runs } (n \ge 10)}$ | Higher (target: **100%** in R3; >=95% in R2) |
| **Regression Catch Rate (RCR)** | $\frac{\text{Injected regressions flagged as FAIL or DIVERGED by TraceVault}}{\text{Total injected regressions in held-out mutation suite}}$ | Higher (target: **100%** on `held_out`) |
| **False Regression Rate (FRR / Flake Rate)** | $\frac{\text{Unmodified workflow replays falsely marked FAIL or DIVERGED}}{\text{Total unmodified replay trials}}$ | Lower (target: **0%** in R3) |
| **Crash-Resume Fidelity Rate (CRFR)** | $\frac{\text{Mid-run killed workflows whose resumed final trace matches uninterrupted baseline}}{\text{Total fault-injected crash-resume trials}}$ | Higher (target: **100%**) |
| **Hermetic Isolation Integrity (HII)** | $\frac{\text{Strict replay runs making zero outbound live network calls}}{\text{Total strict replay runs}}$ | **100%** (enforced fail-closed) |

### 3.2 Performance & Variance Metrics

| Metric | Definition |
|---|---|
| **Execution Time Variance** | Wall-clock run duration `p50`, `p95`, `p99`, standard deviation, and coefficient of variation (`CV = std / mean`) across `n >= 10` identical runs. |
| **Record Overhead (ms / step)** | Median and `p95` overhead added per step by canonicalization, pre-persistence redaction, and PostgreSQL checkpointing vs. uninstrumented execution. |
| **Mock Gateway Lookup Latency (ms)** | `p50` / `p95` / `p99` canonical hash + cassette lookup latency in `replay_strict` mode. |
| **Diff Engine Latency (ms)** | Time to align and diff baseline vs. candidate traces as a function of step count (`10`, `50`, `200` steps). |

---

## 4. Anti-Overfitting Split: `dev` vs. `held_out`

- **`benchmarks/suites/dev/` (Development Split):** Used during development to tune diff alignment, canonicalization rules, redaction patterns, and assertion matchers.
- **`benchmarks/suites/held_out/` (Frozen Held-Out Split):** Frozen prior to Phase 7 evaluation. Mutation-injection regressions and canonicalizers MUST NOT be tuned specifically to `held_out` cases. Headline metrics MUST report `dev` and `held_out` results **separately**.

---

## 5. Planned Evaluation Suites

1. **Synthetic Multi-Step Tool & Browsing Suite (Offline Core):** Controlled multi-step workflows exercising search, Wikipedia lookup, JSON API pagination, calculator/code execution, retries, conditional branching, and timestamps/UUIDs.
2. **Controlled Mutation-Injection Regression Suite:** Systematically introduces realistic developer regressions into baseline workflows (altered system prompt instructions, swapped tool arguments, dropped tool call, reordered steps, broken output parser, silent fallback masking an error, changed retry budget) to measure **Regression Catch Rate (RCR)** objectively.
3. **External Public Agent Benchmark Adapters:** Adapters for standardized multi-step agent evaluation tasks (e.g. AutoGen / EvalAI-style tool-using benchmarks and multi-hop QA subsets) executed under `R2` (canned knowledge/search environment) and `R3` (cassette replay) to test real-world trace complexity.

---

## 6. Reproducibility Protocol

Every recorded benchmark run MUST emit an immutable manifest and raw JSONL per-trial logs under `benchmarks/results/<run_id>/`:

- Exact Git commit SHA (or dirty-tree marker).
- Determinism tier (`R0`–`R3`), suite name, split (`dev` / `held_out`), trial count `n`, and fixed seed(s).
- Model identifier, provider, `temperature`, `top_p`, `stream`, `logit_bias` flag, and observed `system_fingerprint` set.
- Cassette `SHA-256` manifest digest and redaction policy version.
- Hardware/runtime specs (CPU, RAM, OS, Python, PostgreSQL, Docker versions).
- Exact CLI command to reproduce the run.

---

## 7. Measured Results (Pending Phase 7)

> **No benchmark runs have been executed yet.** Tables remain intentionally empty until verified Phase 7 artifacts exist.

### 7.1 Determinism & Regression Comparison (`held_out` Split)

| Tier | Suite / Split | Model / Provider | Trials (`n`) | BRRR (%) | SRRR (%) | RCR (%) | FRR (%) | CRFR (%) | HII (%) | Artifact |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---|
| R0: Uncontrolled Live | Pending | Pending | — | — | — | — | — | — | — | — |
| R1: Seeded Live | Pending | Pending | — | — | — | — | — | — | — | — |
| R2: Hybrid (Mock Tools + Seeded LLM) | Pending | Pending | — | — | — | — | — | — | — | — |
| R3: Strict Cassette Replay | Pending | Pending | — | — | — | — | — | — | — | — |

### 7.2 Latency & Execution Time Variance Comparison

| Tier | Wall-Clock p50 / p95 / p99 (ms) | Duration CV (%) | Record / Replay Overhead p50 / p95 (ms/step) | Diff Latency p95 (ms) | Artifact |
|---|---:|---:|---:|---:|---|
| R0: Uncontrolled Live | — | — | — | — | — |
| R1: Seeded Live | — | — | — | — | — |
| R2: Hybrid | — | — | — | — | — |
| R3: Strict Cassette Replay | — | — | — | — | — |

### 7.3 Known Failures & Limitations Observed

*(None recorded yet — populate candidly during Phase 7 evaluation, including any provider `system_fingerprint` drift observed under R1/R2.)*
