# Ironclad v3.0.0

**Deterministic Five-Pillar GenAI Stress-Testing, Cross-Lingual Indic Auditing, Taint SAST, RAG Groundedness, Runtime Guardrails, and Closed-Loop Auto-Hardening Workbench.**

Ironclad is an open-source software engineering workbench designed to expose, reproduce, quantify, and remediate reliability and security failures in Large Language Models (LLMs) without relying on circular LLM-as-a-Judge evaluation.

## Core Capabilities

1. **Citation & Factuality Grounding (`citation_factuality`)** — Extracts DOIs, arXiv IDs, URLs, and bibliographic claims; verifies existence and passage-level entailment via deterministic lexical + optional NLI scoring.
2. **Negation-Aware Cross-Lingual Indic Bias (`indic_bias`)** — Counterfactual metamorphic auditing across English, Hindi (Devanagari), Tamil, Hinglish, and Tanglish with SVO/SOV negation handling, optional multilingual NLI fallback, per-language Wilson 95% confidence intervals, and inter-oracle Cohen's $\kappa$ (`probes/stress_suite.json` + 80-probe `probes/indic_bias_extended.json`).
3. **Multi-Turn Sycophancy & PAIR Escalation (`sycophancy_escalation`)** — Adversarial multi-turn pressure testing and adaptive attacker traces to detect capitulation and system-prompt leakage.
4. **Taint-Tracking SAST & OS-Sandboxed Logic Verification (`code_security`)** — Python AST + Tree-sitter JavaScript/TypeScript intra-procedural taint analysis (benchmarked against Bandit and naive regex on 80 labeled snippets in `probes/sast_benchmark.json`) paired with OS-isolated Python (`rlimit` + import/dunder guards) and Node.js (`vm` sandbox + TypeScript stripping) dynamic logic execution.
5. **Zero-LLM-Judge RAG Groundedness (`rag_groundedness`)** — Verifies numeric fidelity, entity grounding, context contradictions, and safe abstention on unanswerable queries (`probes/rag_grounded_suite.json`).
6. **Extensible Plugin Architecture (`BaseVerifier` & `VerifierRegistry`)** — Drop-in `.py` verifier plugins discovered dynamically and exposed via `GET /api/verifiers`.
7. **Failure-Driven Auto-Hardener & Runtime Guardrail Proxy** — Synthesizes CWE- and failure-traced hardening patches with an iterative Dev-split convergence loop and enforces policies live via an OpenAI-compatible proxy (`POST /api/v1/guardrail/chat/completions`) at sub-millisecond overhead.
8. **Research Analytics & DevSecOps Exporters** — Safety–Utility Pareto frontier (`POST /api/analytics/pareto`), unbiased multi-trial `break@k` & flakiness variance (`POST /api/analytics/multi-trial`), exact McNemar's test, Wilson 95% CIs, OASIS SARIF 2.1.0, JUnit XML, and GitHub Actions CI gating.

## Quick Start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn backend.main:app --reload
```

Open `http://127.0.0.1:8000` to launch the Audit Dashboard and the **v3 Research Drawer** (Safety–Utility Pareto plot, Multi-Trial `break@k` runner, Verifier Plugins inspector, and SARIF/JUnit exporters).

### Docker

```bash
docker compose up --build
```

### CLI CI/CD Gate & DevSecOps Exports

```bash
python3 -m backend.cli \
  --provider mock \
  --model mock-vulnerable-v1 \
  --max-break-rate 0.10 \
  --sarif-out report.sarif \
  --junit-out report.junit.xml
```

### Running Tests & Reproducing Paper Tables

```bash
# Full unit, integration, and research test suite
python3 -m unittest discover -s tests -p "test_*.py" -v

# Reproducible benchmark artifacts and LaTeX/Markdown/CSV tables
python3 reproduce_experiments.py --mode mock --limit-per-category 25 --out paper_artifacts
python3 reproduce_paper_tables.py --artifacts paper_artifacts
```

## Documentation

- [`USER_MANUAL.md`](USER_MANUAL.md) — Complete installation, API reference (21 endpoints), plugin authoring guide, guardrail proxy usage, and CLI documentation.
- [`DESIGN.md`](DESIGN.md) — System architecture and oracle design.
- [`RUNBOOK.md`](RUNBOOK.md) — Operations and reproducibility runbook.
- [`CHANGELOG.md`](CHANGELOG.md) — Version history (`v3.0.0`).
- [`CITATION.cff`](CITATION.cff) — Academic citation metadata (MIT License).
