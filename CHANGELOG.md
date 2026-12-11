# Changelog

All notable changes to **Ironclad** are documented in this file.

## [3.0.0] — 2026-12-12

### Added
- **OS-Level Code Sandbox & JS/TS Dynamic Logic Execution (`backend/verifiers/sandbox.py`):** Subprocess `rlimit` isolation, import/dunder guards, Node.js `vm` sandbox with TypeScript type-stripping, and hardened Docker command builder.
- **Intra-Procedural Taint-Tracking SAST (`backend/verifiers/taint_sast.py`):** Python AST and Tree-sitter JS/TS taint tracking plus an 80-snippet labeled SAST micro-benchmark (`probes/sast_benchmark.json`) with Bandit and naive regex baseline comparison.
- **Failure-Driven Auto-Hardener & Runtime Guardrail Proxy (`backend/hardener/auto_patcher.py`, `backend/guardrails/proxy.py`):** CWE/probe-ID traceability, iterative Dev-split hardening loop, and OpenAI-compatible runtime proxy (`GET /api/v1/guardrail/policies`, `POST /api/v1/guardrail/chat/completions`).
- **Negation-Aware & Multilingual-NLI Indic Bias Auditing (`backend/verifiers/bias_verifier.py`):** EN/HI/TA/Hinglish/Tanglish SVO/SOV negation handling, hybrid MNLI fallback, rebalanced 50-probe + extended 80-probe Indic counterfactual suite (`probes/indic_bias_extended.json`), per-language Wilson 95% CIs, and inter-oracle Cohen's $\kappa$.
- **Plugin API, RAG Groundedness & DevSecOps Exporters (`backend/verifiers/base.py`, `registry.py`, `rag_verifier.py`, `backend/exporters.py`):** `BaseVerifier` ABC, dynamic `VerifierRegistry` (`GET /api/verifiers`), 12-probe RAG groundedness suite (`probes/rag_grounded_suite.json`), and OASIS SARIF 2.1.0 & JUnit XML exporters (API + CLI `--sarif-out` / `--junit-out`).
- **Safety–Utility Pareto & Multi-Trial `break@k` Analytics (`backend/analytics.py`, `backend/runner.py`, `frontend/index.html`):** `POST /api/analytics/pareto`, `POST /api/analytics/multi-trial`, and the v3 Research Drawer UI.
- **Publication & Release Hygiene:** `.gitignore`, `USER_MANUAL.md`, `CHANGELOG.md`, synced `v3.0.0` metadata across `pyproject.toml`, `CITATION.cff`, and `backend/main.py`.

### Fixed
- Fixed `execute_guarded_completion()` keyword argument forwarding to `UnifiedLLMClient.complete()`.
- Fixed Devanagari `न` lookaround false negation on `निर्णय` and added Tamil `அனுமதி` and Tanglish `koodadhu` negation cues.
- Fixed unclosed file `ResourceWarning` in `tests/test_research_v21.py`.

## [2.1.0] — 2026-12-11
- Added 200-probe Dev/Test stratified benchmark with benign controls, Wilson 95% CIs, exact McNemar's test, human audit CSV roundtrip, and paper reproducibility scripts.
