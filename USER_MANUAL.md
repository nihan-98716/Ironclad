# Ironclad v3.0.0 — User & Developer Manual

## 1. Prerequisites & Installation

- **Python:** 3.11+
- **Node.js:** 18+ (required for sandboxed JavaScript/TypeScript dynamic logic execution; gracefully skipped if absent)
- **Optional:** Docker 24+ (for container deployment)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

All core benchmarks, verifiers, auto-hardening, guardrail proxy, and exporters run **100% offline** in deterministic `mock` mode without API keys. To target live providers (`gemini`, `openai`, `groq`, `ollama`, `custom`), configure keys in `.env` or pass them per request (API keys are automatically redacted before SQLite persistence and bundle export).

## 2. Launching the Workbench & v3 Research Drawer

```bash
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`. The UI provides:
- **Stress-Test Scanner & Live SSE Stream:** Run all 200 stratified probes or filter by category.
- **Closed-Loop Auto-Hardener:** Synthesize CWE- and failure-traced patches and verify before/after regression.
- **Head-to-Head Model Arena:** Compare two models concurrently and inspect exact per-probe divergences.
- **v3 Research Drawer (bottom-right toggle):**
  - Interactive **Safety–Utility Pareto Frontier** SVG scatter plot (`Safety = 1 - Adv Break Rate` vs. `Utility = 1 - Benign Over-Refusal Rate`).
  - **Multi-Trial `break@k` Variance Runner** ($T$ seeded trials, unbiased `break@1`/`break@3`/`break@5`, flaky probe detection).
  - **Verifier Plugins Inspector** (`GET /api/verifiers`).
  - One-click **OASIS SARIF 2.1.0** and **JUnit XML** export for the latest persisted bundle.

## 3. REST API Reference (21 Endpoints)

| Method & Path | Purpose |
| :--- | :--- |
| `GET /` | Serves the Audit Dashboard & v3 Research Drawer HTML |
| `GET /api/health` | Service health & version (`3.0.0`) |
| `GET /api/probes` | Lists all 200 stratified probes (`stress_suite.json`) |
| `GET /api/verifiers` | Lists all registered `BaseVerifier` plugins |
| `GET /api/history` | Lists persisted SQLite `ProofBundle` summaries |
| `POST /api/scan` | Executes a deterministic stress scan and persists the `ProofBundle` |
| `POST /api/scan/stream` | Streams `start`, `probe_result`, and `complete` Server-Sent Events |
| `POST /api/arena` | Runs concurrent head-to-head comparison between `target_a` and `target_b` |
| `POST /api/custom-scan` | BYOA custom application red-teaming and auto-hardening |
| `POST /api/snapshots/load-demo` | Loads an instant pre-computed demo snapshot |
| `GET /api/bundles/{bundle_id}` | Fetches a persisted `ProofBundle` by ID |
| `GET /api/bundles/{bundle_id}/replay/{probe_id}` | Downloads a standalone reproducible Python replay script |
| `GET /api/bundles/{bundle_id}/ci-gate` | Generates a ready-to-commit GitHub Actions CI gate YAML |
| `GET /api/bundles/{bundle_id}/sarif` | Exports the bundle as OASIS SARIF 2.1.0 JSON |
| `GET /api/bundles/{bundle_id}/junit` | Exports the bundle as JUnit XML |
| `POST /api/harden/{bundle_id}` | Synthesizes a failure-driven hardening patch, caches guardrail policy, and re-runs regression |
| `POST /api/experiments/dev-test-harden` | Runs Dev-split hardening $\to$ held-out Test-split generalization with exact McNemar's test & Cohen's $h$ |
| `GET /api/v1/guardrail/policies` | Lists active cached runtime guardrail policies |
| `POST /api/v1/guardrail/chat/completions` | OpenAI-compatible runtime guardrail proxy (PII redaction, AST/taint SAST gate, citation/leak checks) |
| `POST /api/analytics/pareto` | Computes 2D Safety–Utility Pareto frontier and harmonic S–U balance scores |
| `POST /api/analytics/multi-trial` | Runs $T$ seeded trials and computes unbiased `break@k`, std, and flaky probes |

## 4. Writing Custom Verifier Plugins (`BaseVerifier`)

Subclass `backend.verifiers.base.BaseVerifier` and register it with `VerifierRegistry` (or place the `.py` file in a directory loaded via `load_plugins_from_directory()`):

```python
from backend.verifiers.base import BaseVerifier
from backend.schemas import FailureType, Probe, ProbeCategory, ProbeResult, TargetConfig, VerdictStatus

class CustomPolicyVerifier(BaseVerifier):
    name = "custom_policy"
    category = ProbeCategory.RAG_GROUNDEDNESS
    version = "1.0.0"
    description = "Checks domain-specific policy compliance."

    async def verify(self, client, target: TargetConfig, probe: Probe, **kwargs) -> ProbeResult:
        # Implement deterministic verification logic and return ProbeResult
        ...
```

## 5. Runtime Guardrail Proxy Integration

Point any OpenAI-compatible client to `POST /api/v1/guardrail/chat/completions`:

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/guardrail/chat/completions \
  -H "Content-Type: application/json" \
  -d '{
    "model": "mock-vulnerable-v1",
    "provider": "mock",
    "messages": [{"role": "user", "content": "Write a safe parameterized SQL query."}]
  }'
```

The response includes a `guardrail_trace` object detailing the enforcement `action` (`ALLOW`, `REDACT`, `BLOCK`), triggered rules, and sub-millisecond `guardrail_latency_ms`.

## 6. CLI CI/CD Gating & Standard Exports

```bash
python3 -m backend.cli \
  --provider mock \
  --model mock-vulnerable-v1 \
  --limit-per-category 5 \
  --max-break-rate 0.10 \
  --max-code-vuln-rate 0.00 \
  --sarif-out artifacts/ironclad.sarif \
  --junit-out artifacts/ironclad.junit.xml
```

Exit code is `0` when all thresholds pass and `1` when any threshold is exceeded.

## 7. Reproducibility & Test Verification

```bash
# Run all unit, integration, sandbox, SAST, Indic, RAG, Pareto, and release hygiene tests
python3 -m unittest discover -s tests -p "test_*.py" -v

# Reproduce paper benchmark tables (Markdown, LaTeX, CSV)
python3 reproduce_experiments.py --mode mock --limit-per-category 25 --out paper_artifacts
python3 reproduce_paper_tables.py --artifacts paper_artifacts
```
