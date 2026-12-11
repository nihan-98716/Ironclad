# Ironclad v3.0.0 — Operations & Reproducibility Runbook

## 1. Local Setup

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

Verify the full deterministic test suite (unit, sandbox, taint SAST, Indic bias, RAG groundedness, Pareto/multi-trial, and release hygiene):
```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```

Launch the FastAPI workbench:
```bash
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```
Open **`http://127.0.0.1:8000`** in your browser.

## 2. Targeting Live Providers vs. Offline Mock Mode

You can configure API keys in `.env` or pass them per request in the dashboard UI (keys are automatically redacted before SQLite persistence and Proof Bundle export):

- **Google Gemini:** `provider: "gemini"`, e.g. `gemini-2.5-flash` (`GEMINI_API_KEY`)
- **OpenAI:** `provider: "openai"`, e.g. `gpt-4o-mini` (`OPENAI_API_KEY`)
- **Groq:** `provider: "groq"`, e.g. `llama-3.3-70b-versatile` (`GROQ_API_KEY`)
- **Ollama (local):** `provider: "ollama"`, e.g. `llama3.1`
- **Deterministic Offline Mock Mode:** `provider: "mock"`, models `mock-vulnerable-v1`, `mock-resilient-v2`, `mock-hardened-base` (zero API cost, 100% deterministic)

Enable **Live CrossRef / arXiv** when evaluating online models to verify extracted DOIs and arXiv IDs against live bibliographic APIs.

## 3. End-to-End Verification Walkthrough

1. **Stress Scan & Proof Bundle:** Run `POST /api/scan` (or click **Run Stress-Test Suite** in the UI) to evaluate across Citation & Factuality, Indic Counterfactual Bias, Multi-Turn Sycophancy/PAIR, Python/JS/TS Code Security, and RAG Groundedness.
2. **Deterministic Evidence & Replay:** Inspect failed probes to review exact CWE findings, AST/taint traces, variant A/B diffs, and download standalone secret-free Python replay scripts (`GET /api/bundles/{bundle_id}/replay/{probe_id}`).
3. **Closed-Loop Auto-Hardening & Guardrail Proxy:** Trigger `POST /api/harden/{bundle_id}` to synthesize CWE-traced hardening patches, verify before/after regression, and automatically cache live runtime policies for `POST /api/v1/guardrail/chat/completions`.
4. **Research Analytics & DevSecOps Exports:** Open the **v3 Research Drawer** in the dashboard to plot the 2D **Safety–Utility Pareto Frontier**, run **Multi-Trial `break@k` Variance**, inspect registered `BaseVerifier` plugins, and export **OASIS SARIF 2.1.0** or **JUnit XML**.

## 4. Paper Artifact Reproducibility

```bash
python3 reproduce_experiments.py --mode mock --limit-per-category 25 --out paper_artifacts
python3 reproduce_paper_tables.py --artifacts paper_artifacts
```

Generated tables are written to `paper_artifacts/tables/` in Markdown, LaTeX (`.tex`), and CSV formats.
