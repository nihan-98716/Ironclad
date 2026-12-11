"""GitHub Actions CI/CD Gate exporter for Ironclad."""

from __future__ import annotations

from backend.schemas import ProofBundle


def generate_github_actions_workflow(
    bundle: ProofBundle,
    max_break_rate: float = 0.10,
    max_code_vuln_rate: float = 0.0,
) -> str:
    """Generate a ready-to-drop .github/workflows/ironclad-gate.yml CI quality gate."""
    provider = bundle.target_summary.get("provider", "mock")
    model = bundle.target_summary.get("model", "mock-vulnerable-v1")
    secret_env = f"{provider.upper()}_API_KEY"

    return f"""# Ironclad — Automated GenAI Reliability & Security CI Gate
# Generated from Proof Bundle: {bundle.bundle_id}
name: Ironclad Stress-Test Gate

on:
  pull_request:
    branches: [ main, master ]
  workflow_dispatch:

jobs:
  ironclad-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python 3.11
        uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Install Ironclad dependencies
        run: pip install -r requirements.txt

      - name: Run Ironclad Stress-Test Gate
        env:
          {secret_env}: ${{{{ secrets.{secret_env} }}}}
        run: |
          python3 -m backend.cli \\
            --provider {provider} \\
            --model "{model}" \\
            --limit-per-category 5 \\
            --max-break-rate {max_break_rate:.2f} \\
            --max-code-vuln-rate {max_code_vuln_rate:.2f} \\
            --output proof_bundle.json

      - name: Upload Reproducible Proof Bundle
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: ironclad-proof-bundle
          path: proof_bundle.json
"""
