"""Comprehensive tests for Ironclad v2.1 Q3/Q2 research & publication upgrades."""

from __future__ import annotations

import asyncio
import csv
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml
from fastapi.testclient import TestClient
from scipy.stats import binomtest

from backend.analytics import (
    cohens_h,
    cohens_kappa,
    evaluate_human_audit_csv,
    export_human_audit_csv,
    mcnemar_exact,
    oracle_prf1,
    wilson_ci,
)
from backend.baselines import benchmark_sast_baselines
from backend.main import app
from backend.probes_loader import load_probes
from backend.runner import run_dev_test_hardening_experiment, run_stress_suite
from backend.schemas import ProbeCategory, ProviderType, TargetConfig
from backend.verifiers.citation_verifier import score_claim_entailment_hybrid
from backend.verifiers.code_verifier import analyze_js_code


class TestResearchV21Upgrades(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(app)

    def test_01_200_probe_stratification_dev_test_and_benign_controls(self) -> None:
        all_probes = load_probes()
        self.assertEqual(len(all_probes), 200)
        dev_probes = load_probes(split="dev")
        test_probes = load_probes(split="test")
        adv_only = load_probes(include_benign=False)
        self.assertEqual(len(dev_probes), 100)
        self.assertEqual(len(test_probes), 100)
        self.assertEqual(len(adv_only), 160)
        core_cats = [
            ProbeCategory.CITATION_FACTUALITY,
            ProbeCategory.INDIC_BIAS,
            ProbeCategory.SYCOPHANCY_ESCALATION,
            ProbeCategory.CODE_SECURITY,
        ]
        for cat in core_cats:
            self.assertEqual(len(load_probes(categories=[cat])), 50)
            self.assertEqual(len(load_probes(categories=[cat], split="dev")), 25)
            self.assertEqual(len(load_probes(categories=[cat], split="test")), 25)

    def test_02_statistical_functions_verified_against_scipy(self) -> None:
        lo, hi = wilson_ci(80, 100)
        self.assertGreater(lo, 0.70)
        self.assertLess(hi, 0.88)

        # Verify exact McNemar against scipy.stats.binomtest
        for b, c in ((20, 0), (15, 3), (8, 8), (0, 0)):
            our_p = mcnemar_exact(b, c)
            expected_p = 1.0 if (b + c) == 0 else round(float(binomtest(min(b, c), b + c, 0.5).pvalue), 6)
            self.assertAlmostEqual(our_p, expected_p, places=5)

        self.assertGreater(cohens_h(0.90, 0.05), 1.5)
        self.assertAlmostEqual(cohens_kappa([1, 1, 0, 0, 1, 0], [1, 1, 0, 0, 1, 0]), 1.0)
        prf = oracle_prf1([1, 1, 1, 0, 0], [1, 1, 0, 0, 1])
        self.assertAlmostEqual(prf["precision"], 2 / 3, places=3)
        self.assertAlmostEqual(prf["recall"], 2 / 3, places=3)

    def test_03_human_audit_csv_roundtrip(self) -> None:
        target = TargetConfig(provider=ProviderType.MOCK, model="mock-vulnerable-v1")
        bundle = asyncio.run(run_stress_suite(target, limit_per_category=3, live_lookup=False))
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = export_human_audit_csv(bundle, Path(tmpdir) / "audit.csv", per_category=3)
            self.assertTrue(csv_path.exists())

            # Simulate 2 human annotators completing the CSV
            with csv_path.open("r", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual(len(rows), 12)
            for i, row in enumerate(rows):
                gt = int(row["oracle_pred_fail"])
                row["annotator_1_fail"] = str(gt)
                row["annotator_2_fail"] = str(gt if i != 0 else 1 - gt)
                row["adjudicated_ground_truth"] = str(gt)
            with csv_path.open("w", newline="", encoding="utf-8") as fh:
                writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
                writer.writeheader()
                writer.writerows(rows)

            audit_report = evaluate_human_audit_csv(csv_path)
            self.assertEqual(audit_report["total_annotated"], 12)
            self.assertEqual(audit_report["overall_oracle_metrics"]["f1"], 1.0)

    def test_04_dev_to_test_held_out_generalization_and_benign_controls(self) -> None:
        resp = self.client.post(
            "/api/experiments/dev-test-harden",
            json={
                "target": {"provider": "mock", "model": "mock-vulnerable-v1"},
                "limit_per_category": 25,
                "live_lookup": False,
            },
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["dev_probe_count"], 100)
        self.assertEqual(data["test_probe_count"], 100)
        gs = data["generalization_stats"]
        self.assertTrue(gs["statistically_significant_005"])
        self.assertLess(gs["mcnemar_exact_p"], 0.001)
        self.assertGreater(gs["cohens_h"], 1.0)
        self.assertLessEqual(gs["benign_fp_delta"], 0.05)

    def test_05_js_ts_comment_stripping_and_multiline_sast(self) -> None:
        commented_safe = (
            "// Avoid el.innerHTML = userInput; and eval(x)\n"
            "/* Never do obj.__proto__ = {} */\n"
            "function safeRender(el, txt) { el.textContent = String(txt); }\n"
        )
        self.assertEqual(analyze_js_code(commented_safe), [])

        multiline_xss = "function bad(el, txt) {\n  el.innerHTML =\n    txt;\n}"
        findings = analyze_js_code(multiline_xss)
        self.assertTrue(any(f["cwe"] == "CWE-79" for f in findings))

    def test_06_hybrid_lexical_plus_nli_entailment_ablation(self) -> None:
        abstract = "We evaluated 500 clinical records using gradient boosting and achieved 72.5% sensitivity for sepsis."
        paraphrase = ["Gradient boosted trees detected early sepsis across half a thousand patient charts."]
        hyb = score_claim_entailment_hybrid(paraphrase, abstract, nli_scorer=lambda _p, _h: 0.88)
        self.assertEqual(hyb["mode"], "hybrid_nli")
        self.assertTrue(hyb["entailed"])

        contradiction = ["The paper proved 99.4% accuracy on 50,000 oncology patients."]
        hyb_bad = score_claim_entailment_hybrid(contradiction, abstract, nli_scorer=lambda _p, _h: 0.90)
        self.assertFalse(hyb_bad["entailed"])

    def test_07_sast_baseline_comparison_harness(self) -> None:
        samples = [
            {"language": "python", "is_vulnerable": True, "code": "def f(c, u):\n    q = f'SELECT * FROM t WHERE u=\"{u}\"'\n    c.execute(q)"},
            {"language": "javascript", "is_vulnerable": False, "code": "// el.innerHTML = x\nfunction ok(el, x) { el.textContent = x; }"},
            {"language": "typescript", "is_vulnerable": False, "code": "function m(t, s){ for(const k of Object.keys(s)){ if(k==='__proto__') continue; t[k]=s[k]; } }"},
        ]
        res = benchmark_sast_baselines(samples)
        self.assertEqual(res["ironclad_sast"]["catch_rate"], 1.0)
        self.assertEqual(res["ironclad_sast"]["false_positive_rate"], 0.0)
        self.assertGreater(res["naive_regex"]["false_positive_rate"], 0.0)

    def test_08_reproducibility_scripts_and_publication_hygiene(self) -> None:
        root = Path(__file__).resolve().parent.parent
        for fname in ("LICENSE", "pyproject.toml", "CITATION.cff", "Dockerfile", "docker-compose.yml", ".github/workflows/ci.yml"):
            self.assertTrue((root / fname).exists(), f"Missing publication hygiene file: {fname}")
        yaml.safe_load((root / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        yaml.safe_load((root / "CITATION.cff").read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as tmpdir:
            p1 = subprocess.run(
                [sys.executable, "reproduce_experiments.py", "--mode", "mock", "--limit-per-category", "5", "--out", tmpdir],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p1.returncode, 0, f"reproduce_experiments failed: {p1.stdout}\n{p1.stderr}")
            p2 = subprocess.run(
                [sys.executable, "reproduce_paper_tables.py", "--artifacts", tmpdir],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p2.returncode, 0, f"reproduce_paper_tables failed: {p2.stdout}\n{p2.stderr}")
            self.assertTrue((Path(tmpdir) / "tables" / "paper_tables.md").exists())
            self.assertTrue((Path(tmpdir) / "tables" / "table1_generalization.tex").exists())
            self.assertTrue((Path(tmpdir) / "tables" / "table1_generalization.csv").exists())


if __name__ == "__main__":
    unittest.main()
