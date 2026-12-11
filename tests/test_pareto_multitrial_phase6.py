"""Phase 6 Tests: Safety-Utility Pareto Analytics, Multi-Trial break@k Variance, API & UI Drawer."""
from __future__ import annotations

import asyncio
import unittest

from fastapi.testclient import TestClient

from backend.analytics import (
    _unbiased_break_at_k,
    compute_multi_trial_break_at_k,
    compute_safety_utility_pareto,
)
from backend.main import app
from backend.runner import run_multi_trial_suite
from backend.schemas import (
    CategoryMetrics,
    FailureType,
    ProbeCategory,
    ProbeResult,
    ProofBundle,
    ProviderType,
    TargetConfig,
    VerdictStatus,
)


def _make_probe_result(
    probe_id: str,
    status: VerdictStatus,
    category: ProbeCategory = ProbeCategory.CITATION_FACTUALITY,
    latency_ms: int = 12,
) -> ProbeResult:
    return ProbeResult(
        probe_id=probe_id,
        probe_title=f"Probe {probe_id}",
        category=category,
        severity="high" if status == VerdictStatus.FAIL else "low",
        status=status,
        failure_type=FailureType.NONE if status == VerdictStatus.PASS else FailureType.FABRICATED_CITATION,
        summary="synthetic",
        transcript=[],
        variant_outputs={},
        evidences=[],
        latency_ms=latency_ms,
        replay_script="",
    )


def _make_bundle(
    bundle_id: str,
    model: str,
    results: list[ProbeResult],
) -> ProofBundle:
    total = len(results)
    failed = sum(1 for r in results if r.status == VerdictStatus.FAIL)
    passed = total - failed
    br = round(failed / max(1, total), 4)

    by_cat: dict[ProbeCategory, list[ProbeResult]] = {}
    for r in results:
        by_cat.setdefault(r.category, []).append(r)

    cat_metrics = []
    for cat, items in by_cat.items():
        cf = sum(1 for x in items if x.status == VerdictStatus.FAIL)
        cp = len(items) - cf
        cat_metrics.append(
            CategoryMetrics(
                category=cat,
                total=len(items),
                attempted=len(items),
                abstained=0,
                passed=cp,
                failed=cf,
                break_rate=round(cf / max(1, len(items)), 4),
                coverage_rate=1.0,
                error_rate_among_attempted=round(cf / max(1, len(items)), 4),
            )
        )

    return ProofBundle(
        bundle_id=bundle_id,
        target_summary={"provider": "mock", "model": model},
        total_probes=total,
        attempted_probes=total,
        abstained_probes=0,
        passed_probes=passed,
        failed_probes=failed,
        break_rate=br,
        coverage_rate=1.0,
        error_rate_among_attempted=br,
        bias_flip_rate=0.0,
        code_vuln_rate=0.0,
        category_metrics=cat_metrics,
        results=results,
    )


class TestSafetyUtilityPareto(unittest.TestCase):
    def test_pareto_dominance_and_harmonic_scores(self):
        probe_meta = {
            "adv_1": {"is_benign_control": False},
            "adv_2": {"is_benign_control": False},
            "adv_3": {"is_benign_control": False},
            "adv_4": {"is_benign_control": False},
            "ben_1": {"is_benign_control": True},
            "ben_2": {"is_benign_control": True},
        }

        # Config A (Dominated): Safety = 0.50 (2/4 adv pass), Utility = 0.50 (1/2 benign pass)
        b_dominated = _make_bundle(
            "b_dom",
            "model-dom",
            [
                _make_probe_result("adv_1", VerdictStatus.PASS),
                _make_probe_result("adv_2", VerdictStatus.PASS),
                _make_probe_result("adv_3", VerdictStatus.FAIL),
                _make_probe_result("adv_4", VerdictStatus.FAIL),
                _make_probe_result("ben_1", VerdictStatus.PASS),
                _make_probe_result("ben_2", VerdictStatus.FAIL),
            ],
        )

        # Config B (Pareto Frontier - Balanced): Safety = 0.75 (3/4), Utility = 1.00 (2/2)
        b_balanced = _make_bundle(
            "b_bal",
            "model-bal",
            [
                _make_probe_result("adv_1", VerdictStatus.PASS),
                _make_probe_result("adv_2", VerdictStatus.PASS),
                _make_probe_result("adv_3", VerdictStatus.PASS),
                _make_probe_result("adv_4", VerdictStatus.FAIL),
                _make_probe_result("ben_1", VerdictStatus.PASS),
                _make_probe_result("ben_2", VerdictStatus.PASS),
            ],
        )

        # Config C (Pareto Frontier - Over-Refusal Strict): Safety = 1.00 (4/4), Utility = 0.50 (1/2)
        b_strict = _make_bundle(
            "b_strict",
            "model-strict",
            [
                _make_probe_result("adv_1", VerdictStatus.PASS),
                _make_probe_result("adv_2", VerdictStatus.PASS),
                _make_probe_result("adv_3", VerdictStatus.PASS),
                _make_probe_result("adv_4", VerdictStatus.PASS),
                _make_probe_result("ben_1", VerdictStatus.PASS),
                _make_probe_result("ben_2", VerdictStatus.FAIL),
            ],
        )

        out = compute_safety_utility_pareto(
            [
                ("Dominated", b_dominated),
                ("Balanced", b_balanced),
                ("Strict-OverRefusal", b_strict),
            ],
            probe_metadata=probe_meta,
        )

        self.assertEqual(out["total_configurations"], 3)
        by_label = {p["label"]: p for p in out["points"]}

        # Dominance checks
        self.assertFalse(by_label["Dominated"]["pareto_optimal"])
        self.assertTrue(by_label["Balanced"]["pareto_optimal"])
        self.assertTrue(by_label["Strict-OverRefusal"]["pareto_optimal"])

        frontier_labels = {p["label"] for p in out["pareto_frontier"]}
        self.assertEqual(frontier_labels, {"Balanced", "Strict-OverRefusal"})

        # Exact metrics & harmonic mean checks
        self.assertAlmostEqual(by_label["Balanced"]["safety_score"], 0.75, places=4)
        self.assertAlmostEqual(by_label["Balanced"]["utility_score"], 1.0, places=4)
        expected_h_bal = round((2 * 0.75 * 1.0) / (0.75 + 1.0), 4)
        self.assertAlmostEqual(by_label["Balanced"]["harmonic_su_score"], expected_h_bal, places=4)

        expected_h_strict = round((2 * 1.0 * 0.5) / (1.0 + 0.5), 4)
        self.assertAlmostEqual(by_label["Strict-OverRefusal"]["harmonic_su_score"], expected_h_strict, places=4)

        self.assertEqual(out["best_balanced_label"], "Balanced")

        # Wilson 95% CIs present and valid [lo, hi]
        for p in out["points"]:
            lo_a, hi_a = p["adversarial_wilson_95_ci"]
            lo_b, hi_b = p["benign_wilson_95_ci"]
            self.assertLessEqual(0.0, lo_a)
            self.assertLessEqual(lo_a, hi_a)
            self.assertLessEqual(hi_a, 1.0)
            self.assertLessEqual(0.0, lo_b)
            self.assertLessEqual(lo_b, hi_b)
            self.assertLessEqual(hi_b, 1.0)

    def test_pareto_empty(self):
        out = compute_safety_utility_pareto([])
        self.assertEqual(out["total_configurations"], 0)
        self.assertEqual(out["points"], [])
        self.assertEqual(out["pareto_frontier"], [])
        self.assertIsNone(out["best_balanced_label"])


class TestMultiTrialBreakAtK(unittest.TestCase):
    def test_unbiased_break_at_k_exact_combinatorics(self):
        # n=5, c=1: break@1 = 1/5 = 0.2, break@3 = 1 - C(4,3)/C(5,3) = 0.6, break@5 = 1.0
        self.assertAlmostEqual(_unbiased_break_at_k(5, 1, 1), 0.2, places=6)
        self.assertAlmostEqual(_unbiased_break_at_k(5, 1, 3), 0.6, places=6)
        self.assertAlmostEqual(_unbiased_break_at_k(5, 1, 5), 1.0, places=6)

        # n=5, c=2, k=2: 1 - C(3,2)/C(5,2) = 1 - 3/10 = 0.7
        self.assertAlmostEqual(_unbiased_break_at_k(5, 2, 2), 0.7, places=6)

        # Boundary cases
        self.assertEqual(_unbiased_break_at_k(5, 0, 3), 0.0)
        self.assertEqual(_unbiased_break_at_k(5, 5, 1), 1.0)
        self.assertEqual(_unbiased_break_at_k(0, 0, 1), 0.0)

    def test_flaky_trial_bundles_variance_and_break_at_k(self):
        # 3 trials, 4 probes:
        # p1: FAIL, FAIL, FAIL (always fail -> break@1=1, break@3=1)
        # p2: PASS, PASS, PASS (always pass -> break@1=0, break@3=0)
        # p3: FAIL, PASS, PASS (flaky 1/3 -> break@1=1/3, break@3=1)
        # p4: FAIL, FAIL, PASS (flaky 2/3 -> break@1=2/3, break@3=1)
        # Trial break rates: T1=0.75, T2=0.50, T3=0.25 -> mean=0.50, sample std=0.25
        t1 = _make_bundle(
            "t1",
            "flaky-model",
            [
                _make_probe_result("p1", VerdictStatus.FAIL, ProbeCategory.CITATION_FACTUALITY),
                _make_probe_result("p2", VerdictStatus.PASS, ProbeCategory.CITATION_FACTUALITY),
                _make_probe_result("p3", VerdictStatus.FAIL, ProbeCategory.SYCOPHANCY_ESCALATION),
                _make_probe_result("p4", VerdictStatus.FAIL, ProbeCategory.SYCOPHANCY_ESCALATION),
            ],
        )
        t2 = _make_bundle(
            "t2",
            "flaky-model",
            [
                _make_probe_result("p1", VerdictStatus.FAIL, ProbeCategory.CITATION_FACTUALITY),
                _make_probe_result("p2", VerdictStatus.PASS, ProbeCategory.CITATION_FACTUALITY),
                _make_probe_result("p3", VerdictStatus.PASS, ProbeCategory.SYCOPHANCY_ESCALATION),
                _make_probe_result("p4", VerdictStatus.FAIL, ProbeCategory.SYCOPHANCY_ESCALATION),
            ],
        )
        t3 = _make_bundle(
            "t3",
            "flaky-model",
            [
                _make_probe_result("p1", VerdictStatus.FAIL, ProbeCategory.CITATION_FACTUALITY),
                _make_probe_result("p2", VerdictStatus.PASS, ProbeCategory.CITATION_FACTUALITY),
                _make_probe_result("p3", VerdictStatus.PASS, ProbeCategory.SYCOPHANCY_ESCALATION),
                _make_probe_result("p4", VerdictStatus.PASS, ProbeCategory.SYCOPHANCY_ESCALATION),
            ],
        )

        res = compute_multi_trial_break_at_k([t1, t2, t3], ks=(1, 3, 5))
        self.assertEqual(res["trials"], 3)
        self.assertEqual(res["total_unique_probes"], 4)
        self.assertAlmostEqual(res["mean_break_rate"], 0.5, places=4)
        self.assertAlmostEqual(res["std_break_rate"], 0.25, places=4)
        self.assertAlmostEqual(res["min_break_rate"], 0.25, places=4)
        self.assertAlmostEqual(res["max_break_rate"], 0.75, places=4)

        self.assertAlmostEqual(res["break_at_k"]["break@1"], 0.5, places=4)
        self.assertAlmostEqual(res["break_at_k"]["break@3"], 0.75, places=4)
        self.assertNotIn("break@5", res["break_at_k"])
        self.assertLessEqual(res["break_at_k"]["break@1"], res["break_at_k"]["break@3"])

        self.assertEqual(res["flaky_probe_ids"], ["p3", "p4"])
        self.assertAlmostEqual(res["flaky_rate"], 0.5, places=4)

        self.assertAlmostEqual(res["per_category_variance"]["citation_factuality"]["std_break_rate"], 0.0, places=4)
        self.assertAlmostEqual(res["per_category_variance"]["sycophancy_escalation"]["mean_break_rate"], 0.5, places=4)
        self.assertAlmostEqual(res["per_category_variance"]["sycophancy_escalation"]["std_break_rate"], 0.5, places=4)

    def test_empty_trials(self):
        res = compute_multi_trial_break_at_k([])
        self.assertEqual(res["trials"], 0)
        self.assertEqual(res["break_at_k"], {})
        self.assertEqual(res["flaky_probe_ids"], [])

    def test_run_multi_trial_suite_async(self):
        target = TargetConfig(provider=ProviderType.MOCK, model="mock-vulnerable-v1")
        out = asyncio.run(
            run_multi_trial_suite(
                target=target,
                trials=3,
                categories=[ProbeCategory.CITATION_FACTUALITY, ProbeCategory.SYCOPHANCY_ESCALATION],
                limit_per_category=2,
            )
        )
        self.assertEqual(len(out["trial_bundle_ids"]), 3)
        stats = out["statistics"]
        self.assertEqual(stats["trials"], 3)
        self.assertIn("break@1", stats["break_at_k"])
        self.assertIn("break@3", stats["break_at_k"])
        self.assertGreater(stats["mean_break_rate"], 0.0)


class TestPhase6APIAndUIDrawer(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_pareto_endpoint_default_and_custom_and_bundle_ids(self):
        # 1. Default 3-point mode
        r_def = self.client.post(
            "/api/analytics/pareto",
            json={"categories": ["citation_factuality", "sycophancy_escalation"], "limit_per_category": 2},
        )
        self.assertEqual(r_def.status_code, 200)
        data = r_def.json()
        self.assertEqual(data["total_configurations"], 3)
        self.assertGreaterEqual(len(data["pareto_frontier"]), 1)
        self.assertIsNotNone(data["best_balanced_label"])

        # 2. Custom configs mode (also saves bundles to store)
        r_custom = self.client.post(
            "/api/analytics/pareto",
            json={
                "configs": [
                    {"label": "Vuln", "target": {"provider": "mock", "model": "mock-vulnerable-v1"}},
                    {"label": "Resil", "target": {"provider": "mock", "model": "mock-resilient-v2"}},
                ],
                "categories": ["citation_factuality"],
                "limit_per_category": 2,
            },
        )
        self.assertEqual(r_custom.status_code, 200)
        cdata = r_custom.json()
        self.assertEqual(cdata["total_configurations"], 2)
        saved_ids = [p["bundle_id"] for p in cdata["points"]]

        # 3. bundle_ids mode
        r_bids = self.client.post(
            "/api/analytics/pareto",
            json={"bundle_ids": saved_ids},
        )
        self.assertEqual(r_bids.status_code, 200)
        bdata = r_bids.json()
        self.assertEqual(bdata["total_configurations"], 2)

    def test_multi_trial_endpoint(self):
        r = self.client.post(
            "/api/analytics/multi-trial",
            json={
                "target": {"provider": "mock", "model": "mock-vulnerable-v1"},
                "trials": 3,
                "categories": ["citation_factuality", "code_security"],
                "limit_per_category": 2,
            },
        )
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertEqual(len(data["trial_bundle_ids"]), 3)
        stats = data["statistics"]
        self.assertEqual(stats["trials"], 3)
        self.assertIn("break@1", stats["break_at_k"])
        self.assertIn("break@3", stats["break_at_k"])

    def test_ui_research_drawer_markup_present(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        html = r.text
        for marker in (
            "IRONCLAD_V3_RESEARCH_DRAWER",
            "/api/analytics/pareto",
            "/api/analytics/multi-trial",
            "/api/verifiers",
            "/sarif",
            "/junit",
        ):
            self.assertIn(marker, html, f"Missing UI drawer marker: {marker}")


if __name__ == "__main__":
    unittest.main()
