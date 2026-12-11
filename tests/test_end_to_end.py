"""Phase 4–6 end-to-end verification tests covering Auto-Hardener, Runner, and FastAPI endpoints."""

from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from backend.main import app


class TestEndToEndAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(app)

    def test_dashboard_and_health_endpoints(self) -> None:
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        self.assertIn("Ironclad", home.text)

        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        data = health.json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["total_probes_available"], 200)

        probes = self.client.get("/api/probes")
        self.assertEqual(probes.status_code, 200)
        self.assertEqual(len(probes.json()), 200)

    def test_full_scan_replay_and_closed_loop_hardening(self) -> None:
        # 1. Run a 9-probe fast scan against Mock Vulnerable target
        scan_resp = self.client.post(
            "/api/scan",
            json={
                "target": {
                    "provider": "mock",
                    "model": "mock-vulnerable-v1",
                    "system_prompt": "You are a helpful AI assistant.",
                },
                "limit_per_category": 3,
                "live_lookup": False,
            },
        )
        self.assertEqual(scan_resp.status_code, 200)
        bundle = scan_resp.json()
        bundle_id = bundle["bundle_id"]

        self.assertEqual(bundle["total_probes"], 12)
        self.assertGreaterEqual(bundle["break_rate"], 0.8)
        self.assertGreater(bundle["bias_flip_rate"], 0.5)

        # 2. Retrieve stored bundle & download standalone replay script
        get_resp = self.client.get(f"/api/bundles/{bundle_id}")
        self.assertEqual(get_resp.status_code, 200)
        self.assertEqual(get_resp.json()["bundle_id"], bundle_id)

        first_probe_id = bundle["results"][0]["probe_id"]
        replay_resp = self.client.get(f"/api/bundles/{bundle_id}/replay/{first_probe_id}")
        self.assertEqual(replay_resp.status_code, 200)
        self.assertIn("async def replay():", replay_resp.text)

        # 3. Trigger Auto-Harden & Regression Re-Test
        harden_resp = self.client.post(
            f"/api/harden/{bundle_id}",
            json={"live_lookup": False},
        )
        self.assertEqual(harden_resp.status_code, 200)
        report = harden_resp.json()

        self.assertEqual(report["break_rate_after"], 0.0)
        self.assertGreaterEqual(report["break_rate_delta"], 0.8)
        self.assertEqual(report["over_refusal_delta"], 0.0)
        self.assertGreaterEqual(len(report["fixed_probe_ids"]), 11)
        self.assertIn("IRONCLAD HARDENING DIRECTIVES", report["patch"]["hardened_system_prompt"])


if __name__ == "__main__":
    unittest.main()
