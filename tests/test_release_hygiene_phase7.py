"""Phase 7 Tests: Repository Hygiene, Version Sync (v3.0.0), Documentation & CI Workflow Validation."""
from __future__ import annotations

import tomllib
import unittest
from pathlib import Path

import yaml
from fastapi.testclient import TestClient

from backend.main import app


ROOT = Path(__file__).resolve().parent.parent


class TestPhase7ReleaseHygiene(unittest.TestCase):
    def test_required_release_documents_exist(self):
        required = [
            ".gitignore",
            "README.md",
            "USER_MANUAL.md",
            "CHANGELOG.md",
            "RUNBOOK.md",
            "DESIGN.md",
            "LICENSE",
            "CITATION.cff",
            "pyproject.toml",
            "requirements.txt",
            "Dockerfile",
            "docker-compose.yml",
            ".github/workflows/ci.yml",
        ]
        for rel in required:
            self.assertTrue((ROOT / rel).exists(), f"Missing required release file: {rel}")

    def test_version_3_0_0_synchronized_everywhere(self):
        # pyproject.toml
        pyproj = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(pyproj["project"]["version"], "3.0.0")

        # CITATION.cff
        citation = yaml.safe_load((ROOT / "CITATION.cff").read_text(encoding="utf-8"))
        self.assertEqual(citation["version"], "3.0.0")
        self.assertEqual(citation["cff-version"], "1.2.0")
        self.assertEqual(citation["license"], "MIT")

        # FastAPI app & /api/health
        self.assertEqual(app.version, "3.0.0")
        client = TestClient(app)
        resp = client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["version"], "3.0.0")

    def test_no_hackathon_branding_in_docs_or_source(self):
        banned = ("hackathon", "anitab.org", "amd slingshot", "3-minute judge demo")
        check_files = [
            ROOT / "README.md",
            ROOT / "RUNBOOK.md",
            ROOT / "USER_MANUAL.md",
            ROOT / "CHANGELOG.md",
            ROOT / "CITATION.cff",
            ROOT / "pyproject.toml",
        ]
        for path in check_files:
            content = path.read_text(encoding="utf-8").lower()
            for term in banned:
                self.assertNotIn(term, content, f"Found stale branding '{term}' in {path.name}")

    def test_gitignore_excludes_db_env_and_caches(self):
        gi = (ROOT / ".gitignore").read_text(encoding="utf-8")
        for rule in ("*.db", "ironclad.db", ".env", "__pycache__/", "node_modules/"):
            self.assertIn(rule, gi, f"Missing .gitignore rule: {rule}")

    def test_ci_workflow_valid_yaml_with_python_and_node(self):
        wf = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        self.assertIn("jobs", wf)
        steps = wf["jobs"]["test-and-reproduce"]["steps"]
        uses_list = [s.get("uses", "") for s in steps]
        self.assertTrue(any("setup-python" in u for u in uses_list))
        self.assertTrue(any("setup-node" in u for u in uses_list))

    def test_user_manual_documents_all_v3_endpoints(self):
        manual = (ROOT / "USER_MANUAL.md").read_text(encoding="utf-8")
        for ep in (
            "/api/verifiers",
            "/api/bundles/{bundle_id}/sarif",
            "/api/bundles/{bundle_id}/junit",
            "/api/v1/guardrail/chat/completions",
            "/api/analytics/pareto",
            "/api/analytics/multi-trial",
        ):
            self.assertIn(ep, manual, f"Endpoint {ep} missing from USER_MANUAL.md")


if __name__ == "__main__":
    unittest.main()
