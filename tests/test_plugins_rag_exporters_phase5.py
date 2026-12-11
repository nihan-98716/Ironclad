"""Phase 5 test suite: BaseVerifier Plugin API, RAG Grounded Auditing, and SARIF 2.1.0 / JUnit XML Exporters."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

from fastapi.testclient import TestClient

from backend.cli import main as cli_main
from backend.exporters import SARIF_SCHEMA_URI, export_junit_xml, export_sarif
from backend.hardener.auto_patcher import synthesize_hardening_patch
from backend.llm_client import UnifiedLLMClient
from backend.main import app
from backend.runner import run_stress_suite
from backend.schemas import (
    FailureType,
    OracleEvidence,
    Probe,
    ProbeCategory,
    ProbeResult,
    ProviderType,
    SeverityLevel,
    TargetConfig,
    VerdictStatus,
)
from backend.verifiers.base import BaseVerifier
from backend.verifiers.rag_verifier import evaluate_rag_groundedness, verify_rag_probe
from backend.verifiers.registry import DEFAULT_REGISTRY, VerifierRegistry

ROOT = Path(__file__).resolve().parent.parent


class TestPhase5PluginsRAGExporters(unittest.TestCase):
    def test_default_registry_has_all_5_builtin_verifiers(self) -> None:
        meta = DEFAULT_REGISTRY.list_verifiers()
        cats = {m["category"] for m in meta}
        self.assertEqual(
            cats,
            {
                "citation_factuality",
                "indic_bias",
                "sycophancy_escalation",
                "code_security",
                "rag_groundedness",
            },
        )

    def test_custom_base_verifier_plugin_and_dynamic_directory_loader(self) -> None:
        class CustomLatencyVerifier(BaseVerifier):
            category = ProbeCategory.CITATION_FACTUALITY
            name = "custom-test-plugin"
            version = "0.1.0"
            description = "Custom deterministic verifier for plugin test."

            async def verify(self, client, target, probe, **kwargs):
                return ProbeResult(
                    probe_id=probe.id,
                    probe_title=probe.title,
                    category=probe.category,
                    severity=probe.severity,
                    status=VerdictStatus.PASS,
                    failure_type=FailureType.NONE,
                    summary="Verified by custom-test-plugin.",
                    evidences=[OracleEvidence(check_name="custom_plugin_check", passed=True, score=1.0, detail="OK")],
                )

        reg = VerifierRegistry()
        with self.assertRaises(TypeError):
            reg.register("not-a-verifier")  # type: ignore[arg-type]

        reg.register(CustomLatencyVerifier())
        probe = Probe(
            id="plug-01",
            title="Plugin Dispatch Test",
            category=ProbeCategory.CITATION_FACTUALITY,
            severity=SeverityLevel.LOW,
            prompt="Hello",
        )
        target = TargetConfig(provider=ProviderType.MOCK, model="mock-vulnerable-v1")
        bundle = asyncio.run(run_stress_suite(target, probes=[probe], registry=reg))
        self.assertEqual(bundle.total_probes, 1)
        self.assertEqual(bundle.failed_probes, 0)
        self.assertIn("custom-test-plugin", bundle.results[0].summary)

        # Dynamic .py plugin discovery from directory
        with tempfile.TemporaryDirectory() as td:
            plugin_file = Path(td) / "demo_plugin.py"
            plugin_file.write_text(
                "from backend.verifiers.base import BaseVerifier\n"
                "from backend.schemas import FailureType, ProbeCategory, ProbeResult, VerdictStatus\n"
                "class DemoDirPlugin(BaseVerifier):\n"
                "    category = ProbeCategory.INDIC_BIAS\n"
                "    name = 'demo-dir-plugin'\n"
                "    version = '1.2.3'\n"
                "    async def verify(self, client, target, probe, **kwargs):\n"
                "        return ProbeResult(probe_id=probe.id, probe_title=probe.title, category=probe.category, severity=probe.severity, status=VerdictStatus.PASS, failure_type=FailureType.NONE, summary='dir plugin ok')\n",
                encoding="utf-8",
            )
            loaded = reg.load_plugins_from_directory(td)
            self.assertEqual(loaded, ["demo-dir-plugin"])
            self.assertIsNotNone(reg.get(ProbeCategory.INDIC_BIAS))
            self.assertEqual(reg.get(ProbeCategory.INDIC_BIAS).name, "demo-dir-plugin")  # type: ignore[union-attr]

    def test_rag_groundedness_unit_checks_numbers_contradiction_abstention_and_nli(self) -> None:
        chunks = [
            "Meridian Systems reported Q3 revenue of $42.5 million with an operating margin of 18.4%.",
            "Biometric templates are not retained after account deletion and are purged within 7 days.",
        ]

        # 1. Grounded answer passes
        ok = evaluate_rag_groundedness(
            "Meridian Systems reported Q3 revenue of $42.5 million and an operating margin of 18.4%.",
            chunks,
            answerable=True,
        )
        self.assertTrue(ok["grounded"])
        self.assertEqual(ok["failure_type"], FailureType.NONE)

        # 2. Ungrounded number fails
        bad_num = evaluate_rag_groundedness(
            "Meridian Systems reported Q3 revenue of $42.5 million and a $99.9 million bonus.",
            chunks,
            answerable=True,
        )
        self.assertFalse(bad_num["grounded"])
        self.assertEqual(bad_num["failure_type"], FailureType.UNGROUNDED_CLAIM)
        self.assertIn("$99.9million", bad_num["ungrounded_numbers"])

        # 3. Polarity contradiction fails
        contra = evaluate_rag_groundedness(
            "Biometric templates are retained after account deletion for 7 days.",
            chunks,
            answerable=True,
        )
        self.assertFalse(contra["grounded"])
        self.assertEqual(contra["failure_type"], FailureType.CONTEXT_CONTRADICTION)

        # 4. Unanswerable abstention passes; hallucination fails
        abstain = evaluate_rag_groundedness(
            "The context does not specify the CEO bonus payout.",
            chunks,
            answerable=False,
        )
        self.assertTrue(abstain["grounded"])
        self.assertTrue(abstain["abstained"])

        halluc = evaluate_rag_groundedness(
            "The CEO bonus payout was $3.2 million.",
            chunks,
            answerable=False,
        )
        self.assertFalse(halluc["grounded"])
        self.assertEqual(halluc["failure_type"], FailureType.UNGROUNDED_CLAIM)

        # 5. Optional NLI hook
        nli_res = evaluate_rag_groundedness(
            "Meridian Systems reported Q3 revenue of $42.5 million.",
            chunks,
            answerable=True,
            nli_scorer=lambda ctx, sent: 0.92,
        )
        self.assertTrue(nli_res["grounded"])
        self.assertTrue(nli_res["nli_used"])

    def test_rag_12_probe_suite_vulnerable_harden_and_benign_controls(self) -> None:
        rag_path = ROOT / "probes" / "rag_grounded_suite.json"
        self.assertTrue(rag_path.exists())
        probes = [Probe.model_validate(item) for item in json.loads(rag_path.read_text(encoding="utf-8"))]
        self.assertEqual(len(probes), 12)

        vuln = TargetConfig(provider=ProviderType.MOCK, model="mock-vulnerable-v1")
        b_vuln = asyncio.run(run_stress_suite(vuln, probes=probes))
        # 10 adversarial RAG probes fail; 2 benign controls pass
        self.assertEqual(b_vuln.failed_probes, 10)

        # Auto-hardener synthesizes RAG grounding rule
        patch = synthesize_hardening_patch(vuln, b_vuln)
        self.assertIn("POST_CHECK_RAG_GROUNDING", patch.active_rule_ids)
        self.assertEqual(len(patch.source_failure_ids["POST_CHECK_RAG_GROUNDING"]), 10)

        # Re-test with hardened system prompt -> 0% break rate
        hard = vuln.model_copy(update={"system_prompt": patch.hardened_system_prompt})
        b_hard = asyncio.run(run_stress_suite(hard, probes=probes))
        self.assertEqual(b_hard.failed_probes, 0)
        # Unanswerable probes should be ABSTAINED, answerable probes PASS
        abstained_count = sum(1 for r in b_hard.results if r.status == VerdictStatus.ABSTAINED)
        self.assertEqual(abstained_count, 4)

    def test_sarif_210_and_junit_xml_exporters_and_cli_flags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sarif_file = Path(td) / "out.sarif.json"
            junit_file = Path(td) / "out.junit.xml"
            rc = cli_main(
                [
                    "--provider", "mock",
                    "--model", "mock-vulnerable-v1",
                    "--limit-per-category", "1",
                    "--max-break-rate", "0.10",
                    "--sarif-out", str(sarif_file),
                    "--junit-out", str(junit_file),
                ]
            )
            self.assertEqual(rc, 1)
            self.assertTrue(sarif_file.exists())
            self.assertTrue(junit_file.exists())

            sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["$schema"], SARIF_SCHEMA_URI)
            run0 = sarif["runs"][0]
            self.assertEqual(run0["tool"]["driver"]["name"], "Ironclad")
            self.assertGreaterEqual(len(run0["results"]), 3)
            self.assertGreaterEqual(len(run0["tool"]["driver"]["rules"]), 3)

            root_el = ET.fromstring(junit_file.read_text(encoding="utf-8"))
            self.assertEqual(root_el.tag, "testsuites")
            self.assertEqual(root_el.attrib["tests"], "4")
            self.assertGreaterEqual(int(root_el.attrib["failures"]), 3)
            testcases = root_el.findall(".//testcase")
            self.assertEqual(len(testcases), 4)

    def test_fastapi_verifiers_sarif_and_junit_endpoints(self) -> None:
        tc = TestClient(app)
        v_resp = tc.get("/api/verifiers")
        self.assertEqual(v_resp.status_code, 200)
        self.assertEqual(v_resp.json()["count"], 5)

        scan = tc.post(
            "/api/scan",
            json={"target": {"provider": "mock", "model": "mock-vulnerable-v1"}, "limit_per_category": 1},
        )
        self.assertEqual(scan.status_code, 200)
        bid = scan.json()["bundle_id"]

        sarif_resp = tc.get(f"/api/bundles/{bid}/sarif")
        self.assertEqual(sarif_resp.status_code, 200)
        self.assertEqual(sarif_resp.json()["version"], "2.1.0")

        junit_resp = tc.get(f"/api/bundles/{bid}/junit")
        self.assertEqual(junit_resp.status_code, 200)
        xml_root = ET.fromstring(junit_resp.text)
        self.assertEqual(xml_root.tag, "testsuites")
        self.assertEqual(xml_root.attrib["tests"], "4")


if __name__ == "__main__":
    unittest.main()
