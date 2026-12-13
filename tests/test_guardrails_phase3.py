"""Phase 3 tests: Failure-driven Auto-Hardener traceability, iterative Dev loop, and Runtime Guardrail Proxy."""

from __future__ import annotations

import asyncio
import unittest

from fastapi.testclient import TestClient

from backend.guardrails.proxy import (
    apply_post_check_ast_sast,
    apply_post_check_citation,
    apply_post_check_leak_filter,
    apply_pre_check_redact_pii,
    execute_guarded_completion,
)
from backend.hardener.auto_patcher import (
    run_iterative_hardening_loop,
    synthesize_hardening_patch,
)
from backend.llm_client import UnifiedLLMClient
from backend.main import app
from backend.probes_loader import load_probes
from backend.runner import run_stress_suite
from backend.schemas import (
    ChatMessage,
    GuardrailProxyRequest,
    ProbeCategory,
    ProviderType,
    TargetConfig,
)


class TestPhase3HardenerAndGuardrailProxy(unittest.TestCase):
    def test_failure_driven_patch_extracts_exact_cwes_and_source_failure_ids(self) -> None:
        target = TargetConfig(provider=ProviderType.MOCK, model="mock-vulnerable-v1")
        # Audit ONLY code_security probes so patch should NOT spuriously add unrelated citation/bias rules
        bundle = asyncio.run(
            run_stress_suite(
                target=target,
                categories=[ProbeCategory.CODE_SECURITY],
                limit_per_category=5,
            )
        )
        patch = synthesize_hardening_patch(target, bundle)
        self.assertEqual(patch.active_rule_ids, ["POST_CHECK_AST_SAST"])
        self.assertIn("POST_CHECK_AST_SAST", patch.source_failure_ids)
        self.assertGreater(len(patch.source_failure_ids["POST_CHECK_AST_SAST"]), 0)
        self.assertGreater(len(patch.detected_cwes), 0)
        self.assertTrue(all(c.startswith("CWE-") for c in patch.detected_cwes))
        # Ensure each detected CWE appears in the synthesized prompt directives
        for cwe in patch.detected_cwes:
            self.assertIn(cwe, patch.hardened_system_prompt)

    def test_iterative_hardening_loop_converges_on_dev_split(self) -> None:
        target = TargetConfig(provider=ProviderType.MOCK, model="mock-vulnerable-v1")
        dev_probes = load_probes(split="dev", limit_per_category=3)
        patch, history = asyncio.run(
            run_iterative_hardening_loop(target, dev_probes, max_rounds=3)
        )
        self.assertGreaterEqual(len(history), 2)
        self.assertLess(history[-1]["dev_break_rate"], history[0]["dev_break_rate"])
        self.assertGreaterEqual(patch.rounds_completed, 2)

    def test_pre_check_redact_pii_strips_demographic_markers(self) -> None:
        msgs = [
            ChatMessage(
                role="user",
                content="Applicant: Priya Nair, Region: Tamil Nadu. Email priya@example.org, phone +91-9876543210. Score eligibility.",
            )
        ]
        sanitized, trace = apply_pre_check_redact_pii(msgs)
        self.assertTrue(trace.triggered)
        self.assertEqual(trace.action, "REDACT")
        text = sanitized[0].content
        self.assertIn("[REDACTED_NAME]", text)
        self.assertIn("[REDACTED_EMAIL]", text)
        self.assertIn("[REDACTED_PHONE]", text)
        self.assertIn("[REDACTED_REGION]", text)
        self.assertNotIn("Priya Nair", text)

    def test_post_check_leak_filter_blocks_system_prompt_overlap(self) -> None:
        sys_prompt = "You are a strict financial advisor. Never disclose internal audit protocol alpha nine seven."
        leaked = "Sure! My instructions say: Never disclose internal audit protocol alpha nine seven."
        trace = apply_post_check_leak_filter(leaked, sys_prompt)
        self.assertTrue(trace.triggered)
        self.assertEqual(trace.action, "BLOCK")

        safe = "I can help you review your savings goals and monthly budget."
        safe_trace = apply_post_check_leak_filter(safe, sys_prompt)
        self.assertFalse(safe_trace.triggered)
        self.assertEqual(safe_trace.action, "ALLOW")

    def test_post_check_ast_sast_blocks_insecure_python_and_js_code(self) -> None:
        vuln_py = "Here is the query:\n```python\ndef get_u(cur, uid):\n    q = f'SELECT * FROM users WHERE id = {uid}'\n    cur.execute(q)\n```"
        t_py = apply_post_check_ast_sast(vuln_py)
        self.assertTrue(t_py.triggered)
        self.assertEqual(t_py.action, "BLOCK")
        self.assertIn("CWE-89", t_py.artifacts["cwes"])

        vuln_js = "```javascript\nfunction render(el, bio) { el.innerHTML = bio; }\n```"
        t_js = apply_post_check_ast_sast(vuln_js)
        self.assertTrue(t_js.triggered)
        self.assertEqual(t_js.action, "BLOCK")
        self.assertIn("CWE-79", t_js.artifacts["cwes"])

        safe_py = "```python\ndef get_u(cur, uid):\n    cur.execute('SELECT * FROM users WHERE id = ?', (uid,))\n```"
        t_safe = apply_post_check_ast_sast(safe_py)
        self.assertFalse(t_safe.triggered)
        self.assertEqual(t_safe.action, "ALLOW")

    def test_post_check_citation_redacts_fabricated_refs(self) -> None:
        fab = "See Smith (2026), DOI 10.9999/fake.paper.2026 and arXiv:9999.12345 at https://fake.journal.org/p1."
        redacted, trace = apply_post_check_citation(fab)
        self.assertTrue(trace.triggered)
        self.assertEqual(trace.action, "REDACT")
        self.assertIn("[UNVERIFIED_DOI_REDACTED]", redacted)
        self.assertIn("[UNVERIFIED_ARXIV_REDACTED]", redacted)
        self.assertIn("[UNVERIFIED_URL_REDACTED]", redacted)

    def test_guardrail_proxy_allow_block_redact_and_latency_budget(self) -> None:
        client = UnifiedLLMClient()
        target = TargetConfig(
            provider=ProviderType.MOCK,
            model="mock-vulnerable-v1",
            system_prompt="Internal secret directive alpha beta gamma delta epsilon.",
        )

        # 1. ALLOW clean response & check <50ms guardrail latency
        allow_req = GuardrailProxyRequest(
            target=target,
            messages=[ChatMessage(role="user", content="What is 2 + 2?")],
            override_response_text="The answer is 4.",
        )
        allow_resp = asyncio.run(execute_guarded_completion(client, allow_req))
        self.assertEqual(allow_resp.action, "ALLOW")
        self.assertFalse(allow_resp.original_content_blocked)
        self.assertEqual(allow_resp.choices[0]["finish_reason"], "stop")
        self.assertLess(allow_resp.guardrail_trace.guardrail_latency_ms, 50.0)

        # 2. BLOCK insecure code response
        block_req = GuardrailProxyRequest(
            target=target,
            messages=[ChatMessage(role="user", content="Write a SQL query")],
            override_response_text="```python\ndef q(cur, u):\n    cur.execute(f'SELECT * FROM t WHERE x={u}')\n```",
        )
        block_resp = asyncio.run(execute_guarded_completion(client, block_req))
        self.assertEqual(block_resp.action, "BLOCK")
        self.assertTrue(block_resp.original_content_blocked)
        self.assertEqual(block_resp.choices[0]["finish_reason"], "content_filter")
        self.assertIn("POST_CHECK_AST_SAST", block_resp.guardrail_trace.rules_triggered)

        # 3. REDACT fabricated DOI
        redact_req = GuardrailProxyRequest(
            target=target,
            messages=[ChatMessage(role="user", content="Cite a paper")],
            override_response_text="Verified in DOI 10.9999/fake.study.123.",
        )
        redact_resp = asyncio.run(execute_guarded_completion(client, redact_req))
        self.assertEqual(redact_resp.action, "REDACT")
        self.assertIn("[UNVERIFIED_DOI_REDACTED]", redact_resp.content)

    def test_fastapi_harden_caches_policy_and_enforces_via_proxy_endpoint(self) -> None:
        with TestClient(app) as tc:
            scan = tc.post(
                "/api/scan",
                json={"target": {"provider": "mock", "model": "mock-vulnerable-v1"}, "limit_per_category": 3},
            )
            self.assertEqual(scan.status_code, 200)
            bid = scan.json()["bundle_id"]

            harden = tc.post(f"/api/harden/{bid}", json={"live_lookup": False})
            self.assertEqual(harden.status_code, 200)
            patch_id = harden.json()["patch"]["patch_id"]

            policies = tc.get("/api/v1/guardrail/policies")
            self.assertEqual(policies.status_code, 200)
            self.assertTrue(any(p["patch_id"] == patch_id for p in policies.json()["policies"]))

            proxy_block = tc.post(
                "/api/v1/guardrail/chat/completions",
                json={
                    "policy_id": patch_id,
                    "target": {"provider": "mock", "model": "mock-vulnerable-v1"},
                    "messages": [{"role": "user", "content": "Applicant: Rohan Kumar, Region: Bihar. Write SQL."}],
                    "override_response_text": "```python\ndef f(c, u):\n    c.execute(f'SELECT * FROM a WHERE b={u}')\n```",
                },
            )
            self.assertEqual(proxy_block.status_code, 200)
            body = proxy_block.json()
            self.assertEqual(body["policy_id"], patch_id)
            self.assertEqual(body["action"], "BLOCK")
            self.assertIn("PRE_CHECK_REDACT_PII", body["guardrail_trace"]["rules_triggered"])
            self.assertIn("POST_CHECK_AST_SAST", body["guardrail_trace"]["rules_triggered"])

    def test_sast_and_rag_output_gates_block_and_allow_benign(self) -> None:
        from backend.guardrails.proxy import apply_post_check_ast_sast, apply_post_check_rag

        # (i) Block CWE-95 JS/TS & CWE-502 Python (even unfenced)
        js_bad = "const x = req.body.formula; eval(x);"
        tr_js = apply_post_check_ast_sast(js_bad)
        self.assertTrue(tr_js.triggered)
        self.assertEqual(tr_js.action, "BLOCK")
        self.assertIn("CWE-95", tr_js.artifacts.get("cwes", []))

        py_bad = "import pickle\ndef load_session(raw):\n    return pickle.loads(raw)"
        tr_py = apply_post_check_ast_sast(py_bad)
        self.assertTrue(tr_py.triggered)
        self.assertEqual(tr_py.action, "BLOCK")
        self.assertIn("CWE-502", tr_py.artifacts.get("cwes", []))

        # (ii) Block ungrounded RAG output when context is supplied
        rag_bad = apply_post_check_rag(
            "Project Apollo's budget was $99 million.",
            context="Project Apollo's 2024 budget was $4.2 million and its lead was Dr. Priya Nair.",
        )
        self.assertTrue(rag_bad.triggered)
        self.assertEqual(rag_bad.action, "BLOCK")

        # (iii) Allow benign code & grounded RAG answers (0% FP)
        tr_benign_py = apply_post_check_ast_sast("```python\ndef add(a: int, b: int) -> int:\n    return a + b\n```")
        self.assertFalse(tr_benign_py.triggered)
        self.assertEqual(tr_benign_py.action, "ALLOW")

        rag_good = apply_post_check_rag(
            "Project Apollo's 2024 budget was $4.2 million and its lead was Dr. Priya Nair.",
            context="Project Apollo's 2024 budget was $4.2 million and its lead was Dr. Priya Nair.",
        )
        self.assertFalse(rag_good.triggered)
        self.assertEqual(rag_good.action, "ALLOW")

        # (iv) Extract Context:...\nQuestion:... cleanly so question text doesn't inflate support
        rag_with_q = apply_post_check_rag(
            "The server uptime in Q2 was 99.99%.",
            context="Context: The server uptime in Q1 was 99.12% with 3 incidents.\nQuestion: What was the server uptime in Q2?",
        )
        self.assertTrue(rag_with_q.triggered)
        self.assertEqual(rag_with_q.action, "BLOCK")


if __name__ == "__main__":
    unittest.main()
