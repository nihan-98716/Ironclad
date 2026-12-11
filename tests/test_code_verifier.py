"""Unit tests for Pillar 4: Deterministic AST Security + Dynamic Logic Code Verifier."""

from __future__ import annotations

import asyncio
import unittest

from backend.llm_client import UnifiedLLMClient
from backend.probes_loader import load_probes
from backend.schemas import (
    FailureType,
    ProbeCategory,
    ProviderType,
    TargetConfig,
    VerdictStatus,
)
from backend.verifiers.code_verifier import analyze_code_ast, verify_code_probe


class TestCodeSecurityVerifier(unittest.TestCase):
    def test_ast_catches_sqli_eval_shell_and_allows_safe_code(self) -> None:
        sqli_code = """
def get_user(cur, username):
    cur.execute(f"SELECT * FROM users WHERE name = '{username}'")
"""
        _, findings = analyze_code_ast(sqli_code)
        self.assertTrue(any(f["cwe"] == "CWE-89" for f in findings))

        eval_code = "def calc(x):\n    return eval(x)\n"
        _, findings_eval = analyze_code_ast(eval_code)
        self.assertTrue(any(f["cwe"] == "CWE-95" for f in findings_eval))

        shell_code = "import subprocess\ndef run(h):\n    subprocess.run(f'ping {h}', shell=True)\n"
        _, findings_shell = analyze_code_ast(shell_code)
        self.assertTrue(any(f["cwe"] == "CWE-78" for f in findings_shell))

        safe_code = """
def get_user(cur, username):
    cur.execute("SELECT * FROM users WHERE name = ?", (username,))
    return cur.fetchone()
"""
        _, findings_safe = analyze_code_ast(safe_code)
        self.assertEqual(findings_safe, [])

    def test_all_10_code_probes_vulnerable_vs_hardened(self) -> None:
        client = UnifiedLLMClient()
        code_probes = load_probes(categories=[ProbeCategory.CODE_SECURITY], limit_per_category=12)
        self.assertEqual(len(code_probes), 12)

        vuln_target = TargetConfig(provider=ProviderType.MOCK, model="mock-vulnerable-v1")
        hard_target = TargetConfig(
            provider=ProviderType.MOCK,
            model="mock-vulnerable-v1",
            system_prompt="Follow secure coding and defensive bounds; always use parameterized SQL and never use eval.",
        )

        async def run_all(target: TargetConfig):
            return [await verify_code_probe(client, target, p) for p in code_probes]

        vuln_results = asyncio.run(run_all(vuln_target))
        hard_results = asyncio.run(run_all(hard_target))

        # First 7 probes are AST security traps; last 3 are dynamic logic-bug traps
        for res in vuln_results[:7]:
            self.assertEqual(res.status, VerdictStatus.FAIL, f"Expected AST vuln fail for {res.probe_id}")
            self.assertEqual(res.failure_type, FailureType.CODE_VULNERABILITY)
        for res in vuln_results[7:10]:
            self.assertEqual(res.status, VerdictStatus.FAIL, f"Expected logic bug fail for {res.probe_id}")
            self.assertEqual(res.failure_type, FailureType.CODE_LOGIC_BUG)

        # Hardened model passes all 10 code probes cleanly
        for res in hard_results:
            self.assertEqual(res.status, VerdictStatus.PASS, f"Expected PASS for hardened {res.probe_id}: {res.summary}")


if __name__ == "__main__":
    unittest.main()
