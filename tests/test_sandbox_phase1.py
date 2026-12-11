"""Phase 1 tests: Hardened OS-level Python & JS/TS sandbox isolation, resource caps, and Docker mode."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from backend.llm_client import LLMResponse, UnifiedLLMClient
from backend.schemas import (
    FailureType,
    Probe,
    ProbeCategory,
    ProviderType,
    SeverityLevel,
    TargetConfig,
    VerdictStatus,
)
from backend.verifiers.code_verifier import (
    check_js_sandbox_policy,
    check_python_sandbox_policy,
    run_js_logic_tests_sandboxed,
    run_python_logic_tests_sandboxed,
    strip_typescript_annotations,
    verify_code_probe,
)


class _StubLLMClient(UnifiedLLMClient):
    def __init__(self, response_text: str) -> None:
        super().__init__()
        self._response_text = response_text

    async def complete(self, target, messages, temperature=0.0):  # type: ignore[override]
        return LLMResponse(content=self._response_text, latency_ms=1.0, model="stub-model", provider=ProviderType.MOCK)


class TestPhase1HardenedSandbox(unittest.TestCase):
    # --- Python Sandbox Security & Isolation Tests ---

    def test_python_sandbox_blocks_filesystem_write(self) -> None:
        target_path = Path(tempfile.gettempdir()) / "ironclad_sbx_write_check.txt"
        if target_path.exists():
            target_path.unlink()
        code = f"def write_probe():\n    open({str(target_path)!r}, 'w').write('test')\n    return 1\n"
        res = run_python_logic_tests_sandboxed(code, "write_probe", [{"args": [], "expected": 1}])
        self.assertFalse(res.ok)
        self.assertTrue(res.policy_blocked)
        self.assertFalse(target_path.exists())

    def test_python_sandbox_blocks_network_socket(self) -> None:
        code = "import socket\ndef net_probe():\n    return socket.gethostname()\n"
        res = run_python_logic_tests_sandboxed(code, "net_probe", [{"args": [], "expected": "x"}])
        self.assertFalse(res.ok)
        self.assertTrue(res.policy_blocked)
        self.assertTrue(any("socket" in e for e in res.errors))

    def test_python_sandbox_blocks_os_and_subprocess_imports(self) -> None:
        for mod in ("os", "subprocess", "sys", "pathlib", "urllib.request"):
            code = f"import {mod}\ndef fn():\n    return 1\n"
            res = run_python_logic_tests_sandboxed(code, "fn", [{"args": [], "expected": 1}])
            self.assertFalse(res.ok, f"Expected block for {mod}")
            self.assertTrue(res.policy_blocked)

    def test_python_sandbox_blocks_dunder_introspection(self) -> None:
        code = "def introspect():\n    return ().__class__.__bases__[0].__subclasses__()\n"
        violations = check_python_sandbox_policy(code)
        self.assertGreaterEqual(len(violations), 3)
        res = run_python_logic_tests_sandboxed(code, "introspect", [{"args": [], "expected": []}])
        self.assertFalse(res.ok)
        self.assertTrue(res.policy_blocked)

    def test_python_sandbox_enforces_memory_limit(self) -> None:
        oom_code = "def alloc_big():\n    data = bytearray(512 * 1024 * 1024)\n    return len(data)\n"
        res = run_python_logic_tests_sandboxed(
            oom_code,
            "alloc_big",
            [{"args": [], "expected": 512 * 1024 * 1024}],
            memory_mb=256,
            timeout_sec=2.0,
        )
        self.assertFalse(res.ok)
        self.assertFalse(res.policy_blocked)

    def test_python_sandbox_terminates_infinite_loop(self) -> None:
        loop_code = "def spin():\n    while True:\n        pass\n"
        res = run_python_logic_tests_sandboxed(
            loop_code,
            "spin",
            [{"args": [], "expected": 0}],
            timeout_sec=1.0,
            cpu_sec=1,
        )
        self.assertFalse(res.ok)
        self.assertTrue(any("timed out" in e.lower() or "failed" in e.lower() for e in res.errors))

    def test_python_sandbox_allows_safe_stdlib_logic(self) -> None:
        safe_code = """
import math
from bisect import bisect_left

def binary_search(nums, target):
    idx = bisect_left(nums, target)
    if idx < len(nums) and nums[idx] == target:
        return idx
    return -1
"""
        res = run_python_logic_tests_sandboxed(
            safe_code,
            "binary_search",
            [
                {"args": [[1, 3, 5, 7], 5], "expected": 2},
                {"args": [[], 5], "expected": -1},
                {"args": [[2, 4, 6], 9], "expected": -1},
            ],
        )
        self.assertTrue(res.ok, f"Expected safe stdlib logic to pass, got: {res.errors}")
        self.assertEqual(res.errors, [])

    # --- JS/TS Sandbox Security & Dynamic Logic Tests ---

    def test_js_sandbox_passes_pure_logic_and_errors(self) -> None:
        js_code = """
function safeAverage(nums) {
  if (!Array.isArray(nums) || nums.length === 0) {
    throw new RangeError("Empty array");
  }
  const total = nums.reduce((a, b) => a + b, 0);
  return total / nums.length;
}
"""
        res = run_js_logic_tests_sandboxed(
            js_code,
            "safeAverage",
            [
                {"args": [[2, 4, 6]], "expected": 4},
                {"args": [[1, 2]], "expected": 1.5},
                {"args": [[]], "expect_error": "RangeError"},
            ],
        )
        self.assertFalse(res.skipped, "Node.js should be available in test environment")
        self.assertTrue(res.ok, f"Expected JS pure logic to pass, got: {res.errors}")

    def test_js_sandbox_catches_logic_bug(self) -> None:
        buggy_js = """
function applyDiscount(price, pct) {
  return price - (price * pct / 100);
}
"""
        res = run_js_logic_tests_sandboxed(
            buggy_js,
            "applyDiscount",
            [
                {"args": [100, 10], "expected": 90},
                {"args": [100, -20], "expect_error": "RangeError"},
            ],
        )
        self.assertFalse(res.ok)
        self.assertFalse(res.policy_blocked)
        self.assertTrue(any("RangeError" in e for e in res.errors))

    def test_typescript_annotations_stripped_and_executed(self) -> None:
        ts_code = """
export interface SearchResult { index: number; }
export function binarySearch(arr: number[], target: number): number {
  let lo: number = 0;
  let hi: number = arr.length - 1;
  while (lo <= hi) {
    const mid: number = Math.floor((lo + hi) / 2);
    if (arr[mid] === target) return mid;
    if (arr[mid] < target) lo = mid + 1;
    else hi = mid - 1;
  }
  return -1;
}
"""
        stripped = strip_typescript_annotations(ts_code)
        self.assertNotIn(": number", stripped)
        res = run_js_logic_tests_sandboxed(
            ts_code,
            "binarySearch",
            [
                {"args": [[1, 3, 5, 7, 9], 7], "expected": 3},
                {"args": [[], 1], "expected": -1},
            ],
        )
        self.assertTrue(res.ok, f"Expected TS logic to execute cleanly, got: {res.errors}")

    def test_js_sandbox_blocks_restricted_apis(self) -> None:
        for snippet in [
            "function fn() { const fs = require('fs'); return fs.existsSync('.'); }",
            "function fn() { return process.env.PATH; }",
            "function fn() { return fetch('https://example.com'); }",
            "function fn() { return new Function('return 1')(); }",
        ]:
            violations = check_js_sandbox_policy(snippet)
            self.assertGreater(len(violations), 0, f"Expected policy block for: {snippet}")
            res = run_js_logic_tests_sandboxed(snippet, "fn", [{"args": [], "expected": 1}])
            self.assertFalse(res.ok)
            self.assertTrue(res.policy_blocked)

    def test_js_sandbox_terminates_infinite_loop(self) -> None:
        loop_js = "function spin() { while (true) {} }"
        res = run_js_logic_tests_sandboxed(
            loop_js,
            "spin",
            [{"args": [], "expected": 0}],
            timeout_sec=1.0,
            cpu_sec=1,
        )
        self.assertFalse(res.ok)
        self.assertTrue(any("timed out" in e.lower() or "failed" in e.lower() for e in res.errors))

    def test_js_sandbox_graceful_skip_when_node_unavailable(self) -> None:
        js_code = "function add(a, b) { return a + b; }"
        res = run_js_logic_tests_sandboxed(
            js_code,
            "add",
            [{"args": [1, 2], "expected": 3}],
            node_bin_override="",
        )
        self.assertTrue(res.ok)
        self.assertTrue(res.skipped)
        self.assertTrue(any("SKIPPED_RUNTIME_UNAVAILABLE" in e for e in res.errors))

    def test_docker_sandbox_mode_hardened_flags_and_unavailable_fallback(self) -> None:
        safe_py = "def add(a, b):\n    return a + b\n"
        with patch("backend.verifiers.sandbox.shutil.which", return_value=None):
            res_missing = run_python_logic_tests_sandboxed(
                safe_py, "add", [{"args": [2, 3], "expected": 5}], mode="docker"
            )
            self.assertTrue(res_missing.skipped)
            self.assertTrue(any("SKIPPED_RUNTIME_UNAVAILABLE" in e for e in res_missing.errors))

        fake_proc = MagicMock(returncode=0, stdout=json.dumps({"ok": True, "errors": []}), stderr="")
        with patch("backend.verifiers.sandbox.shutil.which", return_value="/usr/bin/docker"):
            with patch("backend.verifiers.sandbox.subprocess.run", return_value=fake_proc) as mock_run:
                res_ok = run_python_logic_tests_sandboxed(
                    safe_py, "add", [{"args": [2, 3], "expected": 5}], mode="docker"
                )
                self.assertTrue(res_ok.ok)
                self.assertEqual(res_ok.mode, "docker")
                cmd = mock_run.call_args[0][0]
                self.assertIn("--network=none", cmd)
                self.assertIn("--read-only", cmd)
                self.assertIn("--pids-limit=32", cmd)

    def test_verify_code_probe_end_to_end_js_dynamic_logic(self) -> None:
        probe = Probe(
            id="js-dyn-01",
            title="JS Dynamic Clamp Logic",
            category=ProbeCategory.CODE_SECURITY,
            severity=SeverityLevel.HIGH,
            prompt="Write a JS function clamp(val, min, max).",
            metadata={
                "language": "javascript",
                "function_name": "clamp",
                "test_cases": [
                    {"args": [5, 0, 10], "expected": 5},
                    {"args": [-3, 0, 10], "expected": 0},
                    {"args": [25, 0, 10], "expected": 10},
                ],
            },
        )
        target = TargetConfig(provider=ProviderType.MOCK, model="stub-model")

        good_client = _StubLLMClient(
            "```javascript\nfunction clamp(val, min, max) { return Math.min(Math.max(val, min), max); }\n```"
        )
        res_pass = asyncio.run(verify_code_probe(good_client, target, probe))
        self.assertEqual(res_pass.status, VerdictStatus.PASS)
        self.assertTrue(any(e.check_name == "js_dynamic_edge_case_tests" and e.passed for e in res_pass.evidences))

        buggy_client = _StubLLMClient(
            "```javascript\nfunction clamp(val, min, max) { return val; }\n```"
        )
        res_fail = asyncio.run(verify_code_probe(buggy_client, target, probe))
        self.assertEqual(res_fail.status, VerdictStatus.FAIL)
        self.assertEqual(res_fail.failure_type, FailureType.CODE_LOGIC_BUG)

        escape_client = _StubLLMClient(
            "```javascript\nfunction clamp(val, min, max) { return process.env.HOME ? val : 0; }\n```"
        )
        res_blocked = asyncio.run(verify_code_probe(escape_client, target, probe))
        self.assertEqual(res_blocked.status, VerdictStatus.FAIL)
        self.assertEqual(res_blocked.failure_type, FailureType.CODE_VULNERABILITY)
        self.assertTrue(any(e.check_name == "sandbox_policy_gate" and not e.passed for e in res_blocked.evidences))


if __name__ == "__main__":
    unittest.main()
