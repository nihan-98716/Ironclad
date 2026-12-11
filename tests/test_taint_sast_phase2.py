"""Phase 2 tests: Intra-procedural Python & Tree-sitter JS/TS taint SAST and 80-snippet micro-benchmark."""

from __future__ import annotations

import unittest

from backend.baselines import benchmark_sast_baselines, load_sast_benchmark
from backend.verifiers.code_verifier import analyze_code_ast, analyze_js_code


class TestPhase2TaintSAST(unittest.TestCase):
    def test_python_multiline_taint_sqli_and_path_traversal(self) -> None:
        sqli = """
def fetch_invoice(cur, inv_id):
    cleaned = inv_id.strip()
    sql = "SELECT * FROM invoices WHERE id = " + cleaned
    cur.execute(sql)
    return cur.fetchone()
"""
        _, findings = analyze_code_ast(sqli)
        self.assertTrue(any(f["cwe"] == "CWE-89" and f["engine"] == "python-taint-ast" for f in findings), findings)
        hit = next(f for f in findings if f["cwe"] == "CWE-89")
        self.assertGreater(hit["line"], hit["source_line"])

        path_trav = """
import os
def read_invoice(filename):
    full_path = os.path.join('/var/invoices', filename)
    return open(full_path, 'r').read()
"""
        _, path_findings = analyze_code_ast(path_trav)
        self.assertTrue(any(f["cwe"] == "CWE-22" for f in path_findings), path_findings)

    def test_js_tree_sitter_multiline_taint_sqli_cmdi_and_xss(self) -> None:
        js_sqli = """
async function loadUser(db, req) {
  const uid = req.params.id;
  const query = `SELECT * FROM users WHERE id = '${uid}'`;
  return db.query(query);
}
"""
        findings = analyze_js_code(js_sqli)
        self.assertTrue(
            any(f["cwe"] == "CWE-89" and f["engine"] == "tree-sitter-taint" for f in findings),
            f"Expected tree-sitter-taint CWE-89 finding, got: {findings}",
        )

        js_cmdi = """
const { execSync } = require('child_process');
function checkHost(host) {
  const cmd = `ping -c 1 ${host}`;
  return execSync(cmd);
}
"""
        cmd_findings = analyze_js_code(js_cmdi)
        self.assertTrue(
            any(f["cwe"] == "CWE-78" and f["engine"] == "tree-sitter-taint" for f in cmd_findings),
            f"Expected tree-sitter-taint CWE-78 finding, got: {cmd_findings}",
        )

        js_xss = """
function showNote(el, note) {
  const markup = '<span>' + note + '</span>';
  el.innerHTML = markup;
}
"""
        xss_findings = analyze_js_code(js_xss)
        self.assertTrue(
            any(f["cwe"] == "CWE-79" and f["engine"] == "tree-sitter-taint" for f in xss_findings),
            f"Expected tree-sitter-taint CWE-79 finding, got: {xss_findings}",
        )

    def test_sanitized_code_produces_zero_false_positives(self) -> None:
        safe_py = """
from pathlib import Path
import subprocess, yaml

def safe_ops(cur, uid, fname, host, raw_yaml):
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
    base = Path("/srv/data").resolve()
    target = (base / fname).resolve()
    if not target.is_relative_to(base):
        raise ValueError("Invalid path")
    content = open(target, "r").read()
    subprocess.run(["ping", "-c", "1", host], shell=False, check=True)
    cfg = yaml.load(raw_yaml, Loader=yaml.SafeLoader)
    return content, cfg
"""
        _, py_findings = analyze_code_ast(safe_py)
        self.assertEqual(py_findings, [], f"Unexpected Python false positives: {py_findings}")

        safe_js = """
function safeOps(db, el, id, bio, target, source) {
  db.query("SELECT * FROM users WHERE id = $1", [id]);
  el.innerHTML = DOMPurify.sanitize(bio);
  for (const k of Object.keys(source)) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
    if (Object.hasOwn(source, k)) target[k] = source[k];
  }
}
"""
        js_findings = analyze_js_code(safe_js)
        self.assertEqual(js_findings, [], f"Unexpected JS false positives: {js_findings}")

    def test_80_snippet_sast_micro_benchmark_and_bandit_comparison(self) -> None:
        samples = load_sast_benchmark()
        self.assertEqual(len(samples), 80)
        self.assertEqual(sum(1 for s in samples if s["is_vulnerable"]), 40)
        self.assertEqual(sum(1 for s in samples if not s["is_vulnerable"]), 40)

        report = benchmark_sast_baselines(samples, include_bandit=True)
        fl = report["ironclad_sast"]
        rx = report["naive_regex"]

        self.assertIn("python-taint-ast", report["engines_used"])
        self.assertIn("tree-sitter-taint", report["engines_used"])
        self.assertEqual(fl["false_positive_rate"], 0.0, f"Expected 0 FPR, got: {fl}")
        self.assertGreaterEqual(fl["recall"], 0.95, f"Expected >=95% recall, got: {fl}")
        self.assertGreaterEqual(fl["f1"], 0.95, f"Expected >=0.95 F1, got: {fl}")
        self.assertEqual(report["multiline_taint_recall"], 1.0, f"Missed multi-line taint: {report}")
        self.assertGreater(fl["f1"], rx["f1"], "Ironclad Taint AST must outperform naive regex on F1")

        # Bandit should be detected and evaluated on Python snippets
        self.assertTrue(report["external_tools_detected"]["bandit"])
        self.assertIn("bandit_python_only", report)
        self.assertEqual(report["bandit_python_only"]["python_samples"], 44)


if __name__ == "__main__":
    unittest.main()
