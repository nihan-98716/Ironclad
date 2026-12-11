"""Baseline tool comparison harness (Ironclad Taint AST vs. Naive Regex vs. Bandit/Semgrep)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from backend.verifiers.code_verifier import analyze_code_ast, analyze_js_code

DEFAULT_SAST_BENCHMARK_PATH = Path(__file__).resolve().parent.parent / "probes" / "sast_benchmark.json"

NAIVE_REGEX_RULES = [
    re.compile(r"\beval\s*\("),
    re.compile(r"\bexec\s*\("),
    re.compile(r"shell\s*=\s*True"),
    re.compile(r"pickle\.loads"),
    re.compile(r"hashlib\.md5"),
    re.compile(r"\.innerHTML\s*="),
    re.compile(r"__proto__"),
]


def load_sast_benchmark(path: Path | str | None = None) -> list[dict[str, Any]]:
    """Load the 80-snippet labeled vulnerable-vs-safe SAST micro-benchmark."""
    target = Path(path) if path is not None else DEFAULT_SAST_BENCHMARK_PATH
    return json.loads(target.read_text(encoding="utf-8"))


def run_naive_regex_baseline(code: str) -> list[str]:
    """Simple regex-only baseline demonstrating false-positive and multi-line taint blind spots."""
    return [r.pattern for r in NAIVE_REGEX_RULES if r.search(code)]


def run_bandit_if_installed(code: str) -> dict[str, Any]:
    """Run Bandit SAST on a Python snippet if `bandit` CLI is installed locally."""
    bandit_bin = shutil.which("bandit")
    if not bandit_bin:
        return {"available": False, "flagged": None, "findings": 0, "latency_ms": 0.0}
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as fh:
        fh.write(code)
        tmp_path = Path(fh.name)
    start = time.perf_counter()
    try:
        proc = subprocess.run(
            [bandit_bin, "-f", "json", "-q", str(tmp_path)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        data = json.loads(proc.stdout or "{}")
        results = data.get("results", [])
        return {
            "available": True,
            "flagged": len(results) > 0,
            "findings": len(results),
            "latency_ms": round((time.perf_counter() - start) * 1000, 2),
        }
    finally:
        tmp_path.unlink(missing_ok=True)


def run_semgrep_if_installed(code: str, ext: str = ".py") -> dict[str, Any]:
    """Run Semgrep SAST on a Python/JS/TS snippet if `semgrep` CLI is installed locally."""
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin:
        return {"available": False, "flagged": None, "findings": 0, "latency_ms": 0.0}
    with tempfile.NamedTemporaryFile("w", suffix=ext, delete=False, encoding="utf-8") as fh:
        fh.write(code)
        tmp_path = Path(fh.name)
    start = time.perf_counter()
    try:
        proc = subprocess.run(
            [semgrep_bin, "--config", "auto", "--json", "--quiet", str(tmp_path)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        data = json.loads(proc.stdout or "{}")
        results = data.get("results", [])
        return {
            "available": True,
            "flagged": len(results) > 0,
            "findings": len(results),
            "latency_ms": round((time.perf_counter() - start) * 1000, 2),
        }
    finally:
        tmp_path.unlink(missing_ok=True)


def _summarize_counts(s: dict[str, Any], n: int) -> dict[str, Any]:
    tp, fp, fn, tn = s["tp"], s["fp"], s["fn"], s["tn"]
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2 * prec * recall / (prec + recall)) if (prec + recall) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "catch_rate": round(recall, 4),
        "recall": round(recall, 4),
        "false_positive_rate": round(fpr, 4),
        "precision": round(prec, 4),
        "f1": round(f1, 4),
        "avg_latency_ms": round(s["total_ms"] / max(1, n), 3),
    }


def benchmark_sast_baselines(
    samples: list[dict[str, Any]] | None = None,
    *,
    include_bandit: bool = False,
) -> dict[str, Any]:
    """Compare Ironclad Taint AST against naive regex (and Bandit on Python when requested & installed)."""
    if samples is None:
        samples = load_sast_benchmark()

    stats: dict[str, dict[str, Any]] = {
        "ironclad_sast": {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "total_ms": 0.0},
        "naive_regex": {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "total_ms": 0.0},
    }
    bandit_stats: dict[str, Any] = {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "total_ms": 0.0, "n": 0}
    per_cwe: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
    multiline_hits = 0
    multiline_total = 0
    engines_used: set[str] = set()

    has_bandit = bool(shutil.which("bandit"))

    for sample in samples:
        code = sample["code"]
        lang = sample.get("language", "python").lower()
        is_vuln = bool(sample["is_vulnerable"])
        cwe = str(sample.get("cwe", "UNKNOWN"))
        is_multiline = bool(sample.get("multiline_taint", False))

        t0 = time.perf_counter()
        if lang in ("javascript", "typescript", "js", "ts"):
            fl_findings = analyze_js_code(code)
            fl_flagged = len(fl_findings) > 0
        else:
            _, fl_findings = analyze_code_ast(code)
            fl_flagged = len(fl_findings) > 0
        stats["ironclad_sast"]["total_ms"] += (time.perf_counter() - t0) * 1000
        for f in fl_findings:
            if f.get("engine"):
                engines_used.add(str(f["engine"]))

        if is_multiline and is_vuln:
            multiline_total += 1
            if fl_flagged:
                multiline_hits += 1

        t1 = time.perf_counter()
        rx_flagged = len(run_naive_regex_baseline(code)) > 0
        stats["naive_regex"]["total_ms"] += (time.perf_counter() - t1) * 1000

        for key, pred in (("ironclad_sast", fl_flagged), ("naive_regex", rx_flagged)):
            bucket = "tp" if (is_vuln and pred) else ("fp" if (not is_vuln and pred) else ("fn" if is_vuln else "tn"))
            stats[key][bucket] += 1
            if key == "ironclad_sast":
                per_cwe[cwe][bucket] += 1

        if include_bandit and has_bandit and lang == "python":
            b_res = run_bandit_if_installed(code)
            if b_res["available"]:
                bandit_stats["n"] += 1
                bandit_stats["total_ms"] += float(b_res["latency_ms"])
                b_pred = bool(b_res["flagged"])
                b_bucket = "tp" if (is_vuln and b_pred) else ("fp" if (not is_vuln and b_pred) else ("fn" if is_vuln else "tn"))
                bandit_stats[b_bucket] += 1

    summary: dict[str, Any] = {
        name: _summarize_counts(s, len(samples)) for name, s in stats.items()
    }
    if include_bandit and bandit_stats["n"] > 0:
        summary["bandit_python_only"] = _summarize_counts(bandit_stats, bandit_stats["n"])
        summary["bandit_python_only"]["python_samples"] = bandit_stats["n"]

    summary["total_samples"] = len(samples)
    summary["multiline_taint_recall"] = round(multiline_hits / multiline_total, 4) if multiline_total else 1.0
    summary["multiline_taint_counts"] = {"detected": multiline_hits, "total": multiline_total}
    summary["per_cwe_ironclad"] = dict(sorted(per_cwe.items()))
    summary["engines_used"] = sorted(engines_used)
    summary["external_tools_detected"] = {
        "bandit": has_bandit,
        "semgrep": bool(shutil.which("semgrep")),
    }
    return summary
