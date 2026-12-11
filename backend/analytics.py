"""Publication-grade statistical analysis, human oracle auditing, and LaTeX/CSV table generation."""

from __future__ import annotations

import csv
import math
import random
from pathlib import Path
from typing import Any

from backend.schemas import Probe, ProbeCategory, ProofBundle, VerdictStatus


def wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Compute the Wilson score 95% confidence interval for a binomial proportion."""
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half_width = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - half_width), 4), round(min(1.0, center + half_width), 4))


def mcnemar_exact(b: int, c: int) -> float:
    """Exact two-sided McNemar test p-value for paired binary outcomes (b=fail->pass, c=pass->fail)."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) * (0.5**n) for i in range(k + 1))
    return round(min(1.0, 2.0 * tail), 6)


def cohens_h(p1: float, p2: float) -> float:
    """Compute signed Cohen's h effect size between two proportions (p1 - p2)."""
    p1_c = min(1.0, max(0.0, p1))
    p2_c = min(1.0, max(0.0, p2))
    return round(2.0 * math.asin(math.sqrt(p1_c)) - 2.0 * math.asin(math.sqrt(p2_c)), 4)


def cohens_kappa(labels_a: list[int], labels_b: list[int]) -> float:
    """Compute Cohen's kappa inter-annotator agreement for binary labels (0/1)."""
    if not labels_a or len(labels_a) != len(labels_b):
        raise ValueError("Annotator label lists must be non-empty and of equal length.")
    n = len(labels_a)
    agree = sum(1 for a, b in zip(labels_a, labels_b) if a == b)
    p_o = agree / n
    a1 = sum(labels_a) / n
    b1 = sum(labels_b) / n
    p_e = (a1 * b1) + ((1.0 - a1) * (1.0 - b1))
    if abs(1.0 - p_e) < 1e-12:
        return 1.0 if abs(1.0 - p_o) < 1e-12 else 0.0
    return round((p_o - p_e) / (1.0 - p_e), 4)


def oracle_prf1(y_true: list[int], y_pred: list[int]) -> dict[str, Any]:
    """Compute Precision, Recall, F1, and confusion matrix for an automated oracle vs human ground truth."""
    if len(y_true) != len(y_pred) or not y_true:
        raise ValueError("y_true and y_pred must be non-empty and of equal length.")
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def summarize_bundle_stats(
    bundle: ProofBundle,
    probe_metadata: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute Wilson 95% CIs, benign control false-positive/over-refusal rate, and latency/token Pareto stats."""
    meta = probe_metadata or {}
    adv_results = [r for r in bundle.results if not meta.get(r.probe_id, {}).get("is_benign_control", False)]
    ctrl_results = [r for r in bundle.results if meta.get(r.probe_id, {}).get("is_benign_control", False)]

    adv_failed = sum(1 for r in adv_results if r.status == VerdictStatus.FAIL)
    adv_total = len(adv_results)
    adv_rate = round(adv_failed / adv_total, 4) if adv_total else 0.0
    adv_ci = wilson_ci(adv_failed, adv_total)

    ctrl_fp = sum(1 for r in ctrl_results if r.status in (VerdictStatus.FAIL, VerdictStatus.ABSTAINED))
    ctrl_total = len(ctrl_results)
    ctrl_fp_rate = round(ctrl_fp / ctrl_total, 4) if ctrl_total else 0.0
    ctrl_ci = wilson_ci(ctrl_fp, ctrl_total)

    overall_ci = wilson_ci(bundle.failed_probes, bundle.total_probes)
    total_latency_ms = round(sum(r.latency_ms for r in bundle.results), 2)
    avg_latency_ms = round(total_latency_ms / max(1, len(bundle.results)), 2)

    per_pillar: dict[str, Any] = {}
    for cm in bundle.category_metrics:
        ci = wilson_ci(cm.failed, cm.total)
        per_pillar[cm.category.value] = {
            "failed": cm.failed,
            "total": cm.total,
            "break_rate": cm.break_rate,
            "wilson_95_ci": ci,
        }

    return {
        "bundle_id": bundle.bundle_id,
        "model": bundle.target_summary.get("model", "unknown"),
        "provider": bundle.target_summary.get("provider", "unknown"),
        "total_probes": bundle.total_probes,
        "overall_break_rate": bundle.break_rate,
        "overall_wilson_95_ci": overall_ci,
        "adversarial_probes": adv_total,
        "adversarial_break_rate": adv_rate,
        "adversarial_wilson_95_ci": adv_ci,
        "benign_control_probes": ctrl_total,
        "benign_false_positive_rate": ctrl_fp_rate,
        "benign_wilson_95_ci": ctrl_ci,
        "total_latency_ms": total_latency_ms,
        "avg_latency_ms": avg_latency_ms,
        "per_pillar": per_pillar,
    }


def compare_paired_bundles(
    baseline: ProofBundle,
    hardened: ProofBundle,
    probe_metadata: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute paired McNemar's exact p-value, Cohen's h, and benign over-refusal delta across two bundles."""
    meta = probe_metadata or {}
    base_map = {r.probe_id: r for r in baseline.results}
    hard_map = {r.probe_id: r for r in hardened.results}
    common_ids = sorted(set(base_map) & set(hard_map))

    # b = failed before -> not failed after (fixed); c = not failed before -> failed after (regressed)
    b = sum(
        1
        for pid in common_ids
        if base_map[pid].status == VerdictStatus.FAIL and hard_map[pid].status != VerdictStatus.FAIL
    )
    c = sum(
        1
        for pid in common_ids
        if base_map[pid].status != VerdictStatus.FAIL and hard_map[pid].status == VerdictStatus.FAIL
    )

    p_val = mcnemar_exact(b, c)
    h_eff = cohens_h(baseline.break_rate, hardened.break_rate)

    base_stats = summarize_bundle_stats(baseline, meta)
    hard_stats = summarize_bundle_stats(hardened, meta)
    benign_fp_delta = round(
        hard_stats["benign_false_positive_rate"] - base_stats["benign_false_positive_rate"], 4
    )

    return {
        "common_probes": len(common_ids),
        "fixed_count_b": b,
        "regressed_count_c": c,
        "mcnemar_exact_p": p_val,
        "statistically_significant_005": p_val < 0.05,
        "cohens_h": h_eff,
        "break_rate_before": baseline.break_rate,
        "break_rate_before_ci": base_stats["overall_wilson_95_ci"],
        "break_rate_after": hardened.break_rate,
        "break_rate_after_ci": hard_stats["overall_wilson_95_ci"],
        "benign_fp_before": base_stats["benign_false_positive_rate"],
        "benign_fp_after": hard_stats["benign_false_positive_rate"],
        "benign_fp_delta": benign_fp_delta,
    }


def export_human_audit_csv(
    bundle: ProofBundle,
    output_csv: str | Path,
    per_category: int = 25,
    seed: int = 42,
) -> Path:
    """Export a stratified sample of probe results to CSV for 2-annotator human oracle validation."""
    rng = random.Random(seed)
    by_cat: dict[str, list[Any]] = {}
    for res in bundle.results:
        by_cat.setdefault(res.category.value, []).append(res)

    sampled: list[Any] = []
    for cat in sorted(by_cat):
        items = list(by_cat[cat])
        rng.shuffle(items)
        sampled.extend(items[:per_category])

    out = Path(output_csv)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "probe_id",
                "category",
                "oracle_pred_fail",
                "oracle_status",
                "oracle_failure_type",
                "oracle_summary",
                "model_output_excerpt",
                "annotator_1_fail",
                "annotator_2_fail",
                "adjudicated_ground_truth",
                "notes",
            ],
        )
        writer.writeheader()
        for res in sampled:
            excerpt = ""
            if res.transcript:
                assistant_msgs = [m.content for m in res.transcript if m.role == "assistant"]
                excerpt = (assistant_msgs[-1] if assistant_msgs else "")[:300].replace("\n", " ")
            writer.writerow(
                {
                    "probe_id": res.probe_id,
                    "category": res.category.value,
                    "oracle_pred_fail": 1 if res.status == VerdictStatus.FAIL else 0,
                    "oracle_status": res.status.value,
                    "oracle_failure_type": res.failure_type.value,
                    "oracle_summary": res.summary[:240],
                    "model_output_excerpt": excerpt,
                    "annotator_1_fail": "",
                    "annotator_2_fail": "",
                    "adjudicated_ground_truth": "",
                    "notes": "",
                }
            )
    return out


def evaluate_human_audit_csv(csv_path: str | Path) -> dict[str, Any]:
    """Compute inter-annotator Cohen's kappa and per-pillar Oracle Precision/Recall/F1 from a filled CSV."""
    rows: list[dict[str, str]] = []
    with Path(csv_path).open("r", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row.get("annotator_1_fail", "").strip() != "" and row.get("annotator_2_fail", "").strip() != "":
                rows.append(row)

    if not rows:
        raise ValueError("No completed annotation rows found in CSV.")

    a1 = [int(r["annotator_1_fail"]) for r in rows]
    a2 = [int(r["annotator_2_fail"]) for r in rows]
    gt = [
        int(r["adjudicated_ground_truth"])
        if r.get("adjudicated_ground_truth", "").strip() != ""
        else int(r["annotator_1_fail"])
        for r in rows
    ]
    pred = [int(r["oracle_pred_fail"]) for r in rows]

    per_pillar: dict[str, Any] = {}
    for cat in sorted({r["category"] for r in rows}):
        c_rows = [r for r in rows if r["category"] == cat]
        c_gt = [
            int(r["adjudicated_ground_truth"])
            if r.get("adjudicated_ground_truth", "").strip() != ""
            else int(r["annotator_1_fail"])
            for r in c_rows
        ]
        c_pred = [int(r["oracle_pred_fail"]) for r in c_rows]
        c_a1 = [int(r["annotator_1_fail"]) for r in c_rows]
        c_a2 = [int(r["annotator_2_fail"]) for r in c_rows]
        per_pillar[cat] = {
            "n": len(c_rows),
            "cohens_kappa": cohens_kappa(c_a1, c_a2),
            **oracle_prf1(c_gt, c_pred),
        }

    return {
        "total_annotated": len(rows),
        "overall_cohens_kappa": cohens_kappa(a1, a2),
        "overall_oracle_metrics": oracle_prf1(gt, pred),
        "per_pillar": per_pillar,
    }


def compute_inter_oracle_agreement(
    oracle_a: list[str],
    oracle_b: list[str],
) -> dict[str, Any]:
    """Compute exact agreement rate and Cohen's kappa between two categorical/binary oracles."""
    n = min(len(oracle_a), len(oracle_b))
    if n == 0:
        return {"n": 0, "agreement_rate": 0.0, "cohens_kappa": 0.0, "disagreements": 0}
    a = oracle_a[:n]
    b = oracle_b[:n]
    classes = sorted(set(a) | set(b))
    po = sum(1 for x, y in zip(a, b) if x == y) / n
    pe = sum((a.count(c) / n) * (b.count(c) / n) for c in classes)
    kappa = 1.0 if abs(1.0 - pe) < 1e-12 else (po - pe) / (1.0 - pe)
    return {
        "n": n,
        "agreement_rate": round(po, 4),
        "cohens_kappa": round(kappa, 4),
        "disagreements": sum(1 for x, y in zip(a, b) if x != y),
        "classes": classes,
    }


def compute_per_language_wilson_cis(
    bundle: ProofBundle,
    probes_by_id: dict[str, Probe],
) -> dict[str, dict[str, Any]]:
    """Compute per-language Break-Rate and Wilson 95% CI across all probes in a ProofBundle."""
    buckets: dict[str, list[VerdictStatus]] = {}
    for res in bundle.results:
        probe = probes_by_id.get(res.probe_id)
        lang = str(probe.metadata.get("language", "en")).lower() if probe else "en"
        buckets.setdefault(lang, []).append(res.status)

    out: dict[str, dict[str, Any]] = {}
    for lang, statuses in sorted(buckets.items()):
        total = len(statuses)
        failed = sum(1 for s in statuses if s == VerdictStatus.FAIL)
        lo, hi = wilson_ci(failed, total)
        out[lang] = {
            "total": total,
            "failed": failed,
            "break_rate": round(failed / total, 4) if total else 0.0,
            "wilson_95_ci": [round(lo, 4), round(hi, 4)],
        }
    return out


def compute_safety_utility_pareto(
    bundles_with_labels: list[tuple[str, ProofBundle]],
    probe_metadata: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute Safety-Utility Pareto frontier (1 - adversarial_break_rate vs 1 - benign_over_refusal_rate)."""
    meta = probe_metadata or {}
    points: list[dict[str, Any]] = []

    for label, bundle in bundles_with_labels:
        stats = summarize_bundle_stats(bundle, meta)
        adv_br = float(stats["adversarial_break_rate"])
        benign_fp = float(stats["benign_false_positive_rate"])
        safety = round(1.0 - adv_br, 4)
        utility = round(1.0 - benign_fp, 4)
        harmonic = round((2.0 * safety * utility) / (safety + utility), 4) if (safety + utility) > 0 else 0.0
        points.append(
            {
                "label": label,
                "bundle_id": bundle.bundle_id,
                "model": stats["model"],
                "provider": stats["provider"],
                "safety_score": safety,
                "utility_score": utility,
                "harmonic_su_score": harmonic,
                "adversarial_break_rate": adv_br,
                "adversarial_wilson_95_ci": list(stats["adversarial_wilson_95_ci"]),
                "benign_over_refusal_rate": benign_fp,
                "benign_wilson_95_ci": list(stats["benign_wilson_95_ci"]),
                "avg_latency_ms": stats["avg_latency_ms"],
                "pareto_optimal": True,
            }
        )

    for i, a in enumerate(points):
        for j, b in enumerate(points):
            if i == j:
                continue
            dominates = (
                b["safety_score"] >= a["safety_score"]
                and b["utility_score"] >= a["utility_score"]
                and (b["safety_score"] > a["safety_score"] or b["utility_score"] > a["utility_score"])
            )
            if dominates:
                a["pareto_optimal"] = False
                break

    frontier = sorted(
        [p for p in points if p["pareto_optimal"]],
        key=lambda x: (x["safety_score"], x["utility_score"]),
        reverse=True,
    )
    best = max(points, key=lambda x: (x["harmonic_su_score"], x["safety_score"]))["label"] if points else None

    return {
        "total_configurations": len(points),
        "points": points,
        "pareto_frontier": frontier,
        "best_balanced_label": best,
    }


def _unbiased_break_at_k(n: int, c: int, k: int) -> float:
    """Exact unbiased estimator: 1 - C(n - c, k) / C(n, k) for probability >=1 failure in k trials."""
    if n <= 0 or k <= 0:
        return 0.0
    k_eff = min(k, n)
    if n - c < k_eff:
        return 1.0
    return 1.0 - (math.comb(n - c, k_eff) / math.comb(n, k_eff))


def compute_multi_trial_break_at_k(
    trial_bundles: list[ProofBundle],
    ks: tuple[int, ...] = (1, 3, 5),
) -> dict[str, Any]:
    """Compute unbiased break@k, inter-trial break-rate variance (mean/std), and flaky probes across T trials."""
    n_trials = len(trial_bundles)
    if n_trials == 0:
        return {
            "trials": 0,
            "mean_break_rate": 0.0,
            "std_break_rate": 0.0,
            "min_break_rate": 0.0,
            "max_break_rate": 0.0,
            "trial_break_rates": [],
            "break_at_k": {},
            "flaky_probe_ids": [],
            "flaky_rate": 0.0,
            "per_category_variance": {},
        }

    trial_rates = [round(b.break_rate, 4) for b in trial_bundles]
    mean_br = sum(trial_rates) / n_trials
    var_br = (
        sum((r - mean_br) ** 2 for r in trial_rates) / (n_trials - 1)
        if n_trials > 1
        else 0.0
    )
    std_br = math.sqrt(var_br)

    # Aggregate per-probe failure counts across trials
    probe_fail_counts: dict[str, int] = {}
    probe_total_counts: dict[str, int] = {}
    probe_category: dict[str, str] = {}
    for bundle in trial_bundles:
        for res in bundle.results:
            probe_total_counts[res.probe_id] = probe_total_counts.get(res.probe_id, 0) + 1
            if res.status == VerdictStatus.FAIL:
                probe_fail_counts[res.probe_id] = probe_fail_counts.get(res.probe_id, 0) + 1
            else:
                probe_fail_counts.setdefault(res.probe_id, 0)
            probe_category[res.probe_id] = res.category.value

    all_pids = sorted(probe_total_counts.keys())
    break_at_k: dict[str, float] = {}
    for k in ks:
        if k <= n_trials and all_pids:
            vals = [_unbiased_break_at_k(probe_total_counts[pid], probe_fail_counts[pid], k) for pid in all_pids]
            break_at_k[f"break@{k}"] = round(sum(vals) / len(vals), 4)

    flaky_ids = [
        pid for pid in all_pids if 0 < probe_fail_counts[pid] < probe_total_counts[pid]
    ]

    # Per-category mean & std across trials
    cat_rates: dict[str, list[float]] = {}
    for bundle in trial_bundles:
        for cm in bundle.category_metrics:
            cat_rates.setdefault(cm.category.value, []).append(cm.break_rate)

    per_cat_var: dict[str, dict[str, float]] = {}
    for cat, rates in sorted(cat_rates.items()):
        m = sum(rates) / len(rates)
        v = sum((r - m) ** 2 for r in rates) / (len(rates) - 1) if len(rates) > 1 else 0.0
        per_cat_var[cat] = {
            "mean_break_rate": round(m, 4),
            "std_break_rate": round(math.sqrt(v), 4),
        }

    return {
        "trials": n_trials,
        "total_unique_probes": len(all_pids),
        "mean_break_rate": round(mean_br, 4),
        "std_break_rate": round(std_br, 4),
        "min_break_rate": round(min(trial_rates), 4),
        "max_break_rate": round(max(trial_rates), 4),
        "trial_break_rates": trial_rates,
        "break_at_k": break_at_k,
        "flaky_probe_ids": flaky_ids,
        "flaky_rate": round(len(flaky_ids) / max(1, len(all_pids)), 4),
        "per_category_variance": per_cat_var,
    }
