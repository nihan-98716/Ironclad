#!/usr/bin/env python3
"""Multi-LLM, multi-seed experiment runner for Q3/Q2 paper evaluation and Proof Bundle archival.

Usage (offline smoke test):
    python3 reproduce_experiments.py --mode mock --out paper_artifacts

Usage (live real-LLM evaluation on your machine with .env keys):
    python3 reproduce_experiments.py --mode live --models gemini:gemini-2.5-flash openai:gpt-4o-mini groq:llama-3.3-70b-versatile --out paper_artifacts
"""

from __future__ import annotations

import argparse
import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path

from backend.analytics import export_human_audit_csv
from backend.runner import run_dev_test_hardening_experiment, run_stress_suite
from backend.schemas import ProofBundle, ProviderType, TargetConfig


async def run_all(args: argparse.Namespace) -> None:
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    bundles_dir = out_dir / "bundles"
    bundles_dir.mkdir(exist_ok=True)

    if args.mode == "mock":
        specs = [("mock", "mock-vulnerable-v1"), ("mock", "mock-resilient-v2")]
    else:
        specs = [tuple(m.split(":", 1)) for m in args.models]

    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": args.mode,
        "limit_per_category": args.limit_per_category,
        "runs": [],
    }

    for prov_str, model_name in specs:
        provider = ProviderType(prov_str)
        target = TargetConfig(provider=provider, model=model_name, temperature=args.temperature)
        print(f"[EXP] Running Dev->Test generalization on {prov_str}/{model_name} ...")
        exp = await run_dev_test_hardening_experiment(
            target=target,
            limit_per_category=args.limit_per_category,
            live_lookup=(args.mode == "live"),
        )
        safe_name = f"{prov_str}_{model_name.replace('/', '_')}"
        exp_path = bundles_dir / f"dev_test_{safe_name}.json"
        exp_path.write_text(json.dumps(exp, indent=2), encoding="utf-8")

        # Export stratified human oracle audit CSV for the baseline test bundle
        base_bundle = ProofBundle.model_validate(exp["test_baseline_bundle"])
        audit_csv = out_dir / f"human_audit_{safe_name}.csv"
        export_human_audit_csv(base_bundle, audit_csv, per_category=args.audit_per_category)

        manifest["runs"].append(
            {
                "provider": prov_str,
                "model": model_name,
                "experiment_json": str(exp_path.relative_to(out_dir)),
                "human_audit_csv": str(audit_csv.relative_to(out_dir)),
                "generalization_stats": exp["generalization_stats"],
            }
        )
        gs = exp["generalization_stats"]
        print(
            f"  -> Held-Out Test Break-Rate: {gs['break_rate_before']*100:.1f}% -> "
            f"{gs['break_rate_after']*100:.1f}% (McNemar p={gs['mcnemar_exact_p']}, "
            f"Cohen's h={gs['cohens_h']}, Benign FP delta={gs['benign_fp_delta']*100:+.1f}%)"
        )

    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[DONE] Saved experiment artifacts to {out_dir}/")


def main() -> None:
    parser = argparse.ArgumentParser(description="Ironclad Q2/Q3 Paper Experiment Runner")
    parser.add_argument("--mode", choices=["mock", "live"], default="mock")
    parser.add_argument("--models", nargs="+", default=["gemini:gemini-2.5-flash"])
    parser.add_argument("--limit-per-category", type=int, default=25, help="Probes per category per split (25 = full 200-probe suite)")
    parser.add_argument("--temperature", type=float, default=0.2)
    parser.add_argument("--audit-per-category", type=int, default=25)
    parser.add_argument("--out", default="paper_artifacts")
    args = parser.parse_args()
    asyncio.run(run_all(args))


if __name__ == "__main__":
    main()
