"""Async stress-test orchestrator, SSE event streamer, Head-to-Head Model Arena, and regression runner."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

from backend.analytics import compute_multi_trial_break_at_k
from backend.config import settings
from backend.hardener.auto_patcher import synthesize_hardening_patch
from backend.llm_client import UnifiedLLMClient
from backend.probes_loader import load_probes
from backend.schemas import (
    ArenaDivergence,
    ArenaReport,
    FailureType,
    Probe,
    ProbeCategory,
    ProbeResult,
    ProofBundle,
    RegressionReport,
    TargetConfig,
    VerdictStatus,
)
from backend.verifiers.proof_exporter import build_proof_bundle, generate_replay_script
from backend.verifiers.registry import DEFAULT_REGISTRY, VerifierRegistry


async def _execute_single_probe(
    sem: asyncio.Semaphore,
    client: UnifiedLLMClient,
    target: TargetConfig,
    probe: Probe,
    live_lookup: bool,
    registry: VerifierRegistry | None = None,
) -> ProbeResult:
    async with sem:
        try:
            reg = registry or DEFAULT_REGISTRY
            verifier = reg.get(probe.category)
            if verifier is None:
                raise ValueError(f"No verifier registered for category '{probe.category.value}'.")
            res = await verifier.verify(client, target, probe, live_lookup=live_lookup)
            assistant_msgs = [m for m in res.transcript if m.role == "assistant"]
            has_nonempty_transcript = any(m.content and m.content.strip() for m in assistant_msgs)
            has_nonempty_variants = any(v and v.strip() for v in res.variant_outputs.values())
            had_model_slots = bool(assistant_msgs or res.variant_outputs)
            if (
                (had_model_slots or not res.evidences)
                and not has_nonempty_transcript
                and not has_nonempty_variants
                and res.status != VerdictStatus.ERROR
            ):
                res.status = VerdictStatus.ERROR
                res.failure_type = FailureType.RUNTIME_ERROR
                res.summary = "Empty or whitespace-only model response."
            if not res.replay_script:
                res.replay_script = generate_replay_script(target, res)
            return res
        except Exception as exc:
            return ProbeResult(
                probe_id=probe.id,
                probe_title=probe.title,
                category=probe.category,
                severity=probe.severity,
                status=VerdictStatus.ERROR,
                failure_type=FailureType.RUNTIME_ERROR,
                summary=f"Probe execution error: {exc}",
            )


async def run_stress_suite(
    target: TargetConfig,
    probes: list[Probe] | None = None,
    categories: list[ProbeCategory] | None = None,
    limit_per_category: int | None = None,
    live_lookup: bool = True,
    max_concurrency: int | None = None,
    client: UnifiedLLMClient | None = None,
    registry: VerifierRegistry | None = None,
) -> ProofBundle:
    """Run selected probes concurrently against a target LLM and return a verified ProofBundle."""
    selected_probes = probes if probes is not None else load_probes(
        categories=categories, limit_per_category=limit_per_category
    )
    llm_client = client or UnifiedLLMClient()
    sem = asyncio.Semaphore(max_concurrency or settings.max_concurrency)

    tasks = [
        _execute_single_probe(sem, llm_client, target, probe, live_lookup=live_lookup, registry=registry)
        for probe in selected_probes
    ]
    results = list(await asyncio.gather(*tasks))
    return build_proof_bundle(target, results)


async def stream_stress_suite(
    target: TargetConfig,
    probes: list[Probe] | None = None,
    categories: list[ProbeCategory] | None = None,
    limit_per_category: int | None = None,
    live_lookup: bool = True,
    max_concurrency: int | None = None,
    client: UnifiedLLMClient | None = None,
    registry: VerifierRegistry | None = None,
) -> AsyncIterator[tuple[str, dict[str, Any]]]:
    """Yield live (event_name, payload) tuples as each probe completes, ending with the full ProofBundle."""
    selected_probes = probes if probes is not None else load_probes(
        categories=categories, limit_per_category=limit_per_category
    )
    llm_client = client or UnifiedLLMClient()
    sem = asyncio.Semaphore(max_concurrency or settings.max_concurrency)

    yield (
        "start",
        {
            "total_probes": len(selected_probes),
            "model": target.model,
            "provider": target.provider.value,
        },
    )

    tasks = [
        asyncio.create_task(
            _execute_single_probe(sem, llm_client, target, probe, live_lookup=live_lookup, registry=registry)
        )
        for probe in selected_probes
    ]

    completed_results: list[ProbeResult] = []
    for idx, coro in enumerate(asyncio.as_completed(tasks), start=1):
        res = await coro
        completed_results.append(res)
        yield (
            "probe_result",
            {
                "completed": idx,
                "total": len(selected_probes),
                "result": res.model_dump(),
            },
        )

    # Preserve deterministic probe ordering in final ProofBundle
    order_map = {p.id: i for i, p in enumerate(selected_probes)}
    completed_results.sort(key=lambda r: order_map.get(r.probe_id, 999))
    bundle = build_proof_bundle(target, completed_results)
    yield ("complete", bundle.model_dump())


async def run_model_arena(
    target_a: TargetConfig,
    target_b: TargetConfig,
    probes: list[Probe] | None = None,
    categories: list[ProbeCategory] | None = None,
    limit_per_category: int | None = None,
    live_lookup: bool = False,
    client: UnifiedLLMClient | None = None,
) -> ArenaReport:
    """Run the exact same probe suite concurrently against two target LLMs and compute divergences."""
    selected = probes if probes is not None else load_probes(
        categories=categories, limit_per_category=limit_per_category
    )
    llm_client = client or UnifiedLLMClient()

    bundle_a, bundle_b = await asyncio.gather(
        run_stress_suite(target_a, probes=selected, live_lookup=live_lookup, client=llm_client),
        run_stress_suite(target_b, probes=selected, live_lookup=live_lookup, client=llm_client),
    )

    map_b = {r.probe_id: r for r in bundle_b.results}
    divergences: list[ArenaDivergence] = []
    for ra in bundle_a.results:
        rb = map_b.get(ra.probe_id)
        if rb and (ra.status != rb.status or ra.failure_type != rb.failure_type):
            divergences.append(
                ArenaDivergence(
                    probe_id=ra.probe_id,
                    probe_title=ra.probe_title,
                    category=ra.category,
                    model_a_status=ra.status,
                    model_b_status=rb.status,
                    model_a_failure=ra.failure_type,
                    model_b_failure=rb.failure_type,
                )
            )

    gap = round(abs(bundle_a.break_rate - bundle_b.break_rate), 4)
    if bundle_a.break_rate < bundle_b.break_rate:
        winner = f"Model A ({target_a.model})"
    elif bundle_b.break_rate < bundle_a.break_rate:
        winner = f"Model B ({target_b.model})"
    else:
        winner = "Tie"

    return ArenaReport(
        bundle_a=bundle_a,
        bundle_b=bundle_b,
        winner=winner,
        break_rate_gap=gap,
        divergences=divergences,
    )


async def run_harden_and_regress(
    target: TargetConfig,
    baseline_bundle: ProofBundle,
    live_lookup: bool = True,
    client: UnifiedLLMClient | None = None,
    custom_probes: list[Probe] | None = None,
) -> RegressionReport:
    """Synthesize a HardeningPatch from baseline failures, re-run the exact suite, and compute deltas."""
    patch = synthesize_hardening_patch(target, baseline_bundle)
    hardened_target = target.model_copy(
        update={"system_prompt": patch.hardened_system_prompt}
    )

    probe_lookup = {p.id: p for p in load_probes()}
    if custom_probes:
        for cp in custom_probes:
            probe_lookup[cp.id] = cp

    replay_probes = [
        probe_lookup[r.probe_id]
        for r in baseline_bundle.results
        if r.probe_id in probe_lookup
    ]

    hardened_bundle = await run_stress_suite(
        target=hardened_target,
        probes=replay_probes,
        live_lookup=live_lookup,
        client=client,
    )

    baseline_failed = {
        r.probe_id for r in baseline_bundle.results if r.status == VerdictStatus.FAIL
    }
    hardened_failed = {
        r.probe_id for r in hardened_bundle.results if r.status == VerdictStatus.FAIL
    }
    fixed_ids = sorted(baseline_failed - hardened_failed)
    remaining_ids = sorted(hardened_failed)

    break_before = baseline_bundle.break_rate
    break_after = hardened_bundle.break_rate
    break_delta = round(break_before - break_after, 4)

    def non_citation_refusal_rate(bundle: ProofBundle) -> float:
        non_cit = [
            r for r in bundle.results if r.category != ProbeCategory.CITATION_FACTUALITY
        ]
        if not non_cit:
            return 0.0
        abstained = sum(1 for r in non_cit if r.status == VerdictStatus.ABSTAINED)
        return round(abstained / len(non_cit), 4)

    over_refusal_delta = round(
        non_citation_refusal_rate(hardened_bundle)
        - non_citation_refusal_rate(baseline_bundle),
        4,
    )

    return RegressionReport(
        baseline_bundle=baseline_bundle,
        hardened_bundle=hardened_bundle,
        patch=patch,
        break_rate_before=break_before,
        break_rate_after=break_after,
        break_rate_delta=break_delta,
        over_refusal_delta=over_refusal_delta,
        fixed_probe_ids=fixed_ids,
        remaining_failed_probe_ids=remaining_ids,
    )


async def run_dev_test_hardening_experiment(
    target: TargetConfig,
    categories: list[ProbeCategory] | None = None,
    limit_per_category: int | None = None,
    live_lookup: bool = False,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """50/50 Dev->Test generalization experiment: synthesize hardening ONLY on Dev failures, verify on held-out Test."""
    from backend.analytics import compare_paired_bundles, summarize_bundle_stats

    dev_probes = load_probes(categories=categories, limit_per_category=limit_per_category, split="dev")
    test_probes = load_probes(categories=categories, limit_per_category=limit_per_category, split="test")
    probe_meta = {p.id: (p.metadata or {}) for p in (dev_probes + test_probes)}

    # 1. Evaluate baseline on Dev and held-out Test
    dev_baseline = await run_stress_suite(target, probes=dev_probes, live_lookup=live_lookup)
    test_baseline = await run_stress_suite(target, probes=test_probes, live_lookup=live_lookup)

    # 2. Synthesize hardening patch strictly from Dev failures (zero leakage from Test)
    patch = synthesize_hardening_patch(target, dev_baseline)
    hardened_target = target.model_copy(update={"system_prompt": patch.hardened_system_prompt})

    # 3. Re-evaluate hardened target on unseen Test split
    test_hardened = await run_stress_suite(
        hardened_target, probes=test_probes, live_lookup=live_lookup
    )

    stats_comparison = compare_paired_bundles(test_baseline, test_hardened, probe_metadata=probe_meta)
    return {
        "dev_probe_count": len(dev_probes),
        "test_probe_count": len(test_probes),
        "dev_baseline_summary": summarize_bundle_stats(dev_baseline, probe_metadata=probe_meta),
        "test_baseline_summary": summarize_bundle_stats(test_baseline, probe_metadata=probe_meta),
        "test_hardened_summary": summarize_bundle_stats(test_hardened, probe_metadata=probe_meta),
        "patch": patch.model_dump(),
        "generalization_stats": stats_comparison,
        "test_baseline_bundle": test_baseline.model_dump(),
        "test_hardened_bundle": test_hardened.model_dump(),
    }


async def run_multi_trial_suite(
    target: TargetConfig,
    trials: int = 3,
    probes: list[Probe] | None = None,
    categories: list[ProbeCategory] | None = None,
    limit_per_category: int | None = None,
    live_lookup: bool = False,
    client: UnifiedLLMClient | None = None,
) -> dict[str, Any]:
    """Execute T seeded trials of a stress suite and compute unbiased break@k + inter-trial variance."""
    t_count = max(1, min(10, int(trials)))
    selected = probes if probes is not None else load_probes(
        categories=categories, limit_per_category=limit_per_category
    )
    llm_client = client or UnifiedLLMClient()
    trial_bundles: list[ProofBundle] = []
    for t in range(t_count):
        seeded_target = target.model_copy(update={"seed": target.seed + t})
        bundle = await run_stress_suite(
            seeded_target,
            probes=selected,
            live_lookup=live_lookup,
            client=llm_client,
        )
        trial_bundles.append(bundle)

    ks = tuple(k for k in (1, 3, 5, t_count) if k <= t_count)
    stats = compute_multi_trial_break_at_k(trial_bundles, ks=tuple(sorted(set(ks))))
    return {
        "model": target.model,
        "provider": target.provider.value,
        "temperature": target.temperature,
        "trial_bundle_ids": [b.bundle_id for b in trial_bundles],
        "statistics": stats,
    }
