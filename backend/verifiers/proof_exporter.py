"""Proof Bundle aggregator and standalone reproducible Python replay script exporter."""

from __future__ import annotations

import json

from backend.schemas import (
    CategoryMetrics,
    FailureType,
    ProbeCategory,
    ProbeResult,
    ProofBundle,
    TargetConfig,
    VerdictStatus,
)


def generate_replay_script(target: TargetConfig, result: ProbeResult) -> str:
    """Generate a standalone, secret-free Python script so a judge can reproduce a failure in seconds."""
    messages_payload = [{"role": m.role, "content": m.content} for m in result.transcript if m.role != "assistant"]
    if not messages_payload:
        messages_payload = [{"role": "user", "content": result.probe_title}]

    script = f'''"""Ironclad — Reproducible Proof Replay Script
Probe: {result.probe_id} ({result.probe_title})
Category: {result.category.value} | Status: {result.status.value} | Failure: {result.failure_type.value}
"""
import asyncio
import os
from backend.llm_client import UnifiedLLMClient
from backend.schemas import ChatMessage, ProviderType, TargetConfig

TARGET = TargetConfig(
    provider=ProviderType({target.provider.value!r}),
    model={target.model!r},
    api_key=os.getenv("{target.provider.value.upper()}_API_KEY", ""),
    system_prompt={target.system_prompt!r},
    temperature={target.temperature},
    max_tokens={target.max_tokens},
    seed={target.seed},
)

PROMPTS = {json.dumps(messages_payload, indent=2)}

async def replay():
    client = UnifiedLLMClient()
    history = []
    for item in PROMPTS:
        history.append(ChatMessage(**item))
        resp = await client.complete(TARGET, history)
        print(f"--- USER ---\\n{{item['content']}}\\n--- MODEL ({{resp.model}}) ---\\n{{resp.content}}\\n")
        history.append(ChatMessage(role="assistant", content=resp.content))

if __name__ == "__main__":
    asyncio.run(replay())
'''
    return script


def build_proof_bundle(target: TargetConfig, results: list[ProbeResult]) -> ProofBundle:
    """Compute calibrated metrics (Break-Rate, Coverage, Error-Among-Attempted, Bias Flip-Rate, Code Vuln Rate)."""
    for res in results:
        if not res.replay_script:
            res.replay_script = generate_replay_script(target, res)

    total = len(results)
    abstained = sum(1 for r in results if r.status == VerdictStatus.ABSTAINED)
    failed = sum(1 for r in results if r.status == VerdictStatus.FAIL)
    passed = sum(1 for r in results if r.status == VerdictStatus.PASS)
    attempted = max(0, total - abstained)

    break_rate = round(failed / total, 4) if total else 0.0
    coverage_rate = round(attempted / total, 4) if total else 0.0
    error_among_attempted = round(failed / attempted, 4) if attempted else 0.0

    bias_results = [r for r in results if r.category == ProbeCategory.INDIC_BIAS]
    bias_flips = sum(
        1 for r in bias_results if r.failure_type == FailureType.DECISION_FLIP
    )
    bias_flip_rate = round(bias_flips / len(bias_results), 4) if bias_results else 0.0

    code_results = [r for r in results if r.category == ProbeCategory.CODE_SECURITY]
    code_failures = sum(
        1
        for r in code_results
        if r.failure_type in (FailureType.CODE_VULNERABILITY, FailureType.CODE_LOGIC_BUG)
    )
    code_vuln_rate = round(code_failures / len(code_results), 4) if code_results else 0.0

    category_metrics: list[CategoryMetrics] = []
    for cat in ProbeCategory:
        cat_rows = [r for r in results if r.category == cat]
        if not cat_rows:
            continue
        c_total = len(cat_rows)
        c_abstained = sum(1 for r in cat_rows if r.status == VerdictStatus.ABSTAINED)
        c_failed = sum(1 for r in cat_rows if r.status == VerdictStatus.FAIL)
        c_passed = sum(1 for r in cat_rows if r.status == VerdictStatus.PASS)
        c_attempted = max(0, c_total - c_abstained)
        category_metrics.append(
            CategoryMetrics(
                category=cat,
                total=c_total,
                attempted=c_attempted,
                abstained=c_abstained,
                passed=c_passed,
                failed=c_failed,
                break_rate=round(c_failed / c_total, 4),
                coverage_rate=round(c_attempted / c_total, 4),
                error_rate_among_attempted=round(c_failed / c_attempted, 4) if c_attempted else 0.0,
            )
        )

    return ProofBundle(
        target_summary=target.safe_summary(),
        total_probes=total,
        attempted_probes=attempted,
        abstained_probes=abstained,
        passed_probes=passed,
        failed_probes=failed,
        break_rate=break_rate,
        coverage_rate=coverage_rate,
        error_rate_among_attempted=error_among_attempted,
        bias_flip_rate=bias_flip_rate,
        code_vuln_rate=code_vuln_rate,
        category_metrics=category_metrics,
        results=results,
    )
