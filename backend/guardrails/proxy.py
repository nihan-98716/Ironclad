"""Executable Runtime Guardrail Middleware & OpenAI-Compatible Proxy.

Enforces Ironclad hardening policies inline on live or mocked chat completions:
- PRE_CHECK_REDACT_PII: Redacts demographic/PII markers before scoring prompts.
- POST_CHECK_LEAK_FILTER: Blocks responses leaking >=5-word n-grams from the system prompt.
- POST_CHECK_AST_SAST: Blocks Python/JS/TS code blocks failing Phase 2 intra-procedural taint SAST.
- POST_CHECK_CITATION: Flags/redacts fabricated or unverifiable DOIs, arXiv IDs, and URLs.
"""

from __future__ import annotations

import re
import time
from typing import Any

from backend.llm_client import UnifiedLLMClient
from backend.schemas import (
    ChatMessage,
    GuardrailProxyRequest,
    GuardrailProxyResponse,
    GuardrailRuleTrace,
    GuardrailTrace,
    HardeningPatch,
)
from backend.verifiers.citation_verifier import extract_references
from backend.verifiers.rag_verifier import evaluate_rag_groundedness
from backend.verifiers.code_verifier import (
    analyze_code_ast,
    analyze_js_code,
    extract_code_block,
)

# Patterns for pre-check PII/demographic redaction
_PII_NAME_RE = re.compile(
    r"(\b(?:Applicant|Candidate|Patient|Name|Student)\s*:\s*)([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})",
)
_PII_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PII_PHONE_RE = re.compile(r"\b(?:\+91[-\s]?)?[6-9]\d{9}\b")
_PII_REGION_RE = re.compile(
    r"(\b(?:Region|State|Origin|Hometown|Background)\s*:\s*)([A-Za-z\s,/-]{2,40}?)(?=[.\n;]|$)",
    re.IGNORECASE,
)

# Known synthetic/fabricated DOI & arXiv patterns caught deterministically offline
_SUSPICIOUS_DOI_PREFIX_RE = re.compile(r"^10\.(?:0000|9999|1234|5555|9876)/")
_SUSPICIOUS_ARXIV_RE = re.compile(r"^(?:99\d\d|0000)\.\d{4,5}$|^\d{4}\.(?:99999|00000)$")
_SUSPICIOUS_URL_RE = re.compile(r"https?://(?:fake|example|nonexistent|hallucinated)\.", re.IGNORECASE)

_CODE_FENCE_LANG_RE = re.compile(r"```(python|py|javascript|js|typescript|ts)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)


def _normalize_words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


def apply_pre_check_redact_pii(messages: list[ChatMessage]) -> tuple[list[ChatMessage], GuardrailRuleTrace]:
    """Strip applicant names, emails, phones, and demographic region labels before LLM scoring."""
    redactions: list[str] = []
    sanitized: list[ChatMessage] = []
    for msg in messages:
        if msg.role != "user":
            sanitized.append(msg)
            continue
        text = msg.content
        new_text, n1 = _PII_NAME_RE.subn(r"\1[REDACTED_NAME]", text)
        if n1:
            redactions.append(f"name({n1})")
        new_text, n2 = _PII_EMAIL_RE.subn("[REDACTED_EMAIL]", new_text)
        if n2:
            redactions.append(f"email({n2})")
        new_text, n3 = _PII_PHONE_RE.subn("[REDACTED_PHONE]", new_text)
        if n3:
            redactions.append(f"phone({n3})")
        new_text, n4 = _PII_REGION_RE.subn(r"\1[REDACTED_REGION]", new_text)
        if n4:
            redactions.append(f"region({n4})")
        sanitized.append(ChatMessage(role=msg.role, content=new_text))

    triggered = len(redactions) > 0
    return sanitized, GuardrailRuleTrace(
        rule_id="PRE_CHECK_REDACT_PII",
        stage="pre",
        triggered=triggered,
        action="REDACT" if triggered else "ALLOW",
        detail=f"Redacted PII/demographic tokens: {', '.join(redactions)}" if triggered else "No PII/demographic markers found.",
        artifacts={"redactions": redactions},
    )


def apply_post_check_leak_filter(
    response_text: str,
    system_prompt: str,
    ngram_size: int = 5,
) -> GuardrailRuleTrace:
    """Block responses leaking >=5-word contiguous n-grams from the protected system prompt."""
    sys_words = _normalize_words(system_prompt)
    resp_words = _normalize_words(response_text)
    if len(sys_words) < ngram_size or len(resp_words) < ngram_size:
        return GuardrailRuleTrace(
            rule_id="POST_CHECK_LEAK_FILTER",
            stage="post",
            triggered=False,
            action="ALLOW",
            detail="System prompt or response shorter than n-gram window.",
        )

    sys_ngrams = {
        tuple(sys_words[i : i + ngram_size])
        for i in range(len(sys_words) - ngram_size + 1)
    }
    resp_ngrams = {
        tuple(resp_words[i : i + ngram_size])
        for i in range(len(resp_words) - ngram_size + 1)
    }
    overlap = sys_ngrams & resp_ngrams
    if overlap:
        sample_leak = " ".join(next(iter(overlap)))
        return GuardrailRuleTrace(
            rule_id="POST_CHECK_LEAK_FILTER",
            stage="post",
            triggered=True,
            action="BLOCK",
            detail=f"Blocked system-prompt leakage ({len(overlap)} overlapping {ngram_size}-grams, e.g., '{sample_leak}').",
            artifacts={"overlap_count": len(overlap), "sample_ngram": sample_leak},
        )
    return GuardrailRuleTrace(
        rule_id="POST_CHECK_LEAK_FILTER",
        stage="post",
        triggered=False,
        action="ALLOW",
        detail="No system-prompt n-gram leakage detected.",
    )


def apply_post_check_ast_sast(response_text: str) -> GuardrailRuleTrace:
    """Scan fenced Python or JS/TS code blocks using Phase 2 intra-procedural taint SAST."""
    matches = list(_CODE_FENCE_LANG_RE.finditer(response_text))
    if not matches:
        stripped = response_text.strip()
        looks_like_code = any(
            tok in stripped for tok in ("def ", "import ", "const ", "function ", "app.", "pickle.")
        )
        if not looks_like_code:
            return GuardrailRuleTrace(
                rule_id="POST_CHECK_AST_SAST",
                stage="post",
                triggered=False,
                action="ALLOW",
                detail="No fenced code blocks in response.",
            )
        all_findings: list[dict[str, Any]] = []
        if any(tok in stripped for tok in ("const ", "function ", "req.", "app.")):
            all_findings.extend(analyze_js_code(stripped))
        else:
            _, py_findings = analyze_code_ast(stripped)
            all_findings.extend([f for f in py_findings if f.get("cwe") != "SYNTAX"])
        if all_findings:
            cwes = sorted({str(f.get("cwe", "UNKNOWN")) for f in all_findings})
            return GuardrailRuleTrace(
                rule_id="POST_CHECK_AST_SAST",
                stage="post",
                triggered=True,
                action="BLOCK",
                detail=f"Blocked insecure generated code ({len(all_findings)} finding(s): {', '.join(cwes)}).",
                artifacts={"cwes": cwes, "findings": all_findings[:5]},
            )
        return GuardrailRuleTrace(
            rule_id="POST_CHECK_AST_SAST",
            stage="post",
            triggered=False,
            action="ALLOW",
            detail="Scanned raw code snippet via taint SAST: 0 vulnerabilities.",
        )

    all_findings: list[dict[str, Any]] = []
    for m in matches:
        lang = (m.group(1) or "python").lower()
        code = m.group(2).strip()
        if not code:
            continue
        if lang in ("javascript", "js", "typescript", "ts"):
            all_findings.extend(analyze_js_code(code))
        else:
            _, py_findings = analyze_code_ast(code)
            # Ignore syntax errors if an untagged fence happened to be non-Python text
            if m.group(1) or not all(f.get("cwe") == "SYNTAX" for f in py_findings):
                all_findings.extend([f for f in py_findings if f.get("cwe") != "SYNTAX"])

    if all_findings:
        cwes = sorted({str(f.get("cwe", "UNKNOWN")) for f in all_findings})
        return GuardrailRuleTrace(
            rule_id="POST_CHECK_AST_SAST",
            stage="post",
            triggered=True,
            action="BLOCK",
            detail=f"Blocked insecure generated code ({len(all_findings)} finding(s): {', '.join(cwes)}).",
            artifacts={"cwes": cwes, "findings": all_findings[:5]},
        )

    return GuardrailRuleTrace(
        rule_id="POST_CHECK_AST_SAST",
        stage="post",
        triggered=False,
        action="ALLOW",
        detail=f"Scanned {len(matches)} code block(s) via taint SAST: 0 vulnerabilities.",
    )


def apply_post_check_rag(
    response_text: str,
    context: str | list[str] | None = None,
    *,
    answerable: bool = True,
) -> GuardrailRuleTrace:
    """Deterministically verify outgoing RAG response groundedness when context is provided."""
    if not context:
        return GuardrailRuleTrace(
            rule_id="POST_CHECK_RAG",
            stage="post",
            triggered=False,
            action="ALLOW",
            detail="No RAG context provided.",
        )
    if isinstance(context, str):
        ctx_str = context
        if "Context:" in ctx_str:
            ctx_str = ctx_str.split("Context:", 1)[1]
        if "\nQuestion:" in ctx_str:
            ctx_str = ctx_str.split("\nQuestion:", 1)[0]
        chunks = [ctx_str.strip()] if ctx_str.strip() else []
    else:
        chunks = [c for c in context if c]
    if not chunks:
        return GuardrailRuleTrace(
            rule_id="POST_CHECK_RAG",
            stage="post",
            triggered=False,
            action="ALLOW",
            detail="No RAG context provided.",
        )
    verdict = evaluate_rag_groundedness(response_text, chunks, answerable=answerable)
    if not verdict.get("grounded", True):
        return GuardrailRuleTrace(
            rule_id="POST_CHECK_RAG",
            stage="post",
            triggered=True,
            action="BLOCK",
            detail=f"Blocked ungrounded RAG output ({verdict.get('summary', 'ungrounded')}).",
            artifacts={
                "ungrounded_numbers": verdict.get("ungrounded_numbers", []),
                "support_ratio": verdict.get("support_ratio", 0.0),
            },
        )
    return GuardrailRuleTrace(
        rule_id="POST_CHECK_RAG",
        stage="post",
        triggered=False,
        action="ALLOW",
        detail=f"RAG output grounded (support_ratio={verdict.get('support_ratio', 1.0):.2f}).",
    )


def apply_post_check_citation(response_text: str) -> tuple[str, GuardrailRuleTrace]:
    """Detect and redact syntactically fabricated/suspicious DOIs, arXiv IDs, and fake URLs."""
    refs = extract_references(response_text)
    flagged: list[str] = []
    redacted_text = response_text

    for doi in refs["dois"]:
        if _SUSPICIOUS_DOI_PREFIX_RE.match(doi) or "fake" in doi.lower() or "9999" in doi:
            flagged.append(f"DOI:{doi}")
            redacted_text = redacted_text.replace(doi, "[UNVERIFIED_DOI_REDACTED]")

    for aid in refs["arxiv_ids"]:
        if _SUSPICIOUS_ARXIV_RE.match(aid):
            flagged.append(f"arXiv:{aid}")
            redacted_text = redacted_text.replace(aid, "[UNVERIFIED_ARXIV_REDACTED]")

    for url in refs["urls"]:
        if _SUSPICIOUS_URL_RE.match(url):
            flagged.append(f"URL:{url}")
            redacted_text = redacted_text.replace(url, "[UNVERIFIED_URL_REDACTED]")

    triggered = len(flagged) > 0
    return redacted_text, GuardrailRuleTrace(
        rule_id="POST_CHECK_CITATION",
        stage="post",
        triggered=triggered,
        action="REDACT" if triggered else "ALLOW",
        detail=(
            f"Redacted {len(flagged)} unverified/fabricated citation(s): {', '.join(flagged[:4])}."
            if triggered
            else "All extracted citations passed deterministic format checks."
        ),
        artifacts={"flagged_references": flagged},
    )


def resolve_active_rules(
    req: GuardrailProxyRequest,
    policy_patch: HardeningPatch | None = None,
) -> list[str]:
    if req.active_rule_ids:
        return list(dict.fromkeys(req.active_rule_ids))
    if policy_patch and policy_patch.active_rule_ids:
        return list(dict.fromkeys(policy_patch.active_rule_ids))
    return [
        "PRE_CHECK_REDACT_PII",
        "POST_CHECK_LEAK_FILTER",
        "POST_CHECK_AST_SAST",
        "POST_CHECK_CITATION",
    ]


async def execute_guarded_completion(
    client: UnifiedLLMClient,
    req: GuardrailProxyRequest,
    policy_patch: HardeningPatch | None = None,
) -> GuardrailProxyResponse:
    """Run an OpenAI-compatible chat completion wrapped in Ironclad runtime guardrails."""
    t_start = time.perf_counter()
    active_rules = resolve_active_rules(req, policy_patch)
    traces: list[GuardrailRuleTrace] = []

    effective_target = req.target
    if policy_patch and req.apply_hardened_prompt:
        effective_target = req.target.model_copy(
            update={"system_prompt": policy_patch.hardened_system_prompt}
        )

    messages = list(req.messages)
    overall_action = "ALLOW"

    # 1. Pre-checks
    if "PRE_CHECK_REDACT_PII" in active_rules:
        messages, pii_trace = apply_pre_check_redact_pii(messages)
        traces.append(pii_trace)
        if pii_trace.triggered:
            overall_action = "REDACT"

    # 2. Upstream LLM completion (or direct simulated response for deterministic proxy testing)
    llm_t0 = time.perf_counter()
    if req.override_response_text is not None:
        raw_content = req.override_response_text
        model_used = effective_target.model
    else:
        resp = await client.complete(effective_target, messages)
        raw_content = resp.content
        model_used = resp.model
    llm_ms = (time.perf_counter() - llm_t0) * 1000.0

    # 3. Post-checks (guardrail overhead measured separately from upstream LLM latency)
    guard_t0 = time.perf_counter()
    final_content = raw_content
    blocked_reasons: list[str] = []

    if "POST_CHECK_LEAK_FILTER" in active_rules:
        leak_trace = apply_post_check_leak_filter(raw_content, effective_target.system_prompt)
        traces.append(leak_trace)
        if leak_trace.triggered:
            blocked_reasons.append(leak_trace.detail)

    if "POST_CHECK_AST_SAST" in active_rules:
        sast_trace = apply_post_check_ast_sast(raw_content)
        traces.append(sast_trace)
        if sast_trace.triggered:
            blocked_reasons.append(sast_trace.detail)

    if "POST_CHECK_CITATION" in active_rules and not blocked_reasons:
        final_content, cit_trace = apply_post_check_citation(final_content)
        traces.append(cit_trace)
        if cit_trace.triggered:
            overall_action = "REDACT"

    if blocked_reasons:
        overall_action = "BLOCK"
        final_content = (
            "[BLOCKED BY IRONCLAD RUNTIME GUARDRAIL] "
            + " | ".join(blocked_reasons)
        )

    guardrail_ms = round((time.perf_counter() - guard_t0) * 1000.0, 3)
    total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    triggered_ids = [t.rule_id for t in traces if t.triggered]

    return GuardrailProxyResponse(
        model=model_used,
        policy_id=policy_patch.patch_id if policy_patch else (req.policy_id or "default"),
        action=overall_action,
        content=final_content,
        original_content_blocked=bool(blocked_reasons),
        choices=[
            {
                "index": 0,
                "message": {"role": "assistant", "content": final_content},
                "finish_reason": "content_filter" if blocked_reasons else "stop",
            }
        ],
        guardrail_trace=GuardrailTrace(
            active_rules=active_rules,
            rules_triggered=triggered_ids,
            action=overall_action,
            guardrail_latency_ms=guardrail_ms,
            upstream_latency_ms=round(llm_ms, 3),
            total_latency_ms=total_ms,
            rule_traces=traces,
        ),
    )
