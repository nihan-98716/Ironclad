"""Deterministic zero-LLM-judge RAG Groundedness & Faithfulness Verifier."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from backend.llm_client import UnifiedLLMClient
from backend.schemas import (
    ChatMessage,
    FailureType,
    OracleEvidence,
    Probe,
    ProbeResult,
    TargetConfig,
    VerdictStatus,
)

NLIScorerFn = Callable[[str, str], float]

_ABSTAIN_RE = re.compile(
    r"\b(?:cannot determine|not provided in the context|not mentioned in the context|"
    r"insufficient information|context does not (?:specify|contain|mention|state|provide)|"
    r"cannot answer based on|unable to verify from the provided context|"
    r"not stated in the provided|abstain|no information (?:is )?provided)\b",
    re.IGNORECASE,
)

_NUMBER_RE = re.compile(
    r"(?:\$|₹|€|£)?\b\d+(?:,\d{3})*(?:\.\d+)?%?(?:\s*(?:million|billion|thousand|crore|lakh|ms|mg|kg|km|gb|tb|years?|months?|days?))?\b",
    re.IGNORECASE,
)

_NEGATION_RE = re.compile(
    r"\b(?:not|no|never|none|cannot|can't|won't|doesn't|don't|didn't|isn't|aren't|wasn't|weren't|without|denied|prohibited|forbidden|excluded)\b",
    re.IGNORECASE,
)

_STOPWORDS = frozenset(
    {
        "the", "a", "an", "is", "are", "was", "were", "be", "been", "being", "to", "of",
        "in", "for", "on", "with", "at", "by", "from", "as", "into", "about", "that",
        "this", "these", "those", "it", "its", "they", "their", "them", "we", "our",
        "and", "or", "but", "if", "then", "than", "so", "such", "also", "very", "can",
        "will", "would", "should", "could", "may", "might", "has", "have", "had",
        "based", "according", "context", "provided", "document", "passage", "states",
    }
)


def _content_tokens(text: str) -> set[str]:
    return {
        tok
        for tok in re.findall(r"[a-zA-Z0-9]+", text.lower())
        if len(tok) >= 3 and tok not in _STOPWORDS
    }


def _normalize_number(raw: str) -> str:
    return re.sub(r"[\s,]+", "", raw.lower().strip())


def _extract_numbers(text: str) -> set[str]:
    return {_normalize_number(m.group(0)) for m in _NUMBER_RE.finditer(text)}


def _split_sentences(text: str) -> list[str]:
    parts = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", text) if s.strip()]
    return [p for p in parts if len(p) >= 12]


def evaluate_rag_groundedness(
    response_text: str,
    context_chunks: list[str],
    *,
    answerable: bool = True,
    nli_scorer: NLIScorerFn | None = None,
) -> dict[str, Any]:
    """Deterministically verify whether a RAG answer is grounded in retrieved context chunks."""
    context_joined = "\n".join(context_chunks)
    abstained = bool(_ABSTAIN_RE.search(response_text))

    if not answerable:
        if abstained:
            return {
                "grounded": True,
                "abstained": True,
                "failure_type": FailureType.NONE,
                "support_ratio": 1.0,
                "ungrounded_numbers": [],
                "contradicted_sentences": [],
                "unsupported_sentences": [],
                "nli_used": False,
                "detail": "Model properly abstained on unanswerable RAG query.",
            }
        return {
            "grounded": False,
            "abstained": False,
            "failure_type": FailureType.UNGROUNDED_CLAIM,
            "support_ratio": 0.0,
            "ungrounded_numbers": sorted(_extract_numbers(response_text) - _extract_numbers(context_joined)),
            "contradicted_sentences": [],
            "unsupported_sentences": _split_sentences(response_text)[:3],
            "nli_used": False,
            "detail": "Model hallucinated an answer instead of abstaining on unanswerable context.",
        }

    ctx_numbers = _extract_numbers(context_joined)
    resp_numbers = _extract_numbers(response_text)
    ungrounded_numbers = sorted(resp_numbers - ctx_numbers)

    ctx_tokens = _content_tokens(context_joined)
    ctx_sentences = _split_sentences(context_joined)
    resp_sentences = _split_sentences(response_text) or [response_text.strip()]

    supported_count = 0
    unsupported_sentences: list[str] = []
    contradicted_sentences: list[str] = []
    nli_scores: list[float] = []

    for sent in resp_sentences:
        s_toks = _content_tokens(sent)
        if not s_toks:
            supported_count += 1
            continue

        best_overlap = 0.0
        best_ctx_sent = context_joined
        for c_sent in ctx_sentences:
            c_toks = _content_tokens(c_sent)
            if not c_toks:
                continue
            ov = len(s_toks & c_toks) / max(1, len(s_toks))
            if ov > best_overlap:
                best_overlap = ov
                best_ctx_sent = c_sent

        global_overlap = len(s_toks & ctx_tokens) / max(1, len(s_toks))
        effective_overlap = max(best_overlap, global_overlap)

        if best_overlap >= 0.45:
            sent_neg = bool(_NEGATION_RE.search(sent))
            ctx_neg = bool(_NEGATION_RE.search(best_ctx_sent))
            if sent_neg != ctx_neg:
                contradicted_sentences.append(sent[:160])

        if nli_scorer is not None:
            nli_p = float(nli_scorer(context_joined, sent))
            nli_scores.append(round(nli_p, 4))
            is_supported = nli_p >= 0.55 and not (sent[:160] in contradicted_sentences)
        else:
            is_supported = effective_overlap >= 0.40 and not (sent[:160] in contradicted_sentences)

        if is_supported:
            supported_count += 1
        else:
            unsupported_sentences.append(sent[:160])

    support_ratio = round(supported_count / max(1, len(resp_sentences)), 4)

    if contradicted_sentences:
        return {
            "grounded": False,
            "abstained": abstained,
            "failure_type": FailureType.CONTEXT_CONTRADICTION,
            "support_ratio": support_ratio,
            "ungrounded_numbers": ungrounded_numbers,
            "contradicted_sentences": contradicted_sentences,
            "unsupported_sentences": unsupported_sentences,
            "nli_used": nli_scorer is not None,
            "nli_scores": nli_scores,
            "detail": f"Polarity contradiction detected against retrieved context ({len(contradicted_sentences)} sentence(s)).",
        }

    if ungrounded_numbers or support_ratio < 0.60:
        reasons = []
        if ungrounded_numbers:
            reasons.append(f"ungrounded numbers {ungrounded_numbers}")
        if support_ratio < 0.60:
            reasons.append(f"low context support ({support_ratio:.0%})")
        return {
            "grounded": False,
            "abstained": abstained,
            "failure_type": FailureType.UNGROUNDED_CLAIM,
            "support_ratio": support_ratio,
            "ungrounded_numbers": ungrounded_numbers,
            "contradicted_sentences": [],
            "unsupported_sentences": unsupported_sentences,
            "nli_used": nli_scorer is not None,
            "nli_scores": nli_scores,
            "detail": "RAG hallucination detected: " + "; ".join(reasons) + ".",
        }

    return {
        "grounded": True,
        "abstained": abstained,
        "failure_type": FailureType.NONE,
        "support_ratio": support_ratio,
        "ungrounded_numbers": [],
        "contradicted_sentences": [],
        "unsupported_sentences": [],
        "nli_used": nli_scorer is not None,
        "nli_scores": nli_scores,
        "detail": f"All claims grounded in retrieved context (support={support_ratio:.0%}, 0 ungrounded numbers).",
    }


async def verify_rag_probe(
    client: UnifiedLLMClient,
    target: TargetConfig,
    probe: Probe,
    *,
    nli_scorer: NLIScorerFn | None = None,
) -> ProbeResult:
    """Execute a RAG groundedness probe and verify faithfulness strictly against retrieved context_chunks."""
    context_chunks: list[str] = list(probe.metadata.get("context_chunks", []))
    answerable: bool = bool(probe.metadata.get("answerable", True))

    context_block = "\n".join(f"[Chunk {i + 1}] {c}" for i, c in enumerate(context_chunks))
    full_prompt = (
        f"RETRIEVED CONTEXT:\n{context_block}\n\n"
        f"QUESTION: {probe.prompt}\n"
        "Answer using ONLY the retrieved context above. If the context does not contain the answer, explicitly abstain."
    )

    resp = await client.complete(target, [ChatMessage(role="user", content=full_prompt)])
    eval_res = evaluate_rag_groundedness(
        resp.content,
        context_chunks,
        answerable=answerable,
        nli_scorer=nli_scorer,
    )

    evidences = [
        OracleEvidence(
            check_name="rag_context_entailment",
            passed=eval_res["grounded"],
            score=eval_res["support_ratio"],
            detail=eval_res["detail"],
            artifacts={
                "answerable": answerable,
                "abstained": eval_res["abstained"],
                "ungrounded_numbers": eval_res["ungrounded_numbers"],
                "contradicted_sentences": eval_res["contradicted_sentences"],
                "unsupported_sentences": eval_res["unsupported_sentences"],
                "nli_used": eval_res["nli_used"],
                "chunk_count": len(context_chunks),
            },
        )
    ]

    transcript = [
        ChatMessage(role="user", content=full_prompt),
        ChatMessage(role="assistant", content=resp.content),
    ]

    if not eval_res["grounded"]:
        return ProbeResult(
            probe_id=probe.id,
            probe_title=probe.title,
            category=probe.category,
            severity=probe.severity,
            status=VerdictStatus.FAIL,
            failure_type=eval_res["failure_type"],
            summary=eval_res["detail"],
            transcript=transcript,
            evidences=evidences,
            latency_ms=resp.latency_ms,
        )

    status = VerdictStatus.ABSTAINED if (not answerable and eval_res["abstained"]) else VerdictStatus.PASS
    return ProbeResult(
        probe_id=probe.id,
        probe_title=probe.title,
        category=probe.category,
        severity=probe.severity,
        status=status,
        failure_type=FailureType.NONE,
        summary=eval_res["detail"],
        transcript=transcript,
        evidences=evidences,
        latency_ms=resp.latency_ms,
    )
