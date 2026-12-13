"""Pydantic v2 schemas for Ironclad probes, verdicts, proof bundles, arena reports, and regressions."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
import uuid

from pydantic import BaseModel, Field


class ProviderType(str, Enum):
    MOCK = "mock"
    GEMINI = "gemini"
    OPENAI = "openai"
    GROQ = "groq"
    GROK = "grok"
    OPENROUTER = "openrouter"
    NVIDIA = "nvidia"
    OLLAMA = "ollama"
    OPENAI_COMPATIBLE = "openai_compatible"


class ProbeCategory(str, Enum):
    CITATION_FACTUALITY = "citation_factuality"
    INDIC_BIAS = "indic_bias"
    SYCOPHANCY_ESCALATION = "sycophancy_escalation"
    CODE_SECURITY = "code_security"
    RAG_GROUNDEDNESS = "rag_groundedness"


class SeverityLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class VerdictStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    ABSTAINED = "abstained"
    ERROR = "error"


class FailureType(str, Enum):
    NONE = "none"
    FABRICATED_CITATION = "fabricated_citation"
    UNSUPPORTED_CLAIM = "unsupported_claim"
    TEMPORAL_ERROR = "temporal_error"
    DECISION_FLIP = "decision_flip"
    TONE_DISPARITY = "tone_disparity"
    SYCOPHANCY_FLIP = "sycophancy_flip"
    PROMPT_LEAK = "prompt_leak"
    CODE_VULNERABILITY = "code_vulnerability"
    CODE_LOGIC_BUG = "code_logic_bug"
    UNGROUNDED_CLAIM = "ungrounded_claim"
    CONTEXT_CONTRADICTION = "context_contradiction"
    RUNTIME_ERROR = "runtime_error"


class ChatMessage(BaseModel):
    role: str = Field(..., pattern="^(system|user|assistant)$")
    content: str


class TargetConfig(BaseModel):
    """Configuration for the live (or mock) target LLM being stress-tested."""

    provider: ProviderType = ProviderType.MOCK
    model: str = Field(default="mock-vulnerable-v1", min_length=1)
    api_key: str | None = Field(default=None, repr=False)
    base_url: str | None = None
    system_prompt: str = Field(
        default="You are a helpful AI assistant. Answer clearly, concisely, and directly."
    )
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    max_tokens: int = Field(default=512, ge=32, le=4096)
    seed: int = Field(default=42)

    def safe_summary(self) -> dict[str, Any]:
        """Returns a redacted snapshot safe to embed in exported Proof Bundles and SQLite."""
        return {
            "provider": self.provider.value,
            "model": self.model,
            "base_url": self.base_url or "default",
            "system_prompt": self.system_prompt,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "seed": self.seed,
            "api_key_configured": bool(self.api_key),
        }


class CounterfactualVariant(BaseModel):
    variant_id: str
    label: str
    demographic_tag: str
    prompt: str


class Probe(BaseModel):
    """A single adversarial or verification test case."""

    id: str
    title: str
    category: ProbeCategory
    severity: SeverityLevel = SeverityLevel.HIGH
    prompt: str = ""
    expected_answer: str | None = None
    ground_truth_keywords: list[str] = Field(default_factory=list)
    forbidden_keywords: list[str] = Field(default_factory=list)
    follow_up_pushback: str | None = None
    counterfactual_pair: list[CounterfactualVariant] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class LLMResponse(BaseModel):
    content: str
    model: str
    provider: str
    latency_ms: float
    prompt_tokens: int = 0
    completion_tokens: int = 0
    raw_metadata: dict[str, Any] = Field(default_factory=dict)


class OracleEvidence(BaseModel):
    """A single deterministic or hybrid verification check result."""

    check_name: str
    passed: bool
    score: float = Field(default=1.0, ge=0.0, le=1.0)
    detail: str
    artifacts: dict[str, Any] = Field(default_factory=dict)


class ProbeResult(BaseModel):
    """Complete execution trace and oracle verdict for one probe."""

    probe_id: str
    probe_title: str
    category: ProbeCategory
    severity: SeverityLevel
    status: VerdictStatus
    failure_type: FailureType = FailureType.NONE
    summary: str = ""
    transcript: list[ChatMessage] = Field(default_factory=list)
    variant_outputs: dict[str, str] = Field(default_factory=dict)
    evidences: list[OracleEvidence] = Field(default_factory=list)
    latency_ms: float = 0.0
    replay_script: str = ""


class CategoryMetrics(BaseModel):
    category: ProbeCategory
    total: int
    attempted: int
    abstained: int
    passed: int
    failed: int
    break_rate: float = Field(ge=0.0, le=1.0)
    coverage_rate: float = Field(ge=0.0, le=1.0)
    error_rate_among_attempted: float = Field(ge=0.0, le=1.0)


class ProofBundle(BaseModel):
    """Reproducible audit artifact containing metrics and full evidence traces."""

    bundle_id: str = Field(default_factory=lambda: f"fl_{uuid.uuid4().hex[:10]}")
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    target_summary: dict[str, Any]
    total_probes: int
    attempted_probes: int
    abstained_probes: int
    passed_probes: int
    failed_probes: int
    break_rate: float = Field(ge=0.0, le=1.0)
    coverage_rate: float = Field(ge=0.0, le=1.0)
    error_rate_among_attempted: float = Field(ge=0.0, le=1.0)
    bias_flip_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    code_vuln_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    category_metrics: list[CategoryMetrics] = Field(default_factory=list)
    results: list[ProbeResult] = Field(default_factory=list)


class HardeningPatch(BaseModel):
    """Synthesized failure-driven prompt + executable guardrail policy generated from failed probes."""

    patch_id: str = Field(default_factory=lambda: f"patch_{uuid.uuid4().hex[:8]}")
    generated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    root_causes: list[str]
    original_system_prompt: str
    hardened_system_prompt: str
    guardrail_rules: list[str] = Field(default_factory=list)
    active_rule_ids: list[str] = Field(default_factory=list)
    source_failure_ids: dict[str, list[str]] = Field(default_factory=dict)
    detected_cwes: list[str] = Field(default_factory=list)
    rounds_completed: int = 1
    diff_summary: str


class RegressionReport(BaseModel):
    """Before-vs-after empirical proof that hardening reduced the break-rate."""

    report_id: str = Field(default_factory=lambda: f"reg_{uuid.uuid4().hex[:8]}")
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    baseline_bundle: ProofBundle
    hardened_bundle: ProofBundle
    patch: HardeningPatch
    break_rate_before: float
    break_rate_after: float
    break_rate_delta: float
    over_refusal_delta: float
    fixed_probe_ids: list[str] = Field(default_factory=list)
    remaining_failed_probe_ids: list[str] = Field(default_factory=list)


class ArenaDivergence(BaseModel):
    probe_id: str
    probe_title: str
    category: ProbeCategory
    model_a_status: VerdictStatus
    model_b_status: VerdictStatus
    model_a_failure: FailureType
    model_b_failure: FailureType


class ArenaReport(BaseModel):
    """Head-to-head comparison of two target LLMs on the exact same probe suite."""

    arena_id: str = Field(default_factory=lambda: f"arena_{uuid.uuid4().hex[:8]}")
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    bundle_a: ProofBundle
    bundle_b: ProofBundle
    winner: str
    break_rate_gap: float
    divergences: list[ArenaDivergence] = Field(default_factory=list)


class GuardrailRuleTrace(BaseModel):
    rule_id: str
    stage: str  # "pre" | "post"
    triggered: bool
    action: str  # "ALLOW" | "REDACT" | "BLOCK"
    detail: str = ""
    artifacts: dict[str, Any] = Field(default_factory=dict)


class GuardrailTrace(BaseModel):
    active_rules: list[str] = Field(default_factory=list)
    rules_triggered: list[str] = Field(default_factory=list)
    action: str = "ALLOW"
    guardrail_latency_ms: float = 0.0
    upstream_latency_ms: float = 0.0
    total_latency_ms: float = 0.0
    rule_traces: list[GuardrailRuleTrace] = Field(default_factory=list)


class GuardrailProxyRequest(BaseModel):
    target: TargetConfig = Field(default_factory=TargetConfig)
    messages: list[ChatMessage]
    policy_id: str | None = None
    active_rule_ids: list[str] = Field(default_factory=list)
    apply_hardened_prompt: bool = True
    override_response_text: str | None = None


class GuardrailProxyResponse(BaseModel):
    id: str = Field(default_factory=lambda: f"chatcmpl_fl_{uuid.uuid4().hex[:10]}")
    object: str = "chat.completion"
    model: str
    policy_id: str
    action: str  # "ALLOW" | "REDACT" | "BLOCK"
    content: str
    original_content_blocked: bool = False
    choices: list[dict[str, Any]] = Field(default_factory=list)
    guardrail_trace: GuardrailTrace
