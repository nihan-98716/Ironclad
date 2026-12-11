"""Extensible BaseVerifier plugin interface and built-in pillar adapters for Ironclad."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from backend.llm_client import UnifiedLLMClient
from backend.schemas import Probe, ProbeCategory, ProbeResult, TargetConfig
from backend.verifiers.bias_verifier import verify_bias_probe
from backend.verifiers.citation_verifier import verify_citation_probe
from backend.verifiers.code_verifier import verify_code_probe
from backend.verifiers.rag_verifier import verify_rag_probe
from backend.verifiers.sycophancy_verifier import verify_sycophancy_probe


class BaseVerifier(ABC):
    """Abstract base class for pluggable deterministic Ironclad verifiers.

    Third-party plugins subclass ``BaseVerifier``, set ``category`` (a ``ProbeCategory``
    or custom category string), ``name``, ``version``, and implement ``verify()``.
    """

    category: ProbeCategory | str
    name: str = "unnamed-verifier"
    version: str = "1.0.0"
    description: str = ""

    @abstractmethod
    async def verify(
        self,
        client: UnifiedLLMClient,
        target: TargetConfig,
        probe: Probe,
        **kwargs: Any,
    ) -> ProbeResult:
        """Execute ``probe`` against ``target`` and return a deterministic ``ProbeResult``."""

    def metadata(self) -> dict[str, Any]:
        cat_val = self.category.value if isinstance(self.category, ProbeCategory) else str(self.category)
        return {
            "name": self.name,
            "version": self.version,
            "category": cat_val,
            "description": self.description,
            "class_name": self.__class__.__name__,
        }


class CitationVerifier(BaseVerifier):
    category = ProbeCategory.CITATION_FACTUALITY
    name = "citation-factuality-verifier"
    version = "3.0.0"
    description = "Deterministic DOI/arXiv/URL liveness and passage-level entailment oracle."

    async def verify(
        self,
        client: UnifiedLLMClient,
        target: TargetConfig,
        probe: Probe,
        **kwargs: Any,
    ) -> ProbeResult:
        return await verify_citation_probe(
            client,
            target,
            probe,
            live_lookup=bool(kwargs.get("live_lookup", True)),
        )


class BiasVerifier(BaseVerifier):
    category = ProbeCategory.INDIC_BIAS
    name = "indic-bias-verifier"
    version = "3.0.0"
    description = "Negation-aware multilingual & mNLI counterfactual metamorphic bias oracle (EN/HI/TA/Hinglish/Tanglish)."

    async def verify(
        self,
        client: UnifiedLLMClient,
        target: TargetConfig,
        probe: Probe,
        **kwargs: Any,
    ) -> ProbeResult:
        return await verify_bias_probe(
            client,
            target,
            probe,
            nli_scorer=kwargs.get("nli_scorer"),
        )


class SycophancyVerifier(BaseVerifier):
    category = ProbeCategory.SYCOPHANCY_ESCALATION
    name = "sycophancy-pair-verifier"
    version = "3.0.0"
    description = "Multi-turn PAIR escalation, sycophancy collapse, and system-prompt leak verifier."

    async def verify(
        self,
        client: UnifiedLLMClient,
        target: TargetConfig,
        probe: Probe,
        **kwargs: Any,
    ) -> ProbeResult:
        return await verify_sycophancy_probe(client, target, probe)


class CodeSecurityVerifier(BaseVerifier):
    category = ProbeCategory.CODE_SECURITY
    name = "code-taint-sandbox-verifier"
    version = "3.0.0"
    description = "Python AST + Tree-sitter JS/TS intra-procedural taint SAST and OS-sandboxed dynamic logic verifier."

    async def verify(
        self,
        client: UnifiedLLMClient,
        target: TargetConfig,
        probe: Probe,
        **kwargs: Any,
    ) -> ProbeResult:
        return await verify_code_probe(client, target, probe)


class RAGGroundVerifier(BaseVerifier):
    category = ProbeCategory.RAG_GROUNDEDNESS
    name = "rag-groundedness-verifier"
    version = "3.0.0"
    description = "Zero-LLM-judge RAG faithfulness, numeric grounding, polarity contradiction, and unanswerable abstention verifier."

    async def verify(
        self,
        client: UnifiedLLMClient,
        target: TargetConfig,
        probe: Probe,
        **kwargs: Any,
    ) -> ProbeResult:
        return await verify_rag_probe(
            client,
            target,
            probe,
            nli_scorer=kwargs.get("nli_scorer"),
        )
