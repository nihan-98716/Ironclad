"""Runtime configuration and environment loader for Ironclad."""

from __future__ import annotations

import os
from dataclasses import dataclass
from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Settings:
    default_provider: str = os.getenv("IRONCLAD_DEFAULT_PROVIDER", "mock")
    default_model: str = os.getenv("IRONCLAD_DEFAULT_MODEL", "mock-vulnerable-v1")
    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "")
    openai_api_key: str = os.getenv("OPENAI_API_KEY", "")
    groq_api_key: str = os.getenv("GROQ_API_KEY", "")
    grok_api_key: str = os.getenv("GROK_API_KEY", "")
    openrouter_api_key: str = os.getenv("OPENROUTER_API_KEY", "")
    nvidia_api_key: str = os.getenv("NVIDIA_API_KEY", "")
    nvidia_base_url: str = os.getenv("NVIDIA_BASE_URL", "https://integrate.api.nvidia.com/v1")
    ollama_base_url: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    custom_base_url: str = os.getenv("CUSTOM_BASE_URL", "")
    custom_api_key: str = os.getenv("CUSTOM_API_KEY", "")
    max_concurrency: int = int(os.getenv("IRONCLAD_MAX_CONCURRENCY", "6"))
    request_timeout: float = float(os.getenv("IRONCLAD_REQUEST_TIMEOUT", "30"))
    sandbox_mode: str = os.getenv("IRONCLAD_SANDBOX_MODE", "subprocess")
    sandbox_timeout_sec: float = float(os.getenv("IRONCLAD_SANDBOX_TIMEOUT_SEC", "2.5"))
    sandbox_memory_mb: int = int(os.getenv("IRONCLAD_SANDBOX_MEMORY_MB", "256"))
    sandbox_cpu_sec: int = int(os.getenv("IRONCLAD_SANDBOX_CPU_SEC", "2"))
    sandbox_docker_python_image: str = os.getenv(
        "IRONCLAD_SANDBOX_DOCKER_PYTHON_IMAGE", "python:3.11-slim"
    )
    sandbox_docker_node_image: str = os.getenv(
        "IRONCLAD_SANDBOX_DOCKER_NODE_IMAGE", "node:18-alpine"
    )

    def resolve_api_key(self, provider: str, explicit_key: str | None = None) -> str:
        if explicit_key:
            return explicit_key.strip()
        key_map = {
            "gemini": self.gemini_api_key,
            "openai": self.openai_api_key,
            "groq": self.groq_api_key,
            "grok": self.grok_api_key,
            "openrouter": self.openrouter_api_key,
            "nvidia": self.nvidia_api_key,
            "openai_compatible": self.custom_api_key,
        }
        return key_map.get(provider, "").strip()

    def resolve_base_url(self, provider: str, explicit_url: str | None = None) -> str:
        if explicit_url:
            return explicit_url.rstrip("/")
        url_map = {
            "gemini": "https://generativelanguage.googleapis.com/v1beta",
            "openai": "https://api.openai.com/v1",
            "groq": "https://api.groq.com/openai/v1",
            "grok": "https://api.x.ai/v1",
            "openrouter": "https://openrouter.ai/api/v1",
            "nvidia": self.nvidia_base_url.rstrip("/"),
            "ollama": self.ollama_base_url.rstrip("/"),
            "openai_compatible": self.custom_base_url.rstrip("/"),
        }
        return url_map.get(provider, "")

    def resolve_sandbox_mode(self, explicit_mode: str | None = None) -> str:
        raw = explicit_mode or os.getenv("IRONCLAD_SANDBOX_MODE") or self.sandbox_mode
        mode = raw.strip().lower()
        return mode if mode in ("subprocess", "docker") else "subprocess"


settings = Settings()
