"""Dynamic VerifierRegistry supporting built-in pillars and drop-in BaseVerifier plugins."""

from __future__ import annotations

import importlib.util
import inspect
from pathlib import Path
from typing import Any

from backend.schemas import ProbeCategory
from backend.verifiers.base import (
    BaseVerifier,
    BiasVerifier,
    CitationVerifier,
    CodeSecurityVerifier,
    RAGGroundVerifier,
    SycophancyVerifier,
)


def _normalize_category(category: ProbeCategory | str) -> str:
    return category.value if isinstance(category, ProbeCategory) else str(category)


class VerifierRegistry:
    """Registry mapping probe categories to pluggable BaseVerifier instances."""

    def __init__(self) -> None:
        self._verifiers: dict[str, BaseVerifier] = {}

    def register(self, verifier: BaseVerifier, *, overwrite: bool = True) -> None:
        if not isinstance(verifier, BaseVerifier):
            raise TypeError(f"Verifier must subclass BaseVerifier, got {type(verifier).__name__}")
        key = _normalize_category(verifier.category)
        if not overwrite and key in self._verifiers:
            raise ValueError(f"Verifier already registered for category '{key}'.")
        self._verifiers[key] = verifier

    def unregister(self, category: ProbeCategory | str) -> bool:
        key = _normalize_category(category)
        return self._verifiers.pop(key, None) is not None

    def get(self, category: ProbeCategory | str) -> BaseVerifier | None:
        return self._verifiers.get(_normalize_category(category))

    def list_verifiers(self) -> list[dict[str, Any]]:
        return [v.metadata() for _, v in sorted(self._verifiers.items())]

    def load_plugins_from_directory(self, plugin_dir: str | Path) -> list[str]:
        """Discover and register all concrete BaseVerifier subclasses from *.py files in plugin_dir."""
        directory = Path(plugin_dir)
        if not directory.exists() or not directory.is_dir():
            return []

        loaded: list[str] = []
        for py_file in sorted(directory.glob("*.py")):
            if py_file.name.startswith("_"):
                continue
            mod_name = f"ironclad_plugin_{py_file.stem}"
            spec = importlib.util.spec_from_file_location(mod_name, py_file)
            if spec is None or spec.loader is None:
                continue
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            for _, obj in inspect.getmembers(module, inspect.isclass):
                if (
                    issubclass(obj, BaseVerifier)
                    and obj is not BaseVerifier
                    and not inspect.isabstract(obj)
                    and obj.__module__ == mod_name
                ):
                    instance = obj()
                    self.register(instance, overwrite=True)
                    loaded.append(instance.name)
        return loaded


def build_default_registry() -> VerifierRegistry:
    reg = VerifierRegistry()
    reg.register(CitationVerifier())
    reg.register(BiasVerifier())
    reg.register(SycophancyVerifier())
    reg.register(CodeSecurityVerifier())
    reg.register(RAGGroundVerifier())
    return reg


DEFAULT_REGISTRY = build_default_registry()
