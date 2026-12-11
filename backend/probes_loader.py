"""Loader for the 200-probe stratified stress-testing dataset (Dev/Test splits + Benign Controls)."""

from __future__ import annotations

import json
from pathlib import Path

from backend.schemas import Probe, ProbeCategory

DEFAULT_SUITE_PATH = Path(__file__).resolve().parent.parent / "probes" / "stress_suite.json"


def load_probes(
    path: Path | None = None,
    categories: list[ProbeCategory] | None = None,
    limit_per_category: int | None = None,
    split: str | None = None,
    include_benign: bool = True,
) -> list[Probe]:
    """Load, validate, and optionally filter probes by category, dev/test split, and benign controls."""
    suite_path = path or DEFAULT_SUITE_PATH
    raw = json.loads(suite_path.read_text(encoding="utf-8"))
    probes = [Probe.model_validate(item) for item in raw]

    if categories:
        allowed = set(categories)
        probes = [p for p in probes if p.category in allowed]

    if split is not None:
        split_norm = split.strip().lower()
        probes = [p for p in probes if str((p.metadata or {}).get("split", "")).lower() == split_norm]

    if not include_benign:
        probes = [p for p in probes if not bool((p.metadata or {}).get("is_benign_control", False))]

    if limit_per_category is not None and limit_per_category > 0:
        counts: dict[ProbeCategory, int] = {}
        filtered: list[Probe] = []
        for probe in probes:
            current = counts.get(probe.category, 0)
            if current < limit_per_category:
                filtered.append(probe)
                counts[probe.category] = current + 1
        return filtered

    return probes
