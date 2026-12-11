"""SQLite persistence layer for Ironclad Proof Bundles, Regressions, and Arena Runs."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from backend.schemas import ArenaReport, ProofBundle, RegressionReport, TargetConfig

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "ironclad.db"


class IroncladStore:
    """Lightweight SQLite store that persists audit runs without ever saving raw API keys."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        env_path = os.getenv("IRONCLAD_DB_PATH")
        self.db_path = Path(db_path or env_path or DEFAULT_DB_PATH)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS bundles (
                    bundle_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model TEXT NOT NULL,
                    total_probes INTEGER NOT NULL,
                    break_rate REAL NOT NULL,
                    bias_flip_rate REAL NOT NULL,
                    code_vuln_rate REAL NOT NULL,
                    bundle_json TEXT NOT NULL,
                    safe_target_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS regressions (
                    report_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    baseline_bundle_id TEXT NOT NULL,
                    hardened_bundle_id TEXT NOT NULL,
                    break_rate_before REAL NOT NULL,
                    break_rate_after REAL NOT NULL,
                    report_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS arena_runs (
                    arena_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    model_a TEXT NOT NULL,
                    model_b TEXT NOT NULL,
                    winner TEXT NOT NULL,
                    report_json TEXT NOT NULL
                );
                """
            )

    def save_bundle(self, bundle: ProofBundle, target: TargetConfig) -> None:
        # Never persist raw API keys to disk
        safe_target = target.model_copy(update={"api_key": None})
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO bundles (
                    bundle_id, created_at, provider, model, total_probes,
                    break_rate, bias_flip_rate, code_vuln_rate, bundle_json, safe_target_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    bundle.bundle_id,
                    bundle.created_at,
                    target.provider.value,
                    target.model,
                    bundle.total_probes,
                    bundle.break_rate,
                    bundle.bias_flip_rate,
                    bundle.code_vuln_rate,
                    bundle.model_dump_json(),
                    safe_target.model_dump_json(),
                ),
            )

    def get_bundle(self, bundle_id: str) -> ProofBundle | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT bundle_json FROM bundles WHERE bundle_id = ?", (bundle_id,)
            ).fetchone()
            if not row:
                return None
            return ProofBundle.model_validate_json(row["bundle_json"])

    def get_safe_target(self, bundle_id: str) -> TargetConfig | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT safe_target_json FROM bundles WHERE bundle_id = ?", (bundle_id,)
            ).fetchone()
            if not row:
                return None
            return TargetConfig.model_validate_json(row["safe_target_json"])

    def list_bundles(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT bundle_id, created_at, provider, model, total_probes,
                       break_rate, bias_flip_rate, code_vuln_rate
                FROM bundles
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def save_regression(self, report: RegressionReport) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO regressions (
                    report_id, created_at, baseline_bundle_id, hardened_bundle_id,
                    break_rate_before, break_rate_after, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.report_id,
                    report.created_at,
                    report.baseline_bundle.bundle_id,
                    report.hardened_bundle.bundle_id,
                    report.break_rate_before,
                    report.break_rate_after,
                    report.model_dump_json(),
                ),
            )

    def save_arena(self, report: ArenaReport) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO arena_runs (
                    arena_id, created_at, model_a, model_b, winner, report_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    report.arena_id,
                    report.created_at,
                    report.bundle_a.target_summary.get("model", "Model A"),
                    report.bundle_b.target_summary.get("model", "Model B"),
                    report.winner,
                    report.model_dump_json(),
                ),
            )

    def list_arena_runs(self, limit: int = 15) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT arena_id, created_at, model_a, model_b, winner
                FROM arena_runs
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]
