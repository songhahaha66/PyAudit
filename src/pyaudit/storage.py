"""SQLite persistence layer for sessions, findings, crashes, traces, and metrics."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pyaudit.models import (
    BoundarySeed,
    CrashTrace,
    FuzzCrash,
    RepoEvolutionMetric,
    ScanSession,
    StaticFinding,
)


def _json_default(value: Any) -> str:
    return repr(value)


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=_json_default)


class Storage:
    """Small SQLite repository with typed CRUD helpers."""

    def __init__(self, db_path: str | Path = "pyaudit.db") -> None:
        self.db_path = Path(db_path)
        if self.db_path.parent != Path("."):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, timeout=30)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._init_schema()

    def __enter__(self) -> Storage:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scan_sessions (
                session_id TEXT PRIMARY KEY,
                target_path TEXT NOT NULL,
                created_at TEXT NOT NULL,
                command TEXT NOT NULL,
                status TEXT NOT NULL,
                metadata TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                file_path TEXT NOT NULL,
                lineno INTEGER NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                z3_model TEXT,
                fix_diff TEXT,
                FOREIGN KEY(session_id) REFERENCES scan_sessions(session_id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS seeds (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                func_qualname TEXT NOT NULL,
                args TEXT NOT NULL,
                derived_from_rule TEXT NOT NULL,
                FOREIGN KEY(session_id) REFERENCES scan_sessions(session_id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS crashes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                func_qualname TEXT NOT NULL,
                file_path TEXT NOT NULL,
                failing_args TEXT NOT NULL,
                exception_type TEXT NOT NULL,
                traceback TEXT NOT NULL,
                seed INTEGER,
                FOREIGN KEY(session_id) REFERENCES scan_sessions(session_id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS traces (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                crash_id INTEGER NOT NULL,
                snooper_log TEXT NOT NULL,
                minimal_repro_script TEXT NOT NULL,
                FOREIGN KEY(crash_id) REFERENCES crashes(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                commit_sha TEXT NOT NULL,
                committed_at TEXT NOT NULL,
                author TEXT NOT NULL,
                files_changed TEXT NOT NULL,
                is_bugfix INTEGER NOT NULL,
                avg_complexity REAL NOT NULL,
                type_hint_ratio REAL NOT NULL,
                FOREIGN KEY(session_id) REFERENCES scan_sessions(session_id) ON DELETE CASCADE
            );
            """
        )
        self._conn.commit()

    def create_session(
        self,
        target_path: str | Path,
        command: str,
        metadata: dict[str, Any] | None = None,
        session_id: str | None = None,
    ) -> str:
        sid = session_id or uuid.uuid4().hex[:12]
        now = datetime.now(timezone.utc).isoformat()
        self._conn.execute(
            "INSERT INTO scan_sessions VALUES (?, ?, ?, ?, ?, ?)",
            (sid, str(target_path), now, command, "running", _dumps(metadata or {})),
        )
        self._conn.commit()
        return sid

    def finish_session(self, session_id: str, status: str = "completed") -> None:
        self._conn.execute(
            "UPDATE scan_sessions SET status = ? WHERE session_id = ?", (status, session_id)
        )
        self._conn.commit()

    def get_session(self, session_id: str) -> ScanSession | None:
        row = self._conn.execute(
            "SELECT * FROM scan_sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        if row is None:
            return None
        return ScanSession(
            session_id=row["session_id"],
            target_path=row["target_path"],
            created_at=datetime.fromisoformat(row["created_at"]),
            command=row["command"],
            status=row["status"],
            metadata=json.loads(row["metadata"]),
        )

    def list_sessions(self) -> list[ScanSession]:
        rows = self._conn.execute(
            "SELECT * FROM scan_sessions ORDER BY created_at DESC, rowid DESC"
        ).fetchall()
        return [
            ScanSession(
                session_id=row["session_id"],
                target_path=row["target_path"],
                created_at=datetime.fromisoformat(row["created_at"]),
                command=row["command"],
                status=row["status"],
                metadata=json.loads(row["metadata"]),
            )
            for row in rows
        ]

    def add_finding(self, session_id: str, finding: StaticFinding) -> int:
        cur = self._conn.execute(
            """
            INSERT INTO findings
                (session_id, rule_id, file_path, lineno, severity, message, z3_model, fix_diff)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                finding.rule_id,
                finding.file_path,
                finding.lineno,
                finding.severity,
                finding.message,
                _dumps(finding.z3_model) if finding.z3_model is not None else None,
                finding.fix_diff,
            ),
        )
        self._conn.commit()
        return int(cur.lastrowid or 0)

    def list_findings(self, session_id: str) -> list[StaticFinding]:
        rows = self._conn.execute(
            "SELECT * FROM findings WHERE session_id = ? ORDER BY id", (session_id,)
        ).fetchall()
        return [
            StaticFinding(
                rule_id=r["rule_id"],
                file_path=r["file_path"],
                lineno=r["lineno"],
                severity=r["severity"],
                message=r["message"],
                z3_model=json.loads(r["z3_model"]) if r["z3_model"] else None,
                fix_diff=r["fix_diff"],
            )
            for r in rows
        ]

    def add_seed(self, session_id: str, seed: BoundarySeed) -> int:
        cur = self._conn.execute(
            "INSERT INTO seeds (session_id, func_qualname, args, derived_from_rule) VALUES (?, ?, ?, ?)",
            (session_id, seed.func_qualname, _dumps(seed.args), seed.derived_from_rule),
        )
        self._conn.commit()
        return int(cur.lastrowid or 0)

    def list_seeds(self, session_id: str) -> list[BoundarySeed]:
        rows = self._conn.execute(
            "SELECT * FROM seeds WHERE session_id = ? ORDER BY id", (session_id,)
        ).fetchall()
        return [
            BoundarySeed(
                func_qualname=r["func_qualname"],
                args=json.loads(r["args"]),
                derived_from_rule=r["derived_from_rule"],
            )
            for r in rows
        ]

    def add_crash(self, session_id: str, crash: FuzzCrash) -> int:
        cur = self._conn.execute(
            """
            INSERT INTO crashes
                (session_id, func_qualname, file_path, failing_args, exception_type, traceback, seed)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                crash.func_qualname,
                crash.file_path,
                _dumps(crash.failing_args),
                crash.exception_type,
                crash.traceback,
                crash.seed,
            ),
        )
        self._conn.commit()
        return int(cur.lastrowid or 0)

    def list_crashes(self, session_id: str) -> list[FuzzCrash]:
        rows = self._conn.execute(
            "SELECT * FROM crashes WHERE session_id = ? ORDER BY id", (session_id,)
        ).fetchall()
        return [
            FuzzCrash(
                func_qualname=r["func_qualname"],
                file_path=r["file_path"],
                failing_args=json.loads(r["failing_args"]),
                exception_type=r["exception_type"],
                traceback=r["traceback"],
                seed=r["seed"],
            )
            for r in rows
        ]

    def add_trace(self, trace: CrashTrace) -> int:
        cur = self._conn.execute(
            "INSERT INTO traces (crash_id, snooper_log, minimal_repro_script) VALUES (?, ?, ?)",
            (trace.crash_id, trace.snooper_log, trace.minimal_repro_script),
        )
        self._conn.commit()
        return int(cur.lastrowid or 0)

    def get_trace(self, crash_id: int) -> CrashTrace | None:
        row = self._conn.execute(
            "SELECT * FROM traces WHERE crash_id = ? ORDER BY id DESC LIMIT 1", (crash_id,)
        ).fetchone()
        if row is None:
            return None
        return CrashTrace(
            crash_id=row["crash_id"],
            snooper_log=row["snooper_log"],
            minimal_repro_script=row["minimal_repro_script"],
        )

    def add_metric(self, session_id: str, metric: RepoEvolutionMetric) -> int:
        cur = self._conn.execute(
            """
            INSERT INTO metrics
                (session_id, commit_sha, committed_at, author, files_changed,
                 is_bugfix, avg_complexity, type_hint_ratio)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                metric.commit_sha,
                metric.committed_at.isoformat(),
                metric.author,
                _dumps(list(metric.files_changed)),
                int(metric.is_bugfix),
                metric.avg_complexity,
                metric.type_hint_ratio,
            ),
        )
        self._conn.commit()
        return int(cur.lastrowid or 0)

    def list_metrics(self, session_id: str) -> list[RepoEvolutionMetric]:
        rows = self._conn.execute(
            "SELECT * FROM metrics WHERE session_id = ? ORDER BY id", (session_id,)
        ).fetchall()
        return [
            RepoEvolutionMetric(
                commit_sha=r["commit_sha"],
                committed_at=datetime.fromisoformat(r["committed_at"]),
                author=r["author"],
                files_changed=tuple(json.loads(r["files_changed"])),
                is_bugfix=bool(r["is_bugfix"]),
                avg_complexity=r["avg_complexity"],
                type_hint_ratio=r["type_hint_ratio"],
            )
            for r in rows
        ]

    def summary(self, session_id: str) -> dict[str, int]:
        tables = ("findings", "seeds", "crashes", "metrics")
        result: dict[str, int] = {}
        for table in tables:
            row = self._conn.execute(
                f"SELECT COUNT(*) AS n FROM {table} WHERE session_id = ?", (session_id,)
            ).fetchone()
            result[table] = int(row["n"])
        return result
