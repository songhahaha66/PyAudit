"""Tests for immutable contracts and SQLite persistence."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from pyaudit.models import (
    BoundarySeed,
    CrashTrace,
    ExprInfo,
    FunctionSpec,
    FuzzCrash,
    ParamSpec,
    RepoEvolutionMetric,
    StaticFinding,
)
from pyaudit.storage import Storage


def test_models_are_frozen_and_forbid_extra_fields() -> None:
    param = ParamSpec(name="value", annotation="int")
    spec = FunctionSpec(
        file_path="demo.py",
        qualname="demo",
        lineno=1,
        params=(param,),
        return_type="int",
        branches=(),
    )
    with pytest.raises(ValidationError):
        spec.lineno = 2
    with pytest.raises(ValidationError):
        ParamSpec(name="value", unexpected="nope")  # type: ignore[call-arg]
    assert ExprInfo(lineno=1, expression="a / b", kind="division").path_conditions == ()


def test_storage_roundtrip(tmp_path: Path) -> None:
    db_path = tmp_path / "nested" / "audit.db"
    committed = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    finding = StaticFinding(
        rule_id="R004",
        file_path="demo.py",
        lineno=5,
        severity="high",
        message="division by zero",
        z3_model={"count": 0},
        fix_diff="--- a/demo.py\n+++ b/demo.py\n",
    )
    seed = BoundarySeed(
        func_qualname="demo", args={"count": 0, "path": Path("/tmp/x")}, derived_from_rule="R004"
    )
    crash = FuzzCrash(
        func_qualname="demo",
        file_path="demo.py",
        failing_args={"count": 0},
        exception_type="ZeroDivisionError",
        traceback="traceback",
        seed=7,
    )
    metric = RepoEvolutionMetric(
        commit_sha="a" * 40,
        committed_at=committed,
        author="Tester <tester@example.com>",
        files_changed=("demo.py", "README.md"),
        is_bugfix=True,
        avg_complexity=2.5,
        type_hint_ratio=0.75,
    )

    with Storage(db_path) as storage:
        assert storage.list_sessions() == []
        assert storage.get_session("missing") is None
        sid = storage.create_session(tmp_path, "scan", metadata={"seed": 7}, session_id="session-1")
        assert sid == "session-1"
        session = storage.get_session(sid)
        assert session is not None
        assert session.command == "scan"
        assert session.status == "running"
        assert session.metadata == {"seed": 7}

        storage.finish_session(sid, "completed")
        updated = storage.get_session(sid)
        assert updated is not None
        assert updated.status == "completed"
        assert [item.session_id for item in storage.list_sessions()] == [sid]

        finding_id = storage.add_finding(sid, finding)
        assert finding_id > 0
        assert storage.list_findings(sid) == [finding]

        storage.add_seed(sid, seed)
        loaded_seed = storage.list_seeds(sid)[0]
        assert loaded_seed.func_qualname == "demo"
        assert loaded_seed.args["count"] == 0
        assert isinstance(loaded_seed.args["path"], str)

        crash_id = storage.add_crash(sid, crash)
        assert crash_id > 0
        assert storage.list_crashes(sid) == [crash]

        trace = CrashTrace(crash_id=crash_id, snooper_log="log", minimal_repro_script="print(1)")
        assert storage.add_trace(trace) > 0
        assert storage.get_trace(crash_id) == trace
        assert storage.get_trace(9999) is None

        storage.add_metric(sid, metric)
        assert storage.list_metrics(sid) == [metric]
        assert storage.summary(sid) == {
            "findings": 1,
            "seeds": 1,
            "crashes": 1,
            "metrics": 1,
        }

    assert db_path.is_file()


def test_storage_enforces_trace_foreign_key(tmp_path: Path) -> None:
    with Storage(tmp_path / "audit.db") as storage:
        storage.create_session(tmp_path, "fuzz")
        orphan = CrashTrace(crash_id=424242, snooper_log="log", minimal_repro_script="pass")
        with pytest.raises(sqlite3.IntegrityError):
            storage.add_trace(orphan)
