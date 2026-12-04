"""Tests for standalone reproduction scripts and isolated trace recording."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from pyaudit.models import FuzzCrash
from pyaudit.tracer import recorder, repro


def test_generate_repro_script_is_executable_and_reproduces_failure(tmp_path: Path) -> None:
    target = tmp_path / "target.py"
    target.write_text(
        "def explode(total: int, count: int) -> float:\n    return total / count\n",
        encoding="utf-8",
    )
    script = repro.generate_repro_script("explode", str(target), {"count": 0, "total": 5})
    assert "QUALNAME = 'explode'" in script
    assert "'count': 0" in script
    assert "pysnooper" in script

    script_path = tmp_path / "repro.py"
    script_path.write_text(script, encoding="utf-8")
    completed = subprocess.run(
        [str(Path(__import__("sys").executable)), str(script_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode != 0
    assert "ZeroDivisionError" in completed.stderr


def test_record_crash_captures_pysnooper_log(tmp_path: Path) -> None:
    target = tmp_path / "target.py"
    target.write_text(
        "def fail(value: int) -> None:\n    if value < 0:\n        raise ValueError(value)\n",
        encoding="utf-8",
    )
    crash = FuzzCrash(
        func_qualname="fail",
        file_path=str(target),
        failing_args={"value": -3},
        exception_type="ValueError",
        traceback="traceback",
        seed=1,
    )
    trace = recorder.record_crash(crash, crash_id=42, timeout_s=5.0)
    assert trace.crash_id == 42
    assert "ValueError" in trace.snooper_log
    assert "FAILING_ARGS" in trace.minimal_repro_script
    assert str(target.resolve()) in trace.minimal_repro_script


def test_record_crash_falls_back_when_subprocess_has_no_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def empty_run(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=["repro"], returncode=0, stdout="", stderr="")

    monkeypatch.setattr(recorder.subprocess, "run", empty_run)
    crash = FuzzCrash(
        func_qualname="demo",
        file_path="demo.py",
        failing_args={},
        exception_type="ValueError",
        traceback="",
    )
    trace = recorder.record_crash(crash, crash_id=7)
    assert trace.crash_id == 7
    assert trace.snooper_log == "process exited with code 0"


def test_record_crash_handles_timeout_with_partial_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def raise_timeout(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(
            cmd="repro",
            timeout=0.1,
            output=b"partial stdout",
            stderr="partial stderr",
        )

    monkeypatch.setattr(recorder.subprocess, "run", raise_timeout)
    crash = FuzzCrash(
        func_qualname="loop",
        file_path="loop.py",
        failing_args={},
        exception_type="TimeoutExpired",
        traceback="",
    )
    trace = recorder.record_crash(crash, crash_id=3, timeout_s=0.1)
    assert "Trace replay exceeded 0.10s timeout" in trace.snooper_log
    assert "partial stdout" in trace.snooper_log
    assert "partial stderr" in trace.snooper_log


def test_record_crashes_maps_ids_and_rejects_length_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[int, int]] = []

    def fake_record(crash: FuzzCrash, crash_id: int = 0, timeout_s: float = 5.0) -> Any:
        calls.append((crash_id, int(timeout_s)))
        return recorder.CrashTrace(
            crash_id=crash_id,
            snooper_log=crash.func_qualname,
            minimal_repro_script="pass",
        )

    monkeypatch.setattr(recorder, "record_crash", fake_record)
    crashes = [
        FuzzCrash(
            func_qualname="first",
            file_path="a.py",
            failing_args={},
            exception_type="ValueError",
            traceback="",
        ),
        FuzzCrash(
            func_qualname="second",
            file_path="b.py",
            failing_args={},
            exception_type="TypeError",
            traceback="",
        ),
    ]
    default_traces = recorder.record_crashes(crashes, timeout_s=2.0)
    assert [trace.crash_id for trace in default_traces] == [0, 0]
    assert calls == [(0, 2), (0, 2)]
    mapped = recorder.record_crashes(crashes, crash_ids=[10, 20], timeout_s=3.0)
    assert [trace.crash_id for trace in mapped] == [10, 20]
    with pytest.raises(ValueError):
        recorder.record_crashes(crashes, crash_ids=[1])
