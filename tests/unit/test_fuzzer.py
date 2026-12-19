"""Tests for typed boundary generation, isolated workers, and the fuzz runner."""

from __future__ import annotations

import io
import json
import random
import subprocess
from pathlib import Path
from typing import Any

import pytest

from pyaudit.analyzer.parser import analyze_path, analyze_source
from pyaudit.fuzzer import runner, strategies, worker
from pyaudit.models import BoundarySeed, FunctionSpec, ParamSpec


def test_annotation_kinds_boundary_values_and_random_values() -> None:
    assert strategies._kind(None) == "int"
    assert strategies._kind("'bool'") == "bool"
    assert strategies._kind("float") == "float"
    assert strategies._kind("Decimal") == "float"
    assert strategies._kind("str | None") == "str"
    assert strategies._kind("list[int]") == "list"
    assert strategies._kind("tuple[int, ...]") == "list"
    assert strategies._kind("int") == "int"
    assert strategies._kind("CustomType") == "int"

    assert strategies._boundary_values(ParamSpec(name="x", annotation="bool")) == (False, True)
    assert len(strategies._boundary_values(ParamSpec(name="x", annotation="float"))) == 6
    assert strategies._boundary_values(ParamSpec(name="x", annotation="str"))[0] == ""
    assert strategies._boundary_values(ParamSpec(name="x", annotation="list[int]"))[0] == []
    assert 0 in strategies._boundary_values(ParamSpec(name="x", annotation="int"))

    rng = random.Random(7)
    for annotation in ("bool", "float", "str", "list[int]", "int", None):
        value = strategies._random_value(ParamSpec(name="x", annotation=annotation), rng)
        assert value is not None


def test_hypothesis_strategies_exist_and_can_be_disabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert strategies.st is not None
    for annotation in ("bool", "float", "str", "list[int]", "int"):
        strategy = strategies.hypothesis_strategy_for_param(
            ParamSpec(name="value", annotation=annotation)
        )
        assert isinstance(strategy, strategies.st.SearchStrategy)
    monkeypatch.setattr(strategies, "st", None)
    assert (
        strategies.hypothesis_strategy_for_param(ParamSpec(name="value", annotation="int")) is None
    )


def test_generate_cases_without_parameters_returns_single_empty_case() -> None:
    spec = FunctionSpec(
        file_path="demo.py",
        qualname="zero",
        lineno=1,
        params=(),
        return_type=None,
        branches=(),
    )
    assert strategies.generate_cases(spec, n_cases=10) == [{}]


def test_generate_cases_injects_matching_seeds_and_is_deterministic() -> None:
    func = analyze_source(
        "def mixed(a: int, flag: bool, /, *, count: int = 1) -> int:\n    return a + count\n"
    )[0]
    seeds = [
        BoundarySeed(func_qualname="other", args={"a": 99}, derived_from_rule="R004"),
        BoundarySeed(
            func_qualname="mixed",
            args={"a": -999, "flag": True, "count": 77},
            derived_from_rule="R004",
        ),
    ]
    first = strategies.generate_cases(func, seeds=seeds, n_cases=8, seed=123)
    second = strategies.generate_cases(func, seeds=seeds, n_cases=8, seed=123)
    assert first == second
    assert first[0] == {"a": -999, "flag": True, "count": 77}
    assert len(first) == 8
    assert all(set(item) == {"a", "flag", "count"} for item in first)


def test_generate_cases_exhausts_bool_domain_without_duplicates() -> None:
    func = analyze_source("def flag_only(flag: bool) -> bool:\n    return flag\n")[0]
    cases = strategies.generate_cases(func, n_cases=10, seed=0)
    assert cases == [{"flag": False}, {"flag": True}]


def test_generate_cases_ignores_varargs_and_kwargs() -> None:
    func = analyze_source(
        "def variadic(value: int, *args: int, **kwargs: str) -> int:\n    return value\n"
    )[0]
    cases = strategies.generate_cases(func, n_cases=3)
    assert all(set(item) == {"value"} for item in cases)


def test_generate_random_cases_is_typed_deterministic_and_bounded() -> None:
    func = analyze_source(
        "def mixed(a: int, flag: bool, /, *, label: str = 'x') -> int:\n    return a\n"
    )[0]
    first = strategies.generate_random_cases(func, n_cases=6, seed=17)
    second = strategies.generate_random_cases(func, n_cases=6, seed=17)
    assert first == second
    assert len(first) == 6
    assert all(set(item) == {"a", "flag", "label"} for item in first)
    assert all(isinstance(item["a"], int) for item in first)
    assert all(isinstance(item["flag"], bool) for item in first)
    assert all(isinstance(item["label"], str) for item in first)


def test_generate_random_cases_handles_zero_parameters_and_requested_count() -> None:
    zero = FunctionSpec(
        file_path="demo.py",
        qualname="zero",
        lineno=1,
        params=(),
        return_type=None,
        branches=(),
    )
    assert strategies.generate_random_cases(zero, n_cases=8, seed=1) == [{}]

    flag = analyze_source("def flag_only(flag: bool) -> bool:\n    return flag\n")[0]
    cases = strategies.generate_random_cases(flag, n_cases=5, seed=3)
    assert len(cases) == 2
    assert {item["flag"] for item in cases} == {False, True}


def test_worker_runs_positional_only_and_keyword_cases(tmp_path: Path) -> None:
    target = tmp_path / "target.py"
    target.write_text(
        "def explode(value: int, /, divisor: int = 1) -> int:\n"
        "    print('noise')\n"
        "    return value // divisor\n",
        encoding="utf-8",
    )
    payload: dict[str, Any] = {
        "file_path": str(target),
        "func_qualname": "explode",
        "positional": ["value"],
        "cases": [{"value": 10, "divisor": 0}, {"value": 10, "divisor": 2}],
        "seed": 9,
    }
    crashes = worker.run_payload(payload)
    assert len(crashes) == 1
    assert crashes[0]["exception_type"] == "ZeroDivisionError"
    assert crashes[0]["failing_args"] == {"value": 10, "divisor": 0}
    assert crashes[0]["seed"] == 9


def test_worker_returns_success_without_crashes(tmp_path: Path) -> None:
    target = tmp_path / "safe.py"
    target.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    payload = {
        "file_path": str(target),
        "func_qualname": "add",
        "cases": [{"a": 1, "b": 2}, {"a": 5, "b": 6}],
    }
    assert worker.run_payload(payload) == []


def test_worker_caps_crashes_at_eight(tmp_path: Path) -> None:
    target = tmp_path / "always_bad.py"
    target.write_text(
        "def bad(value: int) -> None:\n    raise RuntimeError(value)\n", encoding="utf-8"
    )
    payload = {
        "file_path": str(target),
        "func_qualname": "bad",
        "cases": [{"value": index} for index in range(12)],
    }
    crashes = worker.run_payload(payload)
    assert len(crashes) == 8
    assert all(item["exception_type"] == "RuntimeError" for item in crashes)


def test_worker_reports_import_errors_and_main_roundtrip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing = tmp_path / "missing.py"
    payload = {"file_path": str(missing), "func_qualname": "gone", "cases": [{}]}
    crashes = worker.run_payload(payload)
    assert crashes[0]["exception_type"] == "ImportError"
    assert "FileNotFoundError" in crashes[0]["traceback"]

    target = tmp_path / "echo.py"
    target.write_text("def echo(value: int) -> int:\n    return value\n", encoding="utf-8")
    good_payload = {"file_path": str(target), "func_qualname": "echo", "cases": [{"value": 3}]}
    stdin = io.StringIO(json.dumps(good_payload))
    stdout = io.StringIO()
    monkeypatch.setattr(worker.sys, "stdin", stdin)
    monkeypatch.setattr(worker.sys, "stdout", stdout)
    assert worker.main() == 0
    assert json.loads(stdout.getvalue()) == []

    monkeypatch.setattr(worker.importlib.util, "spec_from_file_location", lambda *_a, **_k: None)
    with pytest.raises(ImportError):
        worker._load_function(str(target), "echo")


def test_worker_env_preserves_existing_pythonpath(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYTHONPATH", "/custom/path")
    env = runner._worker_env()
    assert env["PYTHONPATH"].startswith(str(Path(runner.__file__).resolve().parents[2]))
    assert "/custom/path" in env["PYTHONPATH"]
    monkeypatch.delenv("PYTHONPATH", raising=False)
    assert env["PYTHONUNBUFFERED"] == "1"


def test_run_fuzz_detects_real_crash_and_batch_aggregates(tmp_path: Path) -> None:
    target = tmp_path / "maths.py"
    target.write_text(
        "def divide(total: int, count: int) -> float:\n"
        "    return total / count\n"
        "\n"
        "def safe(value: int) -> int:\n"
        "    return value + 1\n",
        encoding="utf-8",
    )
    functions = analyze_path(target)
    divide = next(item for item in functions if item.qualname == "divide")
    crashes = runner.run_fuzz(divide, n_cases=8, seed=4, timeout_s=5.0)
    assert any(item.exception_type == "ZeroDivisionError" for item in crashes)
    assert all(item.func_qualname == "divide" for item in crashes)
    assert all(item.seed == 4 for item in crashes)

    batch = runner.run_fuzz_batch(functions, n_cases=4, seed=4, timeout_s=5.0)
    assert any(item.func_qualname == "divide" for item in batch)
    assert all(item.func_qualname != "safe" for item in batch)


def test_run_fuzz_handles_missing_file_timeout_and_bad_worker_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "target.py"
    target.write_text("def ok(value: int) -> int:\n    return value\n", encoding="utf-8")
    spec = analyze_path(target)[0]
    missing_spec = spec.model_copy(update={"file_path": str(tmp_path / "absent.py")})
    assert runner.run_fuzz(missing_spec) == []

    def raise_timeout(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd="worker", timeout=0.1)

    monkeypatch.setattr(runner.subprocess, "run", raise_timeout)
    timed_out = runner.run_fuzz(spec, timeout_s=0.1)
    assert len(timed_out) == 1
    assert timed_out[0].exception_type == "TimeoutExpired"
    assert "_timeout_seconds" in timed_out[0].failing_args

    bad_json = subprocess.CompletedProcess(
        args=["worker"], returncode=1, stdout="broken", stderr=""
    )
    monkeypatch.setattr(runner.subprocess, "run", lambda *_a, **_k: bad_json)
    worker_errors = runner.run_fuzz(spec)
    assert worker_errors[0].exception_type == "WorkerError"
    assert worker_errors[0].traceback == "broken"

    partial = subprocess.CompletedProcess(
        args=["worker"],
        returncode=0,
        stdout=json.dumps(
            [
                {},
                {
                    "failing_args": None,
                    "exception_type": "Boom",
                    "traceback": None,
                    "seed": 11,
                },
            ]
        ),
        stderr="",
    )
    monkeypatch.setattr(runner.subprocess, "run", lambda *_a, **_k: partial)
    normalized = runner.run_fuzz(spec, seed=5)
    assert normalized[0].exception_type == "UnknownError"
    assert normalized[0].failing_args == {}
    assert normalized[0].seed == 5
    assert normalized[1].exception_type == "Boom"
    assert normalized[1].traceback == ""
    assert normalized[1].seed == 11


def test_run_fuzz_cases_collects_branch_coverage(tmp_path: Path) -> None:
    target = tmp_path / "branches.py"
    target.write_text(
        "def classify(value: int) -> str:\n"
        "    if value == 0:\n"
        "        return 'zero'\n"
        "    if value > 10:\n"
        "        return 'high'\n"
        "    return 'other'\n",
        encoding="utf-8",
    )
    func = analyze_path(target)[0]
    cov_partial = tmp_path / "partial.cov"
    cov_full = tmp_path / "full.cov"

    runner.run_fuzz_cases(func, [{"value": 1}], seed=1, coverage_file=cov_partial)
    runner.run_fuzz_cases(
        func,
        [{"value": 0}, {"value": 20}, {"value": 1}],
        seed=1,
        coverage_file=cov_full,
    )
    partial_metrics = runner.measure_coverage([target], [cov_partial])
    full_metrics = runner.measure_coverage([target], [cov_full])

    assert partial_metrics["available"] is True
    assert full_metrics["available"] is True
    assert full_metrics["num_branches"] == 4
    assert full_metrics["covered_branches"] == 4
    assert full_metrics["branch_coverage_pct"] == 100.0
    assert partial_metrics["branch_coverage_pct"] < full_metrics["branch_coverage_pct"]

    empty_metrics = runner.measure_coverage([target], [tmp_path / "missing.cov"])
    assert empty_metrics["available"] is True
    assert empty_metrics["num_branches"] == 0

    direct_cov = tmp_path / "direct.cov"
    direct_crashes = worker.run_payload(
        {
            "file_path": str(target),
            "func_qualname": "classify",
            "cases": [{"value": 0}, {"value": 20}, {"value": 1}],
            "coverage_file": str(direct_cov),
        }
    )
    assert direct_crashes == []
    assert runner.measure_coverage([target], [direct_cov])["branch_coverage_pct"] == 100.0
