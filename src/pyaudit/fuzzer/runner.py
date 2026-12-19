"""Run fuzz batches in subprocesses with hard timeouts."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from pyaudit.fuzzer.strategies import generate_cases
from pyaudit.models import BoundarySeed, FunctionSpec, FuzzCrash


def _worker_env() -> dict[str, str]:
    env = os.environ.copy()
    src_root = str(Path(__file__).resolve().parents[2])
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = f"{src_root}{os.pathsep}{existing}" if existing else src_root
    env.setdefault("PYTHONUNBUFFERED", "1")
    return env


def run_fuzz_cases(
    func: FunctionSpec,
    cases: list[dict[str, Any]],
    seed: int = 0,
    timeout_s: float = 5.0,
    coverage_file: Path | None = None,
) -> list[FuzzCrash]:
    """Execute pre-generated cases in a fresh interpreter and convert failures."""

    file_path = Path(func.file_path)
    if not file_path.is_file():
        return []
    payload: dict[str, Any] = {
        "file_path": str(file_path.resolve()),
        "func_qualname": func.qualname,
        "cases": cases,
        "seed": seed,
        "positional": [param.name for param in func.params if param.kind == "posonly"],
    }
    if coverage_file is not None:
        payload["coverage_file"] = str(coverage_file.resolve())
    try:
        completed = subprocess.run(
            [sys.executable, "-m", "pyaudit.fuzzer.worker"],
            input=json.dumps(payload, ensure_ascii=False),
            text=True,
            capture_output=True,
            timeout=timeout_s,
            env=_worker_env(),
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [
            FuzzCrash(
                func_qualname=func.qualname,
                file_path=func.file_path,
                failing_args={"_timeout_seconds": timeout_s},
                exception_type="TimeoutExpired",
                traceback=f"Fuzz worker exceeded {timeout_s:.2f}s hard timeout",
                seed=seed,
            )
        ]
    try:
        raw: list[dict[str, Any]] = json.loads(completed.stdout or "[]")
    except json.JSONDecodeError:
        raw = [
            {
                "failing_args": {},
                "exception_type": "WorkerError",
                "traceback": completed.stderr or completed.stdout,
                "seed": seed,
            }
        ]
    return [
        FuzzCrash(
            func_qualname=func.qualname,
            file_path=func.file_path,
            failing_args=dict(item.get("failing_args") or {}),
            exception_type=str(item.get("exception_type") or "UnknownError"),
            traceback=str(item.get("traceback") or ""),
            seed=item.get("seed", seed),
        )
        for item in raw
    ]


def run_fuzz(
    func: FunctionSpec,
    seeds: list[BoundarySeed] | None = None,
    n_cases: int = 32,
    seed: int = 0,
    timeout_s: float = 5.0,
) -> list[FuzzCrash]:
    """Fuzz one function in a fresh interpreter and convert failures to contracts."""

    cases = generate_cases(func, seeds=seeds, n_cases=n_cases, seed=seed)
    return run_fuzz_cases(func, cases, seed=seed, timeout_s=timeout_s)


def measure_coverage(target_files: list[Path], data_files: list[Path]) -> dict[str, Any]:
    """Combine worker coverage files and compute line/branch coverage via coverage.py."""

    empty: dict[str, Any] = {
        "available": False,
        "num_statements": 0,
        "covered_lines": 0,
        "line_coverage_pct": 0.0,
        "num_branches": 0,
        "covered_branches": 0,
        "branch_coverage_pct": 0.0,
        "percent_covered": 0.0,
    }
    try:
        import coverage
    except ImportError:  # pragma: no cover - optional dependency path
        return empty

    resolved_targets = sorted({str(path.resolve()) for path in target_files if path.is_file()})
    existing_data = [str(path.resolve()) for path in data_files if path.is_file()]
    if not resolved_targets or not existing_data:
        return {**empty, "available": True}

    with tempfile.TemporaryDirectory(prefix="pyaudit-cov-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        combined_file = tmp_path / ".coverage"
        report_file = tmp_path / "coverage.json"
        cov = coverage.Coverage(branch=True, config_file=False, data_file=str(combined_file))
        cov.combine(data_paths=existing_data, strict=False, keep=True)
        cov.json_report(morfs=resolved_targets, outfile=str(report_file))
        report = json.loads(report_file.read_text(encoding="utf-8"))

    totals = report.get("totals", {})
    num_statements = int(totals.get("num_statements", 0))
    covered_lines = int(totals.get("covered_lines", 0))
    num_branches = int(totals.get("num_branches", 0))
    covered_branches = int(totals.get("covered_branches", 0))
    line_pct = (covered_lines / num_statements * 100.0) if num_statements else 0.0
    branch_pct = (covered_branches / num_branches * 100.0) if num_branches else 0.0
    return {
        "available": True,
        "num_statements": num_statements,
        "covered_lines": covered_lines,
        "line_coverage_pct": round(line_pct, 2),
        "num_branches": num_branches,
        "covered_branches": covered_branches,
        "branch_coverage_pct": round(branch_pct, 2),
        "percent_covered": round(float(totals.get("percent_covered", 0.0)), 2),
    }


def run_fuzz_batch(
    functions: list[FunctionSpec],
    seeds: list[BoundarySeed] | None = None,
    n_cases: int = 32,
    seed: int = 0,
    timeout_s: float = 5.0,
) -> list[FuzzCrash]:
    """Fuzz a list of functions sequentially, each in its own subprocess."""

    crashes: list[FuzzCrash] = []
    for func in functions:
        crashes.extend(
            run_fuzz(
                func,
                seeds=seeds,
                n_cases=n_cases,
                seed=seed,
                timeout_s=timeout_s,
            )
        )
    return crashes
