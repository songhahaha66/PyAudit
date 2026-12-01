"""Run fuzz batches in subprocesses with hard timeouts."""

from __future__ import annotations

import json
import os
import subprocess
import sys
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
