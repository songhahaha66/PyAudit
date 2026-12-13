#!/usr/bin/env python3
"""Initial single-seed comparison of random fuzzing vs Z3-guided fuzzing."""

from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pyaudit.analyzer.parser import analyze_path
from pyaudit.fuzzer.runner import run_fuzz_cases
from pyaudit.fuzzer.strategies import generate_cases, generate_random_cases
from pyaudit.models import BoundarySeed, FunctionSpec, FuzzCrash
from pyaudit.solver.rules import solve_functions


def _summarize(
    variant: str,
    functions: list[FunctionSpec],
    seeds: list[BoundarySeed],
    n_cases: int,
    seed: int,
    timeout_s: float,
    guided: bool,
) -> dict[str, Any]:
    started = time.perf_counter()
    crashes: list[FuzzCrash] = []
    generated_cases = 0
    for func in functions:
        cases = (
            generate_cases(func, seeds=seeds, n_cases=n_cases, seed=seed)
            if guided
            else generate_random_cases(func, n_cases=n_cases, seed=seed)
        )
        generated_cases += len(cases)
        crashes.extend(run_fuzz_cases(func, cases, seed=seed, timeout_s=timeout_s))
    return {
        "variant": variant,
        "cases_generated": generated_cases,
        "crashes": len(crashes),
        "crashing_functions": sorted({item.func_qualname for item in crashes}),
        "exception_counts": dict(sorted(Counter(item.exception_type for item in crashes).items())),
        "elapsed_s": round(time.perf_counter() - started, 4),
    }


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=repo_root / "tests" / "fixtures" / "sample_project")
    parser.add_argument("--n-cases", type=int, default=64)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--timeout-s", type=float, default=5.0)
    parser.add_argument("--output-dir", type=Path, default=repo_root / "experiments" / "results")
    args = parser.parse_args()

    functions = analyze_path(args.target.resolve())
    _, seeds = solve_functions(functions)
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "n_cases": args.n_cases,
        "seed": args.seed,
        "random": _summarize("random", functions, seeds, args.n_cases, args.seed, args.timeout_s, False),
        "guided": _summarize("z3-guided", functions, seeds, args.n_cases, args.seed, args.timeout_s, True),
    }
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "ablation.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
