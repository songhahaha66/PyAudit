#!/usr/bin/env python3
"""Compare purely random fuzzing with Z3-boundary-guided fuzzing across seeds and branch coverage."""

from __future__ import annotations

import argparse
import json
import os
import statistics
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pyaudit.analyzer.parser import analyze_path
from pyaudit.fuzzer.runner import measure_coverage, run_fuzz_cases
from pyaudit.fuzzer.strategies import generate_cases, generate_random_cases
from pyaudit.models import BoundarySeed, FunctionSpec, FuzzCrash
from pyaudit.solver.rules import solve_functions

DEFAULT_SEEDS = (7, 13, 29, 42, 99)


def _display_path(path: Path, repo_root: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return str(resolved)


def _parse_seeds(raw: str) -> list[int]:
    seeds = [int(item.strip()) for item in raw.split(",") if item.strip()]
    if not seeds:
        raise ValueError("at least one seed is required")
    return seeds


def _mean_std(values: list[float]) -> tuple[float, float]:
    if not values:
        return 0.0, 0.0
    mean_val = statistics.mean(values)
    std_val = statistics.stdev(values) if len(values) > 1 else 0.0
    return round(mean_val, 2), round(std_val, 2)


def _summarize_seed(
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
    per_function: list[dict[str, Any]] = []
    generated_cases = 0
    target_files = sorted({Path(func.file_path).resolve() for func in functions})

    with tempfile.TemporaryDirectory(prefix=f"pyaudit-ablation-{variant}-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        data_files: list[Path] = []
        for idx, func in enumerate(functions):
            cases = (
                generate_cases(func, seeds=seeds, n_cases=n_cases, seed=seed)
                if guided
                else generate_random_cases(func, n_cases=n_cases, seed=seed)
            )
            generated_cases += len(cases)
            cov_file = tmp_path / f"worker_{idx}.cov"
            func_crashes = run_fuzz_cases(
                func,
                cases,
                seed=seed,
                timeout_s=timeout_s,
                coverage_file=cov_file,
            )
            data_files.append(cov_file)
            crashes.extend(func_crashes)
            per_function.append(
                {
                    "qualname": func.qualname,
                    "cases": len(cases),
                    "crashes": len(func_crashes),
                    "exceptions": sorted({item.exception_type for item in func_crashes}),
                }
            )
        cov_metrics = measure_coverage(target_files, data_files)

    elapsed = time.perf_counter() - started
    return {
        "variant": variant,
        "seed": seed,
        "guided_by_z3": guided,
        "functions": len(functions),
        "cases_generated": generated_cases,
        "crashes": len(crashes),
        "crashing_functions": sorted({item.func_qualname for item in crashes}),
        "exception_counts": dict(sorted(Counter(item.exception_type for item in crashes).items())),
        "coverage": cov_metrics,
        "elapsed_s": round(elapsed, 4),
        "per_function": per_function,
    }


def _aggregate_runs(variant: str, guided: bool, runs: list[dict[str, Any]]) -> dict[str, Any]:
    crashes_mean, crashes_std = _mean_std([float(r["crashes"]) for r in runs])
    funcs_mean, funcs_std = _mean_std([float(len(r["crashing_functions"])) for r in runs])
    line_mean, line_std = _mean_std([float(r["coverage"]["line_coverage_pct"]) for r in runs])
    branch_mean, branch_std = _mean_std([float(r["coverage"]["branch_coverage_pct"]) for r in runs])
    comb_mean, comb_std = _mean_std([float(r["coverage"]["percent_covered"]) for r in runs])
    elapsed_mean, elapsed_std = _mean_std([float(r["elapsed_s"]) for r in runs])

    per_func_map: dict[str, list[dict[str, Any]]] = {}
    for run in runs:
        for item in run["per_function"]:
            per_func_map.setdefault(item["qualname"], []).append(item)

    per_function_summary: list[dict[str, Any]] = []
    for qualname, entries in per_func_map.items():
        mean_c, std_c = _mean_std([float(entry["crashes"]) for entry in entries])
        exceptions = sorted({exc for entry in entries for exc in entry["exceptions"]})
        hit_seeds = sum(1 for entry in entries if entry["crashes"] > 0)
        per_function_summary.append(
            {
                "qualname": qualname,
                "cases_per_seed": entries[0]["cases"],
                "crashes_mean": mean_c,
                "crashes_std": std_c,
                "hit_seeds": hit_seeds,
                "total_seeds": len(entries),
                "exceptions": exceptions,
            }
        )

    return {
        "variant": variant,
        "guided_by_z3": guided,
        "seed_count": len(runs),
        "functions": runs[0]["functions"] if runs else 0,
        "cases_per_seed": runs[0]["cases_generated"] if runs else 0,
        "crashes_total": sum(r["crashes"] for r in runs),
        "crashes_mean": crashes_mean,
        "crashes_std": crashes_std,
        "crashing_functions_mean": funcs_mean,
        "crashing_functions_std": funcs_std,
        "line_coverage_mean_pct": line_mean,
        "line_coverage_std_pct": line_std,
        "branch_coverage_mean_pct": branch_mean,
        "branch_coverage_std_pct": branch_std,
        "combined_coverage_mean_pct": comb_mean,
        "combined_coverage_std_pct": comb_std,
        "elapsed_mean_s": elapsed_mean,
        "elapsed_std_s": elapsed_std,
        "per_function": per_function_summary,
        "runs": runs,
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render the multi-seed coverage and crash ablation comparison as Markdown."""

    random_agg = report["random"]
    guided_agg = report["guided"]
    seed_list = ", ".join(str(s) for s in report["seeds"])
    lines = [
        "# PyAudit Fuzzing Ablation",
        "",
        f"- Generated: `{report['generated_at']}`",
        f"- Target: `{report['target']}`",
        f"- Functions: **{guided_agg['functions']}**",
        f"- Cases requested per function per seed: **{report['n_cases']}** "
        f"({guided_agg['cases_per_seed']} cases/seed)",
        f"- Seeds ({len(report['seeds'])}): `{seed_list}`",
        "",
        "## Summary (Mean ± Std across seeds)",
        "",
        "| Variant | Cases/seed | Crashes | Crashing functions | Line cov (%) | Branch cov (%) | Time (s) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| Random | {random_agg['cases_per_seed']} | "
        f"{random_agg['crashes_mean']:.2f} ± {random_agg['crashes_std']:.2f} | "
        f"{random_agg['crashing_functions_mean']:.2f} ± {random_agg['crashing_functions_std']:.2f} | "
        f"{random_agg['line_coverage_mean_pct']:.2f} ± {random_agg['line_coverage_std_pct']:.2f} | "
        f"{random_agg['branch_coverage_mean_pct']:.2f} ± {random_agg['branch_coverage_std_pct']:.2f} | "
        f"{random_agg['elapsed_mean_s']:.2f} ± {random_agg['elapsed_std_s']:.2f} |",
        f"| Z3-guided | {guided_agg['cases_per_seed']} | "
        f"{guided_agg['crashes_mean']:.2f} ± {guided_agg['crashes_std']:.2f} | "
        f"{guided_agg['crashing_functions_mean']:.2f} ± {guided_agg['crashing_functions_std']:.2f} | "
        f"{guided_agg['line_coverage_mean_pct']:.2f} ± {guided_agg['line_coverage_std_pct']:.2f} | "
        f"{guided_agg['branch_coverage_mean_pct']:.2f} ± {guided_agg['branch_coverage_std_pct']:.2f} | "
        f"{guided_agg['elapsed_mean_s']:.2f} ± {guided_agg['elapsed_std_s']:.2f} |",
        "",
        "## Per-seed results",
        "",
        "| Seed | Random crashes | Guided crashes | Random branch cov (%) | Guided branch cov (%) | Random line cov (%) | Guided line cov (%) |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r_run, g_run in zip(random_agg["runs"], guided_agg["runs"], strict=True):
        lines.append(
            f"| {r_run['seed']} | {r_run['crashes']} | {g_run['crashes']} | "
            f"{r_run['coverage']['branch_coverage_pct']:.2f}% | "
            f"{g_run['coverage']['branch_coverage_pct']:.2f}% | "
            f"{r_run['coverage']['line_coverage_pct']:.2f}% | "
            f"{g_run['coverage']['line_coverage_pct']:.2f}% |"
        )

    lines.extend(
        [
            "",
            "## Per-function crash summary",
            "",
            "| Function | Random mean crashes (hit seeds) | Guided mean crashes (hit seeds) | Guided exceptions |",
            "| --- | ---: | ---: | --- |",
        ]
    )
    guided_map = {item["qualname"]: item for item in guided_agg["per_function"]}
    for item in random_agg["per_function"]:
        guided = guided_map.get(item["qualname"], {})
        exceptions = ", ".join(guided.get("exceptions", [])) or "—"
        lines.append(
            f"| {item['qualname']} | "
            f"{item['crashes_mean']:.2f} ({item['hit_seeds']}/{item['total_seeds']}) | "
            f"{guided.get('crashes_mean', 0.0):.2f} "
            f"({guided.get('hit_seeds', 0)}/{guided.get('total_seeds', 0)}) | "
            f"{exceptions} |"
        )

    branch_delta = round(
        guided_agg["branch_coverage_mean_pct"] - random_agg["branch_coverage_mean_pct"], 2
    )
    crash_delta = round(guided_agg["crashes_mean"] - random_agg["crashes_mean"], 2)
    if crash_delta >= 0:
        crash_phrase = f"平均多触发 {crash_delta:.2f} 次崩溃"
    else:
        crash_phrase = f"平均少触发 {abs(crash_delta):.2f} 次崩溃"
    if branch_delta >= 0:
        branch_phrase = f"分支覆盖率高出 {branch_delta:.2f} 个百分点"
    else:
        branch_phrase = f"分支覆盖率低 {abs(branch_delta):.2f} 个百分点"
    lines.extend(
        [
            "",
            "## Observation",
            "",
            f"{len(report['seeds'])} 组种子上，Z3 引导策略相比纯随机策略{crash_phrase}，{branch_phrase}。",
            "",
        ]
    )
    return "\n".join(lines)


def write_chart(report: dict[str, Any], output_path: Path) -> bool:
    """Write a two-panel SVG comparing crashes and coverage.py branch coverage."""

    os.environ.setdefault("MPLCONFIGDIR", str(Path(tempfile.gettempdir()) / "pyaudit-matplotlib"))
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        plt.rcParams["svg.fonttype"] = "none"
    except ImportError:
        return False

    random_agg = report["random"]
    guided_agg = report["guided"]
    fig, (ax_left, ax_right) = plt.subplots(1, 2, figsize=(10.2, 4.1))
    width = 0.34
    positions = [0.0, 1.0]

    left_random = [random_agg["crashes_mean"], random_agg["crashing_functions_mean"]]
    left_random_err = [random_agg["crashes_std"], random_agg["crashing_functions_std"]]
    left_guided = [guided_agg["crashes_mean"], guided_agg["crashing_functions_mean"]]
    left_guided_err = [guided_agg["crashes_std"], guided_agg["crashing_functions_std"]]

    for offset, values, errs, color, label in (
        (-width / 2, left_random, left_random_err, "#94a3b8", "Random"),
        (width / 2, left_guided, left_guided_err, "#4f46e5", "Z3-guided"),
    ):
        bars = ax_left.bar(
            [pos + offset for pos in positions],
            values,
            width=width,
            yerr=errs,
            capsize=4,
            label=label,
            color=color,
        )
        for bar, err in zip(bars, errs, strict=True):
            ax_left.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() + err + 0.35,
                f"{bar.get_height():.1f}",
                ha="center",
                va="bottom",
                fontsize=9,
            )
    ax_left.set_xticks(positions, ["Mean crashes", "Crashing functions"])
    ax_left.set_ylabel("Count (mean ± std)")
    ax_left.set_title("Crash Discovery")
    ax_left.set_ylim(0, max(left_guided) * 1.25 + 2)
    ax_left.legend(frameon=False)
    ax_left.spines[["top", "right"]].set_visible(False)

    right_random = [
        random_agg["line_coverage_mean_pct"],
        random_agg["branch_coverage_mean_pct"],
    ]
    right_random_err = [
        random_agg["line_coverage_std_pct"],
        random_agg["branch_coverage_std_pct"],
    ]
    right_guided = [
        guided_agg["line_coverage_mean_pct"],
        guided_agg["branch_coverage_mean_pct"],
    ]
    right_guided_err = [
        guided_agg["line_coverage_std_pct"],
        guided_agg["branch_coverage_std_pct"],
    ]

    for offset, values, errs, color, label in (
        (-width / 2, right_random, right_random_err, "#94a3b8", "Random"),
        (width / 2, right_guided, right_guided_err, "#0ea5e9", "Z3-guided"),
    ):
        bars = ax_right.bar(
            [pos + offset for pos in positions],
            values,
            width=width,
            yerr=errs,
            capsize=4,
            label=label,
            color=color,
        )
        for bar, err in zip(bars, errs, strict=True):
            ax_right.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() + err + 1.5,
                f"{bar.get_height():.1f}%",
                ha="center",
                va="bottom",
                fontsize=9,
            )
    ax_right.set_xticks(positions, ["Line coverage", "Branch coverage"])
    ax_right.set_ylabel("Coverage (%)")
    ax_right.set_title("coverage.py Code Coverage")
    ax_right.set_ylim(0, 114)
    ax_right.legend(frameon=False)
    ax_right.spines[["top", "right"]].set_visible(False)

    fig.suptitle(
        f"Random vs Z3-guided Fuzzing ({len(report['seeds'])} seeds, {report['n_cases']} cases/fn)",
        fontsize=11,
    )
    fig.tight_layout()
    fig.savefig(output_path, format="svg")
    plt.close(fig)
    return True


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--target",
        type=Path,
        default=repo_root / "tests" / "fixtures" / "sample_project",
        help="File or directory to compare.",
    )
    parser.add_argument("--n-cases", type=int, default=64)
    parser.add_argument(
        "--seeds",
        type=str,
        default=",".join(str(s) for s in DEFAULT_SEEDS),
        help="Comma-separated list of random seeds.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="Optional single random seed override for quick runs.",
    )
    parser.add_argument("--timeout-s", type=float, default=5.0)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=repo_root / "experiments" / "results",
    )
    args = parser.parse_args()

    seeds = [args.seed] if args.seed is not None else _parse_seeds(args.seeds)
    target = args.target.resolve()
    functions = analyze_path(target)
    _, boundary_seeds = solve_functions(functions)

    random_runs = [
        _summarize_seed(
            "random",
            functions,
            boundary_seeds,
            args.n_cases,
            seed,
            args.timeout_s,
            guided=False,
        )
        for seed in seeds
    ]
    guided_runs = [
        _summarize_seed(
            "z3-guided",
            functions,
            boundary_seeds,
            args.n_cases,
            seed,
            args.timeout_s,
            guided=True,
        )
        for seed in seeds
    ]
    random_agg = _aggregate_runs("random", False, random_runs)
    guided_agg = _aggregate_runs("z3-guided", True, guided_runs)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": _display_path(target, repo_root),
        "n_cases": args.n_cases,
        "seeds": seeds,
        "random": random_agg,
        "guided": guided_agg,
    }
    args.output_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.output_dir / "ablation.json"
    md_path = args.output_dir / "ablation.md"
    svg_path = args.output_dir / "ablation.svg"
    json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    md_path.write_text(render_markdown(report), encoding="utf-8")
    chart_written = write_chart(report, svg_path)
    print(
        f"Random: crashes={random_agg['crashes_mean']:.2f}±{random_agg['crashes_std']:.2f}, "
        f"branch_cov={random_agg['branch_coverage_mean_pct']:.2f}%±"
        f"{random_agg['branch_coverage_std_pct']:.2f}%"
    )
    print(
        f"Z3-guided: crashes={guided_agg['crashes_mean']:.2f}±{guided_agg['crashes_std']:.2f}, "
        f"branch_cov={guided_agg['branch_coverage_mean_pct']:.2f}%±"
        f"{guided_agg['branch_coverage_std_pct']:.2f}%"
    )
    print(f"Wrote {json_path}")
    print(f"Wrote {md_path}")
    if chart_written:
        print(f"Wrote {svg_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
