#!/usr/bin/env python3
"""Run PyAudit static analysis on real open-source Python repositories."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pyaudit.analyzer.parser import analyze_path
from pyaudit.solver.rules import solve_functions


def _git_output(repo_root: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repo_root), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        return "unknown"
    return completed.stdout.strip() or "unknown"


def _relative_posix(path: Path, base: Path) -> str:
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return path.name


def _parse_repo_spec(spec: str) -> tuple[str, Path, str]:
    """Parse `name=repo_root:subdir` (or `name=repo_root`) CLI argument."""

    if "=" not in spec:
        raise ValueError(f"invalid --repo spec (expected name=path[:subdir]): {spec}")
    name, remainder = spec.split("=", maxsplit=1)
    if ":" in remainder:
        root_str, subdir = remainder.rsplit(":", maxsplit=1)
    else:
        root_str, subdir = remainder, "."
    return name.strip(), Path(root_str).expanduser().resolve(), subdir.strip() or "."


def evaluate_repository(
    name: str,
    repo_root: Path,
    scan_subdir: str,
    timeout_ms: int = 500,
) -> dict[str, Any]:
    """Scan a real open-source repository checkout and return sanitized metrics."""

    scan_path = (repo_root / scan_subdir).resolve()
    py_files = sorted(scan_path.rglob("*.py")) if scan_path.is_dir() else [scan_path]
    started = time.perf_counter()
    functions = analyze_path(scan_path)
    findings, seeds = solve_functions(functions, timeout_ms=timeout_ms)
    elapsed = time.perf_counter() - started

    rule_counts = Counter(item.rule_id for item in findings)
    severity_counts = Counter(item.severity for item in findings)
    sanitized_findings = [
        {
            "rule_id": item.rule_id,
            "file_path": _relative_posix(Path(item.file_path), repo_root),
            "lineno": item.lineno,
            "severity": item.severity,
            "message": item.message,
        }
        for item in findings
    ]
    return {
        "name": name,
        "repo_url": _git_output(repo_root, "remote", "get-url", "origin"),
        "commit_sha": _git_output(repo_root, "rev-parse", "HEAD"),
        "version_ref": _git_output(repo_root, "describe", "--tags", "--always"),
        "scan_subdir": scan_subdir,
        "python_files": len(py_files),
        "function_count": len(functions),
        "finding_count": len(findings),
        "seed_count": len(seeds),
        "elapsed_s": round(elapsed, 3),
        "findings_by_rule": {
            rule: rule_counts.get(rule, 0) for rule in ("R001", "R002", "R003", "R004", "R005")
        },
        "findings_by_severity": dict(sorted(severity_counts.items())),
        "findings": sanitized_findings,
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render real-world open-source benchmark summary as Markdown."""

    lines = [
        "# PyAudit Real-World Open-Source Static Benchmark",
        "",
        f"- Generated: `{report['generated_at']}`",
        f"- Per-query Z3 timeout: `{report['timeout_ms']} ms`",
        f"- Repositories evaluated: **{len(report['repositories'])}**",
        f"- Total Python files: **{report['totals']['python_files']}**",
        f"- Total functions analyzed: **{report['totals']['function_count']}**",
        f"- Total raw findings: **{report['totals']['finding_count']}**",
        f"- Total boundary seeds extracted: **{report['totals']['seed_count']}**",
        "",
        "## Repository summary",
        "",
        "| Repository | Commit | Scan path | Files | Functions | Findings | R001 | R002 | R003 | R004 | R005 | Seeds | Time (s) |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for repo in report["repositories"]:
        by_rule = repo["findings_by_rule"]
        lines.append(
            f"| `{repo['name']}` | `{repo['commit_sha'][:10]}` | `{repo['scan_subdir']}` | "
            f"{repo['python_files']} | {repo['function_count']} | {repo['finding_count']} | "
            f"{by_rule['R001']} | {by_rule['R002']} | {by_rule['R003']} | "
            f"{by_rule['R004']} | {by_rule['R005']} | {repo['seed_count']} | "
            f"{repo['elapsed_s']:.3f} |"
        )

    lines.extend(["", "## Sample raw findings (repo-relative paths)", ""])
    for repo in report["repositories"]:
        lines.append(f"### {repo['name']} (`{repo['commit_sha'][:10]}`)")
        lines.append("")
        if not repo["findings"]:
            lines.append("- No findings reported.")
            lines.append("")
            continue
        lines.extend(
            [
                "| Rule | Location | Message |",
                "| --- | --- | --- |",
            ]
        )
        for finding in repo["findings"][:15]:
            msg = finding["message"].replace("|", "\\|")
            lines.append(
                f"| `{finding['rule_id']}` | `{finding['file_path']}:{finding['lineno']}` | {msg} |"
            )
        if len(repo["findings"]) > 15:
            lines.append(
                f"\n_Showing first 15 of {len(repo['findings'])} findings; see `real_benchmarks.json` for full list._"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def write_chart(report: dict[str, Any], output_path: Path) -> bool:
    """Write a two-panel SVG showing repository scale and rule findings."""

    os.environ.setdefault("MPLCONFIGDIR", str(Path(tempfile.gettempdir()) / "pyaudit-matplotlib"))
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        plt.rcParams["svg.fonttype"] = "none"
    except ImportError:
        return False

    repos = report["repositories"]
    if not repos:
        return False

    names = [r["name"] for r in repos]
    functions = [r["function_count"] for r in repos]
    seeds = [r["seed_count"] for r in repos]

    fig, (ax_scale, ax_rules) = plt.subplots(1, 2, figsize=(10.4, 4.1))
    x = list(range(len(names)))
    width = 0.34

    bars_fn = ax_scale.bar(
        [i - width / 2 for i in x], functions, width=width, label="Functions", color="#4f46e5"
    )
    bars_sd = ax_scale.bar(
        [i + width / 2 for i in x], seeds, width=width, label="Boundary seeds", color="#0ea5e9"
    )
    for bar in (*bars_fn, *bars_sd):
        ax_scale.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + max(functions + seeds + [1]) * 0.02,
            str(int(bar.get_height())),
            ha="center",
            va="bottom",
            fontsize=8.5,
        )
    ax_scale.set_xticks(x, names)
    ax_scale.set_ylabel("Count")
    ax_scale.set_title("Analysis Scale & Extracted Seeds")
    ax_scale.set_ylim(0, max(functions + seeds + [1]) * 1.2)
    ax_scale.legend(frameon=False)
    ax_scale.spines[["top", "right"]].set_visible(False)

    rule_colors = {
        "R001": "#ef4444",
        "R002": "#f59e0b",
        "R003": "#8b5cf6",
        "R004": "#ec4899",
        "R005": "#14b8a6",
    }
    bottoms = [0] * len(names)
    for rule, color in rule_colors.items():
        vals = [r["findings_by_rule"][rule] for r in repos]
        if any(vals):
            ax_rules.bar(x, vals, bottom=bottoms, width=0.48, label=rule, color=color)
            bottoms = [b + v for b, v in zip(bottoms, vals, strict=True)]
    for idx, total in enumerate(bottoms):
        ax_rules.text(
            idx,
            total + max(bottoms + [1]) * 0.03,
            str(total),
            ha="center",
            va="bottom",
            fontsize=9,
        )
    ax_rules.set_xticks(x, names)
    ax_rules.set_ylabel("Raw findings")
    ax_rules.set_title("Static Findings by Rule")
    ax_rules.set_ylim(0, max(bottoms + [1]) * 1.25 + 1)
    if any(bottoms):
        ax_rules.legend(frameon=False, ncol=3)
    ax_rules.spines[["top", "right"]].set_visible(False)

    fig.suptitle("PyAudit Real Open-Source Repository Static Benchmark", fontsize=11)
    fig.tight_layout()
    fig.savefig(output_path, format="svg")
    plt.close(fig)
    return True


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        action="append",
        required=True,
        help="Repository spec in the form `name=local_repo_root:scan_subdir` (repeatable).",
    )
    parser.add_argument("--timeout-ms", type=int, default=500)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=repo_root / "experiments" / "results",
    )
    args = parser.parse_args()

    repositories: list[dict[str, Any]] = []
    for spec in args.repo:
        name, local_root, subdir = _parse_repo_spec(spec)
        repositories.append(
            evaluate_repository(name, local_root, subdir, timeout_ms=args.timeout_ms)
        )

    totals = {
        "python_files": sum(r["python_files"] for r in repositories),
        "function_count": sum(r["function_count"] for r in repositories),
        "finding_count": sum(r["finding_count"] for r in repositories),
        "seed_count": sum(r["seed_count"] for r in repositories),
        "elapsed_s": round(sum(r["elapsed_s"] for r in repositories), 3),
    }
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "timeout_ms": args.timeout_ms,
        "totals": totals,
        "repositories": repositories,
    }
    args.output_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.output_dir / "real_benchmarks.json"
    md_path = args.output_dir / "real_benchmarks.md"
    svg_path = args.output_dir / "real_benchmarks.svg"
    json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    md_path.write_text(render_markdown(report), encoding="utf-8")
    chart_written = write_chart(report, svg_path)
    print(
        f"Scanned {len(repositories)} repos: {totals['python_files']} files, "
        f"{totals['function_count']} functions, {totals['finding_count']} findings, "
        f"{totals['seed_count']} seeds in {totals['elapsed_s']:.3f}s"
    )
    print(f"Wrote {json_path}")
    print(f"Wrote {md_path}")
    if chart_written:
        print(f"Wrote {svg_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
