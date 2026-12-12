#!/usr/bin/env python3
"""Evaluate PyAudit static rules on synthetic fixtures and optional targets."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pyaudit.analyzer.parser import analyze_path
from pyaudit.solver.rules import solve_functions


def _display_path(path: Path, repo_root: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return str(resolved)


def _finding_record(finding: Any, base_root: Path) -> dict[str, Any]:
    return {
        "rule_id": finding.rule_id,
        "file_path": _display_path(Path(finding.file_path), base_root),
        "lineno": finding.lineno,
        "severity": finding.severity,
        "message": finding.message,
    }


def evaluate_fixtures(fixtures_root: Path, repo_root: Path | None = None) -> dict[str, Any]:
    """Run every vulnerable and clean fixture and compute detection/false positives."""

    base_root = repo_root or fixtures_root.parent.parent
    vulnerable_files = sorted((fixtures_root / "vulnerable").glob("*.py"))
    clean_files = sorted((fixtures_root / "clean").glob("*.py"))
    cases: list[dict[str, Any]] = []
    per_rule_total: Counter[str] = Counter()
    per_rule_detected: Counter[str] = Counter()

    for path in vulnerable_files:
        expected = path.stem.split("_", maxsplit=1)[0].upper()
        functions = analyze_path(path)
        findings, seeds = solve_functions(functions)
        actual_rules = [item.rule_id for item in findings]
        detected = expected in actual_rules
        per_rule_total[expected] += 1
        per_rule_detected[expected] += int(detected)
        cases.append(
            {
                "file": path.name,
                "kind": "vulnerable",
                "expected_rule": expected,
                "detected": detected,
                "false_positives": sum(rule != expected for rule in actual_rules),
                "findings": [_finding_record(item, base_root) for item in findings],
                "seed_count": len(seeds),
                "function_count": len(functions),
            }
        )

    for path in clean_files:
        functions = analyze_path(path)
        findings, seeds = solve_functions(functions)
        cases.append(
            {
                "file": path.name,
                "kind": "clean",
                "expected_rule": None,
                "detected": False,
                "false_positives": len(findings),
                "findings": [_finding_record(item, base_root) for item in findings],
                "seed_count": len(seeds),
                "function_count": len(functions),
            }
        )

    detected_count = sum(item["detected"] for item in cases)
    false_positives = sum(item["false_positives"] for item in cases)
    total_cases = len(cases)
    per_rule = {
        rule: {
            "total": per_rule_total[rule],
            "detected": per_rule_detected[rule],
            "recall": round(per_rule_detected[rule] / per_rule_total[rule], 4),
        }
        for rule in sorted(per_rule_total)
    }
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "fixture_root": str(fixtures_root),
        "total_cases": total_cases,
        "vulnerable_cases": len(vulnerable_files),
        "clean_cases": len(clean_files),
        "detected_vulnerable_cases": detected_count,
        "detection_rate": round(detected_count / len(vulnerable_files), 4)
        if vulnerable_files
        else 0.0,
        "false_positive_findings": false_positives,
        "false_positive_rate": round(false_positives / total_cases, 4) if total_cases else 0.0,
        "per_rule": per_rule,
        "cases": cases,
    }


def evaluate_targets(targets: list[Path]) -> list[dict[str, Any]]:
    """Run static analysis on arbitrary files/directories for benchmark expansion."""

    results: list[dict[str, Any]] = []
    for target in targets:
        functions = analyze_path(target)
        findings, seeds = solve_functions(functions)
        rule_counts = Counter(item.rule_id for item in findings)
        results.append(
            {
                "target": str(target),
                "function_count": len(functions),
                "finding_count": len(findings),
                "seed_count": len(seeds),
                "findings_by_rule": dict(sorted(rule_counts.items())),
            }
        )
    return results


def render_markdown(report: dict[str, Any]) -> str:
    """Render a compact benchmark summary next to the JSON output."""

    lines = [
        "# PyAudit Static Benchmark",
        "",
        f"- Generated: `{report['generated_at']}`",
        f"- Fixture root: `{report['fixture_root']}`",
        f"- Total cases: **{report['total_cases']}** "
        f"({report['vulnerable_cases']} vulnerable, {report['clean_cases']} clean)",
        f"- Detection rate: **{report['detection_rate']:.1%}**",
        f"- False-positive rate: **{report['false_positive_rate']:.2%}** "
        f"({report['false_positive_findings']} findings)",
        "",
        "## Recall by rule",
        "",
        "| Rule | Detected | Total | Recall |",
        "| --- | ---: | ---: | ---: |",
    ]
    for rule, values in report["per_rule"].items():
        lines.append(
            f"| {rule} | {values['detected']} | {values['total']} | {values['recall']:.1%} |"
        )
    lines.extend(
        [
            "",
            "## Per-case results",
            "",
            "| File | Kind | Expected | Findings | FP | Seeds |",
            "| --- | --- | --- | --- | ---: | ---: |",
        ]
    )
    for case in report["cases"]:
        rules = ", ".join(item["rule_id"] for item in case["findings"]) or "—"
        lines.append(
            f"| {case['file']} | {case['kind']} | {case['expected_rule'] or '—'} | "
            f"{rules} | {case['false_positives']} | {case['seed_count']} |"
        )
    target_results = report.get("targets", [])
    if target_results:
        lines.extend(
            [
                "",
                "## Additional targets",
                "",
                "| Target | Functions | Findings | Seeds | Rules |",
                "| --- | ---: | ---: | ---: | --- |",
            ]
        )
        for item in target_results:
            rules = ", ".join(f"{rule}:{count}" for rule, count in item["findings_by_rule"].items())
            lines.append(
                f"| {item['target']} | {item['function_count']} | {item['finding_count']} | "
                f"{item['seed_count']} | {rules or '—'} |"
            )
    return "\n".join(lines) + "\n"


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fixtures",
        type=Path,
        default=repo_root / "tests" / "fixtures",
        help="Fixture root containing vulnerable/ and clean/.",
    )
    parser.add_argument(
        "--target",
        action="append",
        type=Path,
        default=[],
        help="Optional extra file/directory to scan; may be repeated.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=repo_root / "experiments" / "results",
        help="Directory for benchmarks.json and benchmarks.md.",
    )
    args = parser.parse_args()

    report = evaluate_fixtures(args.fixtures.resolve(), repo_root=repo_root)
    report["fixture_root"] = _display_path(args.fixtures.resolve(), repo_root)
    report["targets"] = evaluate_targets([item.resolve() for item in args.target])
    for target_result in report["targets"]:
        target_result["target"] = _display_path(Path(target_result["target"]), repo_root)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.output_dir / "benchmarks.json"
    md_path = args.output_dir / "benchmarks.md"
    json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    md_path.write_text(render_markdown(report), encoding="utf-8")
    print(
        f"Benchmarked {report['total_cases']} cases: "
        f"detection={report['detection_rate']:.1%}, "
        f"FP={report['false_positive_rate']:.2%}"
    )
    print(f"Wrote {json_path}")
    print(f"Wrote {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
