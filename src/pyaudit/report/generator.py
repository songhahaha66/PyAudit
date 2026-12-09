"""Generate self-contained HTML, Markdown, and SVG charts from SQLite results."""

from __future__ import annotations

import html
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pyaudit.models import FuzzCrash, RepoEvolutionMetric, StaticFinding
from pyaudit.storage import Storage

PALETTE = ("#4f46e5", "#0ea5e9", "#10b981", "#f59e0b", "#ef4444", "#8b5cf6")


@dataclass(frozen=True)
class ReportArtifacts:
    """Paths produced by the reporter."""

    markdown_path: Path
    html_path: Path
    chart_paths: tuple[Path, ...]


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _bar_chart(title: str, counts: dict[str, int]) -> str:
    width, height = 720, 320
    left, right, top, bottom = 64, 24, 52, 64
    plot_w = width - left - right
    plot_h = height - top - bottom
    items = list(counts.items())
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img">',
        f'<rect width="{width}" height="{height}" rx="14" fill="#ffffff"/>',
        f'<text x="{width / 2}" y="30" text-anchor="middle" font-size="18" font-weight="700" fill="#111827">{_esc(title)}</text>',
    ]
    if not items:
        parts.append(
            f'<text x="{width / 2}" y="{height / 2}" text-anchor="middle" fill="#6b7280">No data</text>'
        )
    else:
        max_value = max(max(value, 1) for _, value in items)
        slot = plot_w / len(items)
        bar_w = min(76.0, slot * 0.62)
        for idx, (label, value) in enumerate(items):
            x = left + idx * slot + (slot - bar_w) / 2
            bar_h = plot_h * (value / max_value)
            y = top + plot_h - bar_h
            color = PALETTE[idx % len(PALETTE)]
            parts.extend(
                [
                    f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" height="{bar_h:.1f}" rx="6" fill="{color}"/>',
                    f'<text x="{x + bar_w / 2:.1f}" y="{y - 8:.1f}" text-anchor="middle" font-size="12" fill="#111827">{value}</text>',
                    f'<text x="{x + bar_w / 2:.1f}" y="{height - 28}" text-anchor="middle" font-size="11" fill="#374151">{_esc(label[:16])}</text>',
                ]
            )
        parts.append(
            f'<line x1="{left}" y1="{top + plot_h}" x2="{width - right}" y2="{top + plot_h}" stroke="#d1d5db"/>'
        )
    parts.append("</svg>")
    return "\n".join(parts)


def _line_chart(title: str, points: list[tuple[str, float]], ylabel: str) -> str:
    width, height = 720, 320
    left, right, top, bottom = 64, 28, 52, 64
    plot_w = width - left - right
    plot_h = height - top - bottom
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img">',
        f'<rect width="{width}" height="{height}" rx="14" fill="#ffffff"/>',
        f'<text x="{width / 2}" y="30" text-anchor="middle" font-size="18" font-weight="700" fill="#111827">{_esc(title)}</text>',
    ]
    if not points:
        parts.append(
            f'<text x="{width / 2}" y="{height / 2}" text-anchor="middle" fill="#6b7280">No evolution data</text>'
        )
    else:
        max_y = max(max(value for _, value in points), 1.0) * 1.15
        coords: list[tuple[float, float]] = []
        for idx, (_, value) in enumerate(points):
            x = left + (plot_w * idx / max(1, len(points) - 1))
            y = top + plot_h * (1 - value / max_y)
            coords.append((x, y))
        polyline = " ".join(f"{x:.1f},{y:.1f}" for x, y in coords)
        parts.extend(
            [
                f'<line x1="{left}" y1="{top + plot_h}" x2="{width - right}" y2="{top + plot_h}" stroke="#d1d5db"/>',
                f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" stroke="#d1d5db"/>',
                f'<polyline points="{polyline}" fill="none" stroke="#4f46e5" stroke-width="3" stroke-linejoin="round"/>',
                f'<text x="16" y="{top + plot_h / 2}" transform="rotate(-90 16 {top + plot_h / 2})" text-anchor="middle" font-size="11" fill="#4b5563">{_esc(ylabel)}</text>',
            ]
        )
        for idx, ((label, value), (x, y)) in enumerate(zip(points, coords, strict=True)):
            if idx in {0, len(points) - 1, len(points) // 2}:
                parts.extend(
                    [
                        f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="#4f46e5"/>',
                        f'<text x="{x:.1f}" y="{max(top + 10, y - 10):.1f}" text-anchor="middle" font-size="10" fill="#111827">{value:.2f}</text>',
                        f'<text x="{x:.1f}" y="{height - 28}" text-anchor="middle" font-size="10" fill="#374151">{_esc(label)}</text>',
                    ]
                )
    parts.append("</svg>")
    return "\n".join(parts)


def _write_chart(path: Path, svg: str) -> Path:
    path.write_text(svg, encoding="utf-8")
    return path


def _md_cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _markdown_table(headers: list[str], rows: list[list[Any]]) -> str:
    if not rows:
        return "_No records._\n"
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_md_cell(cell) for cell in row) + " |")
    return "\n".join(lines) + "\n"


def _html_table(headers: list[str], rows: list[list[Any]]) -> str:
    if not rows:
        return '<p class="muted">No records.</p>'
    head = "".join(f"<th>{_esc(cell)}</th>" for cell in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{_esc(cell)}</td>" for cell in row) + "</tr>" for row in rows
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _build_markdown(
    session_id: str,
    target_path: str,
    findings: list[StaticFinding],
    crashes: list[FuzzCrash],
    metrics: list[RepoEvolutionMetric],
    seeds_count: int,
    chart_names: list[str],
) -> str:
    finding_rows = [
        [
            item.rule_id,
            f"{item.file_path}:{item.lineno}",
            item.severity,
            item.message,
            item.z3_model or "",
        ]
        for item in findings
    ]
    crash_rows = [
        [
            f"{item.func_qualname} @ {item.file_path}",
            item.exception_type,
            item.failing_args,
            item.seed,
        ]
        for item in crashes
    ]
    metric_rows = [
        [
            item.commit_sha[:8],
            item.committed_at.isoformat(),
            item.author,
            "yes" if item.is_bugfix else "no",
            f"{item.avg_complexity:.2f}",
            f"{item.type_hint_ratio:.1%}",
        ]
        for item in metrics
    ]
    bugfixes = sum(item.is_bugfix for item in metrics)
    lines = [
        "# PyAudit Report",
        "",
        f"- **Session**: `{session_id}`",
        f"- **Target**: `{target_path}`",
        f"- **Generated**: {datetime.now(timezone.utc).isoformat()}",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Static findings | {len(findings)} |",
        f"| Boundary seeds | {seeds_count} |",
        f"| Fuzz crashes | {len(crashes)} |",
        f"| Evolution commits | {len(metrics)} |",
        f"| Bugfix commits | {bugfixes} |",
        "",
        "## Static Findings",
        "",
        _markdown_table(["Rule", "Location", "Severity", "Message", "Model"], finding_rows),
        "## Fuzz Crashes",
        "",
        _markdown_table(["Function", "Exception", "Arguments", "Seed"], crash_rows),
        "## Repository Evolution",
        "",
        _markdown_table(
            ["Commit", "Committed at", "Author", "Bugfix", "Complexity", "Type hints"],
            metric_rows,
        ),
        "## Charts",
        "",
    ]
    lines.extend(f"- [{name}]({name})" for name in chart_names)
    return "\n".join(lines) + "\n"


def _build_html(
    session_id: str,
    target_path: str,
    findings: list[StaticFinding],
    crashes: list[FuzzCrash],
    metrics: list[RepoEvolutionMetric],
    seeds_count: int,
    charts: list[tuple[str, str]],
) -> str:
    finding_rows = [
        [
            item.rule_id,
            f"{item.file_path}:{item.lineno}",
            item.severity,
            item.message,
            item.z3_model or "",
        ]
        for item in findings
    ]
    crash_rows = [
        [item.func_qualname, item.exception_type, item.failing_args, item.seed] for item in crashes
    ]
    metric_rows = [
        [
            item.commit_sha[:8],
            item.committed_at.isoformat(),
            item.author,
            "yes" if item.is_bugfix else "no",
            f"{item.avg_complexity:.2f}",
            f"{item.type_hint_ratio:.1%}",
        ]
        for item in metrics
    ]
    chart_html = "".join(
        f'<section class="card chart"><h3>{_esc(name)}</h3>{svg}</section>' for name, svg in charts
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>PyAudit Report · {_esc(session_id)}</title>
  <style>
    :root {{ color-scheme: light; --bg:#f3f4f6; --card:#fff; --ink:#111827; --muted:#6b7280; --line:#e5e7eb; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; padding:32px; background:var(--bg); color:var(--ink); font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; }}
    main {{ max-width:1160px; margin:0 auto; }}
    h1 {{ margin:0 0 6px; font-size:32px; }}
    h2 {{ margin-top:34px; }}
    .muted {{ color:var(--muted); }}
    .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:14px; margin:22px 0; }}
    .stat,.card {{ background:var(--card); border:1px solid var(--line); border-radius:14px; padding:18px; box-shadow:0 8px 24px rgba(15,23,42,.05); }}
    .stat b {{ display:block; font-size:28px; }}
    table {{ width:100%; border-collapse:collapse; background:white; border-radius:12px; overflow:hidden; }}
    th,td {{ text-align:left; padding:10px 12px; border-bottom:1px solid var(--line); vertical-align:top; }}
    th {{ background:#f9fafb; font-size:12px; text-transform:uppercase; letter-spacing:.05em; color:#4b5563; }}
    .charts {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(420px,1fr)); gap:16px; }}
    .chart h3 {{ margin:0 0 10px; font-size:14px; color:#4b5563; }}
    svg {{ width:100%; height:auto; }}
  </style>
</head>
<body><main>
  <h1>PyAudit Report</h1>
  <p class="muted">Session <code>{_esc(session_id)}</code> · Target <code>{_esc(target_path)}</code></p>
  <div class="cards">
    <div class="stat"><span class="muted">Static findings</span><b>{len(findings)}</b></div>
    <div class="stat"><span class="muted">Boundary seeds</span><b>{seeds_count}</b></div>
    <div class="stat"><span class="muted">Fuzz crashes</span><b>{len(crashes)}</b></div>
    <div class="stat"><span class="muted">Evolution commits</span><b>{len(metrics)}</b></div>
  </div>
  <h2>Static findings</h2>
  {_html_table(["Rule", "Location", "Severity", "Message", "Model"], finding_rows)}
  <h2>Fuzz crashes</h2>
  {_html_table(["Function", "Exception", "Arguments", "Seed"], crash_rows)}
  <h2>Repository evolution</h2>
  {_html_table(["Commit", "Committed at", "Author", "Bugfix", "Complexity", "Type hints"], metric_rows)}
  <h2>Charts</h2>
  <div class="charts">{chart_html}</div>
</main></body></html>
"""


def generate_report(
    storage: Storage,
    session_id: str,
    out_dir: str | Path,
) -> ReportArtifacts:
    """Aggregate stored records and write Markdown, HTML, and four SVG charts."""

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    findings = storage.list_findings(session_id)
    seeds = storage.list_seeds(session_id)
    crashes = storage.list_crashes(session_id)
    metrics = storage.list_metrics(session_id)
    session = storage.get_session(session_id)
    target_path = session.target_path if session else "<unknown>"

    rule_counts = dict(Counter(item.rule_id for item in findings))
    crash_counts = dict(Counter(item.exception_type for item in crashes))
    complexity_points = [
        (item.committed_at.strftime("%m-%d"), item.avg_complexity) for item in metrics
    ]
    hint_points = [(item.committed_at.strftime("%m-%d"), item.type_hint_ratio) for item in metrics]
    charts = {
        "findings_by_rule.svg": _bar_chart("Findings by rule", rule_counts),
        "crashes_by_type.svg": _bar_chart("Crashes by exception", crash_counts),
        "evolution_complexity.svg": _line_chart(
            "Complexity evolution", complexity_points, "avg complexity"
        ),
        "evolution_type_hints.svg": _line_chart(
            "Type-hint coverage evolution", hint_points, "ratio"
        ),
    }
    chart_paths: list[Path] = []
    for name, svg in charts.items():
        chart_paths.append(_write_chart(out / name, svg))

    markdown = _build_markdown(
        session_id,
        target_path,
        findings,
        crashes,
        metrics,
        len(seeds),
        list(charts),
    )
    markdown_path = out / "report.md"
    markdown_path.write_text(markdown, encoding="utf-8")

    html_doc = _build_html(
        session_id,
        target_path,
        findings,
        crashes,
        metrics,
        len(seeds),
        list(charts.items()),
    )
    html_path = out / "report.html"
    html_path.write_text(html_doc, encoding="utf-8")
    return ReportArtifacts(
        markdown_path=markdown_path,
        html_path=html_path,
        chart_paths=tuple(chart_paths),
    )
