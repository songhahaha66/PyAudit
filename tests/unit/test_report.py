"""Tests for self-contained Markdown, HTML, and SVG report generation."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from pyaudit.models import (
    BoundarySeed,
    FuzzCrash,
    RepoEvolutionMetric,
    StaticFinding,
)
from pyaudit.report import generator
from pyaudit.storage import Storage


def test_generate_report_handles_empty_session(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    out = tmp_path / "report"
    with Storage(db) as storage:
        sid = storage.create_session(tmp_path, "run", session_id="empty-session")
        artifacts = generator.generate_report(storage, sid, out)

    assert artifacts.markdown_path == out / "report.md"
    assert artifacts.html_path == out / "report.html"
    assert len(artifacts.chart_paths) == 4
    assert all(path.is_file() for path in artifacts.chart_paths)
    markdown = artifacts.markdown_path.read_text(encoding="utf-8")
    html_doc = artifacts.html_path.read_text(encoding="utf-8")
    assert "_No records._" in markdown
    assert "No records." in html_doc
    assert "No data" in (out / "findings_by_rule.svg").read_text(encoding="utf-8")
    assert "No evolution data" in (out / "evolution_complexity.svg").read_text(encoding="utf-8")


def test_generate_report_renders_data_and_escapes_untrusted_text(tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    out = tmp_path / "report"
    with Storage(db) as storage:
        sid = storage.create_session(tmp_path / "project", "run", session_id="full-session")
        storage.add_finding(
            sid,
            StaticFinding(
                rule_id="R004",
                file_path="demo.py",
                lineno=5,
                severity="high",
                message="unsafe <script> | pipe\nnewline",
                z3_model={"count": 0},
                fix_diff="--- a/demo.py\n+++ b/demo.py\n",
            ),
        )
        storage.add_seed(
            sid,
            BoundarySeed(func_qualname="demo", args={"count": 0}, derived_from_rule="R004"),
        )
        storage.add_crash(
            sid,
            FuzzCrash(
                func_qualname="demo",
                file_path="demo.py",
                failing_args={"count": "<0>"},
                exception_type="ZeroDivisionError",
                traceback="traceback",
                seed=3,
            ),
        )
        storage.add_metric(
            sid,
            RepoEvolutionMetric(
                commit_sha="a" * 40,
                committed_at=datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
                author="Alice <alice@example.com>",
                files_changed=("demo.py",),
                is_bugfix=True,
                avg_complexity=2.5,
                type_hint_ratio=0.75,
            ),
        )
        storage.add_metric(
            sid,
            RepoEvolutionMetric(
                commit_sha="b" * 40,
                committed_at=datetime(2026, 12, 2, 10, 0, tzinfo=timezone.utc),
                author="Bob <bob@example.com>",
                files_changed=("other.py",),
                is_bugfix=False,
                avg_complexity=3.0,
                type_hint_ratio=0.9,
            ),
        )
        artifacts = generator.generate_report(storage, sid, out)

    markdown = artifacts.markdown_path.read_text(encoding="utf-8")
    html_doc = artifacts.html_path.read_text(encoding="utf-8")
    assert "`full-session`" in markdown
    assert "Boundary seeds | 1" in markdown
    assert "Bugfix commits | 1" in markdown
    assert "unsafe <script> \\| pipe newline" in markdown
    assert "&lt;script&gt;" in html_doc
    assert "&lt;0&gt;" in html_doc
    assert "ZeroDivisionError" in html_doc
    assert "findings_by_rule.svg" in markdown
    assert "findings_by_rule.svg" in html_doc
    assert "2.50" in (out / "evolution_complexity.svg").read_text(encoding="utf-8")


def test_generate_report_uses_unknown_target_for_missing_session(tmp_path: Path) -> None:
    with Storage(tmp_path / "audit.db") as storage:
        artifacts = generator.generate_report(storage, "missing", tmp_path / "out")
    assert "<unknown>" in artifacts.markdown_path.read_text(encoding="utf-8")


def test_report_helpers_cover_escaping_and_chart_variants(tmp_path: Path) -> None:
    assert generator._md_cell("a|b\nc") == "a\\|b c"
    assert "_No records._" in generator._markdown_table(["A"], [])
    assert "No records." in generator._html_table(["A"], [])

    empty_bar = generator._bar_chart("Empty", {})
    assert "No data" in empty_bar
    long_label = "a" * 40
    bar = generator._bar_chart("Counts", {long_label: 3, "short": 1})
    assert "Counts" in bar
    assert "a" * 16 in bar

    empty_line = generator._line_chart("Line", [], "value")
    assert "No evolution data" in empty_line
    single = generator._line_chart("Single", [("12-01", 2.0)], "value")
    assert "2.00" in single
    many = generator._line_chart(
        "Many",
        [("12-01", 1.0), ("12-02", 2.0), ("12-03", 3.0), ("12-04", 4.0)],
        "value",
    )
    assert "4.00" in many
    chart_path = tmp_path / "chart.svg"
    assert generator._write_chart(chart_path, single) == chart_path
    assert chart_path.read_text(encoding="utf-8") == single
