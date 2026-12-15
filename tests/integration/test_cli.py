"""End-to-end tests for all Typer CLI commands."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from typer.testing import CliRunner

from pyaudit import cli
from pyaudit.cli import _read_source, app
from pyaudit.storage import Storage

runner = CliRunner()


def _git(
    repo: Path,
    *args: str,
    date: str = "2026-12-05T09:00:00+08:00",
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Tester",
            "GIT_AUTHOR_EMAIL": "tester@example.com",
            "GIT_COMMITTER_NAME": "Tester",
            "GIT_COMMITTER_EMAIL": "tester@example.com",
            "GIT_AUTHOR_DATE": date,
            "GIT_COMMITTER_DATE": date,
        }
    )
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )


def test_cli_help_lists_all_commands() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("scan", "fuzz", "evolve", "report", "run"):
        assert command in result.output


def test_scan_reuses_session_and_report_selects_latest(
    tmp_path: Path,
    sample_project_copy: Path,
    fixtures_dir: Path,
) -> None:
    db = tmp_path / "audit.db"
    scan = runner.invoke(
        app,
        [
            "scan",
            str(sample_project_copy),
            "--db",
            str(db),
            "--session-id",
            "scan-main",
            "--timeout-ms",
            "250",
        ],
    )
    assert scan.exit_code == 0, scan.output
    assert "scan-main" in scan.output
    assert "R004" in scan.output

    with Storage(db) as storage:
        session = storage.get_session("scan-main")
        assert session is not None
        assert session.command == "scan"
        assert session.status == "completed"
        findings = storage.list_findings("scan-main")
        assert len(findings) == 1
        assert findings[0].fix_diff is not None
        assert storage.list_seeds("scan-main")

    clean = runner.invoke(
        app,
        [
            "scan",
            str(fixtures_dir / "clean" / "clean_no_branches.py"),
            "--db",
            str(db),
            "--session-id",
            "scan-clean",
        ],
    )
    assert clean.exit_code == 0, clean.output
    assert "No static findings." in clean.output

    reused = runner.invoke(
        app,
        [
            "scan",
            str(fixtures_dir / "clean" / "clean_branching.py"),
            "--db",
            str(db),
            "--session-id",
            "scan-main",
        ],
    )
    assert reused.exit_code == 0, reused.output
    with Storage(db) as storage:
        assert len(storage.list_sessions()) == 2
        assert storage.get_session("scan-main") is not None

    report = runner.invoke(
        app,
        ["report", "--db", str(db), "--out", str(tmp_path / "auto-report")],
    )
    assert report.exit_code == 0, report.output
    assert (tmp_path / "auto-report" / "report.md").is_file()
    assert "Markdown" in report.output

    explicit = runner.invoke(
        app,
        [
            "report",
            "--db",
            str(db),
            "--session-id",
            "scan-main",
            "--out",
            str(tmp_path / "explicit-report"),
        ],
    )
    assert explicit.exit_code == 0, explicit.output
    assert (tmp_path / "explicit-report" / "report.html").is_file()


def test_report_errors_for_empty_database_and_unknown_session(tmp_path: Path) -> None:
    db = tmp_path / "empty.db"
    with Storage(db):
        pass
    no_sessions = runner.invoke(app, ["report", "--db", str(db)])
    assert no_sessions.exit_code == 1
    assert "No sessions found" in no_sessions.output

    with Storage(db) as storage:
        storage.create_session(tmp_path, "scan", session_id="known")
    missing = runner.invoke(
        app,
        ["report", "--db", str(db), "--session-id", "missing"],
    )
    assert missing.exit_code == 1
    assert "Session not found" in missing.output


def test_fuzz_reuses_seeds_and_handles_empty_and_populated_crashes(
    tmp_path: Path,
    sample_project_copy: Path,
    fixtures_dir: Path,
) -> None:
    db = tmp_path / "audit.db"
    scan = runner.invoke(
        app,
        ["scan", str(sample_project_copy), "--db", str(db), "--session-id", "shared"],
    )
    assert scan.exit_code == 0, scan.output

    fuzz = runner.invoke(
        app,
        [
            "fuzz",
            str(sample_project_copy),
            "--db",
            str(db),
            "--session-id",
            "shared",
            "--n-cases",
            "6",
            "--seed",
            "2",
            "--timeout-s",
            "5",
            "--no-trace",
        ],
    )
    assert fuzz.exit_code == 0, fuzz.output
    assert "crashes" in fuzz.output
    with Storage(db) as storage:
        crashes = storage.list_crashes("shared")
        assert crashes
        assert storage.get_trace(1) is None

    clean = runner.invoke(
        app,
        [
            "fuzz",
            str(fixtures_dir / "clean" / "clean_no_branches.py"),
            "--db",
            str(db),
            "--session-id",
            "clean-fuzz",
            "--n-cases",
            "4",
            "--timeout-s",
            "5",
            "--no-trace",
        ],
    )
    assert clean.exit_code == 0, clean.output
    assert "No fuzz crashes." in clean.output


def test_evolve_reports_empty_and_non_empty_histories(
    tmp_path: Path,
    sample_project_copy: Path,
    git_repo: Path,
) -> None:
    db = tmp_path / "audit.db"
    empty = runner.invoke(
        app,
        ["evolve", str(sample_project_copy), "--db", str(db), "--session-id", "no-git"],
    )
    assert empty.exit_code == 0, empty.output
    assert "0 commits analyzed" in empty.output
    assert "No Git evolution metrics collected." in empty.output

    source = git_repo / "module.py"
    source.write_text(
        "def ratio(a: int, b: int) -> float:\n    return a / b\n",
        encoding="utf-8",
    )
    _git(git_repo, "add", "module.py")
    _git(git_repo, "commit", "-m", "feat: add module")

    evolved = runner.invoke(
        app,
        [
            "evolve",
            str(git_repo),
            "--db",
            str(db),
            "--session-id",
            "history",
            "--limit",
            "10",
        ],
    )
    assert evolved.exit_code == 0, evolved.output
    assert "1 commits analyzed" in evolved.output
    assert "Tester" in evolved.output
    with Storage(db) as storage:
        metrics = storage.list_metrics("history")
        assert len(metrics) == 1
        assert metrics[0].files_changed == ("module.py",)


def test_run_executes_full_pipeline_with_tracing(
    tmp_path: Path,
    sample_project_copy: Path,
) -> None:
    out = tmp_path / "pipeline"
    result = runner.invoke(
        app,
        [
            "run",
            str(sample_project_copy),
            "--out",
            str(out),
            "--n-cases",
            "6",
            "--seed",
            "3",
            "--timeout-ms",
            "250",
            "--timeout-s",
            "5",
            "--limit",
            "5",
            "--trace",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "findings" in result.output
    assert "crashes" in result.output
    assert (out / "report.md").is_file()
    assert (out / "report.html").is_file()
    assert len(list(out.glob("*.svg"))) == 4
    with Storage(out / "pyaudit.db") as storage:
        sessions = storage.list_sessions()
        assert len(sessions) == 1
        assert sessions[0].command == "run"
        crashes = storage.list_crashes(sessions[0].session_id)
        assert crashes
        traces = [storage.get_trace(index + 1) for index in range(len(crashes))]
        assert all(trace is not None for trace in traces)


def test_cli_source_cache_helper(tmp_path: Path) -> None:
    cache: dict[str, str] = {}
    path = tmp_path / "source.py"
    path.write_text("VALUE = 1\n", encoding="utf-8")
    assert _read_source(str(path), cache) == "VALUE = 1\n"
    assert _read_source(str(path), cache) == "VALUE = 1\n"
    assert _read_source(str(tmp_path / "missing.py"), cache) is None
    assert cli.app is app
