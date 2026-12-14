"""Typer command line interface for the PyAudit pipeline."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from pyaudit.analyzer.codemod import build_fix_diff
from pyaudit.analyzer.parser import analyze_path
from pyaudit.evolution.metrics import collect_evolution
from pyaudit.fuzzer.runner import run_fuzz_batch
from pyaudit.models import (
    BoundarySeed,
    FunctionSpec,
    FuzzCrash,
    RepoEvolutionMetric,
    StaticFinding,
)
from pyaudit.report.generator import ReportArtifacts, generate_report
from pyaudit.solver.rules import solve_functions
from pyaudit.storage import Storage
from pyaudit.tracer.recorder import record_crash

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Static analysis, evolution metrics, and guided fuzzing for Python projects.",
)
console = Console()


def _ensure_session(
    storage: Storage,
    session_id: str | None,
    target: Path,
    command: str,
) -> str:
    if session_id is not None:
        if storage.get_session(session_id) is None:
            storage.create_session(target, command, session_id=session_id)
        return session_id
    return storage.create_session(target, command)


def _read_source(path_text: str, cache: dict[str, str]) -> str | None:
    if path_text not in cache:
        try:
            cache[path_text] = Path(path_text).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return None
    return cache[path_text]


def _store_scan(
    storage: Storage,
    session_id: str,
    functions: list[FunctionSpec],
    timeout_ms: int,
) -> tuple[list[StaticFinding], list[BoundarySeed]]:
    findings, seeds = solve_functions(functions, timeout_ms=timeout_ms)
    sources: dict[str, str] = {}
    for finding in findings:
        enriched = finding
        if finding.rule_id == "R004" and finding.fix_diff is None:
            source = _read_source(finding.file_path, sources)
            if source is not None:
                diff = build_fix_diff(source, finding.file_path, finding)
                if diff is not None:
                    enriched = finding.model_copy(update={"fix_diff": diff})
        storage.add_finding(session_id, enriched)
    for seed in seeds:
        storage.add_seed(session_id, seed)
    return findings, seeds


def _store_fuzz(
    storage: Storage,
    session_id: str,
    functions: list[FunctionSpec],
    seeds: list[BoundarySeed],
    n_cases: int,
    seed: int,
    timeout_s: float,
    trace: bool,
) -> list[FuzzCrash]:
    crashes = run_fuzz_batch(
        functions,
        seeds=seeds,
        n_cases=n_cases,
        seed=seed,
        timeout_s=timeout_s,
    )
    for crash in crashes:
        crash_id = storage.add_crash(session_id, crash)
        if trace:
            trace_record = record_crash(crash, crash_id=crash_id, timeout_s=timeout_s)
            storage.add_trace(trace_record)
    return crashes


def _store_evolution(
    storage: Storage,
    session_id: str,
    target: Path,
    limit: int,
) -> list[RepoEvolutionMetric]:
    metrics = collect_evolution(target, limit=limit)
    for metric in metrics:
        storage.add_metric(session_id, metric)
    return metrics


def _print_findings(findings: list[StaticFinding]) -> None:
    if not findings:
        console.print("[green]No static findings.[/green]")
        return
    table = Table(title=f"Static findings ({len(findings)})", show_lines=False)
    table.add_column("Rule", style="bold cyan")
    table.add_column("Location", style="dim")
    table.add_column("Severity")
    table.add_column("Message")
    for item in findings:
        table.add_row(
            item.rule_id,
            f"{item.file_path}:{item.lineno}",
            item.severity,
            item.message,
        )
    console.print(table)


def _print_crashes(crashes: list[FuzzCrash]) -> None:
    if not crashes:
        console.print("[green]No fuzz crashes.[/green]")
        return
    table = Table(title=f"Fuzz crashes ({len(crashes)})")
    table.add_column("Function", style="bold")
    table.add_column("Exception", style="red")
    table.add_column("Arguments", style="dim")
    table.add_column("Seed")
    for item in crashes:
        table.add_row(
            item.func_qualname,
            item.exception_type,
            repr(item.failing_args),
            str(item.seed),
        )
    console.print(table)


def _print_metrics(metrics: list[RepoEvolutionMetric]) -> None:
    if not metrics:
        console.print("[yellow]No Git evolution metrics collected.[/yellow]")
        return
    table = Table(title=f"Repository evolution ({len(metrics)} commits)")
    table.add_column("Commit", style="dim")
    table.add_column("Committed at")
    table.add_column("Author")
    table.add_column("Bugfix")
    table.add_column("Complexity", justify="right")
    table.add_column("Type hints", justify="right")
    for item in metrics:
        table.add_row(
            item.commit_sha[:8],
            item.committed_at.isoformat(),
            item.author,
            "yes" if item.is_bugfix else "no",
            f"{item.avg_complexity:.2f}",
            f"{item.type_hint_ratio:.1%}",
        )
    console.print(table)


def _print_artifacts(artifacts: ReportArtifacts) -> None:
    console.print(f"[green]Markdown[/green] {artifacts.markdown_path}")
    console.print(f"[green]HTML[/green] {artifacts.html_path}")
    for chart in artifacts.chart_paths:
        console.print(f"[green]Chart[/green] {chart}")


@app.command()
def scan(
    target: Annotated[
        Path, typer.Argument(exists=True, readable=True, help="File or directory to scan.")
    ],
    db: Annotated[Path, typer.Option("--db", help="SQLite result database.")] = Path("pyaudit.db"),
    timeout_ms: Annotated[
        int, typer.Option(min=1, help="Per-query Z3 timeout in milliseconds.")
    ] = 1000,
    session_id: Annotated[
        str | None, typer.Option("--session-id", help="Reuse or name a session.")
    ] = None,
) -> None:
    """Run static analysis and Z3 rule solving on a target path."""

    with Storage(db) as storage:
        sid = _ensure_session(storage, session_id, target, "scan")
        functions = analyze_path(target)
        findings, seeds = _store_scan(storage, sid, functions, timeout_ms)
        storage.finish_session(sid)
    console.print(
        f"Session [bold]{sid}[/bold]: {len(functions)} functions, "
        f"{len(findings)} findings, {len(seeds)} seeds."
    )
    _print_findings(findings)


@app.command()
def fuzz(
    target: Annotated[
        Path, typer.Argument(exists=True, readable=True, help="File or directory to fuzz.")
    ],
    db: Annotated[Path, typer.Option("--db", help="SQLite result database.")] = Path("pyaudit.db"),
    session_id: Annotated[
        str | None, typer.Option("--session-id", help="Reuse or name a session.")
    ] = None,
    n_cases: Annotated[int, typer.Option(min=1, help="Number of cases per function.")] = 32,
    seed: Annotated[int, typer.Option(help="Deterministic random seed.")] = 0,
    timeout_s: Annotated[
        float, typer.Option(min=0.1, help="Hard timeout per function subprocess.")
    ] = 5.0,
    trace: Annotated[
        bool, typer.Option("--trace/--no-trace", help="Record crash traces with pysnooper.")
    ] = True,
) -> None:
    """Run boundary-seeded fuzzing in isolated subprocesses."""

    with Storage(db) as storage:
        sid = _ensure_session(storage, session_id, target, "fuzz")
        functions = analyze_path(target)
        seeds = storage.list_seeds(sid)
        if not seeds:
            _, seeds = solve_functions(functions)
            for item in seeds:
                storage.add_seed(sid, item)
        crashes = _store_fuzz(storage, sid, functions, seeds, n_cases, seed, timeout_s, trace)
        storage.finish_session(sid)
    console.print(
        f"Session [bold]{sid}[/bold]: {len(functions)} functions, {len(crashes)} crashes."
    )
    _print_crashes(crashes)


@app.command()
def evolve(
    repo: Annotated[Path, typer.Argument(exists=True, readable=True, help="Local Git repository.")],
    db: Annotated[Path, typer.Option("--db", help="SQLite result database.")] = Path("pyaudit.db"),
    session_id: Annotated[
        str | None, typer.Option("--session-id", help="Reuse or name a session.")
    ] = None,
    limit: Annotated[int, typer.Option(min=1, help="Maximum commits to inspect.")] = 50,
) -> None:
    """Collect repository evolution metrics from Git history."""

    with Storage(db) as storage:
        sid = _ensure_session(storage, session_id, repo, "evolve")
        metrics = _store_evolution(storage, sid, repo, limit)
        storage.finish_session(sid)
    console.print(f"Session [bold]{sid}[/bold]: {len(metrics)} commits analyzed.")
    _print_metrics(metrics)


@app.command()
def report(
    db: Annotated[Path, typer.Option("--db", exists=True, help="SQLite result database.")] = Path(
        "pyaudit.db"
    ),
    session_id: Annotated[
        str | None, typer.Option("--session-id", help="Session to render.")
    ] = None,
    out: Annotated[Path, typer.Option("--out", help="Output directory.")] = Path("pyaudit_report"),
) -> None:
    """Generate Markdown, HTML, and SVG charts from a stored session."""

    with Storage(db) as storage:
        selected = session_id
        if selected is None:
            sessions = storage.list_sessions()
            if not sessions:
                console.print("[red]No sessions found in database.[/red]")
                raise typer.Exit(code=1)
            selected = sessions[0].session_id
        if storage.get_session(selected) is None:
            console.print(f"[red]Session not found: {selected}[/red]")
            raise typer.Exit(code=1)
        artifacts = generate_report(storage, selected, out)
    console.print(f"Report generated for session [bold]{selected}[/bold].")
    _print_artifacts(artifacts)


@app.command()
def run(
    target: Annotated[
        Path, typer.Argument(exists=True, readable=True, help="File or directory to audit.")
    ],
    out: Annotated[Path, typer.Option("--out", help="Output directory.")] = Path("pyaudit_out"),
    n_cases: Annotated[int, typer.Option(min=1, help="Number of cases per function.")] = 32,
    seed: Annotated[int, typer.Option(help="Deterministic random seed.")] = 0,
    timeout_ms: Annotated[
        int, typer.Option(min=1, help="Per-query Z3 timeout in milliseconds.")
    ] = 1000,
    timeout_s: Annotated[float, typer.Option(min=0.1, help="Hard timeout per subprocess.")] = 5.0,
    limit: Annotated[int, typer.Option(min=1, help="Maximum commits to inspect.")] = 50,
    trace: Annotated[bool, typer.Option("--trace/--no-trace", help="Record crash traces.")] = True,
) -> None:
    """Run the full scan, fuzz, trace, evolution, and report pipeline."""

    out.mkdir(parents=True, exist_ok=True)
    db = out / "pyaudit.db"
    with Storage(db) as storage:
        sid = storage.create_session(
            target,
            "run",
            metadata={"out": str(out), "seed": seed, "n_cases": n_cases},
        )
        functions = analyze_path(target)
        findings, seeds = _store_scan(storage, sid, functions, timeout_ms)
        crashes = _store_fuzz(storage, sid, functions, seeds, n_cases, seed, timeout_s, trace)
        metrics = _store_evolution(storage, sid, target, limit)
        storage.finish_session(sid)
        artifacts = generate_report(storage, sid, out)
    console.print(
        f"Session [bold]{sid}[/bold]: {len(functions)} functions, "
        f"{len(findings)} findings, {len(crashes)} crashes, {len(metrics)} commits."
    )
    _print_findings(findings)
    _print_crashes(crashes)
    _print_artifacts(artifacts)


def main() -> None:
    """Console script entry point."""

    app()


if __name__ == "__main__":  # pragma: no cover
    main()
