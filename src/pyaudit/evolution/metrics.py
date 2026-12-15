"""Mine Git history with GitPython and compute complexity and annotation coverage."""

from __future__ import annotations

import ast
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from git import NULL_TREE, InvalidGitRepositoryError, NoSuchPathError, Repo

from pyaudit.models import RepoEvolutionMetric

BUGFIX_RE = re.compile(r"\b(fix(?:es|ed)?|bug|hotfix|issue|#\d+)\b", re.IGNORECASE)
DECISION_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.IfExp,
    ast.ExceptHandler,
)


def _complexity(tree: ast.AST) -> int:
    score = 1
    for node in ast.walk(tree):
        if isinstance(node, DECISION_NODES):
            score += 1
        elif isinstance(node, ast.BoolOp):
            score += max(0, len(node.values) - 1)
    return score


def _type_hint_ratio(tree: ast.AST) -> float:
    functions = [
        node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    if not functions:
        return 1.0
    annotated = 0
    total = 0
    for fn in functions:
        args = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
        if fn.args.vararg is not None:
            args.append(fn.args.vararg)
        if fn.args.kwarg is not None:
            args.append(fn.args.kwarg)
        total += len(args) + 1
        annotated += sum(arg.annotation is not None for arg in args)
        annotated += int(fn.returns is not None)
    return annotated / total if total else 1.0


def compute_source_metrics(source: str) -> tuple[float, float]:
    """Return cyclomatic complexity and type-hint coverage for Python source."""

    try:
        tree = ast.parse(source)
    except SyntaxError:
        return 0.0, 0.0
    return float(_complexity(tree)), float(_type_hint_ratio(tree))


def _commit_files(commit: Any) -> tuple[str, ...]:
    parent = commit.parents[0] if commit.parents else NULL_TREE
    try:
        diffs = commit.diff(parent, create_patch=False)
    except Exception:
        return ()
    names: set[str] = set()
    for diff in diffs:
        path = getattr(diff, "b_path", None) or getattr(diff, "a_path", None)
        if path:
            names.add(str(path))
    return tuple(sorted(names))


def _source_at_commit(commit: Any, path: str) -> str | None:
    try:
        blob = commit.tree / path
        raw = blob.data_stream.read()
    except Exception:
        return None
    if isinstance(raw, bytes):
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
    return str(raw)


def _author_label(commit: Any) -> str:
    name = getattr(commit.author, "name", "") or ""
    email = getattr(commit.author, "email", "") or ""
    return f"{name} <{email}>".strip()


def collect_evolution(repo_path: str | Path, limit: int = 50) -> list[RepoEvolutionMetric]:
    """Collect per-commit evolution metrics for a local Git repository."""

    requested = Path(repo_path).resolve()
    if not requested.exists():
        return []
    try:
        repo = Repo(requested, search_parent_directories=True)
    except (InvalidGitRepositoryError, NoSuchPathError):
        return []
    metrics: list[RepoEvolutionMetric] = []
    try:
        commits = list(repo.iter_commits("HEAD", max_count=max(1, limit), reverse=True))
    except Exception:
        commits = []
    for commit in commits:
        files = _commit_files(commit)
        complexity_values: list[float] = []
        hint_values: list[float] = []
        for file_name in files:
            if not file_name.endswith(".py"):
                continue
            source = _source_at_commit(commit, file_name)
            if source is None:
                continue
            complexity, ratio = compute_source_metrics(source)
            complexity_values.append(complexity)
            hint_values.append(ratio)
        avg_complexity = (
            sum(complexity_values) / len(complexity_values) if complexity_values else 0.0
        )
        hint_ratio = sum(hint_values) / len(hint_values) if hint_values else 0.0
        committed_at: datetime = commit.committed_datetime
        metrics.append(
            RepoEvolutionMetric(
                commit_sha=str(commit.hexsha),
                committed_at=committed_at,
                author=_author_label(commit),
                files_changed=files,
                is_bugfix=bool(BUGFIX_RE.search(str(commit.message))),
                avg_complexity=round(avg_complexity, 4),
                type_hint_ratio=round(hint_ratio, 4),
            )
        )
    return metrics
