"""Tests for GitPython history mining and code-quality metrics."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pyaudit.evolution import metrics
from pyaudit.evolution.metrics import collect_evolution, compute_source_metrics


def _git(
    repo: Path,
    *args: str,
    date: str = "2026-12-01T10:00:00+08:00",
    name: str = "Tester",
    email: str = "tester@example.com",
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": name,
            "GIT_AUTHOR_EMAIL": email,
            "GIT_COMMITTER_NAME": name,
            "GIT_COMMITTER_EMAIL": email,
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


def test_compute_source_metrics_handles_valid_invalid_and_empty_sources() -> None:
    source = """\
def sample(x: int, *args: str, flag: bool = False, **kwargs: float) -> int:
    if x and flag:
        return 1 if args else 0
    return 0
"""
    complexity, hint_ratio = compute_source_metrics(source)
    assert complexity == 4.0
    assert hint_ratio == 1.0
    assert compute_source_metrics("def untyped(x):\n    return x\n") == (1.0, 0.0)
    assert compute_source_metrics("VALUE = 1\n") == (1.0, 1.0)
    assert compute_source_metrics("def broken(:\n") == (0.0, 0.0)


def test_collect_evolution_returns_empty_for_missing_and_non_git_paths(tmp_path: Path) -> None:
    assert collect_evolution(tmp_path / "missing") == []
    plain = tmp_path / "plain"
    plain.mkdir()
    assert collect_evolution(plain) == []


def test_collect_evolution_tracks_commits_bugfixes_complexity_and_type_hints(
    git_repo: Path,
) -> None:
    source = (
        "def ratio(total: int, count: int) -> float:\n"
        "    if count == 0:\n"
        "        return 0.0\n"
        "    return total / count\n"
    )
    target = git_repo / "maths.py"
    target.write_text(source, encoding="utf-8")
    _git(git_repo, "add", "maths.py")
    _git(
        git_repo,
        "commit",
        "-m",
        "feat: add ratio helper",
        date="2026-12-01T10:00:00+08:00",
        name="Alice",
        email="alice@example.com",
    )

    target.write_text(source + "\n# fix: document zero guard\n", encoding="utf-8")
    _git(git_repo, "add", "maths.py")
    _git(
        git_repo,
        "commit",
        "-m",
        "fix: guard division by zero (#42)",
        date="2026-12-02T11:30:00+08:00",
        name="Bob",
        email="bob@example.com",
    )

    (git_repo / "bad_encoding.py").write_bytes(b"\xff\xfe\x00")
    _git(git_repo, "add", "bad_encoding.py")
    _git(
        git_repo,
        "commit",
        "-m",
        "chore: add binary fixture",
        date="2026-12-03T12:00:00+08:00",
    )

    target.unlink()
    _git(git_repo, "add", "-A")
    _git(
        git_repo,
        "commit",
        "-m",
        "refactor: remove old helper",
        date="2026-12-04T13:00:00+08:00",
    )

    collected = collect_evolution(git_repo, limit=10)
    assert len(collected) == 4
    assert [item.author for item in collected] == [
        "Alice <alice@example.com>",
        "Bob <bob@example.com>",
        "Tester <tester@example.com>",
        "Tester <tester@example.com>",
    ]
    assert [item.is_bugfix for item in collected] == [False, True, False, False]
    assert collected[0].files_changed == ("maths.py",)
    assert collected[0].avg_complexity == 2.0
    assert collected[0].type_hint_ratio == 1.0
    assert collected[1].committed_at.isoformat() == "2026-12-02T11:30:00+08:00"
    assert collected[2].avg_complexity == 0.0
    assert collected[3].files_changed == ("maths.py",)
    assert len(collect_evolution(git_repo, limit=1)) == 1


def test_collect_evolution_handles_empty_repo_and_git_errors(
    git_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert collect_evolution(git_repo) == []

    def fail_iter(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("history unavailable")

    monkeypatch.setattr(metrics.Repo, "iter_commits", fail_iter)
    assert collect_evolution(git_repo) == []


def test_private_git_helpers_tolerate_broken_objects() -> None:
    class BrokenDiff:
        parents: list[Any] = []

        def diff(self, *_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("diff failed")

    assert metrics._commit_files(BrokenDiff()) == ()

    class BrokenTree:
        @property
        def tree(self) -> Any:
            raise RuntimeError("tree failed")

    assert metrics._source_at_commit(BrokenTree(), "file.py") is None
    fake_commit = SimpleNamespace(author=SimpleNamespace(name="A", email="a@example.com"))
    assert metrics._author_label(fake_commit) == "A <a@example.com>"
