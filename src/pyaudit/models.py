"""Immutable data contracts shared by every PyAudit module."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class FrozenModel(BaseModel):
    """Base model for immutable cross-module contracts."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class ParamSpec(FrozenModel):
    """One function parameter extracted from Python source."""

    name: str
    annotation: str | None = None
    default: str | None = None
    kind: str = "positional_or_keyword"


class BranchExpr(FrozenModel):
    """A branch, loop, or assertion condition in a function."""

    lineno: int
    condition: str
    kind: Literal["if", "else", "elif", "while", "assert"]
    path_conditions: tuple[str, ...] = ()


class ExprInfo(FrozenModel):
    """A risky expression captured for solver rules."""

    lineno: int
    expression: str
    kind: Literal["division", "index", "compare"]
    path_conditions: tuple[str, ...] = ()


class FunctionSpec(FrozenModel):
    """Static description of one Python function or method."""

    file_path: str
    qualname: str
    lineno: int
    params: tuple[ParamSpec, ...]
    return_type: str | None
    branches: tuple[BranchExpr, ...]
    expressions: tuple[ExprInfo, ...] = ()
    source: str = ""
    decorators: tuple[str, ...] = ()


class StaticFinding(FrozenModel):
    """A formal or heuristic defect reported by the solver."""

    rule_id: str
    file_path: str
    lineno: int
    severity: Literal["low", "medium", "high", "critical"]
    message: str
    z3_model: dict[str, Any] | None = None
    fix_diff: str | None = None


class BoundarySeed(FrozenModel):
    """Concrete arguments derived from a branch or defect counterexample."""

    func_qualname: str
    args: dict[str, Any]
    derived_from_rule: str


class FuzzCrash(FrozenModel):
    """One unhandled exception observed during isolated fuzzing."""

    func_qualname: str
    file_path: str
    failing_args: dict[str, Any]
    exception_type: str
    traceback: str
    seed: int | None = None


class CrashTrace(FrozenModel):
    """Dynamic execution trace and minimal reproduction for a crash."""

    crash_id: int
    snooper_log: str
    minimal_repro_script: str


class RepoEvolutionMetric(FrozenModel):
    """Repository evolution metrics for one commit."""

    commit_sha: str
    committed_at: datetime
    author: str
    files_changed: tuple[str, ...]
    is_bugfix: bool
    avg_complexity: float
    type_hint_ratio: float


class ScanSession(FrozenModel):
    """Metadata for one CLI execution stored in SQLite."""

    session_id: str
    target_path: str
    created_at: datetime
    command: str
    status: str = "running"
    metadata: dict[str, Any] = Field(default_factory=dict)
