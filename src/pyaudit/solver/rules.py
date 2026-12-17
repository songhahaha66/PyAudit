"""Five formal defect rules and boundary seed export."""

from __future__ import annotations

import ast
import textwrap
from typing import Any

from pyaudit.models import BoundarySeed, FunctionSpec, StaticFinding
from pyaudit.solver.translator import (
    SolveResult,
    check_condition,
    is_contradiction,
    is_tautology,
)


def _as_seed(func: FunctionSpec, model: dict[str, Any] | None, rule: str) -> BoundarySeed | None:
    if not model:
        return None
    valid_names = {param.name for param in func.params}
    filtered = {name: value for name, value in model.items() if name in valid_names}
    if not filtered:
        return None
    return BoundarySeed(func_qualname=func.qualname, args=filtered, derived_from_rule=rule)


def _constant_index(node: ast.AST) -> int | None:
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    ):
        return node.value
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, ast.USub)
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, int)
        and not isinstance(node.operand.value, bool)
    ):
        return -node.operand.value
    return None


def _constant_index_risks(func: FunctionSpec) -> list[tuple[int, str]]:
    source = textwrap.dedent(func.source)
    if not source:
        return []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    fn_node = next(
        (node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))),
        None,
    )
    if fn_node is None:
        return []
    sequence_lengths: dict[str, int] = {}
    for node in ast.walk(fn_node):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if isinstance(value, (ast.List, ast.Tuple)):
                for target in targets:
                    if isinstance(target, ast.Name):
                        sequence_lengths[target.id] = len(value.elts)
    risks: list[tuple[int, str]] = []
    for node in ast.walk(fn_node):
        if not isinstance(node, ast.Subscript):
            continue
        if not isinstance(node.value, ast.Name) or node.value.id not in sequence_lengths:
            continue
        index = _constant_index(node.slice)
        if index is None:
            continue
        length = sequence_lengths[node.value.id]
        if index >= length or index < -length:
            absolute_line = func.lineno + getattr(node, "lineno", 1) - 1
            risks.append(
                (
                    absolute_line,
                    f"Constant index {index} is outside sequence `{node.value.id}` length {length}",
                )
            )
    return risks


def solve_function(
    func: FunctionSpec,
    timeout_ms: int = 1000,
) -> tuple[list[StaticFinding], list[BoundarySeed]]:
    """Run R001-R005 against one function and export concrete boundary seeds."""

    findings: list[StaticFinding] = []
    seeds: list[BoundarySeed] = []
    seen_findings: set[tuple[str, int, str]] = set()
    seen_seeds: set[tuple[str, str, str]] = set()

    def add_finding(finding: StaticFinding) -> None:
        key = (finding.rule_id, finding.lineno, finding.message)
        if key not in seen_findings:
            seen_findings.add(key)
            findings.append(finding)

    def add_seed(seed: BoundarySeed | None) -> None:
        if seed is None:
            return
        key = (seed.func_qualname, repr(sorted(seed.args.items())), seed.derived_from_rule)
        if key not in seen_seeds:
            seen_seeds.add(key)
            seeds.append(seed)

    for branch in func.branches:
        combined_parts = [*branch.path_conditions, branch.condition]
        combined = " and ".join(f"({part})" for part in combined_parts)
        result: SolveResult = check_condition(combined, func.params, timeout_ms=timeout_ms)

        if branch.kind == "assert":
            if result.status == "unsat":
                add_finding(
                    StaticFinding(
                        rule_id="R003",
                        file_path=func.file_path,
                        lineno=branch.lineno,
                        severity="high",
                        message=f"Parameter precondition conflict: `{branch.condition}`",
                        z3_model=None,
                    )
                )
            continue

        if branch.path_conditions and result.status == "unsat":
            add_finding(
                StaticFinding(
                    rule_id="R001",
                    file_path=func.file_path,
                    lineno=branch.lineno,
                    severity="high",
                    message=f"Unreachable {branch.kind} branch under `{branch.condition}`",
                    z3_model=None,
                )
            )
            continue

        if not branch.path_conditions and branch.kind in {"if", "elif", "while"}:
            if not (branch.kind == "while" and branch.condition.strip() == "True") and is_tautology(
                branch.condition, func.params
            ):
                add_finding(
                    StaticFinding(
                        rule_id="R002",
                        file_path=func.file_path,
                        lineno=branch.lineno,
                        severity="medium",
                        message=f"Redundant condition is always true: `{branch.condition}`",
                    )
                )
            elif is_contradiction(branch.condition, func.params):
                add_finding(
                    StaticFinding(
                        rule_id="R002",
                        file_path=func.file_path,
                        lineno=branch.lineno,
                        severity="medium",
                        message=f"Redundant condition is always false: `{branch.condition}`",
                    )
                )

        if result.status == "sat" and result.model is not None:
            add_seed(_as_seed(func, result.model, "branch"))

    for expr in func.expressions:
        if expr.kind != "division":
            continue
        try:
            node = ast.parse(expr.expression, mode="eval").body
        except SyntaxError:
            continue
        if not isinstance(node, ast.BinOp) or not isinstance(
            node.op, (ast.Div, ast.FloorDiv, ast.Mod)
        ):
            continue
        denominator = ast.unparse(node.right)
        parts = [*expr.path_conditions, f"({denominator}) == 0"]
        condition = " and ".join(f"({part})" for part in parts)
        result = check_condition(condition, func.params, timeout_ms=timeout_ms)
        if result.status == "sat":
            model = result.model or {}
            add_finding(
                StaticFinding(
                    rule_id="R004",
                    file_path=func.file_path,
                    lineno=expr.lineno,
                    severity="high",
                    message=f"Potential division by zero: denominator `{denominator}` can equal 0",
                    z3_model=model,
                )
            )
            add_seed(_as_seed(func, model, "R004"))

    for lineno, message in _constant_index_risks(func):
        add_finding(
            StaticFinding(
                rule_id="R005",
                file_path=func.file_path,
                lineno=lineno,
                severity="medium",
                message=message,
            )
        )

    return findings, seeds


def solve_functions(
    functions: list[FunctionSpec],
    timeout_ms: int = 1000,
) -> tuple[list[StaticFinding], list[BoundarySeed]]:
    """Run the solver across all extracted functions."""

    findings: list[StaticFinding] = []
    seeds: list[BoundarySeed] = []
    for func in functions:
        func_findings, func_seeds = solve_function(func, timeout_ms=timeout_ms)
        findings.extend(func_findings)
        seeds.extend(func_seeds)
    return findings, seeds
