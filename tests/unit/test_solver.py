"""Tests for Z3 translation, five defect rules, and boundary seeds."""

from __future__ import annotations

from pathlib import Path

import pytest

from pyaudit.analyzer.parser import analyze_path, analyze_source
from pyaudit.models import ParamSpec
from pyaudit.solver import translator
from pyaudit.solver.rules import solve_function, solve_functions
from pyaudit.solver.translator import (
    BOOL_DOMAIN,
    FLOAT_DOMAIN,
    INT_DOMAIN,
    LIST_DOMAIN,
    STR_DOMAIN,
    annotation_kind,
    check_condition,
    domain_for_param,
    evaluate_condition,
    is_contradiction,
    is_tautology,
)

VULNERABLE_CASES = [
    ("r001_contradictory_elif.py", "R001", 7),
    ("r001_impossible_range.py", "R001", 6),
    ("r001_nested_contradiction.py", "R001", 6),
    ("r001_unreachable_elif.py", "R001", 7),
    ("r001_unreachable_while.py", "R001", 6),
    ("r002_always_false.py", "R002", 5),
    ("r002_always_true.py", "R002", 5),
    ("r002_constant_equality.py", "R002", 5),
    ("r002_contradiction_bounds.py", "R002", 5),
    ("r002_tautology_bounds.py", "R002", 5),
    ("r003_assert_after_guard.py", "R003", 6),
    ("r003_assert_in_elif.py", "R003", 8),
    ("r003_assert_in_else.py", "R003", 8),
    ("r003_conflicting_asserts.py", "R003", 6),
    ("r003_impossible_assert.py", "R003", 5),
    ("r004_default_zero.py", "R004", 5),
    ("r004_direct_divide.py", "R004", 5),
    ("r004_expression_denominator.py", "R004", 5),
    ("r004_floor_divide.py", "R004", 5),
    ("r004_modulo.py", "R004", 5),
    ("r005_list_index.py", "R005", 6),
    ("r005_negative_index.py", "R005", 6),
    ("r005_second_list.py", "R005", 6),
    ("r005_tuple_index.py", "R005", 6),
]

CLEAN_CASES = [
    "clean_assert_guard.py",
    "clean_branching.py",
    "clean_clamp.py",
    "clean_float_branch.py",
    "clean_guarded_division.py",
    "clean_index.py",
    "clean_list_branch.py",
    "clean_loop.py",
    "clean_modulo_guard.py",
    "clean_no_branches.py",
    "clean_string_branch.py",
]


@pytest.mark.parametrize(("filename", "rule_id", "lineno"), VULNERABLE_CASES)
def test_vulnerable_fixtures_are_detected_exactly(
    fixtures_dir: Path,
    filename: str,
    rule_id: str,
    lineno: int,
) -> None:
    functions = analyze_path(fixtures_dir / "vulnerable" / filename)
    findings, seeds = solve_functions(functions)
    assert [(item.rule_id, item.lineno) for item in findings] == [(rule_id, lineno)]
    assert seeds or rule_id in {"R002", "R003", "R005"}


@pytest.mark.parametrize("filename", CLEAN_CASES)
def test_clean_fixtures_have_no_findings(fixtures_dir: Path, filename: str) -> None:
    findings, _ = solve_functions(analyze_path(fixtures_dir / "clean" / filename))
    assert findings == []


def test_benchmark_detection_and_false_positive_rates(fixtures_dir: Path) -> None:
    vulnerable_files = sorted((fixtures_dir / "vulnerable").glob("*.py"))
    clean_files = sorted((fixtures_dir / "clean").glob("*.py"))
    detected = 0
    false_positives = 0
    for path in vulnerable_files:
        expected = path.name.split("_")[0].upper()
        findings, _ = solve_functions(analyze_path(path))
        if any(item.rule_id == expected for item in findings):
            detected += 1
        false_positives += sum(item.rule_id != expected for item in findings)
    for path in clean_files:
        findings, _ = solve_functions(analyze_path(path))
        false_positives += len(findings)
    total_cases = len(vulnerable_files) + len(clean_files)
    assert len(vulnerable_files) >= 20
    assert detected / len(vulnerable_files) == 1.0
    assert false_positives / total_cases < 0.05


def test_r004_guard_prevents_false_positive_and_records_model(fixtures_dir: Path) -> None:
    findings, seeds = solve_functions(
        analyze_path(fixtures_dir / "vulnerable" / "r004_direct_divide.py")
    )
    assert findings[0].z3_model == {"count": 0, "total": 0}
    assert any(seed.args["count"] == 0 for seed in seeds)

    guarded = analyze_source(
        "def safe(total: int, count: int) -> float:\n"
        "    if count == 0:\n"
        "        return 0.0\n"
        "    return total / count\n"
    )
    assert solve_functions(guarded)[0] == []


def test_boundary_seeds_exported_for_satisfiable_branches() -> None:
    functions = analyze_source(
        "def positive(value: int) -> int:\n    if value > 0:\n        return value\n    return 0\n"
    )
    findings, seeds = solve_function(functions[0])
    assert findings == []
    assert any(seed.derived_from_rule == "branch" and seed.args["value"] > 0 for seed in seeds)


def test_annotation_kinds_and_domains() -> None:
    assert annotation_kind(None) == "int"
    assert annotation_kind("'bool'") == "bool"
    assert annotation_kind("list[int]") == "list"
    assert annotation_kind("tuple[int, ...]") == "list"
    assert annotation_kind("float") == "float"
    assert annotation_kind("str | None") == "str"
    assert annotation_kind("Literal[1, 2]") == "int"
    assert annotation_kind("CustomType") == "int"

    assert domain_for_param(ParamSpec(name="x", annotation="bool")) == BOOL_DOMAIN
    assert domain_for_param(ParamSpec(name="x", annotation="float")) == FLOAT_DOMAIN
    assert domain_for_param(ParamSpec(name="x", annotation="str")) == STR_DOMAIN
    assert domain_for_param(ParamSpec(name="x", annotation="list[int]")) == LIST_DOMAIN
    assert domain_for_param(ParamSpec(name="x", annotation="int")) == INT_DOMAIN


def test_evaluate_condition_supports_restricted_python() -> None:
    assert evaluate_condition("x + 1 == 3", {"x": 2}) is True
    assert evaluate_condition("x - 1 == 1", {"x": 2}) is True
    assert evaluate_condition("x * 2 == 4", {"x": 2}) is True
    assert evaluate_condition("x / 2 == 1", {"x": 2}) is True
    assert evaluate_condition("x // 2 == 1", {"x": 3}) is True
    assert evaluate_condition("x % 2 == 1", {"x": 3}) is True
    assert evaluate_condition("x ** 2 == 9", {"x": 3}) is True
    assert evaluate_condition("not (x > 0)", {"x": 0}) is True
    assert evaluate_condition("-x == 0", {"x": 0}) is True
    assert evaluate_condition("+x == 1", {"x": 1}) is True
    assert evaluate_condition("(x if x > 0 else -x) == 1", {"x": -1}) is True
    assert evaluate_condition("0 < x < 5", {"x": 3}) is True
    assert evaluate_condition("x is None", {"x": None}) is True
    assert evaluate_condition("x is not None", {"x": 1}) is True
    assert evaluate_condition("2 in values", {"values": [1, 2]}) is True
    assert evaluate_condition("4 not in values", {"values": [1, 2]}) is True
    assert evaluate_condition("values[1] == 2", {"values": [1, 2]}) is True
    assert evaluate_condition("len(values) == 2", {"values": [1, 2]}) is True
    assert evaluate_condition("abs(x) == 2", {"x": -2}) is True
    assert evaluate_condition("min(a, b) == 1", {"a": 1, "b": 2}) is True
    assert evaluate_condition("max(a, b) == 2", {"a": 1, "b": 2}) is True
    assert evaluate_condition("(a, b) == (1, 2)", {"a": 1, "b": 2}) is True
    assert evaluate_condition("{1, 2} == {2, 1}", {}) is True


def test_evaluate_condition_returns_none_on_unsupported_inputs() -> None:
    assert evaluate_condition("x.missing == 1", {"x": 1}) is None
    assert evaluate_condition("unknown == 1", {}) is None
    assert evaluate_condition("1 / 0 == 1", {}) is None
    assert evaluate_condition("x ** 10 == 1", {"x": 2}) is None
    assert evaluate_condition("x + 'a' == '1a'", {"x": 1}) is None
    assert evaluate_condition("def broken(:", {}) is None


def test_z3_checks_cover_bool_float_string_and_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    int_param = [ParamSpec(name="x", annotation="int")]
    sat = check_condition("x > 0 and x < 5", int_param)
    assert sat.status == "sat"
    assert isinstance(sat.model, dict)
    assert 0 < sat.model["x"] < 5
    assert check_condition("x > 0 and x < 0", int_param).status == "unsat"
    assert is_tautology("x >= 0 or x < 0", int_param)
    assert not is_contradiction("x >= 0 or x < 0", int_param)
    assert is_contradiction("x > 5 and x < 3", int_param)

    bool_result = check_condition("not flag", [ParamSpec(name="flag", annotation="bool")])
    assert bool_result.status == "sat"
    assert bool_result.model == {"flag": False}

    float_result = check_condition("value > 1.5", [ParamSpec(name="value", annotation="float")])
    assert float_result.status == "sat"

    string_result = check_condition('text == "abc"', [ParamSpec(name="text", annotation="str")])
    assert string_result.status == "sat"
    assert string_result.model == {"text": "abc"}

    list_result = check_condition(
        "len(values) == 0", [ParamSpec(name="values", annotation="list[int]")]
    )
    assert list_result.status == "sat"
    assert list_result.model == {"values": []}

    fallback_call = check_condition("abs(x) == 1", int_param)
    assert fallback_call.status == "sat"

    mixed = [ParamSpec(name="x", annotation="int"), ParamSpec(name="y", annotation="int")]
    assert check_condition("x and y", mixed).status == "sat"

    monkeypatch.setattr(translator, "z3", None)
    assert check_condition("x > 0", int_param).status == "sat"
    assert check_condition("x > 0 and x < 0", int_param).status == "unsat"
    assert (
        check_condition("x > 0", [ParamSpec(name="x", annotation="list[int]")]).status == "unknown"
    )


def test_solve_functions_aggregates_multiple_functions() -> None:
    functions = analyze_source(
        "def bad(a: int, b: int) -> float:\n"
        "    return a / b\n"
        "\n"
        "def good(a: int) -> int:\n"
        "    return a + 1\n"
    )
    findings, seeds = solve_functions(functions)
    assert [item.rule_id for item in findings] == ["R004"]
    assert seeds


def test_fallback_prunes_unsupported_and_wide_signatures_fast() -> None:
    wide_params = [ParamSpec(name=f"p{i}", annotation="int") for i in range(12)]
    assert check_condition("self.callback is not None", wide_params).status == "unknown"
    assert check_condition("abs(p0) + p1 + p2 + p3 == 0", wide_params).status == "unknown"
    assert check_condition("len(values) > 0", wide_params).status == "unknown"
    sat = check_condition("abs(p0) == 2", wide_params)
    assert sat.status == "sat"
    assert sat.model is not None
    assert abs(sat.model["p0"]) == 2
    assert evaluate_condition("s and s[0] == 'a'", {"s": ""}) is False
    assert evaluate_condition("s[0] == 'a'", {"s": ""}) is None
    short_circuit = check_condition("s and s[0] == 'a'", [ParamSpec(name="s", annotation="str")])
    assert short_circuit.status == "sat"

    nullable = [ParamSpec(name="token", annotation="str | None", default="None")]
    assert not is_contradiction("token is None", nullable)
    assert not is_tautology("token is not None", nullable)

    while_true_funcs = analyze_source(
        "def poll(flag: bool) -> int:\n    while True:\n        if flag:\n            return 1\n"
    )
    assert solve_functions(while_true_funcs)[0] == []
