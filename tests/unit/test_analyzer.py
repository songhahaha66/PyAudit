"""Tests for AST extraction and source-preserving codemods."""

from __future__ import annotations

from pathlib import Path

from pyaudit.analyzer.codemod import (
    apply_division_guard,
    apply_fix_to_file,
    build_fix_diff,
    render_unified_diff,
    validate_python,
)
from pyaudit.analyzer.parser import analyze_file, analyze_path, analyze_source
from pyaudit.models import StaticFinding


def test_analyze_source_extracts_contracts_and_paths() -> None:
    source = """\
@decorator
def compute(a: int, b: int = 2, *args: int, flag: bool = True, **kwargs: str) -> float:
    if a > b:
        return a / b
    elif a == 0:
        assert b != 0
        return 0.0
    else:
        while b > 0:
            b -= 1
    nested = [1, 2]
    return nested[2]
"""
    specs = analyze_source(source, "demo.py")
    assert len(specs) == 1
    spec = specs[0]
    assert spec.qualname == "compute"
    assert spec.return_type == "float"
    assert spec.decorators == ("decorator",)
    assert [param.name for param in spec.params] == ["a", "b", "args", "flag", "kwargs"]
    assert [param.kind for param in spec.params] == [
        "positional_or_keyword",
        "positional_or_keyword",
        "vararg",
        "kwonly",
        "kwarg",
    ]
    assert spec.params[1].default == "2"
    assert spec.params[3].default == "True"
    assert [branch.kind for branch in spec.branches] == ["if", "elif", "assert", "else", "while"]
    assert spec.branches[0].condition == "a > b"
    assert spec.branches[1].path_conditions == ("not (a > b)",)
    assert spec.branches[2].condition == "b != 0"
    assert spec.branches[3].path_conditions == ("not (a > b)",)
    division = next(expr for expr in spec.expressions if expr.kind == "division")
    assert division.expression == "a / b"
    assert division.path_conditions == ("a > b",)
    assert any(expr.kind == "index" and expr.expression == "nested[2]" for expr in spec.expressions)
    assert any(expr.kind == "compare" for expr in spec.expressions)


def test_analyze_source_handles_classes_async_and_positional_only() -> None:
    source = """\
class Service:
    async def fetch(self, item: str, /, retries: int = 3, *, timeout: float = 1.0) -> str:
        return item


def identity(value: int) -> int:
    return value
"""
    specs = analyze_source(source)
    assert [spec.qualname for spec in specs] == ["Service.fetch", "identity"]
    fetch = specs[0]
    assert [param.kind for param in fetch.params] == [
        "posonly",
        "posonly",
        "positional_or_keyword",
        "kwonly",
    ]
    assert fetch.params[2].default == "3"
    assert fetch.params[3].default == "1.0"


def test_nested_function_expressions_and_branches_do_not_leak() -> None:
    source = """\
def outer(value: int) -> int:
    def inner(other: int) -> int:
        if other > 0:
            return other / 2
        return other

    return value + 1
"""
    specs = analyze_source(source)
    assert [spec.qualname for spec in specs] == ["outer"]
    assert specs[0].branches == ()
    assert specs[0].expressions == ()


def test_early_return_guard_narrows_following_statements() -> None:
    source = """\
def guarded(total: int, count: int) -> float:
    if count == 0:
        return 0.0
    if count < 0:
        return -1.0
    return total / count
"""
    spec = analyze_source(source)[0]
    assert spec.branches[0].path_conditions == ()
    assert spec.branches[1].path_conditions == ("not (count == 0)",)
    division = next(expr for expr in spec.expressions if expr.kind == "division")
    assert division.path_conditions == ("not (count == 0)", "not (count < 0)")


def test_analyze_path_skips_ignored_directories(tmp_path: Path) -> None:
    good = tmp_path / "good.py"
    good.write_text("def ok(value: int) -> int:\n    return value\n", encoding="utf-8")
    for ignored in (".git", ".venv", "venv", "__pycache__", "build"):
        directory = tmp_path / ignored
        directory.mkdir()
        (directory / "bad.py").write_text(
            "def hidden(x: int) -> int:\n    return x\n", encoding="utf-8"
        )
    broken = tmp_path / "broken.py"
    broken.write_text("def broken(:\n", encoding="utf-8")

    specs = analyze_path(tmp_path)
    assert [spec.qualname for spec in specs] == ["ok"]
    assert analyze_path(good) == specs
    assert analyze_path(tmp_path / "missing.py") == []
    assert analyze_file(broken) == []


def test_codemod_division_guard_and_diff() -> None:
    source = "def ratio(total: int, count: int) -> float:\n    return total / count\n"
    assert validate_python(source)
    assert not validate_python("def broken(:\n")

    revised = apply_division_guard(source, 2, "count")
    assert revised == (
        "def ratio(total: int, count: int) -> float:\n"
        "    return total / (count if count != 0 else 1)\n"
    )
    assert validate_python(revised)
    assert apply_division_guard(source, 0, "count") == source
    assert apply_division_guard(source, 99, "count") == source
    assert apply_division_guard(source, 2, "") == source
    assert apply_division_guard(source, 2, "other") == source

    no_newline = "return total / count"
    assert (
        apply_division_guard(no_newline, 1, "count")
        == "return total / (count if count != 0 else 1)"
    )

    finding = StaticFinding(
        rule_id="R004",
        file_path="demo.py",
        lineno=2,
        severity="high",
        message="Potential division by zero: denominator `count` can equal 0",
    )
    diff = build_fix_diff(source, "demo.py", finding)
    assert diff is not None
    assert "--- a/demo.py" in diff
    assert "-    return total / count" in diff
    assert "+    return total / (count if count != 0 else 1)" in diff
    assert render_unified_diff(source, revised, "demo.py") == diff

    non_division = finding.model_copy(update={"rule_id": "R005", "message": "index"})
    assert build_fix_diff(source, "demo.py", non_division) is None
    unknown_denominator = finding.model_copy(update={"message": "Potential division by zero"})
    assert build_fix_diff(source, "demo.py", unknown_denominator) is None


def test_apply_fix_to_file_updates_once(tmp_path: Path) -> None:
    target = tmp_path / "demo.py"
    target.write_text("def ratio(a: int, b: int) -> float:\n    return a / b\n", encoding="utf-8")
    diff = apply_fix_to_file(target, 2, "b")
    assert diff is not None
    assert "(b if b != 0 else 1)" in target.read_text(encoding="utf-8")
    assert apply_fix_to_file(target, 2, "b") is None


def test_analyzer_visits_loops_with_try_match_assert_and_while_else() -> None:
    source = """\
def complex_flow(items: list[int], value: int) -> int:
    total = 0
    for item in items:
        if item > 0:
            total += item
        else:
            total -= item
    else:
        total += 1
    with open("data.txt", encoding="utf-8") as handle:
        total += len(handle.read())
    try:
        total = total / value
    except ZeroDivisionError:
        total = 0
    else:
        total += 1
    finally:
        total += 1
    match value:
        case 0 if total > 0:
            total = 1
        case _:
            total = 2
    assert value >= 0, value / 2
    if (lambda x: x > 0)(value):
        total += 1
    while value > 10:
        value -= 1
    else:
        value += 1
    return total
"""
    spec = analyze_source(source)[0]
    kinds = [branch.kind for branch in spec.branches]
    assert "while" in kinds
    assert kinds.count("else") >= 2
    assert "assert" in kinds
    expressions = {expr.expression for expr in spec.expressions}
    assert "total / value" in expressions
    assert "value / 2" in expressions


def test_early_return_narrowing_handles_nested_if_and_try() -> None:
    source = """\
def nested_if_guard(a: int, b: int) -> float:
    if a == 0:
        if b == 0:
            return 0.0
        else:
            return 1.0
    return 1.0 / a


def try_guard(a: int, b: int) -> float:
    if b == 0:
        try:
            return 1.0 / a
        except ZeroDivisionError:
            return 0.0
    return 1.0 / b
"""
    specs = analyze_source(source)
    nested = next(expr for expr in specs[0].expressions if expr.expression == "1.0 / a")
    assert nested.path_conditions == ("not (a == 0)",)
    after_guard = next(expr for expr in specs[1].expressions if expr.expression == "1.0 / b")
    assert after_guard.path_conditions == ("not (b == 0)",)


def test_duplicate_expression_on_same_line_is_deduplicated() -> None:
    source = "def repeated(a: int, b: int) -> bool:\n    return a / b > 0 and a / b < 1\n"
    spec = analyze_source(source)[0]
    divisions = [expr for expr in spec.expressions if expr.kind == "division"]
    assert len(divisions) == 1
