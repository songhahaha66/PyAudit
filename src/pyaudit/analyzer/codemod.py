"""Minimal source-preserving codemods with syntax validation and unified diffs."""

from __future__ import annotations

import ast
import difflib
import re
from pathlib import Path

from pyaudit.models import StaticFinding


def validate_python(source: str, filename: str = "<string>") -> bool:
    """Return whether source parses as valid Python."""

    try:
        ast.parse(source, filename=filename)
    except SyntaxError:
        return False
    return True


def render_unified_diff(original: str, revised: str, file_path: str) -> str:
    """Render a unified diff for a codemod patch."""

    return "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            revised.splitlines(keepends=True),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
        )
    )


def apply_division_guard(source: str, lineno: int, denominator: str) -> str:
    """Guard a division denominator without reformatting unrelated lines."""

    lines = source.splitlines(keepends=True)
    if lineno < 1 or lineno > len(lines):
        return source
    index = lineno - 1
    original = lines[index]
    ending = "\n" if original.endswith("\n") else ""
    body = original[:-1] if ending else original
    denom = denominator.strip()
    if not denom:
        return source
    pattern = re.compile(r"(?P<op>\s*(?://|/|%)\s*)" + re.escape(denom) + r"\b")
    replacement = rf"\g<op>({denom} if {denom} != 0 else 1)"
    revised_body, count = pattern.subn(replacement, body, count=1)
    if count == 0:
        return source
    lines[index] = revised_body + ending
    return "".join(lines)


def build_fix_diff(
    source: str,
    file_path: str,
    finding: StaticFinding,
    denominator: str | None = None,
) -> str | None:
    """Create a validated unified diff for a supported finding."""

    if finding.rule_id != "R004":
        return None
    if denominator is None:
        match = re.search(r"denominator `([^`]+)`", finding.message)
        denominator = match.group(1) if match else None
    if not denominator:
        return None
    revised = apply_division_guard(source, finding.lineno, denominator)
    if revised == source or not validate_python(revised, file_path):
        return None
    return render_unified_diff(source, revised, file_path)


def apply_fix_to_file(file_path: str | Path, lineno: int, denominator: str) -> str | None:
    """Apply a guarded division fix to a file and return its unified diff."""

    path = Path(file_path)
    original = path.read_text(encoding="utf-8")
    revised = apply_division_guard(original, lineno, denominator)
    if revised == original or not validate_python(revised, str(path)):
        return None
    path.write_text(revised, encoding="utf-8")
    return render_unified_diff(original, revised, str(path))
