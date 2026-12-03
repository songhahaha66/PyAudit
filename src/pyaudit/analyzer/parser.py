"""Extract function contracts, branch paths, and risky expressions with ``ast``."""

from __future__ import annotations

import ast
from collections.abc import Iterable
from pathlib import Path
from typing import Literal

from pyaudit.models import BranchExpr, ExprInfo, FunctionSpec, ParamSpec

SKIP_DIRS = {".git", ".venv", "venv", "env", "__pycache__", "node_modules", "dist", "build"}


def _unparse(node: ast.AST | None) -> str | None:
    if node is None:
        return None
    return ast.unparse(node)


def _param_kind(
    arg: ast.arg, posonly: set[str], kwonly: set[str], vararg: str | None, kwarg: str | None
) -> str:
    if arg.arg == vararg:
        return "vararg"
    if arg.arg == kwarg:
        return "kwarg"
    if arg.arg in posonly:
        return "posonly"
    if arg.arg in kwonly:
        return "kwonly"
    return "positional_or_keyword"


def _extract_params(node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[ParamSpec, ...]:
    args = node.args
    posonly = {a.arg for a in args.posonlyargs}
    kwonly = {a.arg for a in args.kwonlyargs}
    vararg = args.vararg.arg if args.vararg else None
    kwarg = args.kwarg.arg if args.kwarg else None
    positional = [*args.posonlyargs, *args.args]
    defaults: dict[str, str | None] = {a.arg: None for a in positional}
    if args.defaults:
        for arg, default in zip(positional[-len(args.defaults) :], args.defaults, strict=True):
            defaults[arg.arg] = _unparse(default)
    params: list[ParamSpec] = []
    for arg in positional:
        params.append(
            ParamSpec(
                name=arg.arg,
                annotation=_unparse(arg.annotation),
                default=defaults.get(arg.arg),
                kind=_param_kind(arg, posonly, kwonly, vararg, kwarg),
            )
        )
    if args.vararg is not None:
        params.append(
            ParamSpec(
                name=args.vararg.arg,
                annotation=_unparse(args.vararg.annotation),
                kind="vararg",
            )
        )
    for arg, kw_default in zip(args.kwonlyargs, args.kw_defaults, strict=True):
        params.append(
            ParamSpec(
                name=arg.arg,
                annotation=_unparse(arg.annotation),
                default=_unparse(kw_default),
                kind="kwonly",
            )
        )
    if args.kwarg is not None:
        params.append(
            ParamSpec(
                name=args.kwarg.arg,
                annotation=_unparse(args.kwarg.annotation),
                kind="kwarg",
            )
        )
    return tuple(params)


_NESTED_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
_TERMINATORS = (ast.Return, ast.Raise, ast.Continue, ast.Break)


def _terminates(statements: Iterable[ast.stmt]) -> bool:
    """Return whether every control-flow path through ``statements`` exits early."""

    body = list(statements)
    if not body:
        return False
    last = body[-1]
    if isinstance(last, _TERMINATORS):
        return True
    if isinstance(last, ast.If) and last.orelse:
        return _terminates(last.body) and _terminates(last.orelse)
    if isinstance(last, ast.Try):
        handlers_exit = all(_terminates(handler.body) for handler in last.handlers)
        body_exit = _terminates(last.body) and (not last.orelse or _terminates(last.orelse))
        return handlers_exit and body_exit
    return False


class _BodyInspector:
    """Collect branches and expressions while tracking enclosing path conditions."""

    def __init__(self) -> None:
        self.branches: list[BranchExpr] = []
        self.expressions: list[ExprInfo] = []
        self._expr_keys: set[tuple[str, int, str, tuple[str, ...]]] = set()

    def visit_statements(self, statements: Iterable[ast.stmt], ctx: tuple[str, ...] = ()) -> None:
        current = ctx
        for stmt in statements:
            current = self._visit_statement(stmt, current)

    def _visit_statement(self, stmt: ast.stmt, ctx: tuple[str, ...]) -> tuple[str, ...]:
        if isinstance(stmt, ast.If):
            cond = _unparse(stmt.test) or ""
            self._scan_expr(stmt.test, ctx)
            self._visit_if_chain(stmt, ctx, (), "if")
            if not stmt.orelse and _terminates(stmt.body):
                return (*ctx, f"not ({cond})")
            return ctx
        if isinstance(stmt, ast.While):
            cond = _unparse(stmt.test) or ""
            self._scan_expr(stmt.test, ctx)
            self.branches.append(
                BranchExpr(lineno=stmt.lineno, condition=cond, kind="while", path_conditions=ctx)
            )
            self.visit_statements(stmt.body, (*ctx, cond))
            if stmt.orelse:
                neg = f"not ({cond})"
                self.branches.append(
                    BranchExpr(
                        lineno=stmt.orelse[0].lineno,
                        condition=neg,
                        kind="else",
                        path_conditions=ctx,
                    )
                )
                self.visit_statements(stmt.orelse, (*ctx, neg))
            return ctx
        if isinstance(stmt, ast.Assert):
            cond = _unparse(stmt.test) or ""
            self._scan_expr(stmt.test, ctx)
            if stmt.msg is not None:
                self._scan_expr(stmt.msg, ctx)
            self.branches.append(
                BranchExpr(lineno=stmt.lineno, condition=cond, kind="assert", path_conditions=ctx)
            )
            return (*ctx, cond)
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            self._scan_expr(stmt.iter, ctx)
            self._scan_expr(stmt.target, ctx)
            self.visit_statements(stmt.body, ctx)
            self.visit_statements(stmt.orelse, ctx)
            return ctx
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                self._scan_expr(item.context_expr, ctx)
                if item.optional_vars is not None:
                    self._scan_expr(item.optional_vars, ctx)
            self.visit_statements(stmt.body, ctx)
            return ctx
        if isinstance(stmt, ast.Try):
            self.visit_statements(stmt.body, ctx)
            for handler in stmt.handlers:
                self.visit_statements(handler.body, ctx)
            self.visit_statements(stmt.orelse, ctx)
            self.visit_statements(stmt.finalbody, ctx)
            return ctx
        if isinstance(stmt, ast.Match):
            self._scan_expr(stmt.subject, ctx)
            for case in stmt.cases:
                if case.guard is not None:
                    self._scan_expr(case.guard, ctx)
                self.visit_statements(case.body, ctx)
            return ctx
        if isinstance(stmt, _NESTED_SCOPES):
            return ctx
        self._scan_expr(stmt, ctx)
        return ctx

    def _visit_if_chain(
        self,
        node: ast.If,
        ctx: tuple[str, ...],
        prior_negations: tuple[str, ...],
        kind: Literal["if", "elif"],
    ) -> None:
        cond = _unparse(node.test) or ""
        if kind != "if":
            self._scan_expr(node.test, ctx)
        path = (*ctx, *prior_negations)
        self.branches.append(
            BranchExpr(lineno=node.lineno, condition=cond, kind=kind, path_conditions=path)
        )
        self.visit_statements(node.body, (*path, cond))
        neg = f"not ({cond})"
        if len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If):
            self._visit_if_chain(node.orelse[0], ctx, (*prior_negations, neg), "elif")
        elif node.orelse:
            self.branches.append(
                BranchExpr(
                    lineno=node.orelse[0].lineno,
                    condition=neg,
                    kind="else",
                    path_conditions=path,
                )
            )
            self.visit_statements(node.orelse, (*path, neg))

    def _scan_expr(self, node: ast.AST, ctx: tuple[str, ...]) -> None:
        if isinstance(node, _NESTED_SCOPES):
            return
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
            self._add_expr(node, "division", ctx)
        elif isinstance(node, ast.Subscript):
            self._add_expr(node, "index", ctx)
        elif isinstance(node, ast.Compare):
            self._add_expr(node, "compare", ctx)
        for child in ast.iter_child_nodes(node):
            if not isinstance(child, _NESTED_SCOPES):
                self._scan_expr(child, ctx)

    def _add_expr(
        self,
        node: ast.AST,
        kind: Literal["division", "index", "compare"],
        ctx: tuple[str, ...],
    ) -> None:
        expression = _unparse(node)
        if expression is None:
            return
        key = (kind, getattr(node, "lineno", 0), expression, ctx)
        if key in self._expr_keys:
            return
        self._expr_keys.add(key)
        self.expressions.append(
            ExprInfo(
                lineno=getattr(node, "lineno", 0),
                expression=expression,
                kind=kind,
                path_conditions=ctx,
            )
        )


def _build_spec(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    source: str,
    file_path: str,
    qualname: str,
) -> FunctionSpec:
    inspector = _BodyInspector()
    inspector.visit_statements(node.body)
    segment = ast.get_source_segment(source, node)
    return FunctionSpec(
        file_path=file_path,
        qualname=qualname,
        lineno=node.lineno,
        params=_extract_params(node),
        return_type=_unparse(node.returns),
        branches=tuple(inspector.branches),
        expressions=tuple(inspector.expressions),
        source=segment or "",
        decorators=tuple(_unparse(d) or "" for d in node.decorator_list),
    )


def analyze_source(source: str, file_path: str = "<memory>") -> list[FunctionSpec]:
    """Return function specs for module functions and class methods."""

    tree = ast.parse(source, filename=file_path)
    specs: list[FunctionSpec] = []

    def walk_body(body: Iterable[ast.stmt], prefix: str = "") -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                specs.append(_build_spec(node, source, file_path, f"{prefix}{node.name}"))
            elif isinstance(node, ast.ClassDef):
                walk_body(node.body, f"{prefix}{node.name}.")

    walk_body(tree.body)
    return specs


def analyze_file(path: str | Path) -> list[FunctionSpec]:
    """Analyze one Python file, returning an empty list on syntax errors."""

    file_path = Path(path)
    try:
        source = file_path.read_text(encoding="utf-8")
        return analyze_source(source, str(file_path))
    except (OSError, UnicodeDecodeError, SyntaxError):
        return []


def analyze_path(path: str | Path) -> list[FunctionSpec]:
    """Recursively analyze Python files under a file or directory."""

    root = Path(path)
    if root.is_file():
        return analyze_file(root)
    if not root.is_dir():
        return []
    files = sorted(
        p
        for p in root.rglob("*.py")
        if not any(part in SKIP_DIRS for part in p.relative_to(root).parts)
    )
    specs: list[FunctionSpec] = []
    for file_path in files:
        specs.extend(analyze_file(file_path))
    return specs
