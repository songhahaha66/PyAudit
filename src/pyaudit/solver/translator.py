"""Translate restricted Python conditions to Z3, with a bounded pure-Python fallback."""

from __future__ import annotations

import ast
import itertools
import math
import operator
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from pyaudit.models import ParamSpec

try:  # pragma: no cover - exercised when the optional dependency is installed
    import z3
except ImportError:  # pragma: no cover
    z3 = None

INT_DOMAIN: tuple[int, ...] = (-20, -10, -5, -3, -2, -1, 0, 1, 2, 3, 4, 5, 10, 20, 50)
BOOL_DOMAIN: tuple[bool, ...] = (False, True)
FLOAT_DOMAIN: tuple[float, ...] = (-10.0, -1.0, 0.0, 0.5, 1.0, 2.5, 10.0)
STR_DOMAIN: tuple[str, ...] = ("", "0", "a", "abc", "xyz")
LIST_DOMAIN: tuple[list[int], ...] = ([], [0], [1, 2, 3])
MAX_FALLBACK_COMBINATIONS = 4096
_FALLBACK_BUILTINS = frozenset({"len", "abs", "min", "max"})


@dataclass(frozen=True)
class SolveResult:
    """Result of a satisfiability query."""

    status: str
    model: dict[str, Any] | None = None


def annotation_kind(annotation: str | None) -> str:
    """Normalize common annotations into coarse domains."""

    if not annotation:
        return "int"
    value = annotation.strip().strip("'\"")
    lowered = value.lower()
    if lowered.startswith("bool"):
        return "bool"
    if lowered.startswith(("list", "tuple", "set", "sequence")):
        return "list"
    if lowered.startswith(("float", "decimal")):
        return "float"
    if lowered.startswith("str"):
        return "str"
    if lowered.startswith(("int", "literal")):
        return "int"
    return "int"


def domain_for_param(param: ParamSpec) -> tuple[Any, ...]:
    """Return a finite fallback domain for a parameter."""

    kind = annotation_kind(param.annotation)
    if kind == "bool":
        return BOOL_DOMAIN
    if kind == "float":
        return FLOAT_DOMAIN
    if kind == "str":
        return STR_DOMAIN
    if kind == "list":
        return LIST_DOMAIN
    return INT_DOMAIN


def _eval_binop(op: ast.operator, left: Any, right: Any) -> Any:
    operations: dict[type[ast.operator], Any] = {
        ast.Add: operator.add,
        ast.Sub: operator.sub,
        ast.Mult: operator.mul,
        ast.Div: operator.truediv,
        ast.FloorDiv: operator.floordiv,
        ast.Mod: operator.mod,
    }
    if isinstance(op, ast.Pow):
        if not isinstance(right, (int, float)) or abs(right) > 6:
            raise ValueError("unsupported exponent")
        return operator.pow(left, right)
    fn = operations.get(type(op))
    if fn is None:
        raise ValueError(f"unsupported binary operator: {type(op).__name__}")
    return fn(left, right)


def _eval_compare(op: ast.cmpop, left: Any, right: Any) -> bool:
    operations: dict[type[ast.cmpop], Any] = {
        ast.Eq: operator.eq,
        ast.NotEq: operator.ne,
        ast.Lt: operator.lt,
        ast.LtE: operator.le,
        ast.Gt: operator.gt,
        ast.GtE: operator.ge,
        ast.Is: operator.is_,
        ast.IsNot: operator.is_not,
        ast.In: lambda a, b: a in b,
        ast.NotIn: lambda a, b: a not in b,
    }
    fn = operations.get(type(op))
    if fn is None:
        raise ValueError(f"unsupported comparison: {type(op).__name__}")
    return bool(fn(left, right))


def _eval_node(node: ast.AST, env: dict[str, Any]) -> Any:
    if isinstance(node, ast.Expression):
        return _eval_node(node.body, env)
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id not in env:
            raise KeyError(node.id)
        return env[node.id]
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            return all(_eval_node(value, env) for value in node.values)
        return any(_eval_node(value, env) for value in node.values)
    if isinstance(node, ast.UnaryOp):
        value = _eval_node(node.operand, env)
        if isinstance(node.op, ast.Not):
            return not value
        if isinstance(node.op, ast.USub):
            return -value
        if isinstance(node.op, ast.UAdd):
            return +value
        raise ValueError("unsupported unary operator")
    if isinstance(node, ast.BinOp):
        return _eval_binop(node.op, _eval_node(node.left, env), _eval_node(node.right, env))
    if isinstance(node, ast.Compare):
        left = _eval_node(node.left, env)
        for op, comparator in zip(node.ops, node.comparators, strict=True):
            right = _eval_node(comparator, env)
            if not _eval_compare(op, left, right):
                return False
            left = right
        return True
    if isinstance(node, ast.IfExp):
        return (
            _eval_node(node.body, env)
            if _eval_node(node.test, env)
            else _eval_node(node.orelse, env)
        )
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        values = [_eval_node(elt, env) for elt in node.elts]
        if isinstance(node, ast.Tuple):
            return tuple(values)
        if isinstance(node, ast.Set):
            return set(values)
        return values
    if isinstance(node, ast.Subscript):
        return _eval_node(node.value, env)[_eval_node(node.slice, env)]
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        if node.func.id == "len" and len(node.args) == 1:
            return len(_eval_node(node.args[0], env))
        if node.func.id == "abs" and len(node.args) == 1:
            return abs(_eval_node(node.args[0], env))
        if node.func.id in {"min", "max"} and node.args:
            args = [_eval_node(arg, env) for arg in node.args]
            return min(args) if node.func.id == "min" else max(args)
    raise ValueError(f"unsupported expression node: {type(node).__name__}")


def evaluate_condition(condition: str, env: dict[str, Any]) -> bool | None:
    """Evaluate a condition in a restricted environment, returning ``None`` on failure."""

    try:
        tree = ast.parse(condition, mode="eval")
        return bool(_eval_node(tree, env))
    except (ArithmeticError, LookupError, TypeError, ValueError, SyntaxError):
        return None


def _assignments(params: Iterable[ParamSpec]) -> Iterable[dict[str, Any]]:
    params = list(params)
    if not params:
        yield {}
        return
    domains = [domain_for_param(param) for param in params]
    for values in itertools.product(*domains):
        yield {param.name: value for param, value in zip(params, values, strict=True)}


def _collect_fallback_names(node: ast.AST, names: set[str]) -> bool:
    if isinstance(node, ast.Expression):
        return _collect_fallback_names(node.body, names)
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Name):
        names.add(node.id)
        return True
    if isinstance(node, ast.BoolOp):
        return all(_collect_fallback_names(value, names) for value in node.values)
    if isinstance(node, ast.UnaryOp):
        return isinstance(node.op, (ast.Not, ast.USub, ast.UAdd)) and _collect_fallback_names(
            node.operand, names
        )
    if isinstance(node, ast.BinOp):
        return (
            isinstance(
                node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)
            )
            and _collect_fallback_names(node.left, names)
            and _collect_fallback_names(node.right, names)
        )
    if isinstance(node, ast.Compare):
        return _collect_fallback_names(node.left, names) and all(
            _collect_fallback_names(comp, names) for comp in node.comparators
        )
    if isinstance(node, ast.IfExp):
        return (
            _collect_fallback_names(node.test, names)
            and _collect_fallback_names(node.body, names)
            and _collect_fallback_names(node.orelse, names)
        )
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_collect_fallback_names(elt, names) for elt in node.elts)
    if isinstance(node, ast.Subscript):
        return _collect_fallback_names(node.value, names) and _collect_fallback_names(
            node.slice, names
        )
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in _FALLBACK_BUILTINS
        and not node.keywords
    ):
        return all(_collect_fallback_names(arg, names) for arg in node.args)
    return False


def _is_nullable(param: ParamSpec) -> bool:
    if param.default == "None" or param.annotation is None:
        return True
    lowered = param.annotation.lower()
    return "none" in lowered or "optional" in lowered or "any" in lowered


def _uses_none_check(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and node.value is None:
            return True
        if isinstance(node, ast.Compare) and any(
            isinstance(op, (ast.Is, ast.IsNot)) for op in node.ops
        ):
            return True
    return False


def _fallback_check(condition: str, params: Iterable[ParamSpec]) -> SolveResult:
    try:
        tree = ast.parse(condition, mode="eval")
    except SyntaxError:
        return SolveResult("unknown", None)

    referenced: set[str] = set()
    if not _collect_fallback_names(tree, referenced):
        return SolveResult("unknown", None)

    param_map = {param.name: param for param in params}
    if any(name not in param_map for name in referenced):
        return SolveResult("unknown", None)

    active_params = [param_map[name] for name in sorted(referenced)]
    include_none = _uses_none_check(tree)
    domains = [
        (*domain_for_param(param), None)
        if include_none and _is_nullable(param)
        else domain_for_param(param)
        for param in active_params
    ]
    if domains and math.prod(len(domain) for domain in domains) > MAX_FALLBACK_COMBINATIONS:
        return SolveResult("unknown", None)

    evaluated = False
    if not active_params:
        envs: Iterable[dict[str, Any]] = ({},)
    else:
        envs = (
            {param.name: value for param, value in zip(active_params, values, strict=True)}
            for values in itertools.product(*domains)
        )
    for env in envs:
        try:
            result = bool(_eval_node(tree, env))
        except (ArithmeticError, LookupError, TypeError, ValueError):
            continue
        evaluated = True
        if result:
            return SolveResult("sat", env)
    return SolveResult("unsat" if evaluated else "unknown", None)


def _z3_var(param: ParamSpec) -> Any:
    kind = annotation_kind(param.annotation)
    if z3 is None:
        return None
    if kind == "bool":
        return z3.Bool(param.name)
    if kind == "float":
        return z3.Real(param.name)
    if kind == "str":
        return z3.String(param.name)
    return z3.Int(param.name)


def _to_z3(node: ast.AST, env: dict[str, Any]) -> Any:
    if z3 is None:
        return None
    if isinstance(node, ast.Expression):
        return _to_z3(node.body, env)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            return z3.BoolVal(node.value)
        if isinstance(node.value, int):
            return z3.IntVal(node.value)
        if isinstance(node.value, float):
            return z3.RealVal(str(node.value))
        if isinstance(node.value, str):
            return z3.StringVal(node.value)
        return None
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.BoolOp):
        values = [_to_z3(value, env) for value in node.values]
        if any(value is None for value in values):
            return None
        if isinstance(node.op, ast.And):
            return z3.And(*values)
        return z3.Or(*values)
    if isinstance(node, ast.UnaryOp):
        value = _to_z3(node.operand, env)
        if value is None:
            return None
        if isinstance(node.op, ast.Not):
            return z3.Not(value)
        if isinstance(node.op, ast.USub):
            return -value
        if isinstance(node.op, ast.UAdd):
            return value
        return None
    if isinstance(node, ast.BinOp):
        left = _to_z3(node.left, env)
        right = _to_z3(node.right, env)
        if left is None or right is None:
            return None
        ops: dict[type[ast.operator], Any] = {
            ast.Add: operator.add,
            ast.Sub: operator.sub,
            ast.Mult: operator.mul,
            ast.Div: operator.truediv,
            ast.FloorDiv: operator.floordiv,
            ast.Mod: operator.mod,
        }
        fn = ops.get(type(node.op))
        return None if fn is None else fn(left, right)
    if isinstance(node, ast.Compare):
        left = _to_z3(node.left, env)
        if left is None:
            return None
        comparisons: list[Any] = []
        for op, comparator in zip(node.ops, node.comparators, strict=True):
            right = _to_z3(comparator, env)
            if right is None:
                return None
            if isinstance(op, ast.Eq):
                comparisons.append(left == right)
            elif isinstance(op, ast.NotEq):
                comparisons.append(left != right)
            elif isinstance(op, ast.Lt):
                comparisons.append(left < right)
            elif isinstance(op, ast.LtE):
                comparisons.append(left <= right)
            elif isinstance(op, ast.Gt):
                comparisons.append(left > right)
            elif isinstance(op, ast.GtE):
                comparisons.append(left >= right)
            else:
                return None
            left = right
        return z3.And(*comparisons) if comparisons else z3.BoolVal(True)
    if isinstance(node, ast.IfExp):
        test = _to_z3(node.test, env)
        body = _to_z3(node.body, env)
        orelse = _to_z3(node.orelse, env)
        if test is None or body is None or orelse is None:
            return None
        return z3.If(test, body, orelse)
    return None


def _z3_value_to_python(value: Any) -> Any:
    if z3 is None:
        return value
    try:
        if z3.is_true(value):
            return True
        if z3.is_false(value):
            return False
        if z3.is_int_value(value):
            return value.as_long()
        if z3.is_rational_value(value):
            return float(value.as_fraction())
        if z3.is_string_value(value):
            return value.as_string()
    except (AttributeError, TypeError, ValueError, ZeroDivisionError):
        return str(value)
    return str(value)


def _z3_check(condition: str, params: Iterable[ParamSpec], timeout_ms: int) -> SolveResult | None:
    if z3 is None:
        return None
    try:
        tree = ast.parse(condition, mode="eval")
    except SyntaxError:
        return SolveResult("unknown", None)
    try:
        env = {param.name: _z3_var(param) for param in params}
        translated = _to_z3(tree, env)
        if translated is None or not z3.is_bool(translated):
            return None
        solver = z3.Solver()
        solver.set("timeout", timeout_ms)
        solver.add(translated)
        result = solver.check()
        if result == z3.unsat:
            return SolveResult("unsat", None)
        if result == z3.sat:
            z3_model = solver.model()
            model = {
                name: _z3_value_to_python(z3_model.eval(var, model_completion=True))
                for name, var in env.items()
            }
            return SolveResult("sat", model)
    except Exception:  # Z3 raises several sort/arithmetic exception types.
        return None
    return SolveResult("unknown", None)


def check_condition(
    condition: str,
    params: Iterable[ParamSpec],
    timeout_ms: int = 1000,
) -> SolveResult:
    """Check satisfiability using Z3 first and a bounded fallback when unavailable."""

    param_list = list(params)
    z3_result = _z3_check(condition, param_list, timeout_ms)
    if z3_result is not None and z3_result.status in {"sat", "unsat"}:
        return z3_result
    return _fallback_check(condition, param_list)


def is_tautology(condition: str, params: Iterable[ParamSpec]) -> bool:
    """Return whether the negation of a condition is unsatisfiable."""

    return check_condition(f"not ({condition})", params).status == "unsat"


def is_contradiction(condition: str, params: Iterable[ParamSpec]) -> bool:
    """Return whether a condition is unsatisfiable."""

    return check_condition(condition, params).status == "unsat"
