"""Generate typed boundary-aware cases and optional Hypothesis strategies."""

from __future__ import annotations

import itertools
import random
from typing import Any

from pyaudit.models import BoundarySeed, FunctionSpec, ParamSpec

try:  # pragma: no cover - optional dependency path
    from hypothesis import strategies as st
except ImportError:  # pragma: no cover
    st = None  # type: ignore[assignment]


def _kind(annotation: str | None) -> str:
    if not annotation:
        return "int"
    value = annotation.strip().strip("'\"").lower()
    if value.startswith("bool"):
        return "bool"
    if value.startswith(("float", "decimal")):
        return "float"
    if value.startswith("str"):
        return "str"
    if value.startswith(("list", "tuple", "set", "sequence")):
        return "list"
    return "int"


def _boundary_values(param: ParamSpec) -> tuple[Any, ...]:
    kind = _kind(param.annotation)
    if kind == "bool":
        return (False, True)
    if kind == "float":
        return (-10.0, -1.0, 0.0, 0.5, 1.0, 10.0)
    if kind == "str":
        return ("", "0", "a", "abc", "A" * 12)
    if kind == "list":
        return ([], [0], [1, 2, 3])
    return (-20, -5, -1, 0, 1, 2, 5, 20, 100)


def hypothesis_strategy_for_param(param: ParamSpec) -> Any | None:
    """Return a Hypothesis strategy when Hypothesis is installed."""

    if st is None:
        return None
    kind = _kind(param.annotation)
    if kind == "bool":
        return st.booleans()
    if kind == "float":
        return st.floats(allow_nan=False, allow_infinity=False)
    if kind == "str":
        return st.text(max_size=32)
    if kind == "list":
        return st.lists(st.integers(), max_size=16)
    return st.integers(-1000, 1000)


def _random_value(param: ParamSpec, rng: random.Random) -> Any:
    kind = _kind(param.annotation)
    if kind == "bool":
        return rng.choice((False, True))
    if kind == "float":
        return rng.choice((-100.0, -1.5, 0.0, 0.25, 1.0, 42.0))
    if kind == "str":
        alphabet = "abcXYZ019_-"
        return "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 10)))
    if kind == "list":
        return [rng.randint(-5, 20) for _ in range(rng.randint(0, 8))]
    return rng.randint(-100, 100)


def _concrete_params(func: FunctionSpec) -> list[ParamSpec]:
    return [
        param
        for param in func.params
        if param.kind in {"positional_or_keyword", "posonly", "kwonly"}
    ]


def generate_cases(
    func: FunctionSpec,
    seeds: list[BoundarySeed] | None = None,
    n_cases: int = 32,
    seed: int = 0,
) -> list[dict[str, Any]]:
    """Build deterministic boundary, seed-injected, and random cases."""

    params = _concrete_params(func)
    if not params:
        return [{}]
    cases: list[dict[str, Any]] = []
    seen: set[tuple[tuple[str, str], ...]] = set()

    def add_case(case: dict[str, Any]) -> None:
        filtered = {p.name: case[p.name] for p in params if p.name in case}
        if len(filtered) != len(params):
            return
        key = tuple((name, repr(value)) for name, value in sorted(filtered.items()))
        if key not in seen:
            seen.add(key)
            cases.append(filtered)

    for boundary_seed in seeds or []:
        if boundary_seed.func_qualname == func.qualname:
            add_case(boundary_seed.args)

    value_sets = [_boundary_values(param) for param in params]
    for combination in itertools.product(*value_sets):
        add_case({param.name: value for param, value in zip(params, combination, strict=True)})
        if len(cases) >= n_cases:
            break

    rng = random.Random(seed)
    attempts = 0
    while len(cases) < n_cases and attempts < n_cases * 20:
        attempts += 1
        add_case({param.name: _random_value(param, rng) for param in params})
    return cases[: max(1, n_cases)]


def generate_random_cases(
    func: FunctionSpec,
    n_cases: int = 32,
    seed: int = 0,
) -> list[dict[str, Any]]:
    """Generate purely random typed cases for ablation comparisons."""

    params = _concrete_params(func)
    if not params:
        return [{}]
    rng = random.Random(seed)
    cases: list[dict[str, Any]] = []
    seen: set[tuple[tuple[str, str], ...]] = set()
    target_count = max(1, n_cases)
    attempts = 0
    while len(cases) < target_count and attempts < target_count * 20:
        attempts += 1
        case = {param.name: _random_value(param, rng) for param in params}
        key = tuple((name, repr(value)) for name, value in sorted(case.items()))
        if key not in seen:
            seen.add(key)
            cases.append(case)
    return cases
