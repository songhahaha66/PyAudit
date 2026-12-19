"""Standalone subprocess worker that executes fuzz cases in isolation."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import traceback
from pathlib import Path
from typing import Any


def _load_function(file_path: str, qualname: str) -> Any:
    module_name = f"_pyaudit_target_{abs(hash(file_path))}"
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module from {file_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    target: Any = module
    for part in qualname.split("."):
        target = getattr(target, part)
    return target


def _start_coverage(coverage_file: str | None, file_path: str) -> Any | None:
    if not coverage_file:
        return None
    try:
        import coverage
    except ImportError:  # pragma: no cover - optional dev dependency
        return None
    cov = coverage.Coverage(
        branch=True,
        config_file=False,
        data_file=coverage_file,
        include=[file_path],
    )
    cov.start()
    return cov


def _stop_coverage(cov: Any | None) -> None:
    if cov is None:
        return
    cov.stop()
    cov.save()


def run_payload(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Execute one serialized fuzz batch and return crash records."""

    file_path = str(Path(payload["file_path"]).resolve())
    qualname = str(payload["func_qualname"])
    seed = payload.get("seed")
    positional_names = [str(name) for name in payload.get("positional", [])]
    coverage_file = payload.get("coverage_file")
    cov = _start_coverage(str(coverage_file) if coverage_file else None, file_path)
    try:
        try:
            target = _load_function(file_path, qualname)
        except BaseException:
            return [
                {
                    "failing_args": {},
                    "exception_type": "ImportError",
                    "traceback": traceback.format_exc(),
                }
            ]
        crashes: list[dict[str, Any]] = []
        for case in payload.get("cases", []):
            sink = io.StringIO()
            args = [case[name] for name in positional_names if name in case]
            kwargs = {key: value for key, value in case.items() if key not in positional_names}
            try:
                with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                    target(*args, **kwargs)
            except BaseException as exc:
                crashes.append(
                    {
                        "failing_args": case,
                        "exception_type": type(exc).__name__,
                        "traceback": traceback.format_exc(),
                        "seed": seed,
                    }
                )
                if len(crashes) >= 8:
                    break
        return crashes
    finally:
        _stop_coverage(cov)


def main() -> int:
    payload = json.loads(sys.stdin.read() or "{}")
    crashes = run_payload(payload)
    sys.stdout.write(json.dumps(crashes, ensure_ascii=False))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
