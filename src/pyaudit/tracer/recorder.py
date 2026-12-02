"""Replay crashes in isolated processes and capture compact trace logs."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

from pyaudit.models import CrashTrace, FuzzCrash
from pyaudit.tracer.repro import generate_repro_script


def record_crash(
    crash: FuzzCrash,
    crash_id: int = 0,
    timeout_s: float = 5.0,
) -> CrashTrace:
    """Replay one crash in a subprocess with optional pysnooper tracing."""

    script = generate_repro_script(crash.func_qualname, crash.file_path, crash.failing_args)
    with tempfile.TemporaryDirectory(prefix="pyaudit-trace-") as tmp:
        script_path = Path(tmp) / "repro.py"
        script_path.write_text(script, encoding="utf-8")
        try:
            completed = subprocess.run(
                [sys.executable, str(script_path)],
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
            output = "\n".join(part for part in (completed.stdout, completed.stderr) if part)
            if not output:
                output = f"process exited with code {completed.returncode}"
        except subprocess.TimeoutExpired as exc:
            partial = "\n".join(
                part.decode("utf-8", "replace") if isinstance(part, bytes) else part
                for part in (exc.stdout or "", exc.stderr or "")
                if part
            )
            output = f"Trace replay exceeded {timeout_s:.2f}s timeout\n{partial}".strip()
    return CrashTrace(crash_id=crash_id, snooper_log=output, minimal_repro_script=script)


def record_crashes(
    crashes: list[FuzzCrash],
    crash_ids: list[int] | None = None,
    timeout_s: float = 5.0,
) -> list[CrashTrace]:
    """Replay a batch of crashes in order."""

    ids = crash_ids or [0] * len(crashes)
    return [
        record_crash(crash, crash_id=crash_id, timeout_s=timeout_s)
        for crash, crash_id in zip(crashes, ids, strict=True)
    ]
