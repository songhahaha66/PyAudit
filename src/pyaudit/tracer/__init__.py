"""Crash reproduction scripts and isolated dynamic trace capture."""

from pyaudit.tracer.recorder import record_crash, record_crashes
from pyaudit.tracer.repro import generate_repro_script

__all__ = ["generate_repro_script", "record_crash", "record_crashes"]
