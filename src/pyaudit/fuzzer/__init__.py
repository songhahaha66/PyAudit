"""Typed input generation and isolated fuzzing."""

from pyaudit.fuzzer.runner import run_fuzz, run_fuzz_batch
from pyaudit.fuzzer.strategies import generate_cases, generate_random_cases

__all__ = ["generate_cases", "generate_random_cases", "run_fuzz", "run_fuzz_batch"]
