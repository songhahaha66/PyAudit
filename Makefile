PYTHON ?= python3

.PHONY: install format lint typecheck test check bench ablation clean

install:
	$(PYTHON) -m pip install -e ".[dev]"

format:
	$(PYTHON) -m ruff format src tests experiments

lint:
	$(PYTHON) -m ruff check src tests experiments

typecheck:
	$(PYTHON) -m mypy --strict src/pyaudit

test:
	$(PYTHON) -m pytest -q

check:
	$(PYTHON) -m ruff format --check src tests experiments
	$(PYTHON) -m ruff check src tests experiments
	$(PYTHON) -m mypy --strict src/pyaudit
	$(PYTHON) -m pytest -q

bench:
	$(PYTHON) experiments/run_benchmarks.py

ablation:
	$(PYTHON) experiments/run_ablation.py --n-cases 64 --seeds 7,13,29,42,99

clean:
	rm -rf .coverage .mypy_cache .pytest_cache .ruff_cache htmlcov build dist
