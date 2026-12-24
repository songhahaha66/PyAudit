# Reproducible Experiments

The scripts in this directory call the PyAudit APIs directly and write raw JSON,
Markdown summaries, and SVG charts under `experiments/results/`.

```bash
# 1. Static-rule benchmark on all 35 synthetic vulnerable and clean fixtures.
python experiments/run_benchmarks.py

# 2. Multi-seed Random vs Z3-boundary-guided fuzzing ablation with coverage.py branch coverage.
python experiments/run_ablation.py --n-cases 64 --seeds 7,13,29,42,99

# 3. Static-rule benchmark on real open-source Python repositories (local checkouts).
python experiments/run_real_benchmarks.py \
  --repo click=/path/to/click:src/click \
  --repo requests=/path/to/requests:src/requests \
  --repo itsdangerous=/path/to/itsdangerous:src/itsdangerous
```

- `run_benchmarks.py` normalizes every reported path relative to the repository root and supports repeated `--target PATH` flags.
- `run_ablation.py` supports `--target`, `--n-cases`, `--seeds` (or single `--seed`), and `--timeout-s`, measuring both crashes and isolated subprocess `coverage.py` line/branch coverage.
- `run_real_benchmarks.py` records each checkout's remote URL, pinned commit SHA, runtime, per-rule findings (with repo-relative paths), and extracted boundary seeds.
