# PyAudit Fuzzing Ablation

- Generated: `2026-12-25T03:20:59.681624+00:00`
- Target: `tests/fixtures/sample_project`
- Functions: **6**
- Cases requested per function per seed: **64** (384 cases/seed)
- Seeds (5): `7, 13, 29, 42, 99`

## Summary (Mean ± Std across seeds)

| Variant | Cases/seed | Crashes | Crashing functions | Line cov (%) | Branch cov (%) | Time (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Random | 384 | 16.20 ± 0.45 | 2.20 ± 0.45 | 85.63 ± 1.71 | 77.00 ± 2.74 | 2.76 ± 0.07 |
| Z3-guided | 384 | 23.00 ± 0.00 | 3.00 ± 0.00 | 96.88 ± 0.00 | 95.00 ± 0.00 | 2.80 ± 0.26 |

## Per-seed results

| Seed | Random crashes | Guided crashes | Random branch cov (%) | Guided branch cov (%) | Random line cov (%) | Guided line cov (%) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 7 | 16 | 23 | 75.00% | 95.00% | 84.38% | 96.88% |
| 13 | 16 | 23 | 80.00% | 95.00% | 87.50% | 96.88% |
| 29 | 17 | 23 | 80.00% | 95.00% | 87.50% | 96.88% |
| 42 | 16 | 23 | 75.00% | 95.00% | 84.38% | 96.88% |
| 99 | 16 | 23 | 75.00% | 95.00% | 84.38% | 96.88% |

## Per-function crash summary

| Function | Random mean crashes (hit seeds) | Guided mean crashes (hit seeds) | Guided exceptions |
| --- | ---: | ---: | --- |
| divide | 0.20 (1/5) | 7.00 (5/5) | ZeroDivisionError |
| guarded_ratio | 0.00 (0/5) | 0.00 (0/5) | — |
| fail_on_negative | 8.00 (5/5) | 8.00 (5/5) | ValueError |
| tier_discount | 8.00 (5/5) | 8.00 (5/5) | ValueError |
| validate_quota | 0.00 (0/5) | 0.00 (0/5) | — |
| normalize_name | 0.00 (0/5) | 0.00 (0/5) | — |

## Observation

5 组种子上，Z3 引导策略相比纯随机策略平均多触发 6.80 次崩溃，分支覆盖率高出 18.00 个百分点。
