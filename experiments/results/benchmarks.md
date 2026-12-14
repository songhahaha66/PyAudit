# PyAudit Static Benchmark

- Generated: `2026-12-25T03:19:47.631603+00:00`
- Fixture root: `tests/fixtures`
- Total cases: **35** (24 vulnerable, 11 clean)
- Detection rate: **100.0%**
- False-positive rate: **0.00%** (0 findings)

## Recall by rule

| Rule | Detected | Total | Recall |
| --- | ---: | ---: | ---: |
| R001 | 5 | 5 | 100.0% |
| R002 | 5 | 5 | 100.0% |
| R003 | 5 | 5 | 100.0% |
| R004 | 5 | 5 | 100.0% |
| R005 | 4 | 4 | 100.0% |

## Per-case results

| File | Kind | Expected | Findings | FP | Seeds |
| --- | --- | --- | --- | ---: | ---: |
| r001_contradictory_elif.py | vulnerable | R001 | R001 | 0 | 1 |
| r001_impossible_range.py | vulnerable | R001 | R001 | 0 | 1 |
| r001_nested_contradiction.py | vulnerable | R001 | R001 | 0 | 1 |
| r001_unreachable_elif.py | vulnerable | R001 | R001 | 0 | 1 |
| r001_unreachable_while.py | vulnerable | R001 | R001 | 0 | 1 |
| r002_always_false.py | vulnerable | R002 | R002 | 0 | 0 |
| r002_always_true.py | vulnerable | R002 | R002 | 0 | 1 |
| r002_constant_equality.py | vulnerable | R002 | R002 | 0 | 1 |
| r002_contradiction_bounds.py | vulnerable | R002 | R002 | 0 | 0 |
| r002_tautology_bounds.py | vulnerable | R002 | R002 | 0 | 1 |
| r003_assert_after_guard.py | vulnerable | R003 | R003 | 0 | 1 |
| r003_assert_in_elif.py | vulnerable | R003 | R003 | 0 | 2 |
| r003_assert_in_else.py | vulnerable | R003 | R003 | 0 | 2 |
| r003_conflicting_asserts.py | vulnerable | R003 | R003 | 0 | 0 |
| r003_impossible_assert.py | vulnerable | R003 | R003 | 0 | 0 |
| r004_default_zero.py | vulnerable | R004 | R004 | 0 | 1 |
| r004_direct_divide.py | vulnerable | R004 | R004 | 0 | 1 |
| r004_expression_denominator.py | vulnerable | R004 | R004 | 0 | 1 |
| r004_floor_divide.py | vulnerable | R004 | R004 | 0 | 1 |
| r004_modulo.py | vulnerable | R004 | R004 | 0 | 1 |
| r005_list_index.py | vulnerable | R005 | R005 | 0 | 0 |
| r005_negative_index.py | vulnerable | R005 | R005 | 0 | 0 |
| r005_second_list.py | vulnerable | R005 | R005 | 0 | 0 |
| r005_tuple_index.py | vulnerable | R005 | R005 | 0 | 0 |
| clean_assert_guard.py | clean | — | — | 0 | 0 |
| clean_branching.py | clean | — | — | 0 | 2 |
| clean_clamp.py | clean | — | — | 0 | 2 |
| clean_float_branch.py | clean | — | — | 0 | 1 |
| clean_guarded_division.py | clean | — | — | 0 | 1 |
| clean_index.py | clean | — | — | 0 | 0 |
| clean_list_branch.py | clean | — | — | 0 | 1 |
| clean_loop.py | clean | — | — | 0 | 0 |
| clean_modulo_guard.py | clean | — | — | 0 | 0 |
| clean_no_branches.py | clean | — | — | 0 | 0 |
| clean_string_branch.py | clean | — | — | 0 | 1 |
