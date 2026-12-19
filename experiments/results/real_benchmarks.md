# PyAudit Real-World Open-Source Static Benchmark

- Generated: `2026-12-25T03:19:48.639900+00:00`
- Per-query Z3 timeout: `500 ms`
- Repositories evaluated: **3**
- Total Python files: **44**
- Total functions analyzed: **834**
- Total raw findings: **14**
- Total boundary seeds extracted: **175**

## Repository summary

| Repository | Commit | Scan path | Files | Functions | Findings | R001 | R002 | R003 | R004 | R005 | Seeds | Time (s) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `click` | `433aba86a6` | `src/click` | 17 | 516 | 11 | 4 | 1 | 0 | 0 | 6 | 139 | 0.435 |
| `requests` | `76dfda3dbb` | `src/requests` | 19 | 257 | 3 | 0 | 3 | 0 | 0 | 0 | 23 | 0.138 |
| `itsdangerous` | `672971d66a` | `src/itsdangerous` | 8 | 61 | 0 | 0 | 0 | 0 | 0 | 0 | 13 | 0.027 |

## Sample raw findings (repo-relative paths)

### click (`433aba86a6`)

| Rule | Location | Message |
| --- | --- | --- |
| `R001` | `src/click/_termui_impl.py:94` | Unreachable if branch under `length == -1` |
| `R005` | `src/click/_textwrap.py:71` | Constant index -1 is outside sequence `cur_line` length 0 |
| `R005` | `src/click/_textwrap.py:70` | Constant index -1 is outside sequence `cur_line` length 0 |
| `R005` | `src/click/core.py:2265` | Constant index 0 is outside sequence `args` length 0 |
| `R005` | `src/click/core.py:2314` | Constant index 0 is outside sequence `args` length 0 |
| `R001` | `src/click/core.py:3585` | Unreachable else branch under `not (prompt is False)` |
| `R005` | `src/click/core.py:3884` | Constant index 0 is outside sequence `possible_names` length 0 |
| `R001` | `src/click/core.py:4321` | Unreachable if branch under `len(decls) == 1` |
| `R001` | `src/click/core.py:4325` | Unreachable else branch under `not (len(decls) == 1)` |
| `R005` | `src/click/formatting.py:90` | Constant index 0 is outside sequence `buf` length 0 |
| `R002` | `src/click/testing.py:397` | Redundant condition is always true: `capture not in {'sys', 'fd'}` |

### requests (`76dfda3dbb`)

| Rule | Location | Message |
| --- | --- | --- |
| `R002` | `src/requests/models.py:656` | Redundant condition is always true: `body is not None` |
| `R002` | `src/requests/models.py:678` | Redundant condition is always false: `auth is None` |
| `R002` | `src/requests/utils.py:483` | Redundant condition is always false: `value and value[0] == value[-1] == '"'` |

### itsdangerous (`672971d66a`)

- No findings reported.
