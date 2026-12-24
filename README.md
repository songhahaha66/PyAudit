# PyAudit

[![CI](https://github.com/songhahaha66/PyAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/songhahaha66/PyAudit/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

PyAudit 是一个面向 Python 3.10+ 的本地代码审计 CLI。它把 AST 静态检查、Z3 约束求解、子进程模糊测试、`pysnooper` 崩溃轨迹、Git 演化统计和报告导出串在同一条流水线里，结果统一落盘到 SQLite。

## 主要功能

- 解析函数签名、分支条件、循环、断言和算术表达式，交给 Z3 检查不可达分支、冗余条件、断言冲突、除零风险和字面量索引越界。
- 把 Z3 解出的可满足参数模型转成 `BoundarySeed`，直接喂给模糊测试，减少纯随机采样碰不到精确边界的问题。
- 每个目标函数在独立 Python 子进程里跑模糊用例，带硬超时和单函数崩溃上限，避免死循环或异常拖垮主进程。
- 为每个崩溃生成可单独运行的最小复现脚本，并用 `pysnooper` 录下变量变化轨迹。
- 用 GitPython 扫最近提交，统计改动 Python 文件的圈复杂度近似值、类型注解覆盖率和 Bugfix 标记。
- 从 SQLite 读取会话，一次导出 `report.md`、自包含 `report.html` 和 4 张 SVG 图表。

## 流水线结构

```mermaid
flowchart LR
    Repo["目标 Python 文件或目录"] --> Analyzer["Analyzer<br/>AST / 分支 / 表达式"]
    Repo --> Evolution["Evolution<br/>GitPython + AST"]
    Analyzer -->|"FunctionSpec"| Solver["Solver<br/>Z3 约束求解"]
    Solver -->|"StaticFinding / BoundarySeed"| Storage[("SQLite Storage")]
    Solver -->|"BoundarySeed"| Fuzzer["Fuzzer<br/>子进程隔离执行"]
    Analyzer -->|"FunctionSpec"| Fuzzer
    Fuzzer -->|"FuzzCrash"| Tracer["Tracer<br/>pysnooper + 最小复现"]
    Tracer -->|"CrashTrace"| Storage
    Evolution -->|"RepoEvolutionMetric"| Storage
    Storage --> Reporter["Reporter<br/>Markdown / HTML / SVG"]
```

## 静态检查规则

| 规则 | 检查内容 | 例子 |
| --- | --- | --- |
| `R001` | 已有路径条件与当前分支条件矛盾 | 前面已经过滤掉负值，后面 `elif` 又判断小于 0 |
| `R002` | 不带前置约束时条件永真或永假（豁免 `while True`） | `if x > 0 and x < 0`、`if x == x` |
| `R003` | `assert` 与前面的路径条件冲突 | 提前 `return` 之后的矛盾断言 |
| `R004` | `/`, `//`, `%` 的分母在当前路径下可以取到 0 | `return total / count` 且缺少零值保护 |
| `R005` | 函数内字面量列表/元组的常量下标越界 | 长度为 2 的列表直接访问 `[2]` |

## 快速开始

```bash
git clone https://github.com/songhahaha66/PyAudit.git
cd PyAudit

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"

pyaudit --help
pyaudit run tests/fixtures/sample_project --out pyaudit_out --n-cases 64 --seed 7
```

跑完后，`pyaudit_out/` 里会生成下面这些文件：

| 文件 | 说明 |
| --- | --- |
| `pyaudit.db` | 本次会话的 SQLite 数据库 |
| `report.md` | Markdown 审计报告 |
| `report.html` | 可直接双击打开的 HTML 报告（不依赖外部资源） |
| `findings_by_rule.svg` | 按规则汇总的静态告警图 |
| `crashes_by_type.svg` | 按异常类型汇总的崩溃图 |
| `evolution_complexity.svg` | 提交复杂度变化曲线 |
| `evolution_type_hints.svg` | 类型注解覆盖率变化曲线 |

## CLI 子命令

| 命令 | 用途 | 常用参数 |
| --- | --- | --- |
| `pyaudit scan PATH` | 只跑静态分析与 Z3 求解 | `--db`、`--timeout-ms`、`--session-id` |
| `pyaudit fuzz PATH` | 用已有或新解出的边界种子跑模糊测试 | `--n-cases`、`--seed`、`--timeout-s`、`--trace/--no-trace` |
| `pyaudit evolve REPO` | 统计 Git 历史演化指标 | `--limit`、`--db`、`--session-id` |
| `pyaudit report` | 从 SQLite 重新导出报告 | `--db`、`--session-id`、`--out` |
| `pyaudit run PATH` | 串联执行上述全部阶段 | `--out`、`--n-cases`、`--seed`、`--timeout-ms`、`--timeout-s`、`--limit` |

详细参数和常见问题看 [用户指南](docs/user-guide.md)。

## 实验与复现

仓库自带三套实验脚本，直接跑就行：

```bash
python experiments/run_benchmarks.py
python experiments/run_ablation.py --n-cases 64 --seeds 7,13,29,42,99
python experiments/run_real_benchmarks.py \
  --repo click=/path/to/click:src/click \
  --repo requests=/path/to/requests:src/requests \
  --repo itsdangerous=/path/to/itsdangerous:src/itsdangerous
```

`v1.0.0` 实测数据：

- 合成基准（35 个样例，24 漏洞 + 11 干净）：检出率 100.0%，误报 0 条。
- 开源仓库扫描（`pallets/click`、`psf/requests`、`pallets/itsdangerous`，共 44 个文件、834 个函数）：耗时 0.600 s，导出 175 个边界种子，原始告警 14 条（函数级告警率 1.68%）。逐条看源码后确认这 14 条都是函数级分析带来的误报，主要集中在循环 `.append()` 和类型别名解析。
- 消融对比（`sample_project` 6 个函数，每函数 64 例，5 组种子 `7, 13, 29, 42, 99`）：纯随机平均触发 16.20 ± 0.45 次崩溃，行覆盖 85.63% ± 1.71%，分支覆盖 77.00% ± 2.74%；加上 Z3 边界种子后，崩溃数升到 23.00 ± 0.00，行覆盖 96.88% ± 0.00%，分支覆盖 95.00% ± 0.00%，5 组种子每次都命中了 `divide` 的除零异常。

具体拆解和图表在 [实验报告](docs/experiment-report.md)，原始结果放在 [`experiments/results/`](experiments/results/)。

## 目录结构

```text
PyAudit/
├── .github/workflows/ci.yml
├── docs/
│   ├── architecture.md
│   ├── experiment-report.md
│   ├── final-report.md
│   └── user-guide.md
├── experiments/
│   ├── README.md
│   ├── results/
│   ├── run_ablation.py
│   ├── run_benchmarks.py
│   └── run_real_benchmarks.py
├── src/pyaudit/
│   ├── analyzer/
│   ├── evolution/
│   ├── fuzzer/
│   ├── report/
│   ├── solver/
│   ├── tracer/
│   ├── cli.py
│   ├── models.py
│   └── storage.py
├── tests/
│   ├── fixtures/
│   ├── integration/
│   └── unit/
├── CONTRIBUTING.md
├── CHANGELOG.md
├── LICENSE
├── Makefile
├── pyproject.toml
└── README.md
```

## 本地检查

```bash
make check
```

对应的检查命令：

```bash
ruff format --check src tests experiments
ruff check src tests experiments
mypy --strict src/pyaudit
pytest -q
```

目前测试套件共有 94 个用例，分支覆盖率 93.82%（CI 最低门槛 80%）。

## 模块分工

| 成员 | 负责模块 |
| --- | --- |
| `songhahaha66` | 数据模型、SQLite 存储、Git 演化分析、CLI 串联、CI 与发布 |
| `Suncloyum` | AST 解析、分支路径提取、`R004` 修复 diff、干净样例、架构与贡献文档 |
| `zhengX7` | Z3 翻译器、R001–R005 规则、可空域与回退裁剪、漏洞样例、静态基准脚本 |
| `zzy12345zzy` | 参数生成策略、隔离子进程 worker、Fuzz Runner、`coverage.py` 采集与消融脚本 |
| `Igana1` | 崩溃复现脚本、`pysnooper` 轨迹录制、报告渲染、用户指南与实验/总结文档 |

## 当前限制

PyAudit `v1.0.0` 只做函数级和单模块内的分析，下面几类场景暂未支持：

- 跨文件全程序指针分析、SSA 变量重赋值追踪和复杂三方依赖建模。
- C/C++/Rust 扩展模块的二进制级模糊测试。
- `R005` 仅看函数内直接赋值的列表或元组字面量，不追踪循环里 `.append()` 带来的动态长度变化。
- 自动修复建议只针对 `R004` 除法保护生成 diff，不直接改写用户源文件。

## 许可证

采用 [MIT License](LICENSE)。
