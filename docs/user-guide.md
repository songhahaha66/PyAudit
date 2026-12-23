# PyAudit 用户指南

## 1. 环境要求

- Python 3.10 或更高版本
- Git
- 支持 SQLite 的标准 Python 构建

核心依赖包括 `pydantic`、`z3-solver`、`GitPython`、`typer`、`rich`、`hypothesis`、`pysnooper`、`matplotlib`。开发依赖包括 `coverage`、`pytest`、`pytest-cov`、`ruff` 和 `mypy`。

## 2. 安装

```bash
git clone https://github.com/songhahaha66/PyAudit.git
cd PyAudit
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

验证安装：

```bash
pyaudit --help
python -c "import pyaudit; print(pyaudit.__version__)"
```

也可以直接通过模块调用：

```bash
python -m pyaudit.cli --help
```

## 3. 快速体验

仓库附带一个演示项目：

```bash
pyaudit run tests/fixtures/sample_project --out pyaudit_out --n-cases 64 --seed 7
```

终端会输出会话 ID、函数数量、静态发现、崩溃数量、报告路径和图表路径。输出目录包含：

```text
pyaudit_out/
├── pyaudit.db
├── report.md
├── report.html
├── findings_by_rule.svg
├── crashes_by_type.svg
├── evolution_complexity.svg
└── evolution_type_hints.svg
```

直接用浏览器打开 `report.html` 即可查看报告，不需要启动本地服务器。

## 4. 命令说明

### 4.1 `pyaudit scan`

只执行 AST 解析、Z3 规则求解和 SQLite 持久化。

```bash
pyaudit scan PATH \
  --db pyaudit.db \
  --timeout-ms 1000 \
  --session-id my-scan
```

参数：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `PATH` | 必填 | 单个 Python 文件或目录 |
| `--db` | `pyaudit.db` | SQLite 数据库路径 |
| `--timeout-ms` | `1000` | 单条 Z3 约束的超时时间 |
| `--session-id` | 自动生成 | 复用已有会话或指定新会话 ID |

适合快速检查规则命中，不启动目标代码。

### 4.2 `pyaudit fuzz`

运行边界种子引导的隔离模糊测试。

```bash
pyaudit fuzz PATH \
  --db pyaudit.db \
  --session-id my-scan \
  --n-cases 64 \
  --seed 7 \
  --timeout-s 5 \
  --trace
```

参数：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `PATH` | 必填 | 目标文件或目录 |
| `--db` | `pyaudit.db` | SQLite 数据库路径 |
| `--session-id` | 自动生成 | 复用已有会话 |
| `--n-cases` | `32` | 每个函数最多生成的用例数 |
| `--seed` | `0` | 随机种子，用于复现相同参数序列 |
| `--timeout-s` | `5.0` | 每个函数子进程的硬超时 |
| `--trace/--no-trace` | `--trace` | 是否为每个崩溃生成轨迹与复现脚本 |

如果指定会话中已有边界种子，命令会直接复用。否则会先运行静态求解并写入种子。

### 4.3 `pyaudit evolve`

收集本地 Git 仓库的演化指标。

```bash
pyaudit evolve /path/to/repo \
  --db pyaudit.db \
  --session-id repo-history \
  --limit 50
```

参数：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `REPO` | 必填 | 本地 Git 仓库或仓库内路径 |
| `--db` | `pyaudit.db` | SQLite 数据库路径 |
| `--session-id` | 自动生成 | 会话 ID |
| `--limit` | `50` | 从 `HEAD` 向前检查的提交数量 |

输出包含提交 SHA、时间、作者、是否疑似 Bugfix、平均复杂度和类型注解覆盖率。

### 4.4 `pyaudit report`

从数据库重新渲染报告。

```bash
pyaudit report \
  --db pyaudit.db \
  --session-id my-scan \
  --out pyaudit_report
```

如果省略 `--session-id`，命令使用数据库中最新的会话。数据库不存在或指定会话不存在时返回非零退出码。

### 4.5 `pyaudit run`

一次执行完整流水线。

```bash
pyaudit run PATH \
  --out pyaudit_out \
  --n-cases 32 \
  --seed 0 \
  --timeout-ms 1000 \
  --timeout-s 5 \
  --limit 50 \
  --trace
```

该命令会在 `--out` 下创建 `pyaudit.db` 并生成 Markdown、HTML 和四张 SVG 图。对于非 Git 目录，演化阶段返回空列表，不影响其他阶段。

## 5. 输出与结果解释

### 5.1 静态发现

每条发现包含：

- `rule_id`：`R001` 到 `R005`。
- 文件路径和行号。
- 严重度，`high` 或 `medium`。
- 可读消息。
- 对 `R004`，附带 Z3 反例模型和可选的修复 diff。

### 5.2 边界种子

边界种子是从可满足分支或除零反例中导出的具体参数组合。它们不是漏洞报告本身，而是用于把符号求解结果反馈到动态执行阶段。

### 5.3 模糊崩溃

崩溃记录包含函数限定名、失败参数、异常类型、堆栈文本和 seed。若开启 `--trace`，数据库还会保存复现脚本和轨迹日志。

### 5.4 演化指标

复杂度是 AST 决策节点的近似计数，不是严格的 McCabe 工具实现。类型注解覆盖率统计所有函数参数和返回值中带注解的比例。Bugfix 标记基于提交信息关键词，可能存在误判。

## 6. Python API 示例

### 6.1 解析源码

```python
from pyaudit.analyzer.parser import analyze_source

source = """
def ratio(total: int, count: int) -> float:
    if count == 0:
        return 0.0
    return total / count
"""

specs = analyze_source(source, "ratio.py")
print(specs[0].qualname)
print(specs[0].params)
```

### 6.2 运行规则与种子导出

```python
from pyaudit.analyzer.parser import analyze_source
from pyaudit.solver.rules import solve_functions

source = "def divide(a: int, b: int) -> float:\n    return a / b\n"
functions = analyze_source(source, "demo.py")
findings, seeds = solve_functions(functions)

for finding in findings:
    print(finding.rule_id, finding.message)
for seed in seeds:
    print(seed.func_qualname, seed.args, seed.derived_from_rule)
```

### 6.3 运行模糊测试

```python
from pyaudit.analyzer.parser import analyze_source
from pyaudit.fuzzer.runner import run_fuzz

source = "def divide(a: int, b: int) -> float:\n    return a / b\n"
func = analyze_source(source, "demo.py")[0]
crashes = run_fuzz(func, n_cases=16, seed=7)
```

注意：`run_fuzz` 会从磁盘加载 `FunctionSpec.file_path` 指向的文件，因此示例中的 `demo.py` 需要实际存在。

## 7. 开发与验证

```bash
make format
make lint
make typecheck
make test
make check
```

也可以直接运行实验：

```bash
make bench
make ablation
```

## 8. 常见问题

### Z3 求解返回未知

当条件包含不支持的操作、类型不匹配或求解超时，系统会回退到有限域枚举。可以尝试提高 `--timeout-ms`，或者简化参数类型注解。

### 目标函数没有被解析

确认目标是可被当前 Python 解释器解析的 `.py` 文件。语法错误文件会被跳过。位于 `.git`、`.venv`、`venv`、`__pycache__`、`build` 目录下的文件不会被扫描。

### 模糊测试没有发现预期崩溃

检查参数注解是否为支持的基本类型。边界生成主要识别 `int`、`bool`、`float`、`str` 和常见列表、元组类型。增加 `--n-cases` 或更换 `--seed` 可能发现更多输入。

### 报告里没有演化数据

`evolve` 和 `run` 只对 Git 仓库返回提交指标。如果目标不是 Git 仓库或历史为空，演化表为空是预期行为。

### 子进程超时

目标函数可能存在死循环或耗时操作。先调低 `--n-cases`，再根据目标性能调整 `--timeout-s`。超时会被记录为 `TimeoutExpired`，不会终止主进程。

### 运行不受信任代码

子进程隔离用于避免常规异常和死循环拖垮主程序，不是安全沙箱。对不受信任代码请使用容器或虚拟机隔离。
