# PyAudit 架构设计

## 1. 设计思路

PyAudit 的目标是把静态分析、Z3 求解、模糊测试、崩溃轨迹、Git 演化统计和报告生成整合到一个本地 CLI 里。整个工程面向 Python 3.10+，按阶段拆分模块，模块之间只通过不可变的 Pydantic 模型和 SQLite 交换数据。

实现时主要守住几条底线：

- 随机用例和实验脚本都接受显式 `seed`，跑出来的结果可以复现。
- 模糊测试和轨迹重放全部丢进独立 Python 子进程并设硬超时，目标代码死循环或崩溃不会拖垮主进程。
- 每次 CLI 运行都建一个 SQLite 会话，告警、种子、崩溃、轨迹和演化指标统一挂在会话下，方便事后重导报告。
- 各业务目录互不直接耦合内部实现，测试覆盖单测和端到端 CLI 流程，CI 跑 `ruff`、`mypy --strict` 和覆盖率检查。

## 2. 技术边界

`v1.0.0` 只处理单模块、函数级的 Python 代码，下面这些不在当前支持范围内：

- 跨文件全程序指针分析、SSA 变量重赋值追踪、动态元类追踪和复杂第三方依赖建模。
- C/C++/Rust 扩展模块的二进制级模糊测试。
- 独立 Web 服务或远程数据库，报告只落本地 Markdown、自包含 HTML 和 SVG。

## 3. 数据流

```mermaid
flowchart TD
    Input["文件 / 目录 / Git 仓库"] --> CLI["CLI Composition Root"]
    CLI --> Analyzer["analyzer.parser"]
    CLI --> Evolution["evolution.metrics"]
    Analyzer -->|"list[FunctionSpec]"| Solver["solver.rules"]
    Solver -->|"list[StaticFinding]"| Storage[("storage.Storage / SQLite")]
    Solver -->|"list[BoundarySeed]"| Fuzzer["fuzzer.runner"]
    Analyzer -->|"list[FunctionSpec]"| Fuzzer
    Fuzzer -->|"list[FuzzCrash]"| Storage
    Fuzzer -->|"FuzzCrash"| Tracer["tracer.recorder"]
    Tracer -->|"CrashTrace"| Storage
    Evolution -->|"list[RepoEvolutionMetric]"| Storage
    Storage --> Report["report.generator"]
    Report --> Outputs["report.md / report.html / 4 SVG"]
```

`cli.py` 充当组合根，按子命令串起需要运行的阶段并把结果写入 SQLite。业务模块只消费和返回 `pyaudit.models` 里的数据对象。

## 4. 数据契约

跨模块模型全部继承 `FrozenModel`（`frozen=True`、`extra="forbid"`），防止下游误改输入或塞进未定义字段。

| 模型 | 关键字段 | 生产方 | 消费方 |
| --- | --- | --- | --- |
| `ParamSpec` | `name`、`annotation`、`default`、`kind` | Analyzer | Solver、Fuzzer |
| `BranchExpr` | `lineno`、`condition`、`kind`、`path_conditions` | Analyzer | Solver |
| `ExprInfo` | `lineno`、`expression`、`kind`、`path_conditions` | Analyzer | Solver |
| `FunctionSpec` | 文件、限定名、参数、返回类型、分支、表达式、源码 | Analyzer | Solver、Fuzzer |
| `StaticFinding` | `rule_id`、位置、严重度、消息、Z3 模型、修复 diff | Solver | Storage、Report |
| `BoundarySeed` | 函数限定名、具体参数、来源规则 | Solver | Fuzzer |
| `FuzzCrash` | 函数、参数、异常类型、堆栈、seed | Fuzzer | Storage、Tracer |
| `CrashTrace` | `crash_id`、轨迹日志、最小复现脚本 | Tracer | Storage |
| `RepoEvolutionMetric` | 提交 SHA、时间、作者、改动文件、复杂度、注解覆盖率 | Evolution | Storage、Report |
| `ScanSession` | 会话 ID、目标、时间、命令、状态、元数据 | Storage | CLI、Report |

## 5. 各模块实现

### 5.1 Analyzer

`analyzer/parser.py` 基于标准库 `ast`：

- 递归扫描顶层函数、类方法和异步函数，保留参数种类（`posonly`、`positional_or_keyword`、`kwonly`、`vararg`、`kwarg`）。
- 遍历控制流时累积 `path_conditions`；遇到提前 `return`、`raise` 或 `break` 的守卫分支，会把该条件的否定形式带到后续语句，避免把已保护的代码当成裸露路径。
- 提取 `if`、`elif`、`else`、`while`、`assert` 条件，以及除法、下标和比较表达式。
- 自动跳过 `.git`、`.venv`、`venv`、`__pycache__`、`build` 等目录，语法有错的文件直接忽略。

`analyzer/codemod.py` 专门给 `R004` 生成最小修复 diff：在目标行把除法/取模分母改写为 `(denom if denom != 0 else 1)`，用 `ast.parse` 校验改后源码没语法问题再产出 unified diff。CLI 默认只存 diff，不改动用户磁盘上的源文件（除非主动调 `apply_fix_to_file`）。

### 5.2 Solver

`solver/translator.py` 把受限 Python 条件转成 Z3 约束：

- 支持 `and`、`or`、`not`、四则/整除/取模运算、链式比较和三元表达式。
- 根据类型注解映射到 Z3 的 `Bool`、`Int`、`Real` 或 `String`。
- 每条查询设独立超时（默认 1000 ms）。
- 遇到 Z3 不可用、表达式超范围或超时时，回退到有限域枚举。为了避免真实仓库里的宽签名函数卡死，回退只展开条件里实际用到的参数，总组合数上限设为 `MAX_FALLBACK_COMBINATIONS = 4096`（超出直接返回 `unknown`）；布尔运算按 Python 语义短路求值并捕获 `LookupError`；对默认值为 `None`、无注解或标注了 `Optional`/`None` 的参数，在涉及 `None` 判断时把 `None` 放进枚举域。

`solver/rules.py` 实现五条函数级规则：

| 规则 | 判定方式 |
| --- | --- |
| `R001` | 合取 `path_conditions` 与当前分支条件，`unsat` 则报不可达 |
| `R002` | 无前置条件时分别查 `not(cond)` 与 `cond` 是否 `unsat`（豁免 `while True`） |
| `R003` | 合取路径条件与 `assert` 条件，`unsat` 则报前置条件冲突 |
| `R004` | 合取路径条件与 `denom == 0`，`sat` 则报除零风险并导出反例模型 |
| `R005` | 扫描函数内列表/元组字面量赋值，检查常量正负下标是否越界 |

可满足的分支解和除零反例经 `_as_seed` 过滤掉非函数参数的辅助符号，转成 `BoundarySeed`。

### 5.3 Fuzzer

`fuzzer/strategies.py` 组合三种输入来源：

1. Z3 导出的 `BoundarySeed` 优先排在最前面。
2. 按参数类型拼出边界值笛卡尔积（整数覆盖负数、0、1、较大值等）。
3. 用 `random.Random(seed)` 补足剩余预算。

模块里也留了 `hypothesis_strategy_for_param()` 适配器，但默认 CLI 走确定性内置生成器，不强依赖 Hypothesis 驱动。

`fuzzer/runner.py` 每次启动独立子进程运行 `python -m pyaudit.fuzzer.worker`，通过 stdin/stdout 传 JSON：

- 目标文件不存在直接返回空列表。
- 子进程超时转成 `TimeoutExpired`，worker 异常输出转成 `WorkerError`。
- 单函数最多收 8 个崩溃，防止异常风暴撑爆存储。
- 传入可选的 `coverage_file` 时，worker 用 `coverage.Coverage(branch=True, config_file=False)` 单独记录该目标文件的覆盖数据，最后由 `measure_coverage()` 调官方 `coverage.Coverage.combine()` 和 `json_report()` 合并出精确的行覆盖率与分支覆盖率。

### 5.4 Tracer

`tracer/repro.py` 为每条崩溃生成独立复现脚本，动态加载目标文件、按限定名拿到函数并传入失败参数；如果装了 `pysnooper`，就在 `pysnooper.snoop()` 里执行。`tracer/recorder.py` 把脚本落到临时目录，子进程重放并截获输出，组成 `CrashTrace` 写进数据库。

### 5.5 Evolution

`evolution/metrics.py` 用 GitPython 遍历 `HEAD` 最近 `limit` 个提交，对每次改动的 Python 文件计算圈复杂度近似值（统计分支、循环、三元式、异常处理和布尔运算节点）和参数/返回值类型注解覆盖率，再按提交信息关键词打 Bugfix 标记。

### 5.6 Storage 与 Report

`storage.Storage` 用标准库 `sqlite3` 维护六张表：`scan_sessions`、`findings`、`seeds`、`crashes`、`traces`、`metrics`，通过外键关联会话。

`report/generator.py` 读取指定会话后输出 `report.md`、内联样式与图表的 `report.html` 以及 4 张独立 SVG。动态内容都做了 HTML/XML 转义，报告渲染本身不依赖 Matplotlib（Matplotlib 只用在实验脚本画图）。

### 5.7 CLI

`cli.py` 用 Typer 暴露五个子命令：

| 命令 | 执行阶段 |
| --- | --- |
| `scan` | Analyzer → Solver → Storage |
| `fuzz` | 复用或重算种子 → Fuzzer → 可选 Tracer → Storage |
| `evolve` | Evolution → Storage |
| `report` | Storage → Report |
| `run` | 串行执行以上全部阶段 |

## 6. 隔离与安全提示

Z3 单查询超时、子进程硬超时、单函数 8 崩溃上限和 HTML/SVG 转义用来保证常规审计稳定执行，不修改用户源码。需要注意，Python 子进程隔离不是安全沙箱，扫描来源不明的代码时仍应放进容器或虚拟机。

## 7. 后续可扩展方向

现有数据模型不需要大动就能继续往里加几块能力：

1. 补上 SSA 局部变量重赋值消去、容器 `.append()` 长度流分析，以及联合类型和类型别名解析，直接压低真实项目的误报。
2. 接入 Hypothesis 的完整运行与用例缩减（shrinking），给出更短的崩溃输入。
3. 基于提交历史做缺陷热点统计与跨会话趋势对比。
4. 把 `R004` codemod 升级成多行 AST/CST 无损改写，处理跨行分母和复杂格式化。
