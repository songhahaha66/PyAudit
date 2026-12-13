# Contributing to PyAudit

感谢参与 PyAudit。项目使用函数级数据契约解耦分析、求解、模糊测试、轨迹、演化和报告模块。提交代码前请先确认变更位于正确的模块边界内。

## 本地开发流程

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
make check
```

## 分支与提交约定

- 每个功能从最新的 `main` 创建独立分支，例如 `feat/analyzer-branch-paths`。
- 提交信息采用 Conventional Commits 风格，例如 `feat(solver): add division-by-zero rule`、`test(fuzzer): cover deterministic random cases`、`docs: add experiment report`。
- 合并功能分支时使用 `git merge --no-ff <branch>`，保留可读的分支合并节点。
- 不要在提交中混入 `.venv/`、缓存目录、SQLite 数据库、覆盖率文件或构建产物。

## 模块边界

| 模块 | 责任 | 主要输出 |
| --- | --- | --- |
| `analyzer` | 解析函数、参数、分支路径与风险表达式，提供源码修复 | `FunctionSpec`、diff |
| `solver` | 把条件翻译为 Z3 约束，执行 R001–R005，导出反例 | `StaticFinding`、`BoundarySeed` |
| `fuzzer` | 生成确定性参数用例，在子进程中隔离运行 | `FuzzCrash` |
| `tracer` | 生成最小复现脚本，录制动态轨迹 | `CrashTrace` |
| `evolution` | 挖掘 Git 历史并计算代码指标 | `RepoEvolutionMetric` |
| `report` | 从 SQLite 汇总 Markdown、HTML、SVG | 报告文件 |
| `storage` | 统一持久化会话与结果 | SQLite 表 |
| `cli` | 组合模块并提供用户入口 | 终端输出与产物 |

跨模块传递数据时使用 `pyaudit.models` 中的不可变 Pydantic 模型，不要直接导入另一个业务模块的内部实现。

## 测试要求

- 新增规则或分支处理时，同时在 `tests/fixtures/` 增加可命名的合成样例。
- 单元测试放在 `tests/unit/`，端到端 CLI 测试放在 `tests/integration/`。
- 新逻辑需要覆盖正常路径、边界输入和异常路径。
- 提交前至少运行：

```bash
ruff format --check src tests experiments
ruff check src tests experiments
mypy --strict src/pyaudit
pytest -q
```

当前项目要求总覆盖率不低于 80%，并且不允许跳过质量门禁。

## 文档与实验

- 修改 CLI 参数时同步更新 `README.md` 和 `docs/user-guide.md`。
- 修改规则或模块接口时同步更新 `docs/architecture.md`。
- 修改实验脚本或随机种子时重新运行脚本，并提交 `experiments/results/` 下的实际输出。
- 实验结论必须来自脚本输出，不要手工编造数字。

## 报告问题

提交 Issue 时请附上最小复现脚本、输入参数、Python 版本、操作系统和完整错误输出。如果问题与 Z3 超时或子进程隔离有关，请同时说明 `--timeout-ms` 和 `--timeout-s` 的设置。
