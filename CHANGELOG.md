# Changelog

本项目遵循语义化版本号。

## [1.0.0] - 2026-12-24

### Added

- 不可变 Pydantic 数据模型与 SQLite 会话存储，贯通分析、求解、模糊测试、轨迹、演化和报告六个阶段。
- AST 解析器，支持顶层函数、类方法、异步函数、各类参数形式、守卫路径条件和风险表达式提取。
- Z3 约束翻译与 R001–R005 规则：支持单查询超时、可空参数（`Optional`/`None`）域建模、宽签名回退裁剪、`while True` 豁免和具体反例导出。
- `R004` 除法保护 codemod，生成经 `ast.parse` 校验的统一 diff 建议。
- 类型边界生成、确定性随机策略、Z3 种子注入、隔离子进程 Fuzz Runner，以及基于 `coverage.py`（`branch=True`）的子进程行/分支覆盖率统计。
- 独立最小复现脚本生成与 `pysnooper` 变量轨迹录制。
- 基于 GitPython 的提交演化分析（圈复杂度近似值、类型注解覆盖率、Bugfix 标记）。
- Markdown、自包含 HTML 与 4 张 SVG 报告导出，配合 Typer CLI（`scan` / `fuzz` / `evolve` / `report` / `run`）。
- 94 个自动化测试（分支覆盖率 93.82%），以及合成基准、开源仓库扫描基准和 5 种子 `coverage.py` 消融脚本。
- GitHub Actions CI（Python 3.10 & 3.12）、Makefile 和配套技术文档。
