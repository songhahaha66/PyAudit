# PyAudit 项目总结

## 概述

PyAudit 是一个面向 Python 3.10+ 的本地代码审计工具，把 AST 静态解析、Z3 约束求解、模糊测试、崩溃轨迹录制、Git 演化统计和报告导出整合在一个 Typer CLI 里。

## 1. 核心模块

- Analyzer：基于 `ast` 提取函数签名、分支条件、循环和风险表达式，提供 `R004` 修复建议 diff。
- Solver：将受限 Python 条件翻译到 Z3，检查 R001–R005 并导出 `BoundarySeed`。
- Fuzzer 与 Tracer：子进程隔离运行用例，为崩溃生成最小复现脚本并录制轨迹。
- Evolution 与 Report：通过 GitPython 统计演化指标，从 SQLite 导出 Markdown、HTML 和 SVG 报告。

## 2. 待补充项

- 补全真实开源仓库静态扫描与人工误报核对。
- 接入 `coverage.py` 分支覆盖率并跑多组随机种子消融实验。
