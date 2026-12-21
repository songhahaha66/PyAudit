# PyAudit

PyAudit 是一个面向 Python 3.10+ 的本地代码审计 CLI，整合 AST 静态检查、Z3 约束求解、子进程模糊测试、`pysnooper` 崩溃轨迹、Git 演化统计和 SQLite 报告导出。

## 快速开始

```bash
git clone https://github.com/songhahaha66/PyAudit.git
cd PyAudit
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
pyaudit run tests/fixtures/sample_project --out pyaudit_out
```

## 子命令

- `pyaudit scan PATH`：静态分析与 Z3 求解
- `pyaudit fuzz PATH`：边界引导模糊测试
- `pyaudit evolve REPO`：Git 历史演化指标
- `pyaudit report`：从 SQLite 导出 Markdown、HTML 和 SVG
- `pyaudit run PATH`：串行执行全部阶段

## 本地检查

```bash
make check
```

## 许可证

采用 [MIT License](LICENSE)。
