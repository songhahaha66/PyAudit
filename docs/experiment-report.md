# PyAudit 实验报告

## 1. 实验设计

这组实验想搞清楚三件事：

1. 五条静态规则（R001–R005）在仓库自带的 35 个合成样例上能不能稳定检出且不乱报。
2. 放到真实开源 Python 代码库上跑时，扫描速度、告警量和误报成因具体是什么情况。
3. 把 Z3 解出来的边界种子塞进模糊测试后，换多组随机种子，在同样用例预算下，崩溃数和 `coverage.py` 分支覆盖率到底比纯随机高多少。

下面所有数字都直接来自 `experiments/results/` 里的脚本实测输出。

## 2. 环境与复现

- 系统与 Python：macOS，Python `3.12.16`
- 关键依赖：`z3-solver 5.5.0`、`pydantic 2.14.4`、`GitPython 3.2.1`、`matplotlib 3.11.2`、`coverage 7.18.0`
- 真实仓库 Z3 超时：`500 ms`
- 消融参数：5 组种子 `7, 13, 29, 42, 99`，6 个函数，每函数每种子 `64` 例（每种子 `384` 例）

复现命令：

```bash
python experiments/run_benchmarks.py
python experiments/run_ablation.py --n-cases 64 --seeds 7,13,29,42,99
python experiments/run_real_benchmarks.py \
  --repo click=/path/to/click:src/click \
  --repo requests=/path/to/requests:src/requests \
  --repo itsdangerous=/path/to/itsdangerous:src/itsdangerous
```

结果文件统一输出到 `experiments/results/`：

- 合成基准：`benchmarks.json`、`benchmarks.md`
- 开源仓库基准：`real_benchmarks.json`、`real_benchmarks.md`、`real_benchmarks.svg`
- 消融对比：`ablation.json`、`ablation.md`、`ablation.svg`

## 3. 合成静态基准

数据集在 `tests/fixtures/` 下，共 35 个文件：24 个漏洞样例（覆盖 R001–R005）和 11 个干净样例。

- 检出率 = 命中预期规则的漏洞文件数 / 漏洞文件总数
- 误报 = 干净文件上的任意告警 + 漏洞文件上除预期规则之外的额外告警

| 指标 | 实测值 |
| --- | ---: |
| 样例总数 | 35（24 漏洞 + 11 干净） |
| 检出漏洞数 | 24 / 24（100.0%） |
| 误报数 | 0（0.00%） |

分规则召回：R001（5/5）、R002（5/5）、R003（5/5）、R004（5/5）、R005（4/4），逐文件结果见 [`experiments/results/benchmarks.md`](../experiments/results/benchmarks.md)。这套样例和规则一起开发，主要用来做回归校验，不能直接外推成真实代码库上的准确率。

## 4. 开源仓库静态扫描

选了三个常见纯 Python 开源库，浅克隆到临时目录后直接运行静态扫描：

| 仓库 | 提交 SHA | 扫描路径 | Python 文件 | 函数数 |
| --- | --- | --- | ---: | ---: |
| `pallets/click` | `433aba86a6` | `src/click` | 17 | 516 |
| `psf/requests` | `76dfda3dbb` | `src/requests` | 19 | 257 |
| `pallets/itsdangerous` | `672971d66a` | `src/itsdangerous` | 8 | 61 |
| 合计 | — | — | 44 | 834 |

### 4.1 试跑中发现并修掉的两个问题

第一次直接拿真实代码跑时，碰到了合成样例里完全没露头的两个坑：

1. `click` 里有带 15+ 参数的构造器，旧版回退求解器把所有参数拿去做笛卡尔积，直接卡死；同时 `ast.BoolOp` 用列表推导一次性求值，没有短路，遇到 `s and s[0] == ...` 在空串上抛了 `IndexError`。改成只枚举条件里实际出现的参数、加上 `MAX_FALLBACK_COMBINATIONS = 4096` 上限、换成生成器短路并捕获 `LookupError` 后，三个库总耗时落到了 0.600 s。
2. 很多参数允许传 `None`，但有限域里原先没有 `None`，导致 `x is None` 全被误判成 `R002` 永假，顺带拉出一串 `R001`（首轮扫出 125 条告警、90 个种子）。补上可空参数 `None` 域建模，并豁免 `while True:` 之后，原始告警从 125 条降到 14 条（减少 88.8%），边界种子从 90 个涨到 175 个（增加 94.4%）。

### 4.2 最终扫描结果

| 仓库 | 文件数 | 函数数 | 原始告警 | R001 | R002 | R003 | R004 | R005 | 边界种子 | 耗时（秒） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `click` | 17 | 516 | 11 | 4 | 1 | 0 | 0 | 6 | 139 | 0.435 |
| `requests` | 19 | 257 | 3 | 0 | 3 | 0 | 0 | 0 | 23 | 0.138 |
| `itsdangerous` | 8 | 61 | 0 | 0 | 0 | 0 | 0 | 0 | 13 | 0.027 |
| 合计 | 44 | 834 | 14 | 4 | 4 | 0 | 0 | 6 | 175 | 0.600 |

![开源仓库静态扫描结果](../experiments/results/real_benchmarks.svg)

### 4.3 全部 14 条告警的人工核对

逐条打开源码核对后，这 14 条全部属于函数级分析局限导致的误报（函数级告警率 14 / 834 = 1.68%），具体分成四类：

| 误报原因 | 条数 | 出现位置 | 说明 |
| --- | ---: | --- | --- |
| 循环内容器 `.append()` | 6 | `click/_textwrap.py:70-71`、`click/core.py:2265, 2314, 3884`、`click/formatting.py:90` | 先初始化空列表 `[]`，循环里追加元素后再在 `if buf:` 下标访问；`R005` 只认初始长度 0 |
| 联合类型或类型别名退化 | 5 | `click/core.py:3585, 4321, 4325`、`requests/models.py:656, 678` | `bool \| str`、`cabc.Sequence[str]`、`_t.BodyType` 等未完整展开，导致参数域过窄 |
| 字符串回退域缺字面量 | 2 | `click/testing.py:397`、`requests/utils.py:483` | `'sys'`、`'fd'` 和引号 `'"'` 不在默认 `STR_DOMAIN` 里 |
| 局部变量重赋值 | 1 | `click/_termui_impl.py:94` | `if length is None:` 里给 `length` 重新赋值，路径条件没做 SSA 消去 |

逐条记录见 [`experiments/results/real_benchmarks.md`](../experiments/results/real_benchmarks.md) 和 [`real_benchmarks.json`](../experiments/results/real_benchmarks.json)。

## 5. 多种子 `coverage.py` 消融实验

### 5.1 测试目标

目标是 `tests/fixtures/sample_project/` 里的 6 个函数：

- `mathops.py`：`divide`（无零值保护）、`guarded_ratio`（有零值保护）、`fail_on_negative`（负数抛 `ValueError`）
- `pricing.py`：`tier_discount`（含 `amount >= 500 and coupon == 42`、`amount >= 200`、`amount < 0`、`amount == 0` 等阈值分支）、`validate_quota`（含 `used == limit`、`used > limit` 等关系分支）
- `textops.py`：`normalize_name`（空串分支）

每个函数在 5 组种子（`7, 13, 29, 42, 99`）上各跑 64 个用例（每种子共 384 例）。子进程里用 `coverage.Coverage(branch=True, config_file=False)` 落盘覆盖数据，父进程调用官方 `coverage.Coverage.combine()` 算出目标目录的精确行覆盖率和分支覆盖率。

### 5.2 汇总对比（Mean ± Std）

| 策略 | 用例/种子 | 崩溃数 | 命中异常函数 | 行覆盖率（%） | 分支覆盖率（%） | 耗时（秒） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Random | 384 | 16.20 ± 0.45 | 2.20 ± 0.45 | 85.63 ± 1.71 | 77.00 ± 2.74 | 2.76 ± 0.07 |
| Z3-guided | 384 | 23.00 ± 0.00 | 3.00 ± 0.00 | 96.88 ± 0.00 | 95.00 ± 0.00 | 2.80 ± 0.26 |

![消融对比图](../experiments/results/ablation.svg)

### 5.3 逐种子与逐函数数据

| Seed | Random 崩溃 | Guided 崩溃 | Random 分支覆盖 | Guided 分支覆盖 | Random 行覆盖 | Guided 行覆盖 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 7 | 16 | 23 | 75.00% | 95.00% | 84.38% | 96.88% |
| 13 | 16 | 23 | 80.00% | 95.00% | 87.50% | 96.88% |
| 29 | 17 | 23 | 80.00% | 95.00% | 87.50% | 96.88% |
| 42 | 16 | 23 | 75.00% | 95.00% | 84.38% | 96.88% |
| 99 | 16 | 23 | 75.00% | 95.00% | 84.38% | 96.88% |

| 函数 | Random 均值崩溃（命中种子） | Guided 均值崩溃（命中种子） | Guided 异常 |
| --- | ---: | ---: | --- |
| `divide` | 0.20 (1/5) | 7.00 (5/5) | `ZeroDivisionError` |
| `guarded_ratio` | 0.00 (0/5) | 0.00 (0/5) | — |
| `fail_on_negative` | 8.00 (5/5) | 8.00 (5/5) | `ValueError` |
| `tier_discount` | 8.00 (5/5) | 8.00 (5/5) | `ValueError` |
| `validate_quota` | 0.00 (0/5) | 0.00 (0/5) | — |
| `normalize_name` | 0.00 (0/5) | 0.00 (0/5) | — |

### 5.4 现象说明

纯随机策略在 `[-100, 100]` 采样时，5 组种子里只有 1 组碰到了 `divide` 的 `count == 0`，而且根本打不到 `amount >= 500 and coupon == 42` 这类超范围复合分支，命中 `used == limit` 的概率也很低。注入 Z3 边界种子后，5 组种子都稳定拿到 23 次崩溃、96.88% 行覆盖和 95.00% 分支覆盖（比纯随机平均多 6.80 次崩溃，分支覆盖高出 18.00 个百分点）。

`Z3-guided` 的分支覆盖没有到 100%，是因为 `tier_discount` 触达单函数 8 次崩溃上限后会提前结束批次，加上异常分支退出弧在 `coverage.py` 里按部分分支计。两边平均耗时接近（2.76 s vs 2.80 s），时间主要花在起子进程和写覆盖率数据。

## 6. 实验局限

- 35 个合成样例和规则出自同一套工程，只能测回归稳定性，不能代表真实代码召回率。
- 三个真实开源库都是成熟项目，本身几乎没有显式低级漏洞，这次主要测出了扫描速度和误报模式，还没测出真实缺陷上的漏报率。
- 消融实验用的 6 个函数都是无外部 IO 的纯函数，带复杂对象状态或网络依赖的函数还需要另建测试集。
