---
name: dependency-vuln-scan
description: 扫描项目依赖中的已知漏洞（SCA/软件成分分析），支持 npm/pnpm/yarn、PyPI(pip/Poetry)、Maven、Go modules、Cargo、RubyGems、NuGet、Composer 等多语言生态。当用户要求扫描/检查/分析依赖漏洞、第三方库安全漏洞、跑 npm audit/pip-audit/govulncheck、查依赖的 CVE/GHSA/OSV 编号、做依赖安全审计、评估依赖是否需要升级时使用——即使用户只说"依赖安全吗"也要触发。优先用本地原生审计工具（可覆盖传递依赖），缺失时回退内置 OSV.dev 批量查询脚本（纯标准库免安装），输出按严重度排序的结构化报告与修复版本建议。
---

# 依赖漏洞扫描（多语言 SCA）

对项目依赖做已知漏洞扫描。覆盖 npm/pnpm/yarn、PyPI（pip/Poetry）、Maven、Go modules、crates.io、RubyGems、NuGet、Packagist。

## 工作流程

### 第 1 步：识别扫描目标

在目标路径下递归查找依赖清单（自动跳过 node_modules/vendor/target/.git 等目录）：

| 清单文件 | 生态 | OSV ecosystem |
|---|---|---|
| package-lock.json / npm-shrinkwrap.json / yarn.lock | Node.js | npm |
| requirements*.txt / Pipfile.lock / pyproject.toml(Poetry) | Python | PyPI |
| pom.xml | Java | Maven |
| go.mod | Go | Go |
| Cargo.lock | Rust | crates.io |
| Gemfile.lock | Ruby | RubyGems |
| packages.lock.json / *.csproj | .NET | NuGet |
| composer.lock | PHP | Packagist |

pnpm-lock.yaml、build.gradle、go.sum 等格式脚本不解析（见第 3 步限制说明）。

只有 package.json / PEP 621 的 pyproject.toml 而没有锁文件时，锁定版本不可知——告诉用户无法精确匹配漏洞，建议先生成锁文件或改用本地工具。

### 第 2 步：优先用本地原生审计工具

本地工具能解析**完整传递依赖树**，覆盖比清单解析更全（pom.xml/go.mod 只钉住直接依赖）。先用 `command -v` 确认工具存在再运行；不存在就直接进第 3 步，**不要自动安装**，只在报告里注明"装了 X 工具可获得更全覆盖"：

| 生态 | 命令 |
|---|---|
| npm | `npm audit --json`（在 package-lock.json 所在目录；只看生产依赖加 `--omit=dev`） |
| pnpm | `pnpm audit --json` |
| yarn | `yarn npm audit --json` |
| pip | `pip-audit -f json`（或针对清单 `pip-audit -r requirements.txt -f json`） |
| go | `govulncheck -json ./...`（按源码实际调用判定可达性，准确度最高） |
| rust | `cargo audit --json` |
| .NET | `dotnet list package --vulnerable --format json`（需先 restore） |
| ruby | `bundle-audit check --format json` |
| maven | 一般不用 dependency-check-maven（首次要下载全量 NVD 库，非常慢），Java 项目直接走第 3 步 |

### 第 3 步：回退 OSV.dev 批量扫描

本地工具缺失时，运行本技能内置脚本（纯 Python 标准库、免安装，自动发现清单，支持第 1 步表格中全部生态）：

```bash
python3 scripts/osv_scan.py <目标路径>          # 输出 Markdown 报告
python3 scripts/osv_scan.py <目标路径> --json   # 输出 JSON（做二次处理时用）
```

（脚本路径相对本技能目录。）

脚本的能力边界，报告里要如实说明：

- 只查询清单中**钉死的版本**：lockfile / go.mod / Cargo.lock / composer.lock 精确；pom.xml 只有直接依赖，传递依赖不可见；PEP 621 的 pyproject.toml 依赖是版本范围，不支持。
- pnpm-lock.yaml、build.gradle/.kts、Gemfile（无 lock）、mix.lock、pubspec.lock、Package.resolved、Podfile.lock 不解析——这些项目引导用户走第 2 步本地工具。
- 需要联网访问 api.osv.dev；失败时脚本报错退出，此时提示用户检查网络或改用本地工具。

### 第 4 步：汇总输出报告

多清单/多来源结果合并，按 (生态, 包名, 版本) 去重，按严重度降序。**有用信息必须前置**：回复第一行就是带漏洞数与分布的标题，标题后紧跟「结论 + 最优先处理动作」，元信息压缩成行，明细表与完整处理顺序随后，回复以处理顺序收尾。

**明细表默认只展示最严重的前 10 条**（聊天里超长表格不可读），脚本会自动把全量明细导出为 CSV 文件（当前目录 `dep-vuln-report-时间戳.csv`，utf-8-sig 编码，Excel 直接打开不乱码），报告中的 CSV 路径**必须以 Markdown 文件链接形式呈现给用户**——这是"下载 CSV"按钮在聊天界面里的等价物：

```markdown
## 🔍 依赖漏洞扫描报告：54 个漏洞（🔴 严重 2 · 🟠 高危 24 · 🟡 中危 22 · 🔵 低危 6）

**结论**：共 **54** 个漏洞命中 **10** 个依赖，**10** 个有修复版本可直接升级。最优先——
1. **rack** (RubyGems) `2.0.1` → 升级至 `2.0.9.1`（🔴 **严重** (10.0)，共 36 个漏洞）
2. **commons-text** (Maven) `1.9` → 升级至 `1.10.0`（🔴 **严重** (9.8)，共 1 个漏洞）

**元信息**：范围 `/path/to/project` ｜ 数据源 OSV.dev ｜ 依赖 250（生产 220 / 开发 30）
**清单覆盖** `package-lock.json`（214 项）、`requirements.txt`（36 项）

### 漏洞明细

📥 **下载 CSV**（全部 54 条）：[dep-vuln-report-20261010-143025.csv](/abs/path/dep-vuln-report-20261010-143025.csv) —— 表格默认只展示最严重的前 10 条

| 严重度 | 依赖 | 当前版本 | 修复版本 | 漏洞编号 | 简介 |
|---|---|---|---|---|---|
| 🔴 **严重** (9.8) | **commons-text** (Maven) | 1.9 | 1.10.0 | [CVE-2022-42889](https://osv.dev/vulnerability/CVE-2022-42889) | 任意代码执行 |
| 🟠 **高危** (7.2) | **lodash** (npm) | 4.17.20 | 4.17.21 | [CVE-2021-23337](https://osv.dev/vulnerability/CVE-2021-23337) | 命令注入 |
| … | **其余 44 条漏洞已省略**（按严重度截断，完整列表见 CSV 导出） | | | | |

### 建议处理顺序

1. **rack** (RubyGems) `2.0.1` → 升级至 `2.0.9.1`（🔴 **严重** (10.0)，共 36 个漏洞）
2. **commons-text** (Maven) `1.9` → 升级至 `1.10.0`（🔴 **严重** (9.8)，共 1 个漏洞）
- 无修复版本：**foo** (PyPI) `1.2.3`（PYSEC-xxx）——上游暂未发布修复，需评估缓解措施或替代组件
```

## 报告要求（回复结构硬性约束）

- **零铺垫**：回复第一行就是报告标题（含漏洞总数与严重度分布），之前不允许出现"好的""我来帮您分析"等任何铺垫文字。
- **结论前置**：标题后立刻给「结论」段——命中数/依赖数/可升级数 + 最优先 1-2 条处理动作；用户不滚动屏幕就能看到最有用的信息。
- **元信息压缩**：扫描范围、数据源、清单覆盖压成报告开头的紧凑行，不展开成段落。
- **收尾克制**：回复以「建议处理顺序」列表收尾，其后最多 1-2 行补充（如未标注提醒），不要追加长篇总结、重复内容或客套话。
- 明细表只放前 10 条（最严重优先），省略行说明截断；**CSV 链接必须给出**，全量数据靠它。
- 每条漏洞包含：严重度徽章（emoji + 等级 + CVSS 分数，如 🔴 **严重** (9.8)）、包名@生态、当前版本、修复版本、CVE/GHSA 编号（链接到 osv.dev 详情页）、一句话简介。
- 徽章和强调**不依赖颜色**：结果常被贴进聊天界面（AI 审计工作台等）渲染，emoji + 加粗在纯 Markdown 渲染器里也能区分严重度。
- dev 依赖标注 `·dev`，默认包含，但处理顺序放后。
- **没有修复版本的漏洞必须单独说明**——无法通过升级解决，需评估缓解或替换。
- CVSS 缺失显示 ⚪ 未标注——PyPI 通告多无 CVSS，**不代表风险低**，要提醒。

## 边界与衔接

- 只扫描，不修改。用户决定升级时给出版本建议，并提示用 change-impact-analysis 评估升级影响面。
- 要查漏洞利用细节/中文分析文章时，衔接 cn-security-forum-search。
- 用户要求保存报告时，可将输出重定向到文件（如 `docs/dependency-vuln-report.md`），报告文件生成后以链接形式给出。
