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

多清单/多来源结果合并，按 (生态, 包名, 版本) 去重，按严重度降序输出。报告格式：

```markdown
# 依赖漏洞扫描报告

- 扫描范围：/path/to/project
- 数据源：OSV.dev（本地无 pip-audit，走回退方案）
- 清单：package-lock.json（214 项）、requirements.txt（36 项）
- 依赖总数：250（生产 220 / 开发 30），命中漏洞 9 个，涉及 7 个依赖

## 漏洞明细

| 严重度 | 依赖 | 当前版本 | 修复版本 | 漏洞编号 | 简介 |
|---|---|---|---|---|---|
| 高危 (7.5) | lodash (npm) | 4.17.20 | 4.17.21 | [CVE-2021-23337](https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm) | 命令注入 |

## 建议处理顺序

1. lodash (npm) 4.17.20 → 升级至 4.17.21（高危，有修复版本）
2. foo (PyPI) 1.2.3 — 无修复版本：上游暂未发布修复，需评估缓解措施或替代组件
```

## 报告要求

- 每条漏洞包含：严重度（CVSS 分数或等级）、包名@生态、当前版本、修复版本、CVE/GHSA 编号（链接到 osv.dev 详情页）、一句话简介。
- dev 依赖标注 `(dev)`，默认包含，但处理顺序放后。
- **没有修复版本的漏洞必须单独说明**——无法通过升级解决，需评估缓解或替换。
- 报告开头交代扫描方式（用了哪些本地工具 or OSV 回退）、清单覆盖和依赖总数；这是用户判断结论可信度的依据。
- 结尾给"建议处理顺序"：有修复版本的高危直接依赖最优先。
- CVSS 缺失显示"未标注"——PyPI 通告多无 CVSS，**不代表风险低**，报告里要提醒这一点。

## 边界与衔接

- 只扫描，不修改。用户决定升级时给出版本建议，并提示用 change-impact-analysis 评估升级影响面。
- 要查漏洞利用细节/中文分析文章时，衔接 cn-security-forum-search。
- 用户要求保存报告时，可将输出重定向到文件（如 `docs/dependency-vuln-report.md`），报告文件生成后以链接形式给出。
