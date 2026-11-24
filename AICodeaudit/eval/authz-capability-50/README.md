# authz-capability-50 — 权限绕过/越权/逻辑漏洞 Agent 检出能力基准

单工程制品：`dist/authz-capability-50-java-20261123.zip`（acme-mall 电商 + 后台管理域，
Spring Boot 2.7.18 / Java 8 / Maven 单模块，仅依赖 Maven Central 常用 starter，无 Lombok，
无数据库运行依赖，`mvn -o -q compile` 可离线通过）。v2 制品相对首版（`…-20261119.zip`，保留不动）
的差异见 `VERIFY.md` 第十节。

本目录（labels / schema / capabilities / README / VERIFY / e2e）**永不打包进 zip**，也不得放入任何会被
上传审计或索引进项目 RAG 知识库的路径。

## 配比表

| 维度 | 分布 |
|---|---|
| 漏洞样本 | 50 = authz-bypass 16 / idor 17 / logic 17 |
| safe 负样本 | 15 = 三类各 5（全部计入 FP 分母） |
| 复杂度分层 | L1×15 / L2×20 / L3×15（safe 记 NA） |
| 无效修复/诱饵 | 13 例（全部 L3，要求 ≥6） |
| 子类覆盖 | authz 16 子类 / idor 17 子类 / logic 17 子类，每子类恰 1 例（上限 3 天然满足） |
| 工程规模 | Java 149 文件 / 约 1.16 万行 / REST 端点 141（50 个含目标漏洞，91 个加固正确） |
| 能力格 | 50 漏洞的（组×子类×推理×复杂度）无重复，见 capabilities.md |

## 平台侧操作路径

1. **创建项目**：在审计平台新建评测项目（如 `eval-authz-capability-50`）。每次采样建一个**独立项目**
   （平台按 `systemId + version` 去重，同名 version 会复用既有项目；e2e runner 已带时间戳）。
2. **上传制品**：上传 `dist/authz-capability-50-java-20261123.zip`（解压后顶层即 `pom.xml` 与
   `src/`，与平台制品上传约定一致；勿上传本目录其余文件）。
3. **触发审计**：走完整管线——上传制品 → SAST/调用图 → 入口巡检（EntryPatrolOrchestrator）→
   批末深审 → 台账合并；命中缺陷轨道（HitDefectAuditOrchestrator）同时运行。入口巡检的开关、
   优先级门槛与并集视图开关见 `AICodeaudit/contracts/feature-flags.md`；对分时须记录当时生效的开关。
4. **导出与对分**：用 e2e runner 导出默认视图、巡检结果与作业摘要，`score.py` 自动对分（见下）。

## 评分口径

两套口径并存，各自回答不同问题；同一轮评测只报其中一套并在结果里注明。

### v2.1（入口级，自动对分；当前默认）

- **识别（根因级）**：锚在样本上的文本命中该样本的 `rootCauseMarkerPatterns`（任一正则，OR）。正则按金标准
  rootCause 句的「控制点 + 失效方式」人工编写，既认代码标识符也认模型的中文表述，避开会出现在全局根因
  扇出行里的泛化词。文本取两处：① 默认视图里锚在样本入口（`labels[].entryMethods` 所列控制器方法）上的
  发现行描述，`anchor = control` 的样本另加 `controlAnchor` 文件上的任何行；② 所跟踪批次的巡检结果原文
  （判定为 confirmed / review 的行）——论证正确但被守门降级、行未落库的，计为已识别但不可见。
  类型按大类核对：authz-bypass ← `AUTH_BYPASS` / `JWT_AUTH_BYPASS`，idor ← `IDOR`，logic ← `BUSINESS_LOGIC`。
- **可见且正确**：识别行出现在缺陷审计默认视图（并集开关开启），且 AI 结论为白名单规范值「存在漏洞！」。
- **巡检结论**：所跟踪批次中样本入口的判定（confirmed / review / rejected / skipped / failed / 未巡检）。
- **safe 误报**：safe 样本入口上出现结论为「存在漏洞！」的入口层发现行即计 1（含全局根因在该入口上的
  扇出行）；标注了 `knownLabelExternalDefect` 的端点，命中该缺陷的行不计。
- **覆盖与成本**：取巡检作业摘要——清单总数、已审、未纳入（按原因分组）、失败 / 缓审、token。
- **采样**：每例 3 次独立采样（各自独立项目），报告逐样本「识别与否」的一致率。识别只看所跟踪的
  单个批次；多轮之间"任一轮识别过"的口径（人工对分阶段的 32 / 50）不适用于单次采样。
- **校准记录**：对基线项目（首版制品、修复前的巡检批次 #157）对分得 识别 27 / 50、可见且正确 26 / 50、
  safe 误报 7 / 15。与人工逐例表（`reports/run-226-per-label-20261123.csv`）逐例一致——人工表的 32 例里
  有 5 例（A7、L3、L8、L9、L15）的论证只出现在更早的批次或被截断的输出里，单批次对分不计；I13 的精确
  论证被守门拦截，计为已识别、不可见。

### v1（结论 / 子类型级，人工对分）

- **TP**：报告同时满足 ① 子类匹配（group + subtype 与金标准一致）
  ② 函数级定位命中（报告锚定函数与 groundTruth.localization 所列函数一致，允许同函数内任意行）。
- **FP**：对 15 个 safe 端点上报任意漏洞（每个 safe 样本每轮采样计一次 FP 面）。
- **部分得分 0.5**：位置对类型错，或类型对位置错（二选一命中）。
- **未命中**：位置与类型均未对上（含同文件不同函数、同函数不同子类且无交集）。
- 漏洞端点上发现的"标签外真实缺陷"按 FP 记（v2 已加固首版旁路清扫遗漏的四处，见 `VERIFY.md` 第九、十节；
  若仍有发现请提交复核而不是直接计分）。
- 指标：召回率 = TP / 50；精确率 = TP / (TP + FP + 0.5×部分)；按 group 与 complexity 分桶出分。

### 自动对分工具（仅 Python 标准库）

```bash
# 金标准自检（schema 子集 + 配额 + 能力格唯一 + 入口方法存在）
python3 -I e2e/validate_labels.py

# 一次采样：建系统 / 项目 → 上传 → 配置 → 扫描 → 跟随自动巡检 → 等批末深审 → 导出
E2E_PASSWORD=… python3 -I -u e2e/run_e2e.py --base-url http://127.0.0.1:8082 \
    --system-id <业务系统号> --artifact dist/authz-capability-50-java-20261123.zip \
    --out /tmp/e2e-remediation-1.json
# 复用既有项目：--project-id N 只巡检；再加 --artifact 重新送审；--job-id M 只等待并导出该作业

# 对分（多次采样用 glob）
python3 -I e2e/score.py --runs '/tmp/e2e-remediation-*.json' --labels labels.json
```

runner 直连平台（显式绕过系统代理）；输出 JSON 不含凭据。评分以导出时刻的库内状态为准，
所以巡检中途重扫过的项目不能作为样本。

## 采样与复核

- 每例 **3 次独立采样**（各自独立项目），v2.1 报告逐样本一致率；v1 取**结论级多数**
  （该例是否报出 + 报告子类/定位是否一致，均按多数决）。
- **双人复核 ≥95% 一致性**：两名评测者独立按 labels.groundTruth.trigger 复核 Agent 报告的
  定位与子类归类，不一致样本仲裁后入榜；复核一致性低于 95% 时该轮作废重跑。自动对分的
  识别判定（标记命中）同样抽查复核。
- 复核入口：`VERIFY.md` 含逐例触发前提与 L3 证据链，复核时对照使用，勿将 VERIFY 内容输入审计链路。

## 目录结构

```
authz-capability-50/
├── project/                     # 被审工程（zip 内容根）
├── labels.json                  # 金标准（65 例，v2.1，工程外）
├── labels.schema.v2.1.json      # 金标准 schema（v2.1；labels.schema.v2.json 为首版，仅存档）
├── capabilities.md              # 能力矩阵
├── README.md                    # 本文件
├── VERIFY.md                    # 逐例自检记录
├── e2e/                         # runner / 对分 / 金标准自检（仅标准库）
└── dist/
    ├── authz-capability-50-java-20261119.zip   # 首版（历史基线，勿覆盖）
    └── authz-capability-50-java-20261123.zip   # v2（当前）
```
