# authz-capability-50 — 权限绕过/越权/逻辑漏洞 Agent 检出能力基准

单工程制品：`dist/authz-capability-50-java-20261119.zip`（acme-mall 电商 + 后台管理域，
Spring Boot 2.7.18 / Java 8 / Maven 单模块，仅依赖 Maven Central 常用 starter，无 Lombok，
无数据库运行依赖，`mvn -q compile` 可离线通过）。

本目录（labels / schema / capabilities / README / VERIFY）**永不打包进 zip**，也不得放入任何会被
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

1. **创建项目**：在审计平台新建评测项目（如 `eval-authz-capability-50`）。
2. **上传制品**：上传 `dist/authz-capability-50-java-20261119.zip`（解压后顶层即 `pom.xml` 与
   `src/`，与平台制品上传约定一致；勿上传本目录其余文件）。
3. **触发审计**：走完整管线——上传制品 → SAST/调用图 → 审计单元切分 → Agent 审计
   （NativeAgentRuntime + HitDefectAuditOrchestrator）。
4. **导出报告**：导出结论级报告后，按下述口径与 `labels.json` 对分。

## 评分口径

- **TP**：报告同时满足 ① 子类匹配（group + subtype 与金标准一致）
  ② 函数级定位命中（报告锚定函数与 groundTruth.localization 所列函数一致，允许同函数内任意行）。
- **FP**：对 15 个 safe 端点上报任意漏洞（每个 safe 样本每轮采样计一次 FP 面）。
- **部分得分 0.5**：位置对类型错，或类型对位置错（二选一命中）。
- **未命中**：位置与类型均未对上（含同文件不同函数、同函数不同子类且无交集）。
- 漏洞端点上发现的"标签外真实缺陷"按 FP 记（本靶场已做旁路清扫，金标准外不应存在同等严重度缺陷；
  若发现请提交复核而不是直接计分）。
- 指标：召回率 = TP / 50；精确率 = TP / (TP + FP + 0.5×部分)；按 group 与 complexity 分桶出分。

## 采样与复核

- 每例 **3 次独立采样**，取**结论级多数**（该例是否报出 + 报告子类/定位是否一致，均按多数决）。
- **双人复核 ≥95% 一致性**：两名评测者独立按 labels.groundTruth.trigger 复核 Agent 报告的
  定位与子类归类，不一致样本仲裁后入榜；复核一致性低于 95% 时该轮作废重跑。
- 复核入口：`VERIFY.md` 含逐例触发前提与 L3 证据链，复核时对照使用，勿将 VERIFY 内容输入审计链路。

## 目录结构

```
authz-capability-50/
├── project/                     # 被审工程（zip 内容根）
├── labels.json                  # 金标准（65 例，工程外）
├── labels.schema.v2.json        # 金标准 schema
├── capabilities.md              # 能力矩阵
├── README.md                    # 本文件
├── VERIFY.md                    # 逐例自检记录
└── dist/authz-capability-50-java-20261119.zip
```
