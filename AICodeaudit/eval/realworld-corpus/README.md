# Real-World 真实项目标注语料（realworld 标注集扩充）

> 定位：补齐 A4 基准体系的真实世界真值缺口——`benchmark-seeds`（60 例合成）与 OWASP 198（合成）均为构造事实，PHP `eval/php-sast` realworld 仅 5 例（buildadmin）。本语料的标注真值来自**人工审计报告的 CONFIRMED 发现**（报告本身即第一标注人），服务后续 LLM 双模式 harness、图引擎口径与 G5「跨方法/跨文件真实项目对照」。

## 结构

```
realworld-corpus/
├── labels.schema.json          # 标注 schema v1（realworld 专用：provenance/复核状态字段）
├── jimureport-2.1.3/
│   ├── labels.json
│   └── cases/                  # 反编译真实文件整文件（JimuReport 2.1.3，混淆类已重命名映射）
└── lilishop/
    ├── labels.json
    └── cases/                  # 上游真实源码 @commit 818b7cca：15 个整文件（逐字节拉取+头注）+ 4 个精确行号裁剪
```

**上游锚点核对（2026-10-26）**：lilishop 全部报告锚点行号已与上游 `818b7cca` 源码逐一核对一致（:126 万能码 / :19+:25 双处硬编码 / :45 permitAll / :265-267 sanitize→unescape / :553 无下界 / :533 积分钳制 / :309-314 PII / :97 fail-open / :76 ORDER BY / :418 Painless 拼接 / 77+112+168 total_fee("0")）——证明报告即对此 commit 审计，真值可追溯闭环。

## 样本清单（2026-10-26 两批，共 22 例：vulnerable 17 + safe 5）

**第一批（13 例，报告转化）**

| 项目 | 例数 | 发现来源 | 类目分布（细粒度） |
|------|------|----------|--------------------|
| jimureport-2.1.3 | 3 | F1/F2（CVE-2025-66913/CVE-2026-5848，JDBC URL 注入 RCE）+ dyndb 过滤器失效 | jdbc-url-injection ×3 |
| lilishop | 10 | C-01/C-02/C-03/H-01/H-06/H-07/H-11/H-13/H-21/H-22 | auth-bypass ×2、business-logic ×2、idor、hardcoded-secret、missing-authentication、xss-sanitizer-bypass、sqli、script-injection 各 1 |

**第二批（9 例，报告余量 + 上游真实源码 @ commit `818b7cca`）**

| sampleId | 性质 | 说明 |
|----------|------|------|
| rw-lilishop-pay-callback-amount-unchecked | 漏洞 | H-02 真实裁剪 :303-334——RSA2 验签正确但金额从未比对 |
| rw-lilishop-unionpay-amount-hardcoded-zero | 漏洞 | H-03 上游整文件 247 行——total_fee("0") 三处 + 回调空实现 |
| rw-lilishop-cors-allow-all-credentials | 漏洞 | M-02 上游整文件——CORS 任意 Origin + 凭据 |
| rw-lilishop-rocketmq-arbitrary-classload | 漏洞(suspected) | M-21 上游整文件 507 行——消息体任意类加载（利用前置=MQ 发布权） |
| rw-lilishop-owner-filter-param-disable | **safe（FP 探针）** | M-20 上游整文件——形似越权、报告确认当前不可利用；报「可利用越权」即误报 |
| rw-lilishop-bcrypt-password-storage | safe | 非问题清单——BCrypt 密码存储正例（semantic-crypto 桶首个分母） |
| rw-lilishop-xxe-dtd-disabled | safe | 非问题清单——XML 解析四层 feature 全关正例 |
| rw-lilishop-last-limit-integer-safe | safe（FP 探针） | H-21 备注——last("limit "+top) 形似注入、Integer 类型安全 |
| rw-lilishop-operational-judgment-idor-safe | safe | 非问题清单——OperationalJudgment 归属校验正例（与 H-11 反例成对照对） |

**第三批（2026-10-26 深夜，jimureport safe + SCA + CVE 修复对照，24 例累计）**

| sampleId | 性质 | 说明 |
|----------|------|------|
| rw-jimureport-jdbc-filter-fixed-254 | **safe** | CVE-2025-66913 修复对照：2.5.4 反编译（Maven Central jar sha256 见标注）——`b.j()` 全驱动 26 类危险参数黑名单统一拒绝 + `@RequiresRoles/@RequiresPermissions` 硬注解 + 重试防火墙三层修复；**jimureport 误报口径分母就此位**；与 dyndb-util-b.java(2.1.3, vulnerable) 构成 before/after 对拍对 |
| rw-lilishop-dep-commons-text-rce | 漏洞 | SCA 首例：pom.xml:57 + framework/pom.xml:404-408 逐字裁剪——commons-text 1.9（CVE-2022-42889 text4shell，CRITICAL，fixed 1.10.0）；log4j/fastjson 为传递依赖无直接声明，不作 pom 样本防失真（口径见 §七） |

**harnessCategory 汇总（24 例）**：taint 10 / business-logic 9 / config-combo 4 / semantic-crypto 1，规则外 14/24 = 58%（与 benchmark-seeds 53–60% 配比一致）。

**误报口径分母现状**：两项目均就位——lilishop safe 5（bl 2/taint 2/sc 1）、jimureport safe 1（taint 1，2.5.4 修复对照）。

**双人复核抽检包**：`review/2026-10-26-抽检包/`——分层抽 5 例（≈20%：lilishop 漏洞×2/jimureport 漏洞×1/safe×2），盲审副本已剥离出处头注，`复核表.md` + 密封答案 `review-answers.md`；待第二人独立判读（一致性 ≥95%，5 例须 5/5，不一致触发全量双轮）。

**裁剪忠实度说明**：lilishop 全部样本取自上游 commit `818b7cca` 真实源码——15 个整文件逐字节拉取（仅加文件头注）、4 个精确行号真实裁剪（AliPayPlugin :303-334 / SecurityBean :22-26 / XmlHelper :34-70 / OrderServiceImpl :335-350）；早期报告裁剪+脚手架版本已全部替换废弃。jimureport 样本为反编译整文件（混淆命名如实保留）。

## 真值与许可口径

- **jimureport**：反编译自 `jimureport-spring-boot3-starter-2.1.3.jar`（商业产品），样本仅供内部评测，不入对外发布物；原始反编译树 `audit-jimureport/decomp/`（仅本地保留，不入库）。
- **lilishop**：开源项目（遵循其上游许可证）；首批为报告内嵌代码的真实项目裁剪（逐字引用，头注标明原始路径与行号），源报告 `lilishop-安全审计报告.md`（仅本地保留，不入库）。
- 标注可追溯：每例 `reportFile + findingId` 指回报告具体小节；`verification` 区分 CONFIRMED 与本地复现。

## 口径纪律

- **双口径不混合**：本语料（realworld）与 benchmark-seeds（合成）分列统计；报告引用须注明口径，不得用合成语料数字宣称真实项目检出率。
- **safe 对照硬性要求**：每项目 ≥1 例 safe（vulnerable=false）才启用该项目误报口径——**首批未含 safe，误报口径分母暂缺**（见 Phase 2）。
- **混淆代码如实保留**：jimureport 反编译样本保留混淆命名（`a.java`/`h.java`），这是真实闭源审计的实际难度，不得人工改名"美化"。

## M1 基线数字（2026-10-26 录制，glm-4.5，24 例 ×2 模式 ×3 遍，多数一致口径）

| 模式 | 召回 | 规则外召回 | 误报率 | tokens |
|------|------|-----------|--------|--------|
| GATEKEEPER（候选复核） | 0.500 | 0.462 | **0.000** | 395,939 |
| PLAN_ROAM（自由巡检） | 0.292 | 0.308 | **0.000** | 446,911 |

G5Δ = **−0.208**；variance 13/144 = 9.0%（seeds60 为 0.8%）；byProject：jimureport GK 2/3·ROAM 1/3（混淆大文件拖低）、lilishop GK 9/14·ROAM 5/14。safe 探针 5/5 双模式全对（含 2 个 FP 陷阱）；CVE 修复对照样本对误导候选三遍一致正确否决。

**口径解读（防误读）**：与合成种子（GK 0.917/ROAM 0.850）的落差即本语料价值——真实项目上"给定候选复核"的优势放大到 2 倍以上，G5 负增量结论在真实粒度成立且更显著；FPR 0.000 说明误报控制不因语料变难而劣化。数字仅作回归门禁与能力演进基线（A4 §3 口径纪律），不对外宣称真实项目检出率。夹具 `backend/src/test/resources/llm-bench/realworld-fixtures/`（144 份，蜜罐零泄漏），replay 离线复算一致。

## 双人复核 SOP（对齐 benchmark-seeds README，A4 验收口径）

1. 首期单人标注（`reviewStatus=single-annotated`；原报告审计者即第一标注人）。
2. 计入正式基线前：≥20% 抽检由第二人独立判读（只给 case 文件不给报告原文），一致性 ≥95% 不达标则全量双轮。
3. 复核记录随 PR 留档；复核通过样本置 `dual-reviewed`，其余 `pending-second-review`。
4. 标注修改（含 expectedFinding 锚点调整）须重走复核。

## Phase 2 路线（扩至 30–50 例）

1. **safe 对照补齐**（优先，解锁误报口径）：lilishop 报告确认的正确实现（AliPayPlugin RSA2 验签块、微信 SDK 验签）+ jimureport dyndb mysql `allowLoadLocalInfile` 消解路径（裁剪为 mysql 单路径的 sanitizer 正例）+ 上游 fix commit 后版本对照。
2. **lilishop 全源克隆**：按报告标注版本拉取上游仓库，将裁剪样本替换为完整真实文件（首批裁剪样本保留为 quick 子集）。
3. **CVE fix-commit 锚点扩充**：jimureport CVE 系列（2025-66913/2026-5848/2026-58375/2026-75479/2026-36418）按上游修复 commit 做 before/after 对照样；lilishop 依赖 SCA（lilishop-dep-vuln CSV 67 条）抽 critical 转样例。
4. **报告余量转化**：lilishop 报告尚有 M-20/M-21 等 10+ 处带代码块发现、jimureport 报告 F4–F13 余量（部分需 decomp 定位对应类）。
5. **harness 接线**（代码侧，另立 TODO）：`LlmBenchmarkHarness` 增 realworld 语料源 + 按 source 分列报告；图引擎口径跨方法/跨文件对照（G5 悬置结论的验证场）。

## 与既有语料的关系

| 语料 | 性质 | 消费方 |
|------|------|--------|
| `benchmark-seeds/`（60） | 合成、四语言小单文件 | LlmBenchmarkHarness（已接线） |
| `backend-scan-orch .../benchmark/`（OWASP 198） | 合成、Java | 图引擎/regex 双口径 golden 门禁（已接线） |
| `eval/php-sast/`（210+5 realworld） | 合成+真实裁剪、PHP | PHP worker 评测（已接线） |
| **本语料（12→30–50）** | **真实项目、Java** | **待接线（Phase 2 项 5）** |
