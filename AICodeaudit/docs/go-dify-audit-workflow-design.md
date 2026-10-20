# Go 语言 Dify 审计流程对齐方案(设计文档)

> **历史说明（2026-10）**：Dify 已从运行时/安装/打包链拆除，本文档为当时设计留存，DIFY/DSL/Dataset/Console 相关内容不代表当前实现。

- 日期:2026-09-09
- 状态:待评审(v2)
- 修订记录:
  - v1(2026-09-09):初稿。语言规则与签名规范经 Java 侧拼入 sys.query(AuditPromptBuilder 注入)。
  - v2(2026-09-09):按评审意见,**语言维度注入改为 DSL 语言分支方案**——同一套 DSL 模板,start 增加 `language` 输入变量 + 字典选择节点按语言注入提示词;Java 拼 query 保留为请求级动态内容(漏洞类型技能、scriptHints)的辅助轨道;主模板同步中立化。选型对比见 §3.1。
  - v2.1(2026-09-09):①勘误 G3——`loadFullMethodBlock`(CallChainCodeExtractor 行 1037-1041)入口先经 `resolveMethodBlockForNode`(行 620 已有 `go:` 分流),补码全量取码对 `go:` 签名可用,原文"没有 go: 分流、返回 null"为事实错误;②路线让位:语言注入的终态选型以《multi-language-dify-audit-dsl-design.md》（该文档已随 Dify 拆除删除）的**输入槽位方案**(`language` + `language_spec` 两个 start 变量)为准,本文"轨道一 DSL 字典节点"仅作过程存档、不再实施;本文 G2 匹配矩阵、G5 lang-go-rules v2.0 全文草稿、G6 立项仍为有效附录,实施时直接取用。
- 关联文档:`docs/ai-audit-supplement-closed-loop-dev-plan.md`(补码闭环)、`docs/ai-audit-current-flow.md`(会话/scene)、`docs/audit-prompt-template.md`(提示词模板)、`docs/go-language-support-design.md`(Go 引擎能力)、根目录《Go代码审计污点分析与SAST缺陷清单.md》

---

## 0. 一句话结论

**Go 不需要新建 Dify 工作流,但 DSL 模板要做一次"语言分支化"改版。** 现有 supplement chatflow(17 节点、16 字段 JSON 协议、补码 HTTP 闭环)的协议与状态机是语言无关的;本方案在同一套 DSL 模板内增加语言选择机制(start `language` 变量 + 字典选择节点),使提示词按语言注入不同内容,同时补齐 Java 后端侧三个缺口:①补码点名匹配与归档回退不认识 Go 签名、②主提示词模板写死 JNI 话术、③技能规则内容尚未接线进入 prompt。Go 侧使 Go 漏洞的 AI 审计质量与 Java 对齐,Java 侧行为零回归。

---

## 1. 背景与目标

### 1.1 现状基线

Java 的 Dify 审计链路 = **语言无关的审计状态机** + **Java 专属三件套**:

| 层 | 组成 | 语言属性 |
|---|---|---|
| Dify 工作流 | supplement chatflow:RAG 分流、知识检索、审计 LLM、16 字段提取、严格 JSON 组装、终局收束、HTTP 补码再审 | 协议与约束**语言无关**;但主模板话术经 sys.query 进入,含 Java 特化内容 |
| 编排层 | `HitDefectAuditOrchestrator`(候选筛选→路径物化→并发→Dify 循环→落库)、`CallChainSendModeSelector`(FULL_ONCE/SEGMENTED)、会话/scene、限流退避、批量 job/SSE | **语言无关,Go 已复用** |
| 协议层 | `DifyStreamClient`、16 字段严格 JSON、`AiAuditAnswerParser` 解析/纠偏/三值白名单 | **语言无关,Go 已复用** |
| 三件套① 签名/归档层 | JNI 签名体系、`resolveMethodBlock`(JavaParser/反编译)、内部类 `$` 变体、类 FQN/XML 回退 | **Java 专属,Go 仅有 `resolveGoMethodBlock` 雏形** |
| 三件套② 值依赖切片 | `SinkArgumentRelatedMethodFinder`(JavaParser AST) | **Java 专属,Go 恒空** |
| 三件套③ 提示词/技能层 | `AuditPromptDefaults` 的 JNI 规范段、`lang-java-rules.yml` v1.1.0 | **Java 专属;技能内容未接线(见 G1)** |

Go 主干**已经走通**:GoDeep worker → `go-call-graph/v1` 证据 → `CallChainCodeExtractor` 帧解析(`go:` 前缀分流 `resolveGoMethodBlock`)→ `AuditPromptBuilder` → Dify → 16 字段解析 → 路径聚合 → 前端抽屉(GO-009 已修复路径级审计)。

### 1.2 目标

1. **同一套 DSL 模板**内实现按语言注入提示词(签名规范 + 语言专项规则),Go/Java/未知语言各取所需,混合语言仓库可用;
2. Go 漏洞触发 AI 审计时,补码闭环对 Go 签名**真正可用**(点名命中、归档回退、歧义拒猜);
3. 主提示词模板剥离语言特化话术,语言细节单一源于 `skills/lang-*-rules.yml`;
4. 不新建 Dify 应用、不改变 16 字段协议与终局收束逻辑,Java 现网行为零回归。

---

## 2. 缺口清单(现状证据)

### G1 技能规则内容未接线进入 Dify prompt(Java/Go 共同欠账,P0)

当前技能体系是"管理面建好、执行面断线":

- `HitDefectAuditOrchestrator.applySkillManifestInput`(行 2524-2532)仅把技能**清单**(id/name/tier/version/tools 的紧凑 JSON)放进 `inputs.skill_manifest`;
- 技能规则内容本体(`promptSection`,即 lang-java-rules / lang-go-rules 的全部价值所在)**不拼进 sys.query**(`AuditPromptBuilder` 中无任何 skill 拼接,`SkillPromptComposer.compose` 仅用于管理界面预览);
- supplement DSL 的 start 节点只声明 `Model_LEVEL/llm_model/audit_token` 三个变量,**不声明、不消费 `skill_manifest`**(grep 全 DSL 无 skill 字样)→ 该 input 发了也被 Dify 静默忽略;
- `pre_audit` 钩子脚本回填的 `scriptHints` 无消费点(`CallChainAuditContext`/`AuditPromptBuilder` 均未引用)。

**结论:lang-java-rules.yml 的八段裁决纪律当前对现网审计没有实际影响;lang-go-rules 同理。**

### G2 补码点名匹配不认识 Go 签名(P0)

`CallChainAuditContext.resolveFrameByMethodHint`(行 61-128)按 Java `类.方法`/JNI 假设拆分(`classNameFromMethodHint` 按 `.` 切,依赖 `classFqnFromSignature`);Go 帧 className 为 null,导致:

- 模型只有回填**完整 `go:pkg#Recv.M func(...)` 逻辑串**时 exact 匹配才命中;
- 模型按 Go 习惯写 `service.UserService.Query` / `UserService.Query` / `Query` 时,`类.方法` 与"仅方法名"兜底部分可用但极易错配或漏配。

### G3 补码归档回退链对 Go 断裂(P0)

- (v2.1 勘误)`loadFullMethodBlock`(Orchestrator 行 1121、`SupplementMethodService` 行 112 均调用)**实际已支持 `go:`**:其入口(CallChainCodeExtractor 行 1037-1041)先走 `resolveMethodBlockForNode`,后者行 620 已分流 `resolveGoMethodBlock`。原文"没有 `go:` 分流、返回 null"为事实错误,实施时勿再造此分流;真正缺口仅为 fallback 候选变体与缓存/消歧(以《multi-language-dify-audit-dsl-design.md》（该文档已随 Dify 拆除删除）G3 为准);
- `buildFallbackSignatureCandidates`(Orchestrator 行 1312-1394 / SupplementMethodService 行 400-474)全部是 Java `$内部类`/`Impl 实现类` 变体,对 `go:` hint 无效;`looksLikeClassFqnHint` 正则要求 `X.Y.Z` 无括号,`go:xxx#yyy` 含 `:` 不匹配 → Go 连"整类源码回退"都没有;
- `ProjectArchiveSession.resolveGoMethodBlock`(行 319-358)逐 ZIP 条目全文扫描、无方法级缓存(Java 有 ClassParseCache)、无参数签名消歧(同名方法靠行号,worker logicalId 明明带 `func(...)` 签名)。

### G4 主提示词模板写死 JNI 话术(P0)

`AuditPromptDefaults.java` 中至少 6 处 Java 特化:

| 行号 | 内容 |
|---|---|
| 177-180 | "优先调用栈「签名:」行的 JNI 全签名"、"MyBatis mapper XML 路径回传全文" |
| 187-190 | "签名格式:完整 JNI 形式,例如 org.example…"、"内部类用 `$` 分隔" |
| 279 / 333 | "requested_methods 填 JNI 签名"、"1–8 个完整 JNI 方法签名" |
| 368 | 再审指令"签名匹配失败,换更精确 JNI"(与 DSL 节点 11 镜像) |
| 378 | 缺口枚举"列出 1–8 个完整 JNI 方法签名" |

对 Go 漏洞,这些话术会**主动引导模型产出 Java 式签名**,进一步压低 G2 的命中率,形成恶性循环。

### G5 lang-go-rules 技能内容过薄(P1)

`lang-go-rules.yml` v1.0.0 仅 19 行 5 段(SQL/命令注入/模板注入/路径穿越/SSRF),对比 `lang-java-rules.yml` v1.1.0 八段结构,缺:路径/文件读写类型对齐双节结构、反序列化与表达式注入段、SSRF 与开放重定向分离纪律、过滤识别通则、类型错配禁令句、ORM 对位与 JWT/弱加密/TLS 裁决纪律(详见 §4.5)。

### G6 次级缺口(P2)

- `SinkArgumentRelatedMethodFinder`(JavaParser)解析 Go 方法体必失败 → `unresolvedRelatedMethods` 护栏对 Go 恒空;
- SKILL 引擎模式 `backend/src/main/resources/ai-audit-engine/language-profiles.md` 路由表只有 java/php/csharp,无 go profile(路径勘误:该文件在 classpath 资源目录,不在 docs/ 下);
- RAG 知识库生成链(`RagKnowledgeBaseService`)语言无关,但从未用 Go 项目验证(kb-23/24/25 均为 Java 项目)。

---

## 3. 总体架构判断

```
┌────────────────────────────────────────────────────────────────────┐
│         Dify chatflow(同一套 DSL 模板,零新建应用)                    │
│  start(Model_LEVEL / llm_model / audit_token / language★新增)       │
│    ├─ RAG 分支(知识检索→RAG LLM→answer)              ← 语言无关     │
│    └─ 审计分支:知识检索                                              │
│         → ★语言规范选择节点(字典:java/go/default,按 language 取段)   │
│         → 审计LLM(sys.query + 语言规范段 + 执行约束)                  │
│         → 16字段提取 → 严格JSON组装/终局收束                          │
│         → [need_more? → HTTP补码回调 → 拼装再审(引用语言规范段)        │
│              → 补码再审LLM → 再组装] → answer                        │
└────────────────────────────────────────────────────────────────────┘
        ▲ sys.query(证据与漏洞上下文 + 请求级技能段★)  ▼ 16字段JSON
┌────────────────────────────────────────────────────────────────────┐
│            Java 编排层(语言无关,Go 已复用,零改动)                     │
│  Orchestrator / SendModeSelector / DifyStreamClient /              │
│  AiAuditAnswerParser / AiChatSession / 路径聚合 / 前端              │
└────────────────────────────────────────────────────────────────────┘
        ▲                                              │
┌───────┴──────────────────────────────────────────────┴─────────────┐
│              本方案改造区                                             │
│  ① DSL 语言分支(start language 变量 + 字典节点 + yml 单一源渲染)G1/G4 │
│  ② 请求级技能拼装(漏洞类型技能、scriptHints 走 query,辅助轨道)G1     │
│  ③ Go 签名提示解析 + 归档回退(G2/G3)                                  │
│  ④ 主模板中立化(Audit_prompt 剥离 JNI 话术)G4                        │
│  ⑤ lang-go-rules v2.0(G5,渲染进 DSL 字典)                           │
└─────────────────────────────────────────────────────────────────────┘
```

设计原则:

- **P1 复用优先**:语言无关层(协议、状态机、补码配额/去重/HMAC token、落库聚合)零改动;
- **P2 同一模板**:语言差异靠"模板内字典选择"表达,不按语言复制节点/分支 LLM,防 DSL 膨胀;
- **P3 单一事实源**:语言提示词内容只维护在 `skills/lang-*-rules.yml`,DSL 由 `DifyWorkflowSyncService` 渲染注入,Dify 界面不可直改(会被重同步覆盖,写入运维说明);
- **P4 维度边界**:项目级静态内容(语言规范)→ DSL;请求级动态内容(漏洞类型技能、scriptHints)→ Java 侧拼 query;
- **P5 对 Java 零回归**:所有 DSL 改动向后兼容(未重同步的存量项目忽略新 input);灰度用项目白名单,对齐 `supplement-in-dify` 惯例;
- **P6 纪律不放宽**:语言段是"更准确识别 Sink 与过滤"的增强,不放宽污点三条件与终局收束。

### 3.1 语言注入路线选型(v2 评审结论)

| 维度 | 路线 A:Java 拼 query(v1 方案) | 路线 B:DSL 语言分支(v2 采用) |
|---|---|---|
| 改动位置 | `AuditPromptBuilder` 一处 | DSL 模板 + `DifyWorkflowSyncService` 渲染 + start 变量 |
| 生效方式 | 开关即时生效,无需动 Dify | 需逐项目重同步 DSL(白名单灰度) |
| 混合语言仓库 | 天然支持(逐漏洞拼) | 支持(语言是请求级变量,非渲染期固化) |
| 与项目演进方向 | 逻辑留在 Java 外循环 | 顺应"审计逻辑 Dify 化"(supplement-in-dify 同路线) |
| 语言规则运营 | 改代码/DB | 单一源仍为 yml;Dify 界面直改会被重同步覆盖 |
| 节点成本 | 零 | +1 个字典节点(default 与 supplement 两个 flavor 各加) |
| 风险 | query 膨胀 | 双源冲突(靠 P3 消除)、重同步灰度 |

**选型:路线 B 为主(语言维度),路线 A 缩小范围保留(请求级动态内容)。** 两者非互斥,按"维度边界"(P4)分工。

---

## 4. 详细设计

### 4.1 G1+G4:语言与技能注入双轨制(P0)

#### 4.1.1 轨道一:DSL 语言分支(语言维度,主路线)

**(1) start 节点新增 `language` 输入变量**(text,非必填)

- Java 侧每次 Dify 请求按漏洞语言填充(语言判定逻辑见 §4.4 第 1 条:`go:` 帧签名 > `go-call-graph/v1` schema > `project.language` 归一);
- 存量未重同步的项目不声明该变量,Dify 静默忽略 → 向后兼容,不报错、不改变行为(语言段不注入,等同现状);
- `user`/`conversation_id`/scene 管理不变,同一漏洞的多轮补码会话天然保持 language 一致(同一漏洞语言固定)。

**(2) 新增 1 个 code 节点「语言规范选择」**(Python3)

- 内置字典 `{"java": <Java 段>, "go": <Go 段>, "default": <通用段>}`,按 `language` 变量取段,输出 `language_spec`;
- 每个语言段 = **签名规范**(requested_methods 怎么写) + **语言专项审计规则**(lang-*-rules 的 promptSection 内容);
- 模板中字典各段为占位符:`__LANGUAGE_PROMPT_JAVA__` / `__LANGUAGE_PROMPT_GO__`(default 段为模板内固定文案,不占位),由 `DifyWorkflowSyncService.renderDslPlaceholders` 渲染注入——与模型名、回调 URL 同一机制;
- 渲染注入时对内容做 Python 字符串字面量转义(`\` 与 `"`),防 yml 内容破坏 code 节点源码;
- 未匹配语言 → default 段:语言中立的签名通则("从调用栈「签名:」行原样复制完整签名;可直接请求源码文件路径回传全文")。

**(3) prompt 引用改造**(两个 flavor 同步改)

- **supplement flavor**:主审 LLM(节点 5)system 改为 `{{#sys.query#}}` + `{{#语言规范选择.language_spec#}}` + 执行约束 5 条(顺序:证据内容 → 语言规则 → 协议纪律);补码链的模板拼装节点(节点 10)输出中追加引用 `language_spec`,使补码再审 LLM(节点 11)与主审同源;节点 11 再审指令"签名匹配失败换更精确 JNI"同步中立化为"换更精确的完整签名(从「签名:」行原样复制)";
- **default flavor**(`AI代码审计应用.yml`,7 节点):同样加 start 变量 + 字典节点,主审 LLM 引用——避免两个 flavor 行为分叉;
- RAG 分支不引用语言段(知识生成与语言无关)。

**(4) 混合语言仓库**:语言按请求传入而非渲染期固化,同一项目内 Java/Go 漏洞各自命中各自语言段,`defect_audit:{id}` 会话按漏洞隔离,无串扰。

**(5) 灰度与同步**

- 新模板版本号递增;`ai.audit.language-branch-project-ids=` 白名单控制重同步(对齐 supplement-in-dify-project-ids 惯例),白名单外项目维持现状 DSL;
- 白名单内 Java 项目同样受益(Java 段内容与现状语义一致,见 §4.4 第 5 条);
- 回滚:移出白名单 + 重同步旧模板。

#### 4.1.2 轨道二:请求级技能拼装(G1 缩小版,辅助路线)

DSL 字典固化的是**语言维度**技能;按漏洞类型触发的技能(SCA 组件规则、ai-mem-playbook)与 `pre_audit` 脚本 hints 是**请求级动态**内容,仍由 Java 侧拼装(改动在 `AuditPromptBuilder.appendEvidenceContext` 内新增 `appendSkillSections`):

1. 注入位置:多路径 `pathDetails` 与证据块之后、`EVIDENCE_AWARE_RULES` 之前;
2. 格式:`## 专项审计增强\n(按漏洞类型命中的专项规则,不放宽任何终局条件)\n{promptSection 列表}`;**过滤掉语言维度技能**(lang-* 已由轨道一注入,防双写);
3. 体积护栏:单技能 6000 字符、总量 12000 字符,超限截断标注 `〔已截断〕`;
4. `scriptHints` 以 `## 预检脚本提示` 小节追加(单条 800、总量 2400);
5. 开关:`ai.audit.skill-prompt-in-query=false` 默认关 + 白名单灰度,关闭时行为与现状字节级一致。

#### 4.1.3 三个已识别的坑与规避(评审要点)

| 坑 | 规避 |
|---|---|
| **双源冲突**:语言规则同时存在于 skills yml 与 DSL 字典 | P3 单一事实源:yml 为唯一维护点,DSL 只存渲染结果;Dify 界面直改会被重同步覆盖 → 写入 DSL 运维说明 |
| **主模板残留 JNI 话术**:只做 DSL 分支、不动 Audit_prompt,Go 漏洞 query 仍带 JNI 引导,与 DSL 注入的 Go 段互相打架 | §4.4 主模板中立化是**前置必做项**,与轨道一同一阶段交付 |
| **维度错位**:把漏洞类型技能也固化进 DSL | P4 边界:项目级静态 → DSL,请求级动态 → query;SCA/ai-mem 等技能留在轨道二 |

### 4.2 G2:Go 方法提示解析器(P0)

新增 `GoMethodHintResolver`(与 Java 的 `classNameFromMethodHint` 平行,挂在 `CallChainAuditContext.resolveFrameByMethodHint` 入口处:`isGoLogicalSignature(hint)` 或当前审计上下文为 Go 时分流)。

**模型可能产生的 hint 形态与匹配矩阵**(防御式设计,prompt 规范为主、匹配兜底):

| hint 形态 | 解析 | 匹配策略 |
|---|---|---|
| `go:github.com/x/y#UserService.Query func(string) (*Rows, error)` | 完整逻辑串(规范首选,DSL Go 段引导从「签名:」行复制) | exact 全串匹配 |
| `go:github.com/x/y#UserService.Query` | 无参数签名 | 剥 ` func(` 后缀后前缀匹配 |
| `go:github.com/x/y#UserService.Query@L61` | 调用点变体 | 剥 `@L\d+` 后同上,行号留作消歧 |
| `github.com/x/y.UserService.Query` / `x/y.UserService.Query` | 模型按包路径.方法写 | 按 `/` 与 `.` 拆出 pkgLast/receiver/method,与帧 logicalId 的 `#` 段对齐匹配 |
| `UserService.Query` | 接收者.方法 | `#` 段 `Recv.Method` 后缀匹配 |
| `Query` | 裸方法名 | 仅方法名匹配,**仅在链上帧范围内**执行,多命中即歧义 |
| `(*UserService).Query` / `x.UserService.Query` | 指针接收者/短包名变体 | 归一化(去 `(*` `)` 与包路径前缀)后同上 |

匹配源:当前审计上下文的 frames(`logicalSignature`)。消歧次序:exact → pkg+recv+method → recv+method → method(链上限定);`func(...)` 签名后缀参与最后消歧。

**歧义拒猜**(对齐 `SupplementMethodService.detectExactAmbiguity` 纪律):同一 method 名命中多帧且无法用 receiver/pkg/签名消歧时,不默认选帧,返回引导说明(列出候选完整逻辑串,要求模型按「签名:」行原样复制)。

> 注:轨道一的 Go 语言段告诉模型"怎么写签名",本节决定"写来的签名怎么被解析"——两者共同决定补码命中率,缺一不可。

### 4.3 G3:Go 归档回退链(P0)

1. ~~**`loadFullMethodBlock` 加 `go:` 分流**~~(v2.1 勘误:经复核该方法已经 `resolveMethodBlockForNode`(行 620)支持 `go:`,本项**取消**);
2. **`buildFallbackSignatureCandidates` Go 变体**:`go:` hint 时生成:原始串、剥 `go:` 前缀、剥 `@L\d+`、剥 ` func(` 之后段、`(*T).M`→`T.M`。**不做大小写变体**(Go 标识符大小写敏感,变体反而引入误匹配);
3. **Go 的"整类源码回退"对应物——包/文件回退**:新增 `looksLikeGoPackageOrFileHint`(hint 含 `/` 或以 `.go`/`.tmpl` 结尾且无 `(`):命中 `.go` 文件路径 → 回传该文件全文;命中包目录(如 `internal/service`)→ 回传包内 .go 文件拼接(总量 24000 字符帽),超限时回传文件清单+引导逐文件点名。语义对齐 Java 的 `looksLikeClassFqnHint` 整类回退;
4. **`ProjectArchiveSession` Go 增强**:
   - 方法级缓存 `goMethodCache: Map<zipEntry, Map<methodName, List<GoFuncDecl>>>`(对齐 Java ClassParseCache 思路),消除逐条目全文扫描;
   - 消歧用参数签名:worker logicalId 自带 `func(string) (*Rows, error)`,`extractGoMethod` 同名多候选时先按 lineHint 落体,再按参数个数/类型字符串模糊比对;
   - `findGoBodyStart/End` 扫描器保持不动。

### 4.4 主模板中立化(G4,P0,轨道一的前置必做项)

1. **语言判定**:`CallChainAuditContext` 新增 `language` 字段,推断优先级:任一帧 `logicalSignature` 以 `go:` 开头 → `go`;callGraph `schemaVersion=go-call-graph/v1` → `go`;否则 `project.language`(经 `LanguageCodes` 归一)兜底。该判定结果同时供轨道一(`inputs.language`)与轨道二使用;
2. **剥离**:§2 G4 表中 6 处 JNI 话术从 `DEFAULT_TEMPLATE` 移除,主模板保留语言中立的骨架:"签名优先从调用栈「签名:」行原样复制完整形式;每轮最多 8 个,按优先级排序:传播断点 > sanitizer > helper / 源码文件"。语言细节(JNI `$内部类`/mapper XML vs `go:` 串/`.go` 文件)全部收敛到 DSL 字典各语言段;
3. **DB 模板兼容**:`Audit_prompt` 存于 env_variable 且启动时有 marker 自动升级机制(现有 `TAINT_TRIAD_MARKER` 先例)。新增 `LANG_NEUTRAL_MARKER`:启动检测 DB 模板仍含 JNI 规范段原文时,自动替换为中立化文案并打 marker;替换失败/不匹配 → 保留原模板+WARN(Java 行为不受影响,此时轨道一暂不对该项目开启);
4. **CONCLUSION_SCOPE_RULES 类型语义示例**:Java 示例(FileInputStream/transferTo 等)同样从主模板移入 DSL Java 段;DSL Go 段使用 Go 示例(`os.ReadFile/os.Open` 读、`os.WriteFile/os.Create/multipart.FileHeader.Open+io.Copy` 写);
5. **Java 语义等价性**:DSL Java 段内容 = 原 JNI 规范段原文 + 原 Java 示例,逐字迁移——保证白名单内 Java 项目重同步后,最终 prompt 与现状语义一致(仅组织位置变化),这是"零回归"的验证口径。

### 4.5 G5:lang-go-rules v2.0(P1,DSL 渲染的单一源)

结构对齐 lang-java v1.1.0 八段制;此文件即 DSL 字典 `__LANGUAGE_PROMPT_GO__` 占位符的渲染来源(签名规范段拼在其前)。`promptSection` 全文草稿(实施时以此为基础评审):

```yaml
id: lang-go-rules
name: Go 语言专项审计规则
version: 2.0.0
tier: PROMPT
order: 100
enabledByDefault: true
triggers:
  languages: [go]
promptSection: |
  ## Go 专项审计增强规则(用于更准确地识别 Sink 与有效过滤,不放宽结论纪律)

  ### SQL 注入
  - Sink:database/sql 的 Query/QueryRow/QueryContext/Exec/ExecContext,参数以 fmt.Sprintf
    或 "+" 拼接构造 SQL;GORM 的 Raw/Exec 直接拼接;sqlx 的 Queryx/NamedExec 配合 Sprintf。
  - 有效过滤:? / $N 占位符参数化(database/sql、GORM 占位符、sqlx 绑定变量);
    表名/列名/ORDER BY 字段无法参数化,只能白名单映射,黑名单转义不算。

  ### 命令注入
  - Sink:os/exec 的 Command/CommandContext(name 或任一 arg 含用户输入)、
    exec.Command("sh"/"bash","-c",拼接串)、syscall.Exec/ForkExec。
  - 说明:exec.Command 不经 shell,参数数组本身是边界;一旦用 sh -c 包装,
    整个拼接串即注入面,引号包裹不算过滤。
  - 有效过滤:命令字固定 + 参数逐个白名单校验。

  ### 反序列化与表达式/模板注入
  - Sink:gob.NewDecoder 对不可信流 Decode;encoding/json 到 interface{} 后按类型断言
    分派(相当于 Java 的多态反序列化面);expr-lang/eval 等表达式引擎求值用户输入;
    text/template 以用户可控字符串作为模板源。
  - 说明:html/template 做上下文输出编码,仅对 XSS 场景视为缓解,对模板源注入不算过滤。
  - 有效过滤:解码目标白名单/版本戳;表达式白名单编译;模板源固定、仅数据参数化。

  ### 路径/文件类(类型对齐纪律)
  - 「任意文件读取/路径遍历(读)」有效读 Sink:os.ReadFile/os.Open/os.OpenFile(读模式)、
    ioutil.ReadFile、os.Open 后 io.Copy 到响应、os.DirFS+fs.ReadFile。
  - 「任意文件写入/上传落盘」有效写 Sink:os.WriteFile/os.Create/os.CreateTemp+Write、
    os.OpenFile(写模式)、multipart.FileHeader.Open 后 io.Copy 到 filepath.Join 目标。
  - 反例禁令:仅 filepath.Join/filepath.Clean 构造路径不构成条件 B(没有读/写内容的操作);
    上报读类型时若证据只有写操作,reaches_sink_ok=否;反之亦然;
    落盘后缀/扩展名校验旁路不得证明读。
  - 有效过滤:filepath.Clean+基目录前缀判断(基目录+分隔符前缀,防 `basedir2` 绕过)、
    文件名白名单、filepath.Rel 校验不越界。

  ### SSRF 与开放重定向(不可混判)
  - SSRF Sink:net/http 的 Get/Post/NewRequest 目标 URL 含用户可控成分、
    http.Client.Do 目标可控。
  - 开放重定向 Sink:http.Redirect / 手写 30x+Location 头,目标取自用户输入。
  - 有效过滤:scheme 白名单 + host/IP 白名单,且必须对 net/url.Parse 后的
    Host 校验(防 userinfo 混淆);解析后校验 IP(防 DNS rebinding),证据不足时如实标注。
  - 两类漏洞不可互相证明:重定向证据不得判 SSRF,SSRF 证据不得判重定向。

  ### JWT/加密/TLS(Go 检测器覆盖类型的裁决纪律)
  - JWT:无签名校验直接取 Claims、解析后不验 alg/None、secret 硬编码——判存在漏洞
    需证据链完整(密钥来源+校验缺失同时成立)。
  - 弱加密:md5/sha1 用于口令/令牌场景;crypto/rand 与 math/rand 用途语义不同,
    math/rand 用于安全值(令牌/密钥)才构成问题。
  - TLS:tls.Config{InsecureSkipVerify:true} 用于外部请求即为有效证据。

  ### 过滤识别通则
  - 仅输出编码(html.EscapeString、模板自动转义)对 SQL/命令/路径注入不算有效过滤;
  - 校验必须位于污点流入本类型 Sink 的必经路径,旁路/备选分支中的校验不算。

  ### 类型错配禁令
  - 证据字段的危害语义必须与「疑似漏洞类型」一致,禁止用另一类漏洞的话术证明本类型。
```

配套的**签名规范段**(Go,拼在 promptSection 之前构成 `__LANGUAGE_PROMPT_GO__`):见 §4.2 表中"规范首选"——优先原样复制「签名:」行完整 `go:包#接收者.方法 func(参数) 结果` 串(例:`go:github.com/x/y#UserService.Query func(string) (*Rows, error)`);退化格式 `包路径.接收者.方法`;可直接请求 `.go` 源文件或包目录路径回传全文。Java 段 = 现状 JNI 规范原文 + Java 示例,逐字迁移。

体积预估:Go 段约 3000 字符(签名规范 + 规则),单语言段上限 6000 字符。

### 4.6 G6:次级增强(P2,本方案仅立项不展开)

1. **值依赖切片**:不在后端写 Go AST 解析器;由 go-analysis-worker 在 evidence 中输出 `relatedMethods`(链外 sanitizer 候选/helper),后端 `resolveEvidenceRelatedFrames` 已能消费 `go:` logicalId——"worker 产、Java 消费"的分工,对齐"Go 语义判定在 Worker 内完成"的既定架构;
2. **SKILL 引擎模式**:补 `docs/ai-audit-engine/language-profiles/go.md`(Go 签名规范、构建特征、语言判定);
3. **RAG**:用 Go 项目跑一次 `RagKnowledgeBaseService` 全链,验证章节模板对 Go 项目适配度,必要时种子提示词加 Go 架构要素(包布局/中间件链/error 处理惯例)。

---

## 5. 数据流对照(改造后)

Go 漏洞 AI 审计单条路径完整链路(✅=零改动复用 / 🔧=本方案改造 / 🆕=新增):

```
GO_DEEP 扫描 → finding_evidence(go-call-graph/v1) + 多路径      ✅
  → Orchestrator.auditOne:技能匹配(language=go)                  ✅
  → pre_audit 钩子(如有)scriptHints                              🔧 轨道二接线消费
  → CallChainCodeExtractor 帧解析 + resolveGoMethodBlock           ✅(G3 增缓存/签名消歧)
  → 语言判定(frames go: 前缀 > schema > project.language)          🆕 G4.1
  → AuditPromptBuilder:
      中立化主模板替换(无 JNI 话术)                                🔧 G4
      + pathDetails + 证据块                                       ✅
      + 请求级技能段(漏洞类型技能/scriptHints,轨道二)               🔧 G1
      + EVIDENCE_AWARE_RULES                                       ✅
  → Dify chatflow:
      inputs.language = "go"                                      🆕 轨道一
      → 字典节点取 Go 段(签名规范+lang-go-rules v2)                  🆕 轨道一
      → 审计 LLM(query + Go 段 + 执行约束)                          🔧 轨道一
  → 16 字段提取 → 严格 JSON 组装/终局收束                           ✅
  → [need_more_information]:
      模型点名(go: 串或退化格式,由 Go 段引导)                       🆕 G2 GoMethodHintResolver
      → resolveFrameByMethodHint / 归档回退 / 包文件回退             🔧 G3
      → (灰度开)Dify 内 HTTP 补码回调,同走 SupplementMethodService  ✅ G2/G3 两侧共用
      → 补码再审(引用 Go 段) → 再收束                               🔧 轨道一
  → AiAuditAnswerParser → 三值结论 → 路径聚合 → 落库/前端            ✅
```

---

## 6. 实施计划

| 阶段 | 内容 | 交付物 | 验收标准 | 估时 |
|---|---|---|---|---|
| 一(P0) | G2 GoMethodHintResolver + G3.2(fallback 变体;G3.1 分流经勘误取消)+ G4.1 语言判定 | 代码+单测;不碰 DSL、不碰模板 | go_vuln_scan_target 超长链路场景下,Go 格式点名补码命中率 ≥80%(人工核对 20 次点名);Java 现有测试全绿 | ~3人日 |
| 二(P0) | 轨道一 DSL 语言分支(两 flavor:start 变量+字典节点+prompt 引用+再审措辞中立化+渲染管线)+ G4 主模板中立化(含 marker 升级)+ G5 lang-go-rules v2.0 + 轨道二(默认关) | DSL 模板改版+SyncService 渲染+技能文件+开关文档 | 白名单项目重同步后:Go 审计 prompt 含 Go 段且不含 JNI 话术;Java 项目 prompt 语义与现状等价(逐段 diff 评审);混合语言仓库单测;未重同步项目行为不变 | ~4人日 |
| 三(P1) | G3.3/3.4(包文件回退、Go 缓存与签名消歧)+ 轨道二灰度开启 | 代码+灰度配置 | Java 灰度项目补码链路回归;同名 Go 方法消歧单测;包回退体积帽单测;轨道二开关关闭时请求字节级等同现状 | ~2人日 |
| 四(P3,立项) | G6:worker relatedMethods、language-profiles/go.md、Go 项目 RAG 验证 | 独立设计文档 | 另定 | — |

依赖关系:阶段一先行(G2/G3 让补码能解析 Go 签名,G4.1 提供语言判定);阶段二依赖阶段一(语言判定复用);阶段三独立可并行。阶段一+二合计 ~7 人日,构成 P0 最小可用版本。

---

## 7. 测试方案

**单元测试**
- `GoMethodHintResolverTest`:§4.2 匹配矩阵逐行用例 + 歧义拒猜(同 method 双帧)+ `@L`/指针/短包名变体;
- `AuditPromptBuilderTest` 扩展:中立化模板替换、请求级技能段注入位置/截断/语言技能过滤、开关关闭零输出;
- `AuditPromptDefaultsUpgradeTest`:DB 模板含 JNI 段时的 `LANG_NEUTRAL_MARKER` 自动升级、升级失败保留原文;
- `DifyWorkflowSyncServiceTest` 扩展:`__LANGUAGE_PROMPT_GO__` 渲染注入、Python 字面量转义、Java 段逐字迁移对拍、default 段兜底;
- `GoSupplementFallbackTest`:`go:` hint 候选生成、包/文件回退与体积帽;
- 现有 `AiAuditAnswerParser`/`HitDefectAuditOrchestrator` 相关测试全量回归(协议层零改动的证明)。

**DSL 实例验证**
- 白名单项目重同步后,导出 DSL 快照与 `config/dify-dsl/` 存量对拍:节点数 +2(start 变量非节点)、字典节点源码含转义后的语言段、主审/再审 prompt 引用正确;
- 旧 DSL(未重同步)+ 新 Java 代码:传 `language` input 被忽略,审计行为与现状一致;
- Dify 画布手工走查:language=go/java/空 三次试运行,确认字典取段与 prompt 拼接。

**集成验证(go_vuln_scan_target,15 类漏洞)**
1. GO_DEEP 扫描 → 全量触发路径级 AI 审计,统计:结论三值分布、路径覆盖率、补码触发率与命中率;
2. 构造补码场景:删减初始 prompt 帧数(code budget 收紧)迫使模型点名,核对每次 requested_methods 解析结果;
3. 与 Java 对拍:同型漏洞(SQL 注入、路径遍历、SSRF)在 Java 样例项目的结论与证据质量对照;
4. 灰度开关往返:开→关请求 diff 验证字节级回退。

---

## 8. 风险与回滚

| 风险 | 缓解 | 回滚 |
|---|---|---|
| DSL 重同步影响 Java 现网项目 | 语言分支按项目白名单灰度;Java 段逐字迁移保证语义等价(验收含逐段 diff) | 移出白名单+重同步旧模板 |
| 双源冲突(yml vs Dify 界面直改) | 单一事实源=skills yml;运维说明明确 Dify 界面直改会被覆盖 | 恢复 yml+重同步 |
| `Audit_prompt` DB 模板升级误伤 | marker 匹配失败保留原文+WARN;失败项目暂不开轨道一 | 恢复 env_variable 原值,无 schema 变更 |
| 字典节点 Python 转义破损(语言段含引号/反斜杠) | 渲染时字面量转义+单测对拍;default 段兜底 | 模板还原+重同步 |
| GoMethodHintResolver 误匹配 | 歧义拒猜;exact 优先;单测矩阵 | 分流开关随轨道二灰度同组 |
| 请求级技能拼 query 膨胀(轨道二) | 单技能 6000/总量 12000 字符帽+独立开关 | `ai.audit.skill-prompt-in-query=false` |
| 混合语言仓库语言误判 | 判定优先级帧签名>schema>项目配置;单测覆盖混合帧 | — |
| Java 现网行为回归 | 语言无关层零改动;DSL/模板改动均灰度隔离 | 各阶段独立提交,可按阶段 revert |

---

## 9. 与既有台账的关系

- 本方案不涉及 GO-001~018(引擎侧已闭环),属《Go代码审计污点分析与SAST缺陷清单.md》之外的 **AI 审计消费侧对齐**;
- 轨道一(DSL 语言分支)同时偿还 Java 侧技能欠账(G1),收益双语言共享;
- DSL 字典化与 `ai-audit-supplement-closed-loop-dev-plan.md` 的补码 Dify 化路线同向,复用其灰度/回滚/对拍方法论;
- G6.1(worker relatedMethods)与缺陷清单 §10 遗留的"框架模型库"正交,不冲突。
