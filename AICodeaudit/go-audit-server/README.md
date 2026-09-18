# go-audit-server

自建 Agent 审计流程的 Go 编排服务（设计方案：`docs/go引擎/Go版自建Agent审计流程设计方案.md`，对应 Java 实现 `backend` Spring Boot 模块）。Dify 客户端已拆除。

## 当前范围(P2 流式核心 + P3 单缺陷审计会话 + P4 旁路补码全量)

按路线图已落地**流式客户端**、**单缺陷审计会话(FULL_ONCE 主循环)**与**补码域全量组件**;
补码回调契约与 Java 逐字段一致,Dify DSL 无需任何改动即可把
`${SUPPLEMENT_CALLBACK_URL}` 指向本服务:

| 组件 | 位置 | 对应 Java |
| --- | --- | --- |
| 配置读取(props → env → env_variables → 默认) | `internal/config` | `EnvConfig` |
| LLM SSE 流式客户端 | `internal/stream` | `AuditLlmClient` / NativeAgentRuntime |
| 16 字段答案解析(严格 JSON 合约/多级兜底/一致性纠偏) | `internal/auditcore/answerparser.go` | `AiAuditAnswerParser` |
| 审计提示词模板与构建(默认/语言中立/证据段/技能段) | `internal/auditcore/prompt.go` + `prompttexts.go`(生成) | `AuditPromptDefaults` + `AuditPromptBuilder` |
| 单缺陷审计会话(补码外循环/终局规则/审计轮帽/取消) | `internal/orchestrator` | `HitDefectAuditOrchestrator.auditOneFullOnce` |
| 调用链帧/语言判定/hint 解析 SPI(Go/PHP/Java) | `internal/auditcore` | `CallChainFrame`、`AuditLanguageResolver`、`MethodHintResolvers` |
| JVM 签名键(allLookupKeys/构造器别名/装箱展开/$内部类回退) | `internal/auditcore/javasignatures.go` | `CallChainSignatureUtils`、`CallChainSignatureNormalizer` |
| Java 源码方法扫描(掩码+类栈+括号配对) | `internal/auditcore/javasource.go` | `DefaultCodeParser`(JavaParser) |
| 补码片段格式化(帧代码块/XML/Go 源码/类源码/引导文案) | `internal/auditcore/chunks.go` | `CallChainCodeExtractor`、`AuditPromptDefaults` |
| zip 归档会话 + 方法块取码(Go: go/parser;Java: JNI 键索引) | `internal/auditcore/archive.go` | `ProjectArchiveSession.resolveGoMethodBlock/resolveMethodBlock` |
| 灰度门禁(全局/项目白名单) | `internal/supplement/policy.go` | `SupplementInDifyPolicy` |
| audit_token 签发/校验(HMAC-SHA256 + 滑动续期) | `internal/supplement/token.go` | `AuditSupplementTokenService` |
| token → 运行时绑定(含只读 Peek) | `internal/supplement/store.go` | `AuditSupplementRuntimeStore` |
| 按需取码(歧义拒猜/每轮 ≤8/去重/回退链) | `internal/supplement/service.go` | `SupplementMethodService` |
| `POST /api/ai-audit/supplement-methods` | `internal/api/supplement_handler.go` | `SupplementMethodController` |
| `GET /internal/supplement-bindings/{token}`(§4.7 互查) | `internal/api/internal_handler.go` | —(Go 侧新增,双跑观测) |

契约 schema/示例:`AICodeaudit/contracts/ai-audit-v1/schema/rest-supplement-methods-*.schema.json`。

### 流式客户端语义(与 Java 逐条对齐,`internal/stream`)

- 超时:拨号/TLS 10s;**读空闲看门狗 120s 覆盖整个尝试(含响应头等待,对齐 Java readTimeout 作用于 getResponseCode)**,每次读到行即重置;上层 ctx 总超时即断流。
- 重试:最多 2 次;可重试状态 408/425/429/5xx;**仅未收到任何流事件时重试**;退避 1200ms×n;每次尝试派生独立 ctx(看门狗只取消当前尝试,不毒化重试)。
- `conversation_not_exists`(404):清空会话透明重建(200ms 后重试)。
- SSE 分帧:`event:`/`data:`(多行 data 无分隔符拼接)/空行;`[DONE]` 忽略。
- answer 提取:text_chunk→`data.text`;workflow_finished→`data.outputs.{text,answer,result,message}`;通用路径 `answer→data.answer→data.text→outputs/output…`;控制事件与「节点ID.变量名」占位符残片整段丢弃。
- thinking:agent_thought 优先;工作流进度行(`▸ 节点 …`/`✓ 节点`)并入 thinking。
- 错误文案(`模型报错（HTTP …, code=…）`、限流/余额 1113/无供应商/工作流失败等)逐字移植,`humanizeModelError`/`isQuotaExhausted`/`isRateLimit`/`isWorkflowFailure` 等判定同序——文案是前端契约。

### 答案解析语义(与 Java AiAuditAnswerParser 同序)

- **严格 JSON 合约**:16 个顶层字段齐全、类型正确、call_stack_details 四字段对象、
  三条件 ∈{是,否,未知};success 结论与三条件自洽(全「是」↔存在漏洞！;「不是漏洞！」须有「否」及对应证据);
  processing 仅「还不确定～」,点名补码必须 need_more+原因,普通中间轮两者皆无;
  围栏/自然语言/嵌套/部分 JSON 一律不判严格(触发「结构化补全」重试)。
- **多级兜底**:think 标签剥离(闭合/未闭合/全文回收)→ 代码围栏剥离 → 直接/嵌套/候选扫描
  (≤32 个括号配对候选,同分后见者胜)→ 字段正则 → 文本字段行(13 名交替边界)→ 结构化标签行(中英标签表)→ 全文结论推断。
- **一致性纠偏**:终局结论+脏字段 → 收束 success;「需要人工复核」+点名 → 改写「还不确定～」+processing;
  「需要人工复核」+无点名 → 终局复核;need_more 无点名且非还不确定 → 终局复核;
  「还不确定」+need_more+空 methods 保留(留给编排引导)。纠偏后字段回写 canonical JSON 并重评 strict。
- **谓词**:HasDefinitiveConclusion/NeedsMoreInformation/NeedsMoreCode/WantsContinue/
  ShouldContinueSegmented/HasFinalConclusion——终局判定优先,禁止误续轮。

### 单缺陷审计会话语义(与 Java auditOneFullOnce 同序)

- **主循环**:首轮 `PromptBuilder.BuildPrompt`(模板占位符 + 规范静态分析证据段 +
  unresolved 方法清单 + 请求级技能段 + 证据规则);后续轮 `BuildDeltaSupplementPrompt`
  (「## 按需补充代码（第 N 轮）」+ 取码正文 + 再审后缀);同一 conversation 复用。
- **流式聚合**:控制事件丢弃、workflow_finished 终态只吸收延续前缀的后缀(重复/不连续不吸收)、
  相邻重复事件按指纹去重、thinking 兜底空 answer、工作流失败文案映射。
- **补码外循环**:`parsed.NeedsMoreInformation()` 且非末轮 → `MethodService.Resolve` 取码
  (requested_methods 空时回退 method;初始 prompt 已嵌方法体的帧种子进「已提供」集合);
  纯引导文案连续 2 轮提前终止;每轮字符帽(默认 24000,含帽通知文案)。
- **终局收束**:空正文失败 → 证据护栏(否定结论但证据不全 → 强制「需要人工复核」+守卫 JSON,
  原因码 FINDING_EVIDENCE_MISSING/EVIDENCE_INCOMPLETE/CONTEXT_TRUNCATED/…)→
  非终局结论(MODEL_UNCERTAIN_NOT_TERMINAL/CONCLUSION_UNPARSEABLE 同样守卫)→
  其余按三值白名单归一。轮次耗尽回退保存最后有效回复,否则 AUDIT_MAX_ITERATIONS_EXHAUSTED。
- **旁路灰度**:policy 开启时注册 audit_token 注入 Dify inputs(服务端按 token 还原上下文),
  审计结束即撤销;HTTP 回调与外循环共享同一「已补签名」集合。
- **超时/取消**:单次 Dify 调用总超时(默认 180s,超时断流);reporter 取消即中止。

### 方法块取码语义(与 Java 权威实现同序)

- **Go 签名**(`go:pkg#Recv.M func(...)`):条目提示优先 → 包目录尾段对齐条目优先 → 全量;
  同名消歧:行号命中 > 参数个数唯一 > 首个候选;接收者归一比较(`(*T)` 与 `T` 等价);
  点名包级函数时跳过同名方法。提取经 `go/parser` 全量 AST。
- **Java 签名**:类缓存(FQN 路径 → 外围顶层类 `$` 回退)→ `allLookupKeys` 逐键匹配
  (含规范化/去返回类型/构造器三形态别名/装箱→原始展开)→ 方法名唯一兜底;
  内部类方法按 `Outer$Inner` 与顶层类双宿主建键,点式 FQN 经 `ToDollarInnerSignature` 改写重试。

## 运行

```bash
go run ./cmd/server [-addr :8081]
```

配置(环境变量,Spring 属性名或大写下划线别名):

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `ai.audit.supplement-in-dify` | `false` | 全局开关 |
| `ai.audit.supplement-in-dify-project-ids` | 空 | 项目白名单(逗号分隔),全局关时灰度 |
| `ai.audit.supplement-token-ttl-seconds` | `1800` | token TTL(下限 60s;滑动续期,硬上限签发+24h) |
| `ai.audit.supplement-token-secret` | dev secret | HMAC 密钥(生产必改) |
| `ai.audit.internal-token` | 空 | 内部互查端点密钥;未配置时该端点关闭(404) |

会话注册(P3 编排闭环接线前,可编程调用):`api.Server.RuntimeStore().Register(...)` 签发 token
并绑定 `AuditContext + Archive`,Dify HTTP 节点持 token 回调取码。

### 离线对拍 CLI

```bash
go run ./cmd/supplement-check -target project.zip \
  "go:go_vuln/vulnerabilities/03_path_traversal#FixedRepository.ReadFile func(filename string) ([]byte, error)"
# 可选 -frames frames.json(调用链帧)、-project-id 7;结果 JSON 打到 stdout,便于与 Java 侧比对
```

## 一期接缝(与 Java 的已知差异)

0. **编排剩余面**:批量批次(auditBatch 并发/日志/路径聚合/落库/事件发布)、分段模式(SEGMENTED)、
   技能引擎路由(SKILL)、会话持久化与结构化补全重试(structured repair)未迁入——
   单缺陷会话已闭环,批次层消费 `orchestrator.Auditor.AuditOne` 即可;readiness/ensure 与
   difysync 随 P1 补齐。
0b. **脚本源文件补码**(PHP/JS 整文件回传,Java loadScriptSourceSupplement)未实现,
   该形态 hint 目前走 Go 包目录回退后 OUT_OF_CLOSURE。
1. **Java 源码解析**:Java 侧用 JavaParser 全量 AST;Go 侧为掩码+类栈+括号配对的轻量扫描器,
   常规源码形态(修饰符/注解/泛型/内部类/构造器)已覆盖并有测试钉死,极端语法可能漏识别——
   漏识别只导致该次取码 MISS,不会错配。
2. **.class 反编译与嵌套归档(jar-in-zip)**:未实现,未命中按归档缺失处理(OUT_OF_CLOSURE 文案)。
3. **内容库(code store)**:一期 `ArchiveMethodBlockSource` 直接归档取码,行为等同 Java 侧
   `ai.audit.code-store-enabled=false`;接入时实现 `auditcore.MethodBlockSource` 即可。
4. **双跑约束**:`RuntimeStore`/`TokenService` 为进程内内存态。按项目硬分流回调目标;
   跨进程观测经 `GET /internal/supplement-bindings/{token}`(需配 `ai.audit.internal-token`);
   token 跨进程消费仍需外置共享存储(设计文档 §八.1)。

## 测试

```bash
go test ./...   # 单元 + 契约(handler 钉死字段/顺序/文案;错误路径 400/401/403;
                # 内部端点鉴权/关闭;Go/Java 取码端到端含无模块前缀回归;
                # stream:重试/会话重建/看门狗/取消/事件提取/文案向量全场景;
                # 解析器:严格合约正反例/兜底矩阵/纠偏矩阵/谓词;
                # 编排:fake-Dify 全链路(首轮终局/补码再审/引导帽/护栏/超时/取消/token 注册))
```
