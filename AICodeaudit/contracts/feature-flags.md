# feature-flags.md — 灰度/降级/路由开关台账（微服务改造方案 §5.5）

> 治理规则：
> 1. **所有部署态开关（灰度/降级/路由）必须先登记本表再合入代码**；`FeatureFlagsRegistryTest` 会校验
>    已知 `@ConfigurationProperties` 类的全部布尔字段与本清单中的既有 `@Value` 开关均被覆盖，未登记 CI 拦截。
> 2. 每项写明：类型、默认值、灰度范围、配置入口、负责人、引入里程碑、**退役条件与最晚收敛里程碑**。
> 3. "fallback 路径长期保留"（方案 §0 硬约束）指运行时**兼容能力**保留；开关**配置项**本身须在稳定后
>    收敛（转默认开启/删除），避免开关无限增殖。
> 4. 项目级业务配置（如 `ai_audit_confidence_threshold`）属数据库项目设置，不在本台账治理范围（见文末边界说明）。

## 1. 事件总线与扫描事件灰度（M0/M1，`audit.eventbus.*`，EventBusProperties）

| 开关 | 类型 | 默认值 | 灰度范围 | 配置入口 | 引入 | 负责人 | 退役条件 | 最晚收敛 |
|---|---|---|---|---|---|---|---|---|
| `audit.eventbus.enabled` | 灰度（事件总线总开关） | `false` | 全局 | `AUDIT_EVENTBUS_ENABLED`；docker-compose.redis.yml overlay 开启 | M0 | ZCode | scan-orchestrator 事件入口全量且稳定一个观察期（≥2 周）后转默认 `true` | M3 |
| `audit.eventbus.scan-requested-dual-publish` | 灰度（双写 evt.scan.requested，旁路吞异常） | `false` | 全局 + 按项目（配合 routing-percent） | redis overlay `AUDIT_EVENTBUS_SCAN_DUAL_PUBLISH` | M1 | ZCode | scan-orchestrator 消费侧上线、旧入口切流完成 | M1 末 |
| `audit.eventbus.scan-completed-dual-publish` | 灰度（双写 evt.scan.completed） | `false` | 同上 | redis overlay `AUDIT_EVENTBUS_SCAN_COMPLETED_DUAL_PUBLISH` | M1 | ZCode | finding-registry 消费接入并验收 | M3 末 |
| `audit.eventbus.finding-confirmed-dual-publish` | 灰度（双写 evt.finding.confirmed，旁路吞异常，afterCommit） | `false` | 全局 | redis overlay `AUDIT_EVENTBUS_FINDING_CONFIRMED_DUAL_PUBLISH` | M3 | ZCode | vuln-ops 同步器/webhook 事件消费上线并验收 | M3 末 |
| `audit.eventbus.audit-completed-dual-publish` | 灰度（双写 evt.audit.completed，旁路吞异常） | `false` | 全局 | redis overlay `AUDIT_EVENTBUS_AUDIT_COMPLETED_DUAL_PUBLISH` | M2 | ZCode | finding-registry 消费 evt.audit.completed 上线并验收 | M3 末 |
| `audit.eventbus.sca-completed-dual-publish` | 灰度（双写 evt.sca.completed，旁路吞异常；§6.4 平台代发口径） | `false` | 全局 | redis overlay `AUDIT_EVENTBUS_SCA_COMPLETED_DUAL_PUBLISH` | M4 前置 | ZCode | finding-registry 消费 evt.sca.completed 上线并验收 | M3 末 |
| `audit.eventbus.artifact-stored-dual-publish` | 灰度（双写 evt.artifact.stored，旁路吞异常） | `false` | 全局 | redis overlay `AUDIT_EVENTBUS_ARTIFACT_STORED_DUAL_PUBLISH` | M1 | ZCode | scan-orchestrator 上传入口迁移完成、消费侧验收 | M1 末 |
| `audit.eventbus.scan-routing-percent` | 灰度（按 projectId 确定性哈希百分比路由，单调放大不回收） | `100` | 按项目 0~100 | `AUDIT_EVENTBUS_SCAN_ROUTING_PERCENT` | M1 | ZCode | 灰度完成固化 100 后开关删除 | M2 前 |

## 2. 引擎外置与降级链（引擎分离方案，`analysis.*.worker.*`）

| 开关 | 类型 | 默认值 | 灰度范围 | 配置入口 | 引入 | 负责人 | 退役条件 | 最晚收敛 |
|---|---|---|---|---|---|---|---|---|
| `analysis.java-deep.worker.enabled` | 路由（JVM 内 compat ↔ 外置 worker :18083） | `false` | 全局 | `JAVA_DEEP_WORKER_ENABLED`；docker-compose.java-deep.yml overlay 开启 | 引擎分离 P2 / M1 | ZCode | remote 占比 ≥95% 且对拍零差异经真实流量观测后转默认 `true` | M1 末 |
| `analysis.java-deep.worker.fallback-to-compat` | 降级链（worker 失败回落 JVM 内并标注 degradedReason） | `true` | 全局 | properties | 引擎分离 P1 | ZCode | **长期保留**（方案 §0 硬约束），仅收敛配置项写法 | 长期 |
| `analysis.java-deep.worker.inspect-enabled` | 路由（JAVA_DEEP Inspect 调试通道按 worker 外置处理，非完整分析路由） | `false` | 全局 | properties（application.properties 登记） | 引擎分离配套 | ZCode | Inspect 通道与主路由共用 worker 部署稳定后并入 `enabled` 单开关 | 长期 |
| `analysis.go-deep.worker.enabled` | 路由（外置 go-analysis-worker :18085） | `false`（生产默认外置，见现状盘点 §1.1） | 全局 | properties/ENV | 引擎分离既有 | ZCode | 同 java-deep 口径 | M1 末 |
| `analysis.go-deep.worker.fallback-to-detector` | 降级链（回落内置 detector） | `true` | 全局 | properties | 引擎分离既有 | ZCode | **长期保留** | 长期 |
| `analysis.go-deep.worker.include-tests` | 行为开关（扫描是否含测试目录，非灰度） | `false` | 全局 | properties | 既有 | ZCode | 不适用（业务行为开关，登记仅为完整性） | — |
| `analysis.go-deep.worker.include-generated` | 行为开关（扫描是否含生成代码，非灰度） | `false` | 全局 | properties | 既有 | ZCode | 不适用（业务行为开关，登记仅为完整性） | — |
| `analysis.php.worker.enabled` | 路由（PHP CLI 子进程） | `false`（registry 历史默认）；**application 出厂多为 `true`** | 全局 | properties / `PHP_ANALYSIS_WORKER_ENABLED` | 既有 | ZCode | 以 application 出厂为准；registry 仅作灰度登记 | M4 评估 |
| `analysis.php.worker.http-enabled` | 路由（PHP HTTP worker 优先于 CLI） | `false`（**application 全局**）；php-deep overlay / `ANALYSIS_PHP_WORKER_HTTPENABLED=true` 为**生产推荐** | 全局 | properties/ENV；`docker-compose.php-deep.yml` | M-G3/M-Q0 | ZCode | M-R2c：HTTP 失败强制 CLI（`degraded=http_to_cli`）+ capabilities 60s TTL；M-R1 认证后评估全局翻 true，不晚于 M-Q4 | M-R2c / M-R1 后评估 |
| `analysis.php.worker.facts-sharding` | 行为开关（PHP facts 分片传输与消费） | `true` | 全局 | `ANALYSIS_PHP_WORKER_FACTS_SHARDING` | TODO-030/M-Q0 | ZCode | facts v2 分片协议稳定并成为唯一传输形态后删除 | M-Q4 |
| `analysis.php.worker.framework-cve-enabled` | 行为开关（ThinkPHP 调度器 gadget 签名，CVE-2018-20062 形态） | **application 出厂 `true`**（属性类字段默认仍 false） | 全局 | properties / `ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED`；CLI 子进程由 `PhpAnalysisWorkerClient` 写入 env；php-deep overlay 同步 export | TODO-031 | ZCode | HTTP `php-run` 读同一 env；SAST 落 **PROVEN/high**（gadget 结构证明，非污点值流）；规则管理可停用种子 | 出厂 true |
| `analysis.php.worker.depth-escalation` | 行为开关，**三态**（2026-12）：未配置 / 认不出的值 → Java 不传参，Worker 按 auto（首遍触帽且耗时不足时间预算一半时自适应升档一次）；显式 `true/1/on` → 固定开启（T-01：触帽丢弃前沿非空时加深 +4 重跑，帽 14）；显式 `false/0/off/空` → 永不升档（此前 false 与未设置不可区分）。HTTP 同时下发 `timeoutBudgetSeconds` 供 Worker 判断余量 | 未配置（auto）；php-deep overlay 默认 `true` | 全局 | properties / `ANALYSIS_PHP_WORKER_DEPTH_ESCALATION`；CLI 映射 `--depth-escalation`、HTTP 映射 body `depthEscalation` | TODO-055/T-01 | ZCode | 真实项目观测升档触发率与耗时达标后评估全局翻 true | M-R1 后评估 |
| `analysis.node.worker.enabled` | 路由（Node CLI 子进程） | `false`（属性类）；**application 出厂 `true`** | 全局 | properties / `NODE_ANALYSIS_WORKER_ENABLED` | NODE_SAST M0 | ZCode | CLI smoke 后保持出厂 true | M0 |
| `analysis.node.worker.http-enabled` | 路由（Node HTTP worker :18089） | `false` | 全局 | properties/ENV；`docker-compose.node-deep.yml` | NODE_SAST M0 | ZCode | overlay 验证后评估翻 true | M0.5 |
| `analysis.node.worker.fallback-to-compat` | 降级链（失败回落冻结正则；M0 出厂 fail-closed） | `false` | 全局 | properties / `ANALYSIS_NODE_WORKER_FALLBACK_TO_COMPAT` | NODE_SAST M0 | ZCode | CLI smoke 后再评估翻 true；能力长期保留 | 长期 |
| `analysis.csharp.worker.enabled` | 路由（C# CLI 子进程） | `false`（属性类）；**application 出厂 `true`** | 全局 | properties / `CSHARP_ANALYSIS_WORKER_ENABLED` | CSHARP_SAST M0 | ZCode | CLI smoke 后保持出厂 true | M0 |
| `analysis.csharp.worker.http-enabled` | 路由（C# HTTP worker :18088） | `false` | 全局 | properties/ENV；`docker-compose.csharp-deep.yml` | CSHARP_SAST M0 | ZCode | overlay 网关 timeout ≥600s 后评估翻 true | M0.5 |
| `analysis.csharp.worker.fallback-to-compat` | 降级链（M0 出厂 fail-closed，禁止回落 Java INTERNAL） | `false` | 全局 | properties / `ANALYSIS_CSHARP_WORKER_FALLBACK_TO_COMPAT` | CSHARP_SAST M0 | ZCode | 能力长期保留；默认保持 false | 长期 |
| `analysis.cpp.worker.enabled` | 路由（C/C++ CLI 子进程；CLI 需 pip install tree-sitter 依赖） | `false`（属性类） | 全局 | properties / `ANALYSIS_CPP_WORKER_ENABLED` | CPP_SAST M0 | ZCode | CLI smoke 后评估翻 true | M0.5 |
| `analysis.cpp.worker.http-enabled` | 路由（C/C++ HTTP worker :18091） | `false` | 全局 | properties/ENV；`docker-compose.cpp-deep.yml` | CPP_SAST M0 | ZCode | overlay 网关 timeout ≥600s 后评估翻 true | M0.5 |
| `analysis.cpp.worker.fallback-to-compat` | 降级链（M0 无 compat 正则实现，恒 fail-closed，禁止回落 Java INTERNAL） | `false` | 全局 | properties / `ANALYSIS_CPP_WORKER_FALLBACK_TO_COMPAT` | CPP_SAST M0 | ZCode | 出现 compat 实现前保持 false | 长期 |

## 3. AI 审计编排（M2，`ai.audit.*`）

| 开关 | 类型 | 默认值 | 灰度范围 | 配置入口 | 引入 | 负责人 | 退役条件 | 最晚收敛 |
|---|---|---|---|---|---|---|---|---|
| `ai.audit.skill-mode` | 路由（审计执行模式，**已收敛单模式** `SKILL`；历史值 `DIFY`/`SKILL_ENGINE` 宽容映射为 `SKILL`） | `SKILL` | 全局（单模式，无项目级灰度） | properties（`application.properties` 出厂 `SKILL`） | 技能引擎分离方案 | ZCode | 既有部署/日志中的历史值已兼容映射，观测一个版本稳定后删开关、固化单模式 | 下一大版本 |
| `ai.audit.skill-mode-gray-project-ids` | 灰度（**已删除**：随 Dify 拆除，单模式后不再存在项目灰度） | 无（键已删除） | —（无灰度） | 无（已从 `application.properties` 移除） | 同上 | ZCode | 已删除（随 Dify 拆除，无需再收敛） | 已删除 |
| `ai.audit.orchestrator` | 路由（编排归属 `JAVA`/`GO`，与 DIFY\|SKILL 正交） | `JAVA` | 按项目 | properties（契约已固化：contracts/ai-audit-v1 §4） | M2（实现随拆分落地） | ZCode | Go 编排全量且对拍达标后退役，Go 转默认 | M3 |
| `ai.audit.native-inner-supplement` | 路由（点名补码内循环归属 NativeAgent；TODO-127 起外层循环不再与之互斥——内层图提前收束时由外层兜底服务遗留 requested_methods，AVUL-SAST-00016209） | `true` | 全局 | properties | 自建 Agent 加深 | ZCode | Runtime 内循环稳定后可去掉 false 回滚枝 | 下一大版本 |
| `ai.audit.code-store-enabled` | 灰度（补码内容库查询层：内容库优先/归档兜底，docs/supplement-code-store-design.md v2.1） | `false` | 全局；true 时见下行白名单 | properties | TODO-014 批次保留性合入 | ZCode | `CodeStoreParityGateTest` 对拍连续达标后固化 true 或删除 | M2 末 |
| `ai.audit.code-store-project-ids` | 灰度（按项目启用内容库查询） | 空 | 按项目 ID 列表 | properties | 同上 | ZCode | 随上行 | M2 末 |
| `ai.audit.sibling-verdict-digest-enabled` | 增强（11-跨缺陷上下文：同文件既有判定摘要有界注入，仅供参照须独立复核） | `true` | 全局 | properties | 跨缺陷上下文方案 | ZCode | 注入段随链契约注入口径评估，稳定一个版本后转固定行为删开关 | 下一大版本 |
| `ai.audit.prior-verdict-seed-enabled` | 增强（11-跨缺陷上下文：重审注入上轮判定参考+独立复核指令） | `true` | 全局 | properties | 同上 | ZCode | 同上 | 下一大版本 |
| `ai.audit.code-store-import-enabled` | 行为开关（扫描完成后旁路导入内容库，失败不影响扫描；非灰度） | `true` | 全局 | properties | 同上 | ZCode | 不适用（业务行为开关，登记仅为完整性） | — |
| `ai.audit.code-store-redis-l2-enabled` | 行为开关（内容库 Redis L2 缓存） | `false` | 全局 | properties | 同上 | ZCode | 不适用（性能开关，登记仅为完整性） | — |
| `ai.audit.auto-start-after-scan` | 行为开关（扫描成功后自动发起漏洞 AI 审计：仅项目显式开启 AI 审计总开关时派发；skipAudited 增量补审不覆盖结论；已有 pending/running 批次不叠加；进程内事件 `ScanTaskSucceededEvent` 解耦 scan-orch→backend） | `true` | 全局 | properties | 扫描后自动 AI 审计需求 | ZCode | 不适用（业务行为开关，登记仅为完整性） | — |
| `ai.audit.chat-agent-loop` | 路由（主聊天 `/api/ai-audit/chat` 是否走 Agent 工具循环：模型多轮 function calling 自主调用 rag_search/get_project_context/list_findings，工具起止经 SSE `tool` 事件实时展示；与 NATIVE\|PI 三态开关正交；关闭时单发路径行为逐字节不变。要求 chat 模型支持 function calling） | `true` | 全局 | properties | chat Agent 工具循环（TODO-116） | ZCode | 循环路径稳定一个版本后删除单发回退枝 | 下一大版本 |
| `ai.audit.chat-agent-max-turns` | 参数（chat Agent 循环轮次预算，含收束轮；末轮强制空 tools 保证模型给最终答案） | `8` | 全局 | properties | 同上 | ZCode | 不适用（参数非灰度） | — |
| `ai.audit.scene.audit.turns` | 参数（审计 PI 路径轮次预算直传，实际轮数 = max(3, min(本值, max-turns))；解耦整改——旧公式 maxInnerRounds+2 导致实际仅 4 轮且调 max-turns 无法生效，遗留单发内循环（runAuditGraph）仍用 maxInnerRounds 两层预算分离；TODO-224 起每调用可被上下文 turnsOverride 覆盖（FULL_ONCE 补码轮→supplement-round-turns、SEGMENTED 段轮→segment-round-turns，0=回落本值）；默认 10，上调建议附 replay 对拍记录） | `10` | 全局 | properties | Agent 轮次瓶颈整改 | ZCode | 不适用（参数非灰度） | — |
| `ai.audit.scene.audit.max-turns` | 参数（W1/TODO-166 场景策略族：审计 PI 路径轮次硬上限，仅作 turns 的钳制上限；默认 16 = 旧 PiScenePolicy 钳制常量） | `16` | 全局 | properties | Agent 运行时韧性 W1（TODO-166） | ZCode | 不适用（参数非灰度） | — |
| `ai.audit.scene.audit.supplement-round-turns` | 参数（TODO-224：FULL_ONCE 补码轮（iteration>0）走 Agent 图时的轮次预算——补码轮模型可用工具自证（对齐 SEGMENTED 每轮走图先例），本值经 turnsOverride 覆盖全局 turns 钳成本） | `4` | 全局 | properties | Agent 工具面与补码轮整改（TODO-224） | ZCode | 不适用（参数非灰度） | — |
| `ai.audit.scene.audit.segment-round-turns` | 参数（TODO-224：SEGMENTED 段轮走图的轮次预算；默认 3=恢复旧公式 maxInnerRounds(1)+2 语义，修 turns 解耦引入的段轮成本漂移） | `3` | 全局 | properties | Agent 工具面与补码轮整改（TODO-224） | ZCode | 不适用（参数非灰度） | — |
| `ai.audit.archive-read-tools.enabled` | 行为开关（TODO-224：通用归档读工具面——开启后 read_source_file+grep_source 对所有范式缺陷（含常规 SAST 污点缺陷）挂载 scoped 视图，污点判真/判伪可查链外事实（全局拦截器/常量定义/配置放行）；关闭时仅控制/秘密范式条件挂载=现状。代码默认 false 零漂移，部署 properties 显式 true） | `false`（部署 `true`） | 全局 | properties / `AI_AUDIT_ARCHIVE_READ_TOOLS_ENABLED` | Agent 工具面与补码轮整改（TODO-224） | ZCode | 不适用（工具面开关，登记为完整性） | — |
| `ai.audit.agent-final-turn-harvest-enabled` | 行为开关（TODO-225：末轮收割——审计 PI 路径末轮保留工具+注入收束指令（最后一块关键证据可取），末轮仍调工具时工具结果入列后追加一次无工具收割调用（有界 +1）让模型基于结果收束；收割成功等价末轮无工具收束不置位 BUDGET_TURNS。关闭=现状末轮强制空 tools。仅审计图路径接线，chat/巡检不受影响。代码默认 false 零漂移，部署 true） | `false`（部署 `true`） | 全局 | properties / `AI_AUDIT_AGENT_FINAL_TURN_HARVEST_ENABLED` | Agent 终局收束整改（TODO-225） | ZCode | 不适用（行为开关，登记为完整性） | — |
| `ai.audit.agent-run-timeout-seconds` | 参数（Agent 整 run 墙钟预算秒，0=禁用；TODO-225 起审计 PI 路径按 max(本值, 有效轮数×ai.audit.agent-turn-timeout-seconds) 联动放大——深轮探索不被静态预算先于轮数截停，0 恒 0；chat/巡检路径维持静态默认） | `1800` | 全局 | properties | Agent 循环墙钟护栏 | ZCode | 不适用（参数非灰度） | — |
| `ai.audit.scene.audit.tool-output-max-chars` | 参数（W1/TODO-166：审计 PI 单工具输出字符上限；默认 24000 = AgentGraphRunner 旧默认） | `24000` | 全局 | properties | Agent 运行时韧性 W1（TODO-166） | ZCode | 不适用（参数非灰度） | — |
| `ai.audit.context-ledger-enabled` | 灰度（W2/TODO-167 对话级上下文 token 账本与压缩：每轮发送前估算超窗先做载体保护压缩——保 system+首条 user 载体+近 3 轮逐字、中段结构化摘要、压缩边界落在 user/system 防悬空 toolCallId；压缩后仍超窗显式 `CONTEXT_OVERFLOW` 终止；关=零拦截零压缩行为逐字节=现状） | `false` | 全局 | properties / `AI_AUDIT_CONTEXT_LEDGER_ENABLED` | Agent 运行时韧性 W2（TODO-167） | ZCode | 试点批次对拍（结论分布+压缩触发率）达标后转默认 `true` | TODO-162 评测基线前 |
| `ai.audit.context-window-tokens` | 参数（W2/TODO-167：上下文窗口预算 token 估算，按模型实际窗口调整） | `131072` | 全局 | properties | 同上 | ZCode | 不适用（参数非灰度） | — |
| `ai.audit.context-reserve-tokens` | 参数（W2/TODO-167：收束轮答案预留） | `8192` | 全局 | properties | 同上 | ZCode | 不适用（参数非灰度） | — |
| `analysis.ai-mem.context-ledger-enabled` | 灰度（W2/TODO-167 巡检循环同口径治理，接线 PiAgentLoop；关=现状） | `false` | 全局 | properties | 同上 | ZCode | 随 `ai.audit.context-ledger-enabled` 同步评估 | 同上 |
| `ai.audit.run-resume-enabled` | 灰度（W3/TODO-168 失败恢复，整 run 至多恢复一次：①单轮失败就地恢复——AgentGraphRunner 致命/超时错误后追加恢复指令继续消耗剩余轮次收束；②跨 run 断点续跑（2026-12-16 接线于 `NativeAgentRuntime.runViaAgentGraph`，编排器零改动）——就地恢复未触发（如末轮才失败/空响应）且失败分类为 PROVIDER_FATAL / UNKNOWN_FATAL、错误文本不含鉴权/计费/模型不存在类确定性失败时，从本 run 对话留痕重建种子（`rebuildSeedMessages(defectId, runId, max)` 指定 runId，避免「最新 run」竞态）重开一次：同 runId 续写（不写中途 runEnd、不推 done）、只拿剩余墙钟（不足一个单轮帽则不续）、失败段 llmCalls/token 并入最终记账；首次模型调用即失败（留痕无 assistant 消息）时等价按原 prompt 原样重试；`RUN_END` 事件 payload 带 `resumed` / `recoveryAttempts` 供观测；墙钟超时 / 上下文溢出 / 超时半截答案 / 限流类不续；关闭=错误即终止整 run） | `false`（部署 `true`） | 全局 | properties / `AI_AUDIT_RUN_RESUME_ENABLED` | Agent 运行时韧性 W3（TODO-168） | ZCode | 试点批次对比「救回率/成本增幅」达标后转代码默认 `true` | TODO-162 评测基线前 |
| `ai.audit.run-resume-seed-max-messages` | 参数（W3/TODO-168 跨 run 续跑种子条数上限：对话留痕尾部截断，起点回退到 user/system 边界防悬空 tool 消息；未闭合的工具调用组另由 `AuditRunResume.closeDanglingToolGroups` 整组截断） | `60` | 全局 | properties | 同上 | ZCode | 不适用（参数非灰度） | — |
| `ai.audit.agent-history-seed-enabled` | 行为开关（S9 Phase B 会话桥：审计 PI 路径跨轮会话记忆——编排器后续轮（FULL_ONCE 补码轮 / SEGMENTED 后续批次）新建 Agent 循环而 prompt 是增量短消息，此前模型看不到同会话的漏洞载体与历史答案。开启后 `NativeAgentRuntime` 以会话历史（`AuditChatHistoryReplayer.replayHistory`，与旧单发路径同源同截断：首条 user 载体逐字保留、其余每条 ≤6000 字符、最近 12 条）为种子，`AuditHistorySeed` 按内容比对剔除编排器刚落库的当前轮 prompt 副本；种子非空时不再下发 system（避免 system 出现在对话中段，同聊天循环先例）并做上下文链校验，破链快速失败 `AUDIT_CONTEXT_INCOMPLETE`；影子路径同样取种子但不校验；首轮无历史=零漂移。关闭=现状（后续轮仅收到增量 prompt）） | `false`（部署 `true`） | 全局 | properties / `AI_AUDIT_AGENT_HISTORY_SEED_ENABLED` | S9 Phase B 会话桥（2026-12-16） | ZCode | 试点批次对比后续轮结论质量（补码轮改判率/误报率）达标后转代码默认 `true` | — |
| `ai.audit.batch-resume-on-startup` | 灰度（W3/TODO-168 孤儿批次自动转续跑：重启后未取消的 pending/running 批次以 skipAudited=true 重新入队，原批次标 failed 记录 resumedToJobId；关闭=一律标 failed 提示重发（现状）） | `false` | 全局 | properties / `AI_AUDIT_BATCH_RESUME_ON_STARTUP` | 同上 | ZCode | kill -9 续跑演练（指纹不重、预算不重置）达标后评估转 `true` | 同上 |
| `ai.audit.dispatch-chunk-size` | 参数（W3/TODO-168 批量派发分片：千级 target 的 future/任务对象驻留上限，分片构建-join-下一片；semaphore 并发语义不变） | `64` | 全局 | properties | 同上 | ZCode | 不适用（参数非灰度） | — |
| `ai.audit.agent-shadow-sample-rate` | 参数（W4/TODO-169 PI_SHADOW 影子采样：按 defectId 确定性哈希，1.0=现状全量双跑零漂移，灰度 0.2 起步；采样门复用 chain-fusion.shadow-sample-rate 先例） | `1.0` | 全局 | properties | Agent 运行时韧性 W4（TODO-169） | ZCode | 影子等价数据收集完成后随 W5 收敛退役 | W5 后 |
| `ai.audit.agent-shadow-max-tokens-per-window` | 参数（W4/TODO-169 影子侧滚动 60s 花费窗 token 帽，触帽跳过影子主路径不受影响；≤0=不限） | `200000` | 全局 | properties | 同上 | ZCode | 不适用（参数非灰度） | — |
| `benchmark.replay.mode` / `benchmark.replay.dir` | 灰度（TODO-162/A4 LLM record/replay 夹具：JVM 系统属性二选一 record/replay + 夹具目录，缺一即纯透传；`BenchmarkReplayClient` 位于 `backend/src/test` 物理不进生产 jar、生产部署永不设置——`wrapIfEnabled` 仅测试/harness 装配；replay 未命中显式失败禁止 live 穿透，模型漂移即失败） | 空（未激活） | 测试/harness 专用 | JVM 系统属性 | Agent 基准 A4（TODO-162） | ZCode | 首批夹具录制并验收 INV-A3 后随 harness 固化用法；W5 收敛完成后评估退役 | W5 后 |
| `ai.audit.cross-stream-merge-enabled` | 行为开关（跨引擎发现合并 TODO-159/A1：SAST 与 LLM 双源同 sink 同链行收敛——主行标 HYBRID + 证据信封 crossStreamMerge 指针并集（幂等、不删行），无任务快照口径列表/导出折叠为 1 行；关=只统计不合并不折叠，HYBRID 行保留只展示） | `false` | 全局（试点项目经 `POST /api/ai-audit/cross-stream-merge/{projectId}` 手动触发，先 preview 评估合并面） | properties / `AI_AUDIT_CROSS_STREAM_MERGE_ENABLED` | TODO-159 | ZCode | 试点合并对拍（误并率 0、幂等）达标后转默认 `true` 并接扫描后自动触发 | TODO-163 互证前 |
| `ai.audit.scope-report-enabled` | 行为开关（覆盖口径统一 TODO-160/A2：PARTIAL 摘要强制 `bound{reason, 界}`（BUDGET_FILES/TURNS/TOKENS/TIME/MODEL_SELF_PARTIAL）+ 运行期预算触顶硬绑定压过模型自报 COMPLETE（INV-A2）；关=字段照写不展示覆盖卡） | `false` | 全局 | properties / `AI_AUDIT_SCOPE_REPORT_ENABLED` | TODO-160 | ZCode | 覆盖卡在报告/任务详情全量渲染且口径对齐（CoverageLedger 映射）后转默认 `true` | TODO-162 评测基线前 |
| `ai.audit.crosscheck-mode` | 行为开关（双引擎互证 TODO-163/A5 方向一：`discovery_source=LLM` 发现在批次尾部按模式追加互证复核目标——OFF 不追加零行为变化 / SAMPLE 确定性抽样 / FULL 全入；复核走 evidence-only 上下文（无链不伪造），结论落 finding 处置 + `RECHECK_OF_LLM_FINDING` 事件留痕；仅 CANDIDATE/INCONCLUSIVE 入选，INCONCLUSIVE 全入优先） | `OFF` | 全局 | properties / `AI_AUDIT_CROSSCHECK_MODE` | TODO-163 | ZCode | 试点批次复核结论与人工抽检一致率达标 + token 增幅 ≤20% 验证后转 `SAMPLE` 试点 | A5 试点后 |
| `ai.audit.crosscheck-sample-rate` | 参数（A5 SAMPLE 模式抽样比例，defectId 确定性哈希可复现；0=仅 INCONCLUSIVE 全入档） | `0.2` | 全局 | properties / `AI_AUDIT_CROSSCHECK_SAMPLE_RATE` | TODO-163 | ZCode | 不适用（参数非灰度） | — |
| `ai.audit.defect-view-union-patrol-enabled` | 行为开关（TODO-226/W0-3 缺陷分页视图并入入口巡检行：`GET /api/defects` 的 page 模式——分组 `getVulnerabilityPageGrouped` 与平铺 `getVulnerabilityPage` 两条路径在任务快照口径下把任务无关的 LLM 巡检行按 id 升序并入，`total` / `byType` 同口径；巡检行整批取回（量级为百、不含链路大字段），任务行重字段仍只取当页。关=仅任务行（现状：巡检行只在「入口巡检」页签与台账列表可见）。台账列表口径 `getVulnerabilitiesByFilter`（TODO-191）早已并集，不受本开关影响） | `false`（代码默认；开启时在部署 properties 置 `true`） | 全局 | properties | 入口巡检发现丢失整改（TODO-226） | ZCode | 基线项目开启后分页视图与台账列表 id 集合一致、翻页无丢重；评估后转默认 `true` | TODO-226 评测基线复跑前 |
| `ai.audit.entry-patrol.scoring-v2-enabled` | 行为开关（TODO-227/W1 入口打分修正口径 `EntryScoring`：路径变量一律算外部标识；Web 绑定形参的外部标识命名扩到 no / code / key / token / sn / ticket 与精确名 key、code、no、token、phone、mobile、email；GET 且方法名或路由含导出 / 下载 / 检索 / 列表 / 明细 / 追踪等语义的读取类入口权重 2；管理面信号补 ops、inner、internal、monitor、system、moderation、approval、review——按路由段与标识符词元精确匹配，避免 shops / options 子串误命中。只影响巡检排序，不影响任何结论；清单随下次扫描重算。基线项目静态推算：默认口径 107 个入口过门槛 3，修正口径 130 个，9 个漏巡金标准入口全部进入） | `false`（代码默认；部署 properties 置 `true` 开启） | 全局 | properties | 入口巡检发现丢失整改（TODO-227） | ZCode | 基线项目实测覆盖与成本达标后固化 | TODO-231 评测基线复跑前 |
| `ai.audit.entry-patrol.config-discovery-enabled` | 行为开关（TODO-227/W2 配置文件可发现：归档检索面 `discover_source` / `grep_source` / `search_security_config` 纳入 yml / yaml / properties / xml 条目（`ProjectArchiveSession` 进程级开关 `ArchiveConfigDiscoverySwitch` 装配）；巡检与深审用户提示词附制品配置清单段（清单为空给「制品内无配置文件」的排除性证据，`ArtifactConfigSections` 与命中缺陷轨道共用）。`verify_no_callers` 的单 token 检索与源码计数口径不变） | `false`（部署 `true`） | 全局 | properties | 入口巡检发现丢失整改（TODO-227） | ZCode | 基线项目 A2 / A4 类判定稳定后固化 | TODO-231 评测基线复跑前 |
| `ai.audit.entry-patrol.harvest-enabled` | 行为开关（TODO-228/W4-1 结论校验式收割：巡检一审 / 流程 / 情报与深审四个 runner 接入末轮收割（`setFinalTurnHarvest(true)`）与答案格式校验器（`AgentGraphRunner.setAnswerValidator`——终局为叙述体 / 截断 JSON / 工具标签时追加一次有界无工具收割，与末轮收割共用 +1 预算）；system prompt 附输出长度预算（JSON 总长 ≤1500 字符）。审计路径不传校验器，行为不变） | `false`（部署 `true`） | 全局 | properties | 入口巡检发现丢失整改（TODO-228） | ZCode | 与 `ai.audit.agent-final-turn-harvest-enabled` 合并为一个开关 | TODO-231 评测基线复跑后 |
| `ai.audit.entry-patrol.quota-pause-enabled` | 行为开关（TODO-228/W4-2 配额熔断：供应商配额耗尽类错误——含「使用上限」文案——命中后批次暂停，未启动的入口不再调用模型、不落 failed 行而记缓审（skipped 行带 `QUOTA_PAUSE` 前缀）；摘要带 `paused` / `deferred` / `pauseReason` / `resumeAt`，作业终态 `paused`，可经 `POST /api/ai-audit/entry-patrol/jobs/{id}/resume` 续跑（原批次已有终态结论的入口不重审）。配额错误识别与重置时刻解析为纯修复，不受本开关控制） | `false`（部署 `true`） | 全局 | properties | 入口巡检发现丢失整改（TODO-228） | ZCode | 熔断稳定一个版本后固化 | TODO-231 评测基线复跑后 |
| `ai.audit.entry-patrol.quota-auto-resume` | 行为开关（TODO-228/W4-2：批次因配额耗尽暂停且供应商给出重置时刻时，到点自动续跑新建作业；进程内调度，重启后由启动恢复器重新登记。未给出重置时刻时停在 paused 等手动续跑。需 `quota-pause-enabled` 同时开启） | `false`（部署 `true`） | 全局 | properties | 入口巡检发现丢失整改（TODO-228） | ZCode | 续跑稳定一个版本后固化 | TODO-231 评测基线复跑后 |
| `ai.audit.entry-patrol.skip-audited-enabled` | 行为开关（TODO-229/W5 按入口指纹增量：作业创建时记录每个入口的指纹（sha256(logicalId + 入口文件内容 + 参数画像)，存 optionsJson `entryFingerprints`，不改表）；再次自动巡检时上一批次已终态（确认 / 否决）且指纹未变的入口进跳过集不重审，复核 / 失败 / 缓审一律重审；全部入口已终态且未变时不新建作业、沿用上一批次。`POST /api/ai-audit/entry-patrol/jobs?full=true` 全量重巡绕过跳过） | `false`（部署 `true`） | 全局 | properties | 入口巡检发现丢失整改（TODO-229） | ZCode | 基线项目重扫零成本验证后固化 | TODO-231 评测基线复跑后 |
| `ai.audit.entry-patrol.root-cause-merge-enabled` | 行为开关（TODO-230/W6 控制面根因归并：输出 schema 的 `defect_components[].layer` 标注组件层级；全部组件为 control 的入口不单独落入口行，挂到一条锚在「控制面文件 + 类别」的根因发现（规则码 `entry-patrol-root`，`patrolEvidence.affectedEntries[]` 累积受影响入口，经指纹幂等通道刷新同一行）；含入口级组件的入口仍落入口发现。守门字段拆分 `object_binding` 为纯修复，不受本开关控制） | `false`（部署 `true`） | 全局 | properties | 入口巡检发现丢失整改（TODO-230） | ZCode | 归并后人工复核量下降且无入口发现丢失 | TODO-231 评测基线复跑后 |
| `ai.audit.entry-patrol.methodology-v2-enabled` | 行为开关（TODO-230/W7 方法论增量：巡检 system prompt 并入「约束完备性」（频次与重试、幂等、状态前置条件与迁移、时间窗起止边界、数值边界、往返净效应、关系与凭证绑定）与「声明式控制的实际执行路径」（代理 / 自调用 / 内部转调）两个核对维度；只写核对什么、如何输出，INV-P11 有 grep 测试约束。技能绑定的提示词同样并入） | `false`（部署 `true`） | 全局 | properties | 入口巡检发现丢失整改（TODO-230） | ZCode | 与基线对拍：未识别根因改善且 safe 误报不升、成本增幅 ≤15% 后固化 | TODO-231 评测基线复跑后 |
| `ai.audit.path-grouping.entry-anchored-enabled` | 行为开关（AVUL-SAST-00022004 复发形态整改 W1/W2：路径语义组键 root 槽位从「链首节点」锚化为「链上第一个命中入口清单的节点」，不同 Controller 入口不再折叠进同组；入口事实可得但链上无入口命中的截断链不组化（各自开会话）；`PathVerdictDeriver` 派生/P6 再对齐前比对成员与代表入口锚，不一致不派生、标 `GROUP_ENTRY_MISMATCH`（needs_review）。事实不可得（服务缺席/开关关/清单空）回落旧口径（诚实面：无事实不裁决）；关闭 = 整改前行为（组键=链首、派生不校验）） | `true` | 全局 | properties | 链路 POC 入口一致性整改（TODO-232） | ZCode | 00022004 修复后 avatar/upload 各链 POC 区分正确且会话数增幅可接受后固化删除 | 回归对拍零新增失败 + 真实库端到端复查后 |
| `ai.audit.knowledge-distill.enabled` | 行为开关（项目知识蒸馏总开关：批次审计末与入口巡检末的自动蒸馏、项目配置页「重新蒸馏」共用；非灰度。关闭后自动触发记 `KNOWLEDGE_DISTILL_SKIPPED`（原因 `DISABLED`）、手动触发返回 `accepted=false`；已入库知识不受影响，是否注入由 `ai.audit.knowledge.inject-enabled` 决定。该键早于本台账，2026-12 项目知识自动沉淀整改时补登） | `false`（`@Value` 默认）；**application 出厂 `true`**（回滚=置 `false` 或删除该行） | 全局 | properties | 项目知识自动沉淀整改（2026-12-13） | ZCode | 不适用（业务行为开关，登记为完整性） | — |
| `ai.audit.knowledge-distill.raw-answer-log-chars` | 参数（`KNOWLEDGE_DISTILL_COMPLETED` 事件 `rawAnswerHead` 保留的原始回答字符数，`0`=不记录；事件明细总量超过落库上限时先对半缩减该字段，逐条处置 `items` 不受影响） | `2000` | 全局 | properties | 同上 | ZCode | 不适用（参数非灰度） | — |
| `ai.audit.knowledge-distill.corpus-budget-chars` | 参数（蒸馏语料总预算字符数：巡检轨道保底 60%，缺陷轨道用其余；≤0 回落 30000。模块差异大的项目入不了预算时可调高，单次蒸馏 token 随之上升） | `30000` | 全局 | properties | 同上 | ZCode | 不适用（参数非灰度） | — |
| `ai.audit.knowledge.inject-enabled` | kill switch（项目知识注入：`ACTIVE` 事实段作为背景进入**控制范式**缺陷的审计提示词，事实不裁决、与调用链证据冲突以调用链为准。关闭=注入段为空，知识照常沉淀与失效，只是不再进入任何审计提示词；用于回滚与「注入是否省检索」的对照测量，整改方案 §9.2 第 4 项） | `true` | 全局 | properties | 同上 | ZCode | 对照测量完成并经人工抽检确认判定未被带偏后视为终态；异常时可单键关闭 | 不退役（常驻回退保险） |

> **已退役（2026-09-18，Dify HTTP 补码口关闭）**：`ai.audit.supplement-in-dify` /
> `ai.audit.supplement-in-dify-project-ids`。点名补码改由 `ai.audit.native-inner-supplement` 驱动进程内工具。
>
> **已退役（2026-09-12，多语言槽位全量固化）**：`ai.audit.language-spec-in-inputs` /
> `ai.audit.language-slot-project-ids`（Dify language/language_spec 槽填充灰度）与
> `ai.audit.skill-prompt-in-query` / `ai.audit.skill-prompt-project-ids`（请求级技能拼 query 灰度）
> 已删除开关并固化默认行为（槽位与请求级技能对所有项目生效）；`ai.audit.language-overrides`
> 为项目级语言强制覆盖的**业务配置**（非灰度），继续保留。见 TODO-014 交付记录。

## 4. 执行形态（M0，`codeql.runner.*`）

| 开关 | 类型 | 默认值 | 灰度范围 | 配置入口 | 引入 | 负责人 | 退役条件 | 最晚收敛 |
|---|---|---|---|---|---|---|---|---|
| `codeql.runner.mode` | 执行形态（`docker` / `local`；非法值启动失败。docker→local 自动回退默认 **关**，CQL-4） | `docker`（基础文件）/ `local`（codeql overlay） | 全局 | `CODEQL_RUNNER_MODE`；docker-compose.codeql.yml overlay | M0 遗留收口 | ZCode | codeql-runner 改造为 worker-v1 领任务（引擎分离 P3）后收敛单一路径 | M1/P3 |

## 4b. Agent 扫描能力通用性整改（TODO-095~101，`analysis.*`）

| 开关 | 类型 | 默认值 | 灰度范围 | 配置入口 | 引入 | 负责人 | 退役条件 | 最晚收敛 |
|---|---|---|---|---|---|---|---|---|
| `analysis.polyglot-fanout-enabled` | 行为开关（制品事实驱动的次语言引擎 fan-out：用户未显式指定引擎时按制品语言探测派生次引擎任务，如 PHP+web/Vue → 追加 NODE_SAST） | `true` | 全局 | properties / `ANALYSIS_POLYGLOT_FANOUT_ENABLED` | TODO-098 | ZCode | 稳定一个观察期（真实项目 fan-out 命中率与误派生率达标）后转默认 `true` 固化删除开关 | TODO-098 验收后 |
| `analysis.hygiene-rules-enabled` | 行为开关（卫生规则组第二检测面：TLS 校验关闭/弱随机/硬编码默认密钥/cookie 属性/调试开启，全引擎执行） | `true` | 全局 | properties / `ANALYSIS_HYGIENE_RULES_ENABLED` | TODO-099 | ZCode | 规则误报率经真实项目观测达标后转默认 `true` 固化删除开关 | TODO-099 验收后 |
| `analysis.worker-chain-evidence.enabled` | 行为开关（多语言链证据总闸：C#/Node/Go finding 走 `worker-call-graph/v2` 信封落 `vulnerability.call_graph` 并经 `WorkerChainAdapter` 进 `audit_chain`；关闭=回落现状：C#/Node 无链、Go 走 finding.chains 快照，行为等价） | `true`（2026-10-20 三语言真实靶场灰度通过后翻转：Go 115 链/C# 8 链/Node 11 链落库、entry/paths/体积门禁达标；precision 基线对拍待 TODO-076 基线跑通后补录） | 全局 | properties / `ANALYSIS_WORKER_CHAIN_EVIDENCE_ENABLED` | 多语言链证据方案 PR-1 | ZCode | 稳定一个观察期（真实项目有链率/坏链率/体积趋势）后删除开关固化行为 | 方案 §12.3 |
| `analysis.csharp-chain-evidence.enabled` | 行为开关（C# 分语言灰度，总闸关闭时无效） | `true`（随总闸翻转，灰度已验证） | 全局 | properties / `ANALYSIS_CSHARP_CHAIN_EVIDENCE_ENABLED` | 多语言链证据方案 PR-3 | ZCode | 同总闸口径 | 同总闸 |
| `analysis.node-chain-evidence.enabled` | 行为开关（Node 分语言灰度，总闸关闭时无效） | `true`（随总闸翻转，灰度已验证） | 全局 | properties / `ANALYSIS_NODE_CHAIN_EVIDENCE_ENABLED` | 多语言链证据方案 PR-4 | ZCode | 同总闸口径（Node 最后开：路径噪声与 sanitizer 保守降级需更多观察） | 同总闸 |
| `analysis.go-chain-evidence.enabled` | 行为开关（Go 分语言灰度，总闸关闭时无效；含单节点同帧链补齐与 entry sourceKind 映射） | `true`（随总闸翻转，灰度已验证） | 全局 | properties / `ANALYSIS_GO_CHAIN_EVIDENCE_ENABLED` | 多语言链证据方案 PR-5 | ZCode | 同总闸口径（Go 最先开：改动最小，先验证数据面） | 同总闸 |

## 4c. 链融合硬化与启用（TODO-153，`ai.audit.chain-*`，ChainFusionSettings）

> 方案见 `outputs/链融合硬化与启用开发方案-2026-10-20.md`（terminal 口径身份/自证审计/同源 cap/三模式）。

| 开关 | 类型 | 默认值 | 灰度范围 | 配置入口 | 引入 | 负责人 | 退役条件 | 最晚收敛 |
|---|---|---|---|---|---|---|---|---|
| `ai.audit.chain-frontier-prescan-enabled` | 行为开关（TODO-172 断点前沿调用点预扫描：ENFORCE 注入时对 frontier 断点多方法名共享一次全库遍历，行尾只注计数不注明细——zeroHit 可径直作不可达证据引用、命中计数按需 verify_no_callers 展开；关闭回退无预扫标注。仅在 chain-fusion-mode=ENFORCE 时实际生效） | `true` | 全局 | properties / `AI_AUDIT_CHAIN_FRONTIER_PRESCAN_ENABLED` | TODO-172 | ZCode | zeroHit 对拍数据积累后评估接入证据护栏免复核判定，护栏放行口径稳定后与护栏合并 | 护栏接入后 |
| `ai.audit.chain-frontier-prescan-budget-ms` | 调参（预扫描耗时观测预算毫秒；超预算记 `FRONTIER_PRESCAN` 事件 overBudget=true，不硬中断单次遍历） | `5000` | 全局 | properties / `AI_AUDIT_CHAIN_FRONTIER_PRESCAN_BUDGET_MS` | TODO-172 | ZCode | 不适用 | — |
| `ai.audit.chain-fusion-mode` | 行为开关（链融合模式 OFF/SHADOW/ENFORCE：SHADOW 只观测不注入——枚举+对拍照常执行并记 `CHAIN_FUSION_SHADOW_OBSERVED`，结论零影响；ENFORCE 注入+校验+repair+verdict；未配置时按旧开关推导） | `SHADOW` | 全局 | properties / `AI_AUDIT_CHAIN_FUSION_MODE` | TODO-153 PR-D | ZCode | ENFORCE 稳定一个观察期（shadow 对拍 missing 归零/诊断端点数据吻合）后收敛 | ENFORCE 稳定后 |
| `ai.audit.chain-fusion.shadow-max-defects-per-batch` | 调参（SHADOW 批内观察上限，超限跳过不记事件） | `200` | 全局 | properties / `AI_AUDIT_CHAIN_FUSION_SHADOW_MAX_DEFECTS_PER_BATCH` | TODO-153 PR-D | ZCode | 不适用 | — |
| `ai.audit.chain-fusion.shadow-sample-rate` | 调参（SHADOW 采样率 0~1） | `1.0` | 全局 | properties / `AI_AUDIT_CHAIN_FUSION_SHADOW_SAMPLE_RATE` | TODO-153 PR-D | ZCode | 不适用 | — |
| `ai.audit.chain-contract-enabled` | 行为开关（**deprecated**，TODO-153：链级输出契约旧总闸；仅当 `chain-fusion-mode` 未配置时生效——true→ENFORCE，否则 OFF） | `false` | 全局 | properties / `AI_AUDIT_CHAIN_CONTRACT_ENABLED` | TODO-070 | ZCode | ENFORCE 稳定后随 PR-F 清理删除 | ENFORCE 稳定后 |
| `ai.audit.chain-enum-source` | 行为开关（期望链源 INJECT/GRAPH；GRAPH 走图枚举+自证审计，邻接缺席自动降级 INJECT） | `INJECT` | 全局 | properties / `AI_AUDIT_CHAIN_ENUM_SOURCE` | TODO-073 | ZCode | GRAPH 试点烘焙（通过率/成本增幅 ≤30%）后评估转默认 GRAPH | TODO-073 残留 |
| `ai.audit.chain-inject-max` | 调参（单 finding 注入链上限；注入/校验/repair 同源 cap，截断记 `CHAIN_CONTRACT_TRUNCATED`） | `40` | 全局 | properties | TODO-070/TODO-153 PR-C | ZCode | 不适用 | — |
| `ai.audit.chain-contract-repair-rounds` | 调参（repair 轮上限，0 关闭） | `1` | 全局 | properties | TODO-070 | ZCode | 不适用 | — |

## 5. 运维告警（P2 告警接线，`ops.alert.*`，AlertProperties）

> 方案见 `AICodeaudit/P2告警接线落地方案.md`；阈值初值随微服务方案 §5.11 一并修订。
> 告警外发复用 webhook 通道（`ops.alert.triggered`/`ops.alert.resolved`，系统级端点订阅）。

| 开关 | 类型 | 默认值 | 灰度范围 | 配置入口 | 引入 | 负责人 | 退役条件 | 最晚收敛 |
|---|---|---|---|---|---|---|---|---|
| `ops.alert.enabled` | 增强（告警评估总开关，含三规则调度与记录清理） | `true` | 全局 | properties / `OPS_ALERT_ENABLED` | P2 告警接线 | ZCode | 接入 Prometheus 告警后随 §5.11 阈值修订评估收敛 | 待定 |
| `ops.alert.fallback-rate.enabled` | 增强（R1 fallback 率：1h 窗口 >5% 按引擎告警） | `true` | 全局 | properties / `OPS_ALERT_FALLBACK_RATE_ENABLED` | P2 告警接线 | ZCode | 同上 | 待定 |
| `ops.alert.engine-load.enabled` | 增强（R2 引擎队列深度：>75% 容量持续 10min 按实例告警，心跳 15s 近似决策 D1） | `true` | 全局 | properties / `OPS_ALERT_ENGINE_LOAD_ENABLED` | P2 告警接线 | ZCode | worker `/worker/v1/metrics` 上线后切数据源并评估收敛 | P2-放量翻转后 |
| `ops.alert.engine-offline.enabled` | 增强（R3 引擎离线：HEARTBEAT_TIMEOUT 即 critical；GRACEFUL_SHUTDOWN 只记表不外发） | `true` | 全局 | properties / `OPS_ALERT_ENGINE_OFFLINE_ENABLED` | P2 告警接线 | ZCode | 同上 | 待定 |
| `ops.alert.codestore-import.enabled` | 增强（R4 内容库导入失败：code_store_import_state FAILED 即 warning，回灌 READY 即恢复；TODO-128——endpoint 跨环境固化曾致导入静默失败一个月） | `true` | 全局 | properties / `OPS_ALERT_CODESTORE_IMPORT_ENABLED` | TODO-128 内容库连通性修复 | ZCode | 不适用（事实性状态告警） | — |

## 6. 增量重扫常态化（T2-10/TODO-148-149，`scan.incremental.*`，IncrementalScanProperties）

| 开关 | 类型 | 默认值 | 灰度范围 | 配置入口 | 引入 | 负责人 | 退役条件 | 最晚收敛 |
|---|---|---|---|---|---|---|---|---|
| `scan.incremental.enabled` | kill switch（全局强制全量，压过项目默认/任务显式 incremental，含 IDENTICAL 复用快路径） | `true` | 全局 | properties / `SCAN_INCREMENTAL_ENABLED` | TODO-149 常态化收口 | ZCode | 增量影响面精度（caller/callee 深度）经真实流量对拍稳定后视为终态；异常时可单键回退全量 | 不退役（常驻回退保险） |
| `scan.incremental.max-changed-files-for-incremental` | 安全阈值（变更文件数超限回退全量） | `150` | 全局 | properties | 既有 | — | 不适用 | — |
| `scan.incremental.max-change-ratio-for-incremental` | 安全阈值（变更占比超限回退全量） | `0.35` | 全局 | properties | 既有 | — | 不适用 | — |
| `scan.incremental.identical-artifact-fast-path` | 快路径（制品 sha 与基线一致直接复用结果） | `true` | 全局 | properties | 既有 | — | 不适用 | — |

常态化语义（TODO-149 锁定）：首扫恒全量；首扫成功后项目默认写入 `incremental`
（`ProjectScanModeService.onScanSucceeded`）；优先级 = 任务显式 > 首扫全量 > 项目配置 >
全局。kill switch 为单点强制层，位于 IncrementalScanPlanner 所有增量逻辑之前，
回退原因落 plan.reason（含 "kill switch" 标识，供基线对拍区分显式 full 请求）。

## 6b. 漏洞台账生命周期（TODO-235，`finding.*`，FindingRegistryProperties）与结果体验重做（TODO-238）

| 开关 | 类型 | 默认值 | 灰度范围 | 配置入口 | 引入 | 负责人 | 退役条件 | 最晚收敛 |
|---|---|---|---|---|---|---|---|---|
| `finding.lifecycle-guards-enabled` | kill switch（缺席推断前的可比性守卫：本次须为分支/引擎族内最新的正式扫描、扫描范围指纹与上一可比任务一致、制品不同；关闭=回到只看引擎/分支/完整性的口径。再现重开不受影响） | `true` | 全局 | properties | TODO-235 台账生命周期闭环 | ZCode | 守卫在真实流量上验证一个版本周期、无误伤后视为终态；异常时可单键回到旧口径 | 不退役（常驻回退保险） |
| `finding.auto-verify-strong-evidence` | 增强（缺席且证据强——落点文件已删除/依赖包已移除——直接确认为 fixed，不进人工复核；其余证据仍走 auto-close-review-required / auto-verify-fixed-after-absent-scans） | `true` | 全局 | properties | TODO-235 台账生命周期闭环 | ZCode | 强证据自动确认经人工抽检核对无偏差后视为终态 | 待定 |
| `finding.risk-acceptance-default-days` | 参数（结果体验重做 §8.1 Q4：风险接受默认到期天数。只随 `GET …/ops-metrics` 的 `policy.riskAcceptanceDefaultDays` 下发给前端做到期日默认值，后端不据此代填到期时间——到期时间只存用户提交的值，未填的风险接受永不到期） | `90` | 全局 | properties（`FINDING_RISKACCEPTANCEDEFAULTDAYS`） | 漏洞结果体验重做（TODO-238） | ZCode | 不适用（参数非灰度） | — |
| `finding.risk-acceptance-expire-cron` | 定时任务 cron（风险接受到期重开 `FindingRiskAcceptanceExpiryScheduler`：每天把 `status=risk_accepted` 且 `statusExpiresAt < now` 的台账经标准状态流转重开为 open——流水 `status_change`、备注「风险接受已到期」、清空 resolutionType、发布 finding.status_changed。默认 03:30，早于 08:00 的 SLA 逾期扫描。只重开风险接受；`ignored` 的到期只存储不重开。**置 `-` 即停用**（Spring CRON_DISABLED）） | `0 30 3 * * ?` | 全局 | properties（`FINDING_RISKACCEPTANCEEXPIRECRON`） | 漏洞结果体验重做（TODO-238） | ZCode | 不适用（定时任务非灰度；回填过一次存量到期条目后可评估收敛到 SLA 扫描同一任务） | — |
| `finding.server-authorization-enabled` | kill switch（台账处置写接口的服务端权限校验 `FindingAuthorization`：状态/严重度/指派/评论/批量/采纳建议/复核/不认同 AI/提交复测与 `PUT\|PATCH /api/vulnerabilities/{id}/status` 要求 `ROLE_SUPER_ADMIN` 或 `perm:vulnerability:update_status`；`DELETE /api/vulnerabilities/{id}` 要求 `ROLE_SUPER_ADMIN` 或 `perm:vulnerability:delete` 且拒绝已关联台账的行（409）。读接口不受影响。**关闭 = 回到只要求登录的旧行为**，仅作应急回退；关闭后处置写接口对任何登录用户开放，等同 2026-12 之前的状态） | `true` | 全局 | properties（`FINDING_SERVERAUTHORIZATIONENABLED`） | 漏洞结果体验重做（TODO-238，设计文档 §8.2 登记的 P1 缺口） | ZCode | 默认角色权限经一个版本周期核对无「该处置却 403」后视为终态 | 不退役（常驻回退保险） |

存量说明：`FindingRegistryProperties` 的其余布尔项（registry-enabled、merge-on-persist、regression-reopen-on-fixed、
regression-reopen-false-positive、auto-close-enabled、backfill-on-startup、auto-close-review-required、
ai-auto-apply-suggestion）早于本台账且未登记，`FeatureFlagsRegistryTest` 也未把该类纳入校验；TODO-235 只登记新增的两项，不扩大范围。
2026-12 结果体验重做（TODO-238）另行登记 `finding.risk-acceptance-default-days`、`finding.risk-acceptance-expire-cron`、`finding.server-authorization-enabled` 三项。

## 7. 边界说明（不属于本台账）

- **项目级业务配置**（存数据库项目设置，由 platform-core 管理）：`ai_audit_confidence_threshold`（TODO-008）、
  批量模板等——走项目配置变更审计，不走部署开关治理。
- **纯调参配置**（超时、线程池、TTL，如 `pollTimeoutMillis`、`dedupTtlSeconds`、`leaseMillis`、`leaseRecoveryIntervalMillis`、`ai.audit.supplement-token-ttl-seconds`）：
  非开关，不登记；改动走正常代码评审。
- **worker 连接参数**（endpoint/apiKey/authHeaderName）：属凭据/寻址，按 TODO-003 凭据治理，不登记。
