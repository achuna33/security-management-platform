# AICodeaudit 后续开发目标

> 基于当前系统定位与代码/文档现状整理，作为后续迭代的优先级参考。  
> 系统定位：**SAST（内置 + CodeQL）→ 调用图/污点分析 → 自建 Agent（直连模型供应商）审计 + 项目内本地 RAG 索引** 的一体化 AI 代码审计平台。

**相关文档**

- [扫描引擎专项能力增强：问题台账（2026-09-20）](scan-engine-capability-enhancement-issues.md)（引擎能力声明 / Inspect / 各语言开放残留；可执行入口 `TODO-030`）
- [开发计划（能力差距与分阶段路线）](development-plan.md)
- [CI 集成开发计划](../plan/ci-integration-plan.md)（`plan/`）
- [代码审计全流程](code-audit-full-flow.md)
- [AI 审计现有流程](ai-audit-current-flow.md)
- [RAG 知识库缺口能力](rag-kb-missing-capabilities.md)
- [CodeQL 集成现状](codeql-integration-status.md)
- [缺陷审计目录树 UX 优化计划](defect-audit-directory-tree-ux-optimization-plan.md)

**文档维护**：完成功能后在对应条目标记状态；大项完成后更新「整体进度」小节。

**待办完成即更新台账（强制）**：任务达到验收标准后，必须同步更新仓库根目录 `TODO.md`：改状态、写完成内容与验证结果、追加「提交记录」。只合代码不回写台账视为未完成。详见仓库根 `CONTRIBUTING.md`。

---

## 整体进度

| 阶段 | 主题 | 状态 |
|------|------|------|
| P0 | 体验与可信度 | 进行中（缺陷审计目录树 UX 已完成；Java 默认引擎 P0 可信度已交付；Inspect/能力诚实度见 TODO-030） |
| P1 | 平台价值（治理与编排） | 未开始 |
| P2 | 生态与规模化 | 未开始 |

---

## 一、产品链路：从「三段式工具」到「一条流水线」

**背景**：SAST、知识库、AI 判定目前无自动串联，用户需在「代码审计 → AI 审计 → 缺陷审计」间手动跳转（见 [code-audit-full-flow.md](code-audit-full-flow.md)）。

| ID | 目标 | 交付物 | 优先级 | 状态 |
|----|------|--------|--------|------|
| FLOW-1 | 自动化审计成功后可选/默认触发 RAG 构建 | 项目级配置项；编排服务或扩展现有 `auto-audit` 回调 | P1 | 未开始 |
| FLOW-2 | 统一「一键审计」编排 | 上传校验 → SAST →（可选）RAG → 批量 AI 判定；单一任务 ID + 阶段进度 | P1 | 未开始 |
| FLOW-3 | 修正「开始审计」仅跳转、不执行 SAST 的行为 | `SystemProjects` 等入口与编排对齐，避免用户误解 | P1 | 未开始 |
| FLOW-4 | 仪表盘接入真实数据 | 替换占位统计；展示任务成功率、高危未修复、RAG 状态、最近扫描 | P2 | 未开始 |

**验收标准**

- 新项目从配置到获得 AI 复核结果，可在单一流程内完成（或明确分步但有一键入口）。
- 仪表盘指标与后端 API 一致，无硬编码假数据。

---

## 二、AI / RAG 质量：核心竞争力

**背景**：详见 [rag-kb-missing-capabilities.md](rag-kb-missing-capabilities.md)。

| ID | 目标 | 交付物 | 优先级 | 状态 |
|----|------|--------|--------|------|
| RAG-1 | 章节级证据片段注入 | 检索/生成时附带可引用代码或配置正文，不仅路径 | P0 | 未开始 |
| RAG-2 | 结构化输出契约 | 固定模板：结论 / 证据 / 不确定项 / 边界条件 | P0 | 未开始 |
| RAG-3 | 生成后质量门禁 | 引用覆盖率、关键字段完整性、跨章节一致性校验 | P0 | 未开始 |
| RAG-4 | 术语与实体标准化 | 模块名、服务名、配置项别名映射表 | P1 | 未开始 |
| RAG-5 | 增量 RAG 更新 | 变更感知 → 仅重建受影响章节 | P1 | 未开始 |
| RAG-6 | 全局复核流程 | 多章节生成后的最终对齐与矛盾检测 | P1 | 未开始 |
| RAG-7 | RAG 质量可观测指标 | 证据密度、无证据断言率、章节稳定度、重建漂移率 | P2 | 未开始 |
| RAG-8 | 人工校审闭环 | 人审反馈 → 提示词/规则更新机制 | P2 | 未开始 |
| RAG-9 | MD 审计报告产品化 | 基于 `AuditReport`：前端预览、历史版本、与漏洞列表联动导出 | P1 | 未开始 |

**验收标准**

- 随机抽检章节，结论均能找到对应代码/配置片段支撑。
- 同项目两次全量重建，核心术语与模块边界一致率可度量。

---

## 三、漏洞治理闭环

**背景**：P0 任务调度等已在 [development-plan.md](development-plan.md) 中标记完成；P1 治理能力是平台化关键差距。

| ID | 目标 | 交付物 | 优先级 | 状态 |
|----|------|--------|--------|------|
| GOV-1 | 扫描版本基线与差异分析 | 同项目多版本对比：新增 / 已修复 / 重开 | P1 | 后端已完成（TODO-235：任务-台账出现记录提供可信基线、修复证据分级、生命周期状态机闭合、门禁基线口径）；版本对比界面未做 |
| GOV-2 | 误报管理 | 标记原因、处理人、到期时间；列表过滤与统计 | P1 | 未开始 |
| GOV-3 | 风险接受流程 | 审批记录 + 到期复检提醒 | P1 | 未开始 |
| GOV-4 | 规则版本化与快照 | 规则包版本、回滚；扫描时记录启用规则集快照 | P1 | 未开始 |
| GOV-5 | CI/CD 集成 | API：触发扫描、查询结果、门禁判定 | P2 | 未开始（详见 [CI 集成开发计划](../plan/ci-integration-plan.md) Phase 1–2） |
| GOV-6 | Webhook 通知 | 扫描成功/失败、发现高危等事件推送 | P2 | 界面已设计（系统设置 → Webhook 通知标签，后端未实现；详见 [CI 集成开发计划](../plan/ci-integration-plan.md) CI-7） |

**验收标准**

- 两次扫描后可导出 diff 报告，研发可回答「本次新增/修复了多少」。
- 误报与风险接受全流程有操作人与时间戳，可审计追溯。

---

## 四、静态分析引擎：可信度与可运维

**背景**：2026-09-20 对照代码，各语言已能路由并产出 finding。Java 默认引擎 P0（规则隔离、完整性状态、Finding 判定、v1 基线）已由 TODO-020～026 交付。当前专项缺口见 [扫描引擎专项能力增强：问题台账](scan-engine-capability-enhancement-issues.md)，可执行入口 **TODO-030**。明细编号（E/J/L/O）以问题台账为准，本文只保留目标级 ID。

实现顺序（与问题台账一致，一次只认领一切片）：

```text
S1 Inspect 契约与能力位 → S2 Java 默认引擎正确性残留 → S3 单语言加深 / CodeQL 治理
```

禁止宣称未实现的高精度；降级、截断、worker 不可用必须对用户可见。

### 4.1 Java 默认引擎（INTERNAL / INTERNAL_FAST）

| ID | 目标 | 交付物 | 优先级 | 状态 | 台账 |
|----|------|--------|--------|------|------|
| ENG-1 | 调用图可用且可诊断 | AST 默认调用图、混合制品补边、增量影响面；高精度 points-to 图不在已交付范围 | P0 | **部分完成**（基线已交付；无 SSA/points-to） | J-01 |
| ENG-2 | 调用链置信度标注 | 传给审计 Agent 的 `call_graph` 带来源与置信度字段 | P1 | 未开始 | — |
| ENG-3 | 污点结论可信 | 全参回退不得 PROVEN、sanitizer 行序、截断可见、生命周期有界缓存已交付；剩余：CFG 支配/别名、非 Web 假定源、断点续扫、框架扩包 | P0 | **部分完成** | J-01～J-05、O-03、O-04 |
| ENG-3a | 补齐 V2 污点语义 | 字段/集合别名不得假 PROVEN；无完整 SSA/CFG | P0 | **部分完成**（TODO-031） | J-01 |
| ENG-3b | 已识别非 Web 入口可 PROVEN | 包命中与 WebFlux/JPA/Security 不得 ASSUMED；假定源继续不得 PROVEN | P0 | **已完成**（TODO-031） | J-02 |
| ENG-3c | 截断后续扫 | `TaintQueryResumeCursor`；PARTIAL + 未分析数量 | P1 | **部分完成**（TODO-031） | J-03 |
| ENG-3d | 框架模型扩包 | WebFlux + JPA/Hibernate + Spring Security（包 1.3.0） | P1 | **已完成**（TODO-031） | J-04 |

参考：[default-engine-hardening-todo.md](default-engine-hardening-todo.md)（P0 已勾完；P1-03/04 残留与上表对应）。

### 4.2 Inspect 与能力诚实度（TODO-030 S1，当前最高优先）

| ID | 目标 | 交付物 | 优先级 | 状态 | 台账 |
|----|------|--------|--------|------|------|
| ENG-4 | Inspect SPI 契约落地 | 非空 `language-analysis-inspect-spi-design.md`；语言 × Tab × 降级语义；与 `LanguageInspectServiceTest` 对齐 | P0 | **已完成**（TODO-030 S1） | E-01 |
| ENG-5 | 前端 Tab 以 Server `supportedTabs` 为准 | `CodeAuditPage` 对 java/go/php/js/csharp 均消费 inspect；兜底不得宽于声明 | P0 | **已完成**（TODO-030 S1；浏览器实机未跑） | E-02、E-03 |
| ENG-6 | Java 交互分析路径诚实 | 归档内 `.java` 明确失败/不拉 CPG；JVM 门面标注 `source=server-jvm-facade` | P0 | **部分完成**（归档诚实已做；迁 worker 未做） | E-04、E-05 |
| ENG-7 | 缺 inspect 的语言关掉 Tab | Go 无语法树/CPG、JS/C# 无 worker inspect 时 Tab=false + 原因 | P0 | **已完成**（TODO-030 S1） | E-06 |
| ENG-8 | `capabilities()` 不过宣称 | C#/Node `frameworkModels=false`（无模型包健康检查） | P0 | **已完成**（TODO-030 S1；PHP/CodeQL 静态 true 未改） | E-07 |

### 4.3 多语言 worker（TODO-030 S3）

| ID | 目标 | 交付物 | 优先级 | 状态 | 台账 |
|----|------|--------|--------|------|------|
| ENG-9 | JAVA_DEEP 能力与 worker 一致 | 无 points-to/增量/混合制品不得宣称；降级不得显示 JAVA_DEEP 成功 | P1 | **部分完成**（fieldSensitive 对齐已交付） | L-JAVA-DEEP |
| ENG-10 | GO_DEEP 保持 AST_HEURISTIC 诚实 | detector 回退带 `degradedReason`；SSA 另立切片 | P1 | 进行中（级别已声明） | L-GO |
| ENG-11 | PHP 生产认证 | 增量 vs 全量 graph-diff 脚本；10 万行查询 p95；HTTP 为独立部署默认或文档写明出厂 CLI | P1 | 未开始（内核已落地） | L-PHP |
| ENG-12 | NODE 过程间 sanitizer 诚实 | 不宣称 Express 中间件跨函数改 `req`；缺 inspect 则关 Tab | P1 | **部分完成**（M0 路由已接入） | L-NODE |
| ENG-13 | C# 去掉双污点引擎 | 源码路径不得 `CompilationTaintEngine` 与行级 `TaintEngine` 双跑重复 PROVEN | P0 | 未开始（编排已接入） | L-CSHARP |
| ENG-14 | 语言 worker HTTP 与出厂叙事一致 | overlay 开/关/回滚文档；出厂值不再暗示「分布式主路径已开」 | P1 | 未开始（php/node/csharp/java-deep HTTP 出厂关） | O-01 |

### 4.4 CodeQL

| ID | 目标 | 交付物 | 优先级 | 状态 | 台账 |
|----|------|--------|--------|------|------|
| CQL-1 | 临时目录清理闭环 | `CodeQlEngine` 扫描后可靠删除工作目录 | P1 | 部分完成（TODO-036：`CodeQlWorkDirs` 关闭 walk） | L-CODEQL |
| CQL-2 | 异步任务队列 | CodeQL 脱离 HTTP 同步链路，接入统一任务状态机 | P1 | 部分完成（TODO-037：submit→SAST_RULE 池，collect 等待） | L-CODEQL |
| CQL-3 | 项目级并发与资源闸门 | 与现有任务幂等/互斥策略对齐 | P1 | 部分完成（TODO-038：同项目互斥 + requiresSastPermit） | L-CODEQL |
| CQL-4 | 引擎配置严格校验 | 减少 silent fallback，错误配置明确 4xx + 提示 | P2 | 部分完成（TODO-039：mode/cli 校验 + 默认关闭 autoFallback） | L-CODEQL |
| CQL-5 | 产品口径诚实 | capabilities 仅 java/go 且 `callGraph=false`；UI 不得当 PHP/JS/C# 默认引擎；或完成清理/队列后再提升口径 | P2 | 部分完成（TODO-036：capabilities 诚实；UI 本就非 PHP/JS/C# 默认） | L-CODEQL |

**验收标准**

- S1：代码审计页 Tab 与 `supportedTabs` 一致；缺能力为 false + 原因；无 200 空成功冒充已分析。
- S2：Java 默认引擎变更有 fixture；假定源不得 PROVEN；截断/续扫数量对用户可见。
- S3：单语言切片不扩大范围；C# 无双引擎重复 finding。
- CodeQL：连续压测无临时目录堆积；大项目扫描不阻塞 Web 请求线程——在 CQL-1/2 完成前不得宣传已满足。
- hit-defects 使用的调用链误连率下降——依赖 ENG-1 残留与 ENG-2，未完成前不作为本专项关门条件。

---

## 五、缺陷审计体验（主战场）

**背景**：详见 [defect-audit-directory-tree-ux-optimization-plan.md](defect-audit-directory-tree-ux-optimization-plan.md)。

| ID | 目标 | 交付物 | 优先级 | 状态 |
|----|------|--------|--------|------|
| UX-1 | 目录单击展开/折叠 | 目录标题点击即展开，与「选中加载」语义分离 | P0 | 已完成 |
| UX-2 | 路径搜索与面包屑 | 深层 JAR 包快速定位 | P0 | 已完成 |
| UX-3 | 记住上次展开路径 | 按项目 localStorage 持久化展开态与上次文件 | P1 | 已完成 |
| UX-4 | 文件选中请求防抖/合并 | 220ms 防抖 + 序号取消陈旧请求；批量 quiet 加载 | P1 | 已完成 |

**验收标准**

- 典型深层包路径到达目标文件的平均点击次数下降（可做前后对比录屏或埋点）。

---

## 六、AI 会话一致性

**背景**：目标为「一项目一 session（`projectId + scene`）」；需与 [ai-audit-current-flow.md](ai-audit-current-flow.md) 文档及实现统一。

| ID | 目标 | 交付物 | 优先级 | 状态 |
|----|------|--------|--------|------|
| AI-1 | 会话主键统一为 `projectId + scene` | `audit_chat` / `defect_audit` 分 scene；DB 唯一约束 | P0 | 部分完成（见 task_plan 会话十三） |
| AI-2 | DB 为 conversationId 唯一真相来源 | 启动预热；弱化内存 map 依赖 | P0 | 部分完成 |
| AI-3 | 前端不再依赖不稳定 userId / 随机 sessionId | 各入口传参对齐 | P0 | 未开始 |
| AI-4 | 更新 ai-audit-current-flow 文档 | 与实现一致 | P1 | 未开始 |

**验收标准**

- 服务重启后同项目同场景对话可续接；不会出现每次请求新建 session。

---

## 七、平台化、可观测与部署

| ID | 目标 | 交付物 | 优先级 | 状态 |
|----|------|--------|--------|------|
| PLAT-1 | RBAC 端到端生效 | `schema.sql` 角色/菜单/权限与 Security、前端菜单联动 | P2 | 未开始 |
| PLAT-2 | 操作审计日志查询 | 敏感操作（授权变更、删除知识库等）可检索 | P2 | 未开始 |
| PLAT-3 | 统一运营指标 | 任务耗时、失败原因分布、RAG 索引构建成功率、模型调用延迟 | P2 | 未开始 |
| PLAT-4 | docker-compose 可移植化 | Compose 中的路径/端口参数改为相对路径或环境变量（已无 Dify include）；更新 [docker.md](docker.md) | P1 | 未开始 |
| PLAT-5 | CodeQL docker.sock 安全与配额 | 文档化风险；生产建议隔离执行环境 | P2 | 未开始 |
| PLAT-6 | 重型组件部署 profile | MySQL + Neo4j + CodeQL 分 profile 或拆分部署指南 | P2 | 未开始 |
| PLAT-7 | 引擎插件 SPI | `StaticAnalysisEngine` + capabilities/submit/collect；健康检查与 Inspect 对齐 | P2 | **部分完成**（接缝已有；Inspect/能力位诚实度走 ENG-4～ENG-8） |
| PLAT-8 | 多语言扩展 | Go/PHP/JS/C# 引擎码已接入编排；深化与认证见 §4.3，不按「尚无首期语言」重做 | P2 | **部分完成** |

---

## 八、推荐排期（约 4–8 周）

### 第 1–2 周（P0：体验 + 引擎诚实度）

1. UX-1 ~ UX-4：缺陷审计目录树（**已完成**，勿重开）  
2. ENG-4 ~ ENG-8：Inspect 契约与能力位（TODO-030 S1，引擎专项第一刀）  
3. RAG-1 ~ RAG-3：证据片段、输出模板、质量门禁（与引擎切片并行、不同负责人）  
4. AI-3：前端会话传参对齐  

### 第 3–4 周（P0 引擎正确性 + P1 平台价值）

5. ENG-3a / ENG-3b：Java 污点语义与非 Web 入口（TODO-030 S2）  
6. ENG-13：C# 双引擎去重（可与 S2 并行，勿与 TODO-029 混提交）  
7. GOV-1 ~ GOV-2：版本 diff + 误报最小闭环  
8. FLOW-2：一键审计编排  

### 第 5–8 周（P1 延续 + P2 铺路）

9. ENG-3c / ENG-3d、ENG-11 PHP 认证、ENG-14 worker HTTP 叙事  
10. CQL-1 ~ CQL-2 与 CQL-5（先诚实口径，再清理/异步）  
11. GOV-3 ~ GOV-4、FLOW-1/3/4、RAG-9  
12. PLAT-4、GOV-5 ~ GOV-6（CI/Webhook）  
13. PLAT-1 ~ PLAT-3（RBAC 与可观测）  

---

## 九、原则（开发过程约束）

1. **先稳定性与一致性，再高级可视化**（与 [development-plan.md](development-plan.md) 一致）。  
2. **AI 输入质量优先**：调用图/RAG 质量直接决定 AI 输出可信度。  
3. **功能上线三件套**：灰度开关 + 回滚方案 + 可度量验收指标。  
4. **文档同步**：接口、数据字典、运维手册、用户操作指南随功能更新。  

---

## 十、任务导入模板（Jira/Linear 等）

每个子任务建议包含：

- **背景与目标**（链到本文档 ID，如 `RAG-1`）  
- **接口 / 表结构变更**  
- **兼容与回滚方案**  
- **验收标准**（功能 + 性能 + 安全）  
- **风险与依赖**  

---

## 修订记录

| 日期 | 说明 |
|------|------|
| 2026-09-20 | TODO-030 S1：ENG-4/5/7/8 已完成；ENG-6 部分完成（归档 .java 诚实，未迁 worker） |
| 2026-09-20 | §4 按问题台账重写：ENG-1/3 改为部分完成；新增 ENG-3a～3d、ENG-4～14、CQL-5；排期第一刀改为 Inspect；PLAT-7/8 改为部分完成 |
| 2026-05-19 | 初版：由系统定位优化分析整理为开发目标文档 |
