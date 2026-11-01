# 更新日志（Changelog）

月度版本迭代记录。版本号 `vYYYY.MM`（日历版本），月内补丁递增 `vYYYY.MM.N`；
每个版本对应一个 git tag 与 GitHub Release。条目按「用户可感知的变化」组织，
开发细节见 `TODO.md` 台账与对应设计方案文档。

## v2026.10（首个月度版本，进行中）

> 2026-10 起 adopted 月度迭代；此前工作（2026-09 及更早）见 git 历史与 TODO.md。

### AI 审计与对话

- **轨道①控制面发现**（2026-11-01）：`CallChainCodeExtractor.discoverControlPlaneFrames`——认证类发现（AUTH_BYPASS/IDOR/LOGIC 等）在调用方搜索前，先扫描归档中含 SecurityConfig/Interceptor/Filter 关键词的文件（文件名匹配 + 13 个安全配置关键词扫描），将控制面源码作为帧注入 AI prompt。与范式路由（告诉 AI「问鉴权存不存在」）配合：范式给了问题，控制面给了答案的物理证据。实测 #107：22 条 ControlPlane 日志确认触发，**复核 8→7、否定恢复 0→1、确定率 59%→70%**。五轮修复总提升：确认 13→15 (+15%)、否定 0→1、复核 8→7 (-12.5%)。


- **审计范式路由**（用户核心洞察「认证与逻辑漏洞没有 sink」，2026-11-01）：认证/越权/逻辑类漏洞是「控制缺失型」——不存在危险函数调用（sink），污点三段论（source→sink→sanitizer）结构性不适用。此前轨道①对 ALL 类型统一用污点范式 → AI 的 taint_source_ok/reaches_sink_ok 恒为 None → 永远复核。新增范式路由：`AuditPromptBuilder` 检测发现类型属于 AUTH_BYPASS/IDOR/BUSINESS_LOGIC/WEAK_PASSWORD/SESSION_FIXATION/SENSITIVE_DATA_EXPOSURE/INFORMATION_LEAK 时，追加「控制存在性范式切换」指令——用三问（authz_present/ownership_binding/client_trust_violation）替代污点三段论。实测 #107：确认 14→15（+1）。范式路由是正确方向，但 AI 回答控制存在性问题仍需跨文件上下文——与轨道②的突破路径一致（范式+信息=判定力）。


- **双轨结论传播**（2026-11-01）：`CrossStreamMergeService.mergeProject` 合流时，若巡检（LLM）行已确认且 SAST/HYBRID 主行是复核或空，传播巡检确认结论到主行（标注「双轨合流：SAST 与巡检同 sink 收敛」）。实测 3 项目（#98/#101/#107）：日志确认 5 条传播（MaintenanceServlet×3 + PanelHandler×2），**复核率从 40% 降至 34%**（24→22），确认率从 55% 升至 60%（33→39），并首次产生否定结论（决策树使 AI 判 ParseToken「不是漏洞」）。剩余 22 条复核的根因：sinkKey 未匹配到巡检行（不同文件/方法组合）或函数自身逻辑不足以判定。


- **分类型判定决策树**（用户驱动「减少 AI 模糊地带」，2026-11-01）：新增 `VulnerabilityDecisionTrees`——6 种漏洞类型（AUTH_BYPASS/IDOR/WEAK_PASSWORD/SENSITIVE_DATA_EXPOSURE/INFORMATION_LEAK/BUSINESS_LOGIC）各给出「确认/否定/复核」三路决策标准 + 通用原则（函数自身逻辑可判定的不需追调用方），追加在 `EVIDENCE_AWARE_RULES` 之后。实测 #107（22 例 SAST）：**首次产生否定结论**（AI 此前 60 条全部确认/复核，无一否定），但复核数未降（8→9）——决策树提供了「判定什么」的框架，但 AUTH_BYPASS 类的确认条件需要跨文件上下文（「未被任何拦截器覆盖」需要看到拦截器代码），**信息供给仍是瓶颈**。


- **review_reason 三档分桶**（用户驱动区分「无法发现」vs「无法确认」，2026-11-01）：此前 AI 判「需要人工复核」时统一报 `FINDING_EVIDENCE_MISSING`——没有区分「信息空白」（零调用方数据，需补数据）与「信息不足」（有调用方但未达 HTTP 入口，需补链路）。新增 `enhanceReviewReasonWithContext`：AI 判复核且 reason 含 FEM 时，按 `frames>1`（有调用方帧）改写为 `TAINT_SOURCE_UNCONFIRMABLE`（无法确认——有数据但不够）或 `TAINT_SOURCE_NOT_DISCOVERED`（无法发现——零数据）；guard 路径同款分桶。实测：`tokenparse.go` 成功从 FEM 变为 `TAINT_SOURCE_UNCONFIRMABLE`（有调用方=工具函数，但不是 HTTP 入口）。前端可按分桶码给出差异化复核指引。


- **命中缺陷审计调用方上下文发现**（用户驱动发现-修复，2026-11-01）：hit-defect 审计（轨道①）此前只发 finding 自身文件源码，AI 无法判断输入可控性 → `FINDING_EVIDENCE_MISSING`。新增 `CallChainCodeExtractor.discoverCallerFrames`——当调用图薄（entry=UNKNOWN 或 ≤2 节点）时搜索制品中引用该方法名的文件，作为额外 `CallChainFrame` 注入 prompt。实测：4/4 finding 均触发调用方发现，日志确认。**用户指出的关键区分**：「无法发现污点源」（信息空白，需补数据）vs「无法确认污点源」（信息有了但不够，需补链路到 HTTP 入口）——修复前是前者，修复后是后者，但系统 `review_reason` 未区分这两种状态（都用 FINDING_EVIDENCE_MISSING），需要更细粒度的分桶码。


- **Node.js + C# 入口提取器**（多语言基准驱动，2026-11-01）：新增 `NodeSourceEntryExtractor`（Express 路由 app.get/post/put/delete/patch + 中间件 app.use）和 `CsharpSourceEntryExtractor`（ASP.NET Core [HttpGet/HttpPost/HttpPut/HttpDelete] + [Route] 类级前缀拼接 + [Authorize] 控制面属性），接入 `EntryInventoryService` zip 遍历分支。实测：Node #111 提取 3 入口（2 路由 + 1 中间件）、Agent 巡检 **3/3 confirmed**（AUTH_BYPASS×2 + IDOR×1，含复合缺陷组件）；C# #113 提取 1 入口、Agent 巡检 **confirmed AUTH_BYPASS**（角色从 query string 取，3 组件论证：客户端信任 + 无框架鉴权 + Service 层无校验）。**5 语言 Agent 巡检全覆盖达成**：Java（注解路由+控制面）、Go（源码近似+中间件形态）、Node（Express 路由+中间件）、C#（ASP.NET 注解路由+控制面）——Python 为平台不支持项。


- **AUTH_BYPASS 双通路 Java 验证**（第8轮终版，2026-10-31）：第7轮修的守门双通路在 Java #109 上生效——`RoleFilter.java`（过滤器只拦 GET 的信任违规型鉴权绕过）从 review→**confirmed**（`client_trust=是` 走通路②）。八轮迭代终版：**P=0.86 R=1.00 F1=0.92**，全部 12 例漏洞零漏检、safe 零误报。守门语义修正总结：IDOR 走 `ownership_binding=否` 门 + AUTH_BYPASS 走 `authz=否 OR client_trust=是` 双通路——共同模式 = Agent 判定力始终正确（证据链完整），守门语义需跟上漏洞学上「控制存在但实现有缺陷」的形态。


- **AUTH_BYPASS 守门双通路**（多语言基准驱动第7轮，2026-10-31）：Go 深链巡检发现信任违规型鉴权绕过（角色从请求头取——控制存在但可被伪造）被守门拦截（要求 `authz_present=否`）。与第6轮 IDOR 同一模式：Agent 给出完整证据链（`client_trust=是` + 3 组件 + call_chain + config_ref），但守门要求 `authz_present=否` → 降级 review。修正：AUTH_BYPASS 双通路——① `authz_present=否`（鉴权不存在，原有）② `client_trust_violation=是`（鉴权存在但信任客户端输入，新增）；层级证据仅在通路①要求。效果：Go 深链 AUTH_BYPASS review→**confirmed**（`middleware_handler.go` 信任违规确认）。守门修正汇总（第6+7轮）：IDOR 走 `ownership_binding=否` 门 + AUTH_BYPASS 走双通路——**Agent 判定力始终正确（证据链完整），问题出在守门语义过于狭窄**。


- **IDOR 守门语义修正**（基准驱动第6轮突破，2026-10-31）：`evidenceGuard` 原把 IDOR 和 AUTH_BYPASS 混为一谈——要求 `authz_present=否`（鉴权不存在）。但 IDOR 的语义是**鉴权存在但属主绑定缺失**（已登录用户越权访问他人数据）→ Agent 正确给出 `authz=是, ownership=否` + 完整证据链（Controller→Service→Repository 6 条 code_ref），但守门要求 `authz_present=否` → 拦截 → 降级 review（此前 IDOR R=0.25 的根因）。修正后 IDOR 单独走 `ownership_binding=否` 门。**效果：R 从 0.67 → 1.00（全部 12 例漏洞零漏检）；IDOR P=1.00 R=1.00 满分（4 漏洞全命中 + 2 safe 全过零误报）；F1 从 0.73 → 0.92。** 六轮迭代总结：P 0.50→0.86 R 0.08→1.00 F1 0.14→0.92。


- **巡检 Prompt 跨文件追链增强**（基准驱动发现-修复-验证，2026-10-31 第三轮）：系统提示词新增「跨文件追链纪律」——判定 IDOR/逻辑漏洞时必须用 `read_source_file` 追到 Service 层实现（而非只看 Controller），安全值来源判别明确区分客户端可控 vs 服务端派生。效果：IDOR 精确率 0.50→1.00（safe 全过零误报）、BUSINESS_LOGIC 保持 0.67、AUTH_BYPASS 保持 R=1.00。深层 4 跳链 Agent 追链轮次有限仍为瓶颈——后续可考虑入口清单预载关联 Service 文件上下文。


- **控制面入口提取**（基准评测驱动发现-修复-验证闭环，2026-10-31）：基准评测 v2 发现 Agent 巡检轨道只提取 Controller 入口（@GetMapping 等），**SecurityConfig / Filter / Interceptor / DubboProvider 控制面完全不进入口清单**——导致鉴权配置缺口（如 Spring Security permitAll 覆盖管理面）、过滤器方法缺口（只拦 GET 不拦 PUT）、RPC 内部信任（Dubbo Provider 不验调用方角色）等深层控制面漏洞全部在 Agent 盲区。修复：`AnnotationRouteEntryExtractor.extractControlPlaneEntries`——检测 @Configuration+SecurityFilterChain 返回方法、Filter/Interceptor 接口实现、@DubboService 注解类，提取为 `framework=control-plane` 入口（score=9 确保过优先级门槛）。**修复前 Agent P=0.50 R=0.08 → 修复后 P=0.89 R=0.67 F1=0.76**——AUTH_BYPASS 全类目 **P=1.0 R=1.0 满分**（4/4 漏洞全命中含 safe 对照零误报）、Dubbo/JAX-RS Filter/Spring Interceptor/Spring Security 四种控制面形态全覆盖。单测 4 例（SecurityConfig/Filter/DubboProvider 提取 + 普通 Controller 不误标）。


- **深链权限/越权/逻辑基准 v2**（2026-10-31 纯化）：清除注入类案例，聚焦**权限绕过（7 例）/越权（7 例）/逻辑漏洞（5 例）**——19 例 × 7 框架 × 2-5 跳跨文件链 × 77 源文件。覆盖 SecurityConfig permitAll 缺口、JAX-RS 过滤器只拦 GET、Dubbo RPC 调用方角色未验、Spring 拦截器命名空间缺口、Controller→Service→DAO 四跳无属主校验×4 形态、批量 ID 无所有权过滤、check-then-act 竞态、步骤跳过、客户端可控金额、非常量时间口令比较；safe 成对设计（属主校验/角色验签/服务端定价）。**首轮实测：SAST 全零（结构性盲区——纯控制缺失类无 taint sink）；Agent 巡检仅补位 3 跳浅链 IDOR 1 例，4-5 跳深层控制面均在巡检范围外——已确认为下轮核心能力靶点（入口清单需扩展 Config/Filter/Provider 控制面提取）**。


- **深链多框架基准（deep-chain-benchmark）**（2026-10-30）：19 例（14 漏洞+5 safe）× **14 框架形态**（Spring Boot JDBC/WebFlux/拦截器、JAX-RS、Struts2、Dubbo、Vert.x、Solon、Servlet、gin、net-http、express、ASP.NET）× **11 类漏洞** × **2-5 跳跨文件链**（Controller→Service→DAO/Sink，含接口间接/失效防护「先检后规范」/路由命名空间缺口）——52 个源文件、manifest 含 chainHops 维度。首轮平台实测：Java 轨 **SQLI 与路径穿越 4 跳跨文件链全检出（P=1.0）**、safe 全过；漏检 8 例即引擎缺口清单（SSRF/LDAPI/OGNL/CMDI/反序列化/XSS/service 层 IDOR/拦截器路由缺口——下轮能力靶点）；Agent 巡检轨道**补位 service 层 IDOR**（SAST 漏检的深层越权被确认）但 safe SpEL 一例误判。配套：打包器四语言 zip 扩展 + `score-benchmark-project.py` 平台对账评分器（P/R/F1 + per-framework/category/chainHops 分解）。


- **Go 入口清单中间件形态打分修复**（基准评测驱动，2026-10-30）：鉴权中间件（参数为 `HandlerFunc/Handler/MiddlewareFunc` 的控制面函数）在函数名中性时（如 `RequireToken` 无 auth 字样）画像四信号全空、优先级 1 分被默认 floor=3 过滤——基准实测 echo 中间件样本因此漏审（SAST 盲区 + Agent 无从审起）。新增 `middlewareShaped` 画像信号 +2 兜底（闭包继承外层签名形态），复测该样本入清单并被巡检**确认为复合缺陷**（缺失 return 穿透 + 仅头存在性），Go 基准双轨覆盖 3/5→4/5。


- **基准→上传制品打包器**（TODO-190 工具化，2026-10-30）：`eval/package-benchmark-artifacts.py` 一键把权限/越权/逻辑基准打包为平台可消费的上传制品——Java 33 例（零泄漏语料）+ Go 8 例（确定性中性重命名 + go.mod），标签 sidecar 留在 zip 外防答案泄漏，打包时文件名+内容双检泄漏标记（命中即中止）。基准从此可在平台以「上传→全量扫描→双轨审计」方式复现：实测 Java 项目 SAST **23/23 命中、0 误报 0 漏检**；Go 项目 3/5 命中 + 1 safe 误报 + 2 个已知 SAST 盲区（echo 中间件/SigningNone，即入口巡检轨道的目标样本）——与 CI golden 口径（P1.0/R0.957）互相印证。


- **入口巡检呈现层全链路**（TODO-192 呈现设计，PR-H1/H2/H3/I1）：巡检发现（权限绕过/越权/逻辑类）从"库里一行文本"升级为结构化呈现——①**逐入口结果行**（`entry_patrol_results`，全结论含 safe 对照，三元组/防线层级/复合缺陷构成/类型化证据引用随行落库，含 tokens/耗时）；②**控制论证卡**：缺陷构成（复合缺陷逐组件带代码定位）+ 防线层级梯（存在/存在但缺陷/未发现）+ 论证三元组 + 证据引用（代码/配置检索留痕/对照入口）+ 分层修复建议；③**覆盖视图**（缺陷审计页新「入口巡检」tab）：批次选择 + 覆盖漏斗（分段过滤）+ 同形态跨入口聚类横幅（「同类问题 ×N 入口一处修复多处生效」）+ 入口表联动论证卡；④**AI 审计页双轨化**：巡检会话入列（此前完全不可见，现带雷达徽标与确认/复核计数）、选中即切巡检会话视图（三态分桶+逐入口结论）、顶部双轨摘要带（轨道①命中缺陷审计｜轨道②入口巡检三态对照）；⑤**扫描漏洞页 LLM 行列适配**：检测规则列人话徽标、污点追踪列不再误显"未执行"、AI 结论随落库回写、展开行即论证卡、源码查看 file-content 回退。巡检 prompt schema 同步升级（defect_components/evidence_refs，旧答案兼容回退），hit-defect 批次补三态计数进 resultSummary。#99 实跑验收：ginauth 双缺陷组件、跨文件洞察（项目内已有严格验签未被接入）、AUTH_BYPASS ×4 入口同形态聚类。
- **巡检发现台账化与双源呈现**（TODO-192 主体/PR-H4+I2）：巡检行进入漏洞运营台账（kind='llm' 合并通道：巡检批次收尾与看板回填双触发，幂等 occurrence 累计、复发回归重开、vuln_no 自动分配、自动关闭白名单天然不误伤、跨流吸收行跳过防双计）；看板新增「巡检」类型过滤/徽标与**处置三选**（加控制/上游已覆盖/风险接受——归因随行落 resolution_type，控制缺失的关闭是决策不是改码）；批次报告新增「入口巡检」段（漏斗 + 同形态聚类横幅 + 逐入口表含复合缺陷构成列）；HYBRID 行展开呈现**双源并排卡**（SAST 污点链 × 巡检控制论证互证——合并指针 crossStreamMerge.entries 首次前端消费）。#98/#99 实跑验收：台账 4→8 条、处置 API/UI/落库、双源卡渲染（MaintenanceServlet 复合缺陷 2 组件含"全库缺失全局防护层"系统级组件）。
- **巡检行台账可见性修复**（TODO-192 前置，同日）：`/api/vulnerabilities` 任务快照口径与巡检 LLM 行并集（段式分页：任务行 SQL 切片在前、巡检行在后，#99 台账 4→6、#98 17→35），「LLM 巡检」筛选器与紫色徽标从死状态变为可用；`UploadPathHealingService` 裸 UUID 扩展名探测（裸 file_uuid 项目 file-content/ast/cpg 全 400「Jar file not found」的根因修复）。
- **断链断点预标注调用点计数**（TODO-172）：链融合 ENFORCE 注入的「待修前沿」断点行
  现自带全制品源码调用点预扫描计数（多断点共享一次全库遍历）：`0 命中` 断点模型可
  径直作为不可达证据引用（补上「图里没有 ≠ 全文没有」的认识论缺口，减少对
  verify_no_callers 的漏调用），有命中的断点提示按需展开明细——只注计数不注明细，
  避免同名/注释噪音锚定误判。预扫描留痕 `FRONTIER_PRESCAN` 事件（zeroHit/命中分布/
  耗时/超预算标记），关闭开关 `ai.audit.chain-frontier-prescan-enabled` 一键回退。
- **ZCode/Claude 格式技能包零适配导入**（TODO-171）：上传仅含 SKILL.md+scripts/
  的技能 zip（无平台 skill.yml）现自动补齐全部执行能力——从 description 提取
  对话触发词（此前此类技能在聊天中恒不触发）、scripts/ 下 Python 脚本自动注册
  为 chat 钩子并以 CLI 形态执行（stdin 上下文的 projectSourcePath 作目标路径、
  stdout 报告整体注入对话）、zip 源码制品自动幂等解压为目录供脚本扫描。实测
  同一 dependency-vuln-scan zip 重新导入后，聊天「审计项目依赖」即产出 OSV.dev
  实时精确报告（12 漏洞/CVSS/修复版本/CVE-GHSA 链接），与 ZCode 侧执行同一
  skill 的结果逐条一致。
- **对话扫描结果进入组件风险**（TODO-113）：AI 对话触发的依赖漏洞扫描结果
  （组件清单 + 漏洞明细）现自动落库为项目组件快照——对话结束后「组件风险」
  页默认视图直接显示最新扫描结果（含严重度/CVSS/BOM 解析溯源），对话气泡
  同步提示；之后的正式扫描会以新任务自然接管。能力对任何对话技能开放
  （data.ingest 结构化回传契约）。
- **对话依赖扫描 BOM 版本补全**（TODO-112）：对话中的依赖扫描现能解析
  Maven 父 POM/BOM 托管版本的组件——解析链为「制品内/本地 → Nexus
  私服（平台设置 SCA 配置）→ Maven Central 官方仓库」三级回退；此前
  12 个依赖只能匹配 5 个钉死版本，现全部入列并参与漏洞匹配（示例项目
  漏洞 5→7 条，新增 h2/mysql-connector 高危）。报告开头新增「数据
  口径」段（数据来源、无快照建议、版本声明/BOM 解析/未声明三类计数），
  CSV 依赖清单增加版本来源列并纳入未声明条目。
- **SCA 完整 CSV 报告加厚**（TODO-110）：依赖漏洞扫描的下载报告从
  10 列扩展为 18 列——新增 CVSS 向量、CWE、漏洞标题与完整描述、
  影响引入版本、发布/更新时间、NVD/GitHub 参考链接等；扫描概况
  补充项目、数据来源与口径说明；依赖清单增加每包已知漏洞数。
  （技能包 1.3.0，平台零改动——通用导出契约直接吸收。）
- **对话扫描结果一键下载完整 CSV 报告**（TODO-109）：对话中结构化扫描
  卡片右上角的下载按钮改为下载**服务端渲染的完整 CSV 报告**（含扫描
  概况、全量漏洞明细、无修复版本漏洞、依赖清单分节，带 BOM 可直接用
  Excel 打开）。能力对任何技能通用：技能脚本只需声明结构化导出块，
  平台负责成文与下载链路；历史消息刷新后仍可下载，旧消息回退展示级
  导出。脚本数据通道同步解除 4000 字符截断对结构化结果的破坏（展示
  与导出分通道限额）。
- **对话回复结构化渲染**（TODO-108）：对话中的依赖扫描结果以结构化
  表格卡片展示（严重度彩点、蓝色漏洞链接、复制/下载/全屏操作），
  回复正文支持 Markdown 渲染（标题/表格/链接）；命中标签与卡片
  刷新页面后保留（随消息落库回放）。
- **对话可接入项目真实数据**（TODO-107）：技能包在 skill.yml 声明
  `chatContext` 数据域（依赖清单 / 源码结构 / 项目信息，可插拔扩展），
  对话命中时平台自动把项目真实数据注入回答；chat 钩子脚本同时获得
  源码路径与结构化数据通道。「审计项目依赖」现可直接产出真实扫描报告
  （源码清单解析 + OSV.dev 查询），不再要求手工贴清单。
- **对话中可触发审计技能**（TODO-105/106）：AI 审计对话里说「审计项目依赖」
  这类命中技能关键词的消息，自动把对应可插拔技能的规则段注入当轮回答
  （通配技能不进入对话，闲聊不受影响）；回复气泡实时显示「已命中技能」
  标签；技能包可声明 `hook: chat` 脚本在对话命中时自动执行并把确定性
  结果注入回答。命中与脚本执行记录可在项目「AI 审计日志」查看。
- **AI 审计工作台一项目多会话**（TODO-102）：新建/切换/重命名/删除会话，
  历史按会话隔离；顶栏「清空」改为「删除会话」。
- **项目级 AI 审计日志**（TODO-093）：新增项目维度日志抽屉，技能命中、钩子
  执行、模型解析、审计完成/失败事件全链路落库可查。
- **AI 能力定位口径落地**（TODO-091/095）：「AI 技能引擎」概念退役，
  AI 能力统一为项目配置「AI 审计」开关；Agent 记录页口径改为「AI 巡检」。
- **技能开关收敛为平台级 + SKILL 调用日志全链路落库**（TODO-092）。

### 扫描引擎与审计链

- **入口巡检轨道——Agent 自主发现缺失型控制漏洞**（TODO-191）：「AI 审计」升级为
  双轨道——①命中缺陷审计（现状保留）＋ ②入口巡检（新增）。扫描后自动产出项目级
  入口清单（entry_inventory：Spring/JAX-RS/Solon/Servlet/Struts/Vert.x/Netty/JFinal
  注解路由 + Go 中间件形参形态 + web.xml/struts/spring-xml/dubbo 配置入口），Agent
  以入口为审计单元做控制存在性论证（鉴权在哪一层/属主绑定/客户端信任），配
  search_security_config 与 read_source_file 工具；确认发现走 discovery_source=LLM
  落台账并与 SAST 命中 HYBRID 收敛；PATROL_EVIDENCE_GAP 证据护栏保证零无证据落库；
  方法论支持技能热绑定（SKILL.md 覆盖内置 prompt）。authz LLM 评测轨道（33 例零泄漏
  转制 + G5 Δ 口径）与 CI replay 接线同批。实测：Java 轨 25 入口确认 13/18 植入漏洞
  （含 SAST 已知边界 getParameter-IDOR 补位）、Go 轨从零覆盖到 5 入口全审（echo 中间件
  绕过补位）、safe 面零硬误报。全部行为开关默认关（ai.audit.entry-patrol.*）。
- **权限绕过/越权/逻辑漏洞统计基准**（TODO-190）：既有基准族全部面向「污点流入
  危险 API」形态，越权/未授权/会话固定/弱口令比较这类「缺失某种安全控制」的
  漏洞没有 sink 可言、长期处于统计口径之外。新基准 `authz-logic-stat` 33 例
  （vuln 23 / safe 10）按权限绕过（角色参数信任/admin 入口缺鉴权/Go 鉴权中间件
  失败后放行/JWT 算法白名单缺失）、越权（IDOR/敏感数据全量返回）、逻辑漏洞
  （会话固定/明文口令比较/异常回显）三组 × 7 规则类目 × 8 框架入口形态组织，
  行级检测器单口径逐例评分（perGroup/perCategory/perFramework 三维分解），
  golden 门禁入库 CI（组级 P/R 阈值 + 规则活性门 + 语料结构锁定——每类目
  必有 safe 对照，误报口径分母非零）。首版 golden P 1.0 / R 0.957，
  已知边界（Servlet getParameter 形态 IDOR 等）如实计 FN 并登记为下轮
  基准驱动靶点。同日浏览器战役（中性命名制品建项目真跑）：Java 轨
  SAST 17/18 命中且 safe 零误报，Agent 终审确认 9 / 人工复核 8 / 误杀 0
  （证据含全局安全配置检索）；Go 轨 GO_DEEP 3/5 命中但 safe 对照误报
  1（worker 与 JVM 检测器 JWT 守卫口径分叉）、且发现无调用链被批量
  审计整体跳过——四个管线靶点（污点范式错配/补码签名 miss/Go 调用链
  缺口/JWT 守卫分叉）已登记台账。
- **多语言框架基准驱动提升第一轮**（TODO-188）：三语言框架基准轨道全部升至
  P/R 双满分。Node worker 四修复——SQL 语境升级为文件级（require('mysql') 在
  顶层不再漏判 SQL sink）、污点匹配剥离字符串字面量（三引号单趟匹配，SQL
  列名与污点变量同名不再误报参数化查询）、闭包捕获建模（Promise/回调嵌套内
  的 sink 此前结构性漏检，fastify 惯用形态）、路由挂载接收者去字面量依赖
  （fastify.get 等）。C# worker 在编译引擎（含 IOperation 无效化降级路径）
  与行级引擎双接拒绝式路径守卫。Node/C# 既有引擎基准（52 例）零回退；引擎
  基准 runner 的容器路径接线缺口顺带修复（CI 此前被 continue-on-error 掩盖）。
- **多语言框架统计基准与真实项目战役**（TODO-187）：Java 框架统计基线扩展到
  Node/Go/C#——35 例框架维度语料（Express/Koa/Fastify、Gin/Echo/Beego、
  ASP.NET Core）+ 统一 worker 真跑 runner + golden 门禁入 CI。首版基线：
  Go P/R 双满分（Echo/Beego 取参源识别随首跑补齐）、Node R 0.583（sqli
  sink 面与形参名敏感已登记为改进靶点）、C# R 1.0。过程中修掉两个真 bug：
  Go worker 不识别 Echo `QueryParam`/Beego `GetString` 取参（源识别为零）、
  Node worker 函数名撞 `Object.prototype` 成员（如 `constructor`，fastify
  真实代码触发）导致整仓分析崩溃。10 个真实 GitHub 框架项目（NodeGoat/
  koa/fastify/laravel/think/CodeIgniter/gin/echo/beego/MusicStore）经平台
  全量扫描 10/10 成功，共 129 条发现；Laravel 仓库自动派生 JS 次语言扫描
  子任务（polyglot fan-out）在真实多语言仓库上自证。
- **框架基线驱动能力提升第一轮**（TODO-186）：多框架统计基准首版登记的三个
  靶点全部落地——Struts 动作类的跨方法字段流（setter 绑定→字段→getter→sink）
  现可在单方法污点核内闭环识别（dvja 形态，此前结构性漏报）；Vert.x
  `response().end` XSS 输出面进入 sink 模型；「含路径穿越片段即拒绝」的早退
  守卫不再误报（保守限定分隔符常量与拒绝语义，防过近似）。多框架基准
  taint 口径 P 0.933→0.971 / R 0.778→0.917 / F1 0.848→0.943（召回 +13.9%），
  struts2/vertx 召回升至 1.0，OWASP 198 基线零回退。
- **Java 多框架统计漏洞基准**（TODO-185）：OWASP Benchmark 式统计口径（P/R/F1 +
  golden 防退化门禁）扩展到框架维度——55 例 × 11 框架 × 8 漏洞类，双口径分列
  （单方法污点核 + 行级检测器），首版基线污点口径 P 0.933 / R 0.778 / F1 0.848，
  9/11 框架召回满分；双口径互补被数字实证（JSP/Struts 跨方法由行级补位、
  Dubbo/老 Spring XML 声明形态由污点核独占）。新增 perFramework 活性门：任一
  框架入口识别整体失效 CI 即红。SSRF（Socket 构造）与反序列化（readObject）
  两个新 sink 规格随基准入库。
- **多语言扫描（polyglot fan-out）子任务失败自动重建**（TODO-184）：非主语言
  次引擎任务的幂等复用此前不区分任务状态——子任务（如 JS 仓库的 NODE_SAST）
  一旦失败，其后对同一制品的每次重扫都会静默复用这个失败任务，次语言部分
  永久漏扫且无任何提示。现在终态失败（失败/超时/取消）的子任务在重扫时自动
  重建重跑，运行中/成功的子任务仍按幂等去重复用。
- **Java 多框架 LLM 评测基准轨道**（TODO-183）：新增第三条 LLM 语料
  `eval/java-frameworks-corpus`（16 例 × 11 框架维度），用双模式 harness
  （候选复核 vs 自由巡检）量化 AI 审计层对新框架入口形态的判断——glm-4.5
  ×3 采样 96 份夹具入库可离线复算，CI 随基准 job 常跑。首跑结论：两模式在
  全部 11 个框架维度（含仅 XML 声明、无注解的老 Spring/Dubbo）**漏洞召回
  10/10 零漏报**；候选复核误报率 9.1%，自由巡检误报率 37.5% 且 token 成本
  高 97%——"SAST 宽召回 + LLM 压误报"分工在框架扩展后依然成立。
- **Java 框架兼容收口（J-04）**（TODO-181）：在 JAX-RS/Struts2/Servlet/JSP 之上
  补齐 Netty（`channelRead` 消息本体标污）、Vert.x（`RoutingContext` 载体 +
  `getParam`/`getFormAttribute`）、Solon（`@Controller/@Mapping/@Param/@Body`，
  对 MyBatis `@Param`/MapStruct `@Mapping`/Retrofit `@Body` 同名注解做包名级
  防护，不误伤存量工程）、JFinal（`extends Controller` + `getPara` 系）与
  XML 配置式老 Spring MVC（`SimpleFormController` 一代 + `*-servlet.xml`
  SimpleUrlHandlerMapping 路由解析）、Dubbo XML（`<dubbo:service>` 实现 bean
  登记）六类入口；Quarkus REST 走 JAX-RS 同名注解天然覆盖。框架模型包升
  1.5.0，门禁语料扩至 13 例（新增 MyBatis 同名防护反例）；三个 XML 解析器
  统一禁用外部 DTD 拉取（struts DTD 在慢网环境曾致解析超时 75s）。
- **Java 多框架扫描兼容**（TODO-175~180）：非 Spring Boot 的 Java Web 项目不再是
  二等公民。JAX-RS（@Path/@GET/@POST + @QueryParam/@FormParam/@PathParam 等绑定，
  资源方法无注解参数按请求体隐式绑定）、Servlet 3.0 注解（@WebServlet/@WebFilter）、
  Struts2（ActionSupport/ServletRequestAware 动作类的 setter 参数绑定入口、
  ActionContext 取参、struts.xml 显式 method 动作）、JAX-WS（@WebService）入口
  全部进入污点源识别与 SourceKind 分类（WEB_REQUEST/RPC 基础分对齐，非 Spring
  入口不再因 ASSUMED 降档被 AI 审计 0.5 阈值拦掉）；web.xml/struts.xml 声明式
  入口随项目全局上下文采集（frameworkConfigEntries 含 URL 路由，供 AI 复核判断
  可达性）；越权/IDOR 访问控制检测器由 Spring 专属泛化为 Java Web 入口通用
  （@WebServlet/@Path/HttpServlet/ActionSupport，规则指纹保持连续）；`.jsp`
  进入扫描面按脚本级行检测（request 内建对象污点）；WAR 口径修补（WEB-INF.classes
  点分前缀归一、web.xml/struts.xml 进增量语义配置、类预览 WEB-INF 前缀损坏修复）；
  框架模型包升级 1.4.0（JAX-RS/Servlet/JAX-WS/Struts2 条目）。新增
  `benchmark/java-frameworks` 门禁语料（7 例正反例，CI 锚定不回退）与
  `eval/framework-labs` 三个端到端靶场（spring-mvc-war / struts2-lab / jaxrs-jersey，
  含期望发现清单，可直接打包上传扫描测试）。
- **Agent 扫描能力通用性整改六里程碑**（TODO-095~101）：PHP 安全语义
  （sink 参数过滤/白名单守卫/净化证据保留）、可达性与权限语境、
  polyglot 任务派生（语言探测 + 次引擎 + Node worker 修复 + SCA 默认开启）、
  卫生规则组 5 条、项目全局上下文注入、评测双口径与计量三值化。
  实测：buildadmin 误报 9 条消解 8 条、前端/依赖从零覆盖到 6+67 条发现。
- **∪ 图黑板激活两批**（TODO-094/094b）：链级输出契约修复（完整 64 位
  chainId、顶层数组解析）、Neo4j 幂等物化通道（此前 100% 静默失败的根因
  修复）、落库闸豁免、无代理环境热更部署脚本。
- **项目级 AI 模型覆盖**（TODO-090）：项目配置可覆盖审计/RAG 模型绑定，
  Security Agent 审阅器收口为进程内实现。

### 漏洞台账与平台体验（全功能测试修复批，TODO-174）

- **严重度口径全平台统一**：权威值大写 CRITICAL/HIGH/MEDIUM/LOW（严重/高危/中危/低危）。
  修复漏洞列表"高危行全显示低危、高危/中危统计恒为 0"（大小写敏感匹配历史存量
  小写行所致）；新增"严重"等级完整链路（统计卡、筛选、快捷筛选、主题色阶）；
  仪表盘新增"严重漏洞"卡片与分布图例，高危/严重数字与漏洞页逐一对齐；扫描入库
  五处写点统一归一化（含 MODERATE→MEDIUM 折叠），存量数据 V4 迁移已执行。
- **手工添加漏洞修复**：接口不再因 detected_time 非空约束 500（自动补当前时间），
  列号不再丢失（此前恒存 0）；添加失败必有错误提示（原失败静默无反馈）。
- **运维告警状态修正**：触发中（FIRING）告警不再错误显示为绿色"已恢复"。
- **漏洞运营嵌入修复**：iframe 不再嵌套整个主系统（"应用套应用"）——子系统
  dev 与生产统一 `/vuln-ops-app` base（根因：dev base='/' 时资产从主系统解析），
  子系统整页跳转补前缀，主应用增加逃逸检测兜底（异常时隐藏 iframe 并给出
  配置指引与重试）。
- **体验修补**：位置列不再出现 `L:Cundefined`；日期统一中文 24 小时制（漏洞
  列表/用户管理）；AI 审计工作台独立进入时可直选系统与项目（原提示"选择项目"
  却无入口）；跨缺陷复盘无项目时禁用并提示；代码上传页已有制品时提供
  "重新上传制品"入口；历史数据 `difyCalls` 残留字段清理（llmCalls 已并存的
  1106+727 行剥除）、漏洞类型字典空描述回填。
- **项目配置「本地上传」不再被劫持回「Git拉取」**（TODO-182）：系统配置了仓库
  地址时，项目配置页每次进入都会把已保存的「本地上传」强制翻回「Git拉取」并
  回填系统仓库地址（前端预填 effect 误伤编辑态；后端存储一直正确）。现在该
  预填仅在新建项目且用户未手动切换过检测方式时生效，编辑态一律尊重已保存
  配置。

### 构建与工程

- **月度版本迭代体系**（TODO-103）：版本号基线 0.0.1-SNAPSHOT →
  2026.10-SNAPSHOT（Maven）/ 2026.10.0（前端）；月度发布脚本
  `scripts/release-monthly.sh`；本 CHANGELOG 启用。
- **月度集成分支**（TODO-104）：当月迭代主线滚动承载于
  `monthly/2026.10`，月末 tag 定稿并自动滚动创建下月分支。
- 镜像构建弱网健壮性：maven 缓存挂载、下载重试、dockerignore 收敛。
- **CI 门禁加厚**（TODO-158）：新增真机 MySQL 迁移 IT 任务（`mysql:8.0` service，
  显式 `-Ddify.mysql.it.url` 运行 `DifyRetiredColumnMigrationMysqlIT`）与 Go 编排
  服务构建/测试任务（Go 1.22）；同时修复既有两个回归套件步骤的 YAML 续行缩进
  错误（此前 `-Dtest` 未真正传入 Maven）。

### 部署与安装

- **本地测试栈多语言 worker 自足**（TODO-182）：`docker-compose.local-test.yml`
  并入 php/node/csharp 三个分析 worker 服务与 backend 三组 HTTP 通道环境变量。
  此前 backend 若仅用两条 -f 文件重建，会丢失随 deep overlay 起栈时注入的
  `ANALYSIS_*_WORKER_HTTP*` 环境——NODE/PHP/CSHARP_SAST 落入 CLI 回退后在容器内
  找不到宿主机布局的脚本路径（`Cannot find module '/node-analysis-worker/...'`），
  含 .js/.php/.cs 的仓库扫描整体失败。现在两条 -f 文件即可完整重建 polyglot
  扫描栈，容器重建不再丢通道。
- **安装与启动不再依赖 Dify**（TODO-154）：Windows 安装/启动脚本不再拉取、
  等待或校验 Dify，修复全新安装因缺少 `DIFY_DOCKER_DIR` 而必失败的问题；
  `--skip-dify` 成为废弃兼容参数（旧调用方式仍可传入，不影响安装）。
- **发布包瘦身**（TODO-154）：发布包不再包含 Dify 离线包/rootfs/Sandbox/
  plugin-daemon/Squid，每个发布包少约 1.2–2.4G 无关资产。
- **Dify Console 下线，技能检测引擎收敛单模式**（TODO-154）：后端下线
  Dify Console 客户端与 8 个管理端点；技能检测引擎收敛为单模式
  （SKILL 直连模型 Provider）；模型配置统一在「设置 → 模型与密钥」。
  旧日志/旧会话仍按历史值兼容展示。
- **数据库升级：Dify 遗留列/表物理删除**（TODO-155）：升级后首次启动会先把
  `dify_calls` 数据搬移至 `llm_calls`、清空 `projects.dify_api_key`，随后删除
  8 个遗留列与孤儿表 `ai_model_config_sync_state`。稳妥升级路径：先以
  `ai.dify.legacy-schema-drop=false` 启动完成搬移并核对数据，再重启让删除
  真正执行（该开关即回滚口，默认 `true`）。
- **API 与事件命名统一**（TODO-155）：`/test-dify` 改为 `/test-agent`；
  事件类型 `TEST_DIFY` 改为 `TEST_AGENT`、`difyCalls` 改为 `llmCalls`、
  `supplementInDify` 改为 `supplementInProcess`，`DIFY_STREAM_*` 事件下线。
  历史日志记录仍按旧值兼容展示与筛选。
- **发布与安装包再瘦身**（TODO-156）：发布/安装链不再携带 weaviate 与 PG15
  资产；本地构建机同时清理 Dify 离线栈，释放约 18G（third-party 10G→6.2G、
  third-party-arm64 1.5G→320M、.tmp 17G→3.2G），redis/系统 postgresql/
  uv-wheels/codeql/neo4j/mysql/jdk 等既有资产保留。
- **补码口彻底下线**（TODO-157）：HTTP 补码端点已删除（此前仅返回 410），
  补码统一走进程内 `supplement_methods` 工具；技能配置不再包含
  HTTP endpoint/tools 段。
- **安装依赖再收窄**（TODO-157）：系统 PostgreSQL 不再是安装/打包必需
  组件（应用与报告子系统仅用 MySQL），运行时依赖收敛为 MySQL + Neo4j
  （redis 可选）；升级/卸载脚本仍保留旧环境 PostgreSQL 的遗留清理。
- **历史文档索引**（TODO-157）：新增 `docs/历史文档索引.md`，集中列出
  历史设计/台账、已删除文档与当前有效口径速查（模型配置/RAG 本地索引/
  补码/单模式/安装依赖），README 文档表已挂接。
- **Go 编排服务 HTTP 补码回调下线**（TODO-158）：删除
  `POST /api/ai-audit/supplement-methods` 与
  `GET /internal/supplement-bindings/{token}`，Go 侧 HTTP 面仅保留
  `/healthz`；补码统一走进程内工具，跨语言错误文案逐字保留。
- **旧离线包清理**（TODO-158）：移除随包附带的 16 个 PostgreSQL RPM
  （约 33.8MiB）与 3 处 postgresql15 防御排除，离线包不再携带 PG 资产。
