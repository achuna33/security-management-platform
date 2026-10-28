# 更新日志（Changelog）

月度版本迭代记录。版本号 `vYYYY.MM`（日历版本），月内补丁递增 `vYYYY.MM.N`；
每个版本对应一个 git tag 与 GitHub Release。条目按「用户可感知的变化」组织，
开发细节见 `TODO.md` 台账与对应设计方案文档。

## v2026.10（首个月度版本，进行中）

> 2026-10 起 adopted 月度迭代；此前工作（2026-09 及更早）见 git 历史与 TODO.md。

### AI 审计与对话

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
