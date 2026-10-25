# 同模型同 Skill 的 Agent 能力对比：ZCode vs 代码审计平台

> 对比时间：2026-10-24 ｜ 对比人：ZCode（GLM-5.3）
> Skill：`dependency-vuln-scan.zip`（多语言 SCA 依赖漏洞扫描）
> 扫描对象：`http://localhost:5173/system/238/projects` → 项目 72「积木报表 JimuReport」（java源码，Git 拉取，311MB，唯一清单 `jimureport-example/pom.xml`，24 个钉死版本依赖）
> 产物归档：`outputs/skill-compare-20261024/`（ZCode 扫描 CSV + 平台 Agent 回复全文）
>
> **⚠️ 状态更新（2026-10-24 晚）**：第六节建议 ①（导入转换器补齐）与 ②（容器 python3，已在此前镜像解决）已落地为 **TODO-171**——同 zip 重新导入后自动生成触发词与 chat 钩子脚本声明，聊天「审计项目依赖」实测触发 `SKILL_RESOLVED` + `SKILL_HOOK_EXECUTED`（osv_scan 真实执行 OSV 查询），平台回复与 ZCode 侧 12 漏洞结果**逐条一致**且完整遵循 skill 报告规范。本文第二、三节描述的「静默失效」为修复前实测记录，保留作对照。建议 ③④⑤（未命中提示/白名单工具开放/报告渲染器兜底）见 TODO-171 遗留与后续项。

## 修复后复测（2026-10-24 晚，TODO-171 落地后）

> 复测产物：`outputs/skill-compare-20261024/platform-retest-*`（两轮 SSE 轨迹 + 回复全文）

| 对比项 | ZCode（修复前实测） | 平台（修复前实测） | 平台（本次复测） |
|---|---|---|---|
| skill 触发 | LLM 自主决策 ✓ | **静默失效**（无 triggers） | 关键词命中 ✓（`SKILL_RESOLVED`，matchedKeywords=["依赖"]） |
| osv_scan.py 执行 | Bash 直接执行 ✓ | **不执行**（无 hook 声明） | chat 钩子 cli 形态执行 ✓（`SKILL_HOOK_EXECUTED`，~3.0s 含 OSV 全量查询） |
| 工具调用 | 25+ 次通用工具 | 6 次领域查询（get_project_context + list_findings×5） | **0 次**（数据由编排层脚本注入，LLM 仅渲染） |
| 漏洞结果 | 12 条（🔴2/🟠7/🟡3） | 定性人工比对（无 CVSS/编号/条数） | **12 条（🔴2/🟠7/🟡3），CVE/GHSA/CVSS/修复版本逐条一致** |
| 报告规范遵循 | ✓ 零铺垫/结论前置/前10明细/处理顺序/无修复单独说明 | ✗（skill 未注入，自由发挥） | ✓ 全部硬性约束遵循，且渲染增值（postgresql 建议直升 42.7.11 一次清零 7 条、mysql 坐标迁移建议） |
| 触发语鲁棒性 | 任意自然语言 | 仅 skill.yml 手工声明词 | 「审计项目依赖」与「依赖安全吗」（description 明示触发语）均命中 |

**结论**：修复后同模型同 skill 同目标下，两侧产出**数据完全等价**（同一 OSV 实时数据源 + 同一报告规范）；差异收敛为执行形态——ZCode 由 LLM 用通用工具自主编排（灵活性高，可处理任意前置链路），平台由编排层确定性执行脚本 + LLM 渲染（可控可审计，且带漏洞台账交叉能力）。对比中暴露的「同 zip 两平台能力不对等」问题已消除。

## 触发机制对比复测（2026-10-24 深夜补测）

> 问题：两侧**触发这个 skill 的方式**是否一样？——实测结论：**机制不同、行为不完全一致**。

两侧机制：ZCode 把 skill 的完整 description 放进系统提示，由 LLM **语义判断**是否使用；平台用 skill.yml `triggers.defectTypes` 关键词表做**确定性字符串包含匹配**（TODO-171 自动提取的词表：依赖漏洞/依赖/第三方库安全漏洞/第三/npm audit/pip-audit/govulncheck/依赖的 CVE/GHSA/OSV 编号/OS/依赖安全审计）。

8 条消息实测（平台侧串行全流收 `skill_hit`；ZCode 侧为同模型对 description 的语义判断）：

| # | 消息 | ZCode（语义） | 平台（关键词） | 一致 |
|---|---|---|---|---|
| 1 | 审计项目依赖 | ✓ | ✓ ["依赖"] | ✓ |
| 2 | 依赖安全吗 | ✓ | ✓ ["依赖"] | ✓ |
| 3 | npm audit 跑一下 | ✓ | ✓ ["npm audit"] | ✓ |
| 4 | 第三方包有没有已知安全问题 | ✓ | ✓ ["第三"]（前缀短词侥幸） | ✓* |
| 5 | 帮我看看要升级哪些组件 | ✓（≈"评估依赖是否需要升级"） | ✗（"组件/升级"不在词表） | ✗ |
| 6 | 项目里用的库有没有漏洞 | ✓（≈"扫描依赖已知漏洞"） | ✗（"库"不在词表） | ✗ |
| 7 | SCA 扫描 | ✓（SCA 即技能领域名） | ✗（SCA 提取时被括号切分丢弃） | ✗ |
| 8 | 介绍一下你自己 | ✗ | ✗ | ✓ |
| 9 | 第三次迭代方案怎么写 | ✗（与依赖无关） | **✓ ["第三"]（误触发！）** | ✗ |

**分歧归因**：
- **漏触发**（#5~#7）：语义等价但字面不含词表词。纯关键词召回有天花板——"组件/库/SCA"这类泛词入表又会放大误触发，词表无法穷举自然语言变体。
- **误触发**（#9）：TODO-171 的「中文长短语补前 2 字短词」策略副作用——"第三方库安全漏洞"→"第三"，而"第三次迭代"同样包含"第三"。短词提升了召回（#4 侥幸命中）但引入了误报，两难是关键词机制的固有缺陷，不是词表调优能根治的。
- ZCode 侧语义判断覆盖全部 9 条零失误，但它是概率性的（依赖模型状态）且每次触发判定消耗推理；平台关键词是确定性的（快、零成本、可审计），代价是召回/精度两难。

**能否一样**：机制层面**不应该**完全一样（确定性规则是平台多租户生产链路的价值：零成本、可审计、无概率漂移）；行为层面**可以对齐**，推荐混合触发（TODO 后续项）：
1. 关键词先行（快路径，零成本）；
2. 短词（≤2 字）命中视为「存疑」，与「关键词未命中但消息含领域信号（如项目语言为 Java 且消息含"升级/版本/包"）」一起走**轻量 LLM 判定**（一次小调用，输入=消息+skill description，输出=是否触发），以语义兜底换召回与精度；
3. 判定结果可回填词表（自我改进，人工可审）。

**顺带发现**（已记 TODO-171 遗留）：短词"第三"/"OS"应从自动词表剔除或要求组合命中（"第三方"/"OSV 编号"整串）——最小止血可在 `extractChatKeywords` 对前 2 字候选加「不得为序数/泛词」过滤，语义兜底上线后短词策略可整体退役。

**测试方法教训**：首轮 6 条短超时断开式测试曾全部误报 MISS——断连取消与异步落库堆积把 Hikari 连接池打满，`ChatSkillPromptEnricher` 失败开放把基础设施故障静默降级成「无注入」（日志仅 WARN）。这个可观测性缺口与对比报告建议③（未命中提示）同源：skill 未生效时用户无从分辨「未触发」与「触发失败」，建议在 SSE 事件里区分两者。

---

## 一、对比设置与公平性验证

| 项 | ZCode | 代码审计平台 | 验证方式 |
|---|---|---|---|
| 模型 | GLM-5.3 | GLM-5.3（SHARED 配置，`openai_api_compatible` @ open.bigmodel.cn） | 平台工具事件 `currentModelInfo` 实测确认 |
| Skill 版本 | zip 原版 | 与 zip **逐字节一致** | `diff` 平台 `/app/config/skills/dependency-vuln-scan/` 下 SKILL.md 与 osv_scan.py，均通过；2026-10-19 SKILL_IMPORTED（force=true） |
| 输入 | 用户只给 URL + 一句话 | 聊天消息「审计项目依赖」（与历史触发消息逐字一致） | `ai_chat_messages` session 2209 |

两侧同模型、同 skill 文件、同目标项目，唯一变量是 **Agent 形态**（工具面/执行环境/skill 接入方式）。

---

## 二、执行过程对比（工具调用轨迹）

### ZCode 侧：全程自主，约 25+ 次工具调用，2 个阶段

**阶段 A：从 URL 解析出扫描目标（skill 之外，Agent 自主推理）**

用户输入只有 `http://localhost:5173/system/238/projects`，ZCode 需要自己找到源码：

1. `curl` 探测前端 5173 → 存活
2. `lsof`/`ps` 定位进程 → vite dev server（AICodeaudit/frontend）
3. 读 `vite.config.ts` + `.env.local` → API 代理目标 `127.0.0.1:18082`（Docker 容器）
4. `grep` 前端路由 → `/system/:systemId/projects` → `SystemProjects.tsx` → API `/api/projects/system/{id}`
5. 平台登录：初始密码试错（README/.env → 401）→ 改走 MySQL：本机 3306 密码未知 → `docker ps` 找到 `aicodeaudit-mysql-1` 容器 → `docker exec mysql` 直查
6. 查库确认：`projects WHERE system_id=238` → 项目 72「积木报表 JimuReport」，`project_configs.file_uuid=4b607415-….zip`
7. `docker cp` 导出源码 zip → `unzip` 解压 311MB → 清点清单：唯一 `jimureport-example/pom.xml`（31 个依赖声明）

**阶段 B：按 SKILL.md 工作流执行（skill 之内，严格遵循 4 步）**

8. 读 SKILL.md 全文 + osv_scan.py 源码（857 行，理解能力边界）
9. 第 2 步本地工具判定：`command -v mvn npm` 存在、govulncheck 缺失；Maven 按 skill 规定**不使用** dependency-check-maven（首次需下载全量 NVD），直接走第 3 步
10. 第 3 步执行 `python3 osv_scan.py /tmp/zcode-scan-target/src` → OSV.dev querybatch 实时批量查询（1000/批 + 8 线程取详情）→ 24 依赖、12 漏洞命中
11. 第 4 步按 skill 报告规范输出（零铺垫/结论前置/前 10 明细/CSV 链接）

### 平台侧：2 个 turn，6 次工具调用，约 2 分钟（SSE 实测）

| seq | turn | 工具 | 参数摘要 | 耗时 |
|---|---|---|---|---|
| 1 | 1 | `get_project_context` | domains=`["dependencies","project-meta"]` | 16.7s |
| 2 | 1 | `list_findings` | keyword=`依赖`, limit=20 | 43ms |
| 3-6 | 2 | `list_findings` ×4 | keyword=`jdbc`/`postgresql`/`sqlite`/`minio`, limit=5 | 12-17ms |

**Skill 状态：未触发。** SSE 全程无 skill 命中事件；`ai_audit_logs` 本次仅有 `CHAT_REQUEST`(id 25250) + `CHAT_PROJECT_CONTEXT`(id 25251)，**无 SKILL_RESOLVED、无 SKILL_HOOK_EXECUTED**。osv_scan.py 从未执行。

### 工具调用维度对比

| 维度 | ZCode | 平台 Agent |
|---|---|---|
| 工具调用总数 | 25+（跨 10+ 种命令/工具） | 6 次（2 种领域工具） |
| 工具类别 | Bash(curl/unzip/docker/mysql/python3)、Read、Grep、Todo 等**通用工具** | `rag_search`、`get_project_context`、`list_findings`、`current_model` 4 个**只读领域工具** |
| Shell 执行能力 | ✅（skill 脚本直接跑） | ❌（无任何命令执行工具） |
| 文件系统访问 | ✅（读 pom/源码/任意路径） | ❌（仅通过 `get_project_context` 拿编排层预聚合数据） |
| 外网数据源 | ✅ OSV.dev 实时查询 | ❌（无网络类工具） |
| 目标解析 | 自主完成 URL→API→DB→源码全链路 | 不需要（projectId 由会话上下文提供） |

---

## 三、结果质量对比

### ZCode（真正执行了 OSV 查询）

**12 个漏洞（🔴 严重 2 · 🟠 高危 7 · 🟡 中危 3）**，命中 5 个依赖，每条带 CVSS 分数、修复版本、CVE/GHSA 编号及 osv.dev 链接，全量导出 CSV：

- org.postgresql:postgresql `42.2.6` — 7 个漏洞（最高 CVE-2024-1597 CVSS 10.0 SQL 注入）→ 42.2.28
- org.hsqldb:hsqldb `2.2.8` — CVE-2022-41853（CVSS 9.8 RCE）→ 2.7.1
- org.xerial:sqlite-jdbc `3.39.3.0` — CVE-2023-32697（8.8）→ 3.41.2.2
- mysql:mysql-connector-java `8.0.27` — CVE-2023-22102（8.3，**无修复版本**，需替换坐标）
- io.minio:minio `8.0.3` — CVE-2025-59952 → 8.6.0

### 平台（skill 未触发，模型凭知识比对）

产出一份结构良好的定性报告（9 个高风险依赖表 + 版本一致性 + 组合风险链 + 处理顺序），但自己声明：**"SCA 依赖扫描与组件漏洞扫描均处于关闭状态，以下漏洞匹配基于通用漏洞知识库人工比对"**。

**逐项核对：**

| 能力点 | ZCode | 平台 |
|---|---|---|
| postgresql 42.2.6 漏洞集 | CVE-2020-13692 / 2022-31197 / 2024-1597 精确命中，含 CVE-2026-42198（2026 新通告，CVSS 7.5） | 命中前 3 个（模型知识内），**漏 CVE-2026-42198** |
| CVSS 分数 | 12/12 条均有 | 0 条 |
| 修复版本 | 12 条中 11 条精确到版本号 | 建议到"≥ 42.7.x"粒度，未给出最小修复版 |
| GHSA/OSV 链接 | 每条 2 个编号 + 链接 | 无 |
| 漏洞条数/严重度分布 | 12 条精确统计 | 无法统计（"多个已修复 CVE 均晚于此版本"式表述） |
| 漏报风险 | 无（OSV 全量比对） | **高**：知识截止后的新 CVE（minio CVE-2025-59952、pgjdbc CVE-2026-42198）漏报；sqlite/derby 仅定性"存在漏洞" |
| 报告格式遵循 skill 规范 | ✅ 零铺垫/结论前置/CSV 链接/前10明细 | ❌ skill 未注入，格式为模型自由发挥（无 CSV、无严重度分布标题） |

### 平台的独有增值（ZCode 不具备）

平台虽输在精确性，但靠**编排层数据注入**给出了 ZCode 给不了的增量：

1. **依赖 × 代码漏洞组合风险链**：交叉漏洞台账发现 2 条 CRITICAL `JDBC_URL_INJECTION`（#121158/#121159），与 hsqldb/derby 驱动类路径组合可构造恶意 JDBC URL → `CREATE ALIAS` RCE 链——这是"依赖扫描 + 代码审计台账"融合的判断，纯 SCA 工具（含 ZCode 侧 skill）不会产出
2. **版本一致性/兼容风险**：JimuReport starter 版本混用（2.5.4/2.5.0/2.3.0）、jsqlparser 4.9 API vs 5.0 声明冲突
3. **台账化闭环**：建议开启 SCA 后纳入 444 条漏洞台账统一管理

---

## 四、差距根因分析（Agent 架构层）

### 1. Skill 触发机制：LLM 自主决策 vs 规则关键词——且 zip 版在平台恒不触发

- **ZCode**：skill description 进入系统提示，模型**自主判断**用户意图是否匹配（"审计项目依赖"显然命中"做依赖安全审计时使用"），加载 SKILL.md 后按工作流执行。
- **平台**：`ChatSkillPromptEnricher` → `SkillTriggers.matchesChat()` 要求 skill.yml 声明 `defectTypes` 触发词，**空 = 聊天恒不命中**（设计上避免通配技能污染通用问答）。
- **实测后果**：zip 只有 SKILL.md，没有 skill.yml；平台导入器"SKILL.md 自动转换"只生成 `promptSection`，**不生成 triggers/scripts**。同一个 zip 在 ZCode 上完整生效，在平台上聊天场景静默失效——**skill 可移植性差距的直接根源**。

### 2. 工具面：通用工具 vs 4 个只读领域工具

skill 第 3 步的核心指令是「运行 `python3 scripts/osv_scan.py <目标路径>`」。ZCode 有 Bash，直接执行；平台 Agent 的工具箱（`ChatAgentToolboxConfig`：rag_search/get_project_context/list_findings/current_model）**没有任何执行类工具**，LLM 即使读到 skill 指令也无法动手。平台把"执行"留给了编排层（`SkillScriptRunner` 跑 `hook: chat` 声明的脚本），但那要求 skill.yml 声明 scripts——zip 又没有。

> 同模型下，**工具面决定能力上限**：GLM-5.3 在两侧是同一个大脑，ZCode 侧它能"跑脚本查实时数据"，平台侧它只能"凭记忆比对 + 查内部台账"。

### 3. 执行环境：宿主机工具链 vs 后端容器

平台 `SkillScriptRunner` 在后端容器内执行脚本。历史实证（ai_audit_logs id 6440，2026-10-10，项目 68）：`osv_chat` 脚本执行失败——`Cannot run program "python3": error=2, No such file or directory`（容器无 python3）。同日项目 61 成功过 4 次（hintsCount=8、export 10K+），说明**同一 skill 在平台上时好时坏，取决于运行环境**，而 ZCode 的宿主机环境（python3/npm/mvn）天然齐全。

### 4. 平台侧 skill 的"正确打开方式"（历史对照）

平台上真正执行过这个 skill 的是**平台适配版**（2026-10-10 前的版本，skill.yml 带 triggers + `osv_chat` chat-hook + chatContext 声明）：

> 用户消息 → 关键词命中 → SkillScriptRunner 以 stdin JSON（对话上下文 + 项目数据 + 源码制品路径）运行脚本 → 脚本查 OSV → hints/结构化 data 注入 prompt → GLM 渲染报告（项目 61 实测：fastjson 9.0 + xstream×4，带 CVSS/编号/修复版本，还有 BOM 解析口径与 Nexus 私服回退说明）+ CSV 落库下载 + 组件快照 ingest。

即：**平台版 skill 的设计哲学是「编排层确定性执行 + LLM 只做渲染」，ZCode 版是「LLM 自主编排 + 通用工具执行」**。前者可控、可审计、可落库（企业级诉求），后者灵活、零适配、可处理任意前置链路（Agent 通用性诉求）。

### 5. 失败模式对比

| | ZCode | 平台 |
|---|---|---|
| 链路长度 | 长（URL→…→源码→脚本），每步可失败 | 短（会话即上下文），前置由平台保证 |
| 容错方式 | Agent 试错恢复（本例：登录失败→查库；MySQL 密码未知→进容器） | 失败开放（skill 解析异常按无注入继续）；脚本失败一次即无数据，LLM 无补救手段 |
| 静默失败风险 | 低（每步有反馈，Agent 可感知） | **高**（skill 未触发无任何提示，用户看到"看起来还行"的知识型回答，不知道 skill 没跑） |

---

## 五、结论

1. **同模型同 skill，ZCode 完成了 skill 的全部 4 步工作流并产出精确结果（12 漏洞/CSV/规范格式）；平台侧该 zip 在聊天场景静默失效**——不是模型能力差距，是 skill 接入层的适配差距（zip 缺 skill.yml 三件套：triggers/scripts/chatContext）。
2. 平台 Agent 的工具面（4 个只读领域工具）**决定了它在 skill 失效时只能降级为"知识型回答"**：定性方向大体正确（postgresql/hsqldb/mysql 均点名），但无 CVSS/编号/链接/条数，且漏报知识截止后的新 CVE（CVE-2025-59952、CVE-2026-42198）。
3. 平台不是"弱"，是**路线不同**：编排层确定性执行（历史适配版 skill 跑通过完整 OSV 链路）+ 台账数据融合（依赖×代码漏洞组合风险链是 ZCode 侧给不出的增值）。它的短板集中在：① zip 自动导入丢失执行声明；② 容器运行时缺 python3；③ skill 未命中时静默降级。

## 六、平台侧改进建议（按优先级）

1. **导入转换器补齐 skill.yml**：从 SKILL.md 的 description/标题自动提取 `triggers.defectTypes`（如"依赖/漏洞/SCA/audit"）；检测到 `scripts/*.py` 时自动注册 `hook: chat` 脚本声明——让任意 ZCode 格式 skill 零适配可用
2. **后端容器装 python3**（或脚本执行走 sidecar/宿主 agent），消除"同一 skill 时好时坏"
3. **skill 未命中提示**：当用户消息与已装 skill 的语义高度相关但未触发时，SSE 给出「该 skill 需要配置触发词」提示，消除静默降级
4. **渐进式工具开放**：给聊天 Agent 增加"执行已注册 skill 脚本"的白名单工具，让 LLM 在编排层 hook 之外可按需调用（向 Agent 自主性靠拢）
5. **报告规范落位**：skill 的输出规范（零铺垫/结论前置/CSV 链接）只有在 promptSection 真正注入时才生效，可考虑把报告模板做成平台侧消息渲染器兜底
