# 请求防护链 AI 识别与可视化设计方案

- **日期**：2026-09-29
- **状态**：设计讨论稿（待评审）
- **背景**：源自「过滤器 → 拦截器 → Valve 管道 → 接口」架构图需求的深度分析，以及「提取手段采用 AI 识别而非确定性 pattern 匹配」的方向决策。
- **关联**：`docs/SAST与LLM一体化审计引擎目标方案.md`、`docs/自建Agent体系设计开发方案.md`；渲染端采用开源项目 [tt-a1i/archify](https://github.com/tt-a1i/archify)（v3.0.1，本地克隆位于 `~/Documents/trae_projects/archify`）。

---

## 1. 背景与目标

在 Java Web 项目的代码审计中，「一个接口到底经过了哪些防护」是判断漏洞可利用性的核心问题：鉴权、净化、编码类检查分布在 Filter / Interceptor / Valve 各层，且**不同接口绑定的防护组合不同**。当前这些信息散落在源码与配置中，审计员需要人工拼装。

本方案要交付的能力：

1. **识别**：从被审计工程中提取请求防护链事实（哪层、哪些组件、按什么顺序、覆盖哪些接口）；
2. **可视化**：生成可交互的防护链架构图，支持三类查询——点接口看完整防护链、点防护组件看覆盖面、发现无鉴权上游的接口（覆盖缺口）；
3. **可审计**：图上每条绑定关系都能回溯到源码注册点，缺口类高危断言经过二审，最终可作为审计报告证据链的一部分。

**核心决策（已定）**：信息识别采用 **AI 识别**，不采用手写的确定性 pattern 匹配提取器。理由与边界见 §4。

## 2. 需求还原：真实的请求处理顺序

原始需求描述为「过滤器、拦截器、Valve、接口」，但 Tomcat + Spring MVC 的真实执行顺序是反的——**Valve 在最外层，Filter 居中，Interceptor 最贴近接口**：

```
客户端请求
  → Engine 管道（Valve 链）
    → Host 管道（Valve 链）
      → Context 管道（Valve 链）
        → Filter 链（按注册顺序，如 EncodingFilter → AuthFilter → XssFilter）
          → DispatcherServlet 路由匹配
            → Interceptor.preHandle（按 order）
              → Controller 接口方法
            ← Interceptor.postHandle
          ← 视图渲染 / afterCompletion
        ← Filter 的 response 通路
      ← Valve 的 response 通路
```

**顺序是安全语义的一部分**：防护组件在链上的位置决定它能看到什么。Valve 里做鉴权看到的是未经解码的原始 URI；净化过滤器若在参数被二次解码之后执行则等于失效。因此审计结论必须表述为「第几层、什么顺序、什么条件」，图的第一性要求是**表达有序的、分层的执行管线**。

> 注：AI 识别天然跨框架（Struts2 拦截器栈、WebFlux WebFilter、网关 Filter 链等），无需为每种框架限定本方案；但顺序语义必须按目标框架还原，不得凭直觉排列。

## 3. 核心抽象：接口 × 防护绑定矩阵

「不同接口可能有不同的拦截器」意味着这不是一张拓扑图问题，而是一个**绑定矩阵**问题：

| 维度 | 数据来源（典型） |
|---|---|
| Filter 生效范围 | `@WebFilter`、`web.xml`、`FilterRegistrationBean` 的 URL pattern |
| Interceptor 生效范围 | `WebMvcConfigurer.addInterceptors` 的 `addPathPatterns` / `excludePathPatterns` |
| Valve 生效范围 | `server.xml`、Context 级配置、自定义 `ValveBase` 子类 |
| 接口 | `@RequestMapping` 系列注解的路径集合 |

**绑定关系 = 注册点路径语义与接口路径的求值结果。**

审计视角下，矩阵上最有价值的信息不是「边」，而是**「缺边」**——某接口的上游没有连到任何鉴权类组件，即一个鉴权绕过候选发现。本方案的可视化与识别管线都围绕「补全矩阵、暴露缺口」展开。

### 3.1 可达性即审计查询

- 点一个**接口** → 上游可达性 = 它实际经过的完整防护链（「这个接口被谁保护」）；
- 点一个**防护组件** → 下游可达性 = 它覆盖的全部接口（「这道闸管到哪」）；
- 上游链中缺少鉴权类节点的接口集合 = **覆盖缺口 = 审计发现候选**。

### 3.2 有效防护链指纹分组（图的可读性关键）

全量「接口 × 防护」边图在大项目上是毛线球（200 接口 × 15 防护组件）。但接口的有效防护链（如 `Valve 链 → EncodingFilter → AuthInterceptor`）大量重复。**将指纹相同的接口折叠为一个带计数的组节点**，图收缩为十几条清晰的链路族；计数异常小的族（如「仅 2 个接口走这条短链」）天然成为审计重点。

指纹分组逻辑属于本平台转换器（不属于 Archify）。

## 4. 数据获取：AI 识别 + 确定性支撑的分工

### 4.1 为什么选择 AI 识别（而非确定性 pattern 提取器）

确定性提取器的死穴不在 AntPathMatcher 求值（那是 Spring 的精确语义），而在**真实项目注册习语的混乱长尾**：

- 路径写在常量、配置文件、`@Value` 注入，甚至运行时拼接；
- `FilterRegistrationBean` 编程式注册、`web.xml` 与注解混用、多 `WebMvcConfigurer` 合并；
- `@Profile` / `@ConditionalOnProperty` 条件装配——特定环境下组件未注册；
- 自定义 Valve、自定义注册中心、AOP 伪装的「拦截器」；
- 框架多样性：每种框架写一套提取器是无底洞。

每项都是「读懂代码才能判断」的任务，是 AI 的主场。AI 还能完成提取器做不到的**语义分类**：名字叫 `LogFilter` 的类可能在验 token，名字叫 `AuthInterceptor` 的可能是死代码——防护组件的实际作用是理解问题。

### 4.2 AI 裸跑的两个坑（及对策）

| 坑 | 表现 | 后果 | 对策 |
|---|---|---|---|
| **完备性（漏）** | 让 Agent 通读 500 文件项目「找出所有注册点」，找到 15 个里的 14 个时与找齐 15 个一样自信 | 漏掉一个 `excludePathPatterns` → 未防护接口被标成「有防护」→ **审计漏报（最严重失败模式）** | 检索交给确定性盘点（§4.3 ①），AI 只「读」不「找」 |
| **可验证性（编）** | AI 断言「接口 X 经过 AuthInterceptor」但无源码回指 | 幻觉绑定 = 凭空造安全结论，不能进报告 | 每条 claim 带源码锚点（file + line + 原文 snippet），typed 输出过 schema 校验 |

### 4.3 管线设计（四段）

```
① 确定性盘点（检索问题——完备性保障，复用现有索引能力）
   扫出全部候选点清单：addInterceptors 调用点、@WebFilter、web.xml、
   FilterRegistrationBean、ValveBase 子类、@RequestMapping 路由表
   输出：一份「必读清单」（几十项，一项不漏）
        │
        ▼
② AI 识别（理解问题——AI 信息识别作用于此）
   对清单中每个注册点，输出 typed JSON：
   { 防护组件, include 路径, exclude 路径, order, 语义角色(auth/审计/净化/编码/...),
     evidence: {file, line, 原文 snippet} }
   对每个防护类：判断实际作用、是否条件装配、是否死代码
   输出：每条 claim 带源码锚点；结果缓存为工件（§6 可复现性）
        │
        ▼
③ 绑定求值
   标准情况（字面量 / 通配路径）：AntPathMatcher 语义精确求值——
     注意：这不是被否掉的「启发式 pattern」，是 Spring 自身的求值规则；
   非标准情况（常量引用、运行时拼接）：AI 逐对判断，标记为较低证据等级（§5）
        │
        ▼
④ 缺口二审
   「接口 X 无鉴权上游」是全图最高危断言 → 单独过一道审阅 Agent
   （复用平台现有 Security Agent 复核模式），确认后才升级为 finding
```

分工原则一句话：**确定性地「找」，AI 地「读懂」，typed 地落盘，高危断言二审。**①③的确定性代码合计不超过两百行，且均为精确语义。

这与平台已有哲学一致：PHP SAST 产调用链与污点证据（确定性）+ Security Agent 复核（AI 判断）；也与 Archify 的哲学一致：LLM 只写 typed JSON，四道门禁（validate → deliver → check → browser-check）保证成品。三者是同一模式的实例：**AI 的输出必须落在带 schema 的结构里、必须带可回溯证据、必须过确定性验证门。**

## 5. 证据模型与诚实性约束

### 5.1 证据分级

| 等级 | 来源 | 可信度表述 |
|---|---|---|
| A（锚定） | AI 识别 + 源码原文锚点 + 标准 AntPathMatcher 求值 | 「静态路径求值显示……」 |
| B（AI 判断） | 非标准路径语义，AI 逐对判断 | 「AI 识别显示……（判定依据：snippet）」 |
| C（缺口） | 无鉴权上游的覆盖缺口 | 必须经 ④ 二审后作为候选 finding 输出 |

### 5.2 措辞红线

静态绑定求值是**静态证据**。报告模板中必须写「静态路径求值显示该接口未经过鉴权拦截器」，不得写「该接口可被未授权访问」——后者需要动态验证。此约束写入生成器的文案模板。

### 5.3 图上的证据呈现

绑定边携带注册点源码锚点（Archify 的 repo-evidence / SRC beacon 机制），图上每条「防护组件 → 接口」的边可点开注册代码原文。AI 识别的结果天然获得可视化证据链。

## 6. 可复现性设计

AI 识别意味着结果**不是 bit 级可复现**——同项目两次运行，个别绑定判断可能漂移。缓解：

1. **②的输出（注册点事实清单）缓存为工件并纳入版本管理**；
2. **绑定矩阵从缓存事实确定性求值**——漂移被限制在「识别」层，报告层可复现；
3. 工件携带 schema 版本号，供增量扫描与差异比对复用（与 `docs/增量扫描落地方案.md` 的思路衔接）。

## 7. 可视化设计（Archify 集成）

### 7.1 两张图，不塞一张

管线的时间语义与绑定的矩阵语义面向不同读者，拆开交付：

**主图（architecture 类型）：防护矩阵图**
- 分层边界（Valve 层 / Filter 层 / Interceptor 层 / 接口层）做泳道式分区；
- 防护节点用 security 语义色（rose），接口按 §3.2 指纹分组折叠；
- 读者交互：focus + reach=upstream/downstream、lens 只看「拦截器 ↔ 接口」关系；
- **覆盖缺口显式化**：无鉴权上游的接口组用独立安全标记节点 + 显式红边画出——让「缺的边」变成一条看得见的边，比指望读者发现「没有边」可靠得多。

**副图（sequence 类型）：单接口请求旅程**
- 只为审计确认过的重点接口按需生成；
- 一个请求从进容器到进接口方法的完整时序，含 `preHandle` 返回 false 的短路分支；
- 用于客户报告中「这个漏洞为什么可利用」的证据图。

### 7.2 生成链路

```
被审计工程 → ①盘点 → ②AI 识别（typed facts 工件）
          → ③绑定求值 + 指纹分组
          → 转换器：facts → Archify candidate JSON（typed，过 schema）
          → node bin/archify.mjs finalize <type> candidate.json out.html
             --repo-root <被审计工程> --quality showcase --json
          → 四道门禁全 pass → 独立单文件 HTML，嵌入审计报告
```

Archify 在链路中只占最后两步（渲染 + 验证），本地已验证可用（v3.0.1，`finalize` 含真实浏览器校验约 7 秒，零运行时依赖，Node ≥ 18）。提取、求值、分组是本平台的地盘；现有 Java 索引能力（注解、路由表）已覆盖①的一大半。

## 8. 待拍板决定

| # | 决定 | 影响 |
|---|---|---|
| 1 | 图的用途优先级：客户交付物（好看、单文件）vs 审计员工作台（高密度、可查询） | 主图信息密度档位 |
| 2 | 防护节点粒度：类级 vs 方法级（`preHandle`/`afterCompletion` 分开） | 建议：类级为主，方法级留给 sequence 副图 |
| 3 | 覆盖缺口的产品形态：仅图上视觉标注 vs 直接回写为平台审计 finding（候选） | 后者使本能力从「可视化工具」升级为「发现引擎」 |
| 4 | AI 识别的模型与提示词归属：复用 Security Agent 体系 vs 独立识别 Agent | 与 `docs/自建Agent体系设计开发方案.md` 对齐 |

## 9. 下一步（验证计划）

1. **②的最小验证（优先）**：挑一个真实 Spring 项目，跑出①的清单，让 Agent 对清单做识别，度量 typed 输出与源码锚点的准确率。该结论直接决定③④是否需要加码。
2. **主图视觉样例**：手工编写一个 5 接口、2 拦截器、1 缺口的 Archify candidate JSON，验证指纹分组折叠与「红边缺口」画法。半天量级，视觉方案确认后再动提取管线。
3. 样例确认后，按 §4.3 顺序落地①→②→③→④，转换器与指纹分组随③实现。

## 附录 A：Archify 要点备忘

- 安装（Agent 技能方式）：`npx skills add tt-a1i/archify -g`（支持 Cursor / Claude Code / Codex CLI / OpenCode）；
- 本地直接使用：`node bin/archify.mjs finalize <type> candidate.json out.html --quality showcase --json`，前置于 `archify/` 目录，无需 npm install；
- 五种图类型：architecture（组件/边界/关系）、workflow（流程）、sequence（调用时序）、dataflow（数据血缘）、lifecycle（状态机）；
- 更新检查可关闭：环境变量 `ARCHIFY_UPDATE_CHECK_DISABLED=1`；
- 成品为独立单文件 HTML，支持节点详情（Semantic Passport）、上下游可达性、路径点亮、搜索、主题切换、PNG/SVG/WebM 导出。
