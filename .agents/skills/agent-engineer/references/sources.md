# 来源与术语

三类依据，正文里这样标：

- **项目证据**：直接写文档或类名，例如「`AICodeaudit/eval/README.md` 第 6 轮」。
- **官方来源 [A*]**：Anthropic 的工程文章与文档。
- **其他来源 [B*]**：其他厂商的官方文档，以及一线实践者的文章。

标「（归纳）」的是从来源推出来的结论，不是原话。联网核对日期 **2026-12-16**；日期是页面上标明的发布或更新日期，「未标日期」是页面上没有。

## 官方来源（Anthropic）

**[A1] Building effective agents** · 2024-12-19
https://www.anthropic.com/engineering/building-effective-agents
工作流是按预先写好的路径编排模型和工具；Agent 是模型自己决定流程。最成功的实现没用复杂框架。只在步骤数无法预测时才用 Agent，代价是错误会累积。优化工具比优化整体提示词更值。成功的关键是度量性能、不断迭代。

**[A2] Effective context engineering for AI agents** · 2025-09-29
https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents
上下文越长，模型准确召回越差。目标是「最小的一组高信号内容」。压缩能续命；状态可以写到上下文之外；子 Agent 用干净的上下文探索，只回传摘要；预取和按需检索结合最好；工具要精选。

**[A3] Effective harnesses for long-running agents** · 2025-11-26
https://www.anthropic.com/engineering/effective-harnesses-for-long-running-agents
长任务的两种失败：想一次做完；见到进展就宣布完成。对策：拆成小步，每段只推进一件；进度记在外部状态文件里；不许删改测试；有能自动判定通过与否的验证。

**[A4] How we built our multi-agent research system** · 2025-06-13
https://www.anthropic.com/engineering/built-multi-agent-research-system
多 Agent 有效主要因为能花足够的 token：比单 Agent 高 90.2，约为对话的 15 倍 token。工作量按问题复杂度分配。委派要写清目标、输出格式、工具与来源指引、边界。评测从约 20 条查询起步。

**[A5] Writing effective tools for agents — with agents** · 2025-09-11
https://www.anthropic.com/engineering/writing-tools-for-agents
工具是确定性系统和不确定的 Agent 之间的契约，要按 Agent 的用法设计。工具不是越多越好；描述的小改动可能带来明显提升；返回要瘦；报错和截断提示要能引导模型换更省的办法。

**[A6] Demystifying evals for AI agents** · 2026-01-09
https://www.anthropic.com/engineering/demystifying-evals-for-ai-agents
评测 = 给输入，对输出打分。评结果不评路径。从 20–50 个取自真实失败的任务起步。分层：能力评测、回归评测，各管一段。评分器要防绕过、要和专家校准。用「多次都通过」衡量稳定性。

**[A7] A statistical approach to model evaluations** · 2024-11-19
https://www.anthropic.com/research/statistical-approach-to-model-evals
报分数要带不确定度（95% 置信区间）。样本不独立时误差会大好几倍。比较两个系统用配对差，消掉题目难度的方差。

**[A8] Best practices for Claude Code** · 未标日期
https://code.claude.com/docs/en/best-practices
给 Agent 一个它能自己跑、能返回通过或不通过的检查。把团队流程写成技能文件。常驻说明只写仓库里读不出来的东西，且要短。

**[A9] Equipping agents for the real world with Agent Skills** · 2025-10-16（2025-12-18 更新）
https://www.anthropic.com/engineering/equipping-agents-for-the-real-world-with-agent-skills
技能是一个带 SKILL.md 的目录。核心原则是渐进披露：元数据常驻，正文按需，链接的文件再按需。先评测、看它在哪里卡住，再写技能。

## 其他来源

**[B1] OpenAI · A practical guide to building agents** · 2026-01-15
https://openai.com/business/guides-and-resources/a-practical-guide-to-building-ai-agents/
适合 Agent 的三类场景：复杂决策、难维护的规则、非结构化数据。先用最强模型建基线，再考虑换小的。拆分的信号：分支逻辑复杂或工具过载，且改工具描述无效。多 Agent 两种形态：把子 Agent 当工具调（Manager）、把任务转交出去（Handoff）。人工介入的两个触发：连续失败超阈值、不可逆的高风险动作。

**[B2] OpenAI · Evaluation best practices** · 未标日期
https://platform.openai.com/docs/guides/evaluation-best-practices
尽早、经常评测，不要凭感觉。记全日志，从日志里挖评测用例。分层评：流程逐步评；单 Agent 加工具选择和参数正确；多 Agent 再加转交准确率。是否采用多 Agent 架构应由评测驱动。模型评分器用成对比较或通过/不通过更可靠。

**[B3] OpenAI · Function calling** · 未标日期
https://developers.openai.com/api/docs/guides/function-calling
工具要通过「实习生测试」：只凭给模型的信息，人也能用对。同时暴露的工具少于 20 个。总是先后调用的函数合并。已知的参数不要让模型填，由代码传入。

**[B4] OpenAI · Prompt engineering** · 未标日期
https://developers.openai.com/api/docs/guides/prompt-engineering
指令按「身份、规则、示例、上下文」组织。可复用的指令放在最前面以命中缓存。每次工具调用之后先反思再继续。

**[B5] OpenAI Agents SDK · Agents** · 未标日期
https://openai.github.io/openai-agents-python/agents/
只读请求只暴露只读工具。工具调用之后重置工具选择，防止死循环。编排两式：子 Agent 作为工具、或转交。

**[B6] Google ADK · Evaluate agents、Workflows** · 未标日期
https://adk.dev/evaluate/ · https://adk.dev/workflows/
评测集从真实会话里存。轻量的做回归，重的低频跑。效率指标（调用数、token、时长）只上报不判失败。固定流程用模板，开放问题才用协作式。

**[B7] Microsoft Azure Architecture Center · AI agent orchestration patterns** · 页面标明 2026-12-09 更新
https://learn.microsoft.com/en-us/azure/architecture/ai-ml/guide/ai-agent-design-patterns
先选复杂度层级：直接调模型、单 Agent 加工具（企业的常见默认）、多 Agent；每升一级都增加协调开销和故障模式。多 Agent 的正当理由：提示词过长、工具过载、安全边界、并行专长。跨 Agent 传递前先压缩。maker-checker 要有验收标准、迭代上限和兜底。非确定输出的测试用评分标准或模型评分，不用精确匹配。

**[B8] LangChain · 2027 State of Agent Engineering** · 调查期 2026-11-03 至 12-07，1106 人
https://www.langchain.com/state-of-agent-engineering
87% 的团队已在跑评测；70% 用模型当评分器。长任务的轨迹长到人工无法逐条审。只有 31% 把生产数据用于抓回归。

**[B9] Hamel Husain · Your AI Product Needs Evals** · 2024-03-29
https://hamel.dev/blog/posts/evals/
失败的产品多半缺评测体系。三层：断言式的单元测试、人工加模型评分、A/B。看数据没有捷径：「一直读日志，直到学不到新东西」。评分器要和人工样本对比着迭代。

**[B10] Chip Huyen · Agents** · 2025-01-07
https://huyenchip.com/2025/01/07/agents.html
错误会累积：每步 95% 准确，10 步后约 60%，100 步后不到 1%。规划与执行解耦，计划先验证再执行。失败模式：调了不存在的工具、参数错、目标错、超时、假完成。

**[B11] Eugene Yan · Task-Specific LLM Evals** · 2024-03-31
https://eugeneyan.com/writing/evals.md
通用基准和实际表现几乎不相关，评测必须针对任务，尽量二值化。

**[B12] Eugene Yan · Product Evals in Three Simple Steps** · 2025-11-23
https://eugeneyan.com/writing/product-evals.md
目标 200 个以上样本，其中 50–100 个失败样本。通过标准用通过/不通过，比较用赢/输/平，不用 1–5 打分。每个维度一个评分器。约四分之一留作 hold-out。评分器与人工用 Kappa 校准。样本量与误差：200 个样本的 95% 区间约 ±2.4%，误差随样本量的平方根缩小。

## 未能取得的来源

- Kaggle 上的 Google《Agents》白皮书：页面靠脚本渲染，抓不到正文，以 [B6] 替代。
- OpenAI《A student's guide to writing agents》：地址失效。
- 调研时想找的两篇 Anthropic 评测文章在官方索引里不存在，以 [A6] 替代。

## 术语表（大白话）

| 术语 | 意思 |
|---|---|
| Agent（智能体） | 让模型自己决定下一步做什么的程序：调工具、继续查、还是结束 |
| 工作流 | 步骤写死在代码里，模型只负责其中几步判断 |
| 提示词 | 给模型的任务说明书 |
| 上下文窗口 | 模型一次能读进去的全部内容，有上限 |
| token | 模型读写文字的计量单位，按它计费 |
| 工具 | 模型可以调用的一个功能，比如「查谁调用了这个方法」 |
| 内循环、外循环 | 内循环是审一个缺陷时「问、取代码、再问」的过程；外循环是一批缺陷的筛选、并发、守门 |
| 轮 | 内循环里模型的一次回答 |
| 补码 | 模型说「还要看某几个方法」时，程序去把源码取来 |
| 守门 | 模型给出结论后、写进数据库前，由代码执行的检查 |
| 压缩 | 内容太长时，把旧的部分换成摘要 |
| RAG | 先从资料库里查出相关片段，再交给模型 |
| 评测、基准 | 准备一批带标准答案的题让 Agent 做、算分；固定的那批题叫基准 |
| 精确率、召回率 | 报出来的里有多少是对的；该报的里有多少被报出来了 |
| 回归 | 改完再跑同一批题，看有没有变差 |
| 影子对照 | 新旧两种做法同时跑、比对结果，但只有旧的生效 |
| 调度智能体、领域智能体 | 多个各管一摊的 Agent 里，负责分活的和专精一类问题的 |
| 幂等 | 同一件事做多少遍，结果都一样 |
| 熔断 | 花费或失败超过阈值时自动停下 |
