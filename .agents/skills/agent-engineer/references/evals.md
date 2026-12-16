# 评测与观测

这个项目的评测底子很好：`AICodeaudit/eval/README.md` 里记着九轮「改一处、重跑、对比」的真实历史。要做的是把它从「靠人记得」变成每次都照做的固定流程。

## 现有的家底

| 东西 | 位置 | 用途 |
|---|---|---|
| 评分器 | `AICodeaudit/eval/score-benchmark-project.py` | 平台结果对标签算精确率、召回率、F1 |
| 打包器 | `AICodeaudit/eval/package-benchmark-artifacts.py` | 把基准打成能上传的 zip，标签另存（不进包） |
| 根因语料打包 | `AICodeaudit/eval/package-root-cause-corpus.py` | 生成合成用例，标签在包外 |
| 根因评测契约 | `AICodeaudit/eval/root-cause-contract-v2.md` | 独立根因评测的规则、盲审流程 |
| 深链基准 | `AICodeaudit/eval/deep-chain-benchmark/` | 以 `manifest.json` 为准：现为第 3 版，25 例——Java 16（12 漏洞 + 4 安全）、Go 4、Node 2、Python 2、C# 1；2–5 跳。README 里的「19 例」是第 2 版的口径 |
| 其他基准 | `authz-logic-llm`、`authz-operation-pairs`、`authz-capability-50`、`authz-autonomy-regression`、`realworld-corpus` | 权限、越权、真实 CVE 等 |
| 离线回归 | `AICodeaudit/eval/tests/` | 不联网、不调模型的单元测试 |

评分器的四种用法（参数细节看脚本的 `--help`，平台地址和账号也在那里，不写进本文档）：

```bash
# 1. 单项目：对已扫描的平台项目按标签对账
python3 eval/score-benchmark-project.py --project <项目ID> --labels <标签文件>

# 2. 真实 CVE 差分：漏洞版与修复版各一个项目
python3 eval/score-benchmark-project.py --gold-diff <差分标签文件>

# 3. 独立根因评测：不调模型，没有独立裁决的发现保持「未知」
python3 eval/score-benchmark-project.py --root-cause-truth <真值> --root-cause-runs <运行导出> --root-cause-artifacts <制品目录>

# 4. 离线自测
python3 eval/score-benchmark-project.py --selftest
```

离线回归（改了 `eval/` 下的脚本后必跑）：

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s eval/tests
```

## 跑一轮的标准流程

1. **打包**：`package-benchmark-artifacts.py`，得到 zip 和标签文件。
2. **上传并全量扫描**。建项目时注意：同一 systemId 下的多个项目必须错开 version，否则接口会静默返回旧项目并覆盖它的配置。
3. **等审计跑完**。
4. **对账**：用评分器按同一份标签算分。
5. **记录**：在 `AICodeaudit/eval/README.md` 追加一节。

跑一轮要调用真实模型，**花钱、要平台在线**。开始前先报预算，金额大时要用户点头。

## 给「命中缺陷复核」这条轨做对照评测

上面的基准和流程都是巡检轨的。复核轨审的是静态扫描出来的候选，现有基准制品在今天的规则下扫不出候选（深链 Java 16 例扫出来 1 条，还被精度过滤掉），要换做法。2026-12-16 实跑出来的配方：

- **拿一个主平台上扫过、审过的真实项目当制品**，原 zip 在 uploads 卷或 MinIO 的 `artifacts/` 下。先在主库查它每个缺陷花了多少 token（`agent_conversation_log` 按 `defect_id` 汇总），再定留几例：单轮目标一个约 10 万，多轮的 40 万起，ShenYu 这种一个目标 25–50 万。用缺陷签名（类型 + 文件 + 方法 + 行号）裁出几例的小样本，两臂用同一份签名。
- **`fileUuid` 要存带扩展名的存储文件名。** `TaintArtifactSession` 按它直接拼路径开 zip；`eval/authz-capability-50/e2e/run_e2e.py` 的 `file_uuid_of` 为了巡检评测把扩展名去掉了，照抄会让污点追踪报 NoSuchFileException，扫描出 0 个候选。
- **混语言的制品一次扫描落两个成功的扫描任务**（比如 INTERNAL 和 GO_DEEP）。复核批次的候选源只认后结束的那个任务的漏洞行（`VulnerabilityServiceImpl` 的 `resolveScopedTask`），另一个任务的行看不见。只测一种语言，就把别的语言的条目去掉再打包。
- **扫描成功后平台会自动派发复核批次**（`ai.audit.auto-start-after-scan`，默认开），它先占住缺陷的审计租约，之后再发起的批次会全部「互斥跳过」。对照评测把它关掉，裁完候选再自己发；不关就用 `attachIfActive=true` 接管它。
- **候选要过项目的置信度阈值**（`selectCandidates`，大于等于才进）。`run_e2e.py` 的 `provision` 写的是 0.5，静态候选不少是 0.45，进不了批次——先把项目的 `ai_audit_confidence_threshold` 调到阈值以下。
- **两臂怎么配**：两个开关都能用环境变量覆盖（环境变量 AI_AUDIT_RUN_RESUME_ENABLED、AI_AUDIT_AGENT_HISTORY_SEED_ENABLED），同一个后端容器换 env 重启即可。
- **看什么**：`agent_conversation_log` 按 `session_id, run_id` 分组，一个会话里有几个 run 就是几轮；多轮会话里后续轮的首条输入（`role='assistant'` 行里最早的 `prompt_tokens`）是历史种子开销的直接读数。续跑事件看 `agent_execution_events` 里 `event_type='RUN_END'` 的 `payload_json`。
- **单轮会话上这两个开关不起作用**：没有历史可带，模型调用也没失败。在这种样本上两臂的差别全是轮间波动（同一批 8 例，两遍每例 token 从 10 万到 15 万都有），不能拿来判成本。
- **2026-12-16 那次的读数**（三遍合计 19 个 run、约 280 万 token，另有中途取消的 ShenYu 一遍约 180 万）：开关全开与全关在同 8 例上逐例结论一致；就地恢复触发 1 次、救回 1 次；历史种子触发 0 次。整次评测的花费要连同取消的那一遍一起报。

## 这个项目已经形成的规矩

- **同口径才可比。** 打包协议、分母不同的历史成绩不直接比。
- **基础设施失败和能力失败分开记。** 超时、限流不算判错。
- **旧批次的残留结果会污染精确率。** 重跑前清掉，或逐行对账。
- **安全样例成对设计。** 每个漏洞样例配一个「做了正确防护」的版本，专门测误报。
- **标签不进包。** 评分前查模型输出里有没有出现基准的编号或原名，出现则该例作废。
- **评分工具不调模型**，不自动判定业务真值。
- **一轮只改一处**，逐轮记录。
- **深链和 authz 基准的分数是两轨合并的**：静态扫描报的加上 Agent 巡检报的。要看 Agent 单独的表现，加 `--discovery` 只计某一来源（取值 SAST、LLM、HYBRID；缺省为全部）。

## 历史成绩

README 记录截至 2026-10-31 的终版。例数按语言分轨；authz-Java 的 33 例是当时的打包口径，现在的打包器产出的 Java 包是 25 例，README 明说旧成绩不能直接比：

| 基准 | 例数 | 精确率 | 召回率 | F1 |
|---|---|---|---|---|
| deep-chain-Java | 16 | 0.86 | 1.00 | 0.92 |
| authz-Java | 33 | 1.00 | 0.65 | 0.79 |
| authz-Go | 8 | 1.00 | 0.60 | 0.75 |

从第一轮到这一版一共九处修复，提升最大的三处：补控制面入口的提取（F1 +0.62）、修正 IDOR 的守门语义（召回 0.67 → 1.00）、修正鉴权绕过的守门条件。

**这些数字只代表那一天。** 代码一直在改，开始新一轮改进之前先重跑一遍，拿到今天的基线。

## 建一个新的评测集

1. **从真实失败来。** 20–50 个取自真实失败的任务就是好的起点。[A6] 目标 200 个以上，其中 50–100 个是失败样本——失败样本才是关键。[B12]
2. **成对。** 每个漏洞配一个安全版本。
3. **标签放包外**，每条记录输入、输出、元数据、标签。
4. **通过标准尽量二值**：报对、报错、漏报。主观项用赢、输、平，不用 1–5 打分。[B11][B12]
5. **评结果，不评路径**——除非路径本身就是要求。[A6]
6. **分开评**：是否遵循指令、是否选对工具、参数是否正确、结论是否正确，各算各的。[B2]
7. **留出约四分之一**不参与调参，最后才用。[B12]

## 用模型当评分器

项目现在不这么做（评分不调模型，独立裁决靠盲审）。要引入的话：

- 先与人工对齐：抽 25–50 例人工标注，算一致率。数据不平衡时分开看精确率和召回，或用 Kappa 系数（0.4–0.6 可接受，0.7 以上算好）。[B12][B9]
- 每个维度一个评分器，不设万能判官；先推理再打分；比较题换序跑两遍。[B12]
- 评分器本身要审计，防止被花言巧语绕过。[A6]

## 统计上的三条

1. **报分数带样本量。** 16 例的基准上，1 例就是 6 个百分点。
2. **差几个点不下结论。** 用配对比较（同一批样例上前后各差多少），带区间。[A7]
3. **看稳定性。** 同一任务单次通过率 0.75，连跑三次都对的概率只有约 0.42。[A6]

落到动作上：前后只差 1 例（16 例的基准约 6 个百分点，33 例的约 3 个），不下结论，重跑一遍再定；差 2 例以上，或者「零漏检」被打破，才判定真的变了。

## 先做不花钱的检查，再跑真基准

- 改了 `AICodeaudit/eval/` 下的脚本：跑评分器的 `--selftest` 和离线回归。
- 改了 Java 侧的提取器、守门或循环：跑对应模块的单元测试。比如入口提取和打分的测试在 `backend-scan-orch` 模块（`ControlPlaneEntryExtractorTest`、`EntryInventoryCorpusTest`、`EntryScoringV2Test`），巡检挑选逻辑的测试在 backend 模块（`PatrolCoverageTest`）。
- 本机跑 backend 模块测试的可用命令（2026-12-16 核对）：在 `AICodeaudit` 根目录执行 `JAVA_HOME=/Library/Java/JavaVirtualMachines/jdk-1.8.jdk/Contents/Home mvn -o -pl backend -am test -Dtest='<测试类通配>' -Dsurefire.failIfNoSpecifiedTests=false`。两个坑：`/usr/libexec/java_home -v 1.8` 解析到的是 JRE（报「No compiler is provided」）；只在 `backend` 目录里跑会用 `~/.m2` 里过期的 `backend-scan-orch` 包，工作区那个模块有新类时编译不过。
- 改动前后对比要两套互不干扰的平台时，照 2026-12-16 那次的做法：从主 `docker-compose.yml` 的 backend 定义派生一份只含 backend + 独立 MySQL 的 compose，挂到主网络复用 neo4j / minio / worker，用主目录的 `.env`；新库要播种 `env_variables`、`ai_provider_entries`、`skill_engine_config`、`ai_purpose_bindings` 四张表（缺 `ai_purpose_bindings` 会报 `SHARED_ENDPOINT_MISSING`），上传许可证，建一条业务线。共享的 uploads 卷按项目 ID 分目录，隔离栈的 1 号项目会写进去，用完要清。

离线检查通过只说明工具没坏，**不说明效果没退步**。最终判断必须重跑真基准。

## 改进的标准循环

```
1. 重跑基准，拿到今天的基线（P / R / F1，每个缺陷的 token 与耗时）
2. 取失败样本，逐条归因（improving.md）
3. 只改一处
4. 同一基准、同一口径重跑
5. 对比；差距小、样本少 → 再跑一遍或加样本
6. 记到 AICodeaudit/eval/README.md
```

记录的写法沿用 README 里的表格：

```markdown
### 第 N 轮：<这一轮改了什么>（日期）

- 改动：<文件与改动一句话>
- 基准：<哪个基准、多少例、项目 ID>
- P / R / F1：前 → 后
- 每个缺陷的 token 与耗时：前 → 后
- 归因变化：<哪几例从漏检变成命中，或反过来>
- 备注：<基础设施失败、残留数据、已知干扰>
```

## 观测：盯这几个数

| 要看的数 | 出处 |
|---|---|
| 每个缺陷调了几次模型、各花多少 token、多久 | `agent_conversation_log` |
| 调了哪些工具、哪一步慢、工具报错 | `agent_execution_events` |
| 复核率，按原因分桶 | `reviewReasonCode` 落在 `project_findings.review_reason_code` |
| 失败类别计数 | `AgentFailureClassifier`；`ai_audit_logs.error_code` |
| 批次审了多少、有没有出错或暂停 | `ai_audit_batch_jobs`；预算熔断的码是 `AI_BUDGET_EXCEEDED`（`BatchBudgetBreaker`） |

**从批次号查到逐缺陷的消耗。** 用户手里通常只有批次号，而 `agent_conversation_log` 里没有批次号，要借项目和时间窗来圈：

```sql
-- 1. 批次本身（拿 project_id 和起止时间；查不到这一行，说明用户说的批次号来自别的页面）
SELECT id, status, project_id, total_count, processed_count, skipped_count, failed_count,
       error_message, created_at, updated_at
FROM ai_audit_batch_jobs WHERE id = ?;

-- 2. 这个项目在该时间段里最贵的缺陷
SELECT defect_id, COUNT(*) AS turns, SUM(prompt_tokens) AS in_tok,
       SUM(completion_tokens) AS out_tok, SUM(duration_ms) AS ms
FROM agent_conversation_log
WHERE project_id = ? AND created_at BETWEEN ? AND ?
GROUP BY defect_id ORDER BY in_tok + out_tok DESC LIMIT 10;

-- 3. 对头名缺陷逐轮看
SELECT turn_number, role, tool_name, prompt_tokens, completion_tokens, duration_ms
FROM agent_conversation_log WHERE defect_id = ? ORDER BY turn_number, id;
```

时间窗是近似圈法：批次暂停后续跑，或同一项目同时有别的活动，窗口里会混进别的东西，下结论前先核对。平台里还有一张批量系统扫描的表（`batch_system_scan_jobs`），和 AI 审计批次不是一回事。

**实体在哪**：`AiAuditBatchJob`、`AnalysisRun`、`ProjectFinding`（`review_reason_code` 列所在）这几个实体在 `backend-scan-orch` 模块，不在 backend 主模块。

查一次运行的三条只读 SQL（平台环境的连接方式见项目技能 `manual-review-analysis` 第一步，那里只借用连接命令）：

```sql
-- 某个缺陷逐轮的消耗
SELECT turn_number, role, tool_name, prompt_tokens, completion_tokens, duration_ms
FROM agent_conversation_log WHERE defect_id = ? ORDER BY turn_number, id;

-- 某次运行的每一步
SELECT turn_no, event_type, tool_name, status, duration_ms
FROM agent_execution_events WHERE run_id = ? ORDER BY id;

-- 某个批次的失败分布
SELECT event_type, status, error_code, COUNT(*) FROM ai_audit_logs
WHERE job_id = ? GROUP BY event_type, status, error_code;
```

现成的查询入口：`AgentConversationLogRepository.findByDefectIdAndRunIdOrderByTurnNumberAscIdAsc`、`AgentExecutionEventRepository.findByRunIdOrderByIdAsc`、`AiAuditLogService.search`（按项目、缺陷、批次过滤）。前端看执行黑板：`BlackboardModal.tsx`。

## 已知的缺口

- 没有链路追踪，也没有指标体系；前端几处统计口径不一致。
- 评测花的钱没有单独汇总。
- 基准样本量小（16–33 例），小的提升分辨不出来。
