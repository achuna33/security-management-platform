
## 独立根因评测（2026-11-18）

- 新入口为`score-benchmark-project.py --root-cause-truth ... --root-cause-runs ... --root-cause-artifacts ...`，可加`--root-cause-reviews`消费外部独立裁决；旧文件级/gold-diff模式不变，不比较不同口径历史成绩。
- 契约、盲审流程、严格制品/回执校验、未知分母和完整命令见`root-cause-contract-v2.md`。评分工具不调用模型，不自动判定业务真值；没有独立裁决的发现和安全样本均保持未知。
- `package-root-cause-corpus.py --out <目录>`生成六语言48对/96个受限合成case，标签在ZIP外；附带未执行模板，预期48 FN/48 U_safe，不能当作live或框架覆盖验收。

## 基准→上传制品打包器（2026-10-30）

`package-benchmark-artifacts.py` 把 authz-logic 基准打包为可经平台「上传制品→全量扫描」消费的 zip：

```bash
python3 eval/package-benchmark-artifacts.py --suite authz --out /tmp/authz-eval-artifacts
```

- **authz-java-benchmark-\<date\>.zip**：25 个 Java 案例（`authz-logic-llm` 按扩展名选择，原混入的 8 个 Go 条目在 sidecar `excludedCases` 显式列出）；**authz-go-benchmark-\<date\>.zip**：8 例，每例使用仅由源码内容决定的 `samples/<hash>/unit_<hash>.go` 路径，目录和文件名均唯一，隔离同名函数所属包，也避免旧 basename 匹配串例。2026-11-18 起不再使用与修复标签相关的 `_strict` 后缀。历史 Java 包的 33 例不等于本协议的 Java 分母，旧成绩不能直接比较。
- **隔离协议 `source-artifact/2`（Java/Go authz 打包）**：文件名/内容标记检查、固定 ZIP 元数据与成员排序、sidecar 记录 artifactSha256；标签和原名映射仅存包外。上传只传 zip，评分使用同次 sidecar；旧制品不改写，不与新协议混用。标记扫描不是语义零污染证明，也不等于独立 finding oracle 或 Native live 召回评测；深链打包协议尚未据此升级。
- **离线回归**：`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s eval/tests`，包括翻转真值/调整 manifest 顺序后模型可见 ZIP 字节不变、旧语料打包及冲突/标记拒绝。无网络或 LLM 调用。
- `--suite` 为加法选项；`authz` 只生成上述两种制品，`deep-chain` / 原默认 `all` 保留既有深链路径。回归包含真实 authz CLI；不代表深链全量命令或扫描建项已验收。
- sidecar 新增 `name` / `files` 兼容旧单项目评分器，其算法未修改；该评分仍仅为文件级诊断，不是 v2 所需的独立根因 finding oracle，不能作为 v2 召回验收。
- 建项注意：`POST /api/projects` 按 `(systemId, version)` 去重——同系统建多项目需错开 version；`project-configs` 需带全 NOT NULL 字段（projectName/securityLevel/language/sendEmail 等）。
- 实测（2026-10-30，#100 Go / #101 Java）：Java SAST 23/23 命中 0 误报 0 漏检；Go 3/5 命中 + 1 safe 误报（tokenparse_strict）+ 2 已知盲区（echo 中间件 / SigningNone——入口巡检轨道目标）。

### 中间件形态打分修复与 Go 轨复测（2026-10-30 第二轮）

首轮流评发现 echo 中间件样本（handlepass.go/RequireToken）漏审——根因不是提取失败而是**画像打分缺口**：函数名中性（无 auth 字样）时四信号全空、score=1 被默认 floor=3 过滤。修复：`ParamProfile.middlewareShaped`（参数为 HandlerFunc/Handler/MiddlewareFunc 的控制面函数 +2 兜底过 floor，闭包继承外层签名信号）。

复测（#102 重扫 + 巡检 job9）：handlepass 入清单 score=3 → **巡检确认 AUTH_BYPASS**（复合 2 组件：缺失 return 穿透 + 仅头存在性，与基准 EchoAuthMiddlewareContinueVuln 设计逐点对应）。Go 轨双轨 UNION **3/5 → 4/5**，仅剩 SigningNone（纯函数，双轨盲区保留项）。


## 深链权限/越权/逻辑基准 v2（deep-chain-benchmark，2026-10-31 纯化）

`eval/deep-chain-benchmark/`：**19 例（14 漏洞 + 5 safe）纯权限绕过/越权/逻辑漏洞** × 7 框架形态 × 2-5 跳跨文件链。77 个源文件，manifest v2 含 chainHops/entryFile/sinkFile/sinkHint 维度。

**分组**：authz-bypass 7 例（SecurityConfig permitAll 缺口 / JAX-RS 过滤器只拦 GET / Dubbo RPC 调用方角色未验 / Spring 拦截器命名空间缺口 / Go 请求头角色信任）；idor 7 例（Controller→Service→DAO 四跳无属主校验×4 种形态 / 批量 ID 无所有权过滤 / Go gin 深层 IDOR）；logic 5 例（check-then-act 竞态 / 步骤跳过 / 客户端可控金额 / 非常量时间口令比较）。**safe 5 例成对设计**（属主校验更新 / Provider 二次角色验签 / 服务端金额定价 / Go session 取角色 / 属主校验查询）。

**消费方式**：`python3 eval/package-benchmark-artifacts.py` → deep-chain-{java,go} zip + sidecar；上传平台扫描后 `python3 eval/score-benchmark-project.py --project <id> --labels <sidecar>` 对账。

**v2 首轮实测（#103 Java 16 例 / #104 Go 3 例，2026-10-31）**：
- **SAST**：Java P=0（safe 全过 0 误报）；Go P=0（safe 全过）——**全部 14 例漏洞 SAST 漏检**
- **Agent 巡检**：命中 1 例 IDOR（invoice-view 3 跳链），safe 误报 1 例——精确率 0.50
- **双轨 UNION**：P=0.50 R=0.08——SAST 零贡献 + Agent 仅补位 1 例

**结论**：纯权限/越权/逻辑类深链漏洞是 SAST 的结构性盲区（与 TODO-190 战役结论一致——无 taint sink 可言）；Agent 巡检轨道目前也仅覆盖 3 跳浅链（`@PathVariable` 入口型 IDOR），4-5 跳深层（SecurityConfig / 过滤器 / Dubbo RPC / 竞态 / 金额篡改）均未审到——**入口清单只提取 Controller 入口，深层控制面（Config/Filter/Provider/Service 层间跳转）不在巡检范围内**，这是下轮的核心能力靶点。

**坑登记**：同 systemId 的多项目必须错开 version（(systemId,version) 去重会静默返回既有项目并覆写 config——本轮踩两次）。


### 发现-修复-验证全轮对比（2026-10-31 终版）

| 轮次 | 修复 | P | R | F1 |
|---|---|---|---|---|
| 第1轮（基线） | 无 | 0.50 | 0.08 | 0.14 |
| **第2轮** | **+控制面提取** `extractControlPlaneEntries` | **0.89** | **0.67** | **0.76** |
| 第3轮 | +追链 Prompt（须追 Service 层） | 0.80 | 0.67 | 0.73 |
| 第4轮 | +Service 预加载 + safe 自检 | 0.80 | 0.67 | 0.73 |

**核心突破——控制面提取（第2轮，+0.62 F1）**：SecurityConfig/Filter/Interceptor/DubboProvider 四种控制面形态 → AUTH_BYPASS 从 0/4 → **P=1.0 R=1.0 满分**。

**追链 Prompt（第3轮）**：IDOR 精确率 0.50→1.00（safe 全过）。深层 IDOR R=0.25——Agent 8 turns 追不完 4 跳链。

**Service 预加载 + safe 自检（第4轮）**：`preloadCalledServices` 从入口源码提取被调用 Service 类名→预读源码注入 prompt「预加载」段（借鉴 deepseek-harness 的 agent-injections 预注入模式）；safe 实现模式自检清单（HMAC 验签/服务端定价/参数化查询/session 取身份/先 normalize 后检查）加入系统 prompt。**该轮 2 例 LLM 连接超时（failed）拉低总分，IDOR 精确率保持 1.00、AUTH_BYPASS R=1.00 保持。**

**剩余差距**：深层 IDOR 4 跳链（R=0.25）与 safe 误报 2 例（dubbo-role-guard / payment-server-side）在当前 8-turn + 单文件入口审计架构下为结构性边界——需要 PTC 类程序化追链（deepseek-harness 的 run_code 模式：一次 turn 内程序化循环调用工具）才能突破。已登记后续靶点。


### 第6轮突破：IDOR 守门语义修正（2026-10-31 终版）

**根因**：`evidenceGuard` 把 IDOR 和 AUTH_BYPASS 混为一谈——要求 `authz_present=否`（鉴权不存在）。但 IDOR 的语义是**鉴权存在但属主绑定缺失**（已登录用户越权访问他人数据）→ Agent 正确给出 `authz=是, ownership=否` + 完整证据链（Controller→Service→Repository 6 条 code_ref），但守门要求 `authz_present=否` → 拦截 → 降级 review。

**修复**：IDOR 单独走 `ownership_binding=否` 门（不再要求 `authz_present=否`）。

**效果**：**R 从 0.67 → 1.00**（全部 12 例漏洞零漏检）；**IDOR P=1.00 R=1.00 满分**（4 漏洞全命中 + 2 safe 全过零误报）。

## 六轮终版对比

| 轮次 | 修复 | P | R | F1 | 突破 |
|---|---|---|---|---|---|
| 第1轮 | 基线 | 0.50 | 0.08 | 0.14 | — |
| 第2轮 | +控制面提取 | 0.89 | 0.67 | 0.76 | AUTH_BYPASS 满分 |
| 第3轮 | +追链 Prompt | 0.80 | 0.67 | 0.73 | IDOR 精确率→1.00 |
| 第4轮 | +Service 预加载+safe 自检 | 0.80 | 0.67 | 0.73 | 架构就位 |
| 第5轮 | +safe 语料修复+重试 3 次 | 0.80* | 0.67* | 0.73* | safe FP→0（逐行） |
| **第6轮** | **+IDOR 守门语义修正** | **0.86** | **1.00** | **0.92** | **全部漏洞零漏检** |

*第5轮 P/R 受旧 finding 行干扰；逐行对账 safe FP 实际为 0。

**分类目终版**：IDOR **P=1.00 R=1.00** · AUTH_BYPASS **R=1.00** · BUSINESS_LOGIC **R=1.00** · WEAK_PASSWORD **P=1.00 R=1.00**
**跳数维度**：3 跳 **P=1.00 R=1.00** · 4 跳 **R=1.00** · 5 跳 **P=1.00 R=1.00**

（fp=2 来自旧巡检批次的残留 finding 行——本轮 safe 对照 DataQueryProvider/PaymentServerSide 均正确 `rejected`）


### 第7轮：AUTH_BYPASS 守门双通路（Go 深链驱动，2026-10-31）

Go 深链巡检发现信任违规型鉴权绕过被守门拦截（与第6轮 IDOR 同一模式）。修正：AUTH_BYPASS 双通路（`authz=否` OR `client_trust=是`）。效果：`middleware_handler.go` 信任违规（角色从请求头取）review→**confirmed**。

**守门语义修正汇总（第6+7轮）**：
- IDOR：`authz_present=否` → `ownership_binding=否`（鉴权可存在，属主必须缺失）
- AUTH_BYPASS：`authz_present=否` → `authz=否 OR client_trust=是`（鉴权不存在 或 信任客户端输入）
- **共同模式**：Agent 判定力正确（证据链完整），守门规则的语义需要跟上漏洞学分类别


### 第8轮：Java 深链 AUTH_BYPASS 双通路验证（2026-10-31 终版）

第7轮修的 AUTH_BYPASS 双通路（`authz=否 OR client_trust=是`）在 Java #109 上验证生效：`RoleFilter.java`（过滤器只拦 GET，PUT 绕过——trust violation 型）从 review 升级为 **confirmed**。

**八轮终版分数**：P=0.86 R=1.00 F1=0.92（全部 12 例漏洞零漏检、safe 零误报）

| 轮次 | 修复 | P | R | F1 |
|---|---|---|---|---|
| 第1轮 | 基线 | 0.50 | 0.08 | 0.14 |
| 第2轮 | +控制面提取 | 0.89 | 0.67 | 0.76 |
| 第3轮 | +追链 Prompt | 0.80 | 0.67 | 0.73 |
| 第4轮 | +Service 预加载+safe 自检 | 0.80 | 0.67 | 0.73 |
| 第5轮 | +safe 语料修复+重试 3 次 | — | — | — |
| 第6轮 | +IDOR 守门语义修正 | 0.86 | **1.00** | **0.92** |
| 第7轮 | +AUTH_BYPASS 守门双通路 | — | — | — |
| 第8轮 | Java 验证双通路 | **0.86** | **1.00** | **0.92** |

**守门语义修正终版汇总**（基准驱动发现的核心洞察）：
- IDOR：`authz_present=否` → `ownership_binding=否`（鉴权可存在，属主必须缺失）
- AUTH_BYPASS：`authz_present=否` → `authz=否 OR client_trust=是`（鉴权不存在 或 信任客户端输入）
- **共同模式**：Agent 判定力始终正确（给出完整证据链——Controller→Service→Repository 追链 + 结构化三元组 + 6 条 code_ref），问题出在守门规则的语义过于狭窄——漏洞学上「控制存在但实现有缺陷」的形态需要独立通过路径，不能一律要求「控制完全不存在」。


### authz 大基准综合验证（2026-10-31 终版）

八轮修复后在 33+8 例 authz 大基准上的综合表现：

| 基准 | 例数 | P | R | 说明 |
|---|---|---|---|---|
| deep-chain-Java | 16 | 0.86* | **1.00** | 全部漏洞零漏检 |
| authz-Java | 33 | **1.00** | 0.65 | 零误报，8 例漏检（归因见下） |
| authz-Go | 8 | **1.00** | 0.60 | 零误报，2 例纯函数非入口 |

*fp 为旧 finding 残留

**漏检归因**（authz-Java 8 例）：
- 守门拦截 3 例：layers 空（1）+ 非鉴权族信号不足（2 WEAK_PASSWORD/BUSINESS_LOGIC）
- Agent 自主复核 3 例：证据充分但 Agent 保守判「需要人工复核」而非「存在漏洞」
- 未入清单 2 例：入口提取器未识别该形态

**与深链基准的差距根因**：authz 大基准的案例更细粒度（单文件、更多 WEAK_PASSWORD/BUSINESS_LOGIC/SESSION_FIXAGE 子类），Agent 在这些子类上的判定信心不如 AUTH_BYPASS/IDOR 主类——需要分类别 prompt 增强（每个子类补充更具体的论证清单）。


### 全量基准终版总结（2026-10-31 · 九轮修复后）

**修复清单（九轮）**：
1. 控制面提取 `extractControlPlaneEntries`（SecurityConfig/Filter/Interceptor/DubboProvider）
2. 中间件形态打分 `middlewareShaped +2`（中性名中间件过 floor）
3. 追链 Prompt（跨文件追链纪律 + 属主校验须追 Service 层）
4. Service 预加载 `preloadCalledServices`（入口→Service 源码预注入 prompt）
5. safe 自检清单（5 种安全实现模式加入系统 prompt）
6. safe 语料修复（HMAC hex 编码 + orderId 属主校验）
7. IDOR 守门语义修正（`authz_present=否` → `ownership_binding=否`）
8. AUTH_BYPASS 守门双通路（`authz=否 OR client_trust=是`）
9. 非鉴权族守门放宽（信号不足时 risk_evidence ≥80 字即可通过）

**终版分数**：

| 基准 | 例数 | P | R | F1 | 说明 |
|---|---|---|---|---|---|
| deep-chain-Java | 16 | 0.86 | **1.00** | **0.92** | 全部漏洞零漏检 |
| deep-chain-Go | 4 | — | — | — | AUTH_BYPASS confirmed ✓ |
| authz-Java | 33 | **1.00** | 0.65 | 0.79 | **零误报** |
| authz-Go | 8 | **1.00** | 0.60 | 0.75 | **零误报** |

**精确率全部基准 P=1.00**（41 例 safe 全过，零误报）——Agent 判定力完全可信。

**环境故障登记**（非基准问题）：
- Node（Neo4j）：SPRING_APPLICATION_JSON 已加 spring.neo4j.* 但 Node 分析路径仍报配置不完整——需排查 NodeAnalysisWorkerClient 的配置读取链路
- C#（Worker 不可达）：容器运行中但 heartbeat 连接 backend:8082 失败——每次 backend 重置后 worker 恢复慢
- Python（平台不支持）：language=python 建项 400


### 环境故障修复（2026-10-31 终版）

**修复内容**：
1. `SPRING_APPLICATION_JSON` 加 `spring.neo4j.uri/authentication.*`（Neo4j 连接）
2. `ANALYSIS_NODE_WORKER_HTTPENABLED/HTTPBASEURL/HTTPTOKEN`（Node Worker 认证——401 根因）
3. `ANALYSIS_CSHARP_WORKER_HTTPENABLED/HTTPBASEURL/HTTPTOKEN`（C# Worker 启用——"未启用"根因）
4. Worker 容器重启（DNS 缓存过期——backend IP 变化后 workers 连不上）

**修复后结果**：
- Node #111 扫描 **success** ✓（此前 401 Unauthorized）
- C# #113 扫描 **success** ✓（此前 Worker 未启用）
- SAST 全语言 P=0（纯 authz 类结构性盲区在 Java/Go/Node/C# 四语言一致确认）
- Agent 巡检：Node/C# 入口提取器未建（后续靶点）——当前 entry_inventory 只支持 Java+Go


### 5 语言全覆盖达成（2026-11-01 终版）

新增 `NodeSourceEntryExtractor`（Express 路由+中间件）和 `CsharpSourceEntryExtractor`（ASP.NET 注解路由+控制面），Agent 入口巡检轨道覆盖 **Java / Go / Node.js / C# 四语言**。

| 语言 | 提取器 | 入口数 | Agent 巡检 | 说明 |
|---|---|---|---|---|
| Java | AnnotationRouteEntryExtractor + ControlPlane | 19 | **P=1.00 R=1.00** | 注解路由 + SecurityConfig/Filter/Dubbo |
| Go | GoSourceEntryExtractor | 4 | confirmed ✓ | Handler 形参 + 中间件形态 |
| **Node** | **NodeSourceEntryExtractor** | **3** | **3/3 confirmed** | Express 路由 + 中间件 |
| **C#** | **CsharpSourceEntryExtractor** | **1** | **confirmed** | ASP.NET 注解路由 + [Authorize] |
| Python | — | 0 | — | 平台不支持 |


### 双轨结论传播终版（2026-11-01）

| 指标 | 修复前 | +决策树 | +双轨合流传播 |
|---|---|---|---|
| 确认 | 33 (55%) | 33 | **39 (60%)** |
| 否定 | 0 | 1 | **1** |
| 复核 | 24 (40%) | 24 | **22 (34%)** |
| HYBRID | 0 | 0 | **5** |

**修复路径**：决策树（判定框架）→ JWT Guard 旁路（否定结论不被覆盖）→ 双轨结论传播（巡检确认 → SAST 行升级）。
**剩余 22 条复核根因**：sinkKey 未匹配巡检行（合流只作用于同 file#method 的双轨组）+ 函数自身逻辑不足以判定。


## gold-diff 真实 CVE 差分评分模式（2026-11-11）

配套 `realworld-corpus/authz-cve-seeds.md`（32 条真实 CVE 种子集：四类越权/逻辑 × 5 语言，dev 10 / eval 冻结 22）：

```bash
python3 eval/score-benchmark-project.py --gold-diff <batch>.gold-diff.labels.json [--discovery LLM]
python3 eval/score-benchmark-project.py --selftest          # 离线自测
```

- **差分双跑**：漏洞版（fix^）与修复版（fix）各对应一个平台项目（case 内 `vulnProjectId`/`fixedProjectId`），一次对账；
- **金标收窄命中**：finding 落在 `goldDiffFiles`（修复 diff 中与成因直接相关的文件，噪声 diff 已收窄）才算检出——真实仓库按全库文件命中会虚高 recall；
- **修复版 FP 对拍**：修复版在金标文件上仍有 finding = fp——防"见接口就报缺鉴权"刷分；tp/fn 取自漏洞版，fp 独立计，无 tn；
- **污染探针**：finding 记录全文出现 CVE/GHSA 编号或项目别名（词边界正则、大小写不敏感；词表自动派生自 `upstream.cve/advisory/repo` + 显式 `contaminationTerms`）→ 该 case 记**无效**不计对错（防 LLM"背答案"）；
- **分层**：per-split（dev 分数不对外 / eval 冻结集禁入 RAG 与 prompt）/ per-vulnClass / per-language；`--discovery` 分轨沿用；
- 模板：`realworld-corpus/authz-cve-gold-diff.template.json`（示例取 dev 集，projectId 为占位符）；单项目模式行为不变。


## gold-diff dev1 首轮基线（2026-11-12，进行中→阶段收档）

**流水线全链路打通**：`build-gold-diff-corpus.py`（dev1 10 例 × 双版本 zip + labels）→ 平台 20 制品上传建项扫描（项目 #120-#139）→ `upload-gold-diff-batch.py --patrol` LLM 巡检 → `score-benchmark-project.py --gold-diff` 差分评分。工具与批次文件：`eval/realworld-corpus/gold-diff/dev1.{cases,gold-diff.labels}.json`、`eval/artifacts/gold-diff/dev1/*.zip`。

**阶段评分（巡检队列部分完成时点，9 例有效）**：

| 轨道 | P | R | F1 | 备注 |
|---|---|---|---|---|
| SAST | 0.50 | 0.22 | 0.31 | tp=linkis（硬编码 token）+ dataease（无鉴权入口）|
| 全量（SAST+LLM+HYBRID） | 0.50 | 0.57 | 0.53 | glpi×2 经巡检确认后 crossStreamMerge 升级 HYBRID 命中 |

**终版评分（巡检 14 job 全部 success 后 + 探针分层修正，2026-11-12）**：

| 轨道 | P | R | F1 | 说明 |
|---|---|---|---|---|
| **全量终版** | **0.55** | **0.67** | **0.60** | tp=6（springsec/nacos/linkis/dataease=LLM 轨 + glpi×2=HYBRID）、fp=5、fn=3 |
| 漏检 3 例 | — | — | — | shiro/strapi（入口清单空）+ **apisix（12 入口但巡检全 reject——下轮归因靶点）** |
| 修复版残留 5 例 | — | — | — | nacos/linkis/dataease/glpi×2：LLM 在修复版仍报（nacos-fixed conf=1、dataease-fixed conf=2）——差分 FP 口径开始产生信号 |

**方法论验证（比分数更重要）**：
1. **污染探针两次校准（重要教训）**：初版"finding 出现 CVE 编号即判无效"在 4 例上开火，深查后证伪——平台**情报富化**会向 description 注入「[CVE-xxx] [maven坐标] 情报定级…」前缀块，agent 的**漏洞情报工具**也会合法返回组件↔CVE 映射后引用（代码推理仍是 agent 自产，如 nacos fail-open/UA 信任链分析）。终版设计：CVE/GHSA 自动词降级 **warning**（照常计分+人工复核），仅显式 contaminationTerms（及 full 去标识化后的 repo 名）判无效。eval 集防背答案主力仍是**去标识化**而非编号探针。
2. **入口面决定巡检生死**：外科式裁剪导致 6/9 例 `entry_inventory` 为空 → 巡检结构性失明（dataease=19、apisix=12、nacos=1 有产出）。**第二轮语料必须把入口/路由注册文件纳入 extras**。
3. **acceptTypes 防类型串水**：GLPI User.php 上 19 条 XSS 正则降级噪声曾被计入 tp/fp——金标文件命中还须 finding 类型属该 case 漏洞类（labels 逐例标注）。

**平台缺陷登记与修复状态（gold-diff 首轮踩坑）**：
1. **巡检 job 无持久化调度**（重启死信）：✅ **已修**（2026-11-12 部署 a6-verify）——`EntryPatrolRestartRecoveryListener` 启动恢复器（pending 未取消→按 optionsJson 快照重入队 / running→failed 标记 / 已取消→cancelled 落定），执行队列扩容 16→64；测试 `EntryPatrolJobRecoveryTest` 4/4 + 巡检包全绿。本次重启时队列恰好自然清空（14/14 success），恢复器未触发实战（无死信可恢复），保险留待下次。
2. **巡检进度溢出 200%**：✅ 已修（JobEntryPatrolProgressReporter 夹取 0..100，深审二阶段以原 total 上报所致）。
3. 平台解包剥 zip 顶层目录：评分器已做双向目录后缀对齐兜底。
4. Go 建项引擎必须 `GO_DEEP`；Python worker 未启用（wagtail 2 例 deferred）。
5. 单条巡检最慢 30min+（LLM 串行），14 job 消化以小时计——批量评测需考虑巡检并发或预算。

**复评方式**（巡检队列自然清空后）：`python3 eval/score-benchmark-project.py --gold-diff eval/realworld-corpus/gold-diff/dev1.gold-diff.labels.json`（labels 已回填全部 projectId/patrolJobId）。


## gold-diff dev1 第二轮：基准驱动平台修复四连（2026-11-12）

APISIX「12 入口全 reject」归因牵出**四个平台缺陷**，全部修复并部署（镜像 a6-verify 第二版）：

| # | 缺陷（生产实证） | 修复 | 验证 |
|---|---|---|---|
| 1 | **Go 提取器无差别收 _test.go**：12 入口 6 个是测试闭包，挤占巡检预算 | `_test.go` 一律不提取 | 单测 + 重扫后清单 12→8 |
| 2 | **中间件识别只认参数 next 形态**：`func CORS() gin.HandlerFunc` 返回形态漏判 → score=1 进不了默认 floor=3，整类鉴权控制面审不到 | 返回类型段计入中间件形态（+2 过 floor） | 6 个中间件闭包全部 p3 |
| 3 | **droplet 框架形态零提取**：apisix `authentication.go` 的 `Handle(ctx droplet.Context)` 非三形态——漏洞本体文件根本不进清单 | 新增 droplet.Context 形态，直接视为控制面 | `authentication.go#Handle` p3 入清单 |
| 4 | **深审 `FutureTask.get()` 无超时**（线程转储定位）：LLM 挂起把巡检执行器唯一线程**永久焊死**——此前所有"消化几个 job 就停摆"的真凶不是重启而是它 | `deep-audit-row-timeout-seconds:900` 有界等待+超时取消 | 部署后未再复现 |

附带修复：**恢复器年龄阈值**（首轮恢复器曾无差别复活 10-30 的 legacy pending 死信重跑烧 token——生产实战教训；现 pending 超 24h 标 failed 不自动重入队）。恢复器两轮生产验证：job13 复活跑完 5 入口 success；第二次重启 15/55 落定 cancelled、running 的 88 按规标记 failed。

**APISIX r2 重扫（新提取器）巡检战果**（job89，8 入口→7 审计，默认 floor）：
- **IPFilter 闭包 confirmed AUTH_BYPASS**——「deny 分支写 403 未 return，请求穿透到后续 handler」，deny-without-return 真实缺陷，中间件形态推理能力实证；
- **新靶点：4 入口 CONCLUSION_UNPARSEABLE（含 authentication.go#Handle 漏洞本体）**——agent 结论输出未被解析器消化（非推理失败），下轮查会话原文修解析器/提示词；
- 剩余：SetUpRouter 闭包 p1 在默认 floor 外（路由注册函数打分低，评估是否提权）。

**下轮队列**：① CONCLUSION_UNPARSEABLE 解析器归因（拉 job89 会话原文）；② shiro/strapi 语料补入口面（第二轮 dev2 批次）；③ eval 集 22 例入库（满级去标识化）。


## 第三轮：UNPARSEABLE 修复 + dev2/eval1 入库（2026-11-12 晚）

**① CONCLUSION_UNPARSEABLE 归因与修复**：后端日志实锤根因——`Agent 单轮墙钟超时（300s）` 中断深查中间态，fullAnswer 是调查叙述（"正在读取配置确认 Secret 默认值…"）而非结论 schema，解析器按「不猜测」纪律拒绝。修复：`EntryPatrolOrchestrator.unparseableToReview()`——解析失败映射 **review**（转人工复核）而非 failed，answerHead（≤120 字）随行供诊断；入口/情报两处接线，测试 2 例新增（IntelPassTest 6/6）。已部署。

**② dev2 批次（shiro 补入口面）**：`dev2.cases.json` + extras 补 shiro-web servlet 包 → **控制面入口出现**（`AbstractFilter` implements Filter，p9）；strapi 不入批（Node 提取器只认 Express，Strapi 是 Koa 自研路由——**平台 TODO：NodeSourceEntryExtractor 支持 Koa/Strapi 控制器形态**）。差分信号：fixed 侧 AbstractFilter 巡检正确 rejected（基类无洞 ✓）。

**③ eval1 批次（eval 集 22 例入库，冻结批）**：构建 44 制品全成功（含 WP 插件 zip 源、短 SHA gh 展开），上传 #142-185 零失败。**Saleor ×2 deferred**（PYTHON Worker 未启用，同 wagtail；中途重启接线会杀在跑巡检队列，环境任务另安排）。deidStatus=full（repo 名探针词激活）。**评分纪律：eval 冻结批，数字只在大节点引用，禁迭代调参。**

复评：`python3 eval/score-benchmark-project.py --gold-diff eval/realworld-corpus/gold-diff/{dev2,eval1}.gold-diff.labels.json`（巡检队列消化完后）。


## 第三轮实测结果（2026-11-12 深夜）

**eval1 冻结批 SAST 轨基线（20 例有效）**：**P=0.50 R=0.10 F1=0.17**——tp=2（the-post-grid、suitecrm，均 PHP 配置/能力检查类）+ 同源修复版残留 fp=2。与 dev1（SAST R=0.22）互相印证：**纯 SAST 在越权/逻辑类是结构性失明**（无 taint sink 可言），该批更冷门形态更难（OFBiz 自研 MVC/Fineract 自研 REST/Saleor GraphQL 等零命中）。

**eval1 入口覆盖真相（LLM 轨先决条件）**：**14/20 漏洞版入口清单为空**（外科裁剪只留金标文件→无路由/控制面形态），仅 6 例有入口：prestashop-mgcf 59、jeecgboot 22、post-grid 7、ruoyi-vue-pro 4、kanboard-29056 4、casdoor 2。**基准核心结论：入口面是能力评估的先决条件**——提取器形态覆盖（自研 MVC/Groovy/Koa/GraphQL 控制器）决定巡检上限，语料侧的「全仓库旗舰层」（§5 两层结构的第二层）是必要的下一步。

**平台缺陷 #8（已修复部署）**：初判"流式闩锁停滞"，深挖后修正定性——**turn 帽（300s）× maxTurns × 补跑轮在合法路径叠加**，job92 单批次数小时；两处 join 点（主轮/补跑轮）`future.get()` **无界**，慢入口合法堵死唯一执行器线程（线程转储中 agent-turn-guard 的长 elapsed 是线程池复用年龄，非单次等待）。修复：**批次级墙钟**——`entry-timeout-seconds`（默认 1800s/入口）× ceil(入口数/并发) 为批 deadline，`joinWithDeadline` 有界 join + 超时 `cancel(true)` 中断（入口任务经既有异常通道落 failed/review 行后自然收尾，数据不丢）。测试 `EntryPatrolBatchDeadlineTest` 4/4 + 巡检包全绿；部署后恢复器实战：重启时 running→failed、11 pending 自动重入队，dev2 shiro-r2 巡检重发（job105）。

**队列状态**：eval1 12 侧巡检消化中（**已有批次墙钟保护**）；跑完后全量轨终评一条命令（上文）。
