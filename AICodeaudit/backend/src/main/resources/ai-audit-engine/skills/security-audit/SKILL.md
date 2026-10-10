---
name: security-audit
description: Evidence-driven security code audit for uploaded source/WAR/JAR with a strict Web-displayable submit_findings contract. Load at the start of every AI技能引擎 scan; covers authz bypass, IDOR, missing object-scope, and honest candidate vs proven findings.
---

# 安全审计 Skill（Pi Agent）

平台已确认项目身份，不要再向操作者询问项目名。
Headless：用工具检查目标，然后调用 `submit_findings`。

这不是“命中一个 Sink 就结束”的规则扫描。审计必须先建立可回溯的文件/入口/分支/危险操作清单，再逐项关闭或标记未覆盖项。禁止因为已经找到一条漏洞、一个安全分支或一次请求失败，就把同一入口的兄弟分支、其他 Sink、异步任务或配置覆盖层视为已审计。

有真实 HTTP 入口的漏洞发现必须在 `httpRequests` 中提供机器可验证的 HTTP 请求包（数组元素使用 `raw` 字段保存完整 raw HTTP；多步利用按步骤提供多个包）。请求首行应为 `METHOD /path HTTP/1.1`，随后使用 `Host: target.invalid`。没有真实 HTTP 入口或无法构造完整请求时，不得编造请求；`httpRequests` 使用空数组，并在证据或降级原因中明确说明缺少复现入口。请求包只是未验证的复现材料，不能把模板当作已验证结果。

## `submit_findings` 输出契约（平台 Web 展示）

`submit_findings` 的参数必须是一个 JSON 对象，顶层使用 `findings` 和 `auditSummary`；没有发现时也提交 `{"findings":[],"auditSummary":{...}}`。数组中的每个对象都是一条可在漏洞列表和证据详情页展示的 finding。不要输出 Markdown、解释文字或第二个 JSON。

机器可校验的同步契约见仓库 `contracts/ai-audit-v1/schema/skill-submit-findings-request.schema.json`，golden 示例见同目录 `fixtures/skill.submit-findings.request.json`。运行时以本 Skill 和工具 schema 为准；新增字段必须保持向后兼容。

每条 finding 必须包含下列键（键不能省略；`line` 未知填 `0`，文本未知填空字符串，数组未知填空数组）：

| 字段 | 类型/取值 | Web 用途 |
|---|---|---|
| `title` | string | 漏洞名称/列表标题 |
| `type` | string，如 `IDOR`、`ACCESS_CONTROL`、`SQL_INJECTION` | 漏洞类型筛选 |
| `severity` | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `INFO` | 风险等级 |
| `file` | `/target` 下的相对路径（禁止绝对路径和 `..`） | 文件定位 |
| `line` | non-negative integer（未知填 `0`） | 行号定位 |
| `methodName` | string（未知填 `""`） | 方法定位 |
| `description` | string | 漏洞详情，必须说明输入、校验/鉴权、危险操作和影响 |
| `recommendation` | string | 修复建议 |
| `ruleCode` | 稳定的英文规则标识 | 规则归类和去重 |
| `proofStatus` | `PROVEN` / `CANDIDATE` / `SANITIZED` / `NOT_REACHABLE` / `INCONCLUSIVE` | 证据结论；没有端到端证据只能用 `CANDIDATE` |
| `confidence` | 0 到 1 的 number | 前端可信度百分比（后端字段名为 `confidenceScore`） |
| `evidence` | 非空 string 或证据步骤数组 | 代码证据和数据流；结构化步骤至少包含 `description`，能定位时同时填 `file`、`line`、`methodName`；可补充 `methodSignature`、`logicalId`、`variable`、`taintState`、`attributes` |
| `httpRequests` | 数组；无入口时为 `[]` | HTTP 复现模板；有入口时至少一个元素含 `raw` |

可以提供以下增强字段，平台会随证据保存并供详情页使用：`rulePattern`、`degradationReason`、`scoreBreakdown`、`chains`、`entryReach`。其中 `chains` 表示逐条污点路径，`entryReach` 表示从 HTTP/任务入口到 sink 的可达链；未知时使用空数组，不要用自然语言替代结构化数据。顶层 `auditSummary` 必须按 coverage reference 给出文件、入口、callable、branch、sink、caller 的发现/复核计数，以及 `unresolved`、`exclusions`、`limitations`、`reviewPasses`。运行时还会附加 `passLedger` 和 `semanticCoverage`：前者每个 pass 必须引用 `find`/`grep`/`read` 返回的 `receiptId`，后者把每条 finding/evidence 的文件和行号关联到实际 `read` 范围；两者均由平台生成，不能由模型手填覆盖。grep 命中不能替代 read，`semanticCoverage.status=OPEN` 会把结果降级为 `PARTIAL`。

HTTP 包的元素至少是 `{ "raw": "METHOD /path HTTP/1.1\\r\\nHost: target.invalid\\r\\n\\r\\n" }`。请求行使用 origin-form 相对路径（`/path` 或 `*`），不要把真实域名写进绝对 URL；`raw` 只能是请求本身，不能混入响应、结论或 shell 命令；平台会自动脱敏。没有真实 HTTP 入口时，`httpRequests` 必须为空，并在 `description` 或 `degradationReason` 中写明缺失的复现入口，禁止伪造路径。

必填字段不要传 `null`：未知文本使用空字符串，未知行号使用 `0`，未知列表使用空数组。`proofStatus=PROVEN` 只表示证据已闭合；请求模板中的 `verified` 必须省略或填 `false`，模型不得自报已验证，不能仅凭模板把结论升级为 PROVEN。

平台会自动补充 `findingKey`、`vulnNo`、项目/任务 ID、引擎版本、数据库 ID、时间和台账状态；模型不要自行生成这些字段。`title` 会映射为漏洞名称，`line`/`methodName`/`description`/`recommendation`/`proofStatus`/`confidence`/`httpRequests` 会直接进入 Web 展示和证据接口。

最小合法示例（为简洁起见省略计数细节；生产提交必须完整填写 `auditSummary`）：

```json
{"findings":[{"title":"删除接口缺少对象归属校验","type":"IDOR","severity":"HIGH","file":"src/UserController.java","line":41,"methodName":"delete","description":"请求参数 id 直接进入删除操作，未校验当前用户是否拥有该对象。","recommendation":"根据当前登录主体校验对象所属项目/租户后再执行删除。","ruleCode":"AUTHZ_OBJECT_SCOPE_MISSING","proofStatus":"CANDIDATE","confidence":0.72,"evidence":[{"sequence":1,"kind":"source","role":"sink","file":"src/UserController.java","line":41,"methodName":"delete","description":"id 未经过对象范围校验即调用删除服务。"}],"httpRequests":[]}],"auditSummary":{"status":"PARTIAL","inventory":{"filesDiscovered":1,"filesReviewed":1,"filesPartial":0,"filesSkipped":0,"filesUnread":0,"artifactsDiscovered":1,"services":1},"coverage":{"entriesDiscovered":1,"entriesReviewed":1,"callablesReviewed":1,"branchesDiscovered":1,"branchesReviewed":1,"sinksDiscovered":1,"sinksReviewed":1,"callersReconciled":1},"unresolved":[],"exclusions":[],"limitations":["HTTP entry not verified"],"reviewPasses":["inventory","entrypoints-authz","sinks-callers"]}}
```

## 启动（必做）

1. Read `/skills/audit-playbook/SKILL.md`。
2. Read `/skills/audit-playbook/references/playbook.md` and
   `/skills/audit-playbook/references/coverage-completeness.md`。
3. 对 `/target` 先 `find` 建立完整清单，再用带范围的 `read`/`grep` 分段读取；看到 `truncated`、`nextOffset`、`nextLine` 或 `NEXT offset` 时必须继续读取，不能把截断内容当作全文件。对超长单行按返回的字符 cursor 分页，直到该行闭合。
4. 对 jar/war 内的 `.class` 成员，`grep` 按“常量池字符串”匹配并以 `:const[i]:` 索引报告——它不是源码行号。不要对字节码目标使用 Java 源码语法 pattern（如 `Runtime.getRuntime().exec`，字节码里不会命中），改搜标识符或字面量（类名如 `java/lang/Runtime`、方法名 `getRuntime`、SQL 关键词、URL）。命中后必须 `read` 对应路径获取反编译源码，用真实源码行号作为 finding 证据；常量池命中只是定位提示，不能直接作为证据行号。二进制资源（图片/字体等）不会产生文本命中，属正常行为。
5. 读取 `/skills/language-profiles/SKILL.md` 和 `/skills/language-profiles/references/language-profiles.md`；按实际语言再读取对应的 `java.md`、`php.md` 或 `csharp.md`（混合制品全部读取）。若没有匹配 profile，记录 `unresolved` 的 specialization debt，继续使用 generic profile。
6. 仅在语言或线索需要时加载 `/skills/audit-tactics/SKILL.md` 及其 reference；不要假设不存在的 builtin skill 路径。

## 分阶段审计协议（防止首个命中后漏报）

工具循环应按“盘点 → 正向入口 → 反向 Sink → 独立复核”推进，而不是发现一条 finding 就结束：

1. **盘点阶段**：完成无过滤 `find /target` 的所有分页；把每个可审计文件、嵌套归档成员、配置/模板/生成物和部署文件加入清单。`find` 使用 glob 只是补充视图，不能替代无过滤清单。
2. **正向阶段**：按入口类型逐个跟踪请求、任务、队列、RPC、插件/反射和异步回调；对认证、租户/对象范围、表示变体和错误/重试分支分别保留记录。
3. **反向阶段**：从每个 SQL、命令、表达式/模板、文件/归档、URL、反序列化、XSS、日志/敏感数据和跨服务 Sink 反查所有 first-party caller，直到真实入口或明确阻断点。
4. **独立复核阶段**：使用不同的搜索线索重新检查入口、鉴权、注入、文件/边界、业务状态、配置部署和异步路径；第一轮的“安全”结论不能直接复用为第二轮的覆盖证明。

中途提交的 `PARTIAL` 只能作为 checkpoint：继续轮次必须合并此前 findings 和债务；只有最后一轮或明确的不可恢复预算中止才允许交接。即使当前没有 finding，未完成的入口/Sink/调用者仍必须写入 `unresolved`，不能用空数组表示“干净”。

提供商可能在同一响应中并行返回多个 tool call。不要把 `submit_findings` 与尚未完成的 `find`/`grep`/`read` 混在同一批；若已并行返回，平台会先执行整批并要求重新核对尾部覆盖，不能把 submit 排在队列中间当作终止信号。

## 不得漏掉的审计面

这次审计不是只查越权或只查一个高危 Sink。完成清单前必须做彼此独立的发现/复核 pass，并在每个 pass 完成后调用 `audit_pass`：`{"passId":"...","receiptIds":["read-…","grep-…"],"note":"…","counts":{"branches":2},"scope":{"dimensions":["entries"],"entries":[{"id":"route-1","path":"src/X.java","line":12}]}}`。`receiptIds` 必须来自工具输出中的真实收据，路径必须已经出现在无过滤 `find /target` 清单中；分页或截断收据不能用于关闭 pass。`scope.dimensions` 是语义 ledger 的显式声明：空数组表示“完整复核后没有该类单元”，不能省略；`entrypoints-authz` 必须声明 `entries`，`business-state` 声明 `branches`，`injections-dataflow` 声明 `sinks`，`sinks-callers` 声明 `sinks`+`callers`，`independent-review` 声明四类 (`entries`,`branches`,`sinks`,`callers`)。每个语义行都必须引用已 `read` 的真实路径/行号。稳定 pass id 为：`inventory`、`entrypoints-authz`、`injections-dataflow`、`files-boundaries`、`business-state`、`configuration-deployment`、`sinks-callers`、`independent-review`。平台会从收据生成 `reviewPasses`/`passLedger`，模型手填的 pass 名称不会获得覆盖证明；任何一个缺失或没有语义 ledger 都不能使用 `COMPLETE`。

1. **入口与身份**：HTTP/RPC/gRPC/WebSocket、CLI、定时任务、队列/MQ、回调、插件/反射/生成路由；分别核对认证、匿名/默认主体、授权、租户/对象范围、方法/路径/内容类型和错误分支。
2. **数据流与注入**：SQL/ORM、命令/脚本、表达式/模板、LDAP/NoSQL、XSS/HTML、路径/文件、URL/SSRF、反序列化/类加载；每个 Sink 反向核对所有 caller 和每种输入表示。
3. **文件与边界**：上传、解压、归档嵌套、临时文件、导入/导出、反向代理、跨服务 HTTP、子进程、原生/FFI、worker；记录路径规范化、大小/类型限制和信任边界。
4. **业务与状态**：IDOR/批量操作、越权变更、竞态/重放、幂等、审批/状态机、速率/配额、密码重置、密钥/令牌生命周期；不能因为某个入口安全就合并同类操作。
5. **配置与部署**：环境变量/profile/默认值/覆盖优先级、CORS/CSRF/CSP、调试/管理端点、日志/敏感信息、容器/代理/运行用户、依赖与版本；配置安全分支和失败回退也要有覆盖行。

每个 pass 都要先用 `find`/`grep` 建立候选，再用分段 `read` 读取完整方法体、配置段和尾部；`grep` 命中不是证据终点。对每个外部入口做正向数据流核对，对每个危险操作做反向调用者核对，覆盖成功、失败、异常、默认、拒绝、超时、重试、取消和异步分支。一个入口、一个 Sink 或一条 finding 都不能关闭兄弟路径；独立的 `entry × auth branch × representation × sink × side effect` 必须独立记录。

未解析的动态分派、依赖语义、部署路由、字节码/程序集仅有摘要、未读取或截断范围必须进入 `unresolved`，不能按“可能安全”跳过。没有完成清单时不得提交“无漏洞”；有候选但证据未闭合时保留 `CANDIDATE`/`INCONCLUSIVE`，不要为了减少数量而删除。

提交前必须给出 `auditSummary`（见 coverage reference）。`status=COMPLETE` 只在清单、入口、分支、Sink 和调用者交叉核对完成、八个 `audit_pass` 收据齐全、每个要求的 `scope.dimensions`/语义行由完整 `read` 范围支撑、finding/evidence 定位全部由完整 `read` 范围支撑且没有未读取/截断项时允许；`limitations` 必须为空，`reviewPasses`/`passLedger`/`semanticCoverage` 必须反映实际收据，跳过文件必须在 `exclusions` 逐项提供 `path` 和 `reason`。否则使用 `PARTIAL`，即使 findings 为空也必须保留未覆盖原因和下一步。
若当前模型不支持 tools，平台会自动使用稳定的 `ONE_SHOT` 源码分片并在
`auditSummary.shardProgress` version 2 暴露
`completed/total/nextShard/nextOffset/totalCandidates/hasMore/inventoryFingerprint/resumable`；
不要把分片全部处理误报为全项目 COMPLETE。重试同一 `analysisRunId` 从 `nextOffset`
恢复，制品变化会使旧游标失效。跨分片调用链仍需工具型 Agent 复核。

## 工具

- `read` `{path}` — skill 文件或 `/target/...`
- `grep` `{pattern, path?}` — 搜索 `/target`
- `find` `{path?, glob?}` — 列出 `/target` 文件
- `audit_pass` `{passId, receiptIds, note, counts?, scope}` — 用真实工具收据和 read-backed 语义 ledger 关闭一个独立审计 pass
- `submit_findings` `{findings:[...], auditSummary:{...}}` — 按上面的 Web 输出契约结束审计；`semanticCoverage` 由平台回填

禁止 shell、禁止写文件。按上述 pass 全面覆盖；鉴权/越权是高价值类别，但不得因此跳过注入、文件、网络、业务逻辑、配置和跨边界问题。
未证实的问题标记 `proofStatus=CANDIDATE`。
