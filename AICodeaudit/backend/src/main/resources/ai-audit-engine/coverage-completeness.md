# Coverage completeness contract

这份 reference 是平台 `security-audit` 的强制覆盖协议。它约束“是否看全”和“能否说没有发现”，不规定漏洞假设的先后顺序。审计可以在入口优先、Sink 优先、动态证据优先之间切换，但切换时必须把尚未完成的工作留在清单里。

## 1. 先建清单，再下结论

对 `/target` 做一次不带 glob 的 `find`，直到 `nextOffset` 为空。清单至少包含：

- 一方源代码、模板、脚本、迁移/种子、配置、策略、生成代码；
- WAR/JAR/ZIP 内成员、字节码/程序集、启动与部署文件；
- 独立部署的 worker、网关、任务消费者、子进程和原生/FFI 边界；
- 依赖、vendor、平台运行时（记录版本和信任边界，即使不逐文件审计）。

第三方库可以标为 `out`，但必须写出排除原因和被依赖的语义；不能通过忽略目录或只取前 N 个文件来制造“完整”。`dist`、`target`、生成目录只有在确认不影响当前部署行为后才能排除。

内部工作清单使用如下概念（可以保存在对话中，最终摘要必须投影为 `auditSummary`）：

```text
file: path | scope=in|out | kind=source|generated|config|artifact|dependency | state=todo|partial|reviewed|blocked | reason/next
entry: stable id | type=http|rpc|ws|mq|job|cli|callback|timer|plugin | state=todo|reviewed|blocked
unit: file + callable/branch/call-site | state=todo|partial|reviewed|blocked | evidence
sink: stable id + family | callers=open|reconciled | state=todo|reviewed|blocked
```

## 2. 分段读取协议

`read` 的一次返回只代表返回的范围。大文件必须按 `startLine`/`maxLines` 或 `offset`/`limit` 继续读取，直到该文件的相关方法、配置段和尾部都收到；返回中的 `nextLine`、`nextOffset`、`truncated` 都是未完成标记。每个证据定位要保留真实路径和行号范围，不能用 grep 摘要代替方法体。

对选中的入口和一方调用者：

1. 从声明到结尾读取完整函数/方法/闭包；
2. 递归读取一方 callee、包装器、验证器、构造器、异常处理和回调；
3. 把参数绑定、身份/租户、配置、返回值、共享状态和异常带回 caller；
4. callee 返回后继续读取 caller 的后续语句和兄弟分支；
5. 动态/反射/插件目标未解析时保持 `blocked` 或 `todo`，不能假定安全。

`grep` 和 `find` 的结果也可能分页。收到 `nextOffset` 或 `truncated=true` 时必须继续请求；空的过滤结果只表示该过滤器没有更多结果，不代表全局没有债务。

## 3. 分支 × Sink 覆盖矩阵

每个发现的分支结果单独记录：`if/else`、三元/空合并、switch/default、循环零次/主体/退出、catch/finally、超时/重试/取消、认证/授权允许与拒绝、租户/对象范围、配置/profile/环境覆盖、解析/解码/重复参数/content-type、异步队列/定时任务/死信、接口/重载/生成/反射分派。

同一入口的安全分支不会关闭危险分支；一次 SQL 或命令注入也不会关闭模板、文件、网络、反序列化或表达式 Sink。每个 `entry × auth branch × representation × branch × sink family × side effect` 都要有独立结论：

```text
coverage-schema: branch-ledger-v1
- unit: file=src/X.java; branch=B12:false; sink=process-exec | surface=http:POST /export | fanout=open|complete | xref=open|complete | depth=todo|shallow|deep | result=pending|clean|findings|blocked | evidence=src/X.java:40-58 | next=...
```

只有 `depth=deep` 且实际读取完整范围后才能使用 `clean`/`findings`；`todo`、`shallow`、`blocked`、未知动态目标、解析失败和截断范围都属于未完成债务。一个文件级 `clean` 标记不能替代它的 callable、branch、call-site 和 Sink 行。

## 4. 正向与反向双重核对

- 正向：每个入口 → 规范化/解码 → 身份与授权 → 校验 → 一方调用 → Sink → 副作用/返回值；
- 反向：每个执行、文件、模板、命令、查询、网络、反序列化和原生 Sink → 所有 callers → 真实入口/任务/内部桥；
- 交叉：配置、路由、代理、容器、worker 和运行用户改变行为时，作为单独覆盖单元；
- 复核：第一轮完成后，对所有 `open` fan-out、动态 dispatch、异常路径和未确认权限门再过一遍。

错误响应不证明 Sink 未执行；认证中间件注入的默认主体也不等于匿名。候选 auth/route/危险 API 只能写入债务，不能直接升级成 `PROVEN` 或“未授权入口”。

## 5. `submit_findings` 的 `auditSummary`

平台 finding 之外，提交对象必须包含一个可供 Web 展示的摘要。未知数字使用 `0`，未知列表使用 `[]`，不要使用 null：

```json
{
  "status": "COMPLETE|PARTIAL",
  "inventory": {
    "filesDiscovered": 0,
    "filesReviewed": 0,
    "filesPartial": 0,
    "filesSkipped": 0,
    "filesUnread": 0,
    "artifactsDiscovered": 0,
    "services": 0
  },
  "coverage": {
    "entriesDiscovered": 0,
    "entriesReviewed": 0,
    "callablesReviewed": 0,
    "branchesDiscovered": 0,
    "branchesReviewed": 0,
    "sinksDiscovered": 0,
    "sinksReviewed": 0,
    "callersReconciled": 0
  },
  "unresolved": [
    {"kind":"file|entry|branch|sink|dispatch|dependency|archive|runtime", "id":"...", "reason":"...", "nextAction":"..."}
  ],
  "exclusions": [{"path":"...", "reason":"..."}],
  "limitations": ["..."],
  "reviewPasses": ["inventory", "entrypoints-authz", "injections-dataflow", "files-boundaries", "business-state", "configuration-deployment", "sinks-callers", "independent-review"],
  "passLedger": [
    {"passId":"inventory", "status":"COMPLETE", "receiptIds":["find-2"], "paths":["src/X.java"], "operations":1, "note":"unfiltered inventory completed"}
  ],
  "semanticCoverage": {
    "status": "CLOSED|OPEN",
    "files": ["src/X.java"],
    "observed": {
      "findingCount": 0,
      "locationCount": 0,
      "coveredLocationCount": 0,
      "evidenceStepCount": 0,
      "coveredEvidenceStepCount": 0,
      "filesRead": 0,
      "locationsRead": 0
    },
    "unresolved": []
  }
}
```

`COMPLETE` 的必要条件是 `filesUnread=0`、`filesPartial=0`、`unresolved=[]`、`limitations=[]`，并且八个稳定 id 都有运行时 `audit_pass` 收据。`passLedger` 由平台根据真实 `receiptId` 生成；模型仅填写 `reviewPasses` 不构成覆盖证据。所有发现文件必须已读或由 `exclusions` 中带 `path`/`reason` 的记录解释，所有发现 Sink 必须完成 caller 反向核对。`filesSkipped` 不是隐藏债务的计数器。只要工具截断、模型预算耗尽、动态目标未解析、部署/运行时不可得、字节码只有字符串预览或只读了摘要，就必须 `PARTIAL`。`findings=[]` 与 `PARTIAL` 是合法且诚实的“当前范围没有已确认发现，但不能证明无漏洞”。

`audit_pass` 的 `scope` 是语义收据而不是装饰字段。`entrypoints-authz` 必须提交
`dimensions:["entries"]`，`business-state` 提交 `branches`，
`injections-dataflow` 提交 `sinks`，`sinks-callers` 提交 `sinks` 和 `callers`，
`independent-review` 提交四个维度。维度数组可以为空（表示在完整源码范围内没有该类
单元），但不能省略；非空的 `entries`/`branches`/`sinks`/`callers` 行必须有稳定
`id`/`logicalId`、目标相对 `path` 和行号，并且该范围已经由 `read` 返回。运行时会把
缺失的维度、计数与 scope 行数不一致、或未绑定到要求的 pass 写入
`semanticCoverage.unresolved`，即使八个普通收据齐全也只能是 `PARTIAL`。

`semanticCoverage` 由平台根据真实 `read` 收据生成，不接受模型手填覆盖它。它逐条检查 finding 的 `file`/`line` 以及结构化 `evidence` 步骤是否出现在无过滤 `find` 清单，并且落在已经返回的完整 `read` 行范围内；grep 命中不能替代 read。`status=OPEN` 或 `unresolved` 非空会自动把结果降级为 `PARTIAL`，并把缺失路径/行号和下一步写入顶层 `unresolved`，防止模型从截断搜索摘要直接提交“已闭合” Sink。

### 无工具中转站的分片游标

当模型供应商拒绝 tools/function calling 时，平台会按稳定源码路径切成有界
`ONE_SHOT` 分片，并在摘要中附加：

```json
"shardProgress": {
  "version": 2, "mode": "ONE_SHOT", "status": "RUNNING",
  "completed": 2, "total": 8, "nextShard": 3, "resumable": true,
  "nextOffset": 2, "totalCandidates": 8, "hasMore": true,
  "inventoryFingerprint": "sha256-of-ordered-candidates"
}
```

契约版本固定为 2。每片成功后游标和已解析 finding 会写入
`analysis_runs.audit_summary_json`，并与制品 SHA、清单指纹和实际送入模型的摘录绑定。
任务重试复用同一个 `analysisRunId`，从 `nextOffset` 继续，不重复、不跳过已完成候选。
制品内容变化使指纹失效后，旧游标和旧 findings 不得复用。`checkpointFindings` 与嵌套
`summary` 只存在于运行信封，API/Web 不得返回。`status=COMPLETE` 只表示有界源码片都被
模型处理，跨片 caller/Sink、动态分派和全局语义仍未由工具收据证明，所以该模式的顶层
审计状态固定为 `PARTIAL`。失败片必须包含 `failedShard`/`failure`，前端应展示可续跑
而不是“零漏洞”。

## 6. Finding 独立性

每个独立的 `entry/operation × auth branch × source/representation × sink × side effect` 使用一条 finding。候选与已证实分开；`PROVEN` 需要闭合证据链，模板 HTTP 请求不能把候选升级为已验证。没有真实 HTTP 入口时 `httpRequests=[]`，并在 finding 或 `auditSummary.limitations` 说明原因。
