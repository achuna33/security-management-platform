# Go 代码审计、污点分析、污点调用链展示与 SAST 缺陷清单

> 审计日期：2026-09-06  
> 审计范围：`AICodeaudit/go-analysis-worker`、`AICodeaudit/backend`、`AICodeaudit/frontend` 及 Go 能力设计文档  
> 审计对象：Go Deep Worker 的调用图、Source/Sink/Sanitizer、跨函数污点传播、多路径证据、前端调用链展示、Go SAST 规则和引擎降级链路  
> 审计方式：只读代码审查、现有设计文档对照、复现样例推演、`go test ./...` 回归验证  
> 当前测试结果：`AICodeaudit/go-analysis-worker` 下执行 `go test ./...` 通过。该结果仅说明现有单元测试通过，不代表 Go 语义分析覆盖充分。
>
> 复核日期：2026-09-07  
> 复核方式：对照本清单逐项审查三端实现代码，并实际运行 `go test ./...`（analyzer + server 全部通过，含 §8 全部回归 fixture）、后端 JDK 8 `mvn compile` 与 7 个相关测试类 34 条用例（全部通过）、前端 `tsc --noEmit`（无错误）。  
> 复核结论：GO-001 ~ GO-018 中 17 项实现正确并已验证；GO-014 的 source 隔离实现存在判定顺序缺陷（自定义规则 pattern 会把内置 source 私有化），已在复核中修复并补充回归测试。各项整改与验证明细见文末「10. 复核与整改验证记录」。

## 1. 总体结论

当前 Go 审计实现的核心形态仍然是“基于 AST 和文本模式的轻量启发式分析”，尚未达到“基于 Go 类型系统、SSA、指针分析和框架模型的高精度 SAST”水平。当前实现可以覆盖一部分简单函数、简单参数传递和常见调用文本，但在以下场景会产生较大可信度风险：

- 调用图目标解析不完整，接口、方法集、函数值、闭包、回调、泛型和复杂接收者无法稳定还原；
- 污点传播缺少返回值、字段、容器、别名、分支合流和作用域语义；
- Source/Sink/Sanitizer 主要依赖调用文本或简单方法名，包路径和静态类型约束不足；
- 多路径污点结果没有稳定的端到端路径标识，前后端容易发生路径错配；
- 路径级 AI 审计入口在漏洞列表中没有把用户选中的路径传入路径级审计接口；
- 规则试跑存在请求契约不一致，当前链路可直接返回 `400 artifactPath is required`；
- Worker 不可用时可回退旧 detector，导致同一个 Go 项目在不同运行状态下得到不同的审计语义。

因此，当前 Go Deep 结果应被定位为“AST 级增强型候选发现与证据辅助”，不宜在没有明确降级标识的情况下作为高精度、完整召回或权威安全结论。

## 2. 缺陷等级定义

| 等级 | 定义 |
| --- | --- |
| P0 | 核心链路不可用、结果契约失效，或会系统性造成错误审计结论 |
| P1 | 重要场景存在稳定漏报、误报、路径错配或结果不可解释，影响生产审计可信度 |
| P2 | 覆盖面、可维护性、性能或运营能力不足，短期可通过人工复核规避 |
| P3 | 展示、测试、文档或工程体验问题，不直接改变核心判定，但会放大使用风险 |

## 3. 缺陷总览

| 编号 | 等级 | 模块 | 缺陷摘要 | 主要后果 |
| --- | --- | --- | --- | --- |
| GO-001 | P0 | 规则试跑 | 后端试跑只传内联样例，Worker 强制要求 `artifactPath` | 自定义 Go 规则试跑直接 400 |
| GO-002 | P1 | 调用图 | 仅索引顶层 `FuncDecl`，调用解析只支持简单标识符和导入选择器 | 接口、闭包、函数值、泛型和复杂方法调用图缺失或错连 |
| GO-003 | P1 | 语义引擎 | 没有 `go/types`、SSA、指针分析、上下文敏感和框架模型 | 复杂 Go 语义无法准确建模 |
| GO-004 | P1 | 污点传播 | 不传播函数返回值 | `readUserInput()` 返回值进入 sink 时漏报 |
| GO-005 | P1 | 污点传播 | 字段、数组、Map、Slice 和容器缺少字段敏感/元素敏感语义 | 结构体和容器数据流漏报或过度污染 |
| GO-006 | P1 | 污点传播 | 分支、循环和作用域共用可变 taint map | 产生路径不一致、跨分支污染和遮蔽错误 |
| GO-007 | P1 | 污点传播 | 一个 callee 参数只保留第一条污点来源 | 多入口、多路径结果丢失 |
| GO-008 | P1 | 链路展示 | `chains` 没有稳定 `pathKey`，前端按入口名和节点数模糊匹配 | 污点状态可能显示到错误调用路径 |
| GO-009 | P1 | AI 审计 | 漏洞列表点击具体路径仍调用普通漏洞抽屉，未传选中路径 | 路径级 AI 审计审查的不是用户选中的链路 |
| GO-010 | P1 | Finding 去重 | 指纹仅包含规则、函数和行号 | 同一行多个 sink 或多个路径被覆盖 |
| GO-011 | P1 | Source/Sink | 主要使用调用文本子串匹配，缺少包路径和类型校验 | 同名 API 误命中，别名/泛型/格式变化漏报 |
| GO-012 | P1 | Sink 参数 | 未知 sink 默认污染参数 0，兜底策略不安全 | 参数位错误导致漏报或误报 |
| GO-013 | P1 | Sanitizer | 仅按方法简单名匹配 | 任意自定义同名方法可能被错误视为安全清洗 |
| GO-014 | P1 | Source 规则 | Source pattern 未按规则隔离 | 一个规则声明的 Source 可污染其它规则 |
| GO-015 | P2 | 多路径 | 配置的 `maxPathsPerFinding` 没有控制快照上限，实际硬编码为 10 | 配置失效且截断不透明 |
| GO-016 | P2 | 直接 SAST | JWT、弱加密、弱随机、竞态、goroutine 泄漏依赖字符串启发式 | 误报、漏报和规则解释不稳定 |
| GO-017 | P2 | Worker 运行 | `runs` 任务和结果无清理机制 | 长期运行内存增长，重启后状态全部丢失 |
| GO-018 | P1 | 降级链路 | Worker 不可用时回退旧 detector，但能力声明和结果语义不充分区分 | 同一项目不同执行状态产生不可比结果 |

## 4. 详细缺陷

### GO-001：Go 自定义规则试跑请求契约不一致

**等级：P0**  
**状态：已确认，可稳定复现**

**代码证据**

- 后端试跑请求构造只写入 `inlineTextArtifacts`，没有设置 `artifactPath`：  
  `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/analysis/rule/GoDeepRulePreviewService.java:85-113`
- Worker HTTP 接口无条件要求 `artifactPath`：  
  `AICodeaudit/go-analysis-worker/internal/server/server.go:97-105`
- Worker Analyzer 虽然支持内联文件解析，但 HTTP 层在进入 Analyzer 前已拒绝请求：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:198-201`

**触发示例**

```json
{
  "language": "go",
  "analyzerOptions": {
    "inlineTextArtifacts": [
      {"path": "Preview.go", "content": "package main\nfunc main() {}"}
    ]
  }
}
```

**实际结果**

Worker 返回 HTTP 400：

```text
artifactPath is required
```

**预期结果**

Go 规则试跑应允许只提交内联样例代码，或者后端为样例代码生成临时 artifact 并传递有效路径。

**影响**

- 自定义 Go Source/Sink/Sanitizer 规则无法通过产品界面试跑；
- 规则开发人员无法验证规则是否生效；
- 该问题会被误认为是规则匹配失败，增加排查成本。

**修复建议**

1. 统一请求契约：`artifactPath` 与 `inlineTextArtifacts` 至少允许其一；
2. HTTP 层把“存在内联样例”视为合法输入；
3. 若生产接口必须要求 artifact，则后端在试跑服务中创建临时目录并传入路径；
4. 在接口测试中补充“仅内联样例”的端到端用例。

**验收标准**

- 从前端提交完整 Go 样例和自定义规则后，Worker 返回 `202` 或同步成功结果；
- 不再出现 `artifactPath is required`；
- 规则试跑能返回 finding、evidence 和规则命中位置；
- 缺少 artifact 且没有内联样例时仍能返回明确的参数错误。

---

### GO-002：调用图只支持有限的 AST 调用形式

**等级：P1**  
**状态：已确认**

**代码证据**

- 函数索引只遍历文件顶层声明中的 `*ast.FuncDecl`：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:616-663`
- 调用解析只处理：
  - `foo()` 形式的简单标识符；
  - `pkg.Foo()` 形式的导入包选择器；
  - 当前包中名称唯一的方法候选。  
  证据：`AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:762-804`
- 其它调用被归为 `unresolved` 或 `function_value`：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:778-789`

**容易失败的代码**

```go
type Handler interface {
    Handle(string) error
}

type Service struct{}

func (Service) Handle(v string) error {
    return dbQuery(v)
}

func run(h Handler, value string) error {
    return h.Handle(value)
}
```

以及：

```go
fn := func(v string) error { return dbQuery(v) }
return fn(input)
```

**实际风险**

- 接口调用无法确定实际实现；
- 方法同名但接收者不同，可能被标记为歧义并丢失边；
- 函数变量、闭包、回调和高阶函数无法跨函数传播；
- 泛型实例化函数、类型参数约束和方法集未纳入解析；
- 指针接收者和值接收者的可调用关系不完整。

**影响**

- Neo4j/调用图缺边或错边；
- 污点链在接口、回调和中间层断裂；
- 前端展示“未解析调用”并不等于真实不可达，容易形成错误结论。

**修复建议**

引入分阶段的 Go 原生语义分析：

1. 使用 `go/packages` 加载完整包图和类型信息；
2. 使用 `go/types` 解析函数签名、接口实现、方法集和泛型实例；
3. 使用 `golang.org/x/tools/go/ssa` 构建函数级 IR；
4. 对接口和函数值引入保守的调用目标集合；
5. 对无法解析的边输出明确的 `UNRESOLVED_CALL` 和影响范围，不将其当作确定安全。

**验收标准**

- 接口调用至少能建立“接口方法 -> 可能实现”的候选边；
- 函数值和闭包调用能保留调用关系；
- 调用图节点具有稳定 logical ID，且能区分包、接收者、签名和实例化类型；
- 单测覆盖接口、指针接收者、函数变量、闭包和泛型调用。

---

### GO-003：缺少 Go 类型系统、SSA、指针分析和框架模型

**等级：P1**  
**状态：已确认，属于架构级能力缺口**

**代码证据**

后端能力声明明确关闭了多项高精度能力：

`AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/analysis/GoDeepStaticAnalysisEngine.java:60-78`

```java
.pointsTo(false)
.contextSensitive(false)
.fieldSensitive(false)
.frameworkModels(false)
```

设计文档也明确当前仍是 AST MVP，后续才计划引入 `go/types` 和 SSA：

- `AICodeaudit/docs/go-language-support-design.md:19-26`
- `AICodeaudit/docs/go-language-support-design.md:50-65`
- `AICodeaudit/docs/go-language-support-design.md:83-88`

**影响**

以下 Go 语义无法稳定表达：

- 接口动态分派；
- 函数值和闭包捕获；
- 指针别名和逃逸后的对象关系；
- 结构体字段和嵌套字段；
- 容器元素与索引关联；
- 泛型实例化后的真实函数；
- Web 框架注册表、路由、中间件和 handler 关系；
- `context.Context`、request binding、ORM、模板、命令执行等框架语义。

**风险判定**

该缺陷本身是已知非目标，但在产品名称使用“高精度引擎”时会造成能力预期不一致。需要在结果和 UI 中显式声明当前分析级别。

**修复建议**

- 短期：把能力分级写入 AnalysisCapabilities 和扫描结果，例如 `AST_HEURISTIC`、`TYPE_AWARE`、`SSA_AWARE`；
- 中期：基于 `go/packages` + `go/types` + SSA 重建调用图和污点传播；
- 长期：建立主流框架模型包，包括 net/http、Gin、Echo、Fiber、GORM、database/sql、os/exec、html/template、text/template 等；
- 未实现能力必须进入 finding 的 `degradationReason`，并影响 verdict 和 confidence。

---

### GO-004：污点分析不支持函数返回值传播

**等级：P1**  
**状态：已确认，可稳定复现**

**代码证据**

- `expressionOrigin` 对调用表达式只检查 sanitizer、source 和调用实参，不读取被调函数返回值：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:1028-1101`
- 跨函数传播只把 caller 的实参写入 callee 的形参，不记录 callee 的返回 origin：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:952-1003`

**触发样例**

```go
func readUserInput() string {
    return os.Getenv("USER_INPUT")
}

func query() error {
    value := readUserInput()
    _, err := db.Query(value)
    return err
}
```

**实际结果**

`readUserInput()` 的返回值没有进入 `value` 的污点状态，后续 `db.Query(value)` 可能不产生污点 finding。

**预期结果**

应建立函数返回值摘要，例如：

```text
readUserInput() -> return[0] tainted
query.value <- return[0]
query.db.Query(value) -> sink reached
```

**影响**

- 工具函数封装 source 后的 SQL 注入、命令注入、SSRF、路径遍历漏报；
- 业务代码越重视封装，漏报概率越高；
- 调用链展示缺少“返回值传播”节点，审计人员无法解释数据如何回到 caller。

**修复建议**

- 为每个函数计算 return summary；
- 对多个返回值建立返回位置映射；
- 支持 `return x`、`return f(x)`、命名返回值和 error + value 模式；
- 在 evidence 中增加 `PROPAGATION_RETURN`；
- 对未知函数返回值使用 `INCONCLUSIVE`，不要默认为安全。

---

### GO-005：字段、数组、Map、Slice 和容器污点不准确

**等级：P1**  
**状态：已确认**

**代码证据**

- 赋值左值只接受 `*ast.Ident`，无法对选择器或索引表达式建立独立状态：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:865-879`
- `SelectorExpr` 和 `IndexExpr` 只递归追踪基础对象，没有字段/元素级路径：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:1094-1099`

**触发样例**

```go
type Request struct {
    UserID string
    Token  string
}

func handle(r *http.Request) {
    req := Request{}
    req.UserID = r.URL.Query().Get("id")
    safe := req.Token
    db.Query("select ... where id = " + safe)
}
```

以及：

```go
values := map[string]string{}
values["sql"] = r.URL.Query().Get("q")
db.Query(values["sql"])
```

**实际风险**

- 字段污染可能漏报；
- 只要 `req` 被污染，`req.Token` 等无关字段可能被过度认为污染；
- Map/Slice 的 key 与元素关系丢失；
- 结构体传参后无法知道哪个字段承载 source；
- `[]byte`、`string`、指针和 interface 包装会造成状态丢失。

**修复建议**

- 引入 access path：`req.UserID`、`values["sql"]`、`arr[i]`；
- 分别支持 field-sensitive 和 container-sensitive 模式；
- 对未知索引采用可配置的弱污染策略，并记录原因；
- 与 SSA memory object 建立映射，区分对象、字段、元素和别名。

---

### GO-006：分支、循环和变量作用域不是流敏感/路径敏感分析

**等级：P1**  
**状态：已确认**

**代码证据**

- 整个函数共用一个可变 `taints` map：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:846-858`
- `if`、`for`、`switch` 直接按顺序操作同一状态，没有分支快照和合流：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:909-947`

**触发样例**

```go
value := r.URL.Query().Get("q")
if trusted {
    value = "constant"
}
db.Query(value)
```

```go
value := "constant"
if condition {
    value = r.URL.Query().Get("q")
}
use(value)
```

**实际风险**

- 安全分支对变量的赋值可能覆盖危险分支状态；
- 先遍历的分支会影响后遍历分支；
- 循环中的污点状态会被错误带出或错误清除；
- `if` 初始化变量、短变量声明和块级遮蔽未建立 lexical scope；
- 实际执行不可达的语句也可能改变后续污点状态。

**修复建议**

- 为每个基本块建立独立 data-flow state；
- 对分支使用 copy-on-write；
- 在合流点执行 taint lattice join，而不是简单覆盖；
- 建立块级变量作用域和定义点；
- 在报告中区分“确定污染”“可能污染”和“路径条件依赖”。

---

### GO-007：同一 callee 参数只保留第一条污点来源

**等级：P1**  
**状态：已确认**

**代码证据**

- `paramTaint[calleeID][index]` 只有不存在时才写入，后续来源被忽略：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:830-838`

**触发样例**

```go
func query(v string) {
    db.Query(v)
}

func handler(r *http.Request, useEnv bool) {
    if useEnv {
        query(os.Getenv("Q"))
    } else {
        query(r.URL.Query().Get("q"))
    }
}
```

**实际结果**

`query` 的参数只保存第一次传播到的 origin。后续 source、不同入口、不同调用点和不同断因被丢弃。

**影响**

- 多入口覆盖不足；
- 置信度无法反映多个来源；
- 多路径展示只显示部分链；
- 分析结果受函数遍历顺序影响，可能出现非稳定结果。

**修复建议**

- 将 `paramTaint` 从单个 `sourceOrigin` 改为 origin 集合或摘要集合；
- 以 source position + path signature 去重；
- 传播过程达到固定点后再生成 finding；
- 对来源数量、合并原因和截断情况输出统计信息。

---

### GO-008：污点链与调用图路径没有稳定关联键

**等级：P1**  
**状态：已确认**

**代码证据**

- Worker 的 chain snapshot 只有 verdict、hop、entryNode、sinkNode 等摘要，没有唯一 `pathKey`：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/chains.go:114-137`
- Worker 侧链去重键只由 source 位置和 evidence 中的 logical ID 序列组成：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/chains.go:79-87`
- 前端按首节点名称精确匹配，再按节点数距离选择最接近链：  
  `AICodeaudit/frontend/src/utils/taintPathStatus.ts:30-68`

**实际风险**

两个路径可能具有相同入口名和相近节点数，但中间节点不同。例如：

```text
入口 -> Service.Query -> DB.Exec
入口 -> Service.Query -> Audit.Log -> DB.Exec
```

当 `entryNode` 相同、节点数接近或后端路径顺序变化时，前端可能把 A 链的状态徽章显示在 B 路径上。

**影响**

- 用户看到的“已净化”“走通”“断于第 N 跳”可能不是当前路径的状态；
- AI 复核和人工审计选择依据错误；
- 多路径统计与漏洞证据不一致；
- 路径问题难以通过 findingKey 定位。

**修复建议**

- Worker 为每条链生成稳定 `pathKey`，建议基于完整节点 logical ID、边类型、参数映射和 sink 参数位计算；
- 后端持久化同一 `pathKey` 或 `pathKeyHash`；
- 前端以 key 精确匹配，取消“入口名 + 节点数”的模糊回退；
- 找不到精确 key 时显示“链路未匹配”，不要假设匹配成功。

---

### GO-009：漏洞列表点击路径没有进入路径级 AI 审计

**等级：P1**  
**状态：已确认**

**代码证据**

- 漏洞列表中的路径点击回调调用普通漏洞抽屉：  
  `AICodeaudit/frontend/src/pages/ProjectVulnerabilityList.tsx:1651-1659`
- 该处没有传递 `path.key`、`pathId` 或 `pathKeyHash`；
- 前端其它组件已经具备路径级审计参数模型，例如：  
  `AICodeaudit/frontend/src/components/VulnerabilityAiAuditDrawer.tsx:104-170`  
  `AICodeaudit/frontend/src/hooks/useHitDefectsAudit.ts:26-30`

**实际结果**

用户点击某一条污点调用路径后，打开的仍是漏洞级审计上下文，AI 可能读取默认路径或最长路径，而不是用户选择的路径。

**影响**

- 多路径 finding 的复核对象不确定；
- 用户认为正在审计路径 A，实际 AI 复核的是路径 B；
- 审计意见、保存记录和路径证据可能错位。

**修复建议**

1. 路径按钮回调接收 `record`、`path.key` 和展示序号；
2. 通过 `pathId` 或 `pathKeyHash` 调用路径级审计接口；
3. 抽屉标题、审计上下文和保存记录展示当前路径标识；
4. 后端拒绝无效路径 key，禁止静默回退到另一条路径。

**验收标准**

- 点击第 N 条路径后，网络请求中包含对应 path key；
- AI 请求上下文中的 call graph 与页面选中路径完全一致；
- 刷新或重新打开审计记录后仍能恢复同一条路径；
- 路径不存在时给出明确错误，不自动改审其它路径。

---

### GO-010：Finding 指纹只到函数行号粒度

**等级：P1**  
**状态：已确认**

**代码证据**

- finding key 由规则、函数 ID 和行号组成：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:1241-1254`
- 去重直接以 `FindingKey` 为 map key，后写入的结果覆盖先写入的结果：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:2278-2284`

**触发样例**

```go
db.Query(userID, tenantID) // 同一行两个危险参数
```

或者一行中有多个调用表达式：

```go
db.Query(a); exec.Command(b)
```

**实际结果**

同一规则、同一函数、同一行的多个 sink 或不同参数位可能被聚合为一个 finding，证据和链路不完整。

**修复建议**

finding key 至少应包含：

```text
ruleCode + functionLogicalID + sourceLine + sourceColumn +
sinkCallFingerprint + sinkArgumentIndex + pathAggregateFingerprint
```

同时把“finding 去重”和“同一 finding 下的多条 chain 聚合”分成两个层次，不能用单一字符串覆盖所有语义。

**验收标准**

- 同一行多个 sink 均能独立定位；
- 同一 sink 的多个参数位可在证据中区分；
- 结果顺序变化不影响 finding ID；
- 扫描重复执行不会因为路径顺序变化产生新 ID。

---

### GO-011：Source/Sink 主要依赖文本子串，缺少包路径与类型校验

**等级：P1**  
**状态：已确认**

**代码证据**

- Sink 目录通过小写调用文本的 `strings.Contains` 匹配：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/sinkcatalog.go:80-91`
- Source pattern 通过正则直接匹配格式化调用文本：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:1741-1755`
- 内置 source 指示器也使用调用文本去空格后子串匹配：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:1758-1790`

**误报示例**

```go
package fake

type Request struct{}

func (Request) Query() string { return "constant" }

func f(r Request) {
    _ = r.Query()
}
```

如果规则仅按 `.query(` 进行文本匹配，非 Web 请求对象也可能被识别为 source。

**漏报示例**

- import alias 改名；
- 包级变量保存后的调用；
- 泛型封装；
- 多行格式、方法值或接口方法调用；
- 同一 API 的不同包路径实现。

**修复建议**

- 规则匹配对象应包含 package path、receiver type、method name、参数类型和返回类型；
- 对可识别 API 使用 `go/types` 对象 ID；
- 文本 pattern 只能作为低置信度 fallback；
- 每次 fallback 命中都记录 `TEXTUAL_MATCH` 降级原因。

---

### GO-012：未知 Sink 默认污染参数 0，参数位策略不安全

**等级：P1**  
**状态：已确认**

**代码证据**

- Sink 目录未命中时回退 `defaultArgs`，再未命中时对任一污染参数进行兜底：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/sinkcatalog.go:94-108`
- 内置目录解析失败时默认参数也是 `0`：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/sinkcatalog.go:59-65`

**实际风险**

不同 Go API 的危险参数位并不统一：

```go
db.QueryContext(ctx, query)
exec.CommandContext(ctx, name, args...)
http.NewRequest(method, url, body)
```

统一认为参数 0 是危险参数，可能：

- 把 `context.Context`、HTTP method、命令名误判为可控 sink 数据；
- 忽略真正危险的后续参数；
- 让规则结果与真实 API 语义不一致。

**修复建议**

- 未知 sink 默认输出 `INCONCLUSIVE`，不要直接按参数 0 产出权威 finding；
- 建立基于 package path + 函数签名的 sink catalog；
- 对可变参数、receiver 和 context 参数定义明确映射；
- 规则可显式声明 `sinkArgumentIndices` 时，输出配置来源和校验结果。

---

### GO-013：Sanitizer 仅按方法简单名匹配

**等级：P1**  
**状态：已确认**

**代码证据**

- 内置 sanitizer 是简单名称白名单：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/sanitizercatalog.go:18-27`
- `match` 对 `SelectorExpr` 只读取 `Sel.Name`，不验证包路径和 receiver 类型：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/sanitizercatalog.go:86-101`

**误报示例**

```go
package myutil

func ParseInt(value string) string {
    return value
}

func f(input string) {
    value := ParseInt(input)
    db.Query(value)
}
```

该自定义函数可能因名字命中 `ParseInt` 而被当成 sanitizer，实际并没有进行安全转换。

**修复建议**

- sanitizer 目录以完整函数对象标识为主，例如 `strconv.ParseInt`；
- 对 sanitizer 校验返回类型、参数类型和上下文；
- 对 `HTMLEscape`、`PathEscape` 等上下文相关清洗区分 HTML、URL、SQL、Shell 等 sink；
- 规则级 sanitizer pattern 命中时明确标记为自定义低置信度清洗。

---

### GO-014：Source pattern 未按规则隔离

**等级：P1**  
**状态：已确认**

**代码证据**

- `isSourceCall` 遍历所有规则，只要任意规则的 source pattern 命中就返回 `true`：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:1774-1781`

**实际风险**

如果规则 A 声明了某个 source pattern，规则 B 没有声明 source，但规则 B 的 sink 被该 source 产生的污点触发，规则 B 也可能得到 finding。这样 source 识别逻辑从“规则上下文”变成了“全局共享状态”。

**影响**

- 规则之间相互污染；
- 关闭某条规则可能仍通过其它规则的 source pattern 影响结果；
- finding 的证据无法说明该 source 属于哪条规则；
- 规则回归测试难以隔离。

**修复建议**

- 将 `isSourceCall(function, call, currentRule)` 改为按当前 rule 判断；
- 内置 source 可作为显式全局目录，但应记录 source provenance；
- source origin 携带 source rule code 或 source catalog ID；
- 对每个规则单独构建 taint state 或至少在 origin 上记录作用域。

**复核记录（2026-09-07）**

整改已实现：origin 携带 `sourceRuleCode`，sink 收集时经 `appliesToRule` 按规则过滤，内置目录命中记 `BUILTIN_CATALOG` 全局作用域。复核中发现初版实现存在判定顺序缺陷：`isSourceCall` 先匹配规则 source pattern、再查内置目录，导致自定义规则的 source pattern 一旦与内置 source（如 `.FormValue(`）重叠，该 source 会被“私有化”到该规则，内置规则（go-sql-injection 等）反而丢失污点源。已修复为内置目录全局优先判定，并新增回归测试 `TestFixtureSourceRuleOverlapBuiltinStaysGlobal`（`internal/analyzer/fixtures_test.go`）锁定该行为，全量 `go test ./...` 通过。

---

### GO-015：`maxPathsPerFinding` 配置未控制实际快照上限

**等级：P2**  
**状态：已确认**

**代码证据**

- 分析配置读取了 `maxPathsPerFinding`：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:2315-2337`
- 但链快照上限由常量 `maxChainSnapshots = 10` 固定控制：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/chains.go:10`
- `chainSnapshots` 始终截断到 10：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/chains.go:89-105`

**实际结果**

请求配置 `maxPathsPerFinding=50` 时，结果仍最多保存 10 条链；配置 `maxPathsPerFinding=3` 时，也可能仍返回 10 条。

**影响**

- 平台配置与 Worker 行为不一致；
- 大型项目路径截断不透明；
- 审计人员无法知道是否还有未展示路径；
- 前端多路径统计可能被误解为完整路径数。

**修复建议**

- 将 `maxPaths` 传入 `chainSnapshots`；
- 增加 `chainsTruncated`、`totalChainCount`、`returnedChainCount`；
- 记录截断策略和被舍弃链的 verdict 分布；
- 对配置设置最大安全上限，避免请求任意增大内存和响应体。

---

### GO-016：直接 SAST 规则过度依赖字符串启发式

**等级：P2**  
**状态：已确认**

**代码证据**

- JWT、弱加密、弱随机、unsafe 规则通过格式化调用文本做 `strings.Contains`：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:1899-1917`
- 竞态检测通过函数签名文本、调用文本和同步原语文本判断：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:1974-2077`
- goroutine 泄漏通过函数体文本和 AST 范围启发式判断：  
  `AICodeaudit/go-analysis-worker/internal/analyzer/analyzer.go:2079-2125`

**典型问题**

- `math/rand` 与密码学随机数的风险语义不同，但仅按 `rand.` 判断；
- 自定义包函数名包含 `md5.`、`jwt.parse(` 等文本可能误命中；
- 同步封装在自定义 helper 中时，竞态规则可能漏报；
- goroutine 通过 helper、channel 关闭、外部 context 或生命周期管理退出时，文本规则难以判断；
- JWT 校验是否验证 algorithm、issuer、audience、key type，不能由调用名称单独确定。

**修复建议**

- 使用完整函数对象和类型信息识别 API；
- 对 JWT、随机数、加密算法和 TLS 配置拆分“调用命中”和“安全语义验证”；
- 对竞态和 goroutine 规则引入 SSA/CFG，至少识别同步对象、channel 生命周期和 context 传播；
- 对启发式命中标注 `HEURISTIC`，不要与高置信度类型语义命中混合。

---

### GO-017：Worker 运行任务和结果无清理机制

**等级：P2**  
**状态：已确认**

**代码证据**

- Server 将所有运行记录保存在进程级 `runs` map：  
  `AICodeaudit/go-analysis-worker/internal/server/server.go:24-41`
- 提交任务后持续写入 map，没有看到按 TTL、数量或完成状态清理：  
  `AICodeaudit/go-analysis-worker/internal/server/server.go:146-167`

**影响**

- 长期运行的 Worker 会持续保留 request、status 和 result；
- 大型源码分析结果可能显著增加内存；
- 重启后所有任务状态和结果丢失；
- 无法区分“任务不存在”和“任务已被清理”。

**修复建议**

- 对完成、失败、取消任务设置 TTL；
- 将结果持久化交给后端或外部存储，Worker 仅保存短期句柄；
- 增加定时清理和最大结果缓存大小；
- 提供任务状态过期标识和可观测指标；
- 对取消、超时和 Worker 重启补充一致性测试。

---

### GO-018：Worker 不可用时回退旧 detector，结果语义不充分区分

**等级：P1**  
**状态：已确认**

**代码证据**

- 后端在 Worker 不可用或执行失败时允许回退兼容 detector：  
  `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/analysis/GoDeepStaticAnalysisEngine.java:81-91`
- Worker 执行异常后进入 fallback 分支：  
  `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/analysis/GoDeepStaticAnalysisEngine.java:94-120`
- 但 `capabilities()` 对外将 GO_DEEP 的调用图、流敏感能力按远程 Worker 是否可用声明，运行中的单次任务结果需要依赖实际 effective engine 才能解释：  
  `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/analysis/GoDeepStaticAnalysisEngine.java:60-78`

**实际风险**

同一个项目、同一套规则，在以下两种情况下可能得到不同结果：

1. Worker 正常：有调用图、跨函数污点、chains 和 Go Deep 证据；
2. Worker 不可用：旧 detector 只返回局部规则命中，缺少同等调用链和污点语义。

如果列表、报表或 AI 复核没有突出 `effectiveEngine` 和降级原因，用户会把两种结果当作同一引擎结果比较。

**修复建议**

- finding 和 analysis run 必须保存 `requestedEngine`、`effectiveEngine`、`degradedReason`；
- 前端列表、详情和报告展示“Go Deep / detector fallback”；
- Worker 不可用时可配置为“失败而不是静默降级”；
- 降级结果不得宣称拥有 GO_DEEP 的调用链和污点覆盖；
- 回退结果应统一降低 confidence，并增加缺失能力列表。

## 5. 典型漏报/误报场景矩阵

| 场景 | 预期 | 当前可能结果 | 主要缺陷 |
| --- | --- | --- | --- |
| source 封装在函数返回值中 | 追踪返回值到 sink | 漏报 | GO-004 |
| source 写入结构体字段再读取 | 仅污染对应字段 | 漏报或整对象污染 | GO-005 |
| source 只在 if 分支赋值 | 按路径合流 | 受遍历顺序影响 | GO-006 |
| 两个入口调用同一 sink | 展示两条链 | 只保留第一条 | GO-007 |
| 两条入口名相同但中间节点不同 | 精确匹配路径 | 状态徽章错配 | GO-008 |
| 点击第二条调用路径进行 AI 审计 | 审计第二条路径 | 打开默认漏洞审计 | GO-009 |
| 同一行两个 sink | 两个独立 finding | 后写结果覆盖前者 | GO-010 |
| 自定义类型有 `Query` 方法 | 只识别真实 Web API | 可能误认为 source | GO-011 |
| `db.QueryContext(ctx, query)` | 识别 query 参数 | 可能只检查参数 0 | GO-012 |
| 自定义 `ParseInt` 不做转换 | 不视为 sanitizer | 可能误判安全 | GO-013 |
| 规则 A 配置了 source，规则 B 只有 sink | 规则隔离 | B 被 A 的 source 触发 | GO-014 |
| 配置返回 3 条路径 | 返回最多 3 条 | 仍固定返回 10 条 | GO-015 |
| 使用 `math/rand` 或自定义 rand 包 | 按类型和包区分 | 文本误报/漏报 | GO-016 |
| Worker 不可用 | 明确失败或显式降级 | 可能静默走旧 detector | GO-018 |

## 6. 修复优先级和依赖关系

### 第一阶段：先恢复链路正确性

1. GO-001：修复规则试跑请求契约；
2. GO-009：路径点击传递 path key；
3. GO-008：为 chain 和 call graph 建立稳定路径标识；
4. GO-010：升级 finding 指纹，避免结果覆盖；
5. GO-018：显式区分 GO_DEEP 与 detector fallback。

### 第二阶段：修复污点结果的确定性

1. GO-007：参数污点从单值升级为集合；
2. GO-006：建立 CFG、分支状态和作用域；
3. GO-004：增加函数返回值摘要；
4. GO-005：增加字段和容器 access path；
5. GO-012、GO-013、GO-014：修复 Source/Sink/Sanitizer 的规则隔离和 API 识别。

### 第三阶段：升级 Go 语义能力

1. GO-002：引入类型感知调用解析；
2. GO-003：引入 `go/types`、SSA 和指针/别名分析；
3. GO-016：将直接 SAST 规则迁移到类型、CFG 和 SSA 证据；
4. 建设 Web 框架、ORM、模板、命令执行、文件和网络 API 模型。

### 第四阶段：工程化和运营治理

1. GO-015：使多路径配置真正生效；
2. GO-017：增加 Worker 任务 TTL、外部结果存储和监控；
3. 建立跨版本基准集，持续比较召回率、误报率、路径准确率和降级率。

## 7. 建议验收指标

整改完成后，建议至少建立以下可量化指标：

| 指标 | 建议目标 |
| --- | --- |
| 规则试跑成功率 | 合法 Go 样例成功率 100% |
| 调用图解析率 | 对基准项目的静态可解析调用达到 95% 以上；未解析边有明确原因 |
| 返回值传播覆盖 | source -> return -> caller -> sink 场景全部有回归用例 |
| 字段/容器传播 | 结构体字段、Map、Slice、指针字段各有正反例 |
| 多路径稳定性 | 相同输入重复扫描，path key 和链顺序稳定 |
| 路径状态准确率 | 前端徽章与后端链 verdict 逐条一致 |
| Finding 稳定性 | 代码不变时重复扫描 finding key 不变化 |
| 降级可见性 | 所有 fallback、unresolved、truncated 均有结构化字段 |
| 规则隔离 | 不同规则 source/sink 互不污染 |
| Worker 稳定性 | 长时间运行内存可控，完成任务按 TTL 清理 |

## 8. 建议新增的回归测试集

至少新增以下 Go fixture：

```text
fixtures/
  taint-return-value.go
  taint-struct-field.go
  taint-map-index.go
  taint-slice-index.go
  taint-branch-join.go
  taint-variable-shadow.go
  taint-multiple-sources.go
  taint-interface-dispatch.go
  taint-function-value.go
  taint-generic-call.go
  sink-argument-context.go
  sanitizer-same-name-different-package.go
  source-rule-isolation.go
  same-line-multiple-sinks.go
  path-key-collision.go
  worker-inline-preview.go
  worker-fallback-semantics.go
```

每个 fixture 建议同时验证：

- finding 数量；
- finding key 稳定性；
- `effectiveEngine` 和 `degradedReason`；
- evidence 的 source、propagation、return、field、sink 步骤；
- chains 的数量、path key、verdict 和截断标记；
- 前端路径展示与 AI 审计请求中的 path key 是否一致。

## 9. 最终审计判断

当前实现具备 Go AST 扫描、基础调用图、规则包、初步污点证据和多路径展示框架，但核心语义仍存在明显缺口。最严重的问题不是单条规则覆盖不足，而是“结果是否能被稳定解释和正确关联”仍未完全闭环：规则试跑请求存在硬失败，污点链与调用路径缺少稳定关联，路径级 AI 审计没有真正绑定选中路径，Finding 指纹可能覆盖结果，Worker 降级后又可能改变结果语义。

在完成 GO-001、GO-008、GO-009、GO-010、GO-018 前，不建议将 Go Deep 结果直接作为高可信度的自动处置依据。完成上述链路修复后，再以 GO-004 至 GO-007、GO-011 至 GO-014 为重点提升污点召回和误报控制，最后通过 `go/types`、SSA、指针分析和框架模型解决 Go 语言本身的语义精度问题。

## 10. 复核与整改验证记录（2026-09-07）

对照本清单逐项审查了 `go-analysis-worker`、`backend`、`frontend` 三端实现，并实际执行验证（非仅代码阅读）：

**验证动作与结果**

| 验证项 | 命令 / 范围 | 结果 |
| --- | --- | --- |
| Worker 全量测试 | `AICodeaudit/go-analysis-worker` 下 `go test ./...` | 通过（analyzer + server，含 §8 全部回归 fixture） |
| 后端编译 | JDK 8 下 `mvn compile` | 通过 |
| 后端相关测试 | GoDeepStaticAnalysisEngineTest、GoDeepFindingPersistenceServiceTest、GoDeepRulePackServiceTest、GoDeepRuleCatalogTest、GoDeepRuleFieldValidatorTest、GoDeepRulePreviewServiceTest、SastRuleServiceImplGoRuleTest（34 条用例） | 全部通过 |
| 前端类型检查 | `tsc --noEmit` | 无错误 |

**逐项复核结论**

| 编号 | 复核结论 | 验证要点 |
| --- | --- | --- |
| GO-001 | 已修复并验证 | Worker HTTP 层接受仅 `inlineTextArtifacts`；后端 `/api/sast-rules/go-deep/preview` + 前端试跑 UI 链路完整；正反向测试覆盖 |
| GO-002 | 已修复并验证 | AST 级保守类型感知解析：接口候选边、指针/值接收者归一、函数值/闭包、泛型实例化还原，均有 fixture |
| GO-003 | 短期方案已落实 | 结果与能力声明标注 `AST_HEURISTIC`；go/types、SSA、指针分析为本文档既定中期/长期项，未在本阶段范围 |
| GO-004 | 已修复并验证 | 返回值摘要 + `PROPAGATION_RETURN` 证据步，多返回位映射，fixture 覆盖 |
| GO-005 | 已修复并验证 | access-path 字段/容器敏感（`req.UserID`、`m["k"]`、`arr[*]`），未知索引弱污染标记，fixture 覆盖 |
| GO-006 | 已修复并验证 | 分支 copy + join 合流（may-taint）、循环弱并入、块级遮蔽不泄漏，fixture 覆盖 |
| GO-007 | 已修复并验证 | 参数污点从单值升级为 origin 集合 + 不动点迭代，多来源并存，fixture 覆盖 |
| GO-008 | 已修复并验证 | `pathKey` = 源位置 + 证据节点序列 + sink 行 + 参数位；前端节点序列精确匹配，未匹配显示“链路未匹配”，无模糊回退 |
| GO-009 | 已修复并验证 | 路径点击传 pathId/pathKeyHash；后端未命中路径拒绝审计而非静默回退 |
| GO-010 | 已修复并验证 | 指纹 = 规则 + 函数 + 行 + 列 + 调用文本 + 参数位集合；同行多 sink 独立 finding；跨轮次 key 稳定 |
| GO-011 | 已修复并验证 | sink 身份分级（RULE_PATTERN / QUALIFIED / RECEIVER_TYPED / TEXTUAL），TEXTUAL 封顶 CANDIDATE 并记 `TEXTUAL_MATCH` |
| GO-012 | 已修复并验证 | 未知 sink 参数位走 `ANY_ARGUMENT` 兜底并封顶 INCONCLUSIVE + `SINK_ARGUMENT_UNVERIFIED`，不再默认参数 0 |
| GO-013 | 已修复并验证 | sanitizer 改包限定名白名单（如 `strconv.Atoi`），自定义同名方法不再误判 |
| GO-014 | 复核中发现新缺陷并已修复 | 初版 `isSourceCall` 先查规则 pattern 会把内置 source 私有化；已改为内置目录全局优先，新增 `TestFixtureSourceRuleOverlapBuiltinStaysGlobal` |
| GO-015 | 已修复并验证 | `maxPathsPerFinding` 真实控制快照上限（硬上限 100），返回 total/returned/truncated 统计 |
| GO-016 | 短期方案已落实 | 直接 SAST 规则改导入路径限定匹配（math/rand 与 crypto/rand 区分等），启发式命中显式标注 `HEURISTIC`；SSA/CFG 迁移为长期项 |
| GO-017 | 已修复并验证 | 终态任务 TTL 清理 + 容量淘汰 + 410 墓碑区分“不存在/已清理”，测试覆盖 |
| GO-018 | 已修复并验证 | 降级结果记录 `requestedEngine`/`effectiveEngine`/`degradedReason`、置信度封顶 0.5、声明缺失能力；前端列表展示“引擎降级”；可用 `GO_DEEP_WORKER_FALLBACK_TO_DETECTOR=false` 配置为失败而非静默降级 |

**复核中修正的问题**

1. GO-014 判定顺序缺陷（见 GO-014 节复核记录）：修复文件 `internal/analyzer/analyzer.go` 的 `isSourceCall`，新增回归测试 `internal/analyzer/fixtures_test.go::TestFixtureSourceRuleOverlapBuiltinStaysGlobal`。

**遗留长期项（本文档既定后续阶段，非本次整改欠账）**

- `go/types` + SSA + 指针/别名分析（GO-003 中长期）；
- Web 框架、ORM、模板、命令执行等框架模型库；
- 直接 SAST 规则向类型/CFG/SSA 证据迁移（GO-016 长期）；
- 跨版本基准集与召回率/误报率持续度量（§6 第四阶段）。
