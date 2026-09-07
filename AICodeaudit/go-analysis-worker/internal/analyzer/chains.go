package analyzer

import (
	"crypto/sha256"
	"fmt"
	"go/ast"
	"sort"
	"strings"

	"com.codeaudit/go-analysis-worker/internal/model"
)

// taintChain 一条 origin → sink 危险参数位的到达式链（GO-008）。
// pathKey 由完整节点序列 + 参数位 + sink 位置派生，端到端稳定，
// 前后端据此精确关联污点状态与调用路径，不再依赖入口名/节点数模糊匹配。
type taintChain struct {
	origin        sourceOrigin
	argIndex      int
	verdict       string
	pathKey       string
	identity      string
	degradeCauses []string
}

// chainStats 多路径截断记账（GO-015）：配置真正控制快照上限，
// 截断情况对上层透明。
type chainStats struct {
	totalChainCount    int
	returnedChainCount int
	truncated          bool
}

// collectTaintedSinkArguments 按危险参数位收集全部 origin（多链）。
// 去重键 = 源 file:line + 传播路径节点序列 + 参数位。
// GO-014：sourceRuleCode 非空且不属于当前规则的 origin 被过滤（规则隔离）。
// GO-011/012：sink 身份不可证（TEXTUAL）封顶 CANDIDATE；危险参数位不可证
// （ANY_ARGUMENT 兜底）封顶 INCONCLUSIVE 并记录断因。
func (s *analysisState) collectTaintedSinkArguments(
	function *function,
	currentRule rule,
	call *ast.CallExpr,
	taints taintState,
	sinkIdentity string,
) ([]taintChain, []int, string) {
	callText := formatNode(s.fset, call)
	indexes, policy := s.dangerousArgumentIndexes(currentRule, callText)
	// fmt.Fprint/Fprintf/Fprintln 变参家族：目录只声明前两个参数位（格式串 +
	// 首个格式化值），但所有变参实参都可能承载未转义污点
	//（Fprintf(w, "%s -> %s, amount=%s", user, to, amount) 的 to/amount 在
	// 第 3、4 参），扩展到 1..n-1（arg0 是 writer）。
	if policy == argPolicyCatalogMatch && isVariadicPrintCall(callText) && len(call.Args) > 1 {
		indexes = indexes[:0]
		for index := 1; index < len(call.Args); index++ {
			indexes = append(indexes, index)
		}
	}
	if len(indexes) == 0 {
		for index := range call.Args {
			indexes = append(indexes, index)
		}
		policy = argPolicyAnyArgument
	}
	sinkLine := s.fset.Position(call.Pos()).Line
	var chains []taintChain
	seen := make(map[string]bool)
	isXSS := strings.EqualFold(strings.TrimSpace(currentRule.code), "go-xss")
	isInfoLeak := strings.EqualFold(strings.TrimSpace(currentRule.code), "go-information-leak")
	for _, index := range indexes {
		arg := callArgumentExpr(call, index)
		if arg == nil {
			continue
		}
		// go-xss 收敛：数值型实参（resp.StatusCode、len()、strconv.Itoa() 等）
		// 不可能承载 HTML/JS 污点，不为它建立到达链。
		if isXSS && provablyNonStringExpr(arg) {
			continue
		}
		origins := s.expressionOriginSet(function, arg, taints)
		for _, key := range sortedOriginKeys(origins) {
			origin := origins[key]
			if !origin.appliesToRule(currentRule) {
				continue
			}
			// 规则级 origin 过滤：
			//  - go-information-leak 只接受"敏感数据"来源（环境变量、规则作用域的
			//    堆栈/内部错误详情）；普通 Web 输入回显属 XSS/注入语义，不在此报。
			//  - go-xss 跳过环境变量来源（env 值回显的 XSS 语义 fringe，避免与
			//    information-leak 重复噪声）。
			if isInfoLeak && origin.sourceKind != sourceKindEnvConfig &&
				origin.sourceRuleCode != "go-information-leak" {
				continue
			}
			if isXSS && origin.sourceKind == sourceKindEnvConfig {
				continue
			}
			dedup := fmt.Sprintf("%s#arg%d", key, index)
			if seen[dedup] {
				continue
			}
			seen[dedup] = true
			chain := taintChain{
				origin:   origin,
				argIndex: index,
				identity: sinkIdentity,
			}
			chain.pathKey = chainPathKey(origin, function, sinkLine, index)
			chain.verdict, chain.degradeCauses = chainVerdictWithCaps(origin, currentRule, sinkIdentity, policy)
			chains = append(chains, chain)
		}
	}
	sort.SliceStable(chains, func(i, j int) bool {
		if chains[i].pathKey != chains[j].pathKey {
			return chains[i].pathKey < chains[j].pathKey
		}
		return chains[i].argIndex < chains[j].argIndex
	})
	return chains, indexes, policy
}

// chainPathKey 稳定路径键：源位置 + 证据节点序列 + sink 函数 + 行 + 参数位。
func chainPathKey(origin sourceOrigin, sinkFunction *function, sinkLine, argIndex int) string {
	var nodes strings.Builder
	for _, step := range origin.evidence {
		nodes.WriteString(stepNodeID(step))
		nodes.WriteString("->")
	}
	nodes.WriteString(sinkFunction.id)
	sourceFile, sourceLine := origin.sourcePosition()
	keyInput := fmt.Sprintf("%s:%d|%s|%d|%d", sourceFile, sourceLine, nodes.String(), sinkLine, argIndex)
	hash := sha256.Sum256([]byte(keyInput))
	return fmt.Sprintf("go-path-%x", hash[:12])
}

// chainNodes 链节点 logical ID 序列（源 → 各跳 → sink，连续重复折叠——
// source 步与传播步可能同处一个函数），供前端与调用图路径精确对齐。
func (chain taintChain) nodes(sinkFunction *function) []string {
	nodes := make([]string, 0, len(chain.origin.evidence)+1)
	previous := ""
	for _, step := range chain.origin.evidence {
		id := stepNodeID(step)
		if id != "" && id != previous {
			nodes = append(nodes, id)
			previous = id
		}
	}
	if sinkFunction != nil && sinkFunction.id != previous {
		nodes = append(nodes, sinkFunction.id)
	}
	return nodes
}

// chainVerdictWithCaps 链判定 + 降级封顶（GO-006/011/012）：
//  1. 基础判定：SANITIZED > assumed 封顶 CANDIDATE > PROVEN；
//  2. possible origin（分支合流/容器未知索引的 may-taint）封顶 CANDIDATE；
//  3. sink 身份 TEXTUAL（仅文本命中）封顶 CANDIDATE + TEXTUAL_MATCH；
//  4. 危险参数位 ANY_ARGUMENT（无规则/目录依据）封顶 INCONCLUSIVE +
//     SINK_ARGUMENT_UNVERIFIED（不得产出权威 finding）。
func chainVerdictWithCaps(origin sourceOrigin, currentRule rule, sinkIdentity, argPolicy string) (string, []string) {
	verdict := chainVerdict(origin, currentRule)
	var causes []string
	capTo := func(target string, cause string) {
		if verdictStrength(target) < verdictStrength(verdict) {
			verdict = target
		}
		if cause != "" {
			causes = appendCause(causes, cause)
		}
	}
	if origin.possible && verdictStrength(verdict) > verdictStrength(verdictCandidate) {
		verdict = verdictCandidate
		// may-taint 断因（分支合流/容器未知索引）必须随判定输出（可解释性）。
		for _, cause := range origin.bindingCauses {
			if cause == causeBranchJoin || cause == causeContainerUnknownIndex {
				causes = appendCause(causes, cause)
			}
		}
	}
	if !sinkIdentityVerified(sinkIdentity) {
		capTo(verdictCandidate, causeTextualSink)
	}
	if argPolicy == argPolicyAnyArgument {
		capTo(verdictInconclusive, causeSinkArgsUnverified)
	}
	return verdict, causes
}

// isVariadicPrintCall 判定 fmt.Fprint/Fprintf/Fprintln 变参输出家族调用
//（目录命中后用于扩展危险参数位，arg0 固定为 io.Writer）。
func isVariadicPrintCall(callText string) bool {
	return strings.HasPrefix(strings.ToLower(callText), "fmt.fprint")
}

// callArgumentExpr 取参数表达式；-1 表示 receiver（目录契约保留位）。
func callArgumentExpr(call *ast.CallExpr, index int) ast.Expr {
	if call == nil {
		return nil
	}
	if index == -1 {
		if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
			return selector.X
		}
		return nil
	}
	if index < 0 || index >= len(call.Args) {
		return nil
	}
	return call.Args[index]
}

func chainDedupKey(origin sourceOrigin) string {
	var nodes strings.Builder
	for _, step := range origin.evidence {
		nodes.WriteString(stepNodeID(step))
		nodes.WriteString(";")
	}
	sourceFile, sourceLine := origin.sourcePosition()
	return fmt.Sprintf("%s:%d|%s", sourceFile, sourceLine, nodes.String())
}

// stepNodeID 证据步对应的路径节点：PROPAGATION_CALL 记录的是调用点（caller），
// 路径节点应取数据流向的 callee（taint 进入的函数），否则两条不同中间节点的
// 路径会得到相同去重键/pathKey（GO-008）。
func stepNodeID(step model.EvidenceStep) string {
	if callee, ok := step.Attributes["calleeLogicalId"].(string); ok && callee != "" {
		return callee
	}
	return step.LogicalID
}

// chainSnapshots 链快照构建（字段对齐前端 TaintPathChain 消费口径）。
// GO-015：上限由 maxPathsPerFinding 控制（≤ maxPathsHardCeiling），
// 超出部分按 verdict 强度 + hop 数排序截断并返回截断统计。
func chainSnapshots(chains []taintChain, sinkFunction *function, maxPaths int) ([]map[string]any, chainStats) {
	if len(chains) == 0 {
		return nil, chainStats{}
	}
	ordered := append([]taintChain(nil), chains...)
	sort.SliceStable(ordered, func(i, j int) bool {
		strengthI, strengthJ := verdictStrength(ordered[i].verdict), verdictStrength(ordered[j].verdict)
		if strengthI != strengthJ {
			return strengthI > strengthJ
		}
		if ordered[i].origin.depth != ordered[j].origin.depth {
			return ordered[i].origin.depth < ordered[j].origin.depth
		}
		return ordered[i].pathKey < ordered[j].pathKey
	})
	limit := maxPaths
	if limit <= 0 {
		limit = maxChainSnapshotsDefault
	}
	stats := chainStats{totalChainCount: len(ordered), returnedChainCount: len(ordered)}
	if len(ordered) > limit {
		ordered = ordered[:limit]
		stats.returnedChainCount = limit
		stats.truncated = true
	}
	sinkNode := compactFunctionName(sinkFunction)
	snapshots := make([]map[string]any, 0, len(ordered))
	for _, chain := range ordered {
		snapshots = append(snapshots, chainSnapshot(chain, sinkFunction, sinkNode))
	}
	return snapshots, stats
}

// maxChainSnapshotsDefault 未配置 maxPaths 时的默认链快照上限。
const maxChainSnapshotsDefault = 10

func chainSnapshot(chain taintChain, sinkFunction *function, sinkNode string) map[string]any {
	hops := chain.origin.depth + 1 // 源在当前函数=1，跨函数每跳 +1
	sinkConfirmed := chain.verdict == verdictProven || chain.verdict == verdictCandidate
	// 到达链不携带 origin 的引擎局限记账（断因标记服务于未命中场景降级），
	// 只保留判定推导出的降级断因（TEXTUAL_MATCH / SINK_ARGUMENT_UNVERIFIED 等）。
	causes := append([]string(nil), chain.degradeCauses...)
	if chain.verdict == verdictSanitized {
		causes = appendCause(causes, causeSanitizer)
	}
	if chain.origin.isAssumed() {
		causes = appendCause(causes, causeSourceUnclassified)
	}
	return map[string]any{
		"pathKey":            chain.pathKey,
		"nodes":              chain.nodes(sinkFunction),
		"verdict":            chain.verdict,
		"sinkConfirmed":      sinkConfirmed,
		"fullyPropagated":    true,
		"brokenHopIndex":     nil,
		"totalHops":          hops,
		"propagatedHops":     hops,
		"propagatedFraction": 1.0,
		"confidence":         chainConfidence(chain),
		"bindingCauses":      causes,
		"sinkIdentity":       chain.identity,
		"argIndex":           chain.argIndex,
		"entryNode":          chain.origin.entryNode,
		"sinkNode":           sinkNode,
	}
}

// negativeChainSnapshot 未命中场景的伪链快照：污点在函数内但未形成到达链。
func negativeChainSnapshot(verdict string, origin sourceOrigin, sinkFunction *function, causes []string) []map[string]any {
	hops := origin.depth + 1
	nodes := make([]string, 0, len(origin.evidence)+1)
	for _, step := range origin.evidence {
		if step.LogicalID != "" {
			nodes = append(nodes, step.LogicalID)
		}
	}
	if sinkFunction != nil {
		nodes = append(nodes, sinkFunction.id)
	}
	return []map[string]any{{
		"pathKey":            chainPathKey(origin, sinkFunction, sinkFunction.startLine, -1),
		"nodes":              nodes,
		"verdict":            verdict,
		"sinkConfirmed":      false,
		"fullyPropagated":    false,
		"brokenHopIndex":     nil,
		"totalHops":          hops,
		"propagatedHops":     hops,
		"propagatedFraction": 1.0,
		"confidence":         staticVerdictConfidence(verdict),
		"bindingCauses":      append([]string(nil), causes...),
		"entryNode":          origin.entryNode,
		"sinkNode":           compactFunctionName(sinkFunction),
	}}
}

// compactFunctionName packagePath 末段 + 方法名（对齐前端 simpleClass.method 风格）。
func compactFunctionName(fn *function) string {
	if fn == nil {
		return ""
	}
	segment := fn.packagePath
	if index := strings.LastIndex(segment, "/"); index >= 0 {
		segment = segment[index+1:]
	}
	name := fn.name
	if fn.receiver != "" {
		name = strings.TrimPrefix(fn.receiver, "*") + "." + name
	}
	if segment == "" {
		return name
	}
	return segment + "." + name
}

// compactOriginEntry 源产生处压缩名（origin 创建时记录，随传播继承）。
func compactOriginEntry(fn *function) string {
	return compactFunctionName(fn)
}
