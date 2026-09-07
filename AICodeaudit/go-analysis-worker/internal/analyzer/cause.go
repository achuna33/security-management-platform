package analyzer

// Go 版 TaintBindingCause（对齐 Java taint-v2.1 语义）。
// 断因分两类：引擎局限（isEngineLimit，驱动 INCONCLUSIVE 与 gapCredit 补偿）
// 与安全证据/归类信息（SANITIZER / NO_TAINT_AT_SINK / SOURCE_UNCLASSIFIED）。
const (
	causeNone                  = "NONE"
	causeMaxCallDepth          = "MAX_CALL_DEPTH"           // 引擎局限：传播被 maxCallDepth 截断
	causeUnresolvedCall        = "UNRESOLVED_CALL"          // 引擎局限：接口方法/函数值调用，跨函数传播不可达
	causeContainerUnknownIndex = "CONTAINER_UNKNOWN_INDEX"  // 引擎局限：未知索引弱命中（元素级不可判）
	causeSinkArgsUnverified    = "SINK_ARGUMENT_UNVERIFIED" // 引擎局限：危险参数位无规则/目录依据（GO-012）
	causeSanitizer             = "SANITIZER"                // 安全证据：污点经净化函数清洗
	causeNoTaintAtSink         = "NO_TAINT_AT_SINK"         // 真否定：污点在 sink 所在函数内但未进危险参数位
	causeSourceUnclassified    = "SOURCE_UNCLASSIFIED"      // 源无法归类，驱动 assumed/UNKNOWN 基础分
	causeBranchJoin            = "BRANCH_JOIN"              // may-taint：分支合流单侧来源（非引擎局限）
	causeTextualSink           = "TEXTUAL_MATCH"            // sink 身份仅文本命中（GO-011，非引擎局限）
)

// isEngineLimitCause 引擎局限断因：未知按引擎局限宽容处理（对齐 Java resolveFinal 的宽容方向）。
func isEngineLimitCause(cause string) bool {
	switch cause {
	case causeMaxCallDepth, causeUnresolvedCall, causeContainerUnknownIndex, causeSinkArgsUnverified:
		return true
	}
	return false
}

func hasEngineLimitCause(causes []string) bool {
	for _, cause := range causes {
		if isEngineLimitCause(cause) {
			return true
		}
	}
	return false
}

// appendCause 追加断因并去重，保持首次出现顺序。
func appendCause(causes []string, cause string) []string {
	if cause == "" || cause == causeNone {
		return causes
	}
	for _, existing := range causes {
		if existing == cause {
			return causes
		}
	}
	return append(causes, cause)
}

func mergeCauses(base []string, extra ...string) []string {
	for _, cause := range extra {
		base = appendCause(base, cause)
	}
	return base
}

// joinCauses 对齐 Java degradationReason 的逗号连接风格。
func joinCauses(causes []string) string {
	result := ""
	for _, cause := range causes {
		if cause == "" || cause == causeNone {
			continue
		}
		if result != "" {
			result += ","
		}
		result += cause
	}
	return result
}
