package analyzer

import "math"

// Go 版 sourceKind taxonomy（设计 §3.2）与分层基础分。
const (
	sourceKindWebRequest      = "WEB_REQUEST"
	sourceKindFileUpload      = "FILE_UPLOAD"
	sourceKindEnvConfig       = "ENV_CONFIG"
	sourceKindRpc             = "RPC"
	sourceKindMq              = "MQ"
	sourceKindScheduled       = "SCHEDULED"
	sourceKindDeserialization = "DESERIALIZATION"
	sourceKindAssumedAllParam = "ASSUMED_ALL_PARAMS"
	sourceKindUnknown         = "UNKNOWN"
)

func sourceKindBase(kind string) int {
	switch kind {
	case sourceKindWebRequest:
		return 50
	case sourceKindFileUpload:
		return 45
	case sourceKindRpc, sourceKindMq, sourceKindScheduled, sourceKindDeserialization:
		return 35
	case sourceKindAssumedAllParam:
		return 30
	case sourceKindEnvConfig, sourceKindUnknown:
		return 20
	default:
		return 20
	}
}

// isWebEntryKind Web 入口档（引擎局限断链 gapCredit 仅对这两档补偿）。
func isWebEntryKind(kind string) bool {
	return kind == sourceKindWebRequest || kind == sourceKindFileUpload
}

// effectiveSourceKind 跨函数参数污点且源头不可归类 → assumed 源（保召回、扣权威）。
func effectiveSourceKind(origin sourceOrigin) string {
	kind := origin.sourceKind
	if kind == "" {
		kind = sourceKindUnknown
	}
	if origin.role == "PARAMETER" && kind == sourceKindUnknown {
		return sourceKindAssumedAllParam
	}
	return kind
}

func (origin sourceOrigin) isAssumed() bool {
	return effectiveSourceKind(origin) == sourceKindAssumedAllParam
}

// staticVerdictConfidence 无链信息时全系统唯一映射（对齐 Java staticVerdictConfidence）。
// 直接模式规则 finding 一律走 CANDIDATE 0.45。
func staticVerdictConfidence(verdict string) float64 {
	switch verdict {
	case verdictProven:
		return 0.95
	case verdictCandidate:
		return 0.45
	case verdictInconclusive:
		return 0.30
	case verdictSanitized, verdictNotReachable:
		return 0.40
	}
	return 0.40
}

const confidenceFormula = "base+(100-base)*链覆盖率; 引擎局限断链仅Web入口补剩余×0.5; PROVEN钉1.0; 非PROVEN命中封0.9; 全否定封0.4"

// chainConfidence 单链置信度：Go 到达式链单链进度恒为 1，raw 公式恒为 1.0，
// 再按链 verdict 套用层间一致的钉死/封顶。
func chainConfidence(chain taintChain) float64 {
	switch chain.verdict {
	case verdictProven:
		return 1.0
	case verdictCandidate:
		return 0.9
	case verdictSanitized, verdictNotReachable:
		return 0.4
	default:
		return staticVerdictConfidence(verdictInconclusive)
	}
}

// aggregateConfidence 聚合置信度（设计 §3.2 公式）：
//
//	base   = 多链取最低 sourceKind base（保守）
//	ratio  = 命中链数 / 总链数
//	credit = 引擎局限断链的 gapCredit：仅 Web 入口 × 0.5
//	score  = min(1.0, (base + (100-base) × (ratio + credit)) / 100)
//
// 封顶与钉死（优先级从高到低）：
//  1. 任一链 PROVEN → 钉死 1.0
//  2. sink 命中但聚合非 PROVEN → 封顶 0.9
//  3. 全部链否定 → 封顶 0.4
func aggregateConfidence(chains []taintChain, aggregate string, sinkHit bool, causes []string) (float64, map[string]any) {
	base := 0
	totalChains := len(chains)
	sinkConfirmedChains := 0
	completedChains := 0
	allNegative := totalChains > 0
	anyProven := false
	propSum := 0.0
	creditSum := 0.0
	for index, chain := range chains {
		kindBase := sourceKindBase(effectiveSourceKind(chain.origin))
		if index == 0 || kindBase < base {
			base = kindBase
		}
		if chain.verdict == verdictProven {
			anyProven = true
		}
		if !isNegativeVerdict(chain.verdict) {
			allNegative = false
		}
		frac := 1.0 // arrival chains are fully propagated
		propSum += frac
		completedChains++
		remaining := 1.0 - frac
		if remaining > 0 && hasEngineLimitCause(chain.degradeCauses) && isWebEntryKind(effectiveSourceKind(chain.origin)) {
			creditSum += remaining * 0.5
		}
		if chain.verdict == verdictProven || chain.verdict == verdictCandidate {
			sinkConfirmedChains++
		}
	}
	ratio := 0.0
	credit := 0.0
	if totalChains > 0 {
		ratio = propSum / float64(totalChains)
		credit = math.Min(1.0-ratio, creditSum/float64(totalChains))
	}
	score := float64(base) / 100.0
	if ratio+credit > 0 {
		score = math.Min(1.0, (float64(base)+(100.0-float64(base))*math.Min(1.0, ratio+credit))/100.0)
	}
	if anyProven {
		score = 1.0
	} else {
		if sinkHit {
			score = math.Min(score, 0.9)
		}
		if allNegative {
			score = math.Min(score, 0.4)
		}
		if aggregate == verdictCandidate && score > 0.9 {
			score = 0.9
		}
	}
	score = math.Round(score*100) / 100
	return score, map[string]any{
		"score":               score,
		"basePercent":         base,
		"propagationRatio":    math.Round(ratio*100) / 100,
		"gapCreditRatio":      math.Round(credit*100) / 100,
		"sinkConfirmed":       sinkConfirmedChains > 0,
		"totalChains":         totalChains,
		"completedChains":     completedChains,
		"sinkConfirmedChains": sinkConfirmedChains,
		"bindingCauseCounts":  causeCounts(causes),
		"formula":             confidenceFormula,
	}
}

// weakestSourceKind 多链取最低基础分的 sourceKind（保守，与 base 同口径）。
func weakestSourceKind(chains []taintChain) string {
	weakest := ""
	weakestBase := -1
	for _, chain := range chains {
		kind := effectiveSourceKind(chain.origin)
		base := sourceKindBase(kind)
		if weakestBase < 0 || base < weakestBase {
			weakestBase = base
			weakest = kind
		}
	}
	return weakest
}

func causeCounts(causes []string) map[string]any {
	counts := make(map[string]any)
	for _, cause := range causes {
		if cause == "" || cause == causeNone {
			continue
		}
		if current, ok := counts[cause].(int); ok {
			counts[cause] = current + 1
		} else {
			counts[cause] = 1
		}
	}
	return counts
}

// negativeConfidence 未命中场景（sink 调用点存在但无任何链到达危险参数位）的置信度。
// SANITIZED / NOT_REACHABLE 走静态兜底 0.40（满足"全否定封顶 0.4"）；
// INCONCLUSIVE 走公式：ratio=0 + 引擎局限 Web 入口 gapCredit ×0.5，再封顶 0.9。
func negativeConfidence(verdict string, origin sourceOrigin, causes []string) (float64, map[string]any) {
	kind := effectiveSourceKind(origin)
	base := sourceKindBase(kind)
	credit := 0.0
	score := staticVerdictConfidence(verdict)
	if verdict == verdictInconclusive {
		if hasEngineLimitCause(causes) && isWebEntryKind(kind) {
			credit = 0.5 // remaining fraction 1.0 × 0.5
		}
		score = math.Min(0.9, math.Min(1.0, (float64(base)+(100.0-float64(base))*credit)/100.0))
	}
	score = math.Round(score*100) / 100
	return score, map[string]any{
		"score":               score,
		"basePercent":         base,
		"propagationRatio":    0.0,
		"gapCreditRatio":      math.Round(credit*100) / 100,
		"sinkConfirmed":       false,
		"totalChains":         1,
		"completedChains":     0,
		"sinkConfirmedChains": 0,
		"bindingCauseCounts":  causeCounts(causes),
		"formula":             confidenceFormula,
	}
}
