package analyzer

// 五档 verdict（字符串输出，与后端 FindingVerdict 枚举名一致，resolve() 直接兼容）。
const (
	verdictProven       = "PROVEN"
	verdictCandidate    = "CANDIDATE"
	verdictInconclusive = "INCONCLUSIVE"
	verdictSanitized    = "SANITIZED"
	verdictNotReachable = "NOT_REACHABLE"
)

// verdictStrength 聚合强度序（与 Java 2026-09-05 版一致）：
// PROVEN(5) > CANDIDATE(4) > INCONCLUSIVE(3) > SANITIZED(2) > NOT_REACHABLE(1)。
func verdictStrength(verdict string) int {
	switch verdict {
	case verdictProven:
		return 5
	case verdictCandidate:
		return 4
	case verdictInconclusive:
		return 3
	case verdictSanitized:
		return 2
	case verdictNotReachable:
		return 1
	}
	return 0
}

func isNegativeVerdict(verdict string) bool {
	return verdict == verdictSanitized || verdict == verdictNotReachable
}

// chainVerdict 链级判定表（设计 §3.1）：
// 污点到达参数位但已带本规则净化标记 → SANITIZED；
// assumed 源（跨函数参数污点且源头不可归类）封顶 CANDIDATE，永不 PROVEN；
// 其余贯通链 → PROVEN。
func chainVerdict(origin sourceOrigin, currentRule rule) string {
	if origin.isSanitizedFor(currentRule) {
		return verdictSanitized
	}
	if origin.isAssumed() {
		return verdictCandidate
	}
	return verdictProven
}

// aggregateVerdict 多链强者合并（正面证据优先）。
func aggregateVerdict(chains []taintChain) string {
	best := ""
	for _, chain := range chains {
		if verdictStrength(chain.verdict) > verdictStrength(best) {
			best = chain.verdict
		}
	}
	return best
}
