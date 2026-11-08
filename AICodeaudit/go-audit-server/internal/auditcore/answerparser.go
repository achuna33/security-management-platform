package auditcore

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// AI 审计结论解析器(对应 Java AiAuditAnswerParser):16 字段严格 JSON 合约 +
// 正则/结构化文本多级兜底 + need_more 一致性纠偏。文案与枚举是契约,禁止改写。

// 落库结论白名单三值。
const (
	ConclusionVulnerable    = "存在漏洞！"
	ConclusionNotVulnerable = "不是漏洞！"
	ConclusionNeedsReview   = "需要人工复核"
)

var (
	positiveConclusionHints  = []string{"存在漏洞", "确认为漏洞", "漏洞成立", "是漏洞", "可被利用", "可以利用", "vulnerable", "true positive"}
	negativeConclusionHints  = []string{"不是漏洞", "未发现漏洞", "漏洞不成立", "误报", "false positive", "not vulnerable", "no vulnerability"}
	uncertainConclusionHints = []string{"还不确定", "无法确认", "需要更多代码", "需要补充代码", "insufficient context", "uncertain"}
	reviewConclusionHints    = []string{"需要人工复核", "人工复核", "needs_review", "needs review"}

	strictTopLevelFields = []string{
		"is_vulnerable", "taint_source_ok", "taint_source_evidence",
		"reaches_sink_ok", "reaches_sink_evidence",
		"no_effective_sanitizer_ok", "sanitizer_evidence",
		"propagation_path", "core_risk_file", "call_stack_details",
		"fix_suggestions", "exploitation_steps", "status", "need_more_information",
		"information_request_reason", "requested_methods", "method",
	}
	strictCallStackDetailFields = []string{"file_path", "function_name", "code_snippet", "issue_description"}
	strictTriadValues           = map[string]bool{"是": true, "否": true, "未知": true}
	strictSuccessConclusions    = map[string]bool{ConclusionVulnerable: true, ConclusionNotVulnerable: true, ConclusionNeedsReview: true}
	strictProcessingConclusions = map[string]bool{"还不确定～": true}
)

var (
	thinkClosedPattern   = regexp.MustCompile(`(?is)<(?:think|redacted_thinking)\b[^>]*>.*?</(?:think|redacted_thinking)>`)
	thinkUnclosedPattern = regexp.MustCompile(`(?is)<(?:think|redacted_thinking)\b[^>]*>(.*)$`)
	thinkInnerPattern    = regexp.MustCompile(`(?is)<(?:think|redacted_thinking)\b[^>]*>(.*?)</(?:think|redacted_thinking)>`)

	isVulnerablePattern = regexp.MustCompile(`(?is)"is_vulnerable"\s*:\s*"((?:\\.|[^"\\])*)"`)
	statusPattern       = regexp.MustCompile(`(?is)"status"\s*:\s*"((?:\\.|[^"\\])*)"`)
	methodPattern       = regexp.MustCompile(`(?is)"method"\s*:\s*"((?:\\.|[^"\\])*)"`)

	needMoreBooleanPattern       = regexp.MustCompile(`(?is)["']?need_?more_?information["']?\s*[:=]\s*["']?(true|false)["']?`)
	requestedMethodsArrayPattern = regexp.MustCompile(`(?is)["']?requested_methods["']?\s*[:=]\s*\[([^]]*)]`)
	skillsUsedArrayPattern       = regexp.MustCompile(`(?is)["']?(?:skills_used|skills)["']?\s*[:=]\s*\[([^]]*)]`)
	skillIDFieldPattern          = regexp.MustCompile(`(?is)["']?(?:id|skill_id)["']?\s*:\s*["']([^"']+)["']`)
	quotedJSONStringPattern      = regexp.MustCompile(`"((?:\\.|[^"\\])*)"`)

	// 文本字段兜底的可识别字段名(与 Java TEXT_FIELD_PATTERN 的名字集一致)。
	textFieldNames = []string{
		"is_vulnerable", "isVulnerable", "propagation_path", "core_risk_file",
		"call_stack_details", "fix_suggestions", "exploitation_steps", "status", "method",
		"need_more_information", "needMoreInformation", "information_request_reason",
		"more_information_reason", "requested_methods",
	}

	structuredLabels = []string{
		"is_vulnerable", "isVulnerable", "结论", "漏洞结论", "审计结论", "是否漏洞", "是否存在漏洞",
		"propagation_path", "传播路径", "调用路径",
		"core_risk_file", "核心风险文件", "关键文件", "风险文件",
		"call_stack_details", "调用栈", "调用链详情", "证据", "依据", "分析依据", "evidence",
		"fix_suggestions", "修复建议", "修复方案",
		"exploitation_steps", "利用方式", "利用步骤", "PoC", "poc_steps", "复现步骤",
		"recommendation", "建议", "处置建议",
		"status", "状态",
		"method", "方法", "风险方法",
		"need_more_information", "needMoreInformation", "information_request_reason",
		"more_information_reason", "requested_methods",
	}
)

const maxJSONCandidates = 32

// IsTerminalConclusionValue 结论是否为可落库的终局值(存在/不是漏洞,或明确的人工复核);
// 「还不确定」等中间态与无法解析文本返回 false,调用方必须归并后才能落库。
func IsTerminalConclusionValue(conclusion string) bool {
	if isBlankStr(conclusion) {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(conclusion))
	// negative 必须先于 positive:如 "not vulnerable" 包含 "vulnerable"
	return containsAnyHint(lower, negativeConclusionHints) ||
		containsAnyHint(lower, positiveConclusionHints) ||
		containsAnyHint(lower, reviewConclusionHints)
}

// NormalizeConclusion 将模型结论归一为白名单三值之一;
// 空白返回空串;其余文本一律保守归并为「需要人工复核」。
func NormalizeConclusion(conclusion string) string {
	if isBlankStr(conclusion) {
		return ""
	}
	lower := strings.ToLower(strings.TrimSpace(conclusion))
	switch {
	case containsAnyHint(lower, negativeConclusionHints):
		return ConclusionNotVulnerable
	case containsAnyHint(lower, positiveConclusionHints):
		return ConclusionVulnerable
	default:
		return ConclusionNeedsReview
	}
}

// PreviewForLog 日志预览:压缩空白并截断。
func PreviewForLog(text string, maxChars int) string {
	if text == "" {
		return ""
	}
	compact := strings.TrimSpace(spaceRunPattern.ReplaceAllString(text, " "))
	if len([]rune(compact)) <= maxChars {
		return compact
	}
	runes := []rune(compact)
	return string(runes[:maxChars]) + "...(truncated)"
}

var spaceRunPattern = regexp.MustCompile(`\s+`)

// ParsedAiAnswer 解析结果(对应 Java ParsedAiAnswer)。
type ParsedAiAnswer struct {
	CleanAnswer              string
	IsVulnerable             string
	PropagationPath          string
	CoreRiskFile             string
	CallStackDetails         string
	FixSuggestions           string
	Status                   string
	Method                   string
	NeedMoreInformation      bool
	InformationRequestReason string
	RequestedMethods         []string
	// SkillsUsed 模型自报命中的审计技能 ID(宽松解析,可能为空)。
	SkillsUsed []string
	// StrictJSON 是否满足严格 JSON 合约(决定是否触发「结构化补全」重试)。
	StrictJSON bool
}

// EmptyParsedAnswer 空结果。
func EmptyParsedAnswer() *ParsedAiAnswer {
	return &ParsedAiAnswer{RequestedMethods: []string{}, SkillsUsed: []string{}}
}

// HasDefinitiveConclusion 是否已给出是/否漏洞的终局判定
// (即使 status / need_more 字段不一致,也不应再补码或续轮)。
func (p *ParsedAiAnswer) HasDefinitiveConclusion() bool {
	value := strings.TrimSpace(p.IsVulnerable)
	if value == "" {
		return false
	}
	if strings.Contains(value, "还不确定") {
		return false
	}
	return strings.Contains(value, "存在漏洞") || strings.Contains(value, "不是漏洞")
}

// NeedsMoreInformation 是否声明需要更多代码/信息(终局判定优先,禁止误续轮)。
func (p *ParsedAiAnswer) NeedsMoreInformation() bool {
	if p.HasDefinitiveConclusion() {
		return false
	}
	if p.NeedMoreInformation {
		return true
	}
	if !strings.EqualFold(p.Status, "processing") {
		return false
	}
	// 兼容旧输出:processing +「需要人工复核」表示还要代码,不是终局
	if p.IsNeedsReviewConclusion() {
		return true
	}
	return p.IsUncertainConclusion() ||
		strings.TrimSpace(p.Method) != "" ||
		len(p.RequestedMethods) > 0
}

// NeedsMoreCode 是否点名了要补的方法。
func (p *ParsedAiAnswer) NeedsMoreCode() bool {
	return p.NeedsMoreInformation() && len(p.RequestedMethods) > 0
}

// WantsContinue 分段审计:模型声明仍需更多上下文(可不带 method)。
func (p *ParsedAiAnswer) WantsContinue() bool {
	if p.HasDefinitiveConclusion() {
		return false
	}
	return strings.EqualFold(p.Status, "processing")
}

// IsUncertainConclusion 结论是否为「还不确定」族。
func (p *ParsedAiAnswer) IsUncertainConclusion() bool {
	return containsAnyHint(strings.ToLower(strings.TrimSpace(p.IsVulnerable)), uncertainConclusionHints)
}

// IsNeedsReviewConclusion 结论是否为「需要人工复核」族。
func (p *ParsedAiAnswer) IsNeedsReviewConclusion() bool {
	return containsAnyHint(strings.ToLower(strings.TrimSpace(p.IsVulnerable)), reviewConclusionHints)
}

// ShouldContinueSegmented 分段轮询是否应继续发送下一批。
func (p *ParsedAiAnswer) ShouldContinueSegmented() bool {
	if p.HasDefinitiveConclusion() {
		return false
	}
	return p.WantsContinue() || p.IsUncertainConclusion()
}

// HasFinalConclusion 是否已有可停止续轮的最终结论。
func (p *ParsedAiAnswer) HasFinalConclusion() bool {
	value := strings.TrimSpace(p.IsVulnerable)
	if value == "" {
		return false
	}
	if p.HasDefinitiveConclusion() {
		return true
	}
	if strings.EqualFold(p.Status, "processing") {
		return false
	}
	return !p.IsUncertainConclusion()
}

// HasStructuredConclusion 是否满足严格 JSON 合约。
func (p *ParsedAiAnswer) HasStructuredConclusion() bool { return p.StrictJSON }

// ParseAiAnswer 解析模型全量回复(与 Java AiAuditAnswerParser.parse 同序)。
func ParseAiAnswer(fullAnswer string) *ParsedAiAnswer {
	if strings.TrimSpace(fullAnswer) == "" {
		return EmptyParsedAnswer()
	}
	cleanAnswer := StripThinkTags(strings.TrimSpace(fullAnswer))
	jsonStr := stripCodeFence(cleanAnswer)
	strictJSON := parseStrictJSONObject(cleanAnswer) != nil

	var isVulnerable, propagationPath, coreRiskFile, callStackDetails string
	var fixSuggestions, status, method, informationRequestReason string
	needMoreInformation := false
	requestedMethods := []string{}
	skillsUsed := []string{}

	if aiResult := parseJSONObject(jsonStr); aiResult != nil {
		// 工作流终态可能重复携带整段 JSON。保存可解析的 canonical JSON,
		// 避免控制文本污染落库内容。
		if hasAuditShape(aiResult) {
			if canonical, err := marshalOrderedJSON(aiResult); err == nil {
				cleanAnswer = canonical
				jsonStr = cleanAnswer
			}
		}
		isVulnerable = firstNonBlank2(
			jsonStringValue(aiResult, "is_vulnerable"),
			jsonStringValue(aiResult, "isVulnerable"))
		if isBlankStr(isVulnerable) &&
			containsAnyHint(strings.ToLower(jsonStringValue(aiResult, "decision")), reviewConclusionHints) {
			isVulnerable = "需要人工复核"
		}
		propagationPath = jsonStringValue(aiResult, "propagation_path")
		coreRiskFile = jsonStringValue(aiResult, "core_risk_file")
		callStackDetails = objectToCompactText(aiResult["call_stack_details"])
		fixSuggestions = objectToCompactText(aiResult["fix_suggestions"])
		status = jsonStringValue(aiResult, "status")
		method = jsonStringValue(aiResult, "method")
		needMoreInformation = booleanValue(aiResult, "need_more_information", "needMoreInformation")
		informationRequestReason = firstNonBlank2(
			jsonStringValue(aiResult, "information_request_reason"),
			jsonStringValue(aiResult, "more_information_reason"))
		requestedMethods = append(requestedMethods, stringArray(aiResult["requested_methods"])...)
		requestedMethods = append(requestedMethods, stringArray(aiResult["methods"])...)
		requestedMethod := firstNonBlank2(
			jsonStringValue(aiResult, "requested_method"), jsonStringValue(aiResult, "method"))
		if len(requestedMethods) == 0 && !isBlankStr(requestedMethod) &&
			(needMoreInformation || strings.EqualFold(status, "processing")) {
			requestedMethods = append(requestedMethods, requestedMethod)
		}
	}

	if isBlankStr(isVulnerable) {
		isVulnerable = unescapeJSONString(matchFirst(isVulnerablePattern, jsonStr))
	}
	if isBlankStr(status) {
		status = unescapeJSONString(matchFirst(statusPattern, jsonStr))
	}
	if isBlankStr(method) {
		method = unescapeJSONString(matchFirst(methodPattern, jsonStr))
	}
	if isBlankStr(isVulnerable) {
		isVulnerable = extractTextField(jsonStr, "is_vulnerable", "isVulnerable")
	}
	if isBlankStr(isVulnerable) {
		isVulnerable = extractStructuredField(jsonStr,
			"is_vulnerable", "isVulnerable", "结论", "漏洞结论", "审计结论", "是否漏洞", "是否存在漏洞")
	}
	if isBlankStr(propagationPath) {
		propagationPath = extractTextField(jsonStr, "propagation_path")
	}
	if isBlankStr(propagationPath) {
		propagationPath = extractStructuredField(jsonStr, "propagation_path", "传播路径", "调用路径")
	}
	if isBlankStr(coreRiskFile) {
		coreRiskFile = extractTextField(jsonStr, "core_risk_file")
	}
	if isBlankStr(coreRiskFile) {
		coreRiskFile = extractStructuredField(jsonStr, "core_risk_file", "核心风险文件", "关键文件", "风险文件")
	}
	if isBlankStr(callStackDetails) {
		callStackDetails = extractTextField(jsonStr, "call_stack_details")
	}
	if isBlankStr(callStackDetails) {
		callStackDetails = extractStructuredField(jsonStr,
			"call_stack_details", "调用栈", "调用链详情", "证据", "依据", "分析依据", "evidence")
	}
	if isBlankStr(fixSuggestions) {
		fixSuggestions = extractTextField(jsonStr, "fix_suggestions")
	}
	if isBlankStr(fixSuggestions) {
		fixSuggestions = firstNonBlank2(
			extractStructuredField(jsonStr, "fix_suggestions", "修复建议", "修复方案"),
			extractStructuredField(jsonStr, "recommendation", "建议", "处置建议"))
	}
	if isBlankStr(status) {
		status = extractTextField(jsonStr, "status")
	}
	if isBlankStr(status) {
		status = extractStructuredField(jsonStr, "status", "状态")
	}
	if isBlankStr(method) {
		method = extractTextField(jsonStr, "method")
	}
	if isBlankStr(method) {
		method = extractStructuredField(jsonStr, "method", "方法", "风险方法")
	}
	requestFlag := firstNonBlank2(
		extractTextField(jsonStr, "need_more_information", "needMoreInformation"),
		extractStructuredField(jsonStr, "是否需要更多信息", "需要更多信息"))
	if !needMoreInformation && requestFlag != "" {
		needMoreInformation = strings.EqualFold(strings.TrimSpace(requestFlag), "true") ||
			strings.Contains(requestFlag, "是")
	}
	if len(requestedMethods) == 0 {
		methodsText := firstNonBlank2(
			extractTextField(jsonStr, "requested_methods"),
			extractStructuredField(jsonStr, "请求方法", "需要的方法", "补充方法"))
		requestedMethods = append(requestedMethods, stringArray(methodsText)...)
	}
	if isBlankStr(informationRequestReason) {
		informationRequestReason = firstNonBlank2(
			extractTextField(jsonStr, "information_request_reason", "more_information_reason"),
			extractStructuredField(jsonStr, "信息需求原因", "需要更多信息原因", "补充原因"))
	}
	if !needMoreInformation {
		if loose, ok := extractLooseNeedMoreInformation(jsonStr); ok && loose {
			needMoreInformation = true
		} else if strings.Contains(strings.ToLower(jsonStr), "need_more_information: true") ||
			strings.Contains(strings.ToLower(jsonStr), "need_more_information=true") ||
			strings.Contains(strings.ToLower(jsonStr), "needmoreinformation: true") ||
			strings.Contains(jsonStr, "需要更多信息: 是") {
			needMoreInformation = true
		}
	}
	if len(requestedMethods) == 0 {
		requestedMethods = append(requestedMethods, extractLooseRequestedMethods(jsonStr)...)
	}
	if len(requestedMethods) == 0 && !isBlankStr(method) &&
		(needMoreInformation || strings.EqualFold(status, "processing")) {
		requestedMethods = append(requestedMethods, method)
	}
	if len(skillsUsed) == 0 {
		skillsUsed = append(skillsUsed, extractLooseSkillIDs(jsonStr)...)
	}
	if isBlankStr(isVulnerable) {
		isVulnerable = inferConclusionFromText(cleanAnswer)
	}
	requestedMethods = uniqueStrings(requestedMethods)

	normalized := normalizeNeedMoreConsistency(isVulnerable, status, needMoreInformation,
		informationRequestReason, requestedMethods, method)
	isVulnerable = normalized.isVulnerable
	status = normalized.status
	needMoreInformation = normalized.needMoreInformation
	informationRequestReason = normalized.informationRequestReason
	requestedMethods = normalized.requestedMethods
	method = normalized.method
	if normalized.rewritten {
		if rewritten := rewriteAuditJSONFields(cleanAnswer, isVulnerable, status,
			needMoreInformation, informationRequestReason, requestedMethods, method); !isBlankStr(rewritten) {
			cleanAnswer = rewritten
			strictJSON = parseStrictJSONObject(cleanAnswer) != nil
		}
	}

	return &ParsedAiAnswer{
		CleanAnswer:              cleanAnswer,
		IsVulnerable:             blankToNull(isVulnerable),
		PropagationPath:          blankToNull(propagationPath),
		CoreRiskFile:             blankToNull(coreRiskFile),
		CallStackDetails:         blankToNull(callStackDetails),
		FixSuggestions:           blankToNull(fixSuggestions),
		Status:                   blankToNull(status),
		Method:                   blankToNull(method),
		NeedMoreInformation:      needMoreInformation,
		InformationRequestReason: blankToNull(informationRequestReason),
		RequestedMethods:         requestedMethods,
		SkillsUsed:               uniqueStrings(skillsUsed),
		StrictJSON:               strictJSON,
	}
}

// needMoreNormalization 一致性纠偏结果。
type needMoreNormalization struct {
	isVulnerable             string
	status                   string
	needMoreInformation      bool
	informationRequestReason string
	requestedMethods         []string
	method                   string
	rewritten                bool
}

// normalizeNeedMoreConsistency 纠偏模型常见非法组合
// (与 Java normalizeNeedMoreConsistency 同序):
//   - 「需要人工复核」+ 点名方法 → 视为缺码,改写为「还不确定～」+ processing
//   - 「需要人工复核」+ need_more/processing 但未点名方法 → 收束为终局 success
//   - need_more=true 但未点名任何方法(且非「还不确定」引导场景)→ 同上收束
//
// 「还不确定～」+ need_more + 空 methods 保留原样,供编排层发送引导补全。
func normalizeNeedMoreConsistency(isVulnerable, status string, needMoreInformation bool,
	informationRequestReason string, requestedMethods []string, method string) needMoreNormalization {
	methods := append([]string{}, requestedMethods...)
	conclusion := isVulnerable
	normalizedStatus := status
	needMore := needMoreInformation
	reason := informationRequestReason
	singleMethod := method

	lowerConclusion := strings.ToLower(conclusion)
	hasHints := len(methods) > 0 || !isBlankStr(singleMethod)
	needsReview := containsAnyHint(lowerConclusion, reviewConclusionHints) &&
		!containsAnyHint(lowerConclusion, uncertainConclusionHints)
	uncertain := containsAnyHint(lowerConclusion, uncertainConclusionHints)
	definitive := containsAnyHint(lowerConclusion, positiveConclusionHints) ||
		containsAnyHint(lowerConclusion, negativeConclusionHints)

	if definitive {
		dirty := needMore ||
			(normalizedStatus != "" && !strings.EqualFold(normalizedStatus, "success")) ||
			len(methods) > 0 || !isBlankStr(singleMethod) || !isBlankStr(reason)
		if !dirty {
			if normalizedStatus == "" {
				normalizedStatus = "success"
			}
			return needMoreNormalization{conclusion, normalizedStatus, false, reason, methods, singleMethod, false}
		}
		return needMoreNormalization{conclusion, "success", false, "", []string{}, "", true}
	}

	if needsReview {
		if hasHints {
			// 旧协议:用「需要人工复核」表示还要代码 → 改写为还不确定～
			fixedReason := reason
			if isBlankStr(fixedReason) {
				fixedReason = "缺点名方法实现，需补码后继续核对三条件"
			}
			return needMoreNormalization{"还不确定～", "processing", true, fixedReason,
				methods, blankToNull(singleMethod), true}
		}
		dirty := needMore ||
			!strings.EqualFold(normalizedStatus, "success") ||
			!isBlankStr(reason) || len(methods) > 0 || !isBlankStr(singleMethod)
		// 声称还要信息却未点名方法:不合理,收束为真正的终局人工复核
		return needMoreNormalization{ConclusionNeedsReview, "success", false, "",
			[]string{}, "", dirty}
	}

	// need_more=true 但完全未点名方法:除「还不确定」留给引导外,收束终局复核
	if needMore && !hasHints && !uncertain {
		return needMoreNormalization{ConclusionNeedsReview, "success", false, "",
			[]string{}, "", true}
	}

	return needMoreNormalization{conclusion, normalizedStatus, needMore, reason,
		methods, singleMethod, false}
}

// rewriteAuditJSONFields 把纠偏后的字段写回 canonical JSON
// (键序按字母序,与 Java 插入序不同但内容等价;strict 判定不受键序影响)。
func rewriteAuditJSONFields(cleanAnswer, isVulnerable, status string,
	needMoreInformation bool, informationRequestReason string,
	requestedMethods []string, method string) string {
	object := parseJSONObject(stripCodeFence(cleanAnswer))
	if object == nil || !hasAuditShape(object) {
		return ""
	}
	object["is_vulnerable"] = isVulnerable
	if status == "" {
		status = "success"
	}
	object["status"] = status
	object["need_more_information"] = needMoreInformation
	object["information_request_reason"] = informationRequestReason
	if requestedMethods == nil {
		requestedMethods = []string{}
	}
	object["requested_methods"] = requestedMethods
	object["method"] = method
	out, err := marshalOrderedJSON(object)
	if err != nil {
		return ""
	}
	return out
}

// marshalOrderedJSON 序列化为确定序 JSON(排序键)。
func marshalOrderedJSON(object map[string]any) (string, error) {
	raw, err := json.Marshal(object)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// StripThinkTags 去掉思考标签:优先保留 </think> 之后的正文;
// 若全文都在思考标签内(含未闭合),则提取标签内正文,避免落库为空。
func StripThinkTags(text string) string {
	if text == "" {
		return ""
	}
	withoutClosed := strings.TrimSpace(thinkClosedPattern.ReplaceAllString(text, ""))
	if withoutClosed != "" {
		if m := thinkUnclosedPattern.FindStringSubmatch(withoutClosed); m != nil {
			return strings.TrimSpace(m[1])
		}
		return withoutClosed
	}
	// 全文均在已闭合 think 内:回收标签内正文
	var recovered strings.Builder
	for _, m := range thinkInnerPattern.FindAllStringSubmatch(text, -1) {
		part := strings.TrimSpace(m[1])
		if part == "" {
			continue
		}
		if recovered.Len() > 0 {
			recovered.WriteByte('\n')
		}
		recovered.WriteString(part)
	}
	return strings.TrimSpace(recovered.String())
}

func stripCodeFence(text string) string {
	jsonStr := strings.TrimSpace(text)
	if strings.HasPrefix(jsonStr, "```") {
		jsonStr = codeFenceOpenPattern.ReplaceAllString(jsonStr, "")
		jsonStr = codeFenceClosePattern.ReplaceAllString(jsonStr, "")
		jsonStr = strings.TrimSpace(jsonStr)
	}
	return jsonStr
}

var (
	codeFenceOpenPattern  = regexp.MustCompile("(?s)^```[a-zA-Z0-9_-]*\\s*")
	codeFenceClosePattern = regexp.MustCompile("(?s)```\\s*$")
)

// parseJSONObject 宽松定位审计 JSON:直接解析 → 深度嵌套查找 →
// 逐 '{' 候选括号配对扫描(最多 32 个候选,后见同分者胜,对齐 Java >= 语义)。
func parseJSONObject(jsonStr string) map[string]any {
	if jsonStr == "" {
		return nil
	}
	var direct map[string]any
	if err := json.Unmarshal([]byte(jsonStr), &direct); err == nil {
		if nested := findAuditObject(direct, 0); nested != nil {
			return nested
		}
	}
	var best map[string]any
	bestScore := 0
	candidates := 0
	for pos := 0; pos < len(jsonStr) && candidates < maxJSONCandidates; {
		start := strings.IndexByte(jsonStr[pos:], '{')
		if start < 0 {
			break
		}
		start += pos
		end := findJSONObjectEnd(jsonStr, start)
		if end > start {
			candidates++
			var candidate map[string]any
			if err := json.Unmarshal([]byte(jsonStr[start:end+1]), &candidate); err == nil {
				auditObject := findAuditObject(candidate, 0)
				score := auditFieldScore(auditObject)
				if score >= bestScore && score > 0 {
					best = auditObject
					bestScore = score
				}
			}
		}
		pos = start + 1
	}
	return best
}

// findJSONObjectEnd 字符串感知的花括号配对。
func findJSONObjectEnd(value string, start int) int {
	inString := false
	escaped := false
	depth := 0
	for i := start; i < len(value); i++ {
		current := value[i]
		if inString {
			if escaped {
				escaped = false
			} else if current == '\\' {
				escaped = true
			} else if current == '"' {
				inString = false
			}
			continue
		}
		switch current {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// parseStrictJSONObject 仅接受正文整体为严格审计 JSON 的结果:
// 不剥代码围栏、不扫嵌套对象——自然语言/Markdown/控制文本/部分 JSON 均判不合格。
func parseStrictJSONObject(text string) map[string]any {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") || !strings.HasSuffix(trimmed, "}") {
		return nil
	}
	var object map[string]any
	if err := json.Unmarshal([]byte(trimmed), &object); err != nil {
		return nil
	}
	if !isStrictJSONObject(object) {
		return nil
	}
	return object
}

func isStrictJSONObject(object map[string]any) bool {
	if object == nil || len(object) != len(strictTopLevelFields) {
		return false
	}
	for _, field := range strictTopLevelFields {
		if _, exists := object[field]; !exists || object[field] == nil {
			return false
		}
	}
	for _, field := range []string{
		"is_vulnerable", "taint_source_ok", "taint_source_evidence",
		"reaches_sink_ok", "reaches_sink_evidence",
		"no_effective_sanitizer_ok", "sanitizer_evidence",
		"propagation_path", "core_risk_file", "fix_suggestions",
		"exploitation_steps", "information_request_reason", "method",
	} {
		if _, isString := object[field].(string); !isString {
			return false
		}
	}
	if _, isString := object["status"].(string); !isString {
		return false
	}
	if _, isBool := object["need_more_information"].(bool); !isBool {
		return false
	}

	requestedMethods, isArray := object["requested_methods"].([]any)
	if !isArray {
		return false
	}
	for _, item := range requestedMethods {
		text, isString := item.(string)
		if !isString || isBlankStr(text) {
			return false
		}
	}

	callStack, isArray := object["call_stack_details"].([]any)
	if !isArray {
		return false
	}
	for _, detailValue := range callStack {
		detail, isObject := detailValue.(map[string]any)
		if !isObject || len(detail) != len(strictCallStackDetailFields) {
			return false
		}
		for _, field := range strictCallStackDetailFields {
			if _, exists := detail[field]; !exists {
				return false
			}
			if _, isString := detail[field].(string); !isString {
				return false
			}
		}
	}

	conclusion, _ := object["is_vulnerable"].(string)
	source, _ := object["taint_source_ok"].(string)
	sink, _ := object["reaches_sink_ok"].(string)
	sanitizer, _ := object["no_effective_sanitizer_ok"].(string)
	if !strictTriadValues[source] || !strictTriadValues[sink] || !strictTriadValues[sanitizer] {
		return false
	}

	status, _ := object["status"].(string)
	needMoreInformation, _ := object["need_more_information"].(bool)
	method, _ := object["method"].(string)
	allTaintConditionsTrue := source == "是" && sink == "是" && sanitizer == "是"
	hasExplicitlyFalseCondition := source == "否" || sink == "否" || sanitizer == "否"

	if status == "success" {
		if !strictSuccessConclusions[conclusion] ||
			needMoreInformation ||
			len(requestedMethods) > 0 ||
			!isBlankStr(method) {
			return false
		}
		if allTaintConditionsTrue && conclusion != ConclusionVulnerable {
			return false
		}
		if conclusion == ConclusionVulnerable && !allTaintConditionsTrue {
			return false
		}
		// 利用方式一致性门:确认漏洞却未给可复现利用步骤 → 不算合格严格 JSON,触发结构化补全。
		if conclusion == ConclusionVulnerable {
			if steps, _ := object["exploitation_steps"].(string); isBlankStr(steps) {
				return false
			}
		}
		if conclusion == ConclusionNotVulnerable &&
			(!hasExplicitlyFalseCondition || !hasEvidenceForFalseCondition(object, source, sink, sanitizer)) {
			return false
		}
		return true
	}

	if status == "processing" {
		if !strictProcessingConclusions[conclusion] {
			return false
		}
		// 分段普通中间轮可以不请求具体方法;明确请求补码时必须给出完整请求信息。
		reason, _ := object["information_request_reason"].(string)
		if len(requestedMethods) == 0 {
			return !needMoreInformation && isBlankStr(reason)
		}
		return needMoreInformation && !isBlankStr(reason)
	}
	return false
}

func hasEvidenceForFalseCondition(object map[string]any, source, sink, sanitizer string) bool {
	if source == "否" {
		if evidence, _ := object["taint_source_evidence"].(string); isBlankStr(evidence) {
			return false
		}
	}
	if sink == "否" {
		if evidence, _ := object["reaches_sink_evidence"].(string); isBlankStr(evidence) {
			return false
		}
	}
	if sanitizer == "否" {
		if evidence, _ := object["sanitizer_evidence"].(string); isBlankStr(evidence) {
			return false
		}
	}
	return true
}

// findAuditObject 深度查找(≤4)含审计形态的对象;字符串值内嵌 JSON 亦向下解析。
func findAuditObject(value any, depth int) map[string]any {
	if value == nil || depth > 4 {
		return nil
	}
	switch node := value.(type) {
	case map[string]any:
		if hasAuditShape(node) {
			return node
		}
		for _, key := range sortedKeys(node) {
			if nested := findAuditObject(node[key], depth+1); nested != nil {
				return nested
			}
		}
		return nil
	case []any:
		for _, child := range node {
			if nested := findAuditObject(child, depth+1); nested != nil {
				return nested
			}
		}
		return nil
	case string:
		trimmed := strings.TrimSpace(node)
		if strings.HasPrefix(trimmed, "{") {
			var parsed map[string]any
			if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
				return findAuditObject(parsed, depth+1)
			}
		}
		return nil
	default:
		return nil
	}
}

func hasAuditShape(object map[string]any) bool {
	return auditFieldScore(object) > 0
}

func auditFieldScore(object map[string]any) int {
	if object == nil {
		return 0
	}
	score := 0
	if _, ok := object["is_vulnerable"]; ok {
		score += 8
	} else if _, ok := object["isVulnerable"]; ok {
		score += 8
	}
	if _, ok := object["need_more_information"]; ok {
		score += 6
	} else if _, ok := object["needMoreInformation"]; ok {
		score += 6
	}
	if _, ok := object["requested_methods"]; ok {
		score += 6
	} else if _, ok := object["requested_method"]; ok {
		score += 6
	}
	if _, ok := object["status"]; ok {
		score += 2
	}
	if _, ok := object["method"]; ok {
		score += 1
	}
	return score
}

func matchFirst(pattern *regexp.Regexp, text string) string {
	if text == "" {
		return ""
	}
	if m := pattern.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

// extractTextField 字段名行兜底:识别行首字段名(可带 -/* 前缀)取值,
// 值延续到下一个目标字段行(对齐 Java TEXT_FIELD_PATTERN 的名字集与边界)。
func extractTextField(text string, targetNames ...string) string {
	if strings.TrimSpace(text) == "" || len(targetNames) == 0 {
		return ""
	}
	// 返回集=目标名;值边界集=全部字段名(对齐 Java lookahead 的 13 名交替,
	// 非目标字段行同样终结当前值但不作为返回目标)
	targetSet := map[string]bool{}
	for _, name := range targetNames {
		targetSet[strings.ToLower(name)] = true
	}
	boundarySet := map[string]bool{}
	for _, name := range textFieldNames {
		boundarySet[strings.ToLower(name)] = true
	}
	lines := strings.Split(text, "\n")
	currentLabel := ""
	var buffer strings.Builder
	flush := func() string {
		if currentLabel == "" {
			return ""
		}
		return normalizeTextFieldValue(buffer.String())
	}
	for _, rawLine := range lines {
		normalized := stripBulletPrefix(rawLine)
		if label, ok := matchTargetLabel(normalized, boundarySet); ok {
			// 任意字段名行都终结当前值;首个目标名匹配即返回
			// (对齐 Java TEXT_FIELD_PATTERN 首匹配语义)
			if currentLabel != "" {
				return flush()
			}
			if targetSet[strings.ToLower(label)] {
				currentLabel = label
				buffer.Reset()
				rest := extractLabelRest(normalized, label)
				if !isBlankStr(rest) {
					buffer.WriteString(strings.TrimSpace(rest))
				}
			}
			continue
		}
		if currentLabel == "" {
			continue
		}
		if strings.TrimSpace(rawLine) != "" {
			if buffer.Len() > 0 {
				buffer.WriteByte('\n')
			}
			buffer.WriteString(strings.TrimSpace(rawLine))
		} else if buffer.Len() > 0 {
			buffer.WriteByte('\n')
		}
	}
	return flush()
}

var textFieldLabelPattern = regexp.MustCompile(`^(\S+)\s*[:：]`)

// matchTargetLabel 行首是否为目标字段名(大小写不敏感)。
func matchTargetLabel(normalizedLine string, targetSet map[string]bool) (string, bool) {
	m := textFieldLabelPattern.FindStringSubmatch(strings.TrimSpace(normalizedLine))
	if m == nil {
		return "", false
	}
	label := strings.ToLower(m[1])
	if targetSet[label] {
		return m[1], true
	}
	return "", false
}

func extractLabelRest(normalizedLine, label string) string {
	pattern := regexp.MustCompile(`(?i)^` + regexp.QuoteMeta(label) + `\s*[:：]\s*(.*)$`)
	if m := pattern.FindStringSubmatch(strings.TrimSpace(normalizedLine)); m != nil {
		return m[1]
	}
	return ""
}

func normalizeTextFieldValue(value string) string {
	normalized := strings.TrimSpace(value)
	if (strings.HasPrefix(normalized, "```") && strings.HasSuffix(normalized, "```")) ||
		(strings.HasPrefix(normalized, "`") && strings.HasSuffix(normalized, "`")) {
		normalized = stripCodeFence(normalized)
	}
	return strings.TrimSpace(normalized)
}

func extractStructuredField(text string, labels ...string) string {
	if strings.TrimSpace(text) == "" || len(labels) == 0 {
		return ""
	}
	extracted := extractStructuredFields(text)
	for _, label := range labels {
		if value := extracted[label]; !isBlankStr(value) {
			return value
		}
	}
	return ""
}

func extractStructuredFields(text string) map[string]string {
	result := map[string]string{}
	currentLabel := ""
	var buffer strings.Builder
	flush := func() {
		if currentLabel == "" {
			return
		}
		value := normalizeTextFieldValue(buffer.String())
		if !isBlankStr(value) {
			if _, exists := result[currentLabel]; !exists {
				result[currentLabel] = value
			}
		}
	}
	for _, rawLine := range strings.Split(text, "\n") {
		normalized := normalizeFieldLine(rawLine)
		if matchedLabel := matchStructuredLabel(normalized); matchedLabel != "" {
			flush()
			currentLabel = matchedLabel
			buffer.Reset()
			rest := extractLabelRest(normalized, matchedLabel)
			if !isBlankStr(rest) {
				buffer.WriteString(strings.TrimSpace(rest))
			}
			continue
		}
		if currentLabel == "" {
			continue
		}
		if strings.TrimSpace(rawLine) != "" {
			if buffer.Len() > 0 {
				buffer.WriteByte('\n')
			}
			buffer.WriteString(strings.TrimSpace(rawLine))
		} else if buffer.Len() > 0 {
			buffer.WriteByte('\n')
		}
	}
	flush()
	return result
}

var (
	fieldBulletPattern = regexp.MustCompile(`^\s*[-*+]\s*`)
	fieldNumberPattern = regexp.MustCompile(`^\s*\d+[.)]\s*`)
	fieldHeaderPattern = regexp.MustCompile(`^\s*#{1,6}\s*`)
	structuredLabelsRx = buildStructuredLabelMatcher()
)

// buildStructuredLabelMatcher 返回「标签 → 行匹配正则」表(大小写不敏感全行匹配)。
func buildStructuredLabelMatcher() []struct {
	label   string
	pattern *regexp.Regexp
} {
	out := make([]struct {
		label   string
		pattern *regexp.Regexp
	}, 0, len(structuredLabels))
	for _, label := range structuredLabels {
		pattern := regexp.MustCompile(`(?i)^` + regexp.QuoteMeta(label) + `\s*[:：].*$`)
		out = append(out, struct {
			label   string
			pattern *regexp.Regexp
		}{label, pattern})
	}
	return out
}

func normalizeFieldLine(line string) string {
	normalized := fieldBulletPattern.ReplaceAllString(line, "")
	normalized = fieldNumberPattern.ReplaceAllString(normalized, "")
	normalized = fieldHeaderPattern.ReplaceAllString(normalized, "")
	normalized = strings.ReplaceAll(normalized, "**", "")
	normalized = strings.ReplaceAll(normalized, "__", "")
	return strings.TrimSpace(normalized)
}

func matchStructuredLabel(normalizedLine string) string {
	if normalizedLine == "" {
		return ""
	}
	for _, entry := range structuredLabelsRx {
		if entry.pattern.MatchString(normalizedLine) {
			return entry.label
		}
	}
	return ""
}

func inferConclusionFromText(text string) string {
	if isBlankStr(text) {
		return ""
	}
	lower := strings.ToLower(text)
	switch {
	case containsAnyHint(lower, reviewConclusionHints):
		return "需要人工复核"
	case containsAnyHint(lower, uncertainConclusionHints):
		return "还不确定"
	case containsAnyHint(lower, negativeConclusionHints):
		return "不是漏洞"
	case containsAnyHint(lower, positiveConclusionHints):
		return "存在漏洞"
	default:
		return ""
	}
}

func containsAnyHint(text string, parts []string) bool {
	if text == "" {
		return false
	}
	for _, part := range parts {
		if part != "" && strings.Contains(text, strings.ToLower(part)) {
			return true
		}
	}
	return false
}

func objectToCompactText(value any) string {
	if value == nil {
		return ""
	}
	if text, isString := value.(string); isString {
		return strings.TrimSpace(text)
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(raw)
}

func booleanValue(object map[string]any, names ...string) bool {
	for _, name := range names {
		value, exists := object[name]
		if !exists || value == nil {
			continue
		}
		if b, isBool := value.(bool); isBool {
			return b
		}
		if text, isString := value.(string); isString && strings.EqualFold(strings.TrimSpace(text), "true") {
			return true
		}
	}
	return false
}

// extractLooseSkillIDs 非严格 JSON 兜底:定位 skills_used/skills 数组原文,
// 优先取对象 id 字段,否则取全部字符串字面量。
func extractLooseSkillIDs(text string) []string {
	var ids []string
	if text == "" {
		return ids
	}
	for _, arrayMatch := range skillsUsedArrayPattern.FindAllStringSubmatch(text, -1) {
		arrayText := arrayMatch[1]
		if strings.TrimSpace(arrayText) == "" {
			continue
		}
		for _, idMatch := range skillIDFieldPattern.FindAllStringSubmatch(arrayText, -1) {
			ids = append(ids, strings.TrimSpace(idMatch[1]))
		}
		if len(ids) == 0 {
			for _, plain := range quotedJSONStringPattern.FindAllStringSubmatch(arrayText, -1) {
				ids = append(ids, strings.TrimSpace(plain[1]))
			}
		}
	}
	return ids
}

func stringArray(value any) []string {
	var result []string
	switch node := value.(type) {
	case []any:
		for _, item := range node {
			if item != nil && !isBlankStr(stringifyValue(item)) {
				result = append(result, strings.TrimSpace(stringifyValue(item)))
			}
		}
	case string:
		if !isBlankStr(node) {
			for _, item := range strings.FieldsFunc(node, func(r rune) bool { return r == ',' || r == '\n' }) {
				if !isBlankStr(item) {
					result = append(result, strings.TrimSpace(item))
				}
			}
		}
	}
	return result
}

func extractLooseNeedMoreInformation(text string) (bool, bool) {
	if text == "" {
		return false, false
	}
	normalized := strings.ReplaceAll(text, "\\\"", "\"")
	m := needMoreBooleanPattern.FindStringSubmatch(normalized)
	if m == nil {
		return false, false
	}
	return strings.EqualFold(m[1], "true"), true
}

func extractLooseRequestedMethods(text string) []string {
	if text == "" {
		return nil
	}
	normalized := strings.ReplaceAll(text, "\\\"", "\"")
	m := requestedMethodsArrayPattern.FindStringSubmatch(normalized)
	if m == nil {
		return nil
	}
	rawArray := m[1]
	var methods []string
	for _, item := range quotedJSONStringPattern.FindAllStringSubmatch(rawArray, -1) {
		method := unescapeJSONString(item[1])
		if !isBlankStr(method) {
			methods = append(methods, method)
		}
	}
	if len(methods) == 0 {
		return stringArray(rawArray)
	}
	return methods
}

func uniqueStrings(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if _, exists := seen[value]; !exists {
			seen[value] = struct{}{}
			out = append(out, value)
		}
	}
	return out
}

func unescapeJSONString(value string) string {
	if value == "" {
		return ""
	}
	value = strings.ReplaceAll(value, "\\\"", "\"")
	value = strings.ReplaceAll(value, "\\n", "\n")
	value = strings.ReplaceAll(value, "\\t", "\t")
	value = strings.ReplaceAll(value, "\\\\", "\\")
	return strings.TrimSpace(value)
}

func jsonStringValue(object map[string]any, key string) string {
	value, exists := object[key]
	if !exists || value == nil {
		return ""
	}
	if text, isString := value.(string); isString {
		return text
	}
	return stringifyValue(value)
}

func firstNonBlank2(a, b string) string {
	if !isBlankStr(a) {
		return strings.TrimSpace(a)
	}
	if !isBlankStr(b) {
		return strings.TrimSpace(b)
	}
	return ""
}

func isBlankStr(value string) bool {
	return strings.TrimSpace(value) == ""
}

func blankToNull(value string) string {
	if isBlankStr(value) {
		return ""
	}
	return strings.TrimSpace(value)
}

// stripBulletPrefix TEXT_FIELD 兜底允许的行首前缀(仅 -/*,比结构化兜底窄)。
func stripBulletPrefix(line string) string {
	return strings.TrimSpace(fieldBulletPattern.ReplaceAllString(line, ""))
}

// sortedKeys map 键有序遍历(嵌套查找的确定性次序;Java 按fastjson2插入序,结果集一致)。
func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// stringifyValue 与 Java String.valueOf 对齐的字符串化(数值按 Java double 打印形态)。
func stringifyValue(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case bool:
		if v {
			return "true"
		}
		return "false"
	case float64:
		if v == float64(int64(v)) {
			return fmt.Sprintf("%d.0", int64(v))
		}
		return fmt.Sprintf("%g", v)
	case nil:
		return ""
	case map[string]any, []any:
		raw, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		return string(raw)
	default:
		return fmt.Sprint(v)
	}
}
