package auditcore

import (
	"strconv"
	"strings"
)

// EvidenceContext 当前 finding 的规范静态分析证据(对应 Java AuditEvidenceContext 取码子集)。
type EvidenceContext struct {
	// Available 引擎证据是否可用。
	Available bool
	// EvidenceComplete 值流证据是否完整。
	EvidenceComplete bool
	// DegradationReason 证据降级原因。
	DegradationReason string
	// FormattedEvidence 已格式化证据正文(空表示缺失)。
	FormattedEvidence string
	// ProofStatus 引擎证明状态(PROVEN/SANITIZED/CANDIDATE…)。
	ProofStatus string
}

// RequestSkillTotalMaxChars 请求级技能段总量上限(单技能截断由填充方负责)。
const RequestSkillTotalMaxChars = 12000

// PromptBuilder 构建 AI 漏洞审计提示词(对应 Java AuditPromptBuilder)。
// FULL_ONCE 使用默认模板(严格污点三条件 + 终局二选一);模板可经 TemplateProvider
// 覆盖(对应 env_variables 的 Audit_prompt),非 Java 语言使用语言中立模板。
type PromptBuilder struct {
	// TemplateProvider 返回指定语言的模板;空串表示使用内置默认。
	TemplateProvider func(language string) string
}

// BuildPrompt 按审计上下文组装首轮提示词(模板占位符 + 证据上下文 + 技能段 + 证据规则)。
func (b *PromptBuilder) BuildPrompt(ctx *AuditContext) string {
	if ctx == nil {
		ctx = &AuditContext{}
	}
	base := b.replacePlaceholders(
		ctx.Language, ctx.Type, ctx.Slink, ctx.RulePattern, ctx.Stack,
		ctx.PrimaryCode, ctx.CodeBlocks)
	return b.appendEvidenceContext(base, ctx)
}

// BuildStructuredRepairPrompt 上一轮无可解析 JSON 时的短收束提示(同一会话再发一轮)。
func (b *PromptBuilder) BuildStructuredRepairPrompt() string {
	return STRUCTURED_REPAIR_PROMPT
}

func (b *PromptBuilder) loadTemplate(language string) string {
	if b.usesNeutralTemplate(language) {
		// 非 Java 语言:Java 谱系模板(含 JNI 特化)不适用;语言细节经 language_spec 槽注入
		return LANG_NEUTRAL_TEMPLATE
	}
	if b.TemplateProvider != nil {
		if custom := strings.TrimSpace(b.TemplateProvider(language)); custom != "" {
			return custom
		}
	}
	return DEFAULT_TEMPLATE
}

func (b *PromptBuilder) usesNeutralTemplate(language string) bool {
	normalized := NormalizeLanguage(language)
	return normalized != "" && normalized != LangJava
}

func (b *PromptBuilder) replacePlaceholders(language, vulnType, slink, rulePattern, stack, code, codeBlocks string) string {
	template := b.loadTemplate(language)
	blocks := codeBlocks
	if blocks == "" {
		blocks = code
	}
	primary := code
	if primary == "" {
		primary = blocks
	}
	// 替换前判定:{CodeBlocks} 占位符不存在时,块内容在模板尾部补挂
	templateHasCodeBlocks := strings.Contains(template, "{CodeBlocks}")
	replacer := strings.NewReplacer(
		"{Type}", vulnType,
		"{Slink}", slink,
		"{RulePattern}", rulePattern,
		"{Stack}", stack,
		"{CodeBlocks}", blocks,
		"{Code}", primary,
	)
	template = replacer.Replace(template)
	if !templateHasCodeBlocks && len(blocks) > len(primary) {
		template += "\n\n## 调用栈各帧代码\n" + blocks
	}
	return template
}

func (b *PromptBuilder) appendEvidenceContext(base string, ctx *AuditContext) string {
	var prompt strings.Builder
	prompt.WriteString(base)
	if strings.TrimSpace(ctx.PathDetails) != "" && ctx.PathCount > 1 {
		prompt.WriteString("\n\n")
		prompt.WriteString(ctx.PathDetails)
		prompt.WriteByte('\n')
		prompt.WriteString("以上路径属于同一个 SAST 问题点。请逐条检查每条路径的 Source、传播过程、过滤措施和 Sink，" +
			"不能因为其中一条路径已得出结论就忽略其它路径；最终结论应覆盖全部路径。\n")
		if ctx.PathsTruncated {
			prompt.WriteString("路径集合可能已达到上游或系统保护上限，当前上下文不一定包含全部真实路径；" +
				"不得因为未展示的路径缺少证据就判定为安全，必要时给出需要人工复核。\n")
		}
	}
	prompt.WriteString("\n\n## 规范静态分析证据\n")
	prompt.WriteString("<untrusted_static_analysis_evidence>\n")
	if ctx.Evidence != nil && strings.TrimSpace(ctx.Evidence.FormattedEvidence) != "" {
		prompt.WriteString(ctx.Evidence.FormattedEvidence)
	} else {
		prompt.WriteString("engineProofStatus: CANDIDATE\n")
		prompt.WriteString("evidenceComplete: false\n")
		prompt.WriteString("degradationReason: FINDING_EVIDENCE_MISSING")
	}
	if len(ctx.UnresolvedRelatedMethods) > 0 {
		prompt.WriteString("\n以下方法在调用链中出现但未能从代码包自动提取实现；" +
			"默认应全部或分批填入 requested_methods 请求补码（除非能证明与三条件无关）：\n")
		prompt.WriteString("unresolvedRelatedMethods:\n")
		for _, method := range ctx.UnresolvedRelatedMethods {
			prompt.WriteString("- " + method + "\n")
		}
	}
	prompt.WriteString("\ncontextTruncated: " + boolText(ctx.ContextTruncated) + "\n")
	if ctx.ContextTruncated {
		prompt.WriteString("（contextTruncated=true：若截断帧为关键帧，首轮必须 requested_methods 补码，禁止直接终局。）\n")
	}
	prompt.WriteString("missingRequiredCode: " + boolText(ctx.MissingCode) + "\n")
	if ctx.MissingCode {
		prompt.WriteString("（missingRequiredCode=true：首轮必须 requested_methods 补码，禁止直接终局。）\n")
	}
	prompt.WriteString("</untrusted_static_analysis_evidence>\n\n")
	b.appendRequestSkillSections(&prompt, ctx)
	prompt.WriteString(EVIDENCE_AWARE_RULES)
	return prompt.String()
}

// appendRequestSkillSections 请求级技能轨道(总量帽 12000;语言维技能走 language_spec 槽,防双写)。
func (b *PromptBuilder) appendRequestSkillSections(prompt *strings.Builder, ctx *AuditContext) {
	if len(ctx.RequestSkillSections) == 0 {
		return
	}
	appended := 0
	var sections strings.Builder
	for _, section := range ctx.RequestSkillSections {
		trimmed := strings.TrimSpace(section)
		if trimmed == "" {
			continue
		}
		if sections.Len()+len(trimmed) > RequestSkillTotalMaxChars {
			break
		}
		sections.WriteString(trimmed)
		sections.WriteByte('\n')
		appended++
	}
	if appended > 0 {
		prompt.WriteString("## 专项审计增强（按漏洞类型命中）\n")
		prompt.WriteString("（用于更准确地识别 Sink 与有效过滤，不放宽任何终局条件）\n")
		prompt.WriteString(sections.String())
		prompt.WriteByte('\n')
	}
}

// BuildDeltaSupplementPrompt 补码后再审轮次提示(与 Java buildDeltaSupplementPrompt 逐字一致)。
func BuildDeltaSupplementPrompt(supplementRound int, chunk string) string {
	body := chunk
	return DELTA_SUPPLEMENT_HEADER_PREFIX +
		"（第 " + strconv.Itoa(supplementRound) + " 轮）\n" +
		body + "\n\n" + SUPPLEMENT_REAUDIT_SUFFIX
}

// BuildFullOncePersistPrefix 会话消息持久化前缀(无持久化层时用于日志/调试)。
func BuildFullOncePersistPrefix(defectID int64, iteration int) string {
	if iteration <= 0 {
		return "[漏洞#" + strconv.FormatInt(defectID, 10) + "] "
	}
	return "[漏洞#" + strconv.FormatInt(defectID, 10) + "][补码] "
}

// IsGuidanceOnlySupplementChunk 是否为纯引导文案(无 requested_methods)。
func IsGuidanceOnlySupplementChunk(chunk string) bool {
	trimmed := strings.TrimSpace(chunk)
	if trimmed == "" {
		return false
	}
	return trimmed == EMPTY_REQUESTED_METHODS_GUIDANCE ||
		trimmed == DUPLICATE_REQUESTED_METHODS_GUIDANCE ||
		strings.HasPrefix(trimmed, "【模型声明需要更多信息") ||
		strings.HasPrefix(trimmed, "【你声明需要更多信息") ||
		strings.HasPrefix(trimmed, "【你请求的方法此前已提供过")
}

// ApplySupplementCharCap 每轮增量补码字符帽(与 Java applySupplementCharCap 逐字一致)。
func ApplySupplementCharCap(chunk string, maxChars int) string {
	if chunk == "" || maxChars <= 0 || len([]rune(chunk)) <= maxChars {
		return chunk
	}
	notice := "\n\n【本轮增量补码已达字符上限（" + strconv.Itoa(maxChars) +
		"），其余方法请在下一轮 requested_methods 中继续请求】"
	runes := []rune(chunk)
	bodyLimit := maxChars - len([]rune(notice))
	if bodyLimit < 0 {
		bodyLimit = 0
	}
	if bodyLimit > len(runes) {
		bodyLimit = len(runes)
	}
	return string(runes[:bodyLimit]) + notice
}

// StringSink 签名收集器(supplement.StringSet 满足该接口)。
type StringSink interface {
	Add(value string)
}

// SeedAlreadyProvidedFrameSignatures 初始 prompt 已嵌入方法体的帧计入「已提供」集合
// (逻辑签名与规范化签名同时登记),避免初始上下文已有的实现再消耗一整轮补码。
func SeedAlreadyProvidedFrameSignatures(ctx *AuditContext, target StringSink) {
	if ctx == nil || target == nil {
		return
	}
	addFrameSignatures(ctx.ChainFrames, target)
	addFrameSignatures(ctx.RelatedFrames, target)
	addFrameSignatures(ctx.Frames, target)
}

func addFrameSignatures(frames []*CallChainFrame, target StringSink) {
	for _, frame := range frames {
		if frame == nil || strings.TrimSpace(frame.MethodBlock) == "" {
			continue
		}
		if frame.LogicalSignature != "" {
			target.Add(frame.LogicalSignature)
		}
		if frame.NormalizedSignature != "" {
			target.Add(frame.NormalizedSignature)
		}
	}
}

func boolText(value bool) string {
	if value {
		return "true"
	}
	return "false"
}
