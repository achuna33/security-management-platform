package auditcore

import "strings"

// AuditDialect 扫描引擎结构化审计方言(签名方言/补码围栏等)。
type AuditDialect struct {
	// SupplementFence 补码 Markdown 围栏语言标签(go/java/php…)。
	SupplementFence string
}

// AuditContext 单条漏洞 AI 审计所需的调用链与代码上下文。
// 对应 Java CallChainAuditContext(补码域 + prompt 组装域字段)。
type AuditContext struct {
	DefectID int64
	// Language 审计语言短码(go/java/php…);空表示未知,走 Java 兼容逻辑。
	Language string
	// Dialect 引擎方言声明;nil 时按 Language 回落补码围栏。
	Dialect *AuditDialect
	// Type 漏洞类型描述;Slink Sink 点(类.方法);RulePattern SAST 规则模式。
	Type        string
	Slink       string
	RulePattern string
	// Stack 可读调用栈表;PathCount 去重路径数;PathDetails 每路径证据摘要。
	Stack       string
	PathCount   int
	PathDetails string
	// PathsTruncated 上游调用图或保护上限导致路径集合可能不完整。
	PathsTruncated bool
	// ChainFrames 全量有序链帧(用于 method 消歧与补码)。
	ChainFrames []*CallChainFrame
	// RelatedFrames 不在控制调用链中、但参与 Sink 参数求值的证据相关方法。
	RelatedFrames []*CallChainFrame
	// Frames 经代码预算后的展示帧。
	Frames []*CallChainFrame
	// Evidence 当前 finding 的规范静态分析证据;nil 表示缺失。
	Evidence *EvidenceContext
	// RequestSkillSections 请求级技能段(漏洞类型技能;语言维走 language_spec 槽)。
	RequestSkillSections []string
	// UnresolvedRelatedMethods 有值依赖但未能唯一解析到项目方法的调用。
	UnresolvedRelatedMethods []string
	// ContextTruncated 代码或证据因预算发生截断。
	ContextTruncated bool
	// MissingCode Source/传播方法的项目代码缺失(外部库 Sink 不计入)。
	MissingCode bool
	// PrimaryCode / CodeBlocks 首轮 prompt 的代码载荷(由调用方经 refresh 组装)。
	PrimaryCode string
	CodeBlocks  string
}

// IsGoContext 上下文判定为 Go。
func (c *AuditContext) IsGoContext() bool { return c != nil && c.Language == LangGo }

// SupplementFence 补码 Markdown 围栏语言标签:优先方言声明,否则按 language 回落。
func (c *AuditContext) SupplementFence() string {
	if c == nil {
		return "java"
	}
	if c.Dialect != nil && strings.TrimSpace(c.Dialect.SupplementFence) != "" {
		return strings.TrimSpace(c.Dialect.SupplementFence)
	}
	switch {
	case c.IsGoContext():
		return "go"
	case c.Language == LangPHP:
		return "php"
	default:
		return "java"
	}
}

// ResolveFrameByMethodHint 按 AI 返回的 method 字段解析链上帧(禁止默认回落到最后一帧)。
// 按 Language / hint 形态分流到语言 SPI(Java 的类.方法/JNI 拆分假设对 Go 帧不成立)。
func (c *AuditContext) ResolveFrameByMethodHint(methodHint string) *CallChainFrame {
	if c == nil || strings.TrimSpace(methodHint) == "" {
		return nil
	}
	scope := c.mergedFrameSearchScope()
	if len(scope) == 0 {
		return nil
	}
	return ResolveFrameByHint(c.Language, strings.TrimSpace(methodHint), scope)
}

func (c *AuditContext) mergedFrameSearchScope() []*CallChainFrame {
	var merged []*CallChainFrame
	appendDistinctFrames(&merged, c.ChainFrames)
	appendDistinctFrames(&merged, c.RelatedFrames)
	appendDistinctFrames(&merged, c.Frames)
	return merged
}

func appendDistinctFrames(target *[]*CallChainFrame, source []*CallChainFrame) {
	for _, candidate := range source {
		if candidate != nil && !containsSameSignature(*target, candidate) {
			*target = append(*target, candidate)
		}
	}
}

func containsSameSignature(frames []*CallChainFrame, candidate *CallChainFrame) bool {
	for _, existing := range frames {
		if existing == candidate {
			return true
		}
		// 与 Java sameText 一致:两帧签名均为空时不判重(分别保留)。
		if existing != nil && existing.LogicalSignature != "" &&
			existing.LogicalSignature == candidate.LogicalSignature {
			return true
		}
	}
	return false
}

// ApplyMethodBlockToFrame 补码成功后同步更新链帧与展示帧中的 MethodBlock。
func (c *AuditContext) ApplyMethodBlockToFrame(target *CallChainFrame, methodBlock string) {
	if c == nil || target == nil || methodBlock == "" {
		return
	}
	updateMatchingFrame(c.ChainFrames, target.LogicalSignature, methodBlock)
	updateMatchingFrame(c.RelatedFrames, target.LogicalSignature, methodBlock)
	updateMatchingFrame(c.Frames, target.LogicalSignature, methodBlock)
}

func updateMatchingFrame(list []*CallChainFrame, signature, methodBlock string) {
	for i, frame := range list {
		if signature != "" && signature == frame.LogicalSignature {
			updated := *frame
			updated.CodeSource = CodeSourceProject
			updated.FullCode = true
			updated.MethodBlock = methodBlock
			list[i] = &updated
			return
		}
	}
}
