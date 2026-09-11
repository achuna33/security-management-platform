// Package orchestrator 单缺陷 AI 审计会话(P3 后半,对应 Java HitDefectAuditOrchestrator
// 的 auditOneFullOnce 主循环):stream 发起 Dify 会话 → 解析 16 字段答案 →
// 需要补码时走 MethodService 外循环拼再审提示 → 终局规则(证据护栏/结论归一)收束。
// 未迁入:分段模式(SEGMENTED)、技能引擎路由、会话持久化/落库、结构化补全重试(接缝见 README)。
package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"com.codeaudit/go-audit-server/internal/auditcore"
	"com.codeaudit/go-audit-server/internal/stream"
	"com.codeaudit/go-audit-server/internal/supplement"
)

// 错误码(与 Java ErrorCode 审计域子集同名)。
const (
	ErrAuditCancelled           = "AUDIT_CANCELLED"
	ErrAuditTimeout             = "AUDIT_TIMEOUT"
	ErrAuditModelRequestFailed  = "AUDIT_MODEL_REQUEST_FAILED"
	ErrAuditModelEmptyResponse  = "AUDIT_MODEL_EMPTY_RESPONSE"
	ErrAuditWorkflowFailed      = "AUDIT_WORKFLOW_FAILED"
	ErrAuditMaxIterations       = "AUDIT_MAX_ITERATIONS_EXHAUSTED"
	ErrAuditInterrupted         = "AUDIT_INTERRUPTED"
	ReasonConclusionUnparseable = "CONCLUSION_UNPARSEABLE"
	ReasonModelUncertain        = "MODEL_UNCERTAIN_NOT_TERMINAL"
	ConclusionNeedsReview       = auditcore.ConclusionNeedsReview
)

// MaxConsecutiveGuidanceRounds 连续仅引导文案、无 requested_methods 的最大轮次。
const MaxConsecutiveGuidanceRounds = 2

// Options 单缺陷审计配置(默认值对应 Java @Value 缺省)。
type Options struct {
	ProjectID   int64
	DefectID    int64
	SystemID    int64
	PathID      int64
	PathKeyHash string
	// UserID Dify 会话 user 标识(Java 约定 project-{id},由调用方拼装)。
	UserID string
	// Inputs Dify 工作流 start 输入(scene/model 槽等);audit_token 由本包按灰度追加。
	Inputs map[string]any
	// MaxIterations ai.audit.max-iterations,默认 3。
	MaxIterations int
	// SupplementMaxCharsPerRound ai.audit.supplement-max-chars-per-round,默认 24000。
	SupplementMaxCharsPerRound int
	// DifyTimeoutSeconds 单次 Dify 流式调用总超时,默认 180。
	DifyTimeoutSeconds int
	// EvidenceGuardEnabled ai.audit.evidence-guard-enabled,默认 false。
	EvidenceGuardEnabled bool
}

func (o *Options) fillDefaults() {
	if o.MaxIterations <= 0 {
		o.MaxIterations = 3
	}
	if o.SupplementMaxCharsPerRound <= 0 {
		o.SupplementMaxCharsPerRound = 24000
	}
	if o.DifyTimeoutSeconds <= 0 {
		o.DifyTimeoutSeconds = 180
	}
}

// Reporter 进度上报窄接口(SSE reporter 的最小面)。
type Reporter interface {
	OnPhase(phase string)
	OnThinkingDelta(delta string)
	OnAnswerDelta(delta string)
	IsCancelled() bool
}

// Auditor 单缺陷审计会话执行器。
type Auditor struct {
	Stream        *stream.Client
	Prompt        *auditcore.PromptBuilder
	MethodService *supplement.MethodService
	MethodBlocks  auditcore.MethodBlockSource
	// SupplementStore/Policy 非空且灰度开启时注册 audit_token(旁路补码 HTTP 回调路径)。
	SupplementStore *supplement.RuntimeStore
	Policy          *supplement.Policy
}

// Result 单缺陷审计结果(落库动作由上层持久化层执行,此处产出终局结论与正文)。
type Result struct {
	OK           bool
	ErrorCode    string
	ErrorMessage string
	// Conclusion 归一后的落库结论(三值白名单;被护栏改写时为「需要人工复核」)。
	Conclusion string
	// AnswerToSave 落库正文(cleanAnswer;护栏改写时为守卫 JSON)。
	AnswerToSave string
	Parsed       *auditcore.ParsedAiAnswer
	// ReviewReason 非空表示结论被强制改写为人工复核的原因。
	ReviewReason string
	// ConversationID 最终 Dify 会话 ID。
	ConversationID   string
	DifyCalls        int
	SupplementRounds int
}

func failed(errorCode, message string) Result {
	return Result{ErrorCode: errorCode, ErrorMessage: message}
}

// AuditOne 执行单缺陷 FULL_ONCE 审计(含补码外循环)。
// archive 为 nil 时补码走帧内代码与文本资源回退;ctx 为审计上下文。
func (a *Auditor) AuditOne(ctx context.Context, audit *auditcore.AuditContext,
	archive auditcore.Archive, opts Options, reporter Reporter) Result {
	opts.fillDefaults()
	if reporter == nil {
		reporter = noopReporter{}
	}
	conversationID := ""
	inputs := map[string]any{}
	for key, value := range opts.Inputs {
		inputs[key] = value
	}

	// 旁路补码灰度:注册 audit_token 进 Dify inputs(服务端按 token 还原上下文)
	var supplementSession *supplement.Session
	if a.SupplementStore != nil && a.Policy != nil && a.Policy.IsEnabled(opts.ProjectID) {
		supplementSession = a.SupplementStore.Register(
			opts.ProjectID, opts.DefectID, opts.SystemID, audit, archive, a.MethodBlocks)
		inputs["audit_token"] = supplementSession.TokenID
		defer a.SupplementStore.Remove(supplementSession.TokenID)
	}

	// 已补签名集合:会话存在时直接共享其集合(HTTP 回调与外循环互通),否则本地集合
	var supplemented *supplement.StringSet
	if supplementSession != nil {
		supplemented = supplementSession.SupplementedSignatures
	} else {
		supplemented = supplement.NewStringSet()
	}
	// 初始 prompt 已嵌入方法体的帧视为「已提供」,避免重复索要已给实现
	auditcore.SeedAlreadyProvidedFrameSignatures(audit, supplemented)

	var lastFullAnswer string
	var lastParsed *auditcore.ParsedAiAnswer

	difyCalls := 0
	supplementRounds := 0
	pendingDeltaChunk := ""
	consecutiveGuidanceRounds := 0

	for iteration := 0; iteration < opts.MaxIterations; iteration++ {
		if reporter.IsCancelled() {
			return failed(ErrAuditCancelled, "审计已取消")
		}
		phase := "dify"
		if iteration > 0 {
			phase = "supplement_round"
		}
		reporter.OnPhase(phase)

		var prompt string
		if iteration == 0 {
			prompt = a.Prompt.BuildPrompt(audit)
		} else {
			prompt = auditcore.BuildDeltaSupplementPrompt(iteration, pendingDeltaChunk)
		}

		outcome := a.invokeStream(ctx, prompt, inputs, opts.UserID,
			conversationID, opts.DifyTimeoutSeconds, reporter)
		difyCalls++
		if outcome.conversationID != "" {
			conversationID = outcome.conversationID
		}

		timedOut := outcome.errorCode == ErrAuditTimeout
		hasPartial := strings.TrimSpace(outcome.fullAnswer) != ""
		if outcome.err != "" && !(timedOut && hasPartial) {
			return failed(codeOr(outcome.errorCode, ErrAuditModelRequestFailed),
				outcome.err).
				withMeta(conversationID, difyCalls, supplementRounds)
		}
		if !hasPartial {
			emptyHint := "模型未返回有效内容。请确认 Dify 工作流已发布、所选模型供应商可用，并在 Dify 运行日志中查看详情。"
			if timedOut {
				emptyHint = fmt.Sprintf("模型响应超时（%d 秒）且未返回有效内容，请稍后重试", opts.DifyTimeoutSeconds)
			}
			return failed(timedOutOr(emptyHint, timedOut), emptyHint).
				withMeta(conversationID, difyCalls, supplementRounds)
		}

		lastFullAnswer = outcome.fullAnswer
		parsed := auditcore.ParseAiAnswer(outcome.fullAnswer)
		lastParsed = parsed

		if !timedOut && parsed.NeedsMoreInformation() && iteration < opts.MaxIterations-1 {
			chunk := a.resolveSupplement(opts, audit, archive, parsed, supplemented)
			if chunk != "" {
				if auditcore.IsGuidanceOnlySupplementChunk(chunk) {
					consecutiveGuidanceRounds++
					if consecutiveGuidanceRounds >= MaxConsecutiveGuidanceRounds {
						break
					}
				} else {
					consecutiveGuidanceRounds = 0
				}
				pendingDeltaChunk = auditcore.ApplySupplementCharCap(chunk, opts.SupplementMaxCharsPerRound)
				supplementRounds++
				continue
			}
		}

		result := a.finalize(opts, audit, lastFullAnswer, parsed)
		return result.withMeta(conversationID, difyCalls, supplementRounds)
	}

	// 轮次耗尽:回退保存最后一次有效回复,否则显式失败
	if strings.TrimSpace(lastFullAnswer) != "" {
		result := a.finalize(opts, audit, lastFullAnswer, lastParsed)
		return result.withMeta(conversationID, difyCalls, supplementRounds)
	}
	res := failed(ErrAuditMaxIterations, "达到最大补码轮次仍未得到可落库结论")
	return res.withMeta(conversationID, difyCalls, supplementRounds)
}

// resolveSupplement 补码外循环取码:与 Java resolveSupplementChunks 对齐——
// requested_methods(空时回退 method)→ MethodService 统一解析(帧/资源/归档回退/引导)。
func (a *Auditor) resolveSupplement(opts Options, audit *auditcore.AuditContext,
	archive auditcore.Archive, parsed *auditcore.ParsedAiAnswer,
	supplemented *supplement.StringSet) string {
	request := &supplement.Request{
		ProjectID:           opts.ProjectID,
		DefectID:            opts.DefectID,
		PathID:              opts.PathID,
		PathKeyHash:         opts.PathKeyHash,
		RequestedMethods:    parsed.RequestedMethods,
		LegacyMethod:        parsed.Method,
		AlreadySupplemented: supplemented,
	}
	result := a.MethodService.Resolve(audit, archive, a.MethodBlocks, request)
	if result.SupplementText != "" {
		return result.SupplementText
	}
	if result.Guidance != "" {
		return result.Guidance
	}
	return ""
}

// finalize 终局收束:空正文失败 → 证据护栏 → 结论归一(与 Java persistAuditAnswer 前半同序;
// 落库动作由上层执行)。
func (a *Auditor) finalize(opts Options, audit *auditcore.AuditContext,
	fullAnswer string, parsed *auditcore.ParsedAiAnswer) Result {
	toSave := ""
	if parsed != nil && strings.TrimSpace(parsed.CleanAnswer) != "" {
		toSave = parsed.CleanAnswer
	} else {
		toSave = strings.TrimSpace(fullAnswer)
	}
	if toSave == "" {
		return failed(ErrAuditModelEmptyResponse, "模型返回内容为空，无法落库")
	}
	conclusion := ""
	if parsed != nil {
		conclusion = parsed.IsVulnerable
	}
	if guardReason := ForcedReviewReason(audit, conclusion, opts.EvidenceGuardEnabled); guardReason != "" {
		return Result{
			OK:           true,
			Conclusion:   ConclusionNeedsReview,
			AnswerToSave: buildGuardedReviewAnswer(audit, guardReason, toSave),
			Parsed:       parsed,
			ReviewReason: guardReason,
		}
	}
	normalized := auditcore.NormalizeConclusion(conclusion)
	if normalized != "" {
		conclusion = normalized
	}
	return Result{
		OK:           true,
		Conclusion:   conclusion,
		AnswerToSave: toSave,
		Parsed:       parsed,
	}
}

// ForcedReviewReason 结论必须强制改写为人工复核的原因;空串表示可作为终局落库。
// 触发源:证据护栏(否定结论但引擎证据不全),以及模型未给出终局结论
// (「还不确定」等中间态或完全无法解析)。
func ForcedReviewReason(auditContext *auditcore.AuditContext, modelConclusion string,
	evidenceGuardEnabled bool) string {
	if shouldForceNeedsReview(auditContext, modelConclusion, evidenceGuardEnabled) {
		return ReviewGuardReason(auditContext)
	}
	if !auditcore.IsTerminalConclusionValue(modelConclusion) {
		if strings.TrimSpace(modelConclusion) != "" {
			return ReasonModelUncertain
		}
		return ReasonConclusionUnparseable
	}
	return ""
}

func shouldForceNeedsReview(auditContext *auditcore.AuditContext, conclusion string,
	evidenceGuardEnabled bool) bool {
	if !evidenceGuardEnabled {
		return false
	}
	if auditContext == nil || !isNegativeConclusion(conclusion) {
		return false
	}
	evidence := auditContext.Evidence
	return evidence == nil || !evidence.Available || !evidence.EvidenceComplete ||
		auditContext.ContextTruncated || auditContext.MissingCode ||
		len(auditContext.UnresolvedRelatedMethods) > 0
}

// ReviewGuardReason 证据护栏的具体原因清单。
func ReviewGuardReason(auditContext *auditcore.AuditContext) string {
	var reasons []string
	evidence := (*auditcore.EvidenceContext)(nil)
	if auditContext != nil {
		evidence = auditContext.Evidence
	}
	if evidence == nil || !evidence.Available {
		reasons = append(reasons, "FINDING_EVIDENCE_MISSING")
	} else if !evidence.EvidenceComplete {
		if strings.TrimSpace(evidence.DegradationReason) != "" {
			reasons = append(reasons, evidence.DegradationReason)
		} else {
			reasons = append(reasons, "EVIDENCE_INCOMPLETE")
		}
	}
	if auditContext != nil && auditContext.ContextTruncated {
		reasons = append(reasons, "CONTEXT_TRUNCATED")
	}
	if auditContext != nil && auditContext.MissingCode {
		reasons = append(reasons, "REQUIRED_PROJECT_CODE_MISSING")
	}
	if auditContext != nil && len(auditContext.UnresolvedRelatedMethods) > 0 {
		reasons = append(reasons, "RELATED_METHOD_UNRESOLVED")
	}
	if len(reasons) == 0 {
		return "EVIDENCE_INCOMPLETE"
	}
	return strings.Join(reasons, ",")
}

// buildGuardedReviewAnswer 护栏改写后的落库正文(字段与 Java buildGuardedReviewAnswer 一致)。
func buildGuardedReviewAnswer(auditContext *auditcore.AuditContext, reason, originalAnswer string) string {
	proofStatus := ""
	if auditContext != nil && auditContext.Evidence != nil {
		proofStatus = auditContext.Evidence.ProofStatus
	}
	guarded := map[string]any{
		"is_vulnerable":         ConclusionNeedsReview,
		"decision":              "NEEDS_REVIEW",
		"status":                "success",
		"review_reason":         reason,
		"engine_proof_status":   proofStatus,
		"original_model_answer": originalAnswer,
	}
	raw, err := json.Marshal(guarded)
	if err != nil {
		return originalAnswer
	}
	return string(raw)
}

func isNegativeConclusion(conclusion string) bool {
	lower := strings.ToLower(strings.TrimSpace(conclusion))
	return strings.Contains(lower, "不是漏洞") ||
		strings.Contains(lower, "not vulnerable") ||
		strings.Contains(lower, "false positive") ||
		strings.Contains(lower, "误报")
}

func codeOr(code, def string) string {
	if code != "" {
		return code
	}
	return def
}

func timedOutOr(_ string, timedOut bool) string {
	if timedOut {
		return ErrAuditTimeout
	}
	return ErrAuditModelEmptyResponse
}

func (r Result) withMeta(conversationID string, difyCalls, supplementRounds int) Result {
	r.ConversationID = conversationID
	r.DifyCalls = difyCalls
	r.SupplementRounds = supplementRounds
	return r
}

type noopReporter struct{}

func (noopReporter) OnPhase(string)         {}
func (noopReporter) OnThinkingDelta(string) {}
func (noopReporter) OnAnswerDelta(string)   {}
func (noopReporter) IsCancelled() bool      { return false }

// ---------------------------------------------------------------- 流式调用聚合

// streamOutcome 单次流式调用聚合结果(对应 Java DifyStreamOutcome)。
type streamOutcome struct {
	conversationID string
	fullAnswer     string
	fullThinking   string
	err            string
	errorCode      string
}

// invokeStream 发起一次 Dify 流式调用并聚合 answer/thinking。
// 事件选择/去重/终态后缀吸收与 Java invokeLlmStream + selectVisibleAnswerChunk 同语义。
func (a *Auditor) invokeStream(parent context.Context, prompt string, inputs map[string]any,
	userID, conversationID string, timeoutSeconds int, reporter Reporter) streamOutcome {
	callCtx, cancel := context.WithTimeout(parent, time.Duration(timeoutSeconds)*time.Second)
	defer cancel()

	var outcome streamOutcome
	var mu sync.Mutex
	var answer strings.Builder
	var thinking strings.Builder
	lastFingerprint := ""

	done := make(chan struct{})
	handle := a.Stream.SendStreaming(callCtx, prompt, inputs, userID, conversationID,
		stream.Callbacks{
			OnEvent: func(event stream.Event) {
				mu.Lock()
				defer mu.Unlock()
				answerChunk := SelectVisibleAnswerChunk(event.EventType, event.Answer, event.Message, answer.String())
				thinkingDelta := event.Thinking
				fingerprint := strings.Join([]string{
					event.EventType, thinkingDelta, orNil(answerChunk), event.ConversationID,
				}, "||")
				if fingerprint == lastFingerprint {
					return
				}
				lastFingerprint = fingerprint
				if thinkingDelta != "" {
					thinking.WriteString(thinkingDelta)
					reporter.OnThinkingDelta(thinkingDelta)
				}
				if answerChunk != "" {
					answer.WriteString(answerChunk)
					reporter.OnAnswerDelta(answerChunk)
				}
			},
			OnComplete: func(convID string) {
				if convID != "" {
					outcome.conversationID = convID
				}
				close(done)
			},
			OnError: func(message string) {
				if outcome.err == "" {
					outcome.err = stream.HumanizeModelError(message)
					outcome.errorCode = ErrAuditModelRequestFailed
				}
				close(done)
			},
		})

	select {
	case <-done:
	case <-callCtx.Done():
		// 必须断开底层 HTTP,否则 thinking token 会继续推送
		handle.Cancel()
		outcome.err = fmt.Sprintf("模型响应超时（%d 秒），请稍后重试", timeoutSeconds)
		outcome.errorCode = ErrAuditTimeout
		select {
		case <-done: // 等回调收尾(OnError 会因已置 err 保持首个错误? 回调互斥一次,已 done)
		case <-time.After(2 * time.Second):
		}
	}

	mu.Lock()
	answerText := answer.String()
	thinkingText := thinking.String()
	mu.Unlock()
	outcome.fullThinking = thinkingText
	// 部分模型/工作流只推 thinking、不推 answer:用 thinking 兜底,避免空响应失败
	if strings.TrimSpace(answerText) == "" && strings.TrimSpace(thinkingText) != "" {
		answerText = thinkingText
	}
	outcome.fullAnswer = answerText
	if outcome.err == "" && strings.TrimSpace(answerText) == "" {
		outcome.errorCode = ErrAuditModelEmptyResponse
	} else if outcome.err == "" && stream.IsWorkflowFailureMessage(answerText) {
		outcome.err = stream.HumanizeModelError(answerText)
		outcome.fullAnswer = ""
		outcome.errorCode = ErrAuditWorkflowFailed
	}
	return outcome
}

// SelectVisibleAnswerChunk Dify 控制事件不是增量回答;workflow_finished 可能携带整段
// 最终输出,只有尚未收到内容或能补齐已有前缀时才吸收(与 Java selectVisibleAnswerChunk 一致)。
func SelectVisibleAnswerChunk(eventType, answer, message, accumulatedAnswer string) string {
	normalizedEventType := strings.ToLower(strings.TrimSpace(eventType))
	workflowFinished := normalizedEventType == "workflow_finished"
	if stream.IsWorkflowControlEvent(normalizedEventType) {
		if !workflowFinished || !isVisibleModelText(answer) {
			return ""
		}
		return appendOnlyTerminalSuffix(accumulatedAnswer, answer)
	}
	if isVisibleModelText(answer) {
		return answer
	}
	if isVisibleModelText(message) && !stream.IsWorkflowFailureMessage(message) {
		return message
	}
	return ""
}

// appendOnlyTerminalSuffix 终态输出只在「延续已流出正文」时吸收其后缀;
// 不连续的 terminal output 很可能是节点状态或重复封装,不能污染正文。
func appendOnlyTerminalSuffix(accumulatedAnswer, terminalAnswer string) string {
	accumulated := accumulatedAnswer
	if strings.TrimSpace(accumulated) == "" {
		return terminalAnswer
	}
	if accumulated == terminalAnswer || strings.Contains(accumulated, terminalAnswer) {
		return ""
	}
	if strings.HasPrefix(terminalAnswer, accumulated) {
		suffix := terminalAnswer[len(accumulated):]
		if suffix == "" {
			return ""
		}
		return suffix
	}
	return ""
}

func isVisibleModelText(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return false
	}
	return !stream.IsWorkflowControlEvent(trimmed)
}

func orNil(value string) string {
	return value
}
