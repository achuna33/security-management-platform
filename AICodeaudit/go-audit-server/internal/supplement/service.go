package supplement

import (
	"strconv"
	"strings"

	"com.codeaudit/go-audit-server/internal/auditcore"
)

// MaxMethodsPerRound 每轮补码方法上限(与 Java MAX_METHODS_PER_ROUND 一致)。
const MaxMethodsPerRound = 8

// MethodService 补码服务(对应 Java SupplementMethodService):
// 对等实现编排外循环的按需取码逻辑,供编排器在进程内调用(历史 HTTP 回调路径已下线)。
type MethodService struct{}

// NewMethodService 构造服务。
func NewMethodService() *MethodService { return &MethodService{} }

// ambiguityCheck 精确匹配歧义检测结论。
type ambiguityCheck struct {
	ambiguous      bool
	candidateCount int
}

// Resolve 解析并取码;会就地更新 request.AlreadySupplemented。
// ctx 为 nil 或 request 为 nil 时返回 ok=false 的空结果(与 Java 一致)。
func (s *MethodService) Resolve(ctx *auditcore.AuditContext,
	archive auditcore.Archive, methodBlocks auditcore.MethodBlockSource,
	request *Request) *Result {
	if ctx == nil || request == nil {
		return &Result{MaxPerRound: MaxMethodsPerRound}
	}
	supplemented := request.AlreadySupplemented
	if supplemented == nil {
		supplemented = NewStringSet()
		request.AlreadySupplemented = supplemented
	}

	hints := CollectHints(request)
	if len(hints) == 0 {
		return GuidanceOnly(auditcore.EmptyRequestedMethodsGuidance)
	}

	var items []Item
	var chunks strings.Builder
	processed := 0
	sentThisRound := 0
	alreadyProvided := 0

	for _, rawHint := range hints {
		if strings.TrimSpace(rawHint) == "" {
			continue
		}
		if processed >= MaxMethodsPerRound {
			break
		}
		processed++
		hint := strings.TrimSpace(rawHint)

		if ambiguity := detectExactAmbiguity(ctx, hint); ambiguity.ambiguous {
			items = append(items, Item{
				Requested: hint,
				Status:    StatusAmbiguous,
				Message:   "签名匹配到多个候选，拒绝猜测: " + strconv.Itoa(ambiguity.candidateCount),
			})
			continue
		}

		frame := ctx.ResolveFrameByMethodHint(hint)
		if frame == nil || frame.LogicalSignature == "" {
			fallback := s.resolveViaArchiveFallback(request.ProjectID, archive, methodBlocks, hint, ctx, supplemented)
			items = append(items, fallback)
			if fallback.Status == StatusFound && fallback.Chunk != "" {
				appendSupplementLine(&chunks, fallback.Chunk)
				sentThisRound++
			}
			continue
		}

		sig := frame.LogicalSignature
		if supplemented.Contains(sig) {
			alreadyProvided++
			items = append(items, Item{
				Requested:         hint,
				ResolvedSignature: sig,
				Status:            StatusAlreadySent,
				Message:           "本会话已补发过该方法",
			})
			continue
		}

		supplemented.Add(sig)
		fullBlock := frame.MethodBlock
		if strings.TrimSpace(fullBlock) == "" {
			// 内容库优先(docs/supplement-code-store-design.md §6.2):MethodBlockSource 为
			// 双链路唯一取码源;一期默认实现直接归档,行为与直接调 extractor 一致。
			// 提示维度与 resolveMethodBlockForNode 一致:条目路径 + 声明行(Owner 为 Java 消歧)。
			if methodBlocks != nil {
				hints := auditcore.LoadHints{
					Owner:     frame.ClassName,
					EntryFile: frame.File,
					Line:      frame.Line,
				}
				fullBlock, _ = methodBlocks.LoadMethodBlock(request.ProjectID, archive, sig, hints)
				if strings.TrimSpace(fullBlock) == "" && frame.NormalizedSignature != "" {
					fullBlock, _ = methodBlocks.LoadMethodBlock(request.ProjectID, archive,
						frame.NormalizedSignature, hints)
				}
			}
		}

		if strings.TrimSpace(fullBlock) != "" {
			ctx.ApplyMethodBlockToFrame(frame, fullBlock)
			rendered := *frame
			rendered.CodeSource = auditcore.CodeSourceProject
			rendered.FullCode = true
			rendered.MethodBlock = fullBlock
			chunk := auditcore.BuildSupplementCodeBlocks(&rendered)
			appendSupplementLine(&chunks, chunk)
			sentThisRound++
			items = append(items, Item{
				Requested:         hint,
				ResolvedSignature: sig,
				Status:            StatusFound,
				Message:           "已补充方法实现",
				Chunk:             chunk,
			})
		} else {
			missing := auditcore.BuildMissingNotice(frame)
			appendSupplementLine(&chunks, missing)
			trimmed := strings.TrimSpace(missing)
			if trimmed == "" {
				trimmed = "未在项目代码包中找到方法实现"
			}
			items = append(items, Item{
				Requested:         hint,
				ResolvedSignature: sig,
				Status:            StatusMissing,
				Message:           trimmed,
				Chunk:             missing,
			})
		}
	}

	if chunks.Len() == 0 && alreadyProvided > 0 {
		// 点名方法均已补发过:返回引导文案(保留 items 明细),
		// 让模型基于已有代码收束而不是拿到空补码。
		return &Result{
			OK:             true,
			SupplementText: auditcore.DuplicateRequestedMethodsGuidance,
			Guidance:       auditcore.DuplicateRequestedMethodsGuidance,
			Items:          items,
			MaxPerRound:    MaxMethodsPerRound,
			SentThisRound:  sentThisRound,
			TotalSent:      supplemented.Len(),
		}
	}
	result := &Result{
		OK:            true,
		Items:         items,
		MaxPerRound:   MaxMethodsPerRound,
		SentThisRound: sentThisRound,
		TotalSent:     supplemented.Len(),
	}
	if chunks.Len() > 0 {
		result.SupplementText = chunks.String()
	}
	return result
}

// CollectHints 收集补码 hint:requestedMethods 优先,空时回退 legacy 单字段(与 Java 同序)。
func CollectHints(request *Request) []string {
	var hints []string
	if request != nil {
		for _, m := range request.RequestedMethods {
			if strings.TrimSpace(m) != "" {
				hints = append(hints, strings.TrimSpace(m))
			}
		}
	}
	if len(hints) == 0 && request != nil && strings.TrimSpace(request.LegacyMethod) != "" {
		hints = append(hints, strings.TrimSpace(request.LegacyMethod))
	}
	return hints
}

// resolveViaArchiveFallback 帧未命中时的归档回退链(次序与 Java 一致):
// XML 资源 → Go 源码/包目录 → 类源码 → 方法体候选 → OUT_OF_CLOSURE。
func (s *MethodService) resolveViaArchiveFallback(projectID int64,
	archive auditcore.Archive, methodBlocks auditcore.MethodBlockSource,
	methodHint string, ctx *auditcore.AuditContext, supplemented *StringSet) Item {
	if item, ok := s.resolveXmlResource(projectID, archive, methodBlocks, methodHint, supplemented); ok {
		return item
	}
	if item, ok := s.resolveGoSource(projectID, archive, methodBlocks, methodHint, supplemented); ok {
		return item
	}
	if item, ok := s.resolveClassSource(archive, methodHint, supplemented); ok {
		return item
	}
	if block := s.loadMethodBlockFromArchiveFallback(projectID, archive, methodBlocks,
		methodHint, ctx, supplemented); block != "" {
		return Item{
			Requested: methodHint,
			Status:    StatusFound,
			Message:   "经归档回退取到方法实现",
			Chunk:     block,
		}
	}
	// 证据闭包未命中帧:归档也无 → OUT_OF_CLOSURE(禁止当「不是漏洞」的未知)
	msg := "【无法提供请求方法: " + methodHint + "；未在项目代码包中找到该方法的实现】"
	return Item{
		Requested: methodHint,
		Status:    StatusOutOfClosure,
		Message:   msg,
		Chunk:     msg,
	}
}

// resolveXmlResource XML 资源回退(与 Java resolveXmlResource 同构)。
func (s *MethodService) resolveXmlResource(projectID int64,
	archive auditcore.Archive, methodBlocks auditcore.MethodBlockSource,
	pathHint string, supplemented *StringSet) (Item, bool) {
	if archive == nil || !auditcore.LooksLikeXmlResourceHint(pathHint) {
		return Item{}, false
	}
	dedupeKey := "xml:" + strings.TrimSpace(pathHint)
	if supplemented.Contains(dedupeKey) {
		return Item{
			Requested:         pathHint,
			ResolvedSignature: dedupeKey,
			Status:            StatusAlreadySent,
			Message:           "本会话已补发过该 XML 资源",
		}, true
	}
	// 内容库优先:精确路径命中直接取 blob;未命中(含模糊路径)走归档
	resolvedEntryPath := ""
	resolvedContent := ""
	if methodBlocks != nil {
		if storeText, ok := methodBlocks.LoadFileText(projectID, archive, strings.TrimSpace(pathHint)); ok {
			resolvedEntryPath = strings.TrimSpace(pathHint)
			resolvedContent = storeText
		}
	}
	if resolvedContent == "" {
		resource := archive.LoadXMLResource(pathHint)
		if resource == nil || strings.TrimSpace(resource.Content) == "" {
			return Item{}, false
		}
		resolvedEntryPath = resource.EntryPath
		resolvedContent = resource.Content
	}
	supplemented.Add(dedupeKey)
	if resolvedEntryPath != "" {
		supplemented.Add("xml:" + resolvedEntryPath)
	}
	chunk := auditcore.FormatXmlSupplementChunk(resolvedEntryPath, resolvedContent)
	return Item{
		Requested:         pathHint,
		ResolvedSignature: resolvedEntryPath,
		Status:            StatusFound,
		Message:           "已补充 XML 资源文件",
		Chunk:             chunk,
	}, true
}

// resolveGoSource Go 源文件(.go/.tmpl)或包目录回退(与 resolveXmlResource 同构)。
func (s *MethodService) resolveGoSource(projectID int64,
	archive auditcore.Archive, methodBlocks auditcore.MethodBlockSource,
	pathHint string, supplemented *StringSet) (Item, bool) {
	if archive == nil || !auditcore.LooksLikeGoSourceHint(pathHint) {
		return Item{}, false
	}
	dedupeKey := "gosrc:" + strings.TrimSpace(pathHint)
	if supplemented.Contains(dedupeKey) {
		return Item{
			Requested:         pathHint,
			ResolvedSignature: dedupeKey,
			Status:            StatusAlreadySent,
			Message:           "本会话已补发过该 Go 源码",
		}, true
	}
	// 内容库优先:单个 .go/.tmpl 文件精确路径命中;包目录聚合仍走归档
	resolvedEntryPath := ""
	resolvedContent := ""
	if methodBlocks != nil {
		if storeText, ok := methodBlocks.LoadFileText(projectID, archive, strings.TrimSpace(pathHint)); ok {
			resolvedEntryPath = strings.TrimSpace(pathHint)
			resolvedContent = storeText
		}
	}
	if resolvedContent == "" {
		resource := archive.LoadGoSourceResource(pathHint)
		if resource == nil || strings.TrimSpace(resource.Content) == "" {
			return Item{}, false
		}
		resolvedEntryPath = resource.EntryPath
		resolvedContent = resource.Content
	}
	supplemented.Add(dedupeKey)
	if resolvedEntryPath != "" {
		supplemented.Add("gosrc:" + resolvedEntryPath)
	}
	chunk := auditcore.FormatGoSourceSupplementChunk(resolvedEntryPath, resolvedContent)
	return Item{
		Requested:         pathHint,
		ResolvedSignature: resolvedEntryPath,
		Status:            StatusFound,
		Message:           "已补充 Go 源码",
		Chunk:             chunk,
	}, true
}

// resolveClassSource 类 FQN 整类源码回退。
func (s *MethodService) resolveClassSource(archive auditcore.Archive,
	classHint string, supplemented *StringSet) (Item, bool) {
	if archive == nil || !auditcore.LooksLikeClassFqnHint(classHint) {
		return Item{}, false
	}
	classFqn := auditcore.NormalizeClassFqnHint(classHint)
	dedupeKey := "class:" + classFqn
	if supplemented.Contains(dedupeKey) {
		return Item{
			Requested:         classHint,
			ResolvedSignature: dedupeKey,
			Status:            StatusAlreadySent,
			Message:           "本会话已补发过该类源码",
		}, true
	}
	resource := archive.LoadClassSource(classHint)
	if resource == nil || strings.TrimSpace(resource.Content) == "" {
		return Item{}, false
	}
	supplemented.Add(dedupeKey)
	chunk := auditcore.FormatClassSourceSupplementChunk(classFqn, resource.EntryPath, resource.Content)
	return Item{
		Requested:         classHint,
		ResolvedSignature: classFqn,
		Status:            StatusFound,
		Message:           "已补充类完整源码",
		Chunk:             chunk,
	}, true
}

// loadMethodBlockFromArchiveFallback 按候选签名变体从归档取方法体;
// 只命中声明(无方法体)时附带引导,避免模型把声明当实现再原样索要一轮。
func (s *MethodService) loadMethodBlockFromArchiveFallback(projectID int64,
	archive auditcore.Archive, methodBlocks auditcore.MethodBlockSource,
	methodHint string, ctx *auditcore.AuditContext, supplemented *StringSet) string {
	if archive == nil || strings.TrimSpace(methodHint) == "" {
		return ""
	}
	hint := strings.TrimSpace(methodHint)
	candidates := auditcore.FallbackCandidates(hint, ctx)
	declarationOnly := ""
	declarationOnlyLabel := ""
	for _, candidate := range candidates {
		if strings.TrimSpace(candidate) == "" {
			continue
		}
		if supplemented.Contains(candidate) {
			continue
		}
		if methodBlocks == nil {
			continue
		}
		block, _ := methodBlocks.LoadMethodBlock(projectID, archive, candidate, auditcore.LoadHints{})
		if strings.TrimSpace(block) == "" {
			continue
		}
		supplemented.Add(candidate)
		label := hint
		if candidate != hint {
			label = hint + " → " + candidate
		}
		fence := "java"
		if ctx != nil {
			fence = ctx.SupplementFence()
		}
		if strings.Contains(block, "{") {
			return auditcore.FormatMethodBlockChunk(label, fence, block)
		}
		if declarationOnly == "" {
			declarationOnly = block
			declarationOnlyLabel = label
		}
	}
	if declarationOnly != "" {
		fence := "java"
		if ctx != nil {
			fence = ctx.SupplementFence()
		}
		return auditcore.FormatDeclarationOnlyChunk(declarationOnlyLabel, fence, declarationOnly)
	}
	return ""
}

// detectExactAmbiguity 精确匹配歧义检测:多个不同签名都精确匹配时判 AMBIGUOUS;
// 完全相同签名重复帧仍允许 resolve(与 Java detectExactAmbiguity 一致)。
func detectExactAmbiguity(ctx *auditcore.AuditContext, hint string) ambiguityCheck {
	var search []*auditcore.CallChainFrame
	search = append(search, ctx.ChainFrames...)
	search = append(search, ctx.RelatedFrames...)
	search = append(search, ctx.Frames...)
	exact := 0
	distinct := NewStringSet()
	for _, frame := range search {
		if frame == nil {
			continue
		}
		if signatureMatches(hint, frame.LogicalSignature) || signatureMatches(hint, frame.NormalizedSignature) {
			exact++
			sig := frame.LogicalSignature
			if sig == "" {
				sig = frame.NormalizedSignature
			}
			if sig != "" {
				distinct.Add(sig)
			}
		}
	}
	if distinct.Len() > 1 {
		return ambiguityCheck{ambiguous: true, candidateCount: distinct.Len()}
	}
	return ambiguityCheck{ambiguous: false, candidateCount: exact}
}

// signatureMatches hint 与签名的精确/尾部对齐匹配(与 Java signatureMatches 一致)。
func signatureMatches(hint, signature string) bool {
	h := strings.TrimSpace(hint)
	s := strings.TrimSpace(signature)
	if h == "" || s == "" {
		return false
	}
	return h == s || strings.HasSuffix(s, h) || strings.HasSuffix(h, s)
}

// appendSupplementLine 片段间以空行连接(与 Java appendSupplementLine 一致)。
func appendSupplementLine(target *strings.Builder, chunk string) {
	if target == nil || strings.TrimSpace(chunk) == "" {
		return
	}
	if target.Len() > 0 {
		target.WriteString("\n\n")
	}
	target.WriteString(chunk)
}
