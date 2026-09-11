package orchestrator

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"com.codeaudit/go-audit-server/internal/auditcore"
	"com.codeaudit/go-audit-server/internal/config"
	"com.codeaudit/go-audit-server/internal/stream"
	"com.codeaudit/go-audit-server/internal/supplement"
)

// fakeDify 按脚本顺序回放 SSE 响应,并记录每次请求的 query/inputs。
type fakeDify struct {
	server   *httptest.Server
	mu       sync.Mutex
	requests []map[string]any
	script   []string
	stall    bool // 挂起不写任何数据(超时场景)
}

func newFakeDify(t *testing.T, script ...string) *fakeDify {
	t.Helper()
	fake := &fakeDify{script: script}
	fake.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		fake.mu.Lock()
		index := len(fake.requests)
		fake.requests = append(fake.requests, body)
		stall := fake.stall
		fake.mu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		if stall {
			<-r.Context().Done()
			return
		}
		if index < len(fake.script) {
			fmt.Fprint(w, fake.script[index])
			fmt.Fprint(w, "\n")
			flusher.Flush()
		}
	}))
	t.Cleanup(fake.server.Close)
	return fake
}

func sse(events ...string) string {
	var sb strings.Builder
	for _, event := range events {
		sb.WriteString("data: ")
		sb.WriteString(event)
		sb.WriteString("\n\n")
	}
	return sb.String()
}

func (f *fakeDify) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func (f *fakeDify) requestAt(t *testing.T, index int) map[string]any {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if index >= len(f.requests) {
		t.Fatalf("request %d not recorded (%d total)", index, len(f.requests))
	}
	return f.requests[index]
}

// buildAuditZip 构造含一个 Go 方法实现的代码包。
func buildAuditZip(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.zip")
	out, err := os.Create(path)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	defer out.Close()
	w := zip.NewWriter(out)
	files := []struct{ name, content string }{
		{"pkg/a.go", "package pkg\n\ntype Recv struct{}\n\nfunc (r *Recv) Run() string {\n\treturn sanitize(input())\n}\n"},
	}
	for _, f := range files {
		entry, err := w.Create(f.name)
		if err != nil {
			t.Fatalf("create entry: %v", err)
		}
		if _, err := entry.Write([]byte(f.content)); err != nil {
			t.Fatalf("write entry: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return path
}

func openAuditArchive(t *testing.T) *auditcore.ZipArchive {
	t.Helper()
	archive, err := auditcore.OpenZipArchive(buildAuditZip(t))
	if err != nil {
		t.Fatalf("open archive: %v", err)
	}
	t.Cleanup(func() { _ = archive.Close() })
	return archive
}

func newAuditor(fake *fakeDify, store *supplement.RuntimeStore, policy *supplement.Policy) *Auditor {
	client := stream.New(fake.server.URL, "test-key")
	client.SetRetryTiming(time.Millisecond, time.Millisecond)
	return &Auditor{
		Stream:          client,
		Prompt:          &auditcore.PromptBuilder{},
		MethodService:   supplement.NewMethodService(),
		MethodBlocks:    auditcore.ArchiveMethodBlockSource{},
		SupplementStore: store,
		Policy:          policy,
	}
}

func baseCtx() *auditcore.AuditContext {
	return &auditcore.AuditContext{
		Language:   auditcore.LangGo,
		Type:       "路径穿越",
		Slink:      "Recv.Run",
		Stack:      "入口 → Recv.Run",
		CodeBlocks: "### Frame 1 [Sink] Recv.Run\n签名: go:mod/pkg#Recv.Run func() string",
	}
}

func baseOpts() Options {
	return Options{
		ProjectID: 7, DefectID: 100, SystemID: 1,
		UserID: "project-7",
		Inputs: map[string]any{"scene": "defect_audit"},
	}
}

type recordingReporter struct {
	mu        sync.Mutex
	phases    []string
	answers   strings.Builder
	cancelled bool
}

func (r *recordingReporter) OnPhase(phase string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.phases = append(r.phases, phase)
}
func (r *recordingReporter) OnThinkingDelta(string) {}
func (r *recordingReporter) OnAnswerDelta(delta string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answers.WriteString(delta)
}
func (r *recordingReporter) IsCancelled() bool { return r.cancelled }

func TestAuditOneFirstRoundTerminal(t *testing.T) {
	fake := newFakeDify(t, sse(`{"event":"message","answer":"{\"is_vulnerable\":\"存在漏洞\",\"status\":\"success\",\"fix_suggestions\":\"修一下\"}","conversation_id":"c1"}`))
	reporter := &recordingReporter{}
	result := newAuditor(fake, nil, nil).AuditOne(context.Background(),
		baseCtx(), nil, baseOpts(), reporter)

	if !result.OK {
		t.Fatalf("expected ok: %+v", result)
	}
	if result.Conclusion != auditcore.ConclusionVulnerable {
		t.Fatalf("conclusion mismatch: %q", result.Conclusion)
	}
	if result.DifyCalls != 1 || result.SupplementRounds != 0 || result.ConversationID != "c1" {
		t.Fatalf("meta mismatch: %+v", result)
	}
	// 首轮 prompt:模板 + 占位符替换 + 中立模板(Go 语言)
	prompt := fake.requestAt(t, 0)["query"].(string)
	if !strings.Contains(prompt, auditcore.TAINT_TRIAD_MARKER) ||
		!strings.Contains(prompt, "疑似漏洞类型：路径穿越") ||
		!strings.Contains(prompt, auditcore.LANG_NEUTRAL_TEMPLATE_MARKER) {
		t.Fatalf("prompt malformed (template/placeholders)\n%.300s", prompt)
	}
	if !strings.Contains(prompt, "### Frame 1 [Sink] Recv.Run") {
		t.Fatalf("code blocks missing in prompt:\n%.300s", prompt)
	}
	if !strings.Contains(prompt, "engineProofStatus: CANDIDATE") {
		t.Fatalf("evidence section missing:\n%.300s", prompt)
	}
	if fake.requestAt(t, 0)["inputs"].(map[string]any)["scene"] != "defect_audit" {
		t.Fatal("inputs must pass through")
	}
	if len(reporter.phases) != 1 || reporter.phases[0] != "dify" {
		t.Fatalf("phases mismatch: %v", reporter.phases)
	}
	if !strings.Contains(reporter.answers.String(), "存在漏洞") {
		t.Fatalf("answer delta missing: %q", reporter.answers.String())
	}
}

func TestAuditOneSupplementOuterLoop(t *testing.T) {
	fake := newFakeDify(t,
		sse(`{"event":"message","answer":"{\"is_vulnerable\":\"还不确定\",\"status\":\"processing\",\"need_more_information\":true,\"requested_methods\":[\"go:mod/pkg#Recv.Run func() string\"]}","conversation_id":"c2"}`),
		sse(`{"event":"message","answer":"{\"is_vulnerable\":\"存在漏洞\",\"status\":\"success\"}","conversation_id":"c2"}`),
	)
	ctx := baseCtx()
	ctx.ChainFrames = []*auditcore.CallChainFrame{{
		LogicalSignature: "go:mod/pkg#Recv.Run func() string",
		MethodName:       "Run",
		File:             "pkg/a.go",
		Line:             "5",
		Role:             auditcore.RoleSink,
	}}
	result := newAuditor(fake, nil, nil).AuditOne(context.Background(),
		ctx, openAuditArchive(t), baseOpts(), &recordingReporter{})

	if !result.OK || result.Conclusion != auditcore.ConclusionVulnerable {
		t.Fatalf("result mismatch: %+v", result)
	}
	if result.DifyCalls != 2 || result.SupplementRounds != 1 {
		t.Fatalf("meta mismatch: %+v", result)
	}
	// 再审 prompt:按需补充代码头 + 从归档提取的方法体 + 再审后缀
	second := fake.requestAt(t, 1)["query"].(string)
	if !strings.Contains(second, auditcore.DELTA_SUPPLEMENT_HEADER_PREFIX+"（第 1 轮）") {
		t.Fatalf("delta header missing:\n%.300s", second)
	}
	if !strings.Contains(second, "func (r *Recv) Run() string {") {
		t.Fatalf("supplemented method body missing:\n%.400s", second)
	}
	if !strings.Contains(second, "仅依据本轮新增代码更新三条件字段") {
		t.Fatalf("reaudit suffix missing:\n%.500s", second)
	}
	// 再审轮复用会话
	if fake.requestAt(t, 1)["conversation_id"] != "c2" {
		t.Fatalf("conversation reuse mismatch: %v", fake.requestAt(t, 1)["conversation_id"])
	}
}

func TestAuditOneGuidanceOnlyBreaksToReview(t *testing.T) {
	script := sse(`{"event":"message","answer":"{\"is_vulnerable\":\"还不确定\",\"status\":\"processing\",\"need_more_information\":true}"}`)
	fake := newFakeDify(t, script, script)
	result := newAuditor(fake, nil, nil).AuditOne(context.Background(),
		baseCtx(), nil, baseOpts(), &recordingReporter{})

	if !result.OK {
		t.Fatalf("expected guarded ok: %+v", result)
	}
	if result.Conclusion != auditcore.ConclusionNeedsReview {
		t.Fatalf("conclusion mismatch: %q", result.Conclusion)
	}
	if result.ReviewReason != ReasonModelUncertain {
		t.Fatalf("review reason mismatch: %q", result.ReviewReason)
	}
	if !strings.Contains(result.AnswerToSave, `"decision":"NEEDS_REVIEW"`) ||
		!strings.Contains(result.AnswerToSave, ReasonModelUncertain) {
		t.Fatalf("guarded answer malformed: %s", result.AnswerToSave)
	}
	if result.DifyCalls != 2 {
		t.Fatalf("expected 2 dify calls (guidance cap), got %d", result.DifyCalls)
	}
}

func TestAuditOneWorkflowFailure(t *testing.T) {
	fake := newFakeDify(t, sse(`{"event":"message","answer":"Dify 工作流执行失败：节点超时"}`))
	result := newAuditor(fake, nil, nil).AuditOne(context.Background(),
		baseCtx(), nil, baseOpts(), &recordingReporter{})
	if result.OK || result.ErrorCode != ErrAuditWorkflowFailed {
		t.Fatalf("expected workflow failure: %+v", result)
	}
	if !strings.Contains(result.ErrorMessage, "工作流执行失败") {
		t.Fatalf("error message mismatch: %q", result.ErrorMessage)
	}
}

func TestAuditOneEmptyResponse(t *testing.T) {
	fake := newFakeDify(t, sse(`{"event":"message_end","conversation_id":"c"}`))
	result := newAuditor(fake, nil, nil).AuditOne(context.Background(),
		baseCtx(), nil, baseOpts(), &recordingReporter{})
	if result.OK || result.ErrorCode != ErrAuditModelEmptyResponse {
		t.Fatalf("expected empty response failure: %+v", result)
	}
}

func TestAuditOneCancelled(t *testing.T) {
	fake := newFakeDify(t)
	reporter := &recordingReporter{cancelled: true}
	result := newAuditor(fake, nil, nil).AuditOne(context.Background(),
		baseCtx(), nil, baseOpts(), reporter)
	if result.OK || result.ErrorCode != ErrAuditCancelled {
		t.Fatalf("expected cancelled: %+v", result)
	}
	if fake.requestCount() != 0 {
		t.Fatal("cancelled audit must not call Dify")
	}
}

func TestAuditOneEvidenceGuardForcesReview(t *testing.T) {
	fake := newFakeDify(t, sse(`{"event":"message","answer":"{\"is_vulnerable\":\"不是漏洞\",\"status\":\"success\"}"}`))
	opts := baseOpts()
	opts.EvidenceGuardEnabled = true
	ctx := baseCtx() // Evidence nil → FINDING_EVIDENCE_MISSING
	result := newAuditor(fake, nil, nil).AuditOne(context.Background(),
		ctx, nil, opts, &recordingReporter{})
	if !result.OK || result.Conclusion != auditcore.ConclusionNeedsReview {
		t.Fatalf("guarded conclusion mismatch: %+v", result)
	}
	if result.ReviewReason != "FINDING_EVIDENCE_MISSING" {
		t.Fatalf("guard reason mismatch: %q", result.ReviewReason)
	}
	if !strings.Contains(result.AnswerToSave, "FINDING_EVIDENCE_MISSING") {
		t.Fatalf("guarded answer missing reason: %s", result.AnswerToSave)
	}
}

func TestAuditOneTimeout(t *testing.T) {
	fake := newFakeDify(t)
	fake.stall = true
	opts := baseOpts()
	opts.DifyTimeoutSeconds = 1
	result := newAuditor(fake, nil, nil).AuditOne(context.Background(),
		baseCtx(), nil, opts, &recordingReporter{})
	if result.OK || result.ErrorCode != ErrAuditTimeout {
		t.Fatalf("expected timeout: %+v", result)
	}
	if !strings.Contains(result.ErrorMessage, "模型响应超时（1 秒）") {
		t.Fatalf("timeout message mismatch: %q", result.ErrorMessage)
	}
}

func TestAuditTokenRegisteredWhenPolicyEnabled(t *testing.T) {
	fake := newFakeDify(t, sse(`{"event":"message","answer":"{\"is_vulnerable\":\"不是漏洞\",\"status\":\"success\"}","conversation_id":"cx"}`))
	reader := config.New(map[string]string{config.KeySupplementInDify: "true"}, nil, nil)
	store := supplement.NewRuntimeStore(supplement.NewTokenService(reader))
	policy := supplement.NewPolicy(reader)

	result := newAuditor(fake, store, policy).AuditOne(context.Background(),
		baseCtx(), nil, baseOpts(), &recordingReporter{})
	if !result.OK {
		t.Fatalf("expected ok: %+v", result)
	}
	inputs := fake.requestAt(t, 0)["inputs"].(map[string]any)
	token, _ := inputs["audit_token"].(string)
	if token == "" {
		t.Fatalf("audit_token must be injected into inputs: %v", inputs)
	}
	if store.Peek(token) != nil {
		t.Fatal("token must be removed after audit completes")
	}
}

func TestSelectVisibleAnswerChunkSemantics(t *testing.T) {
	if got := SelectVisibleAnswerChunk("node_started", "x", "", ""); got != "" {
		t.Fatalf("control event must drop answer: %q", got)
	}
	if got := SelectVisibleAnswerChunk("message", "hello", "", ""); got != "hello" {
		t.Fatalf("normal answer mismatch: %q", got)
	}
	if got := SelectVisibleAnswerChunk("message", "", "fallback", ""); got != "fallback" {
		t.Fatalf("message fallback mismatch: %q", got)
	}
	// workflow_finished 终态输出:重复与不连续都不吸收;延续前缀吸收后缀
	if got := SelectVisibleAnswerChunk("workflow_finished", "already", "", "already"); got != "" {
		t.Fatalf("duplicate terminal must be suppressed: %q", got)
	}
	if got := SelectVisibleAnswerChunk("workflow_finished", "prefix-suffix", "", "prefix"); got != "-suffix" {
		t.Fatalf("suffix continuation mismatch: %q", got)
	}
	if got := SelectVisibleAnswerChunk("workflow_finished", "unrelated", "", "accumulated"); got != "" {
		t.Fatalf("discontinuous terminal must be dropped: %q", got)
	}
	if got := SelectVisibleAnswerChunk("workflow_finished", "first", "", ""); got != "first" {
		t.Fatalf("empty accumulated must absorb terminal: %q", got)
	}
}

func TestBuildPromptMarkerConsistency(t *testing.T) {
	// 生成常量与手写 chunks.go 常量同源,内容必须一致
	if auditcore.EMPTY_REQUESTED_METHODS_GUIDANCE != auditcore.EmptyRequestedMethodsGuidance {
		t.Fatal("EMPTY guidance constants diverge between generated and handwritten")
	}
	if auditcore.DUPLICATE_REQUESTED_METHODS_GUIDANCE != auditcore.DuplicateRequestedMethodsGuidance {
		t.Fatal("DUPLICATE guidance constants diverge between generated and handwritten")
	}
	// 中立模板确实替换了 Java 特化段
	if strings.Contains(auditcore.LANG_NEUTRAL_TEMPLATE, auditcore.JAVA_REQUESTED_METHODS_SPEC) {
		t.Fatal("neutral template must not embed java requested-methods spec")
	}
	if !strings.Contains(auditcore.LANG_NEUTRAL_TEMPLATE, auditcore.TAINT_TRIAD_MARKER) {
		t.Fatal("neutral template must keep taint triad rules")
	}
}

func TestBuildDeltaPromptAndCharCap(t *testing.T) {
	prompt := auditcore.BuildDeltaSupplementPrompt(2, "BODY")
	if !strings.HasPrefix(prompt, "## 按需补充代码（第 2 轮）\nBODY\n\n") {
		t.Fatalf("delta prompt head mismatch: %q", prompt[:40])
	}
	if !strings.HasSuffix(prompt, auditcore.SUPPLEMENT_REAUDIT_SUFFIX) {
		t.Fatal("delta prompt must end with reaudit suffix")
	}

	long := strings.Repeat("字", 100)
	capped := auditcore.ApplySupplementCharCap(long, 10)
	if !strings.Contains(capped, "已达字符上限（10）") || len([]rune(capped)) < 10+20 {
		t.Fatalf("char cap mismatch: %q", capped)
	}
	if got := auditcore.ApplySupplementCharCap("short", 10); got != "short" {
		t.Fatalf("under-cap must stay unchanged: %q", got)
	}
}

func TestPromptBuilderEvidenceSections(t *testing.T) {
	ctx := baseCtx()
	ctx.PathCount = 2
	ctx.PathDetails = "路径1: a→b; 路径2: a→c"
	ctx.UnresolvedRelatedMethods = []string{"go:mod/pkg#Helper.Do func()"}
	ctx.RequestSkillSections = []string{"- 注入类技能段"}
	ctx.Evidence = &auditcore.EvidenceContext{Available: true, EvidenceComplete: false, DegradationReason: "TAINT_BREAK"}
	prompt := (&auditcore.PromptBuilder{}).BuildPrompt(ctx)
	// DegradationReason 只进护栏原因,不进提示词(与 Java 一致);FormattedEvidence
	// 为空时回落 CANDIDATE 证据块
	for _, want := range []string{
		"以上路径属于同一个 SAST 问题点",
		"engineProofStatus: CANDIDATE",
		"unresolvedRelatedMethods:",
		"go:mod/pkg#Helper.Do func()",
		"## 专项审计增强（按漏洞类型命中）",
		"missingRequiredCode: false",
		auditcore.EVIDENCE_AWARE_MARKER,
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt missing %q", want)
		}
	}
}
