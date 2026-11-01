package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"com.codeaudit/go-analysis-worker/internal/analyzer"
	"com.codeaudit/go-analysis-worker/internal/astdump"
	"com.codeaudit/go-analysis-worker/internal/model"
	"com.codeaudit/go-analysis-worker/internal/symbolnav"
)

const (
	runsPath         = "/worker/v1/analysis-runs"
	astDumpPath      = "/worker/v1/ast-dump"
	symbolAtPath     = "/worker/v1/symbol-at"
	capabilitiesPath = "/worker/v1/capabilities"
	authHeaderName   = "X-Worker-Token"
)

// GO-017 运行记录治理默认值（环境变量可覆盖）：
// 终态任务保留 TTL 与最大保留条数，防止长期运行内存持续增长。
const (
	defaultRunTTLSecs   = 1800
	defaultMaxRuns      = 256
	maxTombstones       = 4096
	janitorIntervalSecs = 30
	// ast-dump 默认并发闸：同步轻量端点，防滥用即可，不与 analysis-runs 槽位共享。
	defaultAstDumpConcurrency = 4
	// ast-dump 请求体上限：512 KiB 源码 + JSON 转义与字段名余量。
	maxAstDumpBodyBytes = astdump.MaxSourceBytes*2 + 64*1024
	// symbol-at 与 ast-dump 同为单文件同步解析：共用并发闸，请求体仅多 offset 字段余量。
	maxSymbolAtBodyBytes = symbolnav.MaxSourceBytes*2 + 8*1024
	// worker 日志通道：每 run 环形缓冲上限（行数 + 字节，丢头保尾）。
	runLogMaxLines = 2000
	runLogMaxBytes = 256 * 1024
)

type Server struct {
	analyzer analyzer.Analyzer
	token    string
	slots    chan struct{}
	queueCap int
	// dumpSlots 为 ast-dump 独立并发闸（满时直接 409，不排队）。
	dumpSlots chan struct{}
	mu        sync.RWMutex
	runs      map[string]*run
	// expired 已按 TTL 清理的 runID 墓碑（有界环形），用于区分
	// "任务不存在" 与 "任务已被清理"（GO-017）。
	expired   map[string]time.Time
	expiredMu sync.Mutex
	ttl       time.Duration
	maxRuns   int
	stop      chan struct{}
	stopOnce  sync.Once
	// journalPath 运行前写日志（write-ahead）：崩溃重启后据此区分"从未存在"（404）
	// 与"崩溃时在途"（合成 FAILED 终态），调度端不再拿到不可解释的 404
	// （线上事故：worker 栈溢出崩溃→重启→轮询 404 NOT_FOUND→静默降级）。
	journalPath string
	// lostRuns 上次进程崩溃时在途、重启后无法恢复状态的 runID → 发现时间。
	lostRuns map[string]time.Time
}

type run struct {
	request   model.AnalysisRequest
	status    model.AnalysisStatus
	result    *model.AnalysisResult
	cancel    context.CancelFunc
	submitted time.Time
	started   time.Time
	completed time.Time
	// worker 日志通道：环形缓冲（行数+字节双上限，丢头保尾）
	logs         []string
	logBytes     int
	logTruncated bool
}

func New(engine analyzer.Analyzer) *Server {
	return NewWithConfig(engine, os.Getenv("GO_ANALYSIS_WORKER_ADMIN_TOKEN"),
		envInt("GO_ANALYSIS_WORKER_MAX_CONCURRENT_RUNS", 2),
		envInt("GO_ANALYSIS_WORKER_QUEUE_CAPACITY", 64))
}

func NewWithToken(engine analyzer.Analyzer, token string) *Server {
	return NewWithConfig(engine, token, 2, 64)
}

func NewWithConfig(engine analyzer.Analyzer, token string, maxConcurrent, queueCapacity int) *Server {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	if queueCapacity < 0 {
		queueCapacity = 0
	}
	ttl := time.Duration(envPositive("GO_ANALYSIS_WORKER_RUN_TTL_SECONDS", defaultRunTTLSecs)) * time.Second
	maxRuns := envPositive("GO_ANALYSIS_WORKER_MAX_RETAINED_RUNS", defaultMaxRuns)
	dumpConcurrency := envPositive("GO_ANALYSIS_WORKER_AST_DUMP_CONCURRENCY", defaultAstDumpConcurrency)
	server := &Server{
		analyzer:    engine,
		token:       strings.TrimSpace(token),
		slots:       make(chan struct{}, maxConcurrent),
		dumpSlots:   make(chan struct{}, dumpConcurrency),
		queueCap:    queueCapacity,
		runs:        make(map[string]*run),
		expired:     make(map[string]time.Time),
		ttl:         ttl,
		maxRuns:     maxRuns,
		stop:        make(chan struct{}),
		journalPath: runJournalPathFromEnv(),
		lostRuns:    make(map[string]time.Time),
	}
	server.loadJournal()
	go server.janitor()
	return server
}

// runJournalPathFromEnv 运行日志路径（默认临时目录；设为 "off" 关闭崩溃恢复）。
func runJournalPathFromEnv() string {
	if value := strings.TrimSpace(os.Getenv("GO_ANALYSIS_WORKER_RUN_JOURNAL")); value != "" {
		if strings.EqualFold(value, "off") {
			return ""
		}
		return value
	}
	return filepath.Join(os.TempDir(), "go-analysis-worker-runs.journal")
}

// loadJournal 启动时读回上次崩溃时在途的 run（"A <id>" 行），记入 lostRuns 并
// 重置日志文件。后续对这些 run 的状态查询合成 FAILED 终态（含丢失原因）。
func (s *Server) loadJournal() {
	if s.journalPath == "" {
		return
	}
	data, err := os.ReadFile(s.journalPath)
	if err != nil {
		return // 首次启动无文件，正常
	}
	now := time.Now().UTC()
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "A" {
			s.lostRuns[fields[1]] = now
		}
	}
	// 已消费，重置（本进程内 submit/终态会全量重写）
	_ = os.WriteFile(s.journalPath, nil, 0o600)
	if len(s.lostRuns) > 0 {
		ids := make([]string, 0, len(s.lostRuns))
		for id := range s.lostRuns {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		log.Printf("run journal: %d 个在途运行因进程重启丢失（状态查询将以 FAILED 应答）: %s",
			len(ids), strings.Join(ids, ","))
	}
}

// journalSyncLocked 全量重写运行日志为当前在途（非终态）run 集合。
// 调用点：submit 受理与任何终态迁移（须持有 s.mu）。集合 ≤ 并发+队列容量，重写成本可忽略。
func (s *Server) journalSyncLocked() {
	if s.journalPath == "" {
		return
	}
	var buf bytes.Buffer
	ids := make([]string, 0, len(s.runs))
	for id, current := range s.runs {
		if !current.status.State.IsTerminal() {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		buf.WriteString("A " + id + "\n")
	}
	_ = os.WriteFile(s.journalPath, buf.Bytes(), 0o600)
}

// lostRunAt 崩溃丢失的 runID → 发现时间。
func (s *Server) lostRunAt(id string) (time.Time, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	at, ok := s.lostRuns[id]
	return at, ok
}

// Stop 终止后台清理协程（测试与优雅退出用）。
func (s *Server) Stop() {
	s.stopOnce.Do(func() { close(s.stop) })
}

// LoadSnapshot returns maxConcurrency, activeRuns, queueDepth for heartbeat.
func (s *Server) LoadSnapshot() (maxConcurrency, activeRuns, queueDepth int) {
	maxConcurrency = cap(s.slots)
	activeRuns = maxConcurrency - len(s.slots)
	if activeRuns < 0 {
		activeRuns = 0
	}
	return maxConcurrency, activeRuns, 0
}

// janitor 周期清理终态任务（GO-017）：超 TTL 或超容量时删除运行记录并留墓碑。
func (s *Server) janitor() {
	ticker := time.NewTicker(janitorIntervalSecs * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			s.sweep(time.Now())
		}
	}
}

// sweep 清理一轮：删除 completed/failed/cancelled 且完成时间早于 now-TTL 的任务；
// 若终态任务总数仍超容量，按完成时间从旧到新继续淘汰。
func (s *Server) sweep(now time.Time) {
	type eviction struct {
		id        string
		completed time.Time
	}
	s.mu.Lock()
	var evictions []eviction
	terminal := 0
	var withinTTL []eviction
	for id, current := range s.runs {
		if !current.status.State.IsTerminal() {
			continue
		}
		terminal++
		completed := current.completed
		if completed.IsZero() {
			completed = current.submitted
		}
		if now.Sub(completed) > s.ttl {
			evictions = append(evictions, eviction{id, completed})
		} else {
			withinTTL = append(withinTTL, eviction{id, completed})
		}
	}
	// 容量淘汰：TTL 之外再按最旧淘汰至容量内。
	if overflow := terminal - len(evictions) - s.maxRuns; overflow > 0 {
		sort.Slice(withinTTL, func(i, j int) bool { return withinTTL[i].completed.Before(withinTTL[j].completed) })
		for index := 0; index < overflow && index < len(withinTTL); index++ {
			evictions = append(evictions, withinTTL[index])
		}
	}
	for _, item := range evictions {
		delete(s.runs, item.id)
	}
	for id, foundAt := range s.lostRuns {
		if now.Sub(foundAt) > s.ttl {
			delete(s.lostRuns, id)
		}
	}
	s.mu.Unlock()
	for _, item := range evictions {
		s.markExpired(item.id, now)
	}
}

// markExpired 记录清理墓碑（有界：超限按最旧淘汰）。
func (s *Server) markExpired(id string, now time.Time) {
	s.expiredMu.Lock()
	defer s.expiredMu.Unlock()
	if len(s.expired) >= maxTombstones {
		oldestID := ""
		var oldest time.Time
		for existing, at := range s.expired {
			if oldestID == "" || at.Before(oldest) {
				oldestID, oldest = existing, at
			}
		}
		delete(s.expired, oldestID)
	}
	s.expired[id] = now
}

func (s *Server) expiredAt(id string) (time.Time, bool) {
	s.expiredMu.Lock()
	defer s.expiredMu.Unlock()
	at, ok := s.expired[id]
	return at, ok
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.health)
	mux.HandleFunc(runsPath, s.handleRuns)
	mux.HandleFunc(runsPath+"/", s.handleRun)
	mux.HandleFunc(astDumpPath, s.handleAstDump)
	mux.HandleFunc(symbolAtPath, s.handleSymbolAt)
	mux.HandleFunc(capabilitiesPath, s.handleCapabilities)
	return mux
}

func (s *Server) health(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		methodNotAllowed(writer)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]string{"status": "ok", "engine": "GO_DEEP"})
}

// handleCapabilities 处理 GET /worker/v1/capabilities：声明本进程内交互/分析能力位。
// 不含 Server 侧 callgraph.file.read（Neo4j 图读）。
func (s *Server) handleCapabilities(writer http.ResponseWriter, request *http.Request) {
	if !s.authorized(request) {
		writeError(writer, errCodeUnauthorized, "unauthorized")
		return
	}
	if request.Method != http.MethodGet {
		methodNotAllowed(writer)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{
		"contractVersion": "worker-v1",
		"engine":          "GO_DEEP",
		"language":        "go",
		// auditDialect：机器契约（签名方言/补码围栏），禁止携带 languageSpec 全文。
		"auditDialect": map[string]any{
			"language":          "go",
			"engine":            "GO_DEEP",
			"engineVersion":     analyzer.AnalyzerVersion,
			"signatureDialect":  "go-logical-v1",
			"supplementFence":   "go",
			"logicalIdPrefix":   "go:",
		},
		"capabilities": []map[string]any{
			{
				"id":     "ast.dump",
				"method": "POST",
				"path":   astDumpPath,
				"sync":   true,
			},
			{
				"id":     "symbol.at",
				"method": "POST",
				"path":   symbolAtPath,
				"sync":   true,
			},
			{
				"id":     "analysis.runs",
				"method": "POST",
				"path":   runsPath,
				"sync":   false,
			},
		},
	})
}

func (s *Server) handleRuns(writer http.ResponseWriter, request *http.Request) {
	if !s.authorized(request) {
		writeError(writer, errCodeUnauthorized, "unauthorized")
		return
	}
	if request.Method != http.MethodPost {
		methodNotAllowed(writer)
		return
	}
	defer request.Body.Close()
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, 10*1024*1024))
	decoder.DisallowUnknownFields()
	var input model.AnalysisRequest
	if err := decoder.Decode(&input); err != nil {
		writeError(writer, errCodeValidationFailed, "invalid analysis request: "+err.Error())
		return
	}
	// GO-001：artifactPath 与 inlineTextArtifacts 至少其一即可提交；
	// 仅内联样例（规则试跑）不再被 HTTP 层拒绝，Analyze 侧负责校验两者皆空的情况。
	if strings.TrimSpace(input.ArtifactPath) == "" && !hasInlineArtifacts(input.AnalyzerOptions) {
		writeError(writer, errCodeValidationFailed, "artifactPath is required")
		return
	}
	if strings.TrimSpace(input.AnalysisRunID) == "" {
		input.AnalysisRunID = newRunID()
	}
	input.Engine = defaultString(input.Engine, "GO_DEEP")
	input.Language = defaultString(input.Language, "go")
	handle, err := s.submit(input)
	if err != nil {
		switch {
		case errors.Is(err, errQueueFull):
			writeError(writer, errCodeResourceBusy, err.Error())
		case errors.Is(err, errRunExists):
			writeError(writer, errCodeConflict, err.Error())
		default:
			writeError(writer, errCodeInternal, "analysis submit failed")
		}
		return
	}
	writeJSON(writer, http.StatusAccepted, handle)
}

func (s *Server) handleRun(writer http.ResponseWriter, request *http.Request) {
	if !s.authorized(request) {
		writeError(writer, errCodeUnauthorized, "unauthorized")
		return
	}
	remaining := strings.TrimPrefix(request.URL.Path, runsPath+"/")
	parts := strings.Split(strings.Trim(remaining, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(writer, errCodeNotFound, "analysis run not found")
		return
	}
	runID := parts[0]
	if len(parts) == 1 && request.Method == http.MethodGet {
		s.status(writer, runID)
		return
	}
	if len(parts) == 2 && parts[1] == "result" && request.Method == http.MethodGet {
		s.result(writer, runID)
		return
	}
	if len(parts) == 2 && parts[1] == "cancel" && request.Method == http.MethodPost {
		s.cancel(writer, runID)
		return
	}
	// worker 日志通道（fail-closed：GO_ANALYSIS_WORKER_ADMIN_TOKEN 未配置时一律 401）
	if len(parts) == 2 && parts[1] == "logs" && request.Method == http.MethodGet {
		s.logs(writer, request, runID)
		return
	}
	methodNotAllowed(writer)
}

func (s *Server) logs(writer http.ResponseWriter, request *http.Request, runID string) {
	if s.token == "" {
		writeError(writer, errCodeUnauthorized,
			"GO_ANALYSIS_WORKER_ADMIN_TOKEN 未配置，logs 端点拒绝服务")
		return
	}
	tail := 500
	if raw := request.URL.Query().Get("tail"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil {
			tail = parsed
		}
	}
	if tail < 1 {
		tail = 1
	}
	if tail > 5000 {
		tail = 5000
	}
	lines, truncated, found := s.logTail(runID, tail)
	if !found {
		writeError(writer, errCodeNotFound, "analysis run not found")
		return
	}
	state := "UNKNOWN"
	s.mu.RLock()
	if current := s.runs[runID]; current != nil {
		state = string(current.status.State)
	}
	s.mu.RUnlock()
	writer.Header().Set("Content-Type", "text/plain; charset=utf-8")
	writer.WriteHeader(http.StatusOK)
	fmt.Fprintf(writer, "# 引擎=GO_DEEP 来源=worker 状态=%s 已截断=%t 行数=%d\n",
		state, truncated, len(lines))
	for _, line := range lines {
		fmt.Fprintln(writer, line)
	}
}

// handleAstDump 处理 POST /worker/v1/ast-dump：同步导出单文件 go/ast 文本。
// 源码语法错误走 200 + parseError=true；仅请求体层面问题（鉴权/方法/超限/缺字段/坏 JSON）走 HTTP 错误体。
func (s *Server) handleAstDump(writer http.ResponseWriter, request *http.Request) {
	if !s.authorized(request) {
		writeError(writer, errCodeUnauthorized, "unauthorized")
		return
	}
	if request.Method != http.MethodPost {
		methodNotAllowed(writer)
		return
	}
	defer request.Body.Close()
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, maxAstDumpBodyBytes))
	decoder.DisallowUnknownFields()
	var input astdump.Request
	if err := decoder.Decode(&input); err != nil {
		writeError(writer, errCodeValidationFailed, "invalid ast-dump request: "+err.Error())
		return
	}
	if strings.TrimSpace(input.EntryName) == "" {
		writeError(writer, errCodeValidationFailed, "entryName is required")
		return
	}
	if input.SourceText == "" {
		writeError(writer, errCodeValidationFailed, "sourceText is required")
		return
	}
	if len(input.SourceText) > astdump.MaxSourceBytes {
		writeError(writer, errCodeValidationFailed,
			"sourceText exceeds limit: 524288 bytes")
		return
	}
	if !astdump.SupportedMode(input.Mode) {
		writeError(writer, errCodeValidationFailed, "unsupported mode: "+input.Mode)
		return
	}
	// 独立并发闸：满时直接拒绝（retryable），不排队也不占 analysis-runs 槽位。
	select {
	case s.dumpSlots <- struct{}{}:
		defer func() { <-s.dumpSlots }()
	default:
		writeError(writer, errCodeResourceBusy, "ast-dump concurrency limit reached")
		return
	}
	writeJSON(writer, http.StatusOK, astdump.Dump(input))
}

// handleSymbolAt 处理 POST /worker/v1/symbol-at：定位偏移处标识符（语法级）。
// 与 ast-dump 同一并发闸；偏移越界 / 语法错误按 200 + Found=false 带内返回。
func (s *Server) handleSymbolAt(writer http.ResponseWriter, request *http.Request) {
	if !s.authorized(request) {
		writeError(writer, errCodeUnauthorized, "unauthorized")
		return
	}
	if request.Method != http.MethodPost {
		methodNotAllowed(writer)
		return
	}
	defer request.Body.Close()
	decoder := json.NewDecoder(http.MaxBytesReader(writer, request.Body, maxSymbolAtBodyBytes))
	decoder.DisallowUnknownFields()
	var input symbolnav.Request
	if err := decoder.Decode(&input); err != nil {
		writeError(writer, errCodeValidationFailed, "invalid symbol-at request: "+err.Error())
		return
	}
	if strings.TrimSpace(input.EntryName) == "" {
		writeError(writer, errCodeValidationFailed, "entryName is required")
		return
	}
	if input.SourceText == "" {
		writeError(writer, errCodeValidationFailed, "sourceText is required")
		return
	}
	if len(input.SourceText) > symbolnav.MaxSourceBytes {
		writeError(writer, errCodeValidationFailed, "sourceText exceeds limit: 524288 bytes")
		return
	}
	select {
	case s.dumpSlots <- struct{}{}:
		defer func() { <-s.dumpSlots }()
	default:
		writeError(writer, errCodeResourceBusy, "symbol-at concurrency limit reached")
		return
	}
	writeJSON(writer, http.StatusOK, symbolnav.Resolve(input))
}

// 提交失败的两类确定性原因（handleRuns 映射为 worker-v1 错误码）。
var (
	errRunExists = errors.New("analysisRunId already exists")
	errQueueFull = errors.New("worker queue is full")
)

func (s *Server) submit(request model.AnalysisRequest) (model.AnalysisHandle, error) {
	s.mu.Lock()
	if _, exists := s.runs[request.AnalysisRunID]; exists {
		s.mu.Unlock()
		return model.AnalysisHandle{}, errRunExists
	}
	if s.pendingCountLocked() >= cap(s.slots)+s.queueCap {
		s.mu.Unlock()
		return model.AnalysisHandle{}, errQueueFull
	}
	now := time.Now().UTC()
	ctx, cancel := context.WithCancel(context.Background())
	current := &run{
		request:   request,
		cancel:    cancel,
		submitted: now,
		status: statusFor(request, model.StateQueued, 5, "QUEUED",
			"worker queued", now, time.Time{}, time.Time{}),
	}
	s.runs[request.AnalysisRunID] = current
	s.journalSyncLocked()
	s.mu.Unlock()
	s.appendLog(request.AnalysisRunID, "运行已受理 制品="+request.ArtifactPath+
		" 内联制品="+strconv.FormatBool(hasInlineArtifacts(request.AnalyzerOptions)))
	go s.execute(ctx, request.AnalysisRunID)
	return model.AnalysisHandle{
		AnalysisRunID: request.AnalysisRunID, Engine: request.Engine, State: model.StateQueued,
		RequestedEngine: request.Engine, EffectiveEngine: request.Engine,
	}, nil
}

func (s *Server) execute(ctx context.Context, runID string) {
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-s.slots }()
	s.mu.Lock()
	current := s.runs[runID]
	if current == nil || current.status.State == model.StateCancelled {
		s.mu.Unlock()
		return
	}
	current.started = time.Now().UTC()
	current.status = statusFor(current.request, model.StateRunning, 20, "ANALYZING",
		"worker analyzing Go source", current.submitted, current.started, time.Time{})
	request := current.request
	s.mu.Unlock()
	s.appendLog(runID, "开始分析")

	result, err := s.analyzer.Analyze(ctx, request)
	s.mu.Lock()
	defer s.mu.Unlock()
	current = s.runs[runID]
	if current == nil || current.status.State == model.StateCancelled || errors.Is(err, context.Canceled) {
		return
	}
	current.completed = time.Now().UTC()
	if err != nil {
		current.status = statusFor(request, model.StateFailed, 100, "FAILED", err.Error(),
			current.submitted, current.started, current.completed)
		appendLogLocked(current, "分析失败："+err.Error())
		s.journalSyncLocked()
		return
	}
	current.result = result
	current.status = statusFor(request, model.StateCompleted, 100, "COMPLETED", "",
		current.submitted, current.started, current.completed)
	current.status.Completeness = result.Completeness
	current.status.Metrics = &result.Metrics
	current.status.Warnings = result.Warnings
	appendLogLocked(current, "分析完成 完整度="+result.Completeness)
	s.journalSyncLocked()
	current.status.EffectiveEngine = defaultString(result.EffectiveEngine, request.Engine)
	current.status.Engine = current.status.EffectiveEngine
}

func (s *Server) status(writer http.ResponseWriter, runID string) {
	s.mu.RLock()
	current := s.runs[runID]
	s.mu.RUnlock()
	if current == nil {
		if lostAt, lost := s.lostRunAt(runID); lost {
			// 崩溃丢失的 run：合成 FAILED 终态（可解释、带原因），替代裸 404——
			// 调度端据此走正常失败路径（落盘+回落），不再出现 NOT_FOUND 静默降级。
			request := model.AnalysisRequest{AnalysisRunID: runID}
			writeJSON(writer, http.StatusOK, statusFor(request, model.StateFailed, 100, "FAILED",
				"worker 进程重启，运行状态丢失（崩溃时在途）", lostAt, lostAt, lostAt))
			return
		}
		s.writeMissingRun(writer, runID)
		return
	}
	writeJSON(writer, http.StatusOK, current.status)
}

func (s *Server) result(writer http.ResponseWriter, runID string) {
	s.mu.RLock()
	current := s.runs[runID]
	s.mu.RUnlock()
	if current == nil {
		s.writeMissingRun(writer, runID)
		return
	}
	if current.status.State != model.StateCompleted || current.result == nil {
		state := current.status.State
		writeError(writer, errCodeResultNotReady, "analysis result is not available; state="+string(state))
		return
	}
	result := current.result
	writeJSON(writer, http.StatusOK, result)
}

// writeMissingRun 区分"任务不存在"（404）与"任务已按 TTL 清理"（410，GO-017）。
func (s *Server) writeMissingRun(writer http.ResponseWriter, runID string) {
	if at, expired := s.expiredAt(runID); expired {
		writeError(writer, errCodeResultExpired,
			"analysis run expired and was cleaned up at "+at.UTC().Format(time.RFC3339))
		return
	}
	writeError(writer, errCodeNotFound, "analysis run not found")
}

// hasInlineArtifacts 判断 analyzerOptions 是否携带非空 inlineTextArtifacts。
func hasInlineArtifacts(options map[string]any) bool {
	entries, ok := options["inlineTextArtifacts"].([]any)
	return ok && len(entries) > 0
}

func (s *Server) cancel(writer http.ResponseWriter, runID string) {
	s.mu.Lock()
	current := s.runs[runID]
	if current == nil {
		s.mu.Unlock()
		writeError(writer, errCodeNotFound, "analysis run not found")
		return
	}
	if current.cancel != nil {
		current.cancel()
	}
	current.completed = time.Now().UTC()
	current.result = nil
	current.status = statusFor(current.request, model.StateCancelled, current.status.ProgressPercent,
		"CANCELLED", "worker cancellation requested", current.submitted, current.started, current.completed)
	s.mu.Unlock()
	writer.WriteHeader(http.StatusNoContent)
}

func (s *Server) authorized(request *http.Request) bool {
	if s.token == "" {
		return true
	}
	provided := request.Header.Get(authHeaderName)
	return subtle.ConstantTimeCompare([]byte(provided), []byte(s.token)) == 1
}

// appendLog 追加一行 run 日志（时间戳前缀；超限丢头部保尾部）。
func (s *Server) appendLog(runID, line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if current := s.runs[runID]; current != nil {
		appendLogLocked(current, line)
	}
}

// appendLogLocked 在已持有 s.mu 时追加（execute 终态段落内直接调用，避免重入死锁）。
// 同步镜像到 stdout：容器/进程日志里保留 run 生命周期痕迹（此前仅在内存环形缓冲，
// worker 崩溃重启即失忆，排障时无从得知崩溃时在扫哪个制品）。
func appendLogLocked(current *run, line string) {
	stamped := "[" + time.Now().UTC().Format("15:04:05.000") + "] [" + current.request.AnalysisRunID + "] " + line
	log.Print(stamped)
	current.logs = append(current.logs, stamped)
	current.logBytes += len(stamped)
	for (len(current.logs) > runLogMaxLines || current.logBytes > runLogMaxBytes) && len(current.logs) > 1 {
		current.logBytes -= len(current.logs[0])
		current.logs = current.logs[1:]
		current.logTruncated = true
	}
}

// logTail 返回 run 日志尾部行（找不到 run 返回 found=false）。
func (s *Server) logTail(runID string, maxLines int) (lines []string, truncated, found bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	current := s.runs[runID]
	if current == nil {
		return nil, false, false
	}
	take := maxLines
	if take > len(current.logs) {
		take = len(current.logs)
	}
	if take < 0 {
		take = 0
	}
	return append([]string(nil), current.logs[len(current.logs)-take:]...), current.logTruncated, true
}

func (s *Server) pendingCountLocked() int {
	count := 0
	for _, current := range s.runs {
		if current.status.State == model.StateQueued || current.status.State == model.StateRunning {
			count++
		}
	}
	return count
}

func statusFor(
	request model.AnalysisRequest,
	state model.AnalysisState,
	progress int,
	stage string,
	message string,
	submitted, started, completed time.Time,
) model.AnalysisStatus {
	return model.AnalysisStatus{
		AnalysisRunID: request.AnalysisRunID, Engine: request.Engine, State: state,
		ProgressPercent: progress, Stage: stage, Message: message,
		RequestedEngine: request.Engine, EffectiveEngine: request.Engine,
		SubmittedAt: timestamp(submitted), StartedAt: timestamp(started), CompletedAt: timestamp(completed),
	}
}

func timestamp(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.Format(time.RFC3339Nano)
}

func newRunID() string {
	var data [12]byte
	if _, err := rand.Read(data[:]); err == nil {
		return "go-" + hex.EncodeToString(data[:])
	}
	return "go-" + strconvFormat(time.Now().UnixNano())
}

func strconvFormat(value int64) string {
	const digits = "0123456789"
	if value == 0 {
		return "0"
	}
	var output [32]byte
	index := len(output)
	for value > 0 {
		index--
		output[index] = digits[value%10]
		value /= 10
	}
	return string(output[index:])
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func methodNotAllowed(writer http.ResponseWriter) {
	writeError(writer, errCodeMethodNotAllowed, "method not allowed")
}

func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func envInt(key string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	var parsed int
	for _, char := range value {
		if char < '0' || char > '9' {
			return fallback
		}
		parsed = parsed*10 + int(char-'0')
		if parsed > 100000 {
			return fallback
		}
	}
	return parsed
}

// envPositive 正整数环境变量（≤0 或非法回退默认值）。
func envPositive(key string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	parsed := 0
	for _, char := range value {
		if char < '0' || char > '9' {
			return fallback
		}
		parsed = parsed*10 + int(char-'0')
	}
	if parsed <= 0 {
		return fallback
	}
	return parsed
}
