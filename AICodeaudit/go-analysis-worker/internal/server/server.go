package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"com.codeaudit/go-analysis-worker/internal/analyzer"
	"com.codeaudit/go-analysis-worker/internal/model"
)

const (
	runsPath       = "/worker/v1/analysis-runs"
	authHeaderName = "X-Worker-Token"
)

type Server struct {
	analyzer analyzer.Analyzer
	token    string
	slots    chan struct{}
	queueCap int
	mu       sync.RWMutex
	runs     map[string]*run
}

type run struct {
	request   model.AnalysisRequest
	status    model.AnalysisStatus
	result    *model.AnalysisResult
	cancel    context.CancelFunc
	submitted time.Time
	started   time.Time
	completed time.Time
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
	return &Server{
		analyzer: engine,
		token:    strings.TrimSpace(token),
		slots:    make(chan struct{}, maxConcurrent),
		queueCap: queueCapacity,
		runs:     make(map[string]*run),
	}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.health)
	mux.HandleFunc(runsPath, s.handleRuns)
	mux.HandleFunc(runsPath+"/", s.handleRun)
	return mux
}

func (s *Server) health(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		methodNotAllowed(writer)
		return
	}
	writeJSON(writer, http.StatusOK, map[string]string{"status": "ok", "engine": "GO_DEEP"})
}

func (s *Server) handleRuns(writer http.ResponseWriter, request *http.Request) {
	if !s.authorized(request) {
		writeError(writer, http.StatusUnauthorized, "unauthorized")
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
		writeError(writer, http.StatusBadRequest, "invalid analysis request: "+err.Error())
		return
	}
	if strings.TrimSpace(input.ArtifactPath) == "" {
		writeError(writer, http.StatusBadRequest, "artifactPath is required")
		return
	}
	if strings.TrimSpace(input.AnalysisRunID) == "" {
		input.AnalysisRunID = newRunID()
	}
	input.Engine = defaultString(input.Engine, "GO_DEEP")
	input.Language = defaultString(input.Language, "go")
	handle, err := s.submit(input)
	if err != nil {
		writeError(writer, http.StatusConflict, err.Error())
		return
	}
	writeJSON(writer, http.StatusAccepted, handle)
}

func (s *Server) handleRun(writer http.ResponseWriter, request *http.Request) {
	if !s.authorized(request) {
		writeError(writer, http.StatusUnauthorized, "unauthorized")
		return
	}
	remaining := strings.TrimPrefix(request.URL.Path, runsPath+"/")
	parts := strings.Split(strings.Trim(remaining, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(writer, http.StatusNotFound, "analysis run not found")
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
	methodNotAllowed(writer)
}

func (s *Server) submit(request model.AnalysisRequest) (model.AnalysisHandle, error) {
	s.mu.Lock()
	if _, exists := s.runs[request.AnalysisRunID]; exists {
		s.mu.Unlock()
		return model.AnalysisHandle{}, errors.New("analysisRunId already exists")
	}
	if s.pendingCountLocked() >= cap(s.slots)+s.queueCap {
		s.mu.Unlock()
		return model.AnalysisHandle{}, errors.New("worker queue is full")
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
	s.mu.Unlock()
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
		return
	}
	current.result = result
	current.status = statusFor(request, model.StateCompleted, 100, "COMPLETED", "",
		current.submitted, current.started, current.completed)
	current.status.Completeness = result.Completeness
	current.status.Metrics = &result.Metrics
	current.status.Warnings = result.Warnings
	current.status.EffectiveEngine = defaultString(result.EffectiveEngine, request.Engine)
	current.status.Engine = current.status.EffectiveEngine
}

func (s *Server) status(writer http.ResponseWriter, runID string) {
	s.mu.RLock()
	current := s.runs[runID]
	if current == nil {
		s.mu.RUnlock()
		writeError(writer, http.StatusNotFound, "analysis run not found")
		return
	}
	status := current.status
	s.mu.RUnlock()
	writeJSON(writer, http.StatusOK, status)
}

func (s *Server) result(writer http.ResponseWriter, runID string) {
	s.mu.RLock()
	current := s.runs[runID]
	if current == nil {
		s.mu.RUnlock()
		writeError(writer, http.StatusNotFound, "analysis run not found")
		return
	}
	if current.status.State != model.StateCompleted || current.result == nil {
		state := current.status.State
		s.mu.RUnlock()
		writeError(writer, http.StatusConflict, "analysis result is not available; state="+string(state))
		return
	}
	result := current.result
	s.mu.RUnlock()
	writeJSON(writer, http.StatusOK, result)
}

func (s *Server) cancel(writer http.ResponseWriter, runID string) {
	s.mu.Lock()
	current := s.runs[runID]
	if current == nil {
		s.mu.Unlock()
		writeError(writer, http.StatusNotFound, "analysis run not found")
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
	return s.token == "" || request.Header.Get(authHeaderName) == s.token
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

func writeError(writer http.ResponseWriter, status int, message string) {
	writeJSON(writer, status, map[string]string{"error": message})
}

func methodNotAllowed(writer http.ResponseWriter) {
	writeError(writer, http.StatusMethodNotAllowed, "method not allowed")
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
