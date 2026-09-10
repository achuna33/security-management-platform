package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"com.codeaudit/go-analysis-worker/internal/analyzer"
	"com.codeaudit/go-analysis-worker/internal/model"
)

// GO-001：仅内联样例（无 artifactPath）的提交必须被接受，
// 规则试跑链路不再收到 `artifactPath is required` 400。
func TestSubmitWithInlineArtifactsOnlyIsAccepted(t *testing.T) {
	server := NewWithToken(analyzer.New(), "secret")
	defer server.Stop()
	httpServer := httptest.NewServer(server.Routes())
	defer httpServer.Close()

	payload := `{
		"analysisRunId": "inline-preview",
		"engine": "GO_DEEP",
		"language": "go",
		"analyzerOptions": {
			"inlineTextArtifacts": [
				{"path": "Preview.go", "content": "package main\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\nfunc Handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {\n\t_, _ = db.Query(r.FormValue(\"q\"))\n}\n"}
			]
		}
	}`
	response, err := postWithToken(httpServer.URL+"/worker/v1/analysis-runs", "secret", payload)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("inline-only submit status = %d", response.StatusCode)
	}
	var handle model.AnalysisHandle
	if err := json.NewDecoder(response.Body).Decode(&handle); err != nil {
		t.Fatal(err)
	}
	if handle.State != model.StateQueued {
		t.Fatalf("unexpected handle: %#v", handle)
	}

	var result model.AnalysisResult
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		resultResponse, getErr := getWithToken(httpServer.URL+"/worker/v1/analysis-runs/inline-preview/result", "secret")
		if getErr != nil {
			t.Fatal(getErr)
		}
		if resultResponse.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resultResponse.Body).Decode(&result); err != nil {
				t.Fatal(err)
			}
			_ = resultResponse.Body.Close()
			break
		}
		_ = resultResponse.Body.Close()
		time.Sleep(10 * time.Millisecond)
	}
	if !hasFinding(result.Findings, "go-sql-injection") {
		t.Fatalf("inline analysis should detect injection, got %#v", result.Findings)
	}
	if result.AnalysisLevel == "" {
		t.Fatalf("analysisLevel must be present in results (GO-003)")
	}
}

// GO-001：既无 artifactPath 也无内联样例时仍返回明确参数错误（worker-v1 统一失败体）。
func TestSubmitWithoutArtifactAndInlineStillRejected(t *testing.T) {
	server := NewWithToken(analyzer.New(), "secret")
	defer server.Stop()
	httpServer := httptest.NewServer(server.Routes())
	defer httpServer.Close()

	response, err := postWithToken(httpServer.URL+"/worker/v1/analysis-runs", "secret",
		`{"analysisRunId":"empty","engine":"GO_DEEP","language":"go"}`)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty submit status = %d", response.StatusCode)
	}
	var payload map[string]any
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	assertStandardErrorBody(t, payload, errCodeValidationFailed)
	if !strings.Contains(payload["message"].(string), "artifactPath") {
		t.Fatalf("unexpected error message: %#v", payload)
	}
}

// GO-017：终态任务按 TTL 清理，清理后返回 410（与不存在的 404 区分）；
// 容量上限触发最旧淘汰。
func TestRunTTLCleanupAndTombstone(t *testing.T) {
	server := NewWithConfig(analyzer.New(), "", 1, 8)
	defer server.Stop()
	now := time.Now()

	// 注入三个终态运行：两个超 TTL、一个在 TTL 内。
	server.mu.Lock()
	server.runs["old-1"] = &run{
		request:   model.AnalysisRequest{AnalysisRunID: "old-1"},
		status:    statusFor(model.AnalysisRequest{AnalysisRunID: "old-1"}, model.StateCompleted, 100, "COMPLETED", "", now, now, now.Add(-2*time.Hour)),
		completed: now.Add(-2 * time.Hour),
	}
	server.runs["old-2"] = &run{
		request:   model.AnalysisRequest{AnalysisRunID: "old-2"},
		status:    statusFor(model.AnalysisRequest{AnalysisRunID: "old-2"}, model.StateFailed, 100, "FAILED", "boom", now, now, now.Add(-90*time.Minute)),
		completed: now.Add(-90 * time.Minute),
	}
	server.runs["fresh"] = &run{
		request:   model.AnalysisRequest{AnalysisRunID: "fresh"},
		status:    statusFor(model.AnalysisRequest{AnalysisRunID: "fresh"}, model.StateCompleted, 100, "COMPLETED", "", now, now, now.Add(-time.Minute)),
		completed: now.Add(-time.Minute),
	}
	server.mu.Unlock()

	server.sweep(now)

	server.mu.RLock()
	_, old1Exists := server.runs["old-1"]
	_, old2Exists := server.runs["old-2"]
	_, freshExists := server.runs["fresh"]
	server.mu.RUnlock()
	if old1Exists || old2Exists {
		t.Fatalf("expired runs must be cleaned: old1=%v old2=%v", old1Exists, old2Exists)
	}
	if !freshExists {
		t.Fatalf("run within TTL must be retained")
	}

	httpServer := httptest.NewServer(server.Routes())
	defer httpServer.Close()
	expiredResponse, err := http.Get(httpServer.URL + "/worker/v1/analysis-runs/old-1")
	if err != nil {
		t.Fatal(err)
	}
	defer expiredResponse.Body.Close()
	if expiredResponse.StatusCode != http.StatusGone {
		t.Fatalf("cleaned run must answer 410, got %d", expiredResponse.StatusCode)
	}
	missingResponse, err := http.Get(httpServer.URL + "/worker/v1/analysis-runs/never-existed")
	if err != nil {
		t.Fatal(err)
	}
	defer missingResponse.Body.Close()
	if missingResponse.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown run must answer 404, got %d", missingResponse.StatusCode)
	}
}

// GO-017：容量上限按最旧淘汰。
func TestRunCapacityEviction(t *testing.T) {
	server := NewWithConfig(analyzer.New(), "", 1, 8)
	defer server.Stop()
	now := time.Now()
	server.mu.Lock()
	for index := 0; index < server.maxRuns+5; index++ {
		id := "cap-" + string(rune('a'+index))
		completed := now.Add(-time.Duration(index+1) * time.Minute)
		server.runs[id] = &run{
			request:   model.AnalysisRequest{AnalysisRunID: id},
			status:    statusFor(model.AnalysisRequest{AnalysisRunID: id}, model.StateCompleted, 100, "COMPLETED", "", now, now, completed),
			completed: completed,
		}
	}
	server.mu.Unlock()

	server.sweep(now)

	server.mu.RLock()
	remaining := len(server.runs)
	server.mu.RUnlock()
	if remaining > server.maxRuns {
		t.Fatalf("terminal runs must be capped at %d, got %d", server.maxRuns, remaining)
	}
}

func postWithToken(url, token, payload string) (*http.Response, error) {
	request, err := http.NewRequest(http.MethodPost, url, strings.NewReader(payload))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set(authHeaderName, token)
	}
	return http.DefaultClient.Do(request)
}
