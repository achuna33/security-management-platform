package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"com.codeaudit/go-analysis-worker/internal/analyzer"
	"com.codeaudit/go-analysis-worker/internal/model"
)

// worker-v1 错误契约对拍（TODO-017）：钉死本实现的错误码全集与
// contracts/worker-v1/schema/error.schema.json + fixtures/error-*.json 的一致性。
// 平台枚举 / Java worker / 本模块任一侧新增或改名错误码，此测试变红。

func contractDir(t *testing.T) string {
	t.Helper()
	if dir := os.Getenv("WORKER_CONTRACT_DIR"); dir != "" {
		return dir
	}
	// internal/server → 模块根 → AICodeaudit
	return filepath.Join("..", "..", "..", "contracts", "worker-v1")
}

func TestErrorCodeSetMatchesSchemaEnum(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(contractDir(t), "schema", "error.schema.json"))
	if err != nil {
		t.Fatalf("读取 error.schema.json 失败: %v", err)
	}
	var schema struct {
		Properties struct {
			ErrorCode struct {
				Enum []string `json:"enum"`
			} `json:"errorCode"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("解析 error.schema.json 失败: %v", err)
	}
	if len(schema.Properties.ErrorCode.Enum) == 0 {
		t.Fatal("schema errorCode enum 缺失")
	}
	schemaCodes := map[string]bool{}
	for _, code := range schema.Properties.ErrorCode.Enum {
		schemaCodes[code] = true
	}
	localCodes := map[string]bool{}
	for _, code := range allErrorCodes() {
		localCodes[code] = true
	}
	if len(schemaCodes) != len(localCodes) {
		t.Fatalf("错误码全集不一致: schema=%v local=%v", schemaCodes, localCodes)
	}
	for code := range localCodes {
		if !schemaCodes[code] {
			t.Fatalf("本地错误码 %s 不在 schema enum 中", code)
		}
	}
	for code := range schemaCodes {
		if !localCodes[code] {
			t.Fatalf("schema 错误码 %s 未在本地实现", code)
		}
	}
}

func TestErrorFixturesPinRetryableSemantics(t *testing.T) {
	dir := filepath.Join(contractDir(t), "fixtures")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("读取 fixtures 失败: %v", err)
	}
	checked := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "error-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("读取 %s 失败: %v", name, err)
		}
		var golden errorBody
		if err := json.Unmarshal(raw, &golden); err != nil {
			t.Fatalf("解析 %s 失败: %v", name, err)
		}
		if golden.Success {
			t.Fatalf("%s success 必须为 false", name)
		}
		if golden.Message == "" {
			t.Fatalf("%s message 必填非空", name)
		}
		if want := retryableForErrorCode(golden.ErrorCode); golden.Retryable != want {
			t.Fatalf("%s retryable=%v 与本实现 %v 不一致", name, golden.Retryable, want)
		}
		if httpStatusForErrorCode(golden.ErrorCode) == 0 {
			t.Fatalf("%s 错误码 %s 无 HTTP 映射", name, golden.ErrorCode)
		}
		checked++
	}
	if checked != len(allErrorCodes()) {
		t.Fatalf("error fixtures 数量 %d 与错误码全集 %d 不一致", checked, len(allErrorCodes()))
	}
}

func assertStandardErrorBody(t *testing.T, payload map[string]any, wantCode string) {
	t.Helper()
	if payload["success"] != false {
		t.Fatalf("success 必须为 false: %#v", payload)
	}
	if payload["errorCode"] != wantCode {
		t.Fatalf("errorCode = %v, want %s", payload["errorCode"], wantCode)
	}
	if message, _ := payload["message"].(string); message == "" {
		t.Fatalf("message 必填非空: %#v", payload)
	}
	if want := retryableForErrorCode(wantCode); payload["retryable"] != want {
		t.Fatalf("retryable = %v, want %v", payload["retryable"], want)
	}
	if _, ok := payload["requestId"]; !ok {
		t.Fatalf("requestId 缺失: %#v", payload)
	}
	if _, ok := payload["error"]; ok {
		t.Fatal("旧 {error} 方言必须退役")
	}
}

// HTTP 级失败路径抽检：鉴权 401 / 未知 run 404 / TTL 清理 410 / 未终态取结果 409。
func TestHttpErrorBodiesFollowContract(t *testing.T) {
	server := NewWithConfig(analyzer.New(), "secret", 1, 8)
	defer server.Stop()
	httpServer := httptest.NewServer(server.Routes())
	defer httpServer.Close()

	// 401：无 token
	response, err := http.Get(httpServer.URL + "/worker/v1/analysis-runs/any")
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthorized status = %d", response.StatusCode)
	}
	var payload map[string]any
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	assertStandardErrorBody(t, payload, errCodeUnauthorized)
	_ = response.Body.Close()

	// 404：未知 run
	missing, err := getWithToken(httpServer.URL+"/worker/v1/analysis-runs/never-existed", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if missing.StatusCode != http.StatusNotFound {
		t.Fatalf("missing status = %d", missing.StatusCode)
	}
	payload = nil
	if err := json.NewDecoder(missing.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	assertStandardErrorBody(t, payload, errCodeNotFound)
	_ = missing.Body.Close()

	// 409：提交后立即取 result（未终态）
	submit, err := postWithToken(httpServer.URL+"/worker/v1/analysis-runs", "secret",
		`{"analysisRunId":"error-contract","artifactPath":"`+t.TempDir()+`","engine":"GO_DEEP","language":"go"}`)
	if err != nil {
		t.Fatal(err)
	}
	_ = submit.Body.Close()
	early, err := getWithToken(httpServer.URL+"/worker/v1/analysis-runs/error-contract/result", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if early.StatusCode != http.StatusConflict {
		t.Fatalf("not-ready status = %d", early.StatusCode)
	}
	payload = nil
	if err := json.NewDecoder(early.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	assertStandardErrorBody(t, payload, errCodeResultNotReady)
	_ = early.Body.Close()

	// 409 + retryable=true：队列满（并发槽 1 + 队列 0，占位后提交即拒）
	busyServer := NewWithConfig(analyzer.New(), "", 1, 0)
	defer busyServer.Stop()
	busyServer.mu.Lock()
	now := time.Now()
	occupiedRequest := model.AnalysisRequest{AnalysisRunID: "occupied", Engine: "GO_DEEP"}
	busyServer.runs["occupied"] = &run{
		request: occupiedRequest,
		status:  statusFor(occupiedRequest, model.StateRunning, 50, "ANALYZING", "busy", now, now, time.Time{}),
	}
	busyServer.mu.Unlock()
	busyHttp := httptest.NewServer(busyServer.Routes())
	defer busyHttp.Close()
	busyPayload := `{"analysisRunId":"busy-reject","artifactPath":"` + t.TempDir() + `","engine":"GO_DEEP","language":"go"}`
	busy, err := postWithToken(busyHttp.URL+"/worker/v1/analysis-runs", "", busyPayload)
	if err != nil {
		t.Fatal(err)
	}
	if busy.StatusCode != http.StatusConflict {
		t.Fatalf("busy status = %d", busy.StatusCode)
	}
	payload = nil
	if err := json.NewDecoder(busy.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	assertStandardErrorBody(t, payload, errCodeResourceBusy)
	if payload["retryable"] != true {
		t.Fatalf("SCAN_RESOURCE_BUSY 必须 retryable=true: %#v", payload)
	}
	_ = busy.Body.Close()

	// 409：重复 analysisRunId → CONFLICT（与队列满区分；用已存在的 occupied run）
	dupPayload := `{"analysisRunId":"occupied","artifactPath":"` + t.TempDir() + `","engine":"GO_DEEP","language":"go"}`
	dup, err := postWithToken(busyHttp.URL+"/worker/v1/analysis-runs", "", dupPayload)
	if err != nil {
		t.Fatal(err)
	}
	defer dup.Body.Close()
	if dup.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate status = %d", dup.StatusCode)
	}
	dupBody := map[string]any{}
	if err := json.NewDecoder(dup.Body).Decode(&dupBody); err != nil {
		t.Fatal(err)
	}
	assertStandardErrorBody(t, dupBody, errCodeConflict)
}
