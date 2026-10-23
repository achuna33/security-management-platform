package model

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// worker-v1 契约对拍（前案 P1 / M1）：与 backend / java-analysis-worker 共用
// AICodeaudit/contracts/worker-v1/fixtures 下的 golden 文件。
// 使用 DisallowUnknownFields 严格解码——backend 新增字段未同步本包时，此测试变红。
func fixtureDir(t *testing.T) string {
	t.Helper()
	// go test 的工作目录是本包目录：go-analysis-worker/internal/model
	dir := filepath.Join("..", "..", "..", "contracts", "worker-v1", "fixtures")
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Skipf("契约 fixtures 目录不存在（独立检出场景）: %s", dir)
	}
	return dir
}

func strictDecode(t *testing.T, name string, target any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fixtureDir(t), name))
	if err != nil {
		t.Fatalf("读取 fixture %s 失败: %v", name, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		t.Fatalf("契约漂移：%s 含本包未定义的字段（请同步 internal/model 后重试）: %v", name, err)
	}
}

func TestContractAnalysisRequestFull(t *testing.T) {
	var req AnalysisRequest
	strictDecode(t, "analysis-request.full.json", &req)
	if req.AnalysisRunID != "42:GO_DEEP:main" || req.Engine != "GO_DEEP" {
		t.Fatalf("analysisRunId/engine 不符: %+v", req)
	}
	if req.ArtifactSize != 1048576 || req.Language != "go" || req.Profile != "DEEP" {
		t.Fatalf("artifact/language/profile 不符: %+v", req)
	}
	if len(req.RuleCodes) != 2 || len(req.ChangedFiles) != 2 {
		t.Fatalf("ruleCodes/changedFiles 不符: %+v", req)
	}
	if req.ResourceLimits["timeoutSeconds"].(float64) != 900 {
		t.Fatalf("resourceLimits.timeoutSeconds 不符: %+v", req.ResourceLimits)
	}
}

func TestContractAnalysisRequestMinimal(t *testing.T) {
	var req AnalysisRequest
	strictDecode(t, "analysis-request.minimal.json", &req)
	if req.ArtifactPath != "/app/uploads/2026/demo.zip" || req.TaskID != 0 {
		t.Fatalf("minimal request 不符: %+v", req)
	}
}

func TestContractAnalysisHandle(t *testing.T) {
	var handle AnalysisHandle
	strictDecode(t, "analysis-handle.json", &handle)
	if handle.AnalysisRunID != "42:GO_DEEP:main" || handle.State != StateQueued {
		t.Fatalf("handle 不符: %+v", handle)
	}
}

func TestContractAnalysisStatusFull(t *testing.T) {
	var status AnalysisStatus
	strictDecode(t, "analysis-status.full.json", &status)
	if status.State != StateRunning || status.ProgressPercent != 50 || status.Stage != "SAST_SCAN" {
		t.Fatalf("status 不符: %+v", status)
	}
	if status.Metrics == nil || status.Metrics.CandidateFindingCount != 11 {
		t.Fatalf("status.metrics 不符: %+v", status.Metrics)
	}
	if len(status.Warnings) != 1 || status.Warnings[0].Code != "CLASSPATH_MODE_DEGRADED" {
		t.Fatalf("status.warnings 不符: %+v", status.Warnings)
	}
}

func TestContractAnalysisResultFull(t *testing.T) {
	var result AnalysisResult
	strictDecode(t, "analysis-result.full.json", &result)
	if result.State != StateCompleted || result.Engine != "GO_DEEP" || result.AnalysisLevel != "DEEP" {
		t.Fatalf("result 头部字段不符: %+v", result)
	}
	if len(result.Findings) != 2 {
		t.Fatalf("findings 数量不符: %d", len(result.Findings))
	}
	proven := result.Findings[0]
	if proven.ProofStatus != "PROVEN" || proven.Line != 28 || proven.VulnerabilityID != 1001 {
		t.Fatalf("proven finding 不符: %+v", proven)
	}
	if len(proven.Evidence) != 1 || proven.Evidence[0].Kind != "SOURCE" || proven.Evidence[0].TaintState != "TAINTED" {
		t.Fatalf("evidence 不符: %+v", proven.Evidence)
	}
	if len(proven.Chains) != 1 || proven.ScoreBreakdown["basePercent"].(float64) != 50 {
		t.Fatalf("chains/scoreBreakdown 不符: %+v / %+v", proven.Chains, proven.ScoreBreakdown)
	}
	if result.Metrics.FailedFileCount != 1 || result.Metrics.StageMetrics["artifactCount"].(float64) != 96 {
		t.Fatalf("metrics 不符: %+v", result.Metrics)
	}
	if len(result.Warnings) != 2 || len(result.LegacyRuleResults) != 1 {
		t.Fatalf("warnings/legacyRuleResults 不符: %+v / %+v", result.Warnings, result.LegacyRuleResults)
	}
}

func TestContractAnalysisResultMinimal(t *testing.T) {
	var result AnalysisResult
	strictDecode(t, "analysis-result.minimal.json", &result)
	if result.State != StateCompleted || len(result.Findings) != 0 || result.Metrics.ElapsedMs != 1200 {
		t.Fatalf("minimal result 不符: %+v", result)
	}
}
