package api

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"com.codeaudit/go-audit-server/internal/auditcore"
	"com.codeaudit/go-audit-server/internal/config"
	"com.codeaudit/go-audit-server/internal/supplement"
)

const (
	goRepoSig   = "go:go_vuln/vulnerabilities/03#VulnerableRepository.ReadFile func(filename string) ([]byte, error)"
	goRepoFile  = "go_vuln/vulnerabilities/03/repository.go"
	xmlResource = "src/main/resources/mapper/UserMapper.xml"
)

type harness struct {
	server *httptest.Server
	store  *supplement.RuntimeStore
	policy *supplement.Policy
}

func newHarness(t *testing.T, props map[string]string) *harness {
	t.Helper()
	reader := config.New(props, nil, nil)
	srv := NewServer(reader)
	server := httptest.NewServer(srv.Handler())
	t.Cleanup(server.Close)
	return &harness{server: server, store: srv.RuntimeStore(), policy: srv.Policy()}
}

func (h *harness) post(t *testing.T, body any) (int, map[string]any, string) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	resp, err := http.Post(h.server.URL+supplementMethodsPath, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	text, _ := io.ReadAll(resp.Body)
	var parsed map[string]any
	_ = json.Unmarshal(text, &parsed)
	return resp.StatusCode, parsed, string(text)
}

func registerGoBinding(t *testing.T, h *harness, projectID int64) *supplement.Session {
	t.Helper()
	archivePath := buildHandlerTestZip(t)
	archive, err := auditcore.OpenZipArchive(archivePath)
	if err != nil {
		t.Fatalf("open archive: %v", err)
	}
	t.Cleanup(func() { _ = archive.Close() })
	ctx := &auditcore.AuditContext{
		Language: auditcore.LangGo,
		ChainFrames: []*auditcore.CallChainFrame{
			{LogicalSignature: goRepoSig, ClassName: "", MethodName: "ReadFile",
				File: "vulnerabilities/03/repository.go", Line: "19",
				Role: auditcore.RoleSink, Index: 1},
		},
	}
	return h.store.Register(projectID, 1001, 1, ctx, archive, auditcore.ArchiveMethodBlockSource{})
}

func TestSupplementHandlerBadRequestWithoutToken(t *testing.T) {
	h := newHarness(t, nil)
	status, body, _ := h.post(t, map[string]any{"requestedMethods": []string{"x"}})
	if status != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", status)
	}
	if body["errorCode"] != "BAD_REQUEST" || body["message"] != "auditToken required" {
		t.Fatalf("error body mismatch: %v", body)
	}
	if body["ok"] != false || body["supplementInDifyGlobal"] != false || body["supplementInDifyFlag"] != false {
		t.Fatalf("flag fields mismatch: %v", body)
	}
	if body["success"] != false || body["retryable"] != false || body["requestId"] == nil || body["details"] != nil {
		t.Fatalf("error envelope mismatch: %v", body)
	}
}

func TestSupplementHandlerUnauthorizedInvalidToken(t *testing.T) {
	h := newHarness(t, nil)
	status, body, _ := h.post(t, map[string]any{"auditToken": "not-a-token"})
	if status != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", status)
	}
	if body["errorCode"] != "UNAUTHORIZED" || body["message"] != "invalid or expired auditToken" {
		t.Fatalf("error body mismatch: %v", body)
	}
}

func TestSupplementHandlerForbiddenWhenDisabled(t *testing.T) {
	h := newHarness(t, nil) // 全局关、无白名单
	session := registerGoBinding(t, h, 42)
	status, body, _ := h.post(t, map[string]any{"auditToken": session.TokenID})
	if status != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", status)
	}
	if body["errorCode"] != "FORBIDDEN" || body["message"] != "supplement-in-dify disabled" {
		t.Fatalf("error body mismatch: %v", body)
	}
	if body["supplementInDifyEffective"] != false {
		t.Fatalf("effective flag mismatch: %v", body)
	}
}

func TestSupplementHandlerOKContract(t *testing.T) {
	h := newHarness(t, map[string]string{config.KeySupplementInDify: "true"})
	session := registerGoBinding(t, h, 42)

	status, body, raw := h.post(t, map[string]any{
		"auditToken":       session.TokenID,
		"requestedMethods": []string{goRepoSig, xmlResource},
		"reason":           "污点链 intermediate hop 缺失实现",
	})
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", status, raw)
	}

	// 契约字段:成功路径全量字段 + 灰度三标记
	for _, key := range []string{"supplementInDifyGlobal", "supplementInDifyFlag",
		"supplementInDifyEffective", "ok", "supplementText", "guidance", "items", "quota"} {
		if _, ok := body[key]; !ok {
			t.Fatalf("missing contract field %q in %s", key, raw)
		}
	}
	if body["ok"] != true || body["supplementInDifyEffective"] != true {
		t.Fatalf("flag mismatch: %v", body)
	}
	if body["guidance"] != nil {
		t.Fatalf("guidance must be null on ok path: %v", body["guidance"])
	}

	items, _ := body["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("expected 2 items, got %d: %s", len(items), raw)
	}
	first, _ := items[0].(map[string]any)
	if first["status"] != "FOUND" || first["message"] != "已补充方法实现" {
		t.Fatalf("first item mismatch: %v", first)
	}
	if first["resolvedSignature"] != goRepoSig {
		t.Fatalf("resolved signature mismatch: %v", first["resolvedSignature"])
	}
	second, _ := items[1].(map[string]any)
	if second["status"] != "FOUND" || second["message"] != "已补充 XML 资源文件" {
		t.Fatalf("second item mismatch: %v", second)
	}

	quota, _ := body["quota"].(map[string]any)
	if quota["maxPerRound"] != float64(8) || quota["sentThisRound"] != float64(2) || quota["totalSent"] != float64(2) {
		t.Fatalf("quota mismatch: %v", quota)
	}

	supplementText, _ := body["supplementText"].(string)
	if !strings.Contains(supplementText, "### Frame 2 [Sink]") ||
		!strings.Contains(supplementText, "os.ReadFile(target)") {
		t.Fatalf("supplement text must embed extracted go method:\n%s", supplementText)
	}
	if !strings.Contains(supplementText, "### 补充资源文件: src/main/resources/mapper/UserMapper.xml") {
		t.Fatalf("supplement text must embed xml resource:\n%s", supplementText)
	}

	// 字段顺序与 Java Controller 组装序一致(golden 断言)
	wantOrder := `"supplementInDifyGlobal":true,"supplementInDifyFlag":true,"supplementInDifyEffective":true,"ok":true,"supplementText":`
	if !strings.Contains(raw, wantOrder) {
		t.Fatalf("field order mismatch, want prefix %q in %s", wantOrder, raw[:min(200, len(raw))])
	}
}

func TestSupplementHandlerLegacyMethodAndEmptyGuidance(t *testing.T) {
	h := newHarness(t, map[string]string{config.KeySupplementInDifyProjectID: "42"})
	session := registerGoBinding(t, h, 42)

	// 空请求 → guidance-only
	status, body, _ := h.post(t, map[string]any{"auditToken": session.TokenID})
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d", status)
	}
	if body["ok"] != true {
		t.Fatalf("guidance-only must be ok: %v", body)
	}
	guidance, _ := body["guidance"].(string)
	if !strings.Contains(guidance, "requested_methods 为空") {
		t.Fatalf("guidance mismatch: %v", guidance)
	}

	// 旧协议单字段 method 同样命中
	status, body, _ = h.post(t, map[string]any{"auditToken": session.TokenID, "method": goRepoSig})
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d", status)
	}
	items, _ := body["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("legacy method must resolve: %v", body)
	}
}

func TestSupplementHandlerMethodNotAllowed(t *testing.T) {
	h := newHarness(t, nil)
	resp, err := http.Get(h.server.URL + supplementMethodsPath)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", resp.StatusCode)
	}
}

const handlerTestGoRepository = `package pathtraversal

import "os"

const baseDir = "/tmp/public"

type VulnerableRepository struct{}

func (r *VulnerableRepository) ReadFile(filename string) ([]byte, error) {
	target := baseDir + "/" + filename
	return os.ReadFile(target)
}
`

const handlerTestXml = `<mapper namespace="UserMapper"><select id="find">SELECT 1</select></mapper>`

func buildHandlerTestZip(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "handler-project.zip")
	out, err := os.Create(path)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	defer out.Close()
	w := zip.NewWriter(out)
	files := map[string]string{
		"go_vuln/vulnerabilities/03/repository.go": handlerTestGoRepository,
		xmlResource: handlerTestXml,
	}
	for name, content := range files {
		entry, err := w.Create(name)
		if err != nil {
			t.Fatalf("create entry %s: %v", name, err)
		}
		if _, err := entry.Write([]byte(content)); err != nil {
			t.Fatalf("write entry %s: %v", name, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return path
}
