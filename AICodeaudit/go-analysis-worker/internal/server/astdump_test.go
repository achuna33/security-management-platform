package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"com.codeaudit/go-analysis-worker/internal/analyzer"
	"com.codeaudit/go-analysis-worker/internal/astdump"
)

// ast-dump 端点 HTTP 契约测试（worker-v1）：成功 / 语法错误带内 / 超限 /
// 缺字段 / 未知字段 / 非法 mode / 鉴权 / 方法 / 并发闸。

func newAstDumpTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := NewWithConfig(analyzer.New(), "secret", 1, 8)
	t.Cleanup(server.Stop)
	httpServer := httptest.NewServer(server.Routes())
	t.Cleanup(httpServer.Close)
	return httpServer
}

func decodeAstDump(t *testing.T, response *http.Response) astdump.Response {
	t.Helper()
	defer response.Body.Close()
	var payload astdump.Response
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatalf("decode ast-dump response: %v", err)
	}
	return payload
}

func TestAstDumpValidGo(t *testing.T) {
	httpServer := newAstDumpTestServer(t)
	response, err := postWithToken(httpServer.URL+astDumpPath, "secret",
		`{"entryName":"internal/service/user.go","sourceText":"package service\n\nfunc Foo() {}\n"}`)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}
	payload := decodeAstDump(t, response)
	if payload.ParseError || payload.Truncated {
		t.Fatalf("unexpected flags: %+v", payload)
	}
	if !strings.Contains(payload.AstText, "FuncDecl") {
		t.Fatalf("astText missing FuncDecl: %q", payload.AstText)
	}
}

func TestAstDumpParseErrorReturnsOkWithFlag(t *testing.T) {
	httpServer := newAstDumpTestServer(t)
	response, err := postWithToken(httpServer.URL+astDumpPath, "secret",
		`{"entryName":"broken.go","sourceText":"package broken\nfunc ( {\n"}`)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("parse error must stay HTTP 200, got %d", response.StatusCode)
	}
	payload := decodeAstDump(t, response)
	if !payload.ParseError {
		t.Fatal("parseError must be true")
	}
	if !strings.HasPrefix(payload.AstText, "// parse error:") {
		t.Fatalf("astText = %q", payload.AstText)
	}
}

func TestAstDumpValidationFailures(t *testing.T) {
	httpServer := newAstDumpTestServer(t)
	cases := []struct {
		name    string
		payload string
	}{
		{"missing entryName", `{"sourceText":"package a\n"}`},
		{"missing sourceText", `{"entryName":"a.go"}`},
		{"empty sourceText", `{"entryName":"a.go","sourceText":""}`},
		{"unknown field", `{"entryName":"a.go","sourceText":"package a\n","extra":1}`},
		{"bad json", `{"entryName":`},
		{"unsupported mode", `{"entryName":"a.go","sourceText":"package a\n","mode":"tree"}`},
	}
	for _, item := range cases {
		response, err := postWithToken(httpServer.URL+astDumpPath, "secret", item.payload)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400", item.name, response.StatusCode)
		}
		var payload map[string]any
		_ = json.NewDecoder(response.Body).Decode(&payload)
		_ = response.Body.Close()
		assertStandardErrorBody(t, payload, errCodeValidationFailed)
	}
}

func TestAstDumpSourceOverLimit(t *testing.T) {
	httpServer := newAstDumpTestServer(t)
	oversized := `"entryName":"a.go","sourceText":"package a` + strings.Repeat(" //x", astdump.MaxSourceBytes/4+1024) + `"`
	response, err := postWithToken(httpServer.URL+astDumpPath, "secret", "{"+oversized+"}")
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", response.StatusCode)
	}
	var payload map[string]any
	_ = json.NewDecoder(response.Body).Decode(&payload)
	_ = response.Body.Close()
	assertStandardErrorBody(t, payload, errCodeValidationFailed)
}

func TestAstDumpAuthAndMethod(t *testing.T) {
	httpServer := newAstDumpTestServer(t)

	unauthorized, err := http.Post(httpServer.URL+astDumpPath, "application/json",
		strings.NewReader(`{"entryName":"a.go","sourceText":"package a\n"}`))
	if err != nil {
		t.Fatal(err)
	}
	if unauthorized.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthorized status = %d", unauthorized.StatusCode)
	}
	var payload map[string]any
	_ = json.NewDecoder(unauthorized.Body).Decode(&payload)
	_ = unauthorized.Body.Close()
	assertStandardErrorBody(t, payload, errCodeUnauthorized)

	methodBlocked, err := getWithToken(httpServer.URL+astDumpPath, "secret")
	if err != nil {
		t.Fatal(err)
	}
	if methodBlocked.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("method status = %d", methodBlocked.StatusCode)
	}
	payload = nil
	_ = json.NewDecoder(methodBlocked.Body).Decode(&payload)
	_ = methodBlocked.Body.Close()
	assertStandardErrorBody(t, payload, errCodeMethodNotAllowed)
}

func TestAstDumpConcurrencyLimit(t *testing.T) {
	server := NewWithConfig(analyzer.New(), "secret", 1, 8)
	defer server.Stop()
	// 占满独立并发闸（容量可被环境变量覆盖，因此填到放不下为止）。
fill:
	for {
		select {
		case server.dumpSlots <- struct{}{}:
		default:
			break fill
		}
	}
	httpServer := httptest.NewServer(server.Routes())
	defer httpServer.Close()

	response, err := postWithToken(httpServer.URL+astDumpPath, "secret",
		`{"entryName":"a.go","sourceText":"package a\n"}`)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("busy status = %d", response.StatusCode)
	}
	var payload map[string]any
	_ = json.NewDecoder(response.Body).Decode(&payload)
	_ = response.Body.Close()
	assertStandardErrorBody(t, payload, errCodeResourceBusy)
	if payload["retryable"] != true {
		t.Fatalf("SCAN_RESOURCE_BUSY must be retryable: %#v", payload)
	}
}
