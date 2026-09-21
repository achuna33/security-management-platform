package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"com.codeaudit/go-analysis-worker/internal/analyzer"
)

// 不变量：logs 端点 fail-closed（未配置 token 一律 401）；run 生命周期行可检索。
func TestLogsEndpointFailClosedWithoutToken(t *testing.T) {
	srv := httptest.NewServer(NewWithToken(analyzer.New(), "").Routes())
	defer srv.Close()

	response, err := http.Get(srv.URL + "/worker/v1/analysis-runs/any/logs")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("无 token 配置时 logs 应 401，实际 %d", response.StatusCode)
	}
}

func TestLogsEndpointLifecycleAfterCompletedRun(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "go.mod", "module example.com/worker-logs\n\ngo 1.22\n")
	writeTestFile(t, root, "handler.go", "package workerlogs\n\nfunc Handler() {}\n")
	srv := httptest.NewServer(NewWithToken(analyzer.New(), "secret").Routes())
	defer srv.Close()

	payload := `{"analysisRunId":"logs-test","artifactPath":"` + root + `","engine":"GO_DEEP","language":"go"}`
	request, err := http.NewRequest(http.MethodPost, srv.URL+"/worker/v1/analysis-runs",
		strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Worker-Token", "secret")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("submit status = %d", response.StatusCode)
	}

	// 等待终态
	deadline := time.Now().Add(15 * time.Second)
	state := ""
	for time.Now().Before(deadline) {
		statusResp, err := http.NewRequest(http.MethodGet,
			srv.URL+"/worker/v1/analysis-runs/logs-test", nil)
		if err != nil {
			t.Fatal(err)
		}
		statusResp.Header.Set("X-Worker-Token", "secret")
		body, err := http.DefaultClient.Do(statusResp)
		if err != nil {
			t.Fatal(err)
		}
		var handle struct {
			State string `json:"state"`
		}
		_ = json.NewDecoder(body.Body).Decode(&handle)
		_ = body.Body.Close()
		state = handle.State
		if state == "COMPLETED" || state == "FAILED" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if state != "COMPLETED" && state != "FAILED" {
		t.Fatalf("run 未到终态: %s", state)
	}

	logsReq, _ := http.NewRequest(http.MethodGet,
		srv.URL+"/worker/v1/analysis-runs/logs-test/logs?tail=100", nil)
	logsReq.Header.Set("X-Worker-Token", "secret")
	logsResp, err := http.DefaultClient.Do(logsReq)
	if err != nil {
		t.Fatal(err)
	}
	defer logsResp.Body.Close()
	if logsResp.StatusCode != http.StatusOK {
		t.Fatalf("logs status = %d", logsResp.StatusCode)
	}
	contentBytes, err := io.ReadAll(logsResp.Body)
	if err != nil {
		t.Fatal(err)
	}
	content := string(contentBytes)
	if !strings.Contains(content, "运行已受理") || !strings.Contains(content, "分析完成") {
		t.Fatalf("logs 应含生命周期行，实际:\n%s", content)
	}

	// 错误 token 401
	badReq, _ := http.NewRequest(http.MethodGet,
		srv.URL+"/worker/v1/analysis-runs/logs-test/logs", nil)
	badReq.Header.Set("X-Worker-Token", "wrong")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("错误 token 应 401，实际 %d", badResp.StatusCode)
	}
}
