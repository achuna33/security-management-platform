package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"com.codeaudit/go-analysis-worker/internal/analyzer"
)

// 崩溃恢复（run journal）回归：线上 worker 栈溢出崩溃→docker 重启→调度端轮询
// 404 NOT_FOUND→静默降级。修复后：崩溃时在途的 run 重启后以 FAILED 终态应答
// （含丢失原因），从未存在的 run 仍 404；正常完成的 run 不留在 journal。
func TestRunJournalSynthesizesFailedAfterRestart(t *testing.T) {
	journal := filepath.Join(t.TempDir(), "runs.journal")
	t.Setenv("GO_ANALYSIS_WORKER_RUN_JOURNAL", journal)

	// 模拟上次进程崩溃：journal 里残留两个在途 run
	if err := os.WriteFile(journal, []byte("A lost-run-1\nA lost-run-2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(NewWithToken(analyzer.New(), "secret").Routes())
	defer srv.Close()

	// 崩溃丢失的 run：FAILED 终态 + 可解释原因（而非 404）
	status, code := getStatus(t, srv, "lost-run-1")
	if code != http.StatusOK {
		t.Fatalf("lost run status = %d, want 200", code)
	}
	if status.State != "FAILED" || !strings.Contains(status.Message, "重启") {
		t.Fatalf("lost run status = %#v", status)
	}
	if status.AnalysisRunID != "lost-run-1" {
		t.Fatalf("runId echo = %q", status.AnalysisRunID)
	}

	// 从未存在的 run：仍然 404
	if _, code := getStatus(t, srv, "never-existed"); code != http.StatusNotFound {
		t.Fatalf("unknown run status = %d, want 404", code)
	}

	// 正常完成的 run：终态后 journal 清除，重启后不误报丢失
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/journal\n\ngo 1.22\n")
	writeFile(t, filepath.Join(root, "a.go"), "package journal\n\nfunc F() int { return 1 }\n")
	submitRun(t, srv, "ok-run", root)
	waitTerminal(t, srv, "ok-run")
	data, err := os.ReadFile(journal)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "ok-run") {
		t.Fatalf("终态 run 不得残留 journal: %q", string(data))
	}

	// 第二次"重启"：journal 无在途记录 → ok-run/lost-run 均为 404（新进程无记忆）
	srv2 := httptest.NewServer(NewWithToken(analyzer.New(), "secret").Routes())
	defer srv2.Close()
	if _, code := getStatus(t, srv2, "ok-run"); code != http.StatusNotFound {
		t.Fatalf("second restart ok-run = %d, want 404", code)
	}
}

func getStatus(t *testing.T, srv *httptest.Server, runID string) (status statusView, code int) {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, srv.URL+"/worker/v1/analysis-runs/"+runID, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Worker-Token", "secret")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode == http.StatusOK {
		if err := json.Unmarshal(body, &status); err != nil {
			t.Fatalf("decode status: %v (%s)", err, string(body))
		}
	}
	return status, response.StatusCode
}

type statusView struct {
	AnalysisRunID string `json:"analysisRunId"`
	State         string `json:"state"`
	Message       string `json:"message"`
}

func submitRun(t *testing.T, srv *httptest.Server, runID, artifact string) {
	t.Helper()
	payload := `{"analysisRunId":"` + runID + `","artifactPath":"` + artifact + `","engine":"GO_DEEP","language":"go"}`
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
	defer response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("submit status = %d", response.StatusCode)
	}
}

func waitTerminal(t *testing.T, srv *httptest.Server, runID string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		status, code := getStatus(t, srv, runID)
		if code == http.StatusOK &&
			(status.State == "COMPLETED" || status.State == "FAILED") {
			if status.State != "COMPLETED" {
				t.Fatalf("run %s = %s: %s", runID, status.State, status.Message)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("run %s 未到终态", runID)
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
