package server

import (
	"context"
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

func TestRunLifecycleRequiresToken(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "go.mod", "module example.com/worker-api\n\ngo 1.22\n")
	writeTestFile(t, root, "handler.go", `package workerapi

import (
	"database/sql"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	query := r.URL.Query().Get("q")
	_, _ = db.Query(query)
}
`)
	srv := httptest.NewServer(NewWithToken(analyzer.New(), "secret").Routes())
	defer srv.Close()

	payload := `{"analysisRunId":"server-test","artifactPath":"` + root + `","engine":"GO_DEEP","language":"go"}`
	request, err := http.NewRequest(http.MethodPost, srv.URL+"/worker/v1/analysis-runs",
		strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthorized status = %d", response.StatusCode)
	}
	_ = response.Body.Close()

	request, err = http.NewRequest(http.MethodPost, srv.URL+"/worker/v1/analysis-runs",
		strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(authHeaderName, "secret")
	response, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("submit status = %d", response.StatusCode)
	}
	var handle model.AnalysisHandle
	if err := json.NewDecoder(response.Body).Decode(&handle); err != nil {
		t.Fatal(err)
	}
	if handle.AnalysisRunID != "server-test" || handle.State != model.StateQueued {
		t.Fatalf("unexpected handle: %#v", handle)
	}

	var status model.AnalysisStatus
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		statusResponse, getErr := getWithToken(srv.URL+"/worker/v1/analysis-runs/server-test", "secret")
		if getErr != nil {
			t.Fatal(getErr)
		}
		if err := json.NewDecoder(statusResponse.Body).Decode(&status); err != nil {
			t.Fatal(err)
		}
		_ = statusResponse.Body.Close()
		if status.State == model.StateCompleted {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if status.State != model.StateCompleted {
		t.Fatalf("final status = %#v", status)
	}

	resultResponse, err := getWithToken(srv.URL+"/worker/v1/analysis-runs/server-test/result", "secret")
	if err != nil {
		t.Fatal(err)
	}
	defer resultResponse.Body.Close()
	if resultResponse.StatusCode != http.StatusOK {
		t.Fatalf("result status = %d", resultResponse.StatusCode)
	}
	var result model.AnalysisResult
	if err := json.NewDecoder(resultResponse.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if !hasFinding(result.Findings, "go-sql-injection") {
		t.Fatalf("expected SQL injection finding, got %#v", result.Findings)
	}
	if result.CallGraph == nil || len(result.CallGraph) == 0 {
		t.Fatalf("expected call graph, got %#v", result.CallGraph)
	}
}

func hasFinding(findings []model.UnifiedFinding, ruleCode string) bool {
	for _, finding := range findings {
		if finding.RuleCode == ruleCode {
			return true
		}
	}
	return false
}

func getWithToken(url, token string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set(authHeaderName, token)
	return http.DefaultClient.Do(request)
}

func writeTestFile(t *testing.T, root, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}
