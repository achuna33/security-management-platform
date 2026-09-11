package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCapabilitiesReturnsGoAstDump(t *testing.T) {
	httpServer := newAstDumpTestServer(t)
	response, err := getWithToken(httpServer.URL+capabilitiesPath, "secret")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}
	var payload map[string]any
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if payload["contractVersion"] != "worker-v1" {
		t.Fatalf("contractVersion = %v", payload["contractVersion"])
	}
	if payload["engine"] != "GO_DEEP" || payload["language"] != "go" {
		t.Fatalf("engine/language = %v / %v", payload["engine"], payload["language"])
	}
	caps, ok := payload["capabilities"].([]any)
	if !ok || len(caps) < 1 {
		t.Fatalf("capabilities missing: %v", payload["capabilities"])
	}
	ids := map[string]bool{}
	for _, item := range caps {
		row, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("cap item type: %T", item)
		}
		id, _ := row["id"].(string)
		ids[id] = true
	}
	if !ids["ast.dump"] || !ids["analysis.runs"] {
		t.Fatalf("expected ast.dump and analysis.runs, got %v", ids)
	}
}

func TestCapabilitiesMatchesFixture(t *testing.T) {
	httpServer := newAstDumpTestServer(t)
	response, err := getWithToken(httpServer.URL+capabilitiesPath, "secret")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var actual map[string]any
	if err := json.NewDecoder(response.Body).Decode(&actual); err != nil {
		t.Fatalf("decode actual: %v", err)
	}

	_, thisFile, _, _ := runtime.Caller(0)
	fixturePath := filepath.Clean(filepath.Join(filepath.Dir(thisFile),
		"..", "..", "..", "contracts", "worker-v1", "fixtures", "capabilities-go.json"))
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read fixture %s: %v", fixturePath, err)
	}
	var expected map[string]any
	if err := json.Unmarshal(raw, &expected); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	actualJSON, _ := json.Marshal(actual)
	expectedJSON, _ := json.Marshal(expected)
	if string(actualJSON) != string(expectedJSON) {
		t.Fatalf("capabilities drift vs fixture\nactual=%s\nexpected=%s", actualJSON, expectedJSON)
	}
}

func TestCapabilitiesUnauthorized(t *testing.T) {
	httpServer := newAstDumpTestServer(t)
	response, err := http.Get(httpServer.URL + capabilitiesPath)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d", response.StatusCode)
	}
}
