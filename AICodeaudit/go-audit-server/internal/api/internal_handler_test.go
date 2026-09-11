package api

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"com.codeaudit/go-audit-server/internal/auditcore"
)

func TestInternalBindingsEndpointDisabledWithoutToken(t *testing.T) {
	h := newHarness(t, nil) // 未配置 ai.audit.internal-token
	resp, err := http.Get(h.server.URL + internalBindingsPrefix + "whatever")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when internal token unset, got %d", resp.StatusCode)
	}
}

func TestInternalBindingsEndpointAuth(t *testing.T) {
	h := newHarness(t, map[string]string{KeyInternalToken: "ops-secret"})

	req, _ := http.NewRequest(http.MethodGet, h.server.URL+internalBindingsPrefix+"tok", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without header, got %d", resp.StatusCode)
	}

	req.Header.Set("X-Internal-Token", "wrong")
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do wrong token: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", resp2.StatusCode)
	}
}

func TestInternalBindingsEndpointLookup(t *testing.T) {
	h := newHarness(t, map[string]string{KeyInternalToken: "ops-secret"})
	session := h.store.Register(42, 1001, 1,
		&auditcore.AuditContext{Language: auditcore.LangGo}, nil, nil)

	get := func(token string) (int, map[string]any) {
		req, _ := http.NewRequest(http.MethodGet, h.server.URL+internalBindingsPrefix+token, nil)
		req.Header.Set("X-Internal-Token", "ops-secret")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		return resp.StatusCode, body
	}

	status, body := get(session.TokenID)
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d", status)
	}
	if body["projectId"] != float64(42) || body["defectId"] != float64(1001) {
		t.Fatalf("snapshot mismatch: %v", body)
	}
	if body["hasAuditContext"] != true || body["archiveReady"] != false {
		t.Fatalf("context flags mismatch: %v", body)
	}
	if _, exists := body["expiresAtEpochMs"]; !exists {
		t.Fatalf("expiry missing: %v", body)
	}

	if status, _ := get("no-such-token"); status != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown token, got %d", status)
	}
}
