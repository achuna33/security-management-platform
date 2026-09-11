package api

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"com.codeaudit/go-audit-server/internal/config"
	"com.codeaudit/go-audit-server/internal/supplement"
)

// internalBindingsPrefix 设计文档 §4.7:Go 侧提供
// GET /internal/supplement-bindings/{token} 供对侧(Java/运维)查询会话状态。
const internalBindingsPrefix = "/internal/supplement-bindings/"

// KeyInternalToken 内部端点共享密钥;未配置时端点整体关闭(404)。
const KeyInternalToken = "ai.audit.internal-token"

// internalHandler 内部互查端点:Peek 只读,不消费令牌、不滑动续期。
type internalHandler struct {
	reader *config.Reader
	store  *supplement.RuntimeStore
}

func newInternalHandler(reader *config.Reader, store *supplement.RuntimeStore) *internalHandler {
	return &internalHandler{reader: reader, store: store}
}

func (h *internalHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	expected := strings.TrimSpace(h.reader.ReadValue(r.Context(), KeyInternalToken, ""))
	if expected == "" {
		// 未配置内部密钥:端点关闭
		http.NotFound(w, r)
		return
	}
	got := strings.TrimSpace(r.Header.Get("X-Internal-Token"))
	if len(got) != len(expected) ||
		subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"success":   false,
			"errorCode": "UNAUTHORIZED",
			"message":   "invalid internal token",
			"retryable": false,
			"requestId": currentRequestId(),
			"details":   nil,
		})
		return
	}
	token := strings.TrimPrefix(r.URL.Path, internalBindingsPrefix)
	if token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return
	}
	snapshot := h.store.Peek(token)
	if snapshot == nil {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, snapshot)
}
