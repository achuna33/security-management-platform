// Package api 承载 go-audit-server 的 HTTP 面(对应 Java *Controller)。
// 契约红线:JSON 字段名/枚举/错误文案逐字一致(contracts/ai-audit-v1)。
package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
)

// errorCode 平台错误码(与 Java ErrorCode 枚举对齐的补码域子集)。
type errorCode struct {
	wire       string // 对外 JSON errorCode
	httpStatus int
	retryable  bool
	defaultMsg string
}

var (
	errBadRequest   = errorCode{"BAD_REQUEST", http.StatusBadRequest, false, "请求无效"}
	errUnauthorized = errorCode{"UNAUTHORIZED", http.StatusUnauthorized, false, "未认证"}
	errForbidden    = errorCode{"FORBIDDEN", http.StatusForbidden, false, "无权访问该资源"}
)

// errorBody 对应 Java ErrorResponses.build 的字段与顺序:
// success/errorCode/message/retryable/requestId/details。
type errorBody struct {
	Success                bool   `json:"success"`
	ErrorCode              string `json:"errorCode"`
	Message                string `json:"message"`
	Retryable              bool   `json:"retryable"`
	RequestID              string `json:"requestId"`
	Details                any    `json:"details"`
	OK                     bool   `json:"ok"`
	SupplementInDifyGlobal bool   `json:"supplementInDifyGlobal"`
	SupplementInDifyFlag   bool   `json:"supplementInDifyFlag"`
	// 仅 403 返回(与 Java Controller 逐字段一致)。
	SupplementInDifyEffective *bool `json:"supplementInDifyEffective,omitempty"`
}

// currentRequestId 与 Java currentRequestId 同形态:8 位十六进制随机串。
func currentRequestId() string {
	buf := make([]byte, 4)
	if _, err := rand.Read(buf); err != nil {
		return "00000000"
	}
	return hex.EncodeToString(buf)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(status)
	encoder := json.NewEncoder(w)
	// Java/Jackson 不转义非 ASCII;中文文案与代码块保持原样输出
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(payload)
}

// writeSupplementError 补码端点失败响应(错误体 + ok/灰度标记字段)。
func writeSupplementError(w http.ResponseWriter, code errorCode, message string,
	globallyEnabled bool, includeEffective bool) {
	effective := false
	body := errorBody{
		Success:                false,
		ErrorCode:              code.wire,
		Message:                message,
		Retryable:              code.retryable,
		RequestID:              currentRequestId(),
		Details:                nil,
		OK:                     false,
		SupplementInDifyGlobal: globallyEnabled,
		SupplementInDifyFlag:   globallyEnabled,
	}
	if includeEffective {
		body.SupplementInDifyEffective = &effective
	}
	writeJSON(w, code.httpStatus, body)
}
