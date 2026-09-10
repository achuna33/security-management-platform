package server

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

// worker-v1 错误契约（TODO-017）：全部 HTTP 失败输出统一失败体，
// 字段与平台 AICodeaudit/docs/api/errors-and-conventions.md 同构。
// wire 值 / HTTP 状态 / retryable 语义由 error_contract_test.go 对拍
// contracts/worker-v1/schema/error.schema.json 与 fixtures/error-*.json 钉死；
// 新增码必须先改平台 ErrorCode 枚举与契约，再同步此处。
const (
	errCodeUnauthorized     = "UNAUTHORIZED"
	errCodeValidationFailed = "VALIDATION_FAILED"
	errCodeNotFound         = "NOT_FOUND"
	errCodeConflict         = "CONFLICT"
	errCodeResourceBusy     = "SCAN_RESOURCE_BUSY"
	errCodeResultNotReady   = "WORKER_RESULT_NOT_READY"
	errCodeResultExpired    = "WORKER_RESULT_EXPIRED"
	errCodeMethodNotAllowed = "METHOD_NOT_ALLOWED"
	errCodeInternal         = "INTERNAL_ERROR"
)

type errorBody struct {
	Success   bool   `json:"success"`
	ErrorCode string `json:"errorCode"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
	RequestID string `json:"requestId"`
}

func httpStatusForErrorCode(code string) int {
	switch code {
	case errCodeUnauthorized:
		return http.StatusUnauthorized
	case errCodeValidationFailed:
		return http.StatusBadRequest
	case errCodeNotFound:
		return http.StatusNotFound
	case errCodeConflict, errCodeResourceBusy, errCodeResultNotReady:
		return http.StatusConflict
	case errCodeResultExpired:
		return http.StatusGone
	case errCodeMethodNotAllowed:
		return http.StatusMethodNotAllowed
	default:
		return http.StatusInternalServerError
	}
}

func retryableForErrorCode(code string) bool {
	return code == errCodeResourceBusy
}

// allErrorCodes 返回本实现支持的 wire 全集（与 schema 对拍用，顺序无关）。
func allErrorCodes() []string {
	return []string{
		errCodeUnauthorized,
		errCodeValidationFailed,
		errCodeNotFound,
		errCodeConflict,
		errCodeResourceBusy,
		errCodeResultNotReady,
		errCodeResultExpired,
		errCodeMethodNotAllowed,
		errCodeInternal,
	}
}

// writeError 是本模块 HTTP 失败的唯一出口（原 {"error": message} 方言已退役）。
func writeError(writer http.ResponseWriter, errCode, message string) {
	writeJSON(writer, httpStatusForErrorCode(errCode), errorBody{
		Success:   false,
		ErrorCode: errCode,
		Message:   message,
		Retryable: retryableForErrorCode(errCode),
		RequestID: newRequestID(),
	})
}

func newRequestID() string {
	var data [4]byte
	if _, err := rand.Read(data[:]); err == nil {
		return hex.EncodeToString(data[:])
	}
	return "req00000"
}
