// Package api 承载 go-audit-server 的 HTTP 面。
//
// 当前仅提供健康检查 /healthz。历史 HTTP 补码回调契约（POST /api/ai-audit/supplement-methods）
// 及内部双跑观测端点已随 Dify 拆除下线（P4/TODO-157）；补码域能力由 internal/supplement 在进程内提供，
// 不再有 HTTP 契约。
package api

import (
	"encoding/json"
	"net/http"
)

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(status)
	encoder := json.NewEncoder(w)
	// Java/Jackson 不转义非 ASCII;中文文案与代码块保持原样输出
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(payload)
}
