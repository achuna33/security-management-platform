package api

import (
	"net/http"
)

// Server 装配 HTTP 路由。
//
// 当前仅暴露健康检查 /healthz；补码域组件（supplement.Policy / RuntimeStore / MethodService）
// 由编排器在进程内直接调用。历史 HTTP 补码回调端点和内部双跑观测端点已随 Dify 拆除下线（P4/TODO-157），
// readiness/ensure、hit-defects SSE 等端点按路线图逐阶段补齐。
type Server struct {
	handler http.Handler
}

// NewServer 构建路由。
func NewServer() *Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "UP"})
	})
	return &Server{handler: mux}
}

// Handler 返回根 handler。
func (s *Server) Handler() http.Handler { return s.handler }
