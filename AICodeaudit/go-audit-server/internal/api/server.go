package api

import (
	"net/http"

	"com.codeaudit/go-audit-server/internal/config"
	"com.codeaudit/go-audit-server/internal/supplement"
)

// Server 装配 HTTP 路由。一期仅补码回调 + 健康检查;
// readiness/ensure、hit-defects SSE 等端点随 P1~P3 逐阶段补齐(契约见 contracts/ai-audit-v1)。
type Server struct {
	handler http.Handler
	policy  *supplement.Policy
	store   *supplement.RuntimeStore
	service *supplement.MethodService
}

// NewServer 装配依赖并构建路由。
func NewServer(reader *config.Reader) *Server {
	policy := supplement.NewPolicy(reader)
	store := supplement.NewRuntimeStore(supplement.NewTokenService(reader))
	service := supplement.NewMethodService()

	mux := http.NewServeMux()
	mux.Handle(supplementMethodsPath, NewSupplementHandler(policy, store, service))
	mux.Handle(internalBindingsPrefix, newInternalHandler(reader, store))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "UP"})
	})
	return &Server{handler: mux, policy: policy, store: store, service: service}
}

// Policy 暴露灰度门禁(编排器决定 DSL flavor 时复用同一判定)。
func (s *Server) Policy() *supplement.Policy { return s.policy }

// RuntimeStore 暴露运行时绑定存储,供编排器(P3)注册补码会话(签发 audit_token)。
func (s *Server) RuntimeStore() *supplement.RuntimeStore { return s.store }

// Handler 返回根 handler。
func (s *Server) Handler() http.Handler { return s.handler }
