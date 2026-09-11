package supplement

import (
	"strings"
	"sync"

	"com.codeaudit/go-audit-server/internal/auditcore"
)

// Binding 旁路补码运行时绑定:token 会话 + 已打开的归档与审计上下文。
type Binding struct {
	Session      *Session
	AuditContext *auditcore.AuditContext
	Archive      auditcore.Archive
	MethodBlocks auditcore.MethodBlockSource
}

// RuntimeStore 将 audit_token 映射到运行时上下文(对应 Java AuditSupplementRuntimeStore)。
// 建设期仅新路径注册;默认审计不写入。进程内内存态——与 Java 双跑时的共享约束
// 见 docs/go引擎/Go版Dify审计流程设计方案.md §八.1。
type RuntimeStore struct {
	tokenService *TokenService

	mu       sync.RWMutex
	bindings map[string]*Binding
}

// NewRuntimeStore 构造运行时绑定存储。
func NewRuntimeStore(tokenService *TokenService) *RuntimeStore {
	return &RuntimeStore{
		tokenService: tokenService,
		bindings:     map[string]*Binding{},
	}
}

// Register 签发令牌并绑定审计上下文与归档会话(不带路径维度)。
func (s *RuntimeStore) Register(projectID, defectID, systemID int64,
	ctx *auditcore.AuditContext, archive auditcore.Archive,
	methodBlocks auditcore.MethodBlockSource) *Session {
	return s.RegisterWithPath(projectID, defectID, systemID, 0, "", ctx, archive, methodBlocks)
}

// RegisterWithPath 签发带路径维度的令牌并绑定运行时上下文。
func (s *RuntimeStore) RegisterWithPath(projectID, defectID, systemID int64,
	pathID int64, pathKeyHash string,
	ctx *auditcore.AuditContext, archive auditcore.Archive,
	methodBlocks auditcore.MethodBlockSource) *Session {
	session := s.tokenService.IssueWithPath(projectID, defectID, systemID, pathID, pathKeyHash)
	s.mu.Lock()
	s.bindings[session.TokenID] = &Binding{
		Session:      session,
		AuditContext: ctx,
		Archive:      archive,
		MethodBlocks: methodBlocks,
	}
	s.mu.Unlock()
	return session
}

// Resolve 解析令牌;token 无效时同步清理绑定。
func (s *RuntimeStore) Resolve(token string) *Binding {
	session := s.tokenService.Validate(token)
	if session == nil {
		trimmed := strings.TrimSpace(token)
		if trimmed != "" {
			s.mu.Lock()
			delete(s.bindings, trimmed)
			s.mu.Unlock()
		}
		return nil
	}
	trimmed := strings.TrimSpace(token)
	s.mu.RLock()
	binding, exists := s.bindings[trimmed]
	s.mu.RUnlock()
	if !exists {
		return nil
	}
	binding.Session = session
	return binding
}

// Remove 移除绑定并撤销令牌。
func (s *RuntimeStore) Remove(token string) {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return
	}
	s.mu.Lock()
	delete(s.bindings, trimmed)
	s.mu.Unlock()
	s.tokenService.Revoke(trimmed)
}

// ClearForTests 清空全部状态(单测用)。
func (s *RuntimeStore) ClearForTests() {
	s.mu.Lock()
	s.bindings = map[string]*Binding{}
	s.mu.Unlock()
	s.tokenService.ClearForTests()
}
