package supplement

import "strings"

// BindingSnapshot 绑定的可序列化快照(供跨进程互查/运维观测)。
// AuditContext 与 Archive 是进程内对象,不在快照内——对侧需要时按 finding 数据重建,
// 互查端点的定位是会话状态与配额观测(设计文档 §4.7 双跑共享约束的只读面)。
type BindingSnapshot struct {
	ProjectID              int64    `json:"projectId"`
	DefectID               int64    `json:"defectId"`
	PathID                 int64    `json:"pathId"`
	PathKeyHash            string   `json:"pathKeyHash"`
	SystemID               int64    `json:"systemId"`
	IssuedExpEpochMs       int64    `json:"issuedExpEpochMs"`
	ExpiresAtEpochMs       int64    `json:"expiresAtEpochMs"`
	SupplementedSignatures []string `json:"supplementedSignatures"`
	ArchiveReady           bool     `json:"archiveReady"`
	HasAuditContext        bool     `json:"hasAuditContext"`
}

// Peek 只读查看绑定,不做校验、不滑动续期(观测/互查用,区别于 Resolve 的消费语义)。
func (s *RuntimeStore) Peek(token string) *BindingSnapshot {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return nil
	}
	s.mu.RLock()
	binding, exists := s.bindings[trimmed]
	s.mu.RUnlock()
	if !exists || binding == nil || binding.Session == nil {
		return nil
	}
	session := binding.Session
	snapshot := &BindingSnapshot{
		ProjectID:              session.ProjectID,
		DefectID:               session.DefectID,
		PathID:                 session.PathID,
		PathKeyHash:            session.PathKeyHash,
		SystemID:               session.SystemID,
		IssuedExpEpochMs:       session.IssuedExpEpochMs,
		ExpiresAtEpochMs:       session.ExpiresAtEpochMs,
		SupplementedSignatures: []string{},
		ArchiveReady:           binding.Archive != nil && binding.Archive.IsZipReady(),
		HasAuditContext:        binding.AuditContext != nil,
	}
	if session.SupplementedSignatures != nil {
		snapshot.SupplementedSignatures = session.SupplementedSignatures.Items()
	}
	return snapshot
}
