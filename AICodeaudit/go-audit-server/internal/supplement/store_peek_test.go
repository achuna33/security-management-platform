package supplement

import (
	"testing"
	"time"

	"com.codeaudit/go-audit-server/internal/auditcore"
)

func TestRuntimeStorePeekReadOnly(t *testing.T) {
	tokenSvc, now := newTestTokenService(t)
	store := NewRuntimeStore(tokenSvc)
	defer store.ClearForTests()

	ctx := &auditcore.AuditContext{Language: auditcore.LangGo}
	session := store.Register(42, 1001, 1, ctx, nil, nil)

	snapshot := store.Peek(session.TokenID)
	if snapshot == nil {
		t.Fatal("expected snapshot")
	}
	if snapshot.ProjectID != 42 || snapshot.DefectID != 1001 || !snapshot.HasAuditContext {
		t.Fatalf("snapshot mismatch: %+v", snapshot)
	}
	if snapshot.ArchiveReady {
		t.Fatal("nil archive must report not ready")
	}
	if len(snapshot.SupplementedSignatures) != 0 {
		t.Fatalf("fresh session must have no supplemented signatures: %v", snapshot.SupplementedSignatures)
	}

	// Peek 不消费、不续期:过期后 Peek 仍能看到(只读),Resolve 才判无效
	*now = now.Add(time.Hour)
	if store.Peek(session.TokenID) == nil {
		t.Fatal("peek must stay read-only (no expiry enforcement)")
	}
	if store.Resolve(session.TokenID) != nil {
		t.Fatal("resolve must reject expired token")
	}

	if store.Peek("unknown-token") != nil {
		t.Fatal("unknown token must peek nil")
	}
	if store.Peek("") != nil {
		t.Fatal("empty token must peek nil")
	}
}
