package supplement

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"com.codeaudit/go-audit-server/internal/config"
)

func newTestTokenService(t *testing.T) (*TokenService, *time.Time) {
	t.Helper()
	svc := NewTokenService(config.New(map[string]string{
		config.KeySupplementTokenSecret:     "test-secret",
		config.KeySupplementTokenTTLSeconds: "1800",
	}, nil, nil))
	now := time.UnixMilli(1_700_000_000_000)
	svc.now = func() time.Time { return now }
	return svc, &now
}

func TestTokenIssueValidateRoundTrip(t *testing.T) {
	svc, _ := newTestTokenService(t)
	session := svc.Issue(12, 345, 1)
	if session.ProjectID != 12 || session.DefectID != 345 || session.SystemID != 1 {
		t.Fatalf("session fields mismatch: %+v", session)
	}
	if got := svc.Validate(session.TokenID); got == nil {
		t.Fatal("expected valid session")
	} else if got.TokenID != session.TokenID {
		t.Fatalf("token mismatch: %s", got.TokenID)
	}
}

func TestTokenValidateTrimsWhitespace(t *testing.T) {
	svc, _ := newTestTokenService(t)
	session := svc.Issue(1, 2, 3)
	if svc.Validate("  "+session.TokenID+"\n") == nil {
		t.Fatal("expected trimmed token to validate")
	}
}

func TestTokenExpiredRemoved(t *testing.T) {
	svc, now := newTestTokenService(t)
	session := svc.Issue(1, 2, 3)
	*now = now.Add(31 * time.Minute)
	if svc.Validate(session.TokenID) != nil {
		t.Fatal("expected expired token to be rejected")
	}
	// 过期后再签同形 token:会话表已清理,不能复活
	if svc.Validate(session.TokenID) != nil {
		t.Fatal("expected cleaned session to stay removed")
	}
}

func TestTokenTamperedSignatureRejected(t *testing.T) {
	svc, _ := newTestTokenService(t)
	session := svc.Issue(1, 2, 3)
	raw, err := base64.RawURLEncoding.DecodeString(session.TokenID)
	if err != nil {
		t.Fatalf("decode token: %v", err)
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 5 {
		t.Fatalf("expected 5 segments, got %d", len(parts))
	}
	parts[4] = parts[4] + "x" // 破坏签名
	tampered := base64.RawURLEncoding.EncodeToString([]byte(strings.Join(parts, "|")))
	if svc.Validate(tampered) != nil {
		t.Fatal("expected tampered signature to be rejected")
	}
}

func TestTokenSlidingRenewalWithHardCap(t *testing.T) {
	svc, now := newTestTokenService(t)
	session := svc.Issue(1, 2, 3)
	issuedExp := session.IssuedExpEpochMs

	// 半个 TTL 后校验:有效期顺延到 now+TTL
	*now = now.Add(15 * time.Minute)
	refreshed := svc.Validate(session.TokenID)
	if refreshed == nil {
		t.Fatal("expected valid session")
	}
	want := now.UnixMilli() + 1800*1000
	if refreshed.ExpiresAtEpochMs != want {
		t.Fatalf("expected sliding expiry %d, got %d", want, refreshed.ExpiresAtEpochMs)
	}

	// 超过签发 + 24h:续期被硬上限钉住,随后过期
	*now = time.UnixMilli(issuedExp + 25*time.Hour.Milliseconds())
	if svc.Validate(session.TokenID) != nil {
		t.Fatal("expected token beyond hard cap to expire")
	}
}

func TestTokenMinTTLCeiling(t *testing.T) {
	svc := NewTokenService(config.New(map[string]string{
		config.KeySupplementTokenSecret:     "s",
		config.KeySupplementTokenTTLSeconds: "1", // 低于下限 60s,按 60s 生效
	}, nil, nil))
	fixed := time.UnixMilli(1_700_000_000_000)
	svc.now = func() time.Time { return fixed }
	session := svc.Issue(1, 1, 1)
	want := fixed.UnixMilli() + 60*1000
	if session.IssuedExpEpochMs != want {
		t.Fatalf("expected min TTL 60s exp=%d, got %d", want, session.IssuedExpEpochMs)
	}
}

func TestTokenRevoke(t *testing.T) {
	svc, _ := newTestTokenService(t)
	session := svc.Issue(1, 2, 3)
	svc.Revoke(session.TokenID)
	if svc.Validate(session.TokenID) != nil {
		t.Fatal("expected revoked token to be rejected")
	}
}

func TestRuntimeStoreRegisterResolveRemove(t *testing.T) {
	tokenSvc, _ := newTestTokenService(t)
	store := NewRuntimeStore(tokenSvc)
	defer store.ClearForTests()

	session := store.Register(7, 8, 9, nil, nil, nil)
	binding := store.Resolve(session.TokenID)
	if binding == nil {
		t.Fatal("expected binding resolved")
	}
	if binding.Session.ProjectID != 7 {
		t.Fatalf("project mismatch: %d", binding.Session.ProjectID)
	}

	store.Remove(session.TokenID)
	if store.Resolve(session.TokenID) != nil {
		t.Fatal("expected binding removed")
	}
}

func TestRuntimeStoreInvalidTokenClearsBinding(t *testing.T) {
	tokenSvc, now := newTestTokenService(t)
	store := NewRuntimeStore(tokenSvc)
	defer store.ClearForTests()

	session := store.Register(1, 2, 3, nil, nil, nil)
	*now = now.Add(time.Hour)
	if store.Resolve(session.TokenID) != nil {
		t.Fatal("expected expired binding to resolve nil")
	}
	// 会话过期触发绑定清理:回拨时钟后也不能再解析
	*now = now.Add(-2 * time.Hour)
	if store.Resolve(session.TokenID) != nil {
		t.Fatal("expected binding cleaned after expiry")
	}
}
