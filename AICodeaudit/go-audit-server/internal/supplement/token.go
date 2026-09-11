package supplement

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strconv"
	"strings"
	"sync"
	"time"

	"com.codeaudit/go-audit-server/internal/config"
)

// 默认值与 Java @Value 缺省一致。
const (
	defaultTokenTTLSeconds = 1800
	defaultTokenSecret     = "aicodeaudit-supplement-dev-secret"
	minTokenTTLSeconds     = 60
	// 滑动续期绝对上限:签发时刻 + 24h。
	tokenHardCapWindow = 24 * time.Hour
)

// Session 旁路补码会话:绑定 finding 与已补签名(对应 Java AuditSupplementSession)。
type Session struct {
	TokenID     string
	ProjectID   int64
	DefectID    int64
	PathID      int64
	PathKeyHash string
	SystemID    int64
	// IssuedExpEpochMs 签发时写入 HMAC 的原始过期时间;滑动续期后保持不变用于签名校验。
	IssuedExpEpochMs int64
	// ExpiresAtEpochMs 当前有效过期时间;补码持续命中时滑动后移(不超过签发 + 24h)。
	ExpiresAtEpochMs int64
	// SupplementedSignatures 已补发签名(有序去重)。
	SupplementedSignatures *StringSet
}

// TokenService 内存版 audit_token 签发与校验(对应 Java AuditSupplementTokenService)。
// token 格式:base64url(projectId|defectId|exp|nonceB64|HMAC-SHA256(payload));
// 生产可换 Redis(建设期旁路,与 Java 同)。
type TokenService struct {
	reader   *config.Reader
	now      func() time.Time
	mu       sync.Mutex
	sessions map[string]*Session
}

// NewTokenService 构造;reader 为 nil 时用默认配置。
func NewTokenService(reader *config.Reader) *TokenService {
	if reader == nil {
		reader = config.New(nil, nil, nil)
	}
	return &TokenService{
		reader:   reader,
		now:      time.Now,
		sessions: map[string]*Session{},
	}
}

// Issue 签发补码会话令牌(不带路径维度)。
func (s *TokenService) Issue(projectID, defectID, systemID int64) *Session {
	return s.IssueWithPath(projectID, defectID, systemID, 0, "")
}

// IssueWithPath 签发带路径维度的会话令牌。
func (s *TokenService) IssueWithPath(projectID, defectID, systemID int64, pathID int64, pathKeyHash string) *Session {
	ctx := context.Background()
	ttlSeconds := s.reader.ReadInt(ctx, config.KeySupplementTokenTTLSeconds, defaultTokenTTLSeconds)
	if ttlSeconds < minTokenTTLSeconds {
		ttlSeconds = minTokenTTLSeconds
	}
	nowMs := s.now().UnixMilli()
	exp := nowMs + int64(ttlSeconds)*1000

	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		// 密码学随机源失败不可恢复;与 Java SecureRandom 语义一致(直接失败优于降级)
		panic("supplement token: entropy source unavailable: " + err.Error())
	}
	nonceB64 := base64.RawURLEncoding.EncodeToString(nonce)
	payload := strings.Join([]string{
		strconv.FormatInt(projectID, 10),
		strconv.FormatInt(defectID, 10),
		strconv.FormatInt(exp, 10),
		nonceB64,
	}, "|")
	sig := s.sign(payload)
	token := base64.RawURLEncoding.EncodeToString([]byte(payload + "|" + sig))

	session := &Session{
		TokenID:                token,
		ProjectID:              projectID,
		DefectID:               defectID,
		PathID:                 pathID,
		PathKeyHash:            pathKeyHash,
		SystemID:               systemID,
		IssuedExpEpochMs:       exp,
		ExpiresAtEpochMs:       exp,
		SupplementedSignatures: NewStringSet(),
	}
	s.mu.Lock()
	s.sessions[token] = session
	s.mu.Unlock()
	return session
}

// Validate 校验并返回会话;过期/结构非法返回 nil。
// 命中时滑动续期(上限签发 + 24h),避免 Dify 回调中途 401。
func (s *TokenService) Validate(token string) *Session {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	session, exists := s.sessions[trimmed]
	if !exists {
		return nil
	}
	nowMs := s.now().UnixMilli()
	if session.ExpiresAtEpochMs < nowMs {
		delete(s.sessions, trimmed)
		return nil
	}
	if !s.verifyTokenStructure(trimmed, session) {
		return nil
	}
	ttlSeconds := s.reader.ReadInt(context.Background(), config.KeySupplementTokenTTLSeconds, defaultTokenTTLSeconds)
	if ttlSeconds < minTokenTTLSeconds {
		ttlSeconds = minTokenTTLSeconds
	}
	ttlMs := int64(ttlSeconds) * 1000
	hardCapMs := session.IssuedExpEpochMs + tokenHardCapWindow.Milliseconds()
	refreshed := minInt64(nowMs+ttlMs, hardCapMs)
	if refreshed > session.ExpiresAtEpochMs {
		session.ExpiresAtEpochMs = refreshed
	}
	return session
}

// Revoke 撤销会话。
func (s *TokenService) Revoke(token string) {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return
	}
	s.mu.Lock()
	delete(s.sessions, trimmed)
	s.mu.Unlock()
}

// ClearForTests 清空会话表(单测用)。
func (s *TokenService) ClearForTests() {
	s.mu.Lock()
	s.sessions = map[string]*Session{}
	s.mu.Unlock()
}

// verifyTokenStructure 校验 base64url 解码后的五段结构与 HMAC(常数时间比较)。
func (s *TokenService) verifyTokenStructure(token string, session *Session) bool {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return false
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 5 {
		return false
	}
	exp, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil {
		return false
	}
	// 滑动续期只改会话侧过期时间;签名中的 exp 对应签发时刻
	if exp != session.IssuedExpEpochMs {
		return false
	}
	payload := parts[0] + "|" + parts[1] + "|" + parts[2] + "|" + parts[3]
	expected := s.sign(payload)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(parts[4])) == 1
}

func (s *TokenService) sign(payload string) string {
	secret := s.reader.ReadValue(context.Background(), config.KeySupplementTokenSecret, defaultTokenSecret)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
