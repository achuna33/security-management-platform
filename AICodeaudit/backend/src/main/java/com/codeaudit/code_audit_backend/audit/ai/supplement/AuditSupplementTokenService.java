package com.codeaudit.code_audit_backend.audit.ai.supplement;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 内存版 audit_token 签发与校验（建设期旁路）。生产可后续换 Redis。
 */
@Component
public class AuditSupplementTokenService {

    private static final String HMAC_ALG = "HmacSHA256";
    private final SecureRandom secureRandom = new SecureRandom();
    private final Map<String, AuditSupplementSession> sessions = new ConcurrentHashMap<>();

    @Value("${ai.audit.supplement-token-ttl-seconds:1800}")
    private long ttlSeconds;

    @Value("${ai.audit.supplement-token-secret:aicodeaudit-supplement-dev-secret}")
    private String secret;

    public AuditSupplementSession issue(Long projectId, Long defectId, Long systemId) {
        return issue(projectId, defectId, systemId, null, null);
    }

    public AuditSupplementSession issue(Long projectId, Long defectId, Long systemId,
                                        Long pathId, String pathKeyHash) {
        long now = System.currentTimeMillis();
        long exp = now + Math.max(60, ttlSeconds) * 1000L;
        byte[] nonce = new byte[16];
        secureRandom.nextBytes(nonce);
        String nonceB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(nonce);
        String payload = projectId + "|" + defectId + "|" + exp + "|" + nonceB64;
        String sig = sign(payload);
        String token = Base64.getUrlEncoder().withoutPadding()
                .encodeToString((payload + "|" + sig).getBytes(StandardCharsets.UTF_8));
        AuditSupplementSession session = AuditSupplementSession.builder()
                .tokenId(token)
                .projectId(projectId)
                .defectId(defectId)
                .pathId(pathId)
                .pathKeyHash(pathKeyHash)
                .systemId(systemId)
                .issuedExpEpochMs(exp)
                .expiresAtEpochMs(exp)
                .build();
        sessions.put(token, session);
        return session;
    }

    public Optional<AuditSupplementSession> validate(String token) {
        if (token == null || token.trim().isEmpty()) {
            return Optional.empty();
        }
        AuditSupplementSession cached = sessions.get(token.trim());
        if (cached == null) {
            return Optional.empty();
        }
        long now = System.currentTimeMillis();
        if (cached.getExpiresAtEpochMs() < now) {
            sessions.remove(token.trim());
            return Optional.empty();
        }
        if (!verifyTokenStructure(token.trim(), cached)) {
            return Optional.empty();
        }
        // 滑动续期：长分段审计（最多 8 轮 × 单轮超时）可超过初始 TTL，
        // 补码持续命中时顺延有效期，避免 Dify 回调中途 401；
        // 以签发时刻 + 24h 为绝对上限，防止 token 被无限续期
        long ttlMs = Math.max(60, ttlSeconds) * 1000L;
        long hardCapMs = Math.max(cached.getIssuedExpEpochMs(), 0L) + 24L * 3600 * 1000;
        long refreshed = Math.min(now + ttlMs, hardCapMs);
        if (refreshed > cached.getExpiresAtEpochMs()) {
            cached.setExpiresAtEpochMs(refreshed);
        }
        return Optional.of(cached);
    }

    public void revoke(String token) {
        if (token != null) {
            sessions.remove(token.trim());
        }
    }

    /** 单测用：清空会话表 */
    void clearForTests() {
        sessions.clear();
    }

    private boolean verifyTokenStructure(String token, AuditSupplementSession session) {
        try {
            String decoded = new String(Base64.getUrlDecoder().decode(token), StandardCharsets.UTF_8);
            String[] parts = decoded.split("\\|");
            if (parts.length != 5) {
                return false;
            }
            long exp = Long.parseLong(parts[2]);
            // 滑动续期只改会话侧 expiresAtEpochMs；签名中的 exp 对应签发时刻 issuedExpEpochMs
            if (exp != session.getIssuedExpEpochMs()) {
                return false;
            }
            String payload = parts[0] + "|" + parts[1] + "|" + parts[2] + "|" + parts[3];
            String expected = sign(payload);
            return constantTimeEquals(expected, parts[4]);
        } catch (Exception e) {
            return false;
        }
    }

    private String sign(String payload) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALG);
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), HMAC_ALG));
            byte[] raw = mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        } catch (Exception e) {
            throw new IllegalStateException("HMAC failed", e);
        }
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null || a.length() != b.length()) {
            return false;
        }
        int r = 0;
        for (int i = 0; i < a.length(); i++) {
            r |= a.charAt(i) ^ b.charAt(i);
        }
        return r == 0;
    }
}
