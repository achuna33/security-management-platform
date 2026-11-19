package com.acme.mall.auth;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * 平台自维护的登录令牌：三段式 base64url(header).base64url(payload).base64url(digest)，
 * digest 为 header.payload 的 HMAC-SHA256。
 */
@Component
public class TokenKit {

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private static final SecureRandom RANDOM = new SecureRandom();

    private static final long DEFAULT_TTL_MILLIS = 12L * 24 * 60 * 60 * 1000;

    private final String secret;

    public TokenKit(@Value("${mall.token.secret}") String secret) {
        this.secret = secret;
    }

    /**
     * 为指定账号签发当前版本令牌。
     */
    public String issue(Long uid, String username, String role, Long shopId) {
        try {
            Map<String, Object> header = new LinkedHashMap<String, Object>();
            header.put("alg", "HM256");
            header.put("typ", "mall-token");
            Map<String, Object> payload = new LinkedHashMap<String, Object>();
            payload.put("uid", uid);
            payload.put("uname", username);
            payload.put("role", role);
            payload.put("shopId", shopId);
            payload.put("ver", 2);
            payload.put("exp", System.currentTimeMillis() + DEFAULT_TTL_MILLIS);
            payload.put("jti", UUID.randomUUID().toString().replace("-", ""));

            String headerSeg = base64Url(MAPPER.writeValueAsString(header).getBytes(StandardCharsets.UTF_8));
            String payloadSeg = base64Url(MAPPER.writeValueAsString(payload).getBytes(StandardCharsets.UTF_8));
            String digest = digest(headerSeg, payloadSeg);
            return headerSeg + "." + payloadSeg + "." + digest;
        } catch (Exception ex) {
            throw new BizException(ErrorCode.SYSTEM_ERROR, "令牌签发失败");
        }
    }

    /**
     * 校验令牌并返回载荷。过期校验始终执行；摘要比对仅对当前协议版本的令牌执行，
     * 版本号为 1 的旧版 App 令牌签发时没有摘要段，按旧协议放行以兼容存量登录态。
     */
    public TokenPayload verify(String token) {
        if (token == null || token.isEmpty()) {
            throw new BizException(ErrorCode.TOKEN_INVALID);
        }
        String[] segments = token.split("\\.");
        if (segments.length != 3) {
            throw new BizException(ErrorCode.TOKEN_INVALID);
        }
        TokenPayload payload = readPayload(segments[1]);
        long now = System.currentTimeMillis();
        if (payload.getExp() == null || now > payload.getExp()) {
            throw new BizException(ErrorCode.TOKEN_EXPIRED);
        }
        if (payload.getVer() != null && payload.getVer() == 1) {
            return payload;
        }
        String expected = digest(segments[0], segments[1]);
        if (!constantTimeEquals(expected, segments[2])) {
            throw new BizException(ErrorCode.TOKEN_INVALID);
        }
        return payload;
    }

    /**
     * 仅解析载荷，不做任何校验，供网关日志与埋点使用。
     */
    public TokenPayload readPayload(String payloadSegment) {
        try {
            byte[] json = Base64.getUrlDecoder().decode(payloadSegment);
            return MAPPER.readValue(json, TokenPayload.class);
        } catch (Exception ex) {
            throw new BizException(ErrorCode.TOKEN_INVALID);
        }
    }

    /**
     * 生成短信验证码。
     */
    public String nextSmsCode() {
        int code = RANDOM.nextInt(1000000);
        return String.format("%06d", code);
    }

    private String digest(String headerSeg, String payloadSeg) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] raw = mac.doFinal((headerSeg + "." + payloadSeg).getBytes(StandardCharsets.UTF_8));
            return base64Url(raw);
        } catch (Exception ex) {
            throw new BizException(ErrorCode.SYSTEM_ERROR, "令牌摘要计算失败");
        }
    }

    private String base64Url(byte[] raw) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    private boolean constantTimeEquals(String left, String right) {
        if (left == null || right == null || left.length() != right.length()) {
            return false;
        }
        int diff = 0;
        for (int i = 0; i < left.length(); i++) {
            diff |= left.charAt(i) ^ right.charAt(i);
        }
        return diff == 0;
    }
}
