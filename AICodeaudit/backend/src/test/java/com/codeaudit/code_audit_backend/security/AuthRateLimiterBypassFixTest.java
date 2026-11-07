package com.codeaudit.code_audit_backend.security;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import javax.servlet.http.HttpServletRequest;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 2026-11-06 权限排查回归（B3+B4）：登录限流加固。
 * <ul>
 *   <li>B3 大小写变体绕过：MySQL ci 排序规则下 Admin/aDmin 与 admin 同账号，按原串
 *       分别记账使单账号锁定永远无法累积——修复后记账键 trim+小写归一；</li>
 *   <li>B4 XFF 伪造：无条件采信 X-Forwarded-For 首段时每请求换随机值即可刷限速窗口
 *       ——修复后仅受信代理（auth.login.rate.trusted-proxies）场景从 XFF 还原真实 IP。</li>
 * </ul>
 */
class AuthRateLimiterBypassFixTest {

    private LoginRateLimiter limiter;
    private long now;

    @BeforeEach
    void setUp() {
        limiter = new LoginRateLimiter();
        ReflectionTestUtils.setField(limiter, "ipWindowSeconds", 60L);
        ReflectionTestUtils.setField(limiter, "ipMaxAttempts", 3);
        ReflectionTestUtils.setField(limiter, "lockMaxFailures", 2);
        ReflectionTestUtils.setField(limiter, "lockMinutes", 15L);
        ReflectionTestUtils.setField(limiter, "trustedProxiesConfig", "");
        limiter.logConfig();
        now = 1_000_000L;
    }

    private HttpServletRequest request(String remoteAddr, String xff) {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getRemoteAddr()).thenReturn(remoteAddr);
        when(request.getHeader("X-Forwarded-For")).thenReturn(xff);
        return request;
    }

    // ---- B3：账号锁定键归一 ----

    @Test
    void caseVariantsShareOneLockBucket() {
        limiter.recordFailure("Admin", now);
        limiter.recordFailure("aDmin", now + 1);
        Assertions.assertTrue(limiter.isUsernameLocked("ADmin", now + 2),
                "ci 排序规则下同账号的大小写变体必须累积失败计数（旧实现各自独立→绕过锁定）");
        Assertions.assertTrue(limiter.isUsernameLocked("admin", now + 2), "规范名查询同样命中");
    }

    @Test
    void whitespaceVariantsShareOneBucket() {
        limiter.recordFailure(" admin ", now);
        limiter.recordFailure("admin", now + 1);
        Assertions.assertTrue(limiter.isUsernameLocked("admin", now + 2), "首尾空白归一后同桶记账");
    }

    // ---- B4：XFF 受信代理门控 ----

    @Test
    void xffIgnoredWithoutTrustedProxyConfig() {
        // 直连对端 1.2.3.4 伪造任意 XFF —— 旧实现取首段 9.9.9.9 → 限速窗口被刷新
        Assertions.assertEquals("1.2.3.4",
                limiter.resolveClientIp(request("1.2.3.4", "9.9.9.9, 10.0.0.1")));
        Assertions.assertEquals("1.2.3.4", limiter.resolveClientIp(request("1.2.3.4", "8.8.8.8")));
    }

    @Test
    void realClientIpRestoredBehindTrustedProxy() {
        ReflectionTestUtils.setField(limiter, "trustedProxiesConfig", "10.0.0.1, 10.0.0.2");
        limiter.logConfig();
        // 单层 nginx：XFF = [客户端, 代理追加的 remoteAddr]，右起首个非受信项 = 真实客户端
        Assertions.assertEquals("203.0.113.7",
                limiter.resolveClientIp(request("10.0.0.1", "203.0.113.7, 10.0.0.1")));
        // 多层受信代理链
        Assertions.assertEquals("203.0.113.7",
                limiter.resolveClientIp(request("10.0.0.1", "203.0.113.7, 10.0.0.2, 10.0.0.1")));
        // 全链受信（内部调用）：取最左
        Assertions.assertEquals("10.0.0.2",
                limiter.resolveClientIp(request("10.0.0.1", "10.0.0.2, 10.0.0.1")));
        // 受信代理直连但无 XFF
        Assertions.assertEquals("10.0.0.1", limiter.resolveClientIp(request("10.0.0.1", null)));
    }

    @Test
    void spoofedXffNoLongerRefreshesRateWindow() {
        // 同一直连 IP 连续打满窗口：伪造随机 XFF 不能绕过（旧实现每个假 IP 一个新窗口）
        for (int i = 0; i < 3; i++) {
            Assertions.assertFalse(limiter.isIpRateLimited(
                    limiter.resolveClientIp(request("1.2.3.4", "fake-" + i)), now + i));
        }
        Assertions.assertTrue(limiter.isIpRateLimited(
                limiter.resolveClientIp(request("1.2.3.4", "fake-99")), now + 4),
                "直连 IP 维度限速必须生效");
    }
}
