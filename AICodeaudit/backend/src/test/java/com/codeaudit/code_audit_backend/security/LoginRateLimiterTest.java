package com.codeaudit.code_audit_backend.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 登录限流回归（第二类安全整改）：
 * IP 滑动窗口超速、账号失败锁定/成功清零/锁定期拒绝、窗口滑动恢复。
 */
class LoginRateLimiterTest {

    private LoginRateLimiter limiter;
    private long now;

    @BeforeEach
    void setUp() {
        limiter = new LoginRateLimiter();
        ReflectionTestUtils.setField(limiter, "ipWindowSeconds", 60L);
        ReflectionTestUtils.setField(limiter, "ipMaxAttempts", 3);
        ReflectionTestUtils.setField(limiter, "lockMaxFailures", 2);
        ReflectionTestUtils.setField(limiter, "lockMinutes", 15L);
        now = 1_000_000L;
    }

    @Test
    void ipRateLimitKicksInAboveWindowMax() {
        assertFalse(limiter.isIpRateLimited("10.0.0.1", now));
        assertFalse(limiter.isIpRateLimited("10.0.0.1", now + 1000));
        assertFalse(limiter.isIpRateLimited("10.0.0.1", now + 2000), "上限 3：前 3 次放行");
        assertTrue(limiter.isIpRateLimited("10.0.0.1", now + 3000), "第 4 次必须被限速");
        assertFalse(limiter.isIpRateLimited("10.0.0.2", now + 3000), "其他 IP 不受影响");
    }

    @Test
    void ipWindowSlidesAndRecovers() {
        for (int i = 0; i < 3; i++) {
            assertFalse(limiter.isIpRateLimited("10.0.0.1", now + i * 1000L));
        }
        assertTrue(limiter.isIpRateLimited("10.0.0.1", now + 3000));
        // 旧记录滑出窗口后恢复
        assertFalse(limiter.isIpRateLimited("10.0.0.1", now + 61_000),
                "窗口滑过后应恢复放行");
    }

    @Test
    void usernameLocksAfterConsecutiveFailures() {
        assertFalse(limiter.isUsernameLocked("alice", now));
        limiter.recordFailure("alice", now);
        assertFalse(limiter.isUsernameLocked("alice", now + 1), "未达阈值不锁");
        limiter.recordFailure("alice", now + 2);
        assertTrue(limiter.isUsernameLocked("alice", now + 3), "连续失败达阈值必须锁定");
        assertTrue(limiter.isUsernameLocked("alice", now + 14 * 60_000L), "锁定期内持续拒绝");
        assertFalse(limiter.isUsernameLocked("alice", now + 16 * 60_000L), "锁定期过后恢复");
    }

    @Test
    void successResetsFailureCounter() {
        limiter.recordFailure("bob", now);
        limiter.recordSuccess("bob");
        limiter.recordFailure("bob", now + 1);
        assertFalse(limiter.isUsernameLocked("bob", now + 2),
                "成功登录清零后重新计数，单次失败不触发锁定");
    }

    @Test
    void nullAndEmptyInputsAreIgnored() {
        assertFalse(limiter.isIpRateLimited(null, now));
        assertFalse(limiter.isUsernameLocked(null, now));
        assertFalse(limiter.isUsernameLocked("", now));
        limiter.recordFailure(null, now);
        limiter.recordSuccess(null);
    }
}
