package com.codeaudit.code_audit_backend.audit.ai.engine;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * chat 与批量审计重试档位（RetryProfile）：
 * 批量档必须与历史行为逐值一致（3 次 / 20s 基退避 / 120s 封顶 / 无抖动），
 * chat 档短退避 + 抖动有界——交互场景快失败不挂 20 分钟。
 */
class SkillEngineInvokerRetryProfileTest {

    private SkillEngineInvoker invoker;

    @BeforeEach
    void setUp() {
        invoker = new SkillEngineInvoker(null, null, null);
        ReflectionTestUtils.setField(invoker, "rateLimitMaxRetries", 3);
        ReflectionTestUtils.setField(invoker, "rateLimitRetryBaseDelaySeconds", 20);
        ReflectionTestUtils.setField(invoker, "chatRetryMax", 2);
        ReflectionTestUtils.setField(invoker, "chatRetryBaseDelaySeconds", 3);
        ReflectionTestUtils.setField(invoker, "chatRetryMaxDelaySeconds", 30);
        ReflectionTestUtils.setField(invoker, "chatRetryJitter", true);
    }

    @Test
    void batchProfileKeepsLegacyValuesExactly() {
        SkillEngineInvoker.RetryProfile profile = invoker.retryProfileFor(false);
        assertEquals(3, profile.getMaxRetries());
        // 历史公式 min(120, 20 * 2^attempt)：20s / 40s / 80s，无抖动逐值一致
        assertEquals(20_000L, profile.backoffDelayMs(0, new Random()));
        assertEquals(40_000L, profile.backoffDelayMs(1, new Random()));
        assertEquals(80_000L, profile.backoffDelayMs(2, new Random()));
        assertEquals(120_000L, profile.backoffDelayMs(5, new Random()));
        assertEquals(120_000L, profile.backoffDelayMs(30, new Random()));
    }

    @Test
    void chatProfileUsesShortBackoffWithinJitterBounds() {
        SkillEngineInvoker.RetryProfile profile = invoker.retryProfileFor(true);
        assertEquals(2, profile.getMaxRetries());
        assertTrue(profile.isJitter());
        Random random = new Random(42);
        for (int i = 0; i < 200; i++) {
            // attempt 0：capped=3s → 抖动区间 [1.5s, 3s]
            long first = profile.backoffDelayMs(0, random);
            assertTrue(first >= 1500L && first <= 3000L, "attempt0 backoff 越界: " + first);
            // attempt 1：capped=6s → 抖动区间 [3s, 6s]
            long second = profile.backoffDelayMs(1, random);
            assertTrue(second >= 3000L && second <= 6000L, "attempt1 backoff 越界: " + second);
        }
        // 高轮次封顶 30s：capped=30 → 区间 [15s, 30s]
        long capped = profile.backoffDelayMs(8, random);
        assertTrue(capped >= 15_000L && capped <= 30_000L, "封顶 backoff 越界: " + capped);
    }

    @Test
    void chatJitterDisabledGivesExactValues() {
        SkillEngineInvoker.RetryProfile profile =
                new SkillEngineInvoker.RetryProfile(2, 3, 30, false);
        assertEquals(3_000L, profile.backoffDelayMs(0, new Random()));
        assertEquals(6_000L, profile.backoffDelayMs(1, new Random()));
    }

    @Test
    void chatTotalRetryBudgetStaysInteractive() {
        // 设计验收口径：chat 单轮最坏重试总等待 ≤ ~45s（3+6+30 封顶档叠加），远小于批量 240s
        SkillEngineInvoker.RetryProfile profile = invoker.retryProfileFor(true);
        long worst = 0;
        for (int attempt = 0; attempt < profile.getMaxRetries(); attempt++) {
            worst += profile.backoffDelayMs(attempt, new Random(1));
        }
        assertTrue(worst <= 45_000L, "chat 重试总预算超限: " + worst + "ms");
    }

    @Test
    void profileSelectionFollowsChatModelScope() {
        assertEquals(3, invoker.retryProfileFor(false).getMaxRetries());
        assertEquals(2, invoker.retryProfileFor(true).getMaxRetries());
        // 缓存复用（同一档位同一实例，值不可变）
        assertTrue(invoker.retryProfileFor(true) == invoker.retryProfileFor(true));
    }
}
