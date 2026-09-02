package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DifyStreamClientRateLimitTest {

    @Test
    void recognizesRateLimitRawMessages() {
        assertTrue(DifyStreamClient.isRateLimitMessage("HTTP 429 Too Many Requests"));
        assertTrue(DifyStreamClient.isRateLimitMessage("model rate limit exceeded"));
        assertTrue(DifyStreamClient.isRateLimitMessage("PluginInvokeError: Rate limit reached for requests"));
        assertTrue(DifyStreamClient.isRateLimitMessage("模型调用触发限流，请稍后重试或降低并发。"));
        assertTrue(DifyStreamClient.isRateLimitMessage("Requests per minute limit exceeded"));

        // 非限流错误不得误判（额度不足/供应商缺失是另一类故障，不退避重试）
        assertFalse(DifyStreamClient.isRateLimitMessage("insufficient_quota: billing hard limit"));
        assertFalse(DifyStreamClient.isRateLimitMessage("Model id: gpt-x, has no provider supported"));
        assertFalse(DifyStreamClient.isRateLimitMessage(null));
        assertFalse(DifyStreamClient.isRateLimitMessage("  "));
    }

    @Test
    void humanizesRateLimitToReadableHint() {
        assertEquals("模型调用触发限流，请稍后重试或降低并发。",
                DifyStreamClient.humanizeModelError("429 too many requests"));
    }
}
