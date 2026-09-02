package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DifyStreamClientQuotaTest {

    @Test
    void glm1113QuotaErrorIsNotRateLimit() {
        String glm1113 = "PluginInvokeError: [models] Error: Error code: 429, with error text "
                + "{\"error\":{\"code\":\"1113\",\"message\":\"余额不足或无可用资源包,请充值。\"}}";
        // 429 状态但为余额不足：不退避重试，人读文案指向充值
        assertFalse(DifyStreamClient.isRateLimitMessage(glm1113));
        assertTrue(DifyStreamClient.isQuotaExhaustedMessage(glm1113));
        String humanized = DifyStreamClient.humanizeModelError(glm1113);
        assertTrue(DifyStreamClient.isWorkflowFailureMessage(humanized));
        assertEquals("模型供应商余额不足或无可用资源包（GLM 错误码 1113），请充值或更换模型后重试。",
                humanized);
    }

    @Test
    void transientStreamErrorsAreRetriable() {
        String broken = "PluginInvokeError: {\"args\":{},\"error_type\":\"ChunkedEncodingError\","
                + "\"message\":\"('Connection broken: IncompleteRead(0 bytes read, 512 more expected)', "
                + "IncompleteRead(0 bytes read, 512 more expected))\"}";
        assertTrue(DifyStreamClient.isTransientStreamError(broken));
        assertTrue(DifyStreamClient.isTransientStreamError("Connection reset by peer"));
        assertFalse(DifyStreamClient.isTransientStreamError("余额不足"));
        assertFalse(DifyStreamClient.isTransientStreamError(null));
    }

    @Test
    void genuineRateLimitStillRetriable() {
        String rpm = "Error code: 429, with error text {\"error\":{\"code\":\"1302\","
                + "\"message\":\"Rate limit reached for requests\"}}";
        assertTrue(DifyStreamClient.isRateLimitMessage(rpm));
        assertFalse(DifyStreamClient.isQuotaExhaustedMessage(rpm));
    }
}
