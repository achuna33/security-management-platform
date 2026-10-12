package com.codeaudit.code_audit_backend.audit.ai.engine;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LlmErrorClassifierTest {

    @Test
    void glm1113QuotaErrorIsNotRateLimit() {
        String glm1113 = "PluginInvokeError: [models] Error: Error code: 429, with error text "
                + "{\"error\":{\"code\":\"1113\",\"message\":\"余额不足或无可用资源包,请充值。\"}}";
        assertFalse(LlmErrorClassifier.isRateLimit(glm1113));
        assertTrue(LlmErrorClassifier.isQuotaExhausted(glm1113));
        String humanized = LlmErrorClassifier.humanize(glm1113);
        assertTrue(LlmErrorClassifier.isProviderFailure(humanized));
        assertEquals("模型供应商余额不足或无可用资源包（GLM 错误码 1113），请充值或更换模型后重试。",
                humanized);
    }

    @Test
    void transientStreamErrorsAreRetriable() {
        String broken = "PluginInvokeError: {\"args\":{},\"error_type\":\"ChunkedEncodingError\","
                + "\"message\":\"('Connection broken: IncompleteRead(0 bytes read, 512 more expected)', "
                + "IncompleteRead(0 bytes read, 512 more expected))\"}";
        assertTrue(LlmErrorClassifier.isTransientStream(broken));
        assertTrue(LlmErrorClassifier.isTransientStream("Connection reset by peer"));
        assertFalse(LlmErrorClassifier.isTransientStream("余额不足"));
        assertFalse(LlmErrorClassifier.isTransientStream(null));
    }

    @Test
    void genuineRateLimitStillRetriable() {
        String rpm = "Error code: 429, with error text {\"error\":{\"code\":\"1302\","
                + "\"message\":\"Rate limit reached for requests\"}}";
        assertTrue(LlmErrorClassifier.isRateLimit(rpm));
        assertFalse(LlmErrorClassifier.isQuotaExhausted(rpm));
    }

    @Test
    void humanizePointsToNativeModelSettingsNotDifyConsole() {
        String raw = "Model id: gpt-x, has no provider supported";
        String human = LlmErrorClassifier.humanize(raw);
        assertTrue(human.contains("设置 → AI 模型配置"));
        assertFalse(human.contains("Dify 控制台"));
    }

    @Test
    void memberBalanceInsufficientIsNotGlm1113Quota() {
        String raw = "{\"error\":{\"message\":\"成员余额不足\",\"type\":\"permission_error\"}}";
        assertFalse(LlmErrorClassifier.isQuotaExhausted(raw));
        String humanized = LlmErrorClassifier.humanize(raw);
        assertEquals("中转站账户余额不足，请到中转站平台充值或更换 API Key 后重试。", humanized);
    }
}
