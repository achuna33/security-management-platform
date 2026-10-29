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

    @Test
    void providerContextTooLongErrorsAreRecognized() {
        // OpenAI
        assertTrue(LlmErrorClassifier.isContextTooLong(
                "Error code: 400 - {'error': {'code': 'context_length_exceeded', "
                        + "'message': \"This model's maximum context length is 8192 tokens. "
                        + "However, you requested 20000 tokens...\"}}"));
        // Anthropic
        assertTrue(LlmErrorClassifier.isContextTooLong(
                "Error code: 400 - {'type': 'error', 'error': {'type': 'invalid_request_error', "
                        + "'message': 'prompt is too long: 20000 tokens > 8192 maximum'}}"));
        // DashScope / Qwen
        assertTrue(LlmErrorClassifier.isContextTooLong(
                "Input length must be less than or equal to 6000 tokens, but 8192 tokens given"));
        // 中文供应商
        assertTrue(LlmErrorClassifier.isContextTooLong("输入超出模型上下文长度限制，请缩减输入"));
        assertTrue(LlmErrorClassifier.isContextTooLong("请求失败：输入token数量超过模型限制"));
        // 非超长类不误报
        assertFalse(LlmErrorClassifier.isContextTooLong(
                "Error code: 429, with error text {'message':'Rate limit reached'}"));
        assertFalse(LlmErrorClassifier.isContextTooLong("模型供应商余额不足"));
        assertFalse(LlmErrorClassifier.isContextTooLong("成员余额不足"));
        assertFalse(LlmErrorClassifier.isContextTooLong(null));
        assertFalse(LlmErrorClassifier.isContextTooLong(""));
    }

    @Test
    void contextTooLongHumanizesToActionableGuidance() {
        String humanized = LlmErrorClassifier.humanize(
                "Error code: 400 - {'error': {'code': 'context_length_exceeded'}}");
        assertTrue(humanized.contains("模型上下文长度超限"));
        assertTrue(humanized.contains("压缩上下文"));
        assertTrue(LlmErrorClassifier.isProviderFailure(humanized));
    }
}
