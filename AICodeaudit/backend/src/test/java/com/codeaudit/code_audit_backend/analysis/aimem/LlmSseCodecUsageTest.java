package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.audit.ai.engine.codec.AnthropicSseCodec;
import com.codeaudit.code_audit_backend.audit.ai.engine.codec.DashScopeSseCodec;
import com.codeaudit.code_audit_backend.audit.ai.engine.codec.LlmSseCodec;
import com.codeaudit.code_audit_backend.audit.ai.engine.codec.OpenAiSseCodec;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** 方案 S1-3：三个协议 SSE codec 的 usage 解析（provider 未返回则保持 null）。 */
class LlmSseCodecUsageTest {

    @Test
    void openAiCodecParsesFinalChunkUsage() {
        OpenAiSseCodec codec = new OpenAiSseCodec();
        codec.feed(null, "{\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}", null);
        codec.feed(null, "{\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":35}}", null);
        codec.feed(null, "[DONE]", null);
        assertEquals(Long.valueOf(120L), codec.usagePromptTokens());
        assertEquals(Long.valueOf(35L), codec.usageCompletionTokens());
    }

    @Test
    void openAiCodecKeepsNullWhenProviderOmitsUsage() {
        OpenAiSseCodec codec = new OpenAiSseCodec();
        codec.feed(null, "{\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}", null);
        codec.feed(null, "[DONE]", null);
        assertEquals(null, codec.usagePromptTokens());
        assertEquals(null, codec.usageCompletionTokens());
    }

    @Test
    void dashScopeCodecParsesUsage() {
        LlmSseCodec codec = new DashScopeSseCodec();
        codec.feed(null, "{\"output\":{\"choices\":[{\"message\":{\"content\":\"hi\"}}],\"finish_reason\":\"stop\"},"
                + "\"usage\":{\"input_tokens\":88,\"output_tokens\":12}}", null);
        assertEquals(Long.valueOf(88L), codec.usagePromptTokens());
        assertEquals(Long.valueOf(12L), codec.usageCompletionTokens());
    }

    @Test
    void anthropicCodecCombinesStartAndDeltaUsage() {
        LlmSseCodec codec = new AnthropicSseCodec();
        codec.feed("message_start",
                "{\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":64}}}", null);
        codec.feed("message_delta",
                "{\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":9}}",
                null);
        codec.feed("message_stop", "{\"type\":\"message_stop\"}", null);
        assertEquals(Long.valueOf(64L), codec.usagePromptTokens());
        assertEquals(Long.valueOf(9L), codec.usageCompletionTokens());
    }
}
