package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.code_audit_backend.audit.ai.engine.codec.AnthropicSseCodec;
import com.codeaudit.code_audit_backend.audit.ai.engine.codec.DashScopeSseCodec;
import com.codeaudit.code_audit_backend.audit.ai.engine.codec.OpenAiSseCodec;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 三协议 SSE 编解码（纯函数）单测。 */
class LlmCodecsTest {

    private static final class Collector implements AuditLlmStreamCallback {
        final List<String> thinking = new ArrayList<>();
        final List<String> answer = new ArrayList<>();

        @Override
        public void onThinkingDelta(String delta) {
            thinking.add(delta);
        }

        @Override
        public void onAnswerDelta(String delta) {
            answer.add(delta);
        }
    }

    @Test
    void openAiCodecSplitsContentAndReasoning() {
        OpenAiSseCodec codec = new OpenAiSseCodec();
        Collector collector = new Collector();
        codec.feed(null, "{\"choices\":[{\"delta\":{\"reasoning_content\":\"思\"}}]}", collector);
        codec.feed(null, "{\"choices\":[{\"delta\":{\"content\":\"答\"}}]}", collector);
        codec.feed(null, "{\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}", collector);
        assertFalse(codec.isDone());
        codec.feed(null, "[DONE]", collector);
        assertTrue(codec.isDone());
        assertEquals("stop", codec.finishReason());
        assertEquals(java.util.Collections.singletonList("思"), collector.thinking);
        assertEquals(java.util.Collections.singletonList("答"), collector.answer);
    }

    @Test
    void openAiCodecAccumulatesStreamedToolCalls() {
        OpenAiSseCodec codec = new OpenAiSseCodec();
        Collector collector = new Collector();
        codec.feed(null, "{\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"pa\"}}]}}]}", collector);
        codec.feed(null, "{\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"th\\\":\\\"/skills/x\\\"}\"}}]}}]}", collector);
        codec.feed(null, "{\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}", collector);
        codec.feed(null, "[DONE]", collector);
        assertTrue(codec.isDone());
        assertEquals("tool_calls", codec.finishReason());
        assertEquals(1, codec.snapshotToolCalls().size());
        assertEquals("call_1", codec.snapshotToolCalls().get(0).getId());
        assertEquals("read", codec.snapshotToolCalls().get(0).getName());
        assertTrue(codec.snapshotToolCalls().get(0).getArguments().contains("/skills/x"));
    }

    @Test
    void openAiCodecIgnoresNoiseAndExtractsError() {
        OpenAiSseCodec codec = new OpenAiSseCodec();
        Collector collector = new Collector();
        codec.feed(null, ": keepalive", collector);
        codec.feed(null, "{\"id\":\"x\",\"object\":\"chat.completion.chunk\"}", collector);
        assertFalse(codec.isDone());
        assertEquals("quota exceeded", codec.extractError("{\"error\":{\"message\":\"quota exceeded\"}}"));
    }

    @Test
    void dashScopeCodecStopsOnFinishReason() {
        DashScopeSseCodec codec = new DashScopeSseCodec();
        Collector collector = new Collector();
        codec.feed(null, "{\"output\":{\"choices\":[{\"message\":{\"content\":\"你好\"}}]}}", collector);
        codec.feed(null, "{\"output\":{\"choices\":[],\"finish_reason\":\"stop\"},\"request_id\":\"r1\"}",
                collector);
        assertTrue(codec.isDone());
        assertEquals("stop", codec.finishReason());
        assertEquals(java.util.Collections.singletonList("你好"), collector.answer);
        assertEquals("InvalidApiKey: key bad",
                codec.extractError("{\"code\":\"InvalidApiKey\",\"message\":\"key bad\"}"));
    }

    @Test
    void dashScopeCodecKeepsParallelToolsAndDoesNotDuplicateResentArguments() {
        DashScopeSseCodec codec = new DashScopeSseCodec();
        Collector collector = new Collector();
        codec.feed(null, "{\"output\":{\"choices\":[{\"message\":{\"tool_calls\":["
                + "{\"index\":0,\"id\":\"r\",\"function\":{\"name\":\"read\",\"arguments\":\"{\\\"path\\\":\\\"/a\\\"}\"}},"
                + "{\"index\":1,\"id\":\"g\",\"function\":{\"name\":\"grep\",\"arguments\":\"{\\\"pattern\\\":\\\"sql\\\"}\"}}]}}]}}",
                collector);
        // A relay may repeat the complete first argument, then send only a
        // suffix.  The final values must remain valid and independently keyed.
        codec.feed(null, "{\"output\":{\"choices\":[{\"message\":{\"tool_calls\":["
                + "{\"index\":0,\"function\":{\"arguments\":\"{\\\"path\\\":\\\"/a\\\"}\"}},"
                + "{\"index\":1,\"function\":{\"arguments\":\"\"}}]}}],\"finish_reason\":\"tool_calls\"}}",
                collector);
        assertTrue(codec.isDone());
        assertEquals(2, codec.snapshotToolCalls().size());
        assertEquals("{\"path\":\"/a\"}", codec.snapshotToolCalls().get(0).getArguments());
        assertTrue(codec.snapshotToolCalls().get(1).getArguments().contains("pattern"));
    }

    @Test
    void anthropicCodecMergesRepeatedCompleteInputJsonAndKeepsEmptyText() {
        AnthropicSseCodec codec = new AnthropicSseCodec();
        Collector collector = new Collector();
        codec.feed("content_block_start", "{\"type\":\"content_block_start\",\"index\":0,"
                + "\"content_block\":{\"type\":\"tool_use\",\"id\":\"one\",\"name\":\"read\",\"input\":{}}}", collector);
        codec.feed("content_block_delta", "{\"type\":\"content_block_delta\",\"index\":0,"
                + "\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"/a\\\"}\"}}", collector);
        codec.feed("content_block_delta", "{\"type\":\"content_block_delta\",\"index\":0,"
                + "\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"/a\\\"}\"}}", collector);
        codec.feed("message_delta", "{\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}", collector);
        codec.feed("message_stop", "{\"type\":\"message_stop\"}", collector);
        assertEquals(1, codec.snapshotToolCalls().size());
        assertEquals("{\"path\":\"/a\"}", codec.snapshotToolCalls().get(0).getArguments());
        assertTrue(collector.answer.isEmpty());
    }

    @Test
    void anthropicCodecHandlesDeltasAndStop() {
        AnthropicSseCodec codec = new AnthropicSseCodec();
        Collector collector = new Collector();
        codec.feed("message_start", "{\"type\":\"message_start\"}", collector);
        codec.feed("content_block_delta",
                "{\"type\":\"content_block_delta\",\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"推理\"}}",
                collector);
        codec.feed("content_block_delta",
                "{\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"文本\"}}",
                collector);
        codec.feed("message_delta", "{\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}",
                collector);
        assertFalse(codec.isDone());
        codec.feed("message_stop", "{\"type\":\"message_stop\"}", collector);
        assertTrue(codec.isDone());
        assertEquals("end_turn", codec.finishReason());
        assertEquals(java.util.Collections.singletonList("推理"), collector.thinking);
        assertEquals(java.util.Collections.singletonList("文本"), collector.answer);
    }

    @Test
    void anthropicCodecAccumulatesToolUseBlocks() {
        AnthropicSseCodec codec = new AnthropicSseCodec();
        Collector collector = new Collector();
        codec.feed("content_block_start",
                "{\"type\":\"content_block_start\",\"index\":0,"
                        + "\"content_block\":{\"type\":\"tool_use\",\"id\":\"tool_1\","
                        + "\"name\":\"read\",\"input\":{}}}", collector);
        codec.feed("content_block_delta",
                "{\"type\":\"content_block_delta\",\"index\":0,"
                        + "\"delta\":{\"type\":\"input_json_delta\","
                        + "\"partial_json\":\"{\\\"path\\\":\\\"/target/A.java\\\"}\"}}", collector);
        codec.feed("message_delta",
                "{\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}", collector);
        codec.feed("message_stop", "{\"type\":\"message_stop\"}", collector);
        assertTrue(codec.isDone());
        assertEquals("tool_use", codec.finishReason());
        assertEquals(1, codec.snapshotToolCalls().size());
        assertEquals("read", codec.snapshotToolCalls().get(0).getName());
        assertTrue(codec.snapshotToolCalls().get(0).getArguments().contains("/target/A.java"));
    }
}
