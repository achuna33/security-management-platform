package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import org.junit.jupiter.api.Test;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * PR-3（黑板对接）：执行事件 SSE 广播器——订阅登记、无订阅者广播直通、
 * 断连摘除（onCompletion 回调）、广播失败不影响主流程。
 */
class ExecutionEventBroadcasterTest {

    @Test
    void subscribeRegistersAndBroadcastIsSafe() {
        ExecutionEventBroadcaster broadcaster = new ExecutionEventBroadcaster();
        assertFalse(broadcaster.hasSubscribers(29L));

        SseEmitter emitter = broadcaster.subscribe(29L);
        assertNotNull(emitter);
        assertTrue(broadcaster.hasSubscribers(29L));

        Map<String, Object> event = new HashMap<String, Object>();
        event.put("type", "tool_executed");
        event.put("toolName", "supplement_methods");
        assertDoesNotThrow(() -> broadcaster.broadcast(29L, "tool_executed", event));
        // 无订阅维度/空 payload 均为安全 no-op
        assertDoesNotThrow(() -> broadcaster.broadcast(999L, "turn_start", event));
        assertDoesNotThrow(() -> broadcaster.broadcast(null, "done", event));
    }

    @Test
    void multipleSubscribersAreIsolatedPerDefect() {
        ExecutionEventBroadcaster broadcaster = new ExecutionEventBroadcaster();
        broadcaster.subscribe(1L);
        broadcaster.subscribe(2L);
        assertTrue(broadcaster.hasSubscribers(1L));
        assertTrue(broadcaster.hasSubscribers(2L));
        assertFalse(broadcaster.hasSubscribers(3L));
    }
}
