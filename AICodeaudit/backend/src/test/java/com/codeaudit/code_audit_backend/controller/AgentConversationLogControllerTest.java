package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentConversationLogService;
import com.codeaudit.code_audit_backend.model.AgentConversationLogEntity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.http.ResponseEntity;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 10-PIAgent对话日志 v2 读取面——运行分组/增量游标/历史运行元数据/新字段透出。
 */
class AgentConversationLogControllerTest {

    private AgentConversationLogService service;
    private AgentConversationLogController controller;

    @BeforeEach
    void setUp() {
        service = mock(AgentConversationLogService.class);
        controller = new AgentConversationLogController(service);
    }

    private static AgentConversationLogEntity msg(long id, String runId, int turn, String role) {
        AgentConversationLogEntity e = new AgentConversationLogEntity();
        e.setId(id);
        e.setRunId(runId);
        e.setTurnNumber(turn);
        e.setRole(role);
        e.setContent(role + "-" + turn);
        return e;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> body(ResponseEntity<Map<String, Object>> resp) {
        return resp.getBody();
    }

    @Test
    void defaultQueryResolvesLatestRunAndExposesNewFields() {
        AgentConversationLogEntity latest = msg(21L, "run-2", 2, "assistant");
        when(service.findLatest(9L)).thenReturn(latest);
        AgentConversationLogEntity thinking = msg(20L, "run-2", 2, "assistant");
        thinking.setThinking("先查调用者…");
        thinking.setToolArgs("[{\"id\":\"c1\",\"name\":\"query_callers\"}]");
        thinking.setDurationMs(4200L);
        thinking.setPromptTokens(13212L);
        thinking.setCompletionTokens(5045L);
        thinking.setTruncated(true);
        when(service.findByRun(9L, "run-2")).thenReturn(Arrays.asList(msg(19L, "run-2", 2, "user"), thinking));
        when(service.aggregateRuns(9L)).thenReturn(new ArrayList<Object[]>());

        Map<String, Object> result = body(controller.defectConversation(9L, null, null));
        assertEquals("run-2", result.get("runId"));
        List<Map<String, Object>> messages = (List<Map<String, Object>>) result.get("messages");
        assertEquals(2, messages.size());
        Map<String, Object> assistant = messages.get(1);
        assertEquals(20L, assistant.get("id"));
        assertEquals("先查调用者…", assistant.get("thinking"));
        assertEquals(Boolean.TRUE, assistant.get("truncated"));
        assertNotNull(assistant.get("toolArgs"));
        assertEquals(4200L, assistant.get("durationMs"));
        Map<String, Object> summary = (Map<String, Object>) result.get("summary");
        assertEquals(13212L, ((Number) summary.get("tokensIn")).longValue());
        assertEquals(4200L, ((Number) summary.get("durationMs")).longValue());
    }

    @Test
    void explicitRunAndAfterIdUseCursorQuery() {
        when(service.findByRunAfterId(9L, "run-1", 30L))
                .thenReturn(new ArrayList<AgentConversationLogEntity>(Arrays.asList(msg(31L, "run-1", 2, "tool"))));

        Map<String, Object> result = body(controller.defectConversation(9L, "run-1", 30L));
        assertEquals("run-1", result.get("runId"));
        List<?> messages = (List<?>) result.get("messages");
        assertEquals(1, messages.size());
        Mockito.verify(service).findByRunAfterId(eq(9L), eq("run-1"), eq(30L));
    }

    @Test
    void legacyRowsFallBackToFullList() {
        AgentConversationLogEntity legacy = msg(5L, null, 1, "user");
        when(service.findLatest(9L)).thenReturn(legacy);
        when(service.findByDefect(9L)).thenReturn(new ArrayList<AgentConversationLogEntity>(Arrays.asList(legacy)));
        when(service.aggregateRuns(9L)).thenReturn(new ArrayList<Object[]>());

        Map<String, Object> result = body(controller.defectConversation(9L, null, null));
        assertEquals(1, ((List<?>) result.get("messages")).size());
    }

    @Test
    void noRecordsYieldEmptyMessagesAndRunsMetadataPassesThrough() {
        when(service.findLatest(9L)).thenReturn(null);
        when(service.aggregateRuns(9L)).thenReturn(new ArrayList<Object[]>(Arrays.asList(
                new Object[]{"run-2", 4L, 2, 18234L, 6913L, null},
                new Object[]{"run-1", 2L, 1, 900L, 100L, null})));

        Map<String, Object> result = body(controller.defectConversation(9L, null, null));
        assertEquals(0, ((List<?>) result.get("messages")).size());
        List<Map<String, Object>> runs = (List<Map<String, Object>>) result.get("runs");
        assertEquals(2, runs.size());
        assertEquals("run-2", runs.get(0).get("runId"));
        assertEquals(4, ((Number) runs.get(0).get("messages")).intValue());
        assertEquals(18234L, ((Number) runs.get(0).get("tokensIn")).longValue());
    }
}
