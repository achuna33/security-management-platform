package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.agent.record.AgentExecutionEventRecord;
import com.codeaudit.code_audit_backend.agent.record.AgentExecutionEventService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;
import java.util.Map;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * PR-1（黑板对接）：漏洞审计链路执行事件记录器——GraphListener 观测 →
 * agent_execution_events（带 defectId）。验证事件序（RUN_START→TURN/TOOL→RUN_END）、
 * payload 口径、NO_OP 降级与失败不外抛。
 */
class AuditExecutionEventRecorderTest {

    private static List<AgentExecutionEventRecord> captureAll(
            AgentExecutionEventService service, int expectedCalls) {
        ArgumentCaptor<AgentExecutionEventRecord> captor =
                ArgumentCaptor.forClass(AgentExecutionEventRecord.class);
        verify(service, times(expectedCalls)).record(captor.capture());
        return captor.getAllValues();
    }

    @Test
    void recordsFullLifecycleInOrder() {
        AgentExecutionEventService service = mock(AgentExecutionEventService.class);
        AuditExecutionEventRecorder recorder =
                AuditExecutionEventRecorder.start(service, 7L, 29L);

        assertTrue(recorder.isRecording());

        recorder.turnStart(1);
        recorder.toolResult(1, "supplement_methods", 1200L, true);
        recorder.turnEnd(1, 1500, 400);
        recorder.runEnd(true, 2, 3000, 800);

        List<AgentExecutionEventRecord> events = captureAll(service, 5);
        AgentExecutionEventRecord runStart = events.get(0);
        assertEquals("RUN_START", runStart.getEventType());
        assertEquals("RUNNING", runStart.getStatus());
        assertEquals(Long.valueOf(29L), runStart.getDefectId());
        assertEquals(Long.valueOf(7L), runStart.getProjectId());
        assertTrue(runStart.getRunId().startsWith("defect-audit-29-"));

        AgentExecutionEventRecord turnStart = events.get(1);
        assertEquals("TURN_START", turnStart.getEventType());
        assertEquals(Integer.valueOf(1), turnStart.getTurn());

        AgentExecutionEventRecord tool = events.get(2);
        assertEquals("TOOL_RESULT", tool.getEventType());
        assertEquals("supplement_methods", tool.getToolName());
        assertEquals(Long.valueOf(1200L), tool.getDurationMs());
        assertEquals(Boolean.TRUE, tool.getPayload().get("success"));
        assertEquals(Integer.valueOf(1), tool.getPayload().get("turn"));

        AgentExecutionEventRecord turnEnd = events.get(3);
        assertEquals("TURN_END", turnEnd.getEventType());
        assertEquals(Integer.valueOf(1500), turnEnd.getPayload().get("promptTokens"));
        assertEquals(Integer.valueOf(400), turnEnd.getPayload().get("completionTokens"));

        AgentExecutionEventRecord runEnd = events.get(4);
        assertEquals("RUN_END", runEnd.getEventType());
        assertEquals("SUCCESS", runEnd.getStatus());
        Map<String, Object> payload = runEnd.getPayload();
        assertEquals(Integer.valueOf(2), payload.get("turns"));
        assertEquals(Long.valueOf(3000L), payload.get("tokensIn"));
        assertEquals(Long.valueOf(800L), payload.get("tokensOut"));
        assertEquals(Integer.valueOf(1), payload.get("toolCalls"));
    }

    @Test
    void failedRunRecordsFailedStatusAndToolFailure() {
        AgentExecutionEventService service = mock(AgentExecutionEventService.class);
        AuditExecutionEventRecorder recorder =
                AuditExecutionEventRecorder.start(service, 7L, 30L);

        recorder.toolResult(1, "expand_frontier", 80L, false);
        recorder.runEnd(false, 1, 100, 20);

        List<AgentExecutionEventRecord> events2 = captureAll(service, 3);
        AgentExecutionEventRecord tool = events2.get(1);
        assertEquals("FAILED", tool.getStatus());
        assertEquals(Boolean.FALSE, tool.getPayload().get("success"));

        AgentExecutionEventRecord runEnd = events2.get(2);
        assertEquals("FAILED", runEnd.getStatus());
        assertEquals(Integer.valueOf(1), runEnd.getPayload().get("toolCalls"));
    }

    @Test
    void noOpWhenServiceOrDimensionsMissing() {
        AuditExecutionEventRecorder noService = AuditExecutionEventRecorder.start(null, 7L, 29L);
        AuditExecutionEventRecorder noDefect = AuditExecutionEventRecorder.start(mock(AgentExecutionEventService.class), 7L, null);

        for (AuditExecutionEventRecorder recorder : java.util.Arrays.asList(noService, noDefect)) {
            assertFalse(recorder.isRecording());
            recorder.turnStart(1);
            recorder.toolResult(1, "t", 1L, true);
            recorder.turnEnd(1, 1, 1);
            recorder.runEnd(true, 1, 1, 1);
        }
        // NO_OP 不触达服务，也不外抛
    }

    @Test
    void serviceFailureNeverPropagates() {
        AgentExecutionEventService service = mock(AgentExecutionEventService.class);
        doThrow(new RuntimeException("db down")).when(service).record(any());
        AuditExecutionEventRecorder recorder = AuditExecutionEventRecorder.start(service, 7L, 31L);
        recorder.turnStart(1);
        recorder.runEnd(true, 1, 0, 0);
        verify(service, times(3)).record(any()); // RUN_START/TURN_START/RUN_END 均尝试
    }

    @Test
    void missingRecorderFieldsAreNull() {
        AgentExecutionEventService service = mock(AgentExecutionEventService.class);
        AuditExecutionEventRecorder.start(service, 7L, 29L).turnStart(3);
        List<AgentExecutionEventRecord> events5 = captureAll(service, 2);
        AgentExecutionEventRecord rec = events5.get(1);
        assertNull(rec.getTaskId());
        assertNull(rec.getRole());
        assertNull(rec.getModel());
    }
}
