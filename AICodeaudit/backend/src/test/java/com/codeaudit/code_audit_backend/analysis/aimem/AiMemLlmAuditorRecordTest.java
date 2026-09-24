package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.agent.record.AgentExecutionEventRecord;
import com.codeaudit.code_audit_backend.agent.record.AgentExecutionEventService;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class AiMemLlmAuditorRecordTest {
    @TempDir Path artifact;
    private final SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
    private final List<AgentExecutionEventRecord> events = new ArrayList<>();
    private final AiMemRunContext context = new AiMemRunContext(0, 0);
    private final AnalysisRequest request = AnalysisRequest.builder().analysisRunId("run-1").taskId(2L).projectId(3L).build();
    private final List<AuditLlmMessage> fallbackConversation = new ArrayList<>();
    private AiMemLlmAuditor auditor;

    @BeforeEach
    void setup() {
        AiMemEngineProperties properties = mock(AiMemEngineProperties.class);
        when(properties.isAgentEnabled()).thenReturn(true);
        when(properties.getAgentMaxTurns()).thenReturn(2);
        when(properties.getMaxFileChars()).thenReturn(2000);
        when(properties.getMaxFindings()).thenReturn(10);
        AgentExecutionEventService records = mock(AgentExecutionEventService.class);
        doAnswer(call -> { events.add(call.getArgument(0)); return null; }).when(records).record(any());
        PiAgentAuditor pi = new PiAgentAuditor(properties, invoker, null, null, mock(AiAuditLogService.class), records);
        auditor = new AiMemLlmAuditor(properties, mock(AiMemPlaybookResources.class), invoker, pi, records);
    }

    @Test
    void toolCapabilityErrorsAreEligibleForHonestPartialFallback() {
        assertTrue(AiMemLlmAuditor.isToolCapabilityError(
                new IllegalStateException("provider does not support tools")));
        assertTrue(AiMemLlmAuditor.isToolCapabilityError(
                new IOException("input_schema unsupported")));
        assertFalse(AiMemLlmAuditor.isToolCapabilityError(
                new IllegalStateException("finishReason=length")));
        assertFalse(AiMemLlmAuditor.isToolCapabilityError(
                new IllegalStateException("quota exceeded")));
    }

    @Test
    void fallbackEmptyResponsePreservesToolContextAndHasAFailedTerminalRecord() {
        AuditLlmResult empty = new AuditLlmResult();
        empty.setError("模型接口未返回可用内容");
        empty.setErrorCode("LLM_STREAM_ERROR");
        empty.setFullThinking("已有分析");
        empty.setFinishReason("length");
        empty.setCompletionTokens(128L);
        setupFallback(empty);

        assertThrows(IOException.class, () -> auditor.run(request, artifact, context));

        assertTrue(fallbackConversation.stream().anyMatch(message -> "tool".equals(message.getRole())
                && message.getContent().contains("submit_findings")));
        AgentExecutionEventRecord response = phase("MODEL_RESPONSE").get(0);
        assertEquals("FAILED", response.getStatus());
        assertEquals("length", response.getPayload().get("finishReason"));
        assertEquals(128L, response.getPayload().get("completionTokens"));
        assertEquals("LLM_STREAM_ERROR", response.getPayload().get("errorCode"));
        assertEquals("FAILED", phase("RUN_END").get(0).getStatus());
        assertEquals("已有分析", phase("MESSAGE").get(2).getPayload().get("reasoningContent"));
        verify(invoker, never()).stream(any(), anyString(), any());
    }

    @Test
    void validEmptyFindingsCanFinishTheFallbackWithoutDiscardingPreviousEvidence() throws Exception {
        AuditLlmResult answer = new AuditLlmResult();
        answer.setFullAnswer("{\"findings\":[]}");
        setupFallback(answer);

        AiMemAuditOutcome result = auditor.run(request, artifact, context);

        assertTrue(result.getFindings().isEmpty());
        assertEquals("AI_MEM_AGENT_TO_ONESHOT", result.getDegradedReason());
        assertEquals("SUCCESS", phase("RUN_END").get(0).getStatus());
        assertEquals(3, phase("MESSAGE").size());
        assertTrue(events.stream().anyMatch(event -> "INCOMPLETE".equals(event.getStatus())));
    }

    @Test
    void proseWithoutFindingsIsNotAcceptedAsASuccessfulEmptyAudit() {
        AuditLlmResult answer = new AuditLlmResult();
        answer.setFullAnswer("仍需要更多时间检查代码");
        setupFallback(answer);

        IOException error = assertThrows(IOException.class, () -> auditor.run(request, artifact, context));

        assertTrue(error.getMessage().contains("审计尚未完成"));
        assertEquals("FAILED", phase("RUN_END").get(0).getStatus());
    }

    @Test
    void nonEmptyArrayOfInvalidFindingsCannotBecomeASuccessfulCleanAudit() {
        assertIncompleteFindings("{\"findings\":[{},null]}", "无效条目");
    }

    @Test
    void mixedValidAndInvalidFindingsAreNotSilentlyFilteredIntoSuccess() {
        assertIncompleteFindings("{\"findings\":[{\"title\":\"IDOR\",\"description\":\"evidence\"},{}]}", "有效 1/2");
    }

    @Test
    void invalidEntriesAfterTheFindingLimitAreStillDetected() {
        String valid = "{\"title\":\"IDOR\",\"description\":\"evidence\"}";
        assertIncompleteFindings("{\"findings\":[" + String.join(",", Collections.nCopies(10, valid)) + ",{}]}", "有效 10/11");
    }

    @Test
    void validFindingsOverTheLimitAreNotSilentlyTruncatedIntoSuccess() {
        String valid = "{\"title\":\"IDOR\",\"description\":\"evidence\"}";
        assertIncompleteFindings("{\"findings\":[" + String.join(",", Collections.nCopies(11, valid)) + "]}", "数量上限");
    }

    @Test
    void timedOutResponseCannotFinishSuccessfullyEvenWithValidFindings() {
        AuditLlmResult answer = new AuditLlmResult();
        answer.setFullAnswer("{\"findings\":[{\"title\":\"IDOR\",\"description\":\"evidence\"}]}");
        answer.setTimedOut(true);
        answer.setFinishReason("TIMEOUT");
        assertFailedResponseKeepsAnswer(answer, "响应超时");
        assertEquals(true, phase("MODEL_RESPONSE").get(0).getPayload().get("timedOut"));
    }

    @Test
    void truncatedFinishReasonCannotFinishSuccessfullyEvenWithParseableFindings() {
        AuditLlmResult answer = new AuditLlmResult();
        answer.setFullAnswer("{\"findings\":[]}");
        answer.setFinishReason("length");
        setupFallback(answer);

        IOException error = assertThrows(IOException.class, () -> auditor.run(request, artifact, context));

        assertTrue(error.getMessage().contains("finishReason=length"));
        assertEquals("FAILED", phase("MODEL_RESPONSE").get(0).getStatus());
        assertEquals("FAILED", phase("RUN_END").get(0).getStatus());
    }

    @Test
    void erroredResponseCannotFinishSuccessfullyEvenWithValidFindings() {
        AuditLlmResult answer = new AuditLlmResult();
        answer.setFullAnswer("{\"findings\":[]}");
        answer.setError("connection closed unexpectedly");
        answer.setErrorCode("LLM_STREAM_ERROR");
        assertFailedResponseKeepsAnswer(answer, "connection closed unexpectedly");
        assertEquals("LLM_STREAM_ERROR", phase("MODEL_RESPONSE").get(0).getPayload().get("errorCode"));
    }

    private void assertFailedResponseKeepsAnswer(AuditLlmResult answer, String expectedError) {
        setupFallback(answer);

        IOException error = assertThrows(IOException.class, () -> auditor.run(request, artifact, context));

        assertTrue(error.getMessage().contains(expectedError), error.getMessage());
        assertEquals("FAILED", phase("MODEL_RESPONSE").get(0).getStatus());
        assertEquals("FAILED", phase("RUN_END").get(0).getStatus());
        assertEquals(answer.getFullAnswer(), phase("MESSAGE").get(2).getPayload().get("content"));
        assertTrue(phase("RUN_END").stream().noneMatch(event -> "SUCCESS".equals(event.getStatus())));
    }

    private void assertIncompleteFindings(String content, String expectedError) {
        AuditLlmResult answer = new AuditLlmResult();
        answer.setFullAnswer(content);
        setupFallback(answer);

        IOException error = assertThrows(IOException.class, () -> auditor.run(request, artifact, context));

        assertTrue(error.getMessage().contains(expectedError), error.getMessage());
        assertEquals("FAILED", phase("RUN_END").get(0).getStatus());
        assertEquals(content, phase("MESSAGE").get(2).getPayload().get("content"));
        assertTrue(phase("RUN_END").stream().noneMatch(event -> "SUCCESS".equals(event.getStatus())));
    }

    private void setupFallback(AuditLlmResult result) {
        AtomicInteger turn = new AtomicInteger();
        when(invoker.completeTurn(anyList(), any(), isNull())).thenAnswer(call -> {
            if (turn.incrementAndGet() <= 2) {
                AuditLlmResult reading = new AuditLlmResult();
                reading.setToolCalls(Collections.singletonList(new AuditLlmToolCall("read-" + turn.get(), "read",
                        "{\"path\":\"/skills/security-audit/SKILL.md\"}")));
                return reading;
            }
            assertNull(call.getArgument(1));
            fallbackConversation.addAll(call.getArgument(0));
            return result;
        });
    }

    private List<AgentExecutionEventRecord> phase(String type) {
        return events.stream().filter(event -> type.equals(event.getEventType())
                && "ONE_SHOT".equals(event.getPayload().get("phase"))).collect(Collectors.toList());
    }
}
