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

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class PiAgentExecutionRecordTest {
    @TempDir Path artifact;
    private final List<AgentExecutionEventRecord> events = new ArrayList<>();
    private final SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
    private final AgentExecutionEventService eventService = mock(AgentExecutionEventService.class);
    private final AiMemRunContext context = new AiMemRunContext(0, 0);
    private final AnalysisRequest request = AnalysisRequest.builder()
            .analysisRunId("task-7:AI_MEM:revision").projectId(3L).taskId(7L).language("java").build();
    private PiAgentAuditor auditor;

    @BeforeEach
    void setup() {
        AiMemEngineProperties properties = mock(AiMemEngineProperties.class);
        when(properties.getMaxFileChars()).thenReturn(2000);
        when(properties.getMaxFindings()).thenReturn(10);
        when(properties.getAgentMaxTurns()).thenReturn(4);
        when(invoker.resolveEffectiveModelName(null, null, null)).thenReturn("configured-model");
        doAnswer(call -> {
            events.add(call.getArgument(0));
            return null;
        }).when(eventService).record(any());
        auditor = new PiAgentAuditor(properties, invoker, null, null, mock(AiAuditLogService.class), eventService);
    }

    @Test
    void savesEachMessageOnceAlongsideOrderedModelAndToolSteps() throws Exception {
        AuditLlmResult read = response("c1", "read", "{\"path\":\"/skills/security-audit/SKILL.md\"}");
        read.setFullAnswer("先读取审计要求");
        read.setFullThinking("检查技能目录");
        read.setModel("actual-model");
        read.setPromptTokens(14L);
        read.setCompletionTokens(6L);
        when(invoker.completeTurn(anyList(), any(), isNull())).thenReturn(read, submit());

        assertNotNull(auditor.run(request, artifact, null, context));

        List<String> messageRoles = ofType("MESSAGE").stream()
                .map(AgentExecutionEventRecord::getRole).collect(Collectors.toList());
        // PARTIAL submissions are checkpoints now: the loop keeps asking for
        // coverage until the configured final turn instead of dropping the
        // remaining sibling paths after the first submit.
        assertTrue(messageRoles.size() > 6, messageRoles.toString());
        assertEquals(Arrays.asList("system", "user", "assistant", "tool"),
                messageRoles.subList(0, 4));
        assertEquals("先读取审计要求", ofType("MESSAGE").get(2).getPayload().get("content"));
        assertEquals("检查技能目录", ofType("MESSAGE").get(2).getPayload().get("reasoningContent"));
        List<String> eventTypes = events.stream().map(AgentExecutionEventRecord::getEventType)
                .collect(Collectors.toList());
        assertEquals("RUN_START", eventTypes.get(0));
        assertEquals("RUN_END", eventTypes.get(eventTypes.size() - 1));
        assertTrue(eventTypes.stream().filter("TOOL_CALL"::equals).count() >= 2);
        assertEquals(2, ofType("MODEL_REQUEST").get(0).getPayload().get("messageCount"));
        assertEquals(4, ofType("MODEL_REQUEST").get(1).getPayload().get("messageCount"));
        assertFalse(ofType("MODEL_REQUEST").get(1).getPayload().containsKey("messages"));
        assertEquals("configured-model", ofType("MODEL_REQUEST").get(0).getModel());
        assertEquals("actual-model", ofType("MODEL_RESPONSE").get(0).getModel());
        assertEquals(14L, ofType("MODEL_RESPONSE").get(0).getPayload().get("promptTokens"));
        assertEquals(6L, ofType("MODEL_RESPONSE").get(0).getPayload().get("completionTokens"));
        assertEquals("c1", ofType("TOOL_CALL").get(0).getToolCallId());
        assertEquals(read.getToolCalls().get(0).getArguments(), ofType("TOOL_CALL").get(0).getPayload().get("arguments"));
        assertTrue(String.valueOf(ofType("TOOL_RESULT").get(0).getPayload().get("output")).contains("submit_findings"));
        assertEquals("SUCCESS", ofType("RUN_END").get(0).getStatus());
        assertTrue(events.stream().allMatch(event -> request.getAnalysisRunId().equals(event.getRunId())
                && request.getProjectId().equals(event.getProjectId()) && request.getTaskId().equals(event.getTaskId())));
        assertTrue(ofType("MODEL_RESPONSE").stream().allMatch(event -> event.getDurationMs() >= 0));
        assertTrue(ofType("TOOL_RESULT").stream().allMatch(event -> event.getDurationMs() >= 0));
    }

    @Test
    void preservesPromptAndFailedModelResponseWhenProviderReturnsAnError() {
        AuditLlmResult error = new AuditLlmResult();
        error.setErrorCode("QUOTA_EXHAUSTED");
        error.setError("insufficient quota");
        when(invoker.completeTurn(anyList(), any(), isNull())).thenReturn(error);

        assertThrows(IllegalStateException.class, () -> auditor.run(request, artifact, null, context));

        assertEquals(2, ofType("MESSAGE").size());
        assertEquals("FAILED", ofType("MODEL_RESPONSE").get(0).getStatus());
        assertEquals("QUOTA_EXHAUSTED", ofType("MODEL_RESPONSE").get(0).getPayload().get("errorCode"));
        assertEquals("FAILED", ofType("RUN_END").get(0).getStatus());
        assertTrue(ofType("TOOL_CALL").isEmpty());
    }

    @Test
    void preservesAlreadyCompletedStepsWhenLaterModelInvocationThrows() {
        when(invoker.completeTurn(anyList(), any(), isNull()))
                .thenReturn(response("c1", "read", "{\"path\":\"/skills/security-audit/SKILL.md\"}"))
                .thenThrow(new IllegalStateException("connection lost"));

        assertThrows(IllegalStateException.class, () -> auditor.run(request, artifact, null, context));

        assertEquals(4, ofType("MESSAGE").size());
        assertEquals("SUCCESS", ofType("TOOL_RESULT").get(0).getStatus());
        assertEquals("FAILED", ofType("MODEL_RESPONSE").get(1).getStatus());
        assertEquals("connection lost", ofType("MODEL_RESPONSE").get(1).getPayload().get("errorMessage"));
        assertEquals("FAILED", ofType("RUN_END").get(0).getStatus());
    }

    @Test
    void cancellationDuringModelCallKeepsItsResponseAndDoesNotExecuteReturnedTools() {
        when(invoker.completeTurn(anyList(), any(), isNull())).thenAnswer(call -> {
            context.markCancelled();
            return submit();
        });

        assertThrows(AiMemRunAbortedException.class, () -> auditor.run(request, artifact, null, context));

        assertEquals(3, ofType("MESSAGE").size());
        assertEquals("assistant", ofType("MESSAGE").get(2).getRole());
        assertEquals(1, ofType("MODEL_RESPONSE").size());
        assertEquals("CANCELLED", ofType("RUN_END").get(0).getStatus());
        assertTrue(ofType("TOOL_CALL").isEmpty());
    }

    @Test
    void toolErrorsAreVisibleAndAvailableToTheFollowingTurn() throws Exception {
        when(invoker.completeTurn(anyList(), any(), isNull()))
                .thenReturn(response("bad-call", "unknown_tool", "{}"), submit());

        auditor.run(request, artifact, null, context);

        assertEquals("FAILED", ofType("TOOL_RESULT").get(0).getStatus());
        assertEquals("unknown_tool", ofType("TOOL_RESULT").get(0).getToolName());
        assertEquals("bad-call", ofType("MESSAGE").get(3).getToolCallId());
        assertEquals(ofType("TOOL_RESULT").get(0).getPayload().get("output"),
                ofType("MESSAGE").get(3).getPayload().get("content"));
        assertEquals("SUCCESS", ofType("RUN_END").get(0).getStatus());
    }

    @Test
    void recordsContinuationPromptsAsNewMessagesWithoutRepeatingHistory() throws Exception {
        AuditLlmResult answer = new AuditLlmResult();
        answer.setFullAnswer("继续查看文件");
        when(invoker.completeTurn(anyList(), any(), isNull())).thenReturn(answer, submit());

        auditor.run(request, artifact, null, context);

        List<String> messageRoles = ofType("MESSAGE").stream()
                .map(AgentExecutionEventRecord::getRole).collect(Collectors.toList());
        assertTrue(messageRoles.size() >= 6, messageRoles.toString());
        assertEquals("system", messageRoles.get(0));
        assertEquals("user", messageRoles.get(1));
        assertEquals("assistant", messageRoles.get(2));
        assertTrue(messageRoles.contains("tool"));
        assertTrue(String.valueOf(ofType("MESSAGE").get(3).getPayload().get("content")).startsWith("继续："));
    }

    @Test
    void finalTurnRequestsSubmissionAndUnfinishedAuditIsExplicitlyIncomplete() throws Exception {
        when(invoker.completeTurn(anyList(), any(), isNull())).thenAnswer(call -> {
                List<AuditLlmMessage> messages = call.getArgument(0);
                com.alibaba.fastjson2.JSONArray tools = call.getArgument(1);
                if (ofType("MODEL_REQUEST").size() == 4) {
                    assertTrue(messages.get(messages.size() - 1).getContent().contains("最后一轮"));
                    assertTrue(tools.size() >= 4);
                    assertTrue(java.util.stream.IntStream.range(0, tools.size()).anyMatch(i ->
                            "submit_findings".equals(tools.getJSONObject(i).getJSONObject("function").getString("name"))));
                }
            AuditLlmResult result = new AuditLlmResult();
            result.setFullAnswer("审计仍未完成");
            return result;
        });

        assertNull(auditor.run(request, artifact, null, context));

        assertEquals(4, ofType("MODEL_REQUEST").size());
        assertEquals("INCOMPLETE", ofType("RUN_END").get(0).getStatus());
        assertEquals("AGENT_NOT_SUBMITTED", ofType("RUN_END").get(0).getPayload().get("errorCode"));
    }

    @Test
    void realAuditorHandoffIncludesContentFreeCommonReceiptInPersistableSummary() throws Exception {
        java.nio.file.Files.write(artifact.resolve("Policy.py"),
                "check(用户)\r\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        when(invoker.completeTurn(anyList(), any(), isNull())).thenReturn(
                response("source-read", "read", "{\"path\":\"/target/Policy.py\"}"), submit());
        PiAgentAuditor.AiMemAgentOutcome outcome = auditor.runOutcome(request, artifact, null, context,
                new ArrayList<AuditLlmMessage>());
        assertTrue(outcome.isSubmitted());
        com.alibaba.fastjson2.JSONObject persisted = com.alibaba.fastjson2.JSON.parseObject(
                com.alibaba.fastjson2.JSON.toJSONString(outcome.getAuditSummary()));
        com.alibaba.fastjson2.JSONObject report = persisted.getJSONObject("evidenceDelivery");
        assertNotNull(report);
        assertEquals(1, report.getJSONObject("receipts").size());
        assertEquals(1, report.getJSONArray("finalInputReceiptIds").size());
        assertFalse(report.getBooleanValue("snapshotBound"));
        assertFalse(report.toJSONString().contains("check(用户)"));
        assertTrue(report.getJSONArray("limitations").contains("SOURCE_SNAPSHOT_UNBOUND"));
    }

    private List<AgentExecutionEventRecord> ofType(String type) {
        return events.stream().filter(event -> type.equals(event.getEventType())).collect(Collectors.toList());
    }

    private static AuditLlmResult submit() {
        return response("done", "submit_findings",
                "{\"findings\":[],\"auditSummary\":{\"status\":\"PARTIAL\","
                        + "\"inventory\":{\"filesDiscovered\":0,\"filesReviewed\":0,\"filesPartial\":0,"
                        + "\"filesSkipped\":0,\"filesUnread\":0,\"artifactsDiscovered\":0,\"services\":0},"
                        + "\"coverage\":{\"entriesDiscovered\":0,\"entriesReviewed\":0,\"callablesReviewed\":0,"
                        + "\"branchesDiscovered\":0,\"branchesReviewed\":0,\"sinksDiscovered\":0,"
                        + "\"sinksReviewed\":0,\"callersReconciled\":0},\"unresolved\":[],"
                        + "\"exclusions\":[],\"limitations\":[\"test fixture\"],\"reviewPasses\":[]}}");
    }

    private static AuditLlmResult response(String id, String tool, String arguments) {
        AuditLlmResult result = new AuditLlmResult();
        result.setToolCalls(Collections.singletonList(new AuditLlmToolCall(id, tool, arguments)));
        return result;
    }
}
