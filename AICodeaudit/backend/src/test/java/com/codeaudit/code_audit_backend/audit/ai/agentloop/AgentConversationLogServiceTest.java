package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.model.AgentConversationLogEntity;
import com.codeaudit.code_audit_backend.repository.AgentConversationLogRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 10-PIAgent对话日志 v2 记录侧——runId 分组、thinking/toolArgs/durationMs 补齐、
 * 截断标记、开关关闭零写入、v1 签名兼容委托。
 */
class AgentConversationLogServiceTest {

    private AgentConversationLogRepository repository;
    private AgentConversationLogService service;

    @BeforeEach
    void setUp() {
        repository = mock(AgentConversationLogRepository.class);
        when(repository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        service = new AgentConversationLogService(repository);
        ReflectionTestUtils.setField(service, "enabled", true);
    }

    private AgentConversationLogEntity capture() {
        ArgumentCaptor<AgentConversationLogEntity> captor =
                ArgumentCaptor.forClass(AgentConversationLogEntity.class);
        verify(repository, times(1)).save(captor.capture());
        return captor.getValue();
    }

    @Test
    void assistantMessageRecordsRunIdThinkingToolArgsAndDuration() {
        AuditLlmResult result = new AuditLlmResult();
        result.setFullAnswer("发现 SQL 拼接");
        result.setFullThinking("先看 entrypoint 再追 sink…");
        result.setModel("deepseek-v4-flash");
        result.setPromptTokens(13212L);
        result.setCompletionTokens(5045L);
        AuditLlmMessage message = AuditLlmMessage.assistantTools("发现 SQL 拼接",
                Arrays.asList(new AuditLlmToolCall("call-1", "query_callers", "{\"class\":\"Foo\"}")));

        service.logMessage("defect-audit-9-1", 7L, 9L, "sess", 1, message, result, 4200L);

        AgentConversationLogEntity entity = capture();
        assertEquals("defect-audit-9-1", entity.getRunId());
        assertEquals("assistant", entity.getRole());
        assertEquals("先看 entrypoint 再追 sink…", entity.getThinking());
        assertTrue(entity.getToolArgs().contains("query_callers"));
        assertTrue(entity.getToolArgs().contains("call-1"));
        assertEquals(Long.valueOf(4200L), entity.getDurationMs());
        assertEquals(Long.valueOf(13212L), entity.getPromptTokens());
        assertEquals("deepseek-v4-flash", entity.getModel());
        assertFalse(entity.isTruncated());
    }

    @Test
    void toolMessageKeepsMetadataAndNoAssistantFields() {
        AuditLlmMessage message = AuditLlmMessage.tool("call-1", "3 callers found");
        message.setName("query_callers");

        service.logMessage("run-2", 7L, 9L, "sess", 1, message, null, null);

        AgentConversationLogEntity entity = capture();
        assertEquals("tool", entity.getRole());
        assertEquals("call-1", entity.getToolCallId());
        assertEquals("query_callers", entity.getToolName());
        assertNull(entity.getThinking());
        assertNull(entity.getToolArgs());
        assertNull(entity.getDurationMs());
    }

    @Test
    void oversizeContentIsTruncatedAndMarked() {
        StringBuilder big = new StringBuilder();
        for (int i = 0; i < 61_000; i++) {
            big.append('x');
        }
        AuditLlmMessage message = AuditLlmMessage.user(big.toString());

        service.logMessage("run-3", 7L, 9L, "sess", 0, message, null, null);

        AgentConversationLogEntity entity = capture();
        assertTrue(entity.getContent().length() < 61_000);
        assertTrue(entity.isTruncated());
    }

    @Test
    void disabledSwitchWritesNothing() {
        ReflectionTestUtils.setField(service, "enabled", false);
        service.logMessage("run-4", 7L, 9L, "sess", 1, AuditLlmMessage.assistant("a"), null, 1L);
        verify(repository, never()).save(any());
    }

    @Test
    void v1SignatureDelegatesWithNullRunAndDuration() {
        service.logMessage(7L, 9L, "sess", 1, AuditLlmMessage.user("prompt"), null);
        AgentConversationLogEntity entity = capture();
        assertNull(entity.getRunId());
        assertNull(entity.getDurationMs());
        assertEquals("user", entity.getRole());
    }

    @Test
    void nullMessageOrRepositoryIsSafeNoOp() {
        service.logMessage("run", 7L, 9L, "sess", 1, null, null, null);
        verify(repository, never()).save(any());
    }
}
