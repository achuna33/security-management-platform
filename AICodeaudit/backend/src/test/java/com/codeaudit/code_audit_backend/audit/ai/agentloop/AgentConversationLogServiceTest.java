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
import java.util.List;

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

    // ── W3/TODO-168：断点续跑种子重建 ──

    private static AgentConversationLogEntity row(long id, String runId, int turn, String role, String content) {
        AgentConversationLogEntity entity = new AgentConversationLogEntity();
        entity.setId(Long.valueOf(id));
        entity.setRunId(runId);
        entity.setDefectId(9L);
        entity.setTurnNumber(Integer.valueOf(turn));
        entity.setRole(role);
        entity.setContent(content);
        return entity;
    }

    /** 一次失败 run 的留痕：开场 → 工具组 → 就地恢复指令 → 工具组（末轮失败无消息）。 */
    private List<AgentConversationLogEntity> failedRunRows() {
        return Arrays.asList(
                row(1, "run-A", 0, "user", "首轮审计 prompt"),
                row(2, "run-A", 1, "assistant", ""),
                row(3, "run-A", 1, "tool", "code-1"),
                row(4, "run-A", 2, "user", "上一轮模型调用失败（HTTP 502）…"),
                row(5, "run-A", 2, "assistant", ""),
                row(6, "run-A", 2, "tool", "code-2"));
    }

    @Test
    void rebuildSeedMessages_按指定runId取留痕_还原toolCalls与工具回执() {
        List<AgentConversationLogEntity> rows = failedRunRows();
        AgentConversationLogEntity assistant = rows.get(4);
        assistant.setToolArgs("[{\"id\":\"c2\",\"name\":\"supplement_methods\",\"arguments\":\"{\\\"methods\\\":[\\\"a.B.c\\\"]}\"}]");
        AgentConversationLogEntity tool = rows.get(5);
        tool.setToolCallId("c2");
        tool.setToolName("supplement_methods");
        when(repository.findByDefectIdAndRunIdOrderByTurnNumberAscIdAsc(9L, "run-A")).thenReturn(rows);

        List<AuditLlmMessage> seeds = service.rebuildSeedMessages(9L, "run-A", 60);

        assertEquals(6, seeds.size());
        assertEquals(Arrays.asList("user", "assistant", "tool", "user", "assistant", "tool"),
                Arrays.asList(seeds.get(0).getRole(), seeds.get(1).getRole(), seeds.get(2).getRole(),
                        seeds.get(3).getRole(), seeds.get(4).getRole(), seeds.get(5).getRole()));
        assertTrue(seeds.get(4).hasToolCalls(), "assistant 的 toolArgs 反序列化回 toolCalls——tool 消息不悬空");
        assertEquals(1, seeds.get(4).getToolCalls().size());
        assertEquals("c2", seeds.get(4).getToolCalls().get(0).getId());
        assertEquals("supplement_methods", seeds.get(4).getToolCalls().get(0).getName());
        assertEquals("{\"methods\":[\"a.B.c\"]}", seeds.get(4).getToolCalls().get(0).getArguments());
        assertEquals("c2", seeds.get(5).getToolCallId());
        assertEquals("supplement_methods", seeds.get(5).getName());
        assertEquals("code-2", seeds.get(5).getContent());
        verify(repository, never()).findTopByDefectIdOrderByIdDesc(any());
    }

    @Test
    void rebuildSeedMessages_尾部截断不得从tool或assistant起_回退到user边界() {
        when(repository.findByDefectIdAndRunIdOrderByTurnNumberAscIdAsc(9L, "run-A"))
                .thenReturn(failedRunRows());

        // 上限 2：尾部 [assistant, tool] 都不是 user/system → 起点回退到第 2 轮的 user 指令
        List<AuditLlmMessage> two = service.rebuildSeedMessages(9L, "run-A", 2);
        assertEquals(3, two.size());
        assertEquals("上一轮模型调用失败（HTTP 502）…", two.get(0).getContent());

        // 上限 1：同样回退到最近的 user 边界，而不是留下悬空 tool
        List<AuditLlmMessage> one = service.rebuildSeedMessages(9L, "run-A", 1);
        assertEquals(3, one.size());
        assertEquals("tool", one.get(2).getRole());

        // 上限 3：起点正好落在 user 上
        assertEquals(3, service.rebuildSeedMessages(9L, "run-A", 3).size());

        // 上限 4：起点落在 tool 上，一路回退到留痕开头——等于全量回放（体积由调用方的上下文治理兜底）
        assertEquals(6, service.rebuildSeedMessages(9L, "run-A", 4).size());
        assertEquals(6, service.rebuildSeedMessages(9L, "run-A", 60).size());
    }

    @Test
    void rebuildSeedMessages_两参重载_取最新消息所在run并委托指定runId版() {
        AgentConversationLogEntity latest = new AgentConversationLogEntity();
        latest.setRunId("run-B");
        when(repository.findTopByDefectIdOrderByIdDesc(9L)).thenReturn(latest);
        when(repository.findByDefectIdAndRunIdOrderByTurnNumberAscIdAsc(9L, "run-B"))
                .thenReturn(Arrays.asList(row(7, "run-B", 0, "user", "prompt")));

        List<AuditLlmMessage> seeds = service.rebuildSeedMessages(9L, 60);

        assertEquals(1, seeds.size());
        assertEquals("prompt", seeds.get(0).getContent());
        verify(repository).findByDefectIdAndRunIdOrderByTurnNumberAscIdAsc(9L, "run-B");
    }

    @Test
    void rebuildSeedMessages_无可用留痕_返回空列表() {
        // 最新消息是 v1 存量（run_id 为 null）
        when(repository.findTopByDefectIdOrderByIdDesc(9L)).thenReturn(new AgentConversationLogEntity());
        assertTrue(service.rebuildSeedMessages(9L, 60).isEmpty());
        when(repository.findTopByDefectIdOrderByIdDesc(9L)).thenReturn(null);
        assertTrue(service.rebuildSeedMessages(9L, 60).isEmpty());

        assertTrue(service.rebuildSeedMessages(null, "run-A", 60).isEmpty());
        assertTrue(service.rebuildSeedMessages(9L, " ", 60).isEmpty());
        assertTrue(service.rebuildSeedMessages(9L, null, 60).isEmpty());
        verify(repository, never()).findByDefectIdAndRunIdOrderByTurnNumberAscIdAsc(any(), any());

        when(repository.findByDefectIdAndRunIdOrderByTurnNumberAscIdAsc(9L, "run-empty"))
                .thenReturn(java.util.Collections.<AgentConversationLogEntity>emptyList());
        assertTrue(service.rebuildSeedMessages(9L, "run-empty", 60).isEmpty());
    }

    @Test
    void rebuildSeedMessages_坏toolArgs_按无工具调用的assistant降级() {
        AgentConversationLogEntity broken = row(2, "run-A", 1, "assistant", "");
        broken.setToolArgs("not-json");
        when(repository.findByDefectIdAndRunIdOrderByTurnNumberAscIdAsc(9L, "run-A"))
                .thenReturn(Arrays.asList(row(1, "run-A", 0, "user", "prompt"), broken));

        List<AuditLlmMessage> seeds = service.rebuildSeedMessages(9L, "run-A", 60);

        assertEquals(2, seeds.size());
        assertFalse(seeds.get(1).hasToolCalls());
    }
}
