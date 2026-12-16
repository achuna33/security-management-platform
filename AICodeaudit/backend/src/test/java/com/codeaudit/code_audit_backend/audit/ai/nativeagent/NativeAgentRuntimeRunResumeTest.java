package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.agent.record.AgentExecutionEventRecord;
import com.codeaudit.code_audit_backend.agent.record.AgentExecutionEventService;
import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentConversationLogService;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentGraphRunner;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditChatHistoryReplayer;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagRetriever;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodService;
import com.codeaudit.code_audit_backend.model.AgentConversationLogEntity;
import com.codeaudit.code_audit_backend.repository.AgentConversationLogRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * W3/TODO-168 跨 run 断点续跑（运行时侧触发点）：就地恢复不可用且失败可续时，从本 run 的对话留痕
 * 重建种子、同 runId 续写一次；记账并入最终 outcome；不满足条件时沿用原失败 outcome。
 * 对话日志用真实服务 + 内存仓库，验证「落库 → 重建 → 续跑」的完整往返。
 */
@ExtendWith(MockitoExtension.class)
class NativeAgentRuntimeRunResumeTest {

    private static final String PROMPT = "请审计以下调用链并给出 JSON 结论。";
    private static final String FINAL_ANSWER = "{\"is_vulnerable\":\"不是漏洞\",\"status\":\"success\"}";
    private static final String BAD_GATEWAY = "HTTP 502 Bad Gateway: upstream connect error";

    @Mock
    private SkillEngineInvoker skillEngineInvoker;

    @Mock
    private SupplementMethodService supplementMethodService;

    @Mock
    private RagRetriever ragRetriever;

    @Mock
    private AiChatSessionService aiChatSessionService;

    @Mock
    private AgentConversationLogRepository repository;

    @Mock
    private AgentExecutionEventService executionEventService;

    @Mock
    private AuditChatHistoryReplayer chatHistoryReplayer;

    @InjectMocks
    private NativeAgentRuntime runtime;

    private final List<AgentConversationLogEntity> store = new ArrayList<AgentConversationLogEntity>();
    private final List<List<AuditLlmMessage>> sent = new ArrayList<List<AuditLlmMessage>>();
    private NativeAgentAuditContext ctx;

    /** 剧本的一步：返回本轮模型结果。 */
    private interface Step {
        AuditLlmResult next() throws Exception;
    }

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(runtime, "defaultInnerSupplement", true);
        ReflectionTestUtils.setField(runtime, "agentRuntime", "PI");
        ReflectionTestUtils.setField(runtime, "piEnabledForAudit", true);
        ReflectionTestUtils.setField(runtime, "auditAgentToolbox", new AgentToolbox().register(
                new AgentToolbox.Tool() {
                    @Override
                    public String name() {
                        return "supplement_methods";
                    }

                    @Override
                    public String description() {
                        return "supplement";
                    }

                    @Override
                    public String execute(Map<String, Object> args) {
                        return "## 按需补充代码\ncom.foo.Bar.baz 的实现";
                    }
                }));
        ReflectionTestUtils.setField(runtime, "auditSceneTurns", 3);
        ReflectionTestUtils.setField(runtime, "auditSceneMaxTurns", 16);
        ReflectionTestUtils.setField(runtime, "runResumeEnabled", true);
        ReflectionTestUtils.setField(runtime, "runResumeSeedMaxMessages", 60);

        ctx = new NativeAgentAuditContext();
        ctx.setProjectId(7L);
        ctx.setDefectId(9L);
        ctx.setInnerSupplementEnabled(true);
        ctx.setMaxInnerRounds(2);

        AgentConversationLogService logService = new AgentConversationLogService(repository);
        ReflectionTestUtils.setField(logService, "enabled", true);
        ReflectionTestUtils.setField(runtime, "conversationLogService", logService);
        ReflectionTestUtils.setField(runtime, "executionEventService", executionEventService);

        // 内存仓库：save 自增 id；按 runId 取时按 (turn_number, id) 排序——与真实Repository 口径一致
        final AtomicLong ids = new AtomicLong();
        lenient().when(repository.save(any())).thenAnswer(invocation -> {
            AgentConversationLogEntity entity = (AgentConversationLogEntity) invocation.getArgument(0);
            entity.setId(Long.valueOf(ids.incrementAndGet()));
            store.add(entity);
            return entity;
        });
        lenient().when(repository.findByDefectIdAndRunIdOrderByTurnNumberAscIdAsc(anyLong(), anyString()))
                .thenAnswer(invocation -> rowsOfRun((Long) invocation.getArgument(0),
                        (String) invocation.getArgument(1)));
    }

    private List<AgentConversationLogEntity> rowsOfRun(Long defectId, String runId) {
        return store.stream()
                .filter(entity -> defectId.equals(entity.getDefectId()) && runId.equals(entity.getRunId()))
                .sorted(Comparator.comparing(AgentConversationLogEntity::getTurnNumber)
                        .thenComparing(AgentConversationLogEntity::getId))
                .collect(Collectors.toList());
    }

    @SuppressWarnings("unchecked")
    private void script(Step... steps) {
        when(skillEngineInvoker.completeTurn(any(), any(), isNull(), anyBoolean(),
                isNull(), isNull(), isNull())).thenAnswer(invocation -> {
            sent.add(new ArrayList<AuditLlmMessage>((List<AuditLlmMessage>) invocation.getArgument(0)));
            return steps[Math.min(sent.size() - 1, steps.length - 1)].next();
        });
    }

    private static AuditLlmResult toolTurn(String callId) {
        AuditLlmResult result = new AuditLlmResult();
        result.setToolCalls(Collections.singletonList(
                new AuditLlmToolCall(callId, "supplement_methods", "{\"methods\":[\"com.foo.Bar.baz\"]}")));
        result.setPromptTokens(10L);
        result.setCompletionTokens(1L);
        return result;
    }

    private static AuditLlmResult error(String text) {
        AuditLlmResult result = new AuditLlmResult();
        result.setError(text);
        return result;
    }

    private static AuditLlmResult answer(String content) {
        AuditLlmResult result = new AuditLlmResult();
        result.setFullAnswer(content);
        result.setPromptTokens(100L);
        result.setCompletionTokens(20L);
        return result;
    }

    private NativeAgentOutcome run() {
        return runtime.run(NativeAgentRequest.auditGraph(7L, PROMPT, null, null, null, ctx), null);
    }

    private static String roles(List<AuditLlmMessage> messages) {
        StringBuilder sb = new StringBuilder();
        for (AuditLlmMessage message : messages) {
            sb.append(sb.length() == 0 ? "" : ",").append(message.getRole());
        }
        return sb.toString();
    }

    private List<AgentExecutionEventRecord> recordedEvents() {
        ArgumentCaptor<AgentExecutionEventRecord> captor =
                ArgumentCaptor.forClass(AgentExecutionEventRecord.class);
        verify(executionEventService, atLeastOnce()).record(captor.capture());
        return captor.getAllValues();
    }

    private static long count(List<AgentExecutionEventRecord> events, String type) {
        return events.stream().filter(event -> type.equals(event.getEventType())).count();
    }

    /** 末轮（第 3 轮）才失败——就地恢复派不上用场的典型场景。 */
    private static final Step[] FAIL_ON_FINAL_TURN = {
            () -> toolTurn("call-1"), () -> toolTurn("call-2"), () -> error(BAD_GATEWAY),
            () -> answer(FINAL_ANSWER)};

    // ── 触发 ──

    @Test
    void 末轮失败且留痕可用_同runId续写_调用数与token并入最终记账() {
        script(FAIL_ON_FINAL_TURN);

        NativeAgentOutcome outcome = run();

        assertTrue(outcome.hasAnswer(), "续跑后拿到终局答案");
        assertEquals(FINAL_ANSWER, outcome.getFullAnswer());
        assertTrue(outcome.isResumed());
        assertEquals(1, outcome.getRecoveryAttempts());
        assertEquals(4, outcome.getLlmCalls(), "失败段 3 次 + 续跑段 1 次");
        assertEquals(120L, outcome.getTokensIn(), "失败段 10+10 + 续跑段 100");
        assertEquals(22L, outcome.getTokensOut());

        // 续跑首请求 = 本 run 留痕（system、prompt、两组工具往返）+ 续跑指令
        List<AuditLlmMessage> resumed = sent.get(3);
        assertEquals("system,user,assistant,tool,assistant,tool,user", roles(resumed));
        assertEquals(PROMPT, resumed.get(0).getContent());
        assertEquals(PROMPT, resumed.get(1).getContent());
        assertEquals("call-1", resumed.get(2).getToolCalls().get(0).getId());
        assertEquals("call-1", resumed.get(3).getToolCallId());
        assertTrue(resumed.get(3).getContent().startsWith("## 按需补充代码"), "留痕里的工具回执原样回到上下文");
        assertEquals("supplement_methods", resumed.get(3).getName());
        assertEquals("call-2", resumed.get(5).getToolCallId());
        assertTrue(resumed.get(6).getContent().startsWith("上一轮模型调用中断（" + BAD_GATEWAY + "）。"));
        assertTrue(resumed.get(6).getContent().contains("请基于它继续完成审计"));
    }

    @Test
    void 续跑沿用同一runId_只写一次runEnd_轮号接着失败段往下编() {
        script(FAIL_ON_FINAL_TURN);

        run();

        List<AgentExecutionEventRecord> events = recordedEvents();
        String runId = events.get(0).getRunId();
        assertTrue(runId.startsWith("defect-audit-9-"));
        assertEquals(1, count(events, "RUN_START"));
        assertEquals(1, count(events, "RUN_END"), "续跑段不中途写 run_end（前端 done 事件只发一次）");
        assertTrue(events.stream().allMatch(event -> runId.equals(event.getRunId())));
        List<Integer> turnStarts = events.stream().filter(event -> "TURN_START".equals(event.getEventType()))
                .map(AgentExecutionEventRecord::getTurn).collect(Collectors.toList());
        assertEquals(Arrays.asList(1, 2, 3, 4), turnStarts, "续跑段第 1 轮对外是第 4 轮");
        AgentExecutionEventRecord runEnd = events.get(events.size() - 1);
        assertEquals("RUN_END", runEnd.getEventType());
        assertEquals("SUCCESS", runEnd.getStatus(), "续跑成功后整个 run 以成功闭合");
        assertEquals(Boolean.TRUE, runEnd.getPayload().get("resumed"), "run_end 留痕：从库里能认出这是救回来的 run");
        assertEquals(1, ((Integer) runEnd.getPayload().get("recoveryAttempts")).intValue());
        assertEquals(4, ((Integer) runEnd.getPayload().get("turns")).intValue());
        assertEquals(120L, ((Long) runEnd.getPayload().get("tokensIn")).longValue());

        // 对话日志：全部挂在同一 runId 下；续跑指令落在失败轮（第 3 轮），续跑答案在第 4 轮
        assertTrue(store.stream().allMatch(row -> runId.equals(row.getRunId())));
        assertEquals(Arrays.asList(0, 0, 1, 1, 2, 2, 3, 4), store.stream()
                .map(AgentConversationLogEntity::getTurnNumber).collect(Collectors.toList()));
        assertEquals("user", store.get(6).getRole());
        assertEquals("assistant", store.get(7).getRole());

        // 留痕按指定 runId 取，不用「最新消息所在 run」
        verify(repository).findByDefectIdAndRunIdOrderByTurnNumberAscIdAsc(eq(9L), eq(runId));
        verify(repository, never()).findTopByDefectIdOrderByIdDesc(any());
    }

    @Test
    void 空响应_以留痕为种子续跑() {
        script(() -> toolTurn("call-1"), () -> null, () -> answer(FINAL_ANSWER));

        NativeAgentOutcome outcome = run();

        assertTrue(outcome.isResumed());
        assertEquals(3, outcome.getLlmCalls());
        List<AuditLlmMessage> resumed = sent.get(2);
        assertEquals("system,user,assistant,tool,user", roles(resumed));
        assertTrue(resumed.get(4).getContent().startsWith("上一轮模型调用中断（模型未返回响应）。"));
    }

    @Test
    void 首次模型调用即失败_按原prompt原样重试_不套用续跑指令() {
        script(() -> error(BAD_GATEWAY), () -> answer(FINAL_ANSWER));

        NativeAgentOutcome outcome = run();

        assertEquals(2, sent.size());
        // 没有可「续」的上下文：重试的消息形态与首次一致（system=user=prompt），不追加「基于以上上下文继续」
        assertEquals("system,user", roles(sent.get(1)));
        assertEquals(PROMPT, sent.get(1).get(0).getContent());
        assertEquals(PROMPT, sent.get(1).get(1).getContent());
        assertTrue(outcome.hasAnswer());
        assertTrue(outcome.isResumed());
        assertEquals(2, outcome.getLlmCalls());
    }

    @Test
    void 带会话历史种子时_续跑种子等于历史加留痕() {
        ReflectionTestUtils.setField(runtime, "agentHistorySeedEnabled", true);
        ReflectionTestUtils.setField(runtime, "chatHistoryReplayer", chatHistoryReplayer);
        when(chatHistoryReplayer.replayHistory(7L)).thenReturn(Arrays.asList(
                AuditLlmMessage.user("[漏洞#9] 首轮审计 prompt：调用链帧与源码载体"),
                AuditLlmMessage.assistant("{\"is_vulnerable\":\"还不确定\",\"status\":\"processing\"}")));
        when(chatHistoryReplayer.inspectContextChain(7L))
                .thenReturn(new AuditChatHistoryReplayer.ContextChainReport());
        script(FAIL_ON_FINAL_TURN);

        NativeAgentOutcome outcome = run();

        assertTrue(outcome.isResumed());
        assertEquals("user,assistant,user", roles(sent.get(0)), "首次 run：历史种子 + 当前 prompt，无 system");
        assertEquals("user,assistant,user,assistant,tool,assistant,tool,user", roles(sent.get(3)));
        assertEquals("[漏洞#9] 首轮审计 prompt：调用链帧与源码载体", sent.get(3).get(0).getContent());
    }

    // ── 不触发 ──

    @Test
    void 开关关闭_错误即终止不续跑() {
        ReflectionTestUtils.setField(runtime, "runResumeEnabled", false);
        script(FAIL_ON_FINAL_TURN);

        NativeAgentOutcome outcome = run();

        assertEquals(3, sent.size());
        assertEquals(BAD_GATEWAY, outcome.getError());
        assertFalse(outcome.isResumed());
    }

    @Test
    void 就地恢复已用_整run不再二次恢复() {
        // 第 2 轮失败触发就地恢复，第 3 轮再失败——恢复额度已用完
        script(() -> toolTurn("call-1"), () -> error(BAD_GATEWAY), () -> error(BAD_GATEWAY),
                () -> answer(FINAL_ANSWER));

        NativeAgentOutcome outcome = run();

        assertEquals(3, sent.size());
        assertTrue(sent.get(2).get(sent.get(2).size() - 1).getContent().startsWith("上一轮模型调用失败"),
                "第 3 次调用确为就地恢复");
        assertEquals(1, outcome.getRecoveryAttempts());
        assertEquals(BAD_GATEWAY, outcome.getError());
        assertFalse(outcome.isResumed());
        AgentExecutionEventRecord runEnd = recordedEvents().get(recordedEvents().size() - 1);
        assertEquals(1, ((Integer) runEnd.getPayload().get("recoveryAttempts")).intValue(), "就地恢复同样留痕");
        assertNull(runEnd.getPayload().get("resumed"));
    }

    @Test
    void 墙钟剩余不足一个单轮帽_不续跑() throws Exception {
        // 整 run 预算 = max(1s, 3 轮 × 1s) = 3s；末轮耗掉 2.3s 后剩 0.7s < 单轮帽 1s
        ReflectionTestUtils.setField(runtime, "agentRunTimeoutSeconds", 1);
        ReflectionTestUtils.setField(runtime, "agentTurnTimeoutSeconds", 1);
        script(() -> toolTurn("call-1"), () -> toolTurn("call-2"), () -> {
            Thread.sleep(2300L);
            return error(BAD_GATEWAY);
        }, () -> answer(FINAL_ANSWER));

        NativeAgentOutcome outcome = run();

        assertEquals(3, sent.size());
        assertEquals(BAD_GATEWAY, outcome.getError());
        assertFalse(outcome.isResumed());
    }

    @Test
    void Provider权威判定上下文超长_不续跑() {
        script(() -> toolTurn("call-1"), () -> toolTurn("call-2"), () -> {
            AuditLlmResult tooLong = new AuditLlmResult();
            tooLong.setError("context_length_exceeded: maximum context length");
            tooLong.setErrorCode("CONTEXT_TOO_LONG");
            return tooLong;
        }, () -> answer(FINAL_ANSWER));

        NativeAgentOutcome outcome = run();

        assertEquals(3, sent.size());
        assertEquals("CONTEXT_TOO_LONG", outcome.getErrorCode());
        assertFalse(outcome.isResumed());
    }

    @Test
    void 限流类失败_不续跑() {
        // 限流由 SkillEngineInvoker 的退避档处置，这里只验证到达内核后不会被续跑放大
        script(() -> toolTurn("call-1"), () -> toolTurn("call-2"),
                () -> error("HTTP 429 Too Many Requests: rate limit exceeded"), () -> answer(FINAL_ANSWER));

        assertFalse(run().isResumed());
        assertEquals(3, sent.size());
    }

    @Test
    void 已取消_不续跑() {
        script(() -> toolTurn("call-1"), () -> toolTurn("call-2"), () -> {
            ctx.setCancelled(true);
            return error(BAD_GATEWAY);
        }, () -> answer(FINAL_ANSWER));

        NativeAgentOutcome outcome = run();

        assertEquals(3, sent.size());
        assertEquals(BAD_GATEWAY, outcome.getError());
        assertFalse(outcome.isResumed());
    }

    @Test
    void 对话日志服务缺席_不续跑() {
        ReflectionTestUtils.setField(runtime, "conversationLogService", (Object) null);
        script(FAIL_ON_FINAL_TURN);

        assertFalse(run().isResumed());
        assertEquals(3, sent.size());
    }

    @Test
    void 执行事件服务缺席_runId为空_不续跑() {
        ReflectionTestUtils.setField(runtime, "executionEventService", (Object) null);
        script(FAIL_ON_FINAL_TURN);

        assertFalse(run().isResumed());
        assertEquals(3, sent.size());
        assertTrue(store.stream().allMatch(row -> row.getRunId() == null));
    }

    @Test
    void 留痕重建失败_沿用原失败outcome_不回退NATIVE整单重走() {
        when(repository.findByDefectIdAndRunIdOrderByTurnNumberAscIdAsc(anyLong(), anyString()))
                .thenThrow(new RuntimeException("db down"));
        script(FAIL_ON_FINAL_TURN);

        NativeAgentOutcome outcome = run();

        assertEquals(3, sent.size());
        assertEquals(BAD_GATEWAY, outcome.getError());
        assertFalse(outcome.isResumed());
        verify(skillEngineInvoker, never()).stream(any(), any(), any(), any(), any(), any(),
                anyBoolean(), anyBoolean());
        assertEquals(1, count(recordedEvents(), "RUN_END"), "异常不外抛：run 仍正常闭合");
    }
}
