package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.common.error.ErrorCode;

import com.codeaudit.code_audit_backend.analysis.AnalysisHandle;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.AnalysisRunService;
import com.codeaudit.code_audit_backend.analysis.AnalysisState;
import com.codeaudit.code_audit_backend.analysis.AnalysisStatus;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.model.AnalysisRun;
import com.codeaudit.code_audit_backend.repository.AnalysisRunRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 方案 S1 执行模型回归：submit 即返回 QUEUED、collect 阻塞至终态、队列满快速失败、
 * 取消/双预算终态化（含 AnalysisRun 同步）、内部降级显式化、TTL 淘汰 + query 事实源回落、
 * 停机终态化、同步回滚路径。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class AiMemStaticAnalysisEngineTest {

    private static final String ARTIFACT = "/tmp/ai-mem-test-artifact";

    @Mock
    private AnalysisRunService analysisRunService;
    @Mock
    private AnalysisRunRepository analysisRunRepository;
    @Mock
    private AiMemCliAuditor cliAuditor;
    @Mock
    private AiMemLlmAuditor llmAuditor;
    @Mock
    private AiMemFindingPersistenceService findingPersistenceService;
    @Mock
    private com.codeaudit.code_audit_backend.analysis.aimem.worker.AiMemWorkerClient aiMemWorkerClient;

    private AiMemStaticAnalysisEngine engine;

    @AfterEach
    void tearDown() {
        if (engine != null) {
            engine.shutdownGracefully();
        }
    }

    @Test
    void asyncSubmitReturnsQueuedThenCollectCompletes() throws Exception {
        engine = newEngine(properties(true, 1, 4, 3600, 0, 1800, 0));
        stubSuccessAuditor();

        AnalysisHandle handle = engine.submit(request("run-ok"));

        assertEquals(AnalysisState.QUEUED, handle.getState());
        AnalysisResult result = engine.collect("run-ok");
        assertEquals(AnalysisState.COMPLETED, result.getState());
        assertEquals(2, result.getMetrics().getPersistedFindingCount());

        ArgumentCaptor<AnalysisResult> captor = ArgumentCaptor.forClass(AnalysisResult.class);
        verify(analysisRunService).complete(captor.capture());
        assertEquals(AnalysisState.COMPLETED, captor.getValue().getState());
    }

    @Test
    void degradedAgentToOneshotSurfacesInResult() throws Exception {
        engine = newEngine(properties(true, 1, 4, 3600, 0, 1800, 0));
        when(cliAuditor.enabled()).thenReturn(false);
        when(findingPersistenceService.persist(any(AnalysisRequest.class), any(AnalysisResult.class))).thenReturn(0);
        when(llmAuditor.run(any(AnalysisRequest.class), any(Path.class), any(AiMemRunContext.class)))
                .thenReturn(new AiMemAuditOutcome(Collections.<UnifiedFinding>emptyList(), "AI_MEM_AGENT_TO_ONESHOT"));

        engine.submit(request("run-degraded"));

        assertEquals("AI_MEM_AGENT_TO_ONESHOT", engine.collect("run-degraded").getDegradedReason());
    }

    @Test
    void queueFullFailsFastWithoutEnqueue() throws Exception {
        engine = newEngine(properties(true, 1, 1, 3600, 0, 1800, 0));
        final CountDownLatch release = new CountDownLatch(1);
        when(cliAuditor.enabled()).thenReturn(false);
        when(findingPersistenceService.persist(any(AnalysisRequest.class), any(AnalysisResult.class))).thenReturn(0);
        when(llmAuditor.run(any(AnalysisRequest.class), any(Path.class), any(AiMemRunContext.class)))
                .thenAnswer(invocation -> {
                    release.await();
                    return successOutcome();
                });

        engine.submit(request("run-q1"));
        engine.submit(request("run-q2"));
        IOException error = assertThrows(IOException.class, () -> engine.submit(request("run-q3")));

        assertTrue(error.getMessage().contains("队列已满"));
        ArgumentCaptor<Exception> captor = ArgumentCaptor.forClass(Exception.class);
        verify(analysisRunService).fail(any(AnalysisRequest.class), any(String.class), captor.capture());
        assertTrue(captor.getValue().getMessage().contains("AI_MEM_QUEUE_FULL"));
        release.countDown();
        assertEquals(AnalysisState.COMPLETED, engine.collect("run-q1").getState());
    }

    @Test
    void cancelInterruptsExecutionAndFinalizesCancelled() throws Exception {
        engine = newEngine(properties(true, 1, 4, 3600, 0, 1800, 0));
        stubBlockingAuditor();

        engine.submit(request("run-cancel"));
        engine.cancel("run-cancel");

        IOException error = assertThrows(IOException.class, () -> engine.collect("run-cancel"));
        assertTrue(error.getMessage().contains("AI_MEM_CANCELLED"));
        verify(analysisRunService, org.mockito.Mockito.timeout(2000)).cancel(any(AnalysisRequest.class), any(String.class), any(String.class));
    }

    @Test
    void tokenBudgetExceededFinalizesAsTimeout() throws Exception {
        engine = newEngine(properties(true, 1, 4, 3600, 10, 1800, 0));
        when(cliAuditor.enabled()).thenReturn(false);
        when(llmAuditor.run(any(AnalysisRequest.class), any(Path.class), any(AiMemRunContext.class)))
                .thenAnswer(invocation -> {
                    AiMemRunContext context = invocation.getArgument(2);
                    context.recordUsage(Long.valueOf(100L), Long.valueOf(50L));
                    context.checkAbort();
                    return successOutcome();
                });

        engine.submit(request("run-budget"));

        IOException error = assertThrows(IOException.class, () -> engine.collect("run-budget"));
        assertTrue(error.getMessage().contains("AI_MEM_TOKEN_BUDGET_EXCEEDED"));
        verify(analysisRunService, org.mockito.Mockito.timeout(2000)).timeout(any(AnalysisRequest.class), any(String.class), any(String.class));
    }

    @Test
    void runTimeoutWatchdogFinalizesTimeout() throws Exception {
        engine = newEngine(properties(true, 1, 4, 5, 0, 1800, 0));
        stubBlockingAuditor();

        engine.submit(request("run-timeout"));
        Thread.sleep(5200L);
        engine.watchdogTick();

        IOException error = assertThrows(IOException.class, () -> engine.collect("run-timeout"));
        assertTrue(error.getMessage().contains("AI_MEM_RUN_TIMEOUT"));
        verify(analysisRunService, org.mockito.Mockito.timeout(2000)).timeout(any(AnalysisRequest.class), any(String.class), any(String.class));
    }

    @Test
    void shutdownFinalizesInflightAsInterrupted() throws Exception {
        AiMemStaticAnalysisEngine localEngine =
                newEngine(properties(true, 1, 4, 3600, 0, 1800, 0));
        when(cliAuditor.enabled()).thenReturn(false);
        final CountDownLatch release = new CountDownLatch(1);
        when(llmAuditor.run(any(AnalysisRequest.class), any(Path.class), any(AiMemRunContext.class)))
                .thenAnswer(invocation -> {
                    release.await();
                    return successOutcome();
                });
        localEngine.submit(request("run-shutdown"));

        localEngine.shutdownGracefully();

        IOException error = assertThrows(IOException.class, () -> localEngine.collect("run-shutdown"));
        assertTrue(error.getMessage().contains("AI_MEM_SHUTDOWN_INTERRUPTED"));
        verify(analysisRunService, org.mockito.Mockito.timeout(2000)).fail(any(AnalysisRequest.class), any(String.class), any(Exception.class));
        engine = null;
    }

    @Test
    void ttlEvictionDropsResultAndQueryFallsBackToAnalysisRun() throws Exception {
        engine = newEngine(properties(true, 1, 4, 3600, 0, 5, 0));
        stubSuccessAuditor();
        engine.submit(request("run-ttl"));
        assertEquals(AnalysisState.COMPLETED, engine.collect("run-ttl").getState());

        // 回拨终态时间并直接驱动看门狗（免真实等待）
        Object entry = engine.runEntry("run-ttl");
        Field terminalAt = entry.getClass().getDeclaredField("terminalAt");
        terminalAt.setAccessible(true);
        terminalAt.set(entry, Long.valueOf(System.currentTimeMillis() - 10_000L));
        engine.watchdogTick();

        AnalysisRun stored = new AnalysisRun();
        stored.setStatus(AnalysisRun.RunStatus.COMPLETED);
        when(analysisRunRepository.findByAnalysisRunId("run-ttl")).thenReturn(Optional.of(stored));

        // collect 从事 实源重建状态壳而非报错（方案 S1-2）；findings 早已落库，此处为空
        AnalysisResult rebuilt = engine.collect("run-ttl");
        assertEquals(AnalysisState.COMPLETED, rebuilt.getState());
        assertEquals("AI_MEM_RESULT_EVICTED", rebuilt.getDegradedReason());

        AnalysisStatus status = engine.query("run-ttl");
        assertEquals(AnalysisState.COMPLETED, status.getState());
        assertEquals(100, status.getProgressPercent());
    }

    @Test
    void unknownRunIdFailsFastInsteadOfQueuedForever() throws Exception {
        engine = newEngine(properties(true, 1, 4, 3600, 0, 1800, 0));
        when(analysisRunRepository.findByAnalysisRunId("run-ghost")).thenReturn(Optional.empty());

        AnalysisStatus status = engine.query("run-ghost");

        assertEquals(AnalysisState.FAILED, status.getState());
        assertEquals("UNKNOWN_RUN", status.getStage());
    }

    @Test
    void lateSuccessAfterCancelDoesNotOverwriteTerminalState() throws Exception {
        engine = newEngine(properties(true, 1, 4, 3600, 0, 1800, 0));
        // 模拟不可中断执行：中断信号被吞掉，稍后"成功"返回
        when(cliAuditor.enabled()).thenReturn(false);
        when(llmAuditor.run(any(AnalysisRequest.class), any(Path.class), any(AiMemRunContext.class)))
                .thenAnswer(invocation -> {
                    try {
                        Thread.sleep(3000L);
                    } catch (InterruptedException swallowed) {
                        // 故意不响应中断（不可中断 IO 的模拟）
                    }
                    return successOutcome();
                });

        engine.submit(request("run-race"));
        Thread.sleep(200L); // 确保进入 RUNNING
        engine.cancel("run-race");
        assertEquals(AnalysisState.CANCELLED, engine.runEntry("run-race").getState());

        // 迟到成功到达：DB 不得覆盖回 COMPLETED，findings 不得落库
        org.mockito.Mockito.verify(analysisRunService, org.mockito.Mockito.timeout(5000).times(0))
                .complete(any(AnalysisResult.class));
        org.mockito.Mockito.verify(findingPersistenceService, org.mockito.Mockito.timeout(5000).times(0))
                .persist(any(AnalysisRequest.class), any(AnalysisResult.class));
        verify(analysisRunService).cancel(any(AnalysisRequest.class), any(String.class), any(String.class));
    }


    @Test
    void syncRollbackPathCompletesInline() throws Exception {
        engine = newEngine(properties(false, 1, 4, 3600, 0, 1800, 0));
        stubSuccessAuditor();

        AnalysisHandle handle = engine.submit(request("run-sync"));

        assertEquals(AnalysisState.COMPLETED, handle.getState());
        assertEquals(AnalysisState.COMPLETED, engine.collect("run-sync").getState());
    }

    @Test
    void syncRollbackPathRethrowsFailure() throws Exception {
        engine = newEngine(properties(false, 1, 4, 3600, 0, 1800, 0));
        when(cliAuditor.enabled()).thenReturn(false);
        when(llmAuditor.run(any(AnalysisRequest.class), any(Path.class), any(AiMemRunContext.class)))
                .thenThrow(new IOException("model down"));

        assertThrows(IOException.class, () -> engine.submit(request("run-sync-fail")));
        verify(analysisRunService, org.mockito.Mockito.timeout(2000)).fail(any(AnalysisRequest.class), any(String.class), any(Exception.class));
    }

    @Test
    void remoteCliPathUsesWorkerAndSkipsLocalCli() throws Exception {
        engine = newEngine(cliProperties());
        when(cliAuditor.enabled()).thenReturn(true);
        when(aiMemWorkerClient.remoteAvailable()).thenReturn(true);
        when(findingPersistenceService.persist(any(AnalysisRequest.class), any(AnalysisResult.class))).thenReturn(0);
        when(aiMemWorkerClient.executeCliRemotely(any(AnalysisRequest.class), any(Path.class),
                any(String.class), any(AiMemRunContext.class)))
                .thenReturn("{\"findings\":[]}");

        engine.submit(request("run-remote-cli"));
        AnalysisResult result = engine.collect("run-remote-cli");

        assertEquals("AI_MEM+CLI_WORKER", result.getEffectiveEngine());
        org.mockito.Mockito.verify(cliAuditor, org.mockito.Mockito.never())
                .run(any(AnalysisRequest.class), any(Path.class), any(Path.class), any(AiMemRunContext.class));
    }

    @Test
    void remoteCliFailureFallsBackToLocalWithDegradation() throws Exception {
        engine = newEngine(cliProperties());
        when(cliAuditor.enabled()).thenReturn(true);
        when(aiMemWorkerClient.remoteAvailable()).thenReturn(true);
        when(aiMemWorkerClient.isFallbackToInjvm()).thenReturn(true);
        when(aiMemWorkerClient.executeCliRemotely(any(AnalysisRequest.class), any(Path.class),
                any(String.class), any(AiMemRunContext.class)))
                .thenThrow(new java.io.IOException("worker down"));
        when(findingPersistenceService.persist(any(AnalysisRequest.class), any(AnalysisResult.class))).thenReturn(0);
        when(cliAuditor.run(any(AnalysisRequest.class), any(Path.class), any(Path.class),
                any(AiMemRunContext.class)))
                .thenReturn(Collections.<UnifiedFinding>emptyList());

        engine.submit(request("run-remote-fallback"));
        AnalysisResult result = engine.collect("run-remote-fallback");

        assertEquals("AI_MEM_WORKER_FALLBACK", result.getDegradedReason());
        assertEquals("AI_MEM+CLI", result.getEffectiveEngine());
        org.mockito.Mockito.verify(cliAuditor)
                .run(any(AnalysisRequest.class), any(Path.class), any(Path.class), any(AiMemRunContext.class));
    }

    @Test
    void remoteCliAbortPropagatesWithoutFallback() throws Exception {
        engine = newEngine(cliProperties());
        when(cliAuditor.enabled()).thenReturn(true);
        when(aiMemWorkerClient.remoteAvailable()).thenReturn(true);
        when(aiMemWorkerClient.isFallbackToInjvm()).thenReturn(true);
        when(aiMemWorkerClient.executeCliRemotely(any(AnalysisRequest.class), any(Path.class),
                any(String.class), any(AiMemRunContext.class)))
                .thenThrow(new AiMemRunAbortedException(ErrorCode.AI_MEM_CANCELLED, "已取消"));

        engine.submit(request("run-remote-abort"));

        IOException error = assertThrows(IOException.class, () -> engine.collect("run-remote-abort"));
        assertTrue(error.getMessage().contains("AI_MEM_CANCELLED"));
        // 取消不是 worker 故障：不得回落本地 CLI
        org.mockito.Mockito.verify(cliAuditor, org.mockito.Mockito.never())
                .run(any(AnalysisRequest.class), any(Path.class), any(Path.class), any(AiMemRunContext.class));
    }

    private static AiMemEngineProperties cliProperties() throws Exception {
        AiMemEngineProperties cli = properties(true, 1, 4, 3600, 0, 1800, 0);
        set(cli, "cliEnabled", Boolean.TRUE);
        set(cli, "cliCommand", "/bin/echo");
        return cli;
    }

    private static AiMemAuditOutcome successOutcome() {
        return new AiMemAuditOutcome(Collections.<UnifiedFinding>emptyList(), null);
    }

    private void stubSuccessAuditor() throws Exception {
        when(cliAuditor.enabled()).thenReturn(false);
        when(findingPersistenceService.persist(any(AnalysisRequest.class), any(AnalysisResult.class))).thenReturn(2);
        when(llmAuditor.run(any(AnalysisRequest.class), any(Path.class), any(AiMemRunContext.class)))
                .thenReturn(successOutcome());
    }

    /** 阻塞式 auditor：被中断时经 checkAbort 转为 run 级中止（模拟真实 LLM 流的响应路径）。 */
    private void stubBlockingAuditor() throws Exception {
        when(cliAuditor.enabled()).thenReturn(false);
        when(llmAuditor.run(any(AnalysisRequest.class), any(Path.class), any(AiMemRunContext.class)))
                .thenAnswer(invocation -> {
                    AiMemRunContext context = invocation.getArgument(2);
                    try {
                        new CountDownLatch(1).await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        context.checkAbort();
                    }
                    return successOutcome();
                });
    }

    private AiMemStaticAnalysisEngine newEngine(AiMemEngineProperties properties) {
        AiMemStaticAnalysisEngine created = new AiMemStaticAnalysisEngine(
                analysisRunService, analysisRunRepository, properties,
                cliAuditor, llmAuditor, findingPersistenceService, aiMemWorkerClient);
        created.initExecutionModel();
        return created;
    }

    private static AnalysisRequest request(String runId) {
        return AnalysisRequest.builder()
                .analysisRunId(runId)
                .projectId(7L)
                .artifactPath(ARTIFACT)
                .build();
    }

    /** 反射注入 properties（@Value 字段无构造器入口）。 */
    private static AiMemEngineProperties properties(boolean async, int concurrency, int queueCapacity,
                                                    int runTimeoutSeconds, long maxTokens,
                                                    int resultTtlSeconds, int shutdownDrainSeconds) throws Exception {
        AiMemEngineProperties properties = new AiMemEngineProperties();
        set(properties, "asyncExecutorEnabled", async);
        set(properties, "concurrency", concurrency);
        set(properties, "queueCapacity", queueCapacity);
        set(properties, "runTimeoutSeconds", runTimeoutSeconds);
        set(properties, "maxTokensPerRun", maxTokens);
        set(properties, "resultTtlSeconds", resultTtlSeconds);
        set(properties, "shutdownDrainSeconds", shutdownDrainSeconds);
        return properties;
    }

    private static void set(AiMemEngineProperties target, String name, Object value) throws Exception {
        Field field = AiMemEngineProperties.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }
}
