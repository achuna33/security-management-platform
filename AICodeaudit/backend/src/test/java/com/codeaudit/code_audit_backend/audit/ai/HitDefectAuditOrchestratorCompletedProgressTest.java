package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Arrays;
import java.util.concurrent.Semaphore;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * 批量审计进度回退（2026-12-17）：结算进度上报走完成数口径——
 * {@link HitDefectAuditOrchestrator#emitCompleted} 每次结算完成数 +1 并透给 reporter，
 * 封顶到总量（补审轮重复结算），上报异常不外溢到审计主流程。
 */
class HitDefectAuditOrchestratorCompletedProgressTest {

    private static HitDefectAuditOrchestrator.BatchDispatchContext newContext(
            HitDefectAuditProgressReporter reporter, int total) {
        return new HitDefectAuditOrchestrator.BatchDispatchContext(
                HitDefectAuditOptions.defaults(61L),
                reporter,
                new Semaphore(4),
                "tester", 61L, 1L, "sess-1", "defect_audit", "project-61",
                null, null, total);
    }

    @Test
    void emitCompletedCountsSettledTargetsAndCapsAtTotal() {
        HitDefectAuditProgressReporter reporter = mock(HitDefectAuditProgressReporter.class);
        HitDefectAuditOrchestrator.BatchDispatchContext ctx = newContext(reporter, 3);

        HitDefectAuditOrchestrator.emitCompleted(ctx);
        HitDefectAuditOrchestrator.emitCompleted(ctx);
        HitDefectAuditOrchestrator.emitCompleted(ctx);
        // 补审轮重派的目标再次结算：不得越过总量
        HitDefectAuditOrchestrator.emitCompleted(ctx);

        ArgumentCaptor<Integer> completed = ArgumentCaptor.forClass(Integer.class);
        verify(reporter, times(4)).onCompleted(completed.capture(), anyInt());
        assertEquals(Arrays.asList(1, 2, 3, 3), completed.getAllValues());
    }

    @Test
    void emitCompletedSwallowsReporterFailure() {
        HitDefectAuditProgressReporter reporter = mock(HitDefectAuditProgressReporter.class);
        doThrow(new IllegalStateException("db down")).when(reporter).onCompleted(anyInt(), anyInt());
        HitDefectAuditOrchestrator.BatchDispatchContext ctx = newContext(reporter, 2);

        assertDoesNotThrow(() -> HitDefectAuditOrchestrator.emitCompleted(ctx));

        // 计数不被失败的上报回滚：下一次结算从 2 起
        doNothing().when(reporter).onCompleted(anyInt(), anyInt());
        HitDefectAuditOrchestrator.emitCompleted(ctx);
        verify(reporter).onCompleted(2, 2);
    }
}
