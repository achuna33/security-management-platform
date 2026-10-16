package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P0/TODO-147：链级进度回调——串行与并行路径每条链完成时都必须触发一次
 * (done, total)，回调内异常不得影响链任务本体。
 */
class TaintChainParallelExecutorProgressTest {

    private static TaintChainParallelExecutor.DetailedChainTracker noopTracker(
            final AtomicInteger calls) {
        return new TaintChainParallelExecutor.DetailedChainTracker() {
            @Override
            public void track(TaintArtifactSession session,
                              Map<String, Boolean> legacyVerdicts,
                              Map<String, FindingVerdict> verdicts,
                              Map<String, String> reasons,
                              Map<String, TaintConfidencePolicy.ChainTraceSummary> traceSummaries) {
                if (calls != null) {
                    calls.incrementAndGet();
                }
            }
        };
    }

    @Test
    void sequentialPathReportsEveryChainInOrder() throws Exception {
        List<TaintChainParallelExecutor.DetailedChainTracker> tasks = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            tasks.add(noopTracker(null));
        }
        final List<String> seen = new CopyOnWriteArrayList<String>();
        TaintChainParallelExecutor.runDetailed(
                tasks, null, 1, null, null, new TaintChainParallelExecutor.ChainProgressListener() {
                    @Override
                    public void onChainDone(int done, int total) {
                        seen.add(done + "/" + total);
                    }
                });
        assertEquals(3, seen.size());
        assertEquals("1/3", seen.get(0));
        assertEquals("2/3", seen.get(1));
        assertEquals("3/3", seen.get(2));
    }

    @Test
    void listenerExceptionDoesNotBreakChainTasks() throws Exception {
        AtomicInteger trackerCalls = new AtomicInteger();
        List<TaintChainParallelExecutor.DetailedChainTracker> tasks = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            tasks.add(noopTracker(trackerCalls));
        }
        TaintChainParallelExecutor.runDetailed(
                tasks, null, 1, null, null, new TaintChainParallelExecutor.ChainProgressListener() {
                    @Override
                    public void onChainDone(int done, int total) {
                        throw new IllegalStateException("进度回调故障必须被吞掉");
                    }
                });
        assertEquals(2, trackerCalls.get());
    }

    @Test
    void emptyTaskListNeverInvokesListener() throws Exception {
        final AtomicInteger calls = new AtomicInteger();
        TaintTrackingReport report = TaintChainParallelExecutor.runDetailed(
                Collections.<TaintChainParallelExecutor.DetailedChainTracker>emptyList(), null, 4, null,
                null, new TaintChainParallelExecutor.ChainProgressListener() {
                    @Override
                    public void onChainDone(int done, int total) {
                        calls.incrementAndGet();
                    }
                });
        assertEquals(0, calls.get());
        assertTrue(report.getLegacyVerdicts().isEmpty());
        assertEquals(0, report.getPrunedCount());
    }
}
