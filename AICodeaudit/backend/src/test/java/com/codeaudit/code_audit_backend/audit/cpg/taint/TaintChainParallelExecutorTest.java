package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.scan.ScanStageExecutorService;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TaintChainParallelExecutorTest {

    /**
     * H3 修复：并行超时后 —— ① timeoutFlag 被置位（供调用方抑制残余任务的 resultRow 写入）；
     * ② 执行器等待残余任务排水结束再返回（残余结论不丢失）；
     * ③ 返回部分结果 + 全局降级原因，不抛异常。
     */
    @Test
    void timeoutSetsFlagDrainsResidualAndKeepsPartialResults() throws Exception {
        TaintChainParallelExecutor.DetailedChainTracker completedTask = recordingTask("app.A:entry:10");
        TaintChainParallelExecutor.DetailedChainTracker residualTask = recordingTask("app.B:run:20");

        // 模拟超时：只同步跑完 task1，task2 作为"残余任务"异步执行，invokeAll 直接返回 false
        ScanStageExecutorService timeoutSimulatingExecutor =
                new ScanStageExecutorService(false, 2, 16, 2, 16, 2, 16) {
                    @Override
                    public boolean invokeAll(Stage stage, List<Runnable> tasks, int parallelism,
                                             long timeout, TimeUnit unit) {
                        tasks.get(0).run();
                        new Thread(tasks.get(1)).start();
                        return false;
                    }
                };

        AtomicBoolean timeoutFlag = new AtomicBoolean(false);
        TaintTrackingReport report = TaintChainParallelExecutor.runDetailed(
                Arrays.asList(completedTask, residualTask), null, 4,
                timeoutSimulatingExecutor, timeoutFlag);

        assertTrue(timeoutFlag.get(), "超时必须置位 timeoutFlag");
        assertNotNull(report.getGlobalDegradationReason(), "超时必须带全局降级原因");
        assertEquals(FindingVerdict.PROVEN, report.lookupVerdict(11L, "app.A:entry:10"),
                "超时前完成的链结论必须保留");
        assertEquals(FindingVerdict.PROVEN, report.lookupVerdict(11L, "app.B:run:20"),
                "排水窗口内完成的残余链结论必须保留");
    }

    private static TaintChainParallelExecutor.DetailedChainTracker recordingTask(String vulnKey) {
        return new TaintChainParallelExecutor.DetailedChainTracker() {
            @Override
            public void track(TaintArtifactSession session,
                              Map<String, Boolean> legacyVerdicts,
                              Map<String, FindingVerdict> verdicts,
                              Map<String, String> reasons,
                              Map<String, TaintConfidencePolicy.ChainTraceSummary> traceSummaries) {
                TaintTrackingReport.record(legacyVerdicts, verdicts, reasons,
                        11L, vulnKey, FindingVerdict.PROVEN, null);
            }
        };
    }
}
