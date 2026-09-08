package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.scan.ScanStageExecutorService;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 污点链并行调度：共享 {@link TaintArtifactSession}，按配置并行追踪各条调用链。
 */
public final class TaintChainParallelExecutor {

    /** H3：超时后等待残余链任务排水的窗口（秒）。 */
    private static final long RESIDUAL_DRAIN_SECONDS = 60L;

    private TaintChainParallelExecutor() {
    }

    public interface ChainTracker {
        void track(TaintArtifactSession session, Map<String, Boolean> taintHitMap) throws Exception;
    }

    /** Detailed tracker used by the canonical finding contract. */
    public interface DetailedChainTracker {
        void track(TaintArtifactSession session,
                   Map<String, Boolean> legacyVerdicts,
                   Map<String, FindingVerdict> verdicts,
                   Map<String, String> reasons,
                   Map<String, TaintConfidencePolicy.ChainTraceSummary> traceSummaries) throws Exception;
    }

    public static Map<String, Boolean> runParallel(List<ChainTracker> tasks,
                                                   TaintArtifactSession session,
                                                   int parallelism) throws Exception {
        return runParallel(tasks, session, parallelism, ScanStageExecutorService.direct());
    }

    public static Map<String, Boolean> runParallel(List<ChainTracker> tasks,
                                                   TaintArtifactSession session,
                                                   int parallelism,
                                                   ScanStageExecutorService scanStageExecutorService) throws Exception {
        Map<String, Boolean> taintHitMap = new ConcurrentHashMap<String, Boolean>();
        if (tasks == null || tasks.isEmpty()) {
            return taintHitMap;
        }
        if (parallelism <= 1 || tasks.size() == 1) {
            for (ChainTracker task : tasks) {
                task.track(session, taintHitMap);
            }
            return new HashMap<String, Boolean>(taintHitMap);
        }

        List<Runnable> runnables = new ArrayList<Runnable>();
        for (final ChainTracker task : tasks) {
            runnables.add(new Runnable() {
                @Override
                public void run() {
                    try {
                        task.track(session, taintHitMap);
                    } catch (RuntimeException runtime) {
                        throw runtime;
                    } catch (Exception exception) {
                        throw new IllegalStateException(exception);
                    }
                }
            });
        }
        ScanStageExecutorService executorService = scanStageExecutorService != null
                ? scanStageExecutorService
                : ScanStageExecutorService.direct();
        if (!executorService.invokeAll(
                ScanStageExecutorService.Stage.SAST_RULE,
                runnables,
                parallelism,
                3600,
                TimeUnit.SECONDS)) {
            // TT-16 修复：超时不再整阶段失败丢弃全部结果 —— 已完成链的结果已在共享 map 中，
            // 返回部分结果；未完成链在调用方表现为无结论（null），由调用方决定保留原结论。
            return new HashMap<String, Boolean>(taintHitMap);
        }
        return new HashMap<String, Boolean>(taintHitMap);
    }

    public static TaintTrackingReport runDetailed(List<DetailedChainTracker> tasks,
                                                  TaintArtifactSession session,
                                                  int parallelism,
                                                  ScanStageExecutorService scanStageExecutorService)
            throws Exception {
        return runDetailed(tasks, session, parallelism, scanStageExecutorService, null);
    }

    /**
     * @param timeoutFlag 可空；超时返回时会被置为 true，供调用方抑制残余任务对
     *                    非线程安全结果行（resultRow）的写入（H3 修复）
     */
    public static TaintTrackingReport runDetailed(List<DetailedChainTracker> tasks,
                                                  TaintArtifactSession session,
                                                  int parallelism,
                                                  ScanStageExecutorService scanStageExecutorService,
                                                  AtomicBoolean timeoutFlag)
            throws Exception {
        Map<String, Boolean> legacyVerdicts = new ConcurrentHashMap<String, Boolean>();
        Map<String, FindingVerdict> verdicts = new ConcurrentHashMap<String, FindingVerdict>();
        Map<String, String> reasons = new ConcurrentHashMap<String, String>();
        Map<String, TaintConfidencePolicy.ChainTraceSummary> traceSummaries =
                new ConcurrentHashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        if (tasks == null || tasks.isEmpty()) {
            return new TaintTrackingReport(legacyVerdicts, verdicts, reasons, traceSummaries, null);
        }
        if (parallelism <= 1 || tasks.size() == 1) {
            for (DetailedChainTracker task : tasks) {
                task.track(session, legacyVerdicts, verdicts, reasons, traceSummaries);
            }
            return new TaintTrackingReport(legacyVerdicts, verdicts, reasons, traceSummaries, null);
        }

        // H3 修复：自维护完成计数 —— invokeAll 超时返回后，残余任务仍在运行，
        // 需等待其排水结束再返回，避免主线程关闭会话/持久化结果时与残余线程竞争
        final CountDownLatch completion = new CountDownLatch(tasks.size());
        List<Runnable> runnables = new ArrayList<Runnable>();
        for (final DetailedChainTracker task : tasks) {
            runnables.add(new Runnable() {
                @Override
                public void run() {
                    try {
                        task.track(session, legacyVerdicts, verdicts, reasons, traceSummaries);
                    } catch (RuntimeException runtime) {
                        throw runtime;
                    } catch (Exception exception) {
                        throw new IllegalStateException(exception);
                    } finally {
                        completion.countDown();
                    }
                }
            });
        }
        ScanStageExecutorService executorService = scanStageExecutorService != null
                ? scanStageExecutorService
                : ScanStageExecutorService.direct();
        if (!executorService.invokeAll(
                ScanStageExecutorService.Stage.SAST_RULE,
                runnables,
                parallelism,
                3600,
                TimeUnit.SECONDS)) {
            // TT-16 修复：超时不再抛异常导致整个污点阶段降级、已算完的结果全部丢弃。
            // 已完成链的结论已写入共享 map，返回部分结果 + 全局降级原因；
            // 未完成链 lookupVerdict 为 null → 调用方按 CANDIDATE 处理（非权威结论）。
            if (timeoutFlag != null) {
                // 先置标志：残余任务应立即停止写非线程安全的 resultRow
                timeoutFlag.set(true);
            }
            try {
                // 会话尚未关闭（调用方 try-with-resources），给残余链一个排水窗口
                completion.await(RESIDUAL_DRAIN_SECONDS, TimeUnit.SECONDS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
            return new TaintTrackingReport(legacyVerdicts, verdicts, reasons, traceSummaries,
                    "污点追踪并行执行超时，已保留已完成链路的部分结果");
        }
        return new TaintTrackingReport(legacyVerdicts, verdicts, reasons, traceSummaries, null);
    }
}
