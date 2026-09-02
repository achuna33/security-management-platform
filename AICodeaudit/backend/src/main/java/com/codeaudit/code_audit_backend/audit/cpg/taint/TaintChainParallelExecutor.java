package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.scan.ScanStageExecutorService;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/**
 * 污点链并行调度：共享 {@link TaintArtifactSession}，按配置并行追踪各条调用链。
 */
public final class TaintChainParallelExecutor {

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
                   Map<String, String> reasons) throws Exception;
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
            throw new IllegalStateException("污点追踪并行执行超时");
        }
        return new HashMap<String, Boolean>(taintHitMap);
    }

    public static TaintTrackingReport runDetailed(List<DetailedChainTracker> tasks,
                                                  TaintArtifactSession session,
                                                  int parallelism,
                                                  ScanStageExecutorService scanStageExecutorService)
            throws Exception {
        Map<String, Boolean> legacyVerdicts = new ConcurrentHashMap<String, Boolean>();
        Map<String, FindingVerdict> verdicts = new ConcurrentHashMap<String, FindingVerdict>();
        Map<String, String> reasons = new ConcurrentHashMap<String, String>();
        if (tasks == null || tasks.isEmpty()) {
            return new TaintTrackingReport(legacyVerdicts, verdicts, reasons, null);
        }
        if (parallelism <= 1 || tasks.size() == 1) {
            for (DetailedChainTracker task : tasks) {
                task.track(session, legacyVerdicts, verdicts, reasons);
            }
            return new TaintTrackingReport(legacyVerdicts, verdicts, reasons, null);
        }

        List<Runnable> runnables = new ArrayList<Runnable>();
        for (final DetailedChainTracker task : tasks) {
            runnables.add(new Runnable() {
                @Override
                public void run() {
                    try {
                        task.track(session, legacyVerdicts, verdicts, reasons);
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
            throw new IllegalStateException("污点追踪并行执行超时");
        }
        return new TaintTrackingReport(legacyVerdicts, verdicts, reasons, null);
    }
}
