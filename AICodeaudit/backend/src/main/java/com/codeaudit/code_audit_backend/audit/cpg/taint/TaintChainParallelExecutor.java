package com.codeaudit.code_audit_backend.audit.cpg.taint;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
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

    public static Map<String, Boolean> runParallel(List<ChainTracker> tasks,
                                                   TaintArtifactSession session,
                                                   int parallelism) throws Exception {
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

        ExecutorService pool = Executors.newFixedThreadPool(parallelism);
        List<Future<Void>> futures = new ArrayList<Future<Void>>();
        try {
            for (final ChainTracker task : tasks) {
                futures.add(pool.submit(new Callable<Void>() {
                    @Override
                    public Void call() throws Exception {
                        task.track(session, taintHitMap);
                        return null;
                    }
                }));
            }
            for (Future<Void> future : futures) {
                future.get();
            }
        } finally {
            pool.shutdown();
            if (!pool.awaitTermination(3600, TimeUnit.SECONDS)) {
                pool.shutdownNow();
            }
        }
        return new HashMap<String, Boolean>(taintHitMap);
    }
}
