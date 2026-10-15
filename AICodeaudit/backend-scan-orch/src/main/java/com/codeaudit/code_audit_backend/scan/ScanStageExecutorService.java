package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.utils.MdcUtils;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.annotation.PreDestroy;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * 共享有界阶段线程池。每个扫描任务保留自身并行度上限，同时所有项目共享全局线程预算。
 */
@Component
@Slf4j
public class ScanStageExecutorService {

    public enum Stage {
        CALL_GRAPH,
        SAST_RULE,
        ARTIFACT_DETECTOR,
        COMPONENT,
        ARTIFACT_COORDINATOR,
        /** TODO-137：污点类加载（zip 读+反编译+AST 解析）预热。池按上限配置，实际并发由
         *  每次调用的自适应并行度压低（方案 §6），不动态伸缩。 */
        PARSE
    }

    private final boolean enabled;
    private final Map<Stage, Executor> executors = new EnumMap<Stage, Executor>(Stage.class);

    @Autowired
    public ScanStageExecutorService(
            @Value("${scan.stage-executor.enabled:true}") boolean enabled,
            @Value("${scan.stage-executor.callgraph-threads:8}") int callGraphThreads,
            @Value("${scan.stage-executor.callgraph-queue-capacity:512}") int callGraphQueueCapacity,
            @Value("${scan.stage-executor.sast-rule-threads:8}") int sastRuleThreads,
            @Value("${scan.stage-executor.sast-rule-queue-capacity:512}") int sastRuleQueueCapacity,
            @Value("${scan.stage-executor.artifact-detector-threads:4}") int artifactDetectorThreads,
            @Value("${scan.stage-executor.artifact-detector-queue-capacity:256}") int artifactDetectorQueueCapacity,
            @Value("${scan.stage-executor.component-threads:2}") int componentThreads,
            @Value("${scan.stage-executor.component-queue-capacity:32}") int componentQueueCapacity,
            @Value("${scan.stage-executor.artifact-coordinator-threads:2}") int artifactCoordinatorThreads,
            @Value("${scan.stage-executor.artifact-coordinator-queue-capacity:32}") int artifactCoordinatorQueueCapacity,
            @Value("${scan.stage-executor.parse-threads:4}") int parseThreads,
            @Value("${scan.stage-executor.parse-queue-capacity:256}") int parseQueueCapacity) {
        this.enabled = enabled;
        executors.put(Stage.CALL_GRAPH, newBoundedExecutor(
                "scan-callgraph-worker-", callGraphThreads, callGraphQueueCapacity,
                new ThreadPoolExecutor.CallerRunsPolicy()));
        executors.put(Stage.SAST_RULE, newBoundedExecutor(
                "scan-sast-rule-worker-", sastRuleThreads, sastRuleQueueCapacity,
                new ThreadPoolExecutor.CallerRunsPolicy()));
        executors.put(Stage.ARTIFACT_DETECTOR, newBoundedExecutor(
                "scan-artifact-detector-worker-", artifactDetectorThreads, artifactDetectorQueueCapacity,
                new ThreadPoolExecutor.CallerRunsPolicy()));
        executors.put(Stage.COMPONENT, newBoundedExecutor(
                "scan-component-worker-", componentThreads, componentQueueCapacity,
                new ThreadPoolExecutor.AbortPolicy()));
        executors.put(Stage.ARTIFACT_COORDINATOR, newBoundedExecutor(
                "scan-artifact-coordinator-worker-", artifactCoordinatorThreads, artifactCoordinatorQueueCapacity,
                new ThreadPoolExecutor.AbortPolicy()));
        // CallerRunsPolicy：预热由调用方线程在链派发前驱动，退回调用方只是变慢不死锁（方案 §5.5）
        executors.put(Stage.PARSE, newBoundedExecutor(
                "scan-parse-worker-", parseThreads, parseQueueCapacity,
                new ThreadPoolExecutor.CallerRunsPolicy()));
    }

    /** 兼容重载：TODO-137 前的五阶段签名（既有测试在用），PARSE 池取默认 (4, 256)。 */
    public ScanStageExecutorService(boolean enabled,
                                    int callGraphThreads,
                                    int callGraphQueueCapacity,
                                    int sastRuleThreads,
                                    int sastRuleQueueCapacity,
                                    int artifactDetectorThreads,
                                    int artifactDetectorQueueCapacity,
                                    int componentThreads,
                                    int componentQueueCapacity,
                                    int artifactCoordinatorThreads,
                                    int artifactCoordinatorQueueCapacity) {
        this(enabled,
                callGraphThreads,
                callGraphQueueCapacity,
                sastRuleThreads,
                sastRuleQueueCapacity,
                artifactDetectorThreads,
                artifactDetectorQueueCapacity,
                componentThreads,
                componentQueueCapacity,
                artifactCoordinatorThreads,
                artifactCoordinatorQueueCapacity,
                4,
                256);
    }

    public ScanStageExecutorService(boolean enabled,
                                    int callGraphThreads,
                                    int callGraphQueueCapacity,
                                    int sastRuleThreads,
                                    int sastRuleQueueCapacity,
                                    int artifactDetectorThreads,
                                    int artifactDetectorQueueCapacity) {
        this(enabled,
                callGraphThreads,
                callGraphQueueCapacity,
                sastRuleThreads,
                sastRuleQueueCapacity,
                artifactDetectorThreads,
                artifactDetectorQueueCapacity,
                2,
                32,
                2,
                32,
                4,
                256);
    }

    private ScanStageExecutorService(boolean enabled) {
        this.enabled = enabled;
    }

    public static ScanStageExecutorService direct() {
        return new ScanStageExecutorService(false);
    }

    public boolean invokeAll(Stage stage,
                             List<Runnable> tasks,
                             int perInvocationParallelism,
                             long timeout,
                             TimeUnit unit) throws InterruptedException {
        if (tasks == null || tasks.isEmpty()) {
            return true;
        }
        int parallelism = Math.max(1, perInvocationParallelism);
        if (!enabled || parallelism <= 1 || tasks.size() == 1) {
            runDirect(tasks);
            return true;
        }

        Executor executor = executors.get(stage);
        if (executor == null) {
            runDirect(tasks);
            return true;
        }

        final CountDownLatch latch = new CountDownLatch(tasks.size());
        final java.util.concurrent.Semaphore localSlots = new java.util.concurrent.Semaphore(parallelism, true);
        final AtomicReference<RuntimeException> firstFailure = new AtomicReference<RuntimeException>();

        for (final Runnable task : tasks) {
            localSlots.acquire();
            try {
                executor.execute(MdcUtils.wrap(new Runnable() {
                    @Override
                    public void run() {
                        try {
                            task.run();
                        } catch (RuntimeException runtime) {
                            firstFailure.compareAndSet(null, runtime);
                            log.warn("[ScanStageExecutor] stage={} task failed: {}", stage, runtime.getMessage(), runtime);
                        } catch (Error error) {
                            firstFailure.compareAndSet(null, new RuntimeException(error));
                            log.warn("[ScanStageExecutor] stage={} task failed: {}", stage, error.getMessage(), error);
                        } finally {
                            localSlots.release();
                            latch.countDown();
                        }
                    }
                }));
            } catch (RuntimeException submitFailure) {
                localSlots.release();
                latch.countDown();
                throw submitFailure;
            }
        }

        // 1s 粒度分段等待：等待期间检查取消探针（标记式取消秒级生效，不必等整个 invokeAll 结束）。
        // 探针未绑定的线程只感知线程中断，行为与原先一致
        long deadlineNanos = System.nanoTime() + unit.toNanos(timeout);
        boolean completed = false;
        while (!completed) {
            long remainingNanos = deadlineNanos - System.nanoTime();
            if (remainingNanos <= 0) {
                break;
            }
            long sliceNanos = Math.min(remainingNanos, TimeUnit.SECONDS.toNanos(1));
            completed = latch.await(sliceNanos, TimeUnit.NANOSECONDS);
            if (!completed) {
                Neo4jCancellationGuard.throwIfCancelled();
            }
        }
        RuntimeException failure = firstFailure.get();
        if (failure != null) {
            throw failure;
        }
        return completed;
    }

    public <T> Future<T> submit(Stage stage, Callable<T> task) {
        Callable<T> wrapped = MdcUtils.wrap(task);
        if (!enabled && !isCoordinatorStage(stage)) {
            FutureTask<T> directFuture = new FutureTask<T>(wrapped);
            directFuture.run();
            return directFuture;
        }
        Executor executor = executors.get(stage);
        if (!(executor instanceof ThreadPoolExecutor)) {
            FutureTask<T> directFuture = new FutureTask<T>(wrapped);
            directFuture.run();
            return directFuture;
        }
        return ((ThreadPoolExecutor) executor).submit(wrapped);
    }

    public void cancel(Stage stage, Future<?> future, boolean mayInterruptIfRunning) {
        if (future == null) {
            return;
        }
        future.cancel(mayInterruptIfRunning);
        Executor executor = executors.get(stage);
        if (executor instanceof ThreadPoolExecutor && future instanceof Runnable) {
            ((ThreadPoolExecutor) executor).remove((Runnable) future);
        }
    }

    public boolean cancelIfQueued(Stage stage, Future<?> future) {
        if (future == null) {
            return false;
        }
        Executor executor = executors.get(stage);
        if (!(executor instanceof ThreadPoolExecutor) || !(future instanceof Runnable)) {
            return false;
        }
        boolean removed = ((ThreadPoolExecutor) executor).remove((Runnable) future);
        if (removed) {
            future.cancel(false);
        }
        return removed;
    }

    public Map<String, Object> snapshot() {
        Map<String, Object> snapshot = new LinkedHashMap<String, Object>();
        snapshot.put("enabled", enabled);
        for (Map.Entry<Stage, Executor> entry : executors.entrySet()) {
            if (entry.getValue() instanceof ThreadPoolExecutor) {
                ThreadPoolExecutor executor = (ThreadPoolExecutor) entry.getValue();
                String prefix = entry.getKey().name().toLowerCase();
                snapshot.put(prefix + "PoolSize", executor.getPoolSize());
                snapshot.put(prefix + "ActiveCount", executor.getActiveCount());
                snapshot.put(prefix + "QueueSize", executor.getQueue().size());
            }
        }
        return snapshot;
    }

    @PreDestroy
    public void shutdown() {
        for (Executor executor : executors.values()) {
            if (executor instanceof ThreadPoolExecutor) {
                ((ThreadPoolExecutor) executor).shutdownNow();
            }
        }
    }

    private void runDirect(List<Runnable> tasks) {
        List<RuntimeException> failures = new ArrayList<RuntimeException>();
        for (Runnable task : tasks) {
            try {
                task.run();
            } catch (RuntimeException runtime) {
                failures.add(runtime);
            }
        }
        if (!failures.isEmpty()) {
            throw failures.get(0);
        }
    }

    private boolean isCoordinatorStage(Stage stage) {
        return stage == Stage.COMPONENT || stage == Stage.ARTIFACT_COORDINATOR;
    }

    private ThreadPoolExecutor newBoundedExecutor(String namePrefix,
                                                  int threads,
                                                  int queueCapacity,
                                                  java.util.concurrent.RejectedExecutionHandler rejectionHandler) {
        int normalizedThreads = Math.max(1, threads);
        int normalizedQueueCapacity = Math.max(1, queueCapacity);
        return new ThreadPoolExecutor(
                normalizedThreads,
                normalizedThreads,
                60L,
                TimeUnit.SECONDS,
                new ArrayBlockingQueue<Runnable>(normalizedQueueCapacity),
                namedDaemonThreadFactory(namePrefix),
                rejectionHandler);
    }

    private ThreadFactory namedDaemonThreadFactory(final String namePrefix) {
        final AtomicInteger counter = new AtomicInteger(0);
        return new ThreadFactory() {
            @Override
            public Thread newThread(Runnable runnable) {
                Thread thread = new Thread(runnable, namePrefix + counter.incrementAndGet());
                thread.setDaemon(true);
                return thread;
            }
        };
    }
}
