package com.codeaudit.code_audit_backend.scan;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanStageExecutorServiceTest {

    @Test
    void invokeAllRespectsPerInvocationParallelism() throws Exception {
        ScanStageExecutorService executorService = new ScanStageExecutorService(
                true, 4, 16, 4, 16, 4, 16, 2, 8, 2, 8);
        AtomicInteger active = new AtomicInteger(0);
        AtomicInteger maxActive = new AtomicInteger(0);
        List<Runnable> tasks = new ArrayList<Runnable>();
        for (int i = 0; i < 4; i++) {
            tasks.add(new Runnable() {
                @Override
                public void run() {
                    int now = active.incrementAndGet();
                    updateMax(maxActive, now);
                    try {
                        Thread.sleep(10L);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                    } finally {
                        active.decrementAndGet();
                    }
                }
            });
        }

        boolean completed = executorService.invokeAll(
                ScanStageExecutorService.Stage.CALL_GRAPH,
                tasks,
                2,
                5,
                TimeUnit.SECONDS);
        executorService.shutdown();

        assertTrue(completed);
        assertEquals(2, maxActive.get());
    }

    @Test
    void coordinatorRejectsWhenPoolAndQueueAreSaturated() throws Exception {
        ScanStageExecutorService executorService = new ScanStageExecutorService(
                true, 1, 4, 1, 4, 1, 4, 1, 1, 1, 1);
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Future<Integer> running = executorService.submit(
                ScanStageExecutorService.Stage.COMPONENT,
                () -> {
                    started.countDown();
                    release.await(5, TimeUnit.SECONDS);
                    return 1;
                });
        assertTrue(started.await(5, TimeUnit.SECONDS));
        Future<Integer> queued = executorService.submit(
                ScanStageExecutorService.Stage.COMPONENT,
                () -> 2);

        try {
            assertThrows(
                    RejectedExecutionException.class,
                    () -> executorService.submit(
                            ScanStageExecutorService.Stage.COMPONENT,
                            () -> 3));
        } finally {
            release.countDown();
            assertEquals(1, running.get(5, TimeUnit.SECONDS));
            assertEquals(2, queued.get(5, TimeUnit.SECONDS));
            executorService.shutdown();
        }
    }

    @Test
    void coordinatorRemainsAsynchronousWhenWorkerPoolsAreDisabled() throws Exception {
        ScanStageExecutorService executorService = new ScanStageExecutorService(
                false, 1, 4, 1, 4, 1, 4, 1, 1, 1, 1);
        CountDownLatch release = new CountDownLatch(1);
        Future<Integer> future = executorService.submit(
                ScanStageExecutorService.Stage.ARTIFACT_COORDINATOR,
                () -> {
                    release.await(5, TimeUnit.SECONDS);
                    return 7;
                });

        try {
            assertTrue(!future.isDone());
            release.countDown();
            assertEquals(7, future.get(5, TimeUnit.SECONDS));
        } finally {
            release.countDown();
            executorService.shutdown();
        }
    }

    @Test
    void cancelIfQueuedRemovesTaskAndReleasesQueueCapacity() throws Exception {
        ScanStageExecutorService executorService = new ScanStageExecutorService(
                true, 1, 4, 1, 4, 1, 4, 1, 1, 1, 1);
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Future<Integer> running = executorService.submit(
                ScanStageExecutorService.Stage.ARTIFACT_COORDINATOR,
                () -> {
                    started.countDown();
                    release.await(5, TimeUnit.SECONDS);
                    return 1;
                });
        assertTrue(started.await(5, TimeUnit.SECONDS));
        Future<Integer> queued = executorService.submit(
                ScanStageExecutorService.Stage.ARTIFACT_COORDINATOR,
                () -> 2);

        try {
            assertTrue(executorService.cancelIfQueued(
                    ScanStageExecutorService.Stage.ARTIFACT_COORDINATOR, queued));
            Future<Integer> replacement = executorService.submit(
                    ScanStageExecutorService.Stage.ARTIFACT_COORDINATOR,
                    () -> 3);
            release.countDown();
            assertEquals(1, running.get(5, TimeUnit.SECONDS));
            assertEquals(3, replacement.get(5, TimeUnit.SECONDS));
            assertTrue(queued.isCancelled());
        } finally {
            release.countDown();
            executorService.shutdown();
        }
    }

    /**
     * 取消探针：invokeAll 等待期间（1s 分段）探针命中即抛 ScanCancelledException，
     * 不必等任务自然结束或整个 timeout 耗尽——长解析阶段标记式取消秒级生效的关键。
     */
    @Test
    void invokeAllStopsWithinSecondsWhenCancelProbeHits() throws Exception {
        final ScanStageExecutorService executorService = new ScanStageExecutorService(
                true, 2, 4, 2, 4, 2, 4, 1, 2, 1, 2);
        final CountDownLatch taskStarted = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        List<Runnable> tasks = new ArrayList<Runnable>();
        for (int i = 0; i < 2; i++) {
            tasks.add(new Runnable() {
                @Override
                public void run() {
                    taskStarted.countDown();
                    try {
                        release.await(30, TimeUnit.SECONDS);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                    }
                }
            });
        }

        final java.util.concurrent.atomic.AtomicReference<Throwable> failure =
                new java.util.concurrent.atomic.AtomicReference<Throwable>();
        final long startAt = System.nanoTime();
        Thread waiter = new Thread(new Runnable() {
            @Override
            public void run() {
                // 探针是 ThreadLocal：必须绑在调用 invokeAll 的线程上
                Neo4jCancellationGuard.bind(new Neo4jCancellationGuard.Probe() {
                    @Override
                    public boolean isCancelled() {
                        return true;
                    }
                });
                try {
                    executorService.invokeAll(
                            ScanStageExecutorService.Stage.CALL_GRAPH,
                            tasks, 2, 60, TimeUnit.SECONDS);
                } catch (Throwable t) {
                    failure.set(t);
                } finally {
                    Neo4jCancellationGuard.unbind();
                }
            }
        });
        waiter.start();
        try {
            assertTrue(taskStarted.await(5, TimeUnit.SECONDS));
            waiter.join(15000);
            assertFalse(waiter.isAlive(), "invokeAll 应在探针命中后数秒内返回");
            assertTrue(failure.get() instanceof ScanCancelledException,
                    "应抛 ScanCancelledException，实际: " + failure.get());
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startAt);
            assertTrue(elapsedMs < 20000, "应在远小于 60s 超时内中止，实际 " + elapsedMs + "ms");
        } finally {
            release.countDown();
            executorService.shutdown();
        }
    }

    /**
     * TODO-137：PARSE 阶段与既有阶段同语义——每次调用并行度上限生效、
     * 超时返回 false（预热侧据此中止剩余批次）。
     */
    @Test
    void parseStageInvokeAllRespectsParallelismAndReportsTimeout() throws Exception {
        ScanStageExecutorService executorService = new ScanStageExecutorService(
                true, 1, 4, 1, 4, 1, 4, 1, 1, 1, 1);
        AtomicInteger active = new AtomicInteger(0);
        AtomicInteger maxActive = new AtomicInteger(0);
        CountDownLatch release = new CountDownLatch(1);
        List<Runnable> tasks = new ArrayList<Runnable>();
        for (int i = 0; i < 4; i++) {
            tasks.add(new Runnable() {
                @Override
                public void run() {
                    int now = active.incrementAndGet();
                    updateMax(maxActive, now);
                    try {
                        release.await(5, TimeUnit.SECONDS);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                    } finally {
                        active.decrementAndGet();
                    }
                }
            });
        }

        try {
            boolean completed = executorService.invokeAll(
                    ScanStageExecutorService.Stage.PARSE,
                    tasks,
                    2,
                    200,
                    TimeUnit.MILLISECONDS);
            assertFalse(completed, "持有任务的批次应在超时后返回 false");
            assertEquals(2, maxActive.get(), "PARSE 阶段同样受每次调用并行度约束");
        } finally {
            release.countDown();
            executorService.shutdown();
        }
    }

    private void updateMax(AtomicInteger maxActive, int now) {
        int current;
        do {
            current = maxActive.get();
            if (now <= current) {
                return;
            }
        } while (!maxActive.compareAndSet(current, now));
    }
}
