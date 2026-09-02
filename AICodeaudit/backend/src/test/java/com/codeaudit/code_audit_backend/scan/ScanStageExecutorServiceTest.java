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
