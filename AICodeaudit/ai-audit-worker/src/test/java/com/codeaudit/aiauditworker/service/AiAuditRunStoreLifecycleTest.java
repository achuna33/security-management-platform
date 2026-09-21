package com.codeaudit.aiauditworker.service;

import com.codeaudit.aiauditworker.common.WorkerErrorCode;
import com.codeaudit.aiauditworker.common.WorkerHttpException;
import com.codeaudit.aiauditworker.model.AiAuditRunRequest;
import com.codeaudit.aiauditworker.model.AiAuditRunResult;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Collections;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.*;

class AiAuditRunStoreLifecycleTest {

    @Test
    void queuedCancellationPublishesTerminalResultAndFreesQueueSlot() throws Exception {
        AiAuditCliExecutor cli = mock(AiAuditCliExecutor.class);
        CountDownLatch running = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        when(cli.execute(any())).thenAnswer(invocation -> {
            AiAuditRunRequest request = invocation.getArgument(0);
            if ("occupy".equals(request.analysisRunId())) {
                running.countDown();
                assertTrue(release.await(5, TimeUnit.SECONDS));
            }
            return completed(request.analysisRunId());
        });
        AiAuditRunStore store = new AiAuditRunStore(cli, 1, 1, 1, 60, 2);
        try {
            store.submit(request("occupy"));
            assertTrue(running.await(5, TimeUnit.SECONDS));
            store.submit(request("queued"));
            WorkerHttpException full = assertThrows(WorkerHttpException.class,
                    () -> store.submit(request("full")));
            assertEquals(WorkerErrorCode.SCAN_RESOURCE_BUSY, full.getCode());
            store.cancel("queued");

            assertEquals("CANCELLED", store.status("queued").state());
            assertNotNull(store.status("queued").completedAt());
            assertNull(store.status("queued").startedAt());
            assertEquals("CANCELLED", store.result("queued").state());
            assertEquals(0, store.snapshotQueueDepth());
            assertBookkeepingRemoved(store, "queued");
            store.submit(request("replacement"));
            release.countDown();
            awaitState(store, "replacement", "COMPLETED");
            verify(cli, never()).execute(argThat(value -> "queued".equals(value.analysisRunId())));

            timestamps(store).put("queued", System.currentTimeMillis() - 61_000L);
            store.evictExpired();
            assertNull(store.result("queued"));
            assertNull(store.status("queued").submittedAt());
            assertFalse(timestamps(store).containsKey("queued"));
        } finally {
            release.countDown();
            store.shutdown();
        }
    }

    @Test
    void lateCompletionCannotOverwriteCancellationOrResurrectEvictedRun() throws Exception {
        AiAuditCliExecutor cli = mock(AiAuditCliExecutor.class);
        CountDownLatch running = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        when(cli.execute(any())).thenAnswer(invocation -> {
            AiAuditRunRequest request = invocation.getArgument(0);
            if ("running".equals(request.analysisRunId())) {
                running.countDown();
                awaitIgnoringInterrupt(release);
            }
            return completed(request.analysisRunId());
        });
        AiAuditRunStore store = new AiAuditRunStore(cli, 1, 1, 2, 60, 2);
        try {
            store.submit(request("running"));
            assertTrue(running.await(5, TimeUnit.SECONDS));
            store.cancel("running");
            assertEquals("CANCELLED", store.status("running").state());
            String completedAt = store.status("running").completedAt();
            store.cancel("running");
            assertEquals(completedAt, store.status("running").completedAt());
            assertBookkeepingRemoved(store, "running");

            timestamps(store).put("running", System.currentTimeMillis() - 61_000L);
            store.evictExpired();
            store.submit(request("after"));
            release.countDown();
            awaitState(store, "after", "COMPLETED");
            assertNull(store.result("running"));
            assertNull(store.status("running").submittedAt());
        } finally {
            release.countDown();
            store.shutdown();
        }
    }

    @Test
    void cancellationWinsWhenCliIgnoresInterruptAndReturnsSuccess() throws Exception {
        AiAuditCliExecutor cli = mock(AiAuditCliExecutor.class);
        CountDownLatch running = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        when(cli.execute(any())).thenAnswer(invocation -> {
            AiAuditRunRequest request = invocation.getArgument(0);
            if ("running".equals(request.analysisRunId())) {
                running.countDown();
                awaitIgnoringInterrupt(release);
            }
            return completed(request.analysisRunId());
        });
        AiAuditRunStore store = new AiAuditRunStore(cli, 1, 1, 2, 60, 2);
        try {
            store.submit(request("running"));
            assertTrue(running.await(5, TimeUnit.SECONDS));
            WorkerHttpException duplicate = assertThrows(WorkerHttpException.class,
                    () -> store.submit(request("running")));
            assertEquals(WorkerErrorCode.CONFLICT, duplicate.getCode());
            store.cancel("running");
            store.submit(request("after"));
            release.countDown();
            awaitState(store, "after", "COMPLETED");
            assertEquals("CANCELLED", store.status("running").state());
            assertEquals("CANCELLED", store.result("running").state());
            assertBookkeepingRemoved(store, "running");
        } finally {
            release.countDown();
            store.shutdown();
        }
    }

    @Test
    void completionKeepsStartTimeAndExecutorFailureBecomesTerminal() throws Exception {
        AiAuditCliExecutor cli = mock(AiAuditCliExecutor.class);
        when(cli.execute(any())).thenAnswer(invocation -> {
            AiAuditRunRequest request = invocation.getArgument(0);
            if ("failure".equals(request.analysisRunId())) {
                throw new IllegalStateException("stub failure");
            }
            return completed(request.analysisRunId());
        });
        AiAuditRunStore store = new AiAuditRunStore(cli, 1, 1, 2, 60, 2);
        try {
            store.submit(request("ok"));
            awaitState(store, "ok", "COMPLETED");
            assertNotNull(store.status("ok").startedAt());
            assertBookkeepingRemoved(store, "ok");
            store.cancel("ok");
            assertEquals("COMPLETED", store.status("ok").state());
            store.submit(request("failure"));
            awaitState(store, "failure", "FAILED");
            assertNotNull(store.status("failure").completedAt());
            assertEquals("FAILED", store.result("failure").state());
            assertBookkeepingRemoved(store, "failure");
        } finally {
            store.shutdown();
        }
    }

    private static AiAuditRunRequest request(String id) {
        return new AiAuditRunRequest(id, 7L, "/unused", "unused-stub-command",
                Collections.emptyList(), null, 30);
    }

    private static AiAuditRunResult completed(String id) {
        return new AiAuditRunResult(id, "COMPLETED", 0, "", "{}", false, 1,
                AiAuditRunResult.ANALYZER_VERSION);
    }

    private static void awaitState(AiAuditRunStore store, String id, String expected) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!expected.equals(store.status(id).state()) && System.nanoTime() < deadline) {
            Thread.sleep(5L);
        }
        assertEquals(expected, store.status(id).state());
        // Terminal publication and bookkeeping removal are one synchronized update.
        synchronized (store) {
            assertBookkeepingRemoved(store, id);
        }
    }

    private static void awaitIgnoringInterrupt(CountDownLatch latch) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (latch.getCount() > 0 && System.nanoTime() < deadline) {
            try {
                latch.await(10, TimeUnit.MILLISECONDS);
            } catch (InterruptedException ignored) {
                // Model a slow executor that returns success after cancellation.
            }
        }
        assertEquals(0L, latch.getCount());
    }

    private static void assertBookkeepingRemoved(AiAuditRunStore store, String id) {
        for (String field : new String[]{"futures", "cancellationFlags"}) {
            assertFalse(((Map<?, ?>) ReflectionTestUtils.getField(store, field)).containsKey(id), field);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Long> timestamps(AiAuditRunStore store) {
        return (Map<String, Long>) ReflectionTestUtils.getField(store, "terminalAt");
    }
}
