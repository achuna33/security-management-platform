package com.codeaudit.aiauditworker;

import com.codeaudit.aiauditworker.model.AiAuditRunHandle;
import com.codeaudit.aiauditworker.model.AiAuditRunRequest;
import com.codeaudit.aiauditworker.model.AiAuditRunResult;
import com.codeaudit.aiauditworker.model.AiAuditRunStatus;
import com.codeaudit.aiauditworker.service.AiAuditCliExecutor;
import com.codeaudit.aiauditworker.service.AiAuditRunStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 提交→轮询→取结果 + 队列满快速拒绝（有界并发槽/队列语义）。 */
class AiAuditRunStoreTest {

    @TempDir
    Path tempDir;

    @Test
    void submitPollCollectHappyPath() throws Exception {
        AiAuditRunStore store = new AiAuditRunStore(new AiAuditCliExecutor(30, 60), 1, 1, 8, 1800, 200);
        AiAuditRunRequest request = new AiAuditRunRequest("run-ok", 7L,
                tempDir.toAbsolutePath().toString(), "/bin/echo", Arrays.asList("hi"), null, 30);

        AiAuditRunHandle handle = store.submit(request);
        assertEquals("run-ok", handle.analysisRunId());

        awaitTerminal(store, "run-ok", 5000);
        assertEquals("COMPLETED", store.status("run-ok").state());
        AiAuditRunResult result = store.result("run-ok");
        assertEquals("COMPLETED", result.state());
    }

    @Test
    void queueFullFailsFast() {
        AiAuditRunStore store = new AiAuditRunStore(new AiAuditCliExecutor(30, 60), 1, 1, 1, 1800, 200);
        // 占满线程 + 队列：yes 持续写 stdout，管道写满后阻塞 → 稳定占住并发槽
        store.submit(new AiAuditRunRequest("run-occupy", 7L, tempDir.toString(),
                "/usr/bin/yes", Arrays.asList("x"), null, 30));
        store.submit(new AiAuditRunRequest("run-queued", 7L, tempDir.toString(),
                "/bin/echo", Arrays.asList("x"), null, 30));

        com.codeaudit.aiauditworker.common.WorkerHttpException rejected = assertThrows(
                com.codeaudit.aiauditworker.common.WorkerHttpException.class, () ->
                        store.submit(new AiAuditRunRequest("run-reject", 7L, tempDir.toString(),
                                "/bin/echo", Arrays.asList("x"), null, 30)));
        // worker-v1 错误契约：队列满 = SCAN_RESOURCE_BUSY（409，retryable）
        assertEquals(com.codeaudit.aiauditworker.common.WorkerErrorCode.SCAN_RESOURCE_BUSY,
                rejected.getCode());
        store.cancel("run-occupy");
        store.cancel("run-queued");
    }

    private static void awaitTerminal(AiAuditRunStore store, String runId, long timeoutMillis)
            throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMillis;
        while (System.currentTimeMillis() < deadline) {
            AiAuditRunStatus status = store.status(runId);
            if ("COMPLETED".equals(status.state()) || "FAILED".equals(status.state())
                    || "CANCELLED".equals(status.state()) || "TIMEOUT".equals(status.state())) {
                return;
            }
            Thread.sleep(50L);
        }
        assertTrue(false, "等待终态超时: " + runId + " state=" + store.status(runId).state());
    }
}
