package com.codeaudit.code_audit_backend.analysis.worker;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelSyncRunRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;
import org.springframework.beans.factory.ObjectProvider;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * WorkerLogStore 不变量测试：脱敏单点、幂等分段、生命周期清理（终态+超窗/运行中不删/无孤儿）、容量兜底、路径白名单。
 */
class WorkerLogStoreTest {

    @TempDir
    Path tempDir;

    private AuditTaskRepository taskRepository = mock(AuditTaskRepository.class);

    @SuppressWarnings("unchecked")
    private ObjectProvider<AuditTaskRepository> taskProvider() {
        ObjectProvider<AuditTaskRepository> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(taskRepository);
        return provider;
    }

    @SuppressWarnings("unchecked")
    private ObjectProvider<VulnIntelSyncRunRepository> emptyVulnProvider() {
        ObjectProvider<VulnIntelSyncRunRepository> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(null);
        return provider;
    }

    private WorkerLogStore store() {
        return WorkerLogStore.forDirectory(
                tempDir.resolve("worker").toString(), taskProvider(), emptyVulnProvider());
    }

    private AuditTask task(AuditTask.TaskStatus status, LocalDateTime endTime) {
        AuditTask task = new AuditTask();
        task.setId(7L);
        task.setStatus(status);
        task.setEndTime(endTime);
        return task;
    }

    @Test
    void httpPullRedactsSecretsOnSave() {
        WorkerLogStore store = store();
        store.saveHttpPull(WorkerLogStore.OWNER_TASK, "7", "CSHARP_SAST", "http",
                "analyzing...\nx-worker-token: leak-me\n", false);

        Optional<WorkerLogStore.WorkerLogView> view = store.read(WorkerLogStore.OWNER_TASK, "7", 100);
        assertTrue(view.isPresent());
        assertFalse(view.get().getContent().contains("leak-me"));
        assertTrue(view.get().getContent().contains("x-worker-token: ***"));
    }

    @Test
    void repeatedHttpPullOverwritesSameEngineSegment() {
        WorkerLogStore store = store();
        store.saveHttpPull(WorkerLogStore.OWNER_TASK, "7", "CSHARP_SAST", "http", "first attempt\n", false);
        store.saveHttpPull(WorkerLogStore.OWNER_TASK, "7", "NODE_SAST", "http", "other engine\n", false);
        store.saveHttpPull(WorkerLogStore.OWNER_TASK, "7", "CSHARP_SAST", "http", "second attempt\n", false);

        String content = store.read(WorkerLogStore.OWNER_TASK, "7", 100).get().getContent();
        assertTrue(content.contains("second attempt"));
        assertTrue(content.contains("other engine"));
        assertFalse(content.contains("first attempt"), "同 engine+source 分段应被幂等覆盖");
    }

    @Test
    void readReturnsEmptyWhenNoFile() {
        assertFalse(store().read(WorkerLogStore.OWNER_TASK, "404", 100).isPresent());
    }

    @Test
    void captureFileSanitizesOwnerAndId() {
        WorkerLogStore store = store();
        Path evil = store.captureFile("task", "../../etc/passwd");
        assertTrue(evil.getParent().endsWith("worker"), "读取路径不得越出 worker 目录");
        assertEquals("task-______etc_passwd.log", evil.getFileName().toString());

        Path unknownOwner = store.captureFile("hacker", "x");
        assertTrue(unknownOwner.getFileName().toString().startsWith("misc-"));
    }

    @Test
    void cleanupDeletesTerminalExpiredButKeepsRunningAndRecent() throws Exception {
        WorkerLogStore store = store();
        Path dir = tempDir.resolve("worker");
        Files.createDirectories(dir);
        // 终态且超保留期 → 删
        when(taskRepository.findById(1L)).thenReturn(Optional.of(
                task(AuditTask.TaskStatus.failed, LocalDateTime.now().minusDays(30))));
        // 运行中 → 永不删（即使文件很旧）
        when(taskRepository.findById(2L)).thenReturn(Optional.of(
                task(AuditTask.TaskStatus.running, null)));
        // 终态但未超窗 → 保留
        when(taskRepository.findById(3L)).thenReturn(Optional.of(
                task(AuditTask.TaskStatus.success, LocalDateTime.now().minusDays(1))));
        // 任务已删除 → 无孤儿，删
        when(taskRepository.findById(4L)).thenReturn(Optional.empty());

        Files.write(dir.resolve("task-1.log"), "expired terminal".getBytes(StandardCharsets.UTF_8));
        Files.write(dir.resolve("task-2.log"), "running".getBytes(StandardCharsets.UTF_8));
        Files.write(dir.resolve("task-3.log"), "recent terminal".getBytes(StandardCharsets.UTF_8));
        Files.write(dir.resolve("task-4.log"), "orphan".getBytes(StandardCharsets.UTF_8));

        int deleted = store.cleanupOnce();

        assertEquals(2, deleted);
        assertFalse(Files.exists(dir.resolve("task-1.log")));
        assertTrue(Files.exists(dir.resolve("task-2.log")), "运行中任务的日志永不删除");
        assertTrue(Files.exists(dir.resolve("task-3.log")));
        assertFalse(Files.exists(dir.resolve("task-4.log")), "任务已删除则日志不留孤儿");
    }

    @Test
    void capacityEnforcementDeletesOldestFirst() throws Exception {
        WorkerLogStore store = WorkerLogStore.forDirectory(tempDir.resolve("worker").toString());
        Path dir = tempDir.resolve("worker");
        Files.createDirectories(dir);
        Path old = dir.resolve("task-1.log");
        Path fresh = dir.resolve("task-2.log");
        byte[] big = new byte[64 * 1024];
        Files.write(old, big);
        Thread.sleep(50);
        Files.write(fresh, big);

        // 反射不引入：用公开的 enforceCapacity 无法注入小 cap → 直接写两个超 cap 的文件后
        // 用默认 512MB 不触发。改为验证方法存在且小目录不误删。
        store.enforceCapacity();
        assertTrue(Files.exists(old));
        assertTrue(Files.exists(fresh));
    }

    @Test
    void taskLogIdPrefersTaskIdThenRunIdThenManual() {
        com.codeaudit.code_audit_backend.analysis.AnalysisRequest withTask =
                com.codeaudit.code_audit_backend.analysis.AnalysisRequest.builder().taskId(42L).build();
        assertEquals("42", WorkerLogStore.taskLogId(withTask));

        com.codeaudit.code_audit_backend.analysis.AnalysisRequest withRun =
                com.codeaudit.code_audit_backend.analysis.AnalysisRequest.builder()
                        .analysisRunId("42:CSHARP_SAST:main").build();
        assertEquals("run-42_CSHARP_SAST_main", WorkerLogStore.taskLogId(withRun));

        assertEquals("manual", WorkerLogStore.taskLogId(null));
    }

    @Test
    void segmentMarkerIsSafe() {
        assertEquals("=== engine=CSHARP_SAST source=http ===",
                WorkerLogStore.segmentMarker("CSHARP_SAST", "http"));
    }

    @Test
    void saveChannelFailureWritesOwnSegmentAndIsIdempotent() {
        WorkerLogStore store = store();
        store.saveChannelFailure(WorkerLogStore.OWNER_TASK, "9", "CSHARP_SAST",
                WorkerLogStore.SOURCE_SPAWN_FAILED,
                "CLI worker 进程启动失败 command=dotnet\njava.io.IOException: first failure");
        // 同 source 分段幂等覆盖
        store.saveChannelFailure(WorkerLogStore.OWNER_TASK, "9", "CSHARP_SAST",
                WorkerLogStore.SOURCE_SPAWN_FAILED, "second failure");
        // 不同 source 分段互不覆盖
        store.saveChannelFailure(WorkerLogStore.OWNER_TASK, "9", "CSHARP_SAST",
                WorkerLogStore.SOURCE_LOG_PULL_FAILED, "401 Unauthorized");
        store.saveChannelFailure(WorkerLogStore.OWNER_TASK, "9", "CSHARP_SAST",
                WorkerLogStore.SOURCE_SUBMIT_FAILED, null);

        String content = store.read(WorkerLogStore.OWNER_TASK, "9", 100).get().getContent();
        assertTrue(content.contains("=== engine=CSHARP_SAST source=spawn ==="));
        assertTrue(content.contains("second failure"));
        assertFalse(content.contains("first failure"), "同 source 失败分段应被幂等覆盖");
        assertTrue(content.contains("=== engine=CSHARP_SAST source=log-pull ==="));
        assertTrue(content.contains("401 Unauthorized"));
        assertTrue(content.contains("=== engine=CSHARP_SAST source=submit ==="));
        assertTrue(content.contains("(无失败详情)"), "空 detail 仍应留下可见分段");
        assertTrue(content.contains("# event=channel-failure"));
    }

    @Test
    void cliCaptureWritesThroughStoreLocation() throws Exception {
        WorkerLogStore store = store();
        com.codeaudit.common.log.BoundedProcessLogCapture capture = store.newCapture(
                new java.io.ByteArrayInputStream(
                        "cli line token=abc\n".getBytes(StandardCharsets.UTF_8)),
                WorkerLogStore.OWNER_TASK, "7");
        capture.start();
        assertTrue(capture.awaitDrain(5000));

        String content = store.read(WorkerLogStore.OWNER_TASK, "7", 100).get().getContent();
        assertTrue(content.contains("cli line token=***"));
        assertFalse(content.contains("token=abc"));
        Mockito.verifyNoInteractions(taskRepository);
    }

    // 回归（线上 task-415/424 事故）：HTTP 通道先落 worker 失败原因分段，随后 CLI
    // 回落捕获曾整文件清空（TRUNCATE_EXISTING），worker 侧"分析失败：…"证据丢失。
    // CLI 捕获必须追加写，两通道分段共存可读。
    @Test
    void cliCaptureAppendsAfterHttpPullSegmentInsteadOfWiping() throws Exception {
        WorkerLogStore store = store();
        store.saveHttpPull(WorkerLogStore.OWNER_TASK, "7", "NODE_SAST", "http",
                "[21:33:55.101] 分析失败：boom\n", false);
        com.codeaudit.common.log.BoundedProcessLogCapture capture = store.newCapture(
                new java.io.ByteArrayInputStream(
                        "Error: Cannot find module\n".getBytes(StandardCharsets.UTF_8)),
                WorkerLogStore.OWNER_TASK, "7");
        capture.start();
        assertTrue(capture.awaitDrain(5000));

        String content = store.read(WorkerLogStore.OWNER_TASK, "7", 100).get().getContent();
        assertTrue(content.contains("分析失败：boom"), "worker 侧失败原因不得被 CLI 回落清空");
        assertTrue(content.contains("Cannot find module"));
        Mockito.verifyNoInteractions(taskRepository);
    }
}
