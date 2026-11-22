package com.codeaudit.code_audit_backend.vulnintel;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 孤儿清理（reconcileStaleRunningJobs）行为单测：
 * 只清理确认无主的 running 任务；进程内任务或 worker 进程存活时不得误标失败；
 * 清理动作节流且失败不向 status 查询传播。
 */
class VulnIntelSyncServiceTest {

    private VulnIntelSyncRunRepository syncRunRepository;
    private VulnIntelSyncService service;
    private VulnIntelSyncRun runningRun;

    @BeforeEach
    void setUp() {
        syncRunRepository = Mockito.mock(VulnIntelSyncRunRepository.class);
        service = new VulnIntelSyncService(
                syncRunRepository,
                Mockito.mock(VulnIntelSyncExecutor.class),
                Mockito.mock(VulnIntelWorkerProcessSpawner.class)) {
            @Override
            protected boolean isProcessAlive(long pid) {
                return pid > 0 && pid != 999999L;
            }
        };
        runningRun = new VulnIntelSyncRun();
        runningRun.setId(7L);
        runningRun.setStatus("running");
        runningRun.setStartedAt(LocalDateTime.now().minusHours(7));
        when(syncRunRepository.findFirstByStatusOrderByStartedAtDesc("running"))
                .thenReturn(Optional.of(runningRun));
        when(syncRunRepository.markRunFailedIfRunning(any(Long.class), any(LocalDateTime.class), anyString()))
                .thenReturn(1);
    }

    @Test
    void staleRunWithDeadWorkerIsMarkedFailed() {
        runningRun.setWorkerPid(999999L);

        boolean syncing = service.isSyncing();

        assertTrue(syncing);
        verify(syncRunRepository, times(1)).markRunFailedIfRunning(
                eq(7L), any(LocalDateTime.class), eq("任务超时中断（服务重启或异常退出）"));
    }

    @Test
    void staleRunWithLiveWorkerIsNotMarkedFailed() {
        runningRun.setWorkerPid(4242L);

        boolean syncing = service.isSyncing();

        assertTrue(syncing);
        verify(syncRunRepository, never()).markRunFailedIfRunning(any(Long.class), any(LocalDateTime.class), anyString());
    }

    @Test
    void staleInProcessRunIsNotMarkedFailed() {
        runningRun.setWorkerPid(null);
        AtomicBoolean taskRunning =
                (AtomicBoolean) ReflectionTestUtils.getField(service, "taskRunning");
        taskRunning.set(true);

        boolean syncing = service.isSyncing();

        assertTrue(syncing);
        verify(syncRunRepository, never()).markRunFailedIfRunning(any(Long.class), any(LocalDateTime.class), anyString());
    }

    @Test
    void freshRunIsNeverTouched() {
        runningRun.setStartedAt(LocalDateTime.now().minusHours(1));
        runningRun.setWorkerPid(999999L);

        boolean syncing = service.isSyncing();

        assertTrue(syncing);
        verify(syncRunRepository, never()).markRunFailedIfRunning(any(Long.class), any(LocalDateTime.class), anyString());
    }

    @Test
    void staleReconcileIsThrottledWithinWindow() {
        runningRun.setWorkerPid(999999L);

        service.isSyncing();
        service.isSyncing();

        verify(syncRunRepository, times(1)).markRunFailedIfRunning(
                any(Long.class), any(LocalDateTime.class), anyString());
    }

    @Test
    void reconcileFailureDoesNotBreakStatusQuery() {
        runningRun.setWorkerPid(999999L);
        when(syncRunRepository.markRunFailedIfRunning(any(Long.class), any(LocalDateTime.class), anyString()))
                .thenThrow(new RuntimeException("lock wait timeout"));

        boolean syncing = service.isSyncing();

        assertTrue(syncing, "清理失败不应向 status 查询传播异常");
    }

    @Test
    void noRunningRunMeansNotSyncing() {
        when(syncRunRepository.findFirstByStatusOrderByStartedAtDesc("running"))
                .thenReturn(Optional.<VulnIntelSyncRun>empty());

        assertFalse(service.isSyncing());
        verify(syncRunRepository, never()).markRunFailedIfRunning(any(Long.class), any(LocalDateTime.class), anyString());
    }
}
