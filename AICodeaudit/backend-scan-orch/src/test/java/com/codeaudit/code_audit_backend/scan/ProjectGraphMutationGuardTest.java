package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ProjectGraphMutationGuardTest {

    @Mock
    private AuditTaskRepository auditTaskRepository;

    @Test
    void rejectsConcurrentMutationForSameProject() throws Exception {
        ProjectGraphMutationGuard guard = new ProjectGraphMutationGuard(auditTaskRepository);
        ExecutorService executor = Executors.newSingleThreadExecutor();

        ProjectGraphMutationGuard.Lease first = guard.acquireProject(7L);
        try {
            Future<?> competingAcquire = executor.submit(
                    () -> assertThrows(IllegalStateException.class, () -> guard.acquireProject(7L)));
            competingAcquire.get(5, TimeUnit.SECONDS);
        } finally {
            first.close();
            executor.shutdownNow();
        }

        assertDoesNotThrow(() -> {
            ProjectGraphMutationGuard.Lease second = guard.acquireProject(7L);
            second.close();
        });
    }

    @Test
    void rejectsProjectClearWhenScanIsActive() {
        when(auditTaskRepository.existsByProjectIdAndStatusIn(eq(7L), anyList()))
                .thenReturn(true);

        ProjectGraphMutationGuard guard = new ProjectGraphMutationGuard(auditTaskRepository);

        assertThrows(IllegalStateException.class, () -> guard.assertProjectIdle(7L));
    }

    @Test
    void rejectsAllClearWhenAnyScanIsActive() {
        when(auditTaskRepository.existsByStatusIn(anyList())).thenReturn(true);

        ProjectGraphMutationGuard guard = new ProjectGraphMutationGuard(auditTaskRepository);

        assertThrows(IllegalStateException.class, guard::acquireAll);
        verify(auditTaskRepository, never()).findByStatusIn(anyList());
    }

    @Test
    void waitingAcquireBlocksUntilPreviousScanReleasesLock() throws Exception {
        ProjectGraphMutationGuard guard = new ProjectGraphMutationGuard(auditTaskRepository);
        // 需要两条线程：一条模拟等待中的第二个扫描任务，一条做快速失败探针
        ExecutorService executor = Executors.newFixedThreadPool(2);

        ProjectGraphMutationGuard.Lease first = guard.acquireProject(7L, 1000L);
        try {
            // 锁的获取与释放必须同线程（ReentrantLock 语义），Lease 在线程内就地关闭
            Future<Boolean> competingAcquire = executor.submit(() -> {
                // 模拟同项目第二个扫描任务：等待式获取，应在第一个释放后成功
                ProjectGraphMutationGuard.Lease second = guard.acquireProject(7L, 5000L);
                second.close();
                return Boolean.TRUE;
            });
            Thread.sleep(150L);
            // 等待期间锁仍被第一个持有者占有（须换线程验证，ReentrantLock 同线程可重入）
            Future<?> failFastProbe = executor.submit(
                    () -> assertThrows(IllegalStateException.class, () -> guard.acquireProject(7L)));
            failFastProbe.get(5, TimeUnit.SECONDS);
            first.close();

            assertTrue(competingAcquire.get(5, TimeUnit.SECONDS).booleanValue());
        } finally {
            first.close();
            executor.shutdownNow();
        }
    }

    @Test
    void waitingAcquireTimesOutWhenLockIsHeldTooLong() throws Exception {
        ProjectGraphMutationGuard guard = new ProjectGraphMutationGuard(auditTaskRepository);
        ProjectGraphMutationGuard.Lease first = guard.acquireProject(7L);
        try {
            ExecutorService executor = Executors.newSingleThreadExecutor();
            try {
                Future<?> competing = executor.submit(
                        () -> assertThrows(IllegalStateException.class,
                                () -> guard.acquireProject(7L, 200L)));
                competing.get(5, TimeUnit.SECONDS);
            } finally {
                executor.shutdownNow();
            }
        } finally {
            first.close();
        }
    }

    @Test
    void waitingAcquireWithNonPositiveTimeoutKeepsFailFastSemantics() throws Exception {
        ProjectGraphMutationGuard guard = new ProjectGraphMutationGuard(auditTaskRepository);
        ProjectGraphMutationGuard.Lease first = guard.acquireProject(7L);
        try {
            ExecutorService executor = Executors.newSingleThreadExecutor();
            try {
                Future<?> competing = executor.submit(
                        () -> assertThrows(IllegalStateException.class,
                                () -> guard.acquireProject(7L, 0L)));
                competing.get(5, TimeUnit.SECONDS);
            } finally {
                executor.shutdownNow();
            }
        } finally {
            first.close();
        }
    }
}
