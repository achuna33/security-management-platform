package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Collections;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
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

    @Test
    void handedOffLockRemainsExclusiveUntilWaiterReleasesIt() throws Exception {
        ProjectGraphMutationGuard guard = new ProjectGraphMutationGuard(auditTaskRepository);
        CountDownLatch acquired = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        ExecutorService probe = Executors.newSingleThreadExecutor();
        ProjectGraphMutationGuard.Lease first = guard.acquireProject(7L);
        Thread waiter = new Thread(() -> {
            try (ProjectGraphMutationGuard.Lease ignored = guard.acquireProject(7L, 5000L)) {
                acquired.countDown();
                assertTrue(release.await(5, TimeUnit.SECONDS));
            } catch (Throwable error) {
                failure.set(error);
            }
        });
        try {
            waiter.start();
            awaitTimedWait(waiter);
            first.close();
            assertTrue(acquired.await(5, TimeUnit.SECONDS));
            probe.submit(() -> assertThrows(IllegalStateException.class,
                    () -> guard.acquireProject(7L))).get(5, TimeUnit.SECONDS);
        } finally {
            first.close();
            release.countDown();
            waiter.join(5000L);
            probe.shutdownNow();
        }
        assertNull(failure.get());
        assertNoRetainedLocks(guard);
    }

    @Test
    void nestedLeaseKeepsProjectExclusiveUntilOuterLeaseCloses() throws Exception {
        ProjectGraphMutationGuard guard = new ProjectGraphMutationGuard(auditTaskRepository);
        ExecutorService probe = Executors.newSingleThreadExecutor();
        try (ProjectGraphMutationGuard.Lease outer = guard.acquireProject(7L)) {
            try (ProjectGraphMutationGuard.Lease inner = guard.acquireProject(7L)) {
                // Reentrant users are separate leases on the same lock.
            }
            probe.submit(() -> assertThrows(IllegalStateException.class,
                    () -> guard.acquireProject(7L))).get(5, TimeUnit.SECONDS);
        } finally {
            probe.shutdownNow();
        }
        assertNoRetainedLocks(guard);
    }

    @Test
    void interruptedWaiterReleasesItsRegistrationAndGlobalLease() throws Exception {
        ProjectGraphMutationGuard guard = new ProjectGraphMutationGuard(auditTaskRepository);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Thread waiter = new Thread(() -> {
            try {
                assertThrows(InterruptedException.class, () -> guard.acquireProject(7L, 5000L));
                assertTrue(Thread.currentThread().isInterrupted());
            } catch (Throwable error) {
                failure.set(error);
            }
        });
        try (ProjectGraphMutationGuard.Lease first = guard.acquireProject(7L)) {
            waiter.start();
            awaitTimedWait(waiter);
            waiter.interrupt();
            waiter.join(5000L);
            assertEquals(Thread.State.TERMINATED, waiter.getState());
        } finally {
            waiter.interrupt();
            waiter.join(5000L);
        }
        assertNull(failure.get());
        assertNoRetainedLocks(guard);
        when(auditTaskRepository.findByStatusIn(anyList())).thenReturn(Collections.emptyList());
        try (ProjectGraphMutationGuard.Lease ignored = guard.acquireAll()) {
            // An interrupted project waiter must not block subsequent global cleanup.
        }
    }

    private static void awaitTimedWait(Thread thread) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (thread.getState() != Thread.State.TIMED_WAITING && System.nanoTime() < deadline) {
            Thread.sleep(5L);
        }
        assertEquals(Thread.State.TIMED_WAITING, thread.getState());
    }

    private static void assertNoRetainedLocks(ProjectGraphMutationGuard guard) {
        assertTrue(((Map<?, ?>) ReflectionTestUtils.getField(guard, "projectLocks")).isEmpty());
    }
}
