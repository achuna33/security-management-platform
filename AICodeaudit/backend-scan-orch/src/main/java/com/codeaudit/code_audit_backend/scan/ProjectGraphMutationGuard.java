package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * 保护 Neo4j 图的项目级变更操作。
 *
 * <p>同一 JVM 内，扫描、项目清理和全库清理不能交叉执行。
 * 数据库中的活动任务检查用于补充跨实例部署下的常规扫描互斥。</p>
 */
@Service
@RequiredArgsConstructor
public class ProjectGraphMutationGuard {

    private static final List<AuditTask.TaskStatus> ACTIVE_STATUSES = Arrays.asList(
            AuditTask.TaskStatus.pending,
            AuditTask.TaskStatus.running
    );

    private final AuditTaskRepository auditTaskRepository;
    private final ReentrantReadWriteLock allProjectsLock = new ReentrantReadWriteLock();
    private final ConcurrentMap<Long, ProjectLock> projectLocks =
            new ConcurrentHashMap<Long, ProjectLock>();

    public Lease acquireProject(Long projectId) {
        if (projectId == null) {
            return Lease.noop();
        }

        if (!allProjectsLock.readLock().tryLock()) {
            throw new IllegalStateException("Neo4j 全库清理正在进行，请稍后重试");
        }

        ProjectLock projectLock = retainProjectLock(projectId);
        if (!projectLock.lock.tryLock()) {
            releaseProjectLock(projectLocks, projectId, projectLock);
            allProjectsLock.readLock().unlock();
            throw new IllegalStateException("项目 " + projectId + " 的 Neo4j 图正在变更，请稍后重试");
        }
        return new Lease(allProjectsLock.readLock(), projectLock, projectId, projectLocks);
    }

    /**
     * 扫描流水线专用：等待式获取项目图锁。同项目扫描冲突时挂起等待（最长 waitMillis），
     * 直到前一个扫描释放锁后串行执行；超时或全库清理进行中仍快速失败。
     * 交互式入口（清库/CPG 重建等）保持使用 {@link #acquireProject(Long)} 快速失败语义。
     */
    public Lease acquireProject(Long projectId, long waitMillis) throws InterruptedException {
        if (projectId == null) {
            return Lease.noop();
        }
        if (waitMillis <= 0) {
            return acquireProject(projectId);
        }

        if (!allProjectsLock.readLock().tryLock(waitMillis, TimeUnit.MILLISECONDS)) {
            throw new IllegalStateException("Neo4j 全库清理正在进行，等待超时，请稍后重试");
        }

        ProjectLock projectLock = retainProjectLock(projectId);
        boolean acquired = false;
        try {
            acquired = projectLock.lock.tryLock(waitMillis, TimeUnit.MILLISECONDS);
            if (!acquired) {
                throw new IllegalStateException("项目 " + projectId + " 的 Neo4j 图正在变更，等待 "
                        + waitMillis + "ms 后仍未释放，请稍后重试");
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw interrupted;
        } finally {
            if (!acquired) {
                releaseProjectLock(projectLocks, projectId, projectLock);
                allProjectsLock.readLock().unlock();
            }
        }
        return new Lease(allProjectsLock.readLock(), projectLock, projectId, projectLocks);
    }

    public Lease acquireAll() {
        if (!allProjectsLock.writeLock().tryLock()) {
            throw new IllegalStateException("已有 Neo4j 图变更正在进行，请稍后重试");
        }
        try {
            assertNoActiveTasks();
            return new Lease(allProjectsLock.writeLock(), null, null, null);
        } catch (RuntimeException e) {
            allProjectsLock.writeLock().unlock();
            throw e;
        }
    }

    public void assertProjectIdle(Long projectId) {
        if (projectId != null && auditTaskRepository.existsByProjectIdAndStatusIn(
                projectId, ACTIVE_STATUSES)) {
            throw new IllegalStateException("项目 " + projectId
                    + " 已有进行中的扫描任务，不能修改 Neo4j 图");
        }
    }

    private void assertNoActiveTasks() {
        if (!auditTaskRepository.findByStatusIn(ACTIVE_STATUSES).isEmpty()) {
            throw new IllegalStateException("存在进行中的扫描任务，不能执行 Neo4j 全库清理");
        }
    }

    private ProjectLock retainProjectLock(Long projectId) {
        return projectLocks.compute(projectId, (ignored, current) -> {
            ProjectLock retained = current != null ? current : new ProjectLock();
            retained.references++;
            return retained;
        });
    }

    private static void releaseProjectLock(ConcurrentMap<Long, ProjectLock> locks,
                                           Long projectId, ProjectLock released) {
        locks.compute(projectId, (ignored, current) -> {
            // Retain/release run under the same per-key map operation. Waiting and
            // reentrant acquisitions keep the lock registered until their release.
            if (current != released) {
                throw new IllegalStateException("Project lock registration changed: " + projectId);
            }
            return --current.references == 0 ? null : current;
        });
    }

    private static final class ProjectLock {
        private final ReentrantLock lock = new ReentrantLock();
        private int references;
    }

    public static final class Lease implements AutoCloseable {
        private final java.util.concurrent.locks.Lock globalLock;
        private final ProjectLock projectLock;
        private final Long projectId;
        private final ConcurrentMap<Long, ProjectLock> projectLocks;
        private boolean closed;

        private Lease(java.util.concurrent.locks.Lock globalLock,
                      ProjectLock projectLock,
                      Long projectId,
                      ConcurrentMap<Long, ProjectLock> projectLocks) {
            this.globalLock = globalLock;
            this.projectLock = projectLock;
            this.projectId = projectId;
            this.projectLocks = projectLocks;
        }

        private static Lease noop() {
            return new Lease(null, null, null, null);
        }

        @Override
        public void close() {
            if (closed) {
                return;
            }
            closed = true;
            if (projectLock != null) {
                projectLock.lock.unlock();
                if (projectId != null && projectLocks != null) {
                    releaseProjectLock(projectLocks, projectId, projectLock);
                }
            }
            if (globalLock != null) {
                globalLock.unlock();
            }
        }
    }
}
