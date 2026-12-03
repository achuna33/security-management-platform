package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collection;
import java.util.List;

/** 入口巡检批次仓库（TODO-191 PR-B），查询面与 AiAuditBatchJobRepository 同族。 */
@Repository
public interface EntryPatrolJobRepository extends JpaRepository<EntryPatrolJob, Long> {

    List<EntryPatrolJob> findByProjectIdOrderByCreatedAtDesc(Long projectId);

    List<EntryPatrolJob> findTop3ByProjectIdOrderByCreatedAtDesc(Long projectId);

    java.util.Optional<EntryPatrolJob> findFirstByProjectIdOrderByCreatedAtDescIdDesc(Long projectId);

    /** 发起防重消费：项目进行中批次（给定状态，如 pending/running）里最新的一条；无则空。 */
    java.util.Optional<EntryPatrolJob> findTopByProjectIdAndStatusInOrderByIdDesc(
            Long projectId, Collection<EntryPatrolJob.JobStatus> statuses);

    /** 启动恢复器消费：重启前未终态（pending/running）批次，按提交顺序重放。 */
    List<EntryPatrolJob> findByStatusInOrderByIdAsc(Collection<EntryPatrolJob.JobStatus> statuses);

    /** 监控可见性：按状态计数（运维监控巡检队列活性）。 */
    long countByStatus(EntryPatrolJob.JobStatus status);

    @Modifying
    @Transactional
    void deleteByProjectId(Long projectId);
}
