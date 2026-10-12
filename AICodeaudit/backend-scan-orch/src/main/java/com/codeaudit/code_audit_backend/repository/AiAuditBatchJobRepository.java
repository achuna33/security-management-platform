package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

@Repository
public interface AiAuditBatchJobRepository extends JpaRepository<AiAuditBatchJob, Long> {

    List<AiAuditBatchJob> findByProjectIdOrderByCreatedAtDesc(Long projectId);

    /** 启动恢复用：查询创建于 cutoff 之前仍处于给定状态的批次（重启遗留孤儿） */
    List<AiAuditBatchJob> findByStatusInAndCreatedAtBefore(
            Collection<AiAuditBatchJob.JobStatus> statuses, LocalDateTime cutoff);

    Optional<AiAuditBatchJob> findTopByProjectIdAndStatusOrderByCreatedAtDesc(
            Long projectId, AiAuditBatchJob.JobStatus status);

    @Modifying
    @Transactional
    void deleteByProjectId(Long projectId);
}
