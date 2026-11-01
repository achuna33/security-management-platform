package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/** 入口巡检批次仓库（TODO-191 PR-B），查询面与 AiAuditBatchJobRepository 同族。 */
@Repository
public interface EntryPatrolJobRepository extends JpaRepository<EntryPatrolJob, Long> {

    List<EntryPatrolJob> findByProjectIdOrderByCreatedAtDesc(Long projectId);

    List<EntryPatrolJob> findTop3ByProjectIdOrderByCreatedAtDesc(Long projectId);

    @Modifying
    @Transactional
    void deleteByProjectId(Long projectId);
}
