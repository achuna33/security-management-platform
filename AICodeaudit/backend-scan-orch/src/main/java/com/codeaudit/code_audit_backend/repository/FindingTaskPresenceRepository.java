package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.FindingTaskPresence;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Set;

@Repository
public interface FindingTaskPresenceRepository extends JpaRepository<FindingTaskPresence, Long> {

    /** 某任务快照里出现过的台账 id 集合（关联步骤据此判断「本任务首次出现」）。 */
    @Query("SELECT p.findingId FROM FindingTaskPresence p WHERE p.taskId = :taskId")
    Set<Long> findFindingIdsByTaskId(@Param("taskId") Long taskId);

    List<FindingTaskPresence> findByTaskId(Long taskId);

    boolean existsByTaskId(Long taskId);

    @Transactional
    void deleteByProjectId(Long projectId);

    @Transactional
    void deleteByTaskId(Long taskId);
}
