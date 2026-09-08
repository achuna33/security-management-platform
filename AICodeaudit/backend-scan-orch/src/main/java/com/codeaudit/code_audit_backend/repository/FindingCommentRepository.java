package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.FindingComment;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Repository
public interface FindingCommentRepository extends JpaRepository<FindingComment, Long> {

    List<FindingComment> findByFinding_IdOrderByCreatedAtDesc(Long findingId);

    @Modifying
    @Transactional
    @Query(value = "DELETE FROM finding_comments WHERE finding_id IN "
            + "(SELECT id FROM project_findings WHERE project_id = :projectId)",
            nativeQuery = true)
    void deleteByProjectId(@Param("projectId") Long projectId);
}
