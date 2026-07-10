package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.FindingComment;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface FindingCommentRepository extends JpaRepository<FindingComment, Long> {

    List<FindingComment> findByFinding_IdOrderByCreatedAtDesc(Long findingId);
}
