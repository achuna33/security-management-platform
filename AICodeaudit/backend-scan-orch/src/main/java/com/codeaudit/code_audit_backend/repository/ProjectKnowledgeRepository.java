package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface ProjectKnowledgeRepository extends JpaRepository<ProjectKnowledge, Long> {

    List<ProjectKnowledge> findByProjectIdOrderByUpdatedAtDesc(Long projectId);

    List<ProjectKnowledge> findByProjectIdAndStatusOrderByUpdatedAtDesc(
            Long projectId, ProjectKnowledge.Status status);

    Optional<ProjectKnowledge> findByProjectIdAndKindAndTitle(
            Long projectId, ProjectKnowledge.Kind kind, String title);

    List<ProjectKnowledge> findByProjectIdAndStatusAndSourceFileIsNotNull(
            Long projectId, ProjectKnowledge.Status status);

    long countByProjectIdAndStatus(Long projectId, ProjectKnowledge.Status status);

    long countByProjectId(Long projectId);
}
