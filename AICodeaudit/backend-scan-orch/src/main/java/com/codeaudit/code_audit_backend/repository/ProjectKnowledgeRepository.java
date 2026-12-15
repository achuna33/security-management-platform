package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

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

    /** 守门规则收紧后的存量回扫（启动时全表扫描，与项目无关）。 */
    List<ProjectKnowledge> findByStatusOrderByIdAsc(ProjectKnowledge.Status status);

    /**
     * 删除项目的全部知识行。调用方是项目删除的「提交后清理」（事务回调 afterCompletion）：
     * 那一刻原事务已提交、实体管理器尚未解绑，默认的 REQUIRED 会并入这个不会再提交的事务——
     * 删除要么抛 TransactionRequiredException，要么不生效。必须是独立的新事务。
     */
    @Modifying
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    @Query("DELETE FROM ProjectKnowledge k WHERE k.projectId = :projectId")
    int deleteByProjectId(@Param("projectId") Long projectId);
}
