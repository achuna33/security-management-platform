package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.AiChatSession;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Repository
public interface AiChatSessionRepository extends JpaRepository<AiChatSession, Long> {

    // system_id / project_id 用 0 作哨兵值代替 NULL，唯一键可正常约束。
    // 返回 List 并取首条（ORDER BY id DESC），存量脏数据不会抛 NonUniqueResultException。
    @Query("SELECT s FROM AiChatSession s WHERE s.userId = :userId " +
            "AND s.systemId = :systemId " +
            "AND s.projectId = :projectId " +
            "AND s.scene = :scene AND s.status = 'active' " +
            "ORDER BY s.id DESC")
    List<AiChatSession> findActiveByScope(@Param("userId") String userId,
                                         @Param("systemId") Long systemId,
                                         @Param("projectId") Long projectId,
                                         @Param("scene") String scene);

    @Query("SELECT s FROM AiChatSession s WHERE s.userId = :userId " +
            "AND s.systemId = :systemId " +
            "AND s.projectId = :projectId " +
            "AND s.status = 'active' " +
            "ORDER BY s.lastMessageAt DESC, s.id DESC")
    List<AiChatSession> findActiveByScopeAllScenes(@Param("userId") String userId,
                                                   @Param("systemId") Long systemId,
                                                   @Param("projectId") Long projectId);

    @Query("SELECT s FROM AiChatSession s WHERE s.projectId = :projectId " +
            "AND s.scene = :scene AND s.status = 'active' " +
            "ORDER BY s.lastMessageAt DESC, s.id DESC")
    List<AiChatSession> findActiveByProjectAndScene(@Param("projectId") Long projectId,
                                                    @Param("scene") String scene);

    /** 缺陷审计：含历史 defect_audit 及 per-defect 的 defect_audit:{id} */
    @Query("SELECT s FROM AiChatSession s WHERE s.projectId = :projectId " +
            "AND s.status = 'active' " +
            "AND (s.scene = 'defect_audit' OR s.scene LIKE 'defect_audit:%') " +
            "ORDER BY s.lastMessageAt DESC, s.id DESC")
    List<AiChatSession> findActiveDefectAuditSessionsByProject(@Param("projectId") Long projectId);

    @Query("SELECT s FROM AiChatSession s WHERE s.projectId = :projectId " +
            "AND s.status = 'active' " +
            "ORDER BY s.lastMessageAt DESC, s.id DESC")
    List<AiChatSession> findActiveByProject(@Param("projectId") Long projectId);

    List<AiChatSession> findByProjectId(Long projectId);

    @Modifying
    @Transactional
    void deleteByProjectId(Long projectId);
}
