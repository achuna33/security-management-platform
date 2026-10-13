package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.AiChatSession;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Repository
public interface AiChatSessionRepository extends JpaRepository<AiChatSession, Long>, JpaSpecificationExecutor<AiChatSession> {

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

    /**
     * 缺陷级聚合查询：命中缺陷会话本身及其全部链路级子会话
     * （defect_audit:{id} 与 defect_audit:{id}:p:{hash}）。
     * 审计消息全部落在链路级会话，聚合视图必须带上子会话才能回放出真实 prompt。
     */
    @Query("SELECT s FROM AiChatSession s WHERE s.projectId = :projectId " +
            "AND s.status = 'active' " +
            "AND (s.scene = :scene OR s.scene LIKE CONCAT(:scene, ':%')) " +
            "ORDER BY s.lastMessageAt DESC, s.id DESC")
    List<AiChatSession> findActiveByProjectAndSceneInclusive(@Param("projectId") Long projectId,
                                                             @Param("scene") String scene);

    /** 缺陷审计：含历史 defect_audit 及 per-defect 的 defect_audit:{id} */
    @Query("SELECT s FROM AiChatSession s WHERE s.projectId = :projectId " +
            "AND s.status = 'active' " +
            "AND (s.scene = 'defect_audit' OR s.scene LIKE 'defect_audit:%') " +
            "ORDER BY s.lastMessageAt DESC, s.id DESC")
    List<AiChatSession> findActiveDefectAuditSessionsByProject(@Param("projectId") Long projectId);

    /** 批量审计动态会话：batch_audit:{jobId} 前缀（每个批次一个会话） */
    @Query("SELECT s FROM AiChatSession s WHERE s.projectId = :projectId " +
            "AND s.status = 'active' " +
            "AND s.scene LIKE CONCAT(:scenePrefix, '%') " +
            "ORDER BY s.lastMessageAt DESC, s.id DESC")
    List<AiChatSession> findActiveByProjectAndScenePrefix(@Param("projectId") Long projectId,
                                                          @Param("scenePrefix") String scenePrefix);

    @Query("SELECT s FROM AiChatSession s WHERE s.projectId = :projectId " +
            "AND s.status = 'active' " +
            "ORDER BY s.lastMessageAt DESC, s.id DESC")
    List<AiChatSession> findActiveByProject(@Param("projectId") Long projectId);

    List<AiChatSession> findByProjectId(Long projectId);

    @Modifying
    @Transactional
    void deleteByProjectId(Long projectId);
}
