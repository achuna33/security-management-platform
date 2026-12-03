package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.FindingActivityLog;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collection;
import java.util.List;

@Repository
public interface FindingActivityLogRepository extends JpaRepository<FindingActivityLog, Long> {

    List<FindingActivityLog> findByFinding_IdOrderByCreatedAtDesc(Long findingId);

    List<FindingActivityLog> findByAuditTaskId(Long auditTaskId);

    @Query("SELECT COUNT(a) FROM FindingActivityLog a WHERE a.finding.project.id = :projectId "
            + "AND a.action = 'ai_suggest_accepted'")
    long countAcceptedSuggestionsByProjectId(@Param("projectId") Long projectId);

    /* ───────── 复测闭环与 AI 校准的只读聚合（结果体验 v2，TODO-240）─────────
     * 全部是 group by 聚合或窄列投影，不把台账行取进内存；时间列经 JDBC 可能以
     * java.sql.Timestamp 返回，由调用方归一成 LocalDateTime。 */

    /** 项目内各台账最近一次「发起复测」的时间（action=retest_request 的最大 createdAt）；没发起过的不出现。 */
    @Query("SELECT a.finding.id, MAX(a.createdAt) FROM FindingActivityLog a "
            + "WHERE a.action = 'retest_request' AND a.finding.project.id = :projectId "
            + "GROUP BY a.finding.id")
    List<Object[]> findLatestRetestRequestTimesByProjectId(@Param("projectId") Long projectId);

    /** 同上，按显式台账 id 集（处置后局部刷新用）。 */
    @Query("SELECT a.finding.id, MAX(a.createdAt) FROM FindingActivityLog a "
            + "WHERE a.action = 'retest_request' AND a.finding.id IN :findingIds "
            + "GROUP BY a.finding.id")
    List<Object[]> findLatestRetestRequestTimesByFindingIds(@Param("findingIds") Collection<Long> findingIds);

    /** 同上，跨项目变体（全局台账、治理面板用）。 */
    @Query("SELECT a.finding.id, a.finding.project.id, MAX(a.createdAt) FROM FindingActivityLog a "
            + "WHERE a.action = 'retest_request' AND a.finding.project.id IN :projectIds "
            + "GROUP BY a.finding.id, a.finding.project.id")
    List<Object[]> findLatestRetestRequestTimesByProjectIds(@Param("projectIds") Collection<Long> projectIds);

    /**
     * 跨项目「待复测」计数的第一步：已确认且发起过复测的台账，取各自最近一次复测请求时间。
     * 只扫已确认行（FindingFollowUpFacts 再对照成功正式扫描的开始时间判 pending）。
     */
    @Query("SELECT a.finding.id, a.finding.project.id, MAX(a.createdAt) FROM FindingActivityLog a "
            + "WHERE a.action = 'retest_request' AND a.finding.status = 'confirmed' "
            + "AND a.finding.project.id IN :projectIds "
            + "GROUP BY a.finding.id, a.finding.project.id")
    List<Object[]> findLatestRetestRequestTimesForConfirmedByProjectIds(@Param("projectIds") Collection<Long> projectIds);

    /**
     * 「人工结论时间」的取数：status_change / auto_close_confirm 两类流水的窄列投影
     * （findingId、时间、动作、afterJson）。afterJson 里的 status 是否构成人工结论
     * 由调用方解析判定（finding_activity_log 的 afterJson 是有界的小快照，不在此处做 JSON 谓词）。
     */
    @Query("SELECT a.finding.id, a.finding.project.id, a.createdAt, a.action, a.afterJson "
            + "FROM FindingActivityLog a "
            + "WHERE a.action IN ('status_change', 'auto_close_confirm') "
            + "AND a.finding.project.id IN :projectIds")
    List<Object[]> findStatusChangeLogsByProjectIds(@Param("projectIds") Collection<Long> projectIds);

    @Modifying
    @Transactional
    @Query(value = "DELETE FROM finding_activity_log WHERE finding_id IN "
            + "(SELECT id FROM project_findings WHERE project_id = :projectId)",
            nativeQuery = true)
    void deleteByProjectId(@Param("projectId") Long projectId);
}
