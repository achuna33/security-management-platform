package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;

/**
 * 管理视角聚合（GET /api/dashboard/governance）的查询：全部是聚合（count / sum + group by）或窄列投影，
 * 不把台账行取进内存。实体与现有仓库都属于台账域，这里只新增自己的查询接口，不改既有仓库。
 */
@Repository
public interface GovernanceQueryRepository
        extends org.springframework.data.repository.Repository<ProjectFinding, Long> {

    /** 未关闭：处理状态 ∈ {待处理, 已确认, 疑似已修复}。 */
    String NOT_CLOSED = "('open','confirmed','fixed_candidate')";
    /** 计逾期与 7 日内到期的状态：待处理、已确认（与台账 countOverdueByProject / countDueWithinByProject 同口径）。 */
    String DUE_TRACKED = "('open','confirmed')";
    String CRITICAL_NOT_CLOSED = "UPPER(pf.severity) = 'CRITICAL' AND LOWER(pf.status) IN " + NOT_CLOSED;
    String HIGH_NOT_CLOSED = "UPPER(pf.severity) = 'HIGH' AND LOWER(pf.status) IN " + NOT_CLOSED;

    /**
     * 按项目汇总台账（一条 group by 查询）：未关闭、已确认、严重 / 高危未关闭、逾期、7 日内到期、
     * 待复核修复（fixed_candidate）、风险接受。没有台账行的项目不出现在结果里。
     */
    String LEDGER_COUNTS = "SELECT pf.project.id AS projectId, "
            + "SUM(CASE WHEN LOWER(pf.status) IN " + NOT_CLOSED + " THEN 1 ELSE 0 END) AS openCount, "
            + "SUM(CASE WHEN LOWER(pf.status) = 'confirmed' THEN 1 ELSE 0 END) AS confirmedCount, "
            + "SUM(CASE WHEN " + CRITICAL_NOT_CLOSED + " THEN 1 ELSE 0 END) AS criticalOpenCount, "
            + "SUM(CASE WHEN " + HIGH_NOT_CLOSED + " THEN 1 ELSE 0 END) AS highOpenCount, "
            + "SUM(CASE WHEN pf.dueDate < :today AND LOWER(pf.status) IN " + DUE_TRACKED
            + " THEN 1 ELSE 0 END) AS overdueCount, "
            + "SUM(CASE WHEN pf.dueDate >= :today AND pf.dueDate <= :until AND LOWER(pf.status) IN " + DUE_TRACKED
            + " THEN 1 ELSE 0 END) AS dueSoonCount, "
            + "SUM(CASE WHEN LOWER(pf.status) = 'fixed_candidate' THEN 1 ELSE 0 END) AS pendingReverifyCount, "
            + "SUM(CASE WHEN LOWER(pf.status) = 'risk_accepted' THEN 1 ELSE 0 END) AS riskAcceptedCount "
            + "FROM ProjectFinding pf WHERE pf.project.id IN :projectIds GROUP BY pf.project.id";

    /** 每个项目最近一次成功正式扫描（status = success、taskKind = SCAN，按完成时间倒序、同时间按 id 倒序）。 */
    String LATEST_SUCCESSFUL_SCAN = "t.status = :success AND t.taskKind = :scanKind AND t.project.id IN :projectIds "
            + "AND NOT EXISTS (SELECT newer.id FROM AuditTask newer WHERE newer.project.id = t.project.id "
            + "AND newer.status = :success AND newer.taskKind = :scanKind "
            + "AND (COALESCE(newer.endTime, newer.startTime) > COALESCE(t.endTime, t.startTime) "
            + "OR (COALESCE(newer.endTime, newer.startTime) = COALESCE(t.endTime, t.startTime) AND newer.id > t.id)))";

    /** 范围内的系统（窄列投影，不取整实体）；两个参数都可空 = 不限。 */
    @Query("SELECT s.id AS systemId, s.systemName AS systemName, "
            + "s.businessLineEntity.id AS businessLineId, s.businessLineEntity.name AS businessLineName "
            + "FROM System s "
            + "WHERE (:businessLineId IS NULL OR s.businessLineEntity.id = :businessLineId) "
            + "AND (:systemId IS NULL OR s.id = :systemId) ORDER BY s.id ASC")
    List<SystemRow> findSystemsInScope(@Param("businessLineId") Long businessLineId,
                                       @Param("systemId") Long systemId);

    /** 系统下的项目（只取 id 与归属）；系统与项目的关联沿用系统概览 / SystemOverviewService 的同一映射（projects.system_id）。 */
    @Query("SELECT p.id AS projectId, p.systemId AS systemId FROM Project p WHERE p.systemId IN :systemIds ORDER BY p.id ASC")
    List<ProjectRow> findProjectsInSystems(@Param("systemIds") Collection<Long> systemIds);

    /** 见 {@link #LEDGER_COUNTS}。 */
    @Query(LEDGER_COUNTS)
    List<LedgerCountRow> countLedgerByProject(@Param("projectIds") Collection<Long> projectIds,
                                               @Param("today") LocalDate today,
                                               @Param("until") LocalDate until);

    /** 见 {@link #LATEST_SUCCESSFUL_SCAN}；同时取列表卡片摘要（有界的 completeness + 告警），够判完整性。 */
    @Query("SELECT t.id AS taskId, t.project.id AS projectId, t.endTime AS endTime, t.startTime AS startTime, "
            + "t.resultSummaryCard AS resultSummaryCard FROM AuditTask t WHERE " + LATEST_SUCCESSFUL_SCAN)
    List<LatestScanRow> findLatestSuccessfulScans(@Param("projectIds") Collection<Long> projectIds,
                                                   @Param("success") AuditTask.TaskStatus success,
                                                   @Param("scanKind") AuditTask.TaskKind scanKind);

    /** 老任务没有卡片摘要时，按需取完整摘要（只对缺卡片的任务发）。 */
    @Query("SELECT t.id AS taskId, t.resultSummary AS resultSummary FROM AuditTask t WHERE t.id IN :taskIds")
    List<SummaryRow> findResultSummaries(@Param("taskIds") Collection<Long> taskIds);

    /**
     * 「待通报」计数的第一步（TODO-240）：已确认且通报状态不是 synced 的条数，按项目分组。
     * 「本项目能不能通报」（映射 CONFIRMED）由调用方按项目过滤——映射表归 vulnops 域，这里只数台账。
     */
    @Query("SELECT pf.project.id AS projectId, COUNT(pf) AS cnt FROM ProjectFinding pf "
            + "WHERE pf.project.id IN :projectIds AND LOWER(pf.status) = 'confirmed' "
            + "AND (pf.vulnOpsSyncStatus IS NULL OR TRIM(LOWER(pf.vulnOpsSyncStatus)) <> 'synced') "
            + "GROUP BY pf.project.id")
    List<ProjectCountRow> countConfirmedNotSyncedByProject(@Param("projectIds") Collection<Long> projectIds);

    interface SystemRow {
        Long getSystemId();

        String getSystemName();

        Long getBusinessLineId();

        String getBusinessLineName();
    }

    interface ProjectRow {
        Long getProjectId();

        Long getSystemId();
    }

    /** 项目级计数行（GROUP BY project 的通用投影，TODO-240 待通报计数用）。 */
    interface ProjectCountRow {
        Long getProjectId();

        Long getCnt();
    }

    /** 某个项目的台账汇总；计数列由 SUM 得出，仓库层不保证非空，由调用方按 0 兜底。 */
    interface LedgerCountRow {
        Long getProjectId();

        Long getOpenCount();

        Long getConfirmedCount();

        Long getCriticalOpenCount();

        Long getHighOpenCount();

        Long getOverdueCount();

        Long getDueSoonCount();

        Long getPendingReverifyCount();

        Long getRiskAcceptedCount();
    }

    interface LatestScanRow {
        Long getTaskId();

        Long getProjectId();

        LocalDateTime getEndTime();

        LocalDateTime getStartTime();

        String getResultSummaryCard();
    }

    interface SummaryRow {
        Long getTaskId();

        String getResultSummary();
    }
}
