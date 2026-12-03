package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.ProjectFinding;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

@Repository
public interface ProjectFindingRepository extends JpaRepository<ProjectFinding, Long> {

    @Query("SELECT pf FROM ProjectFinding pf WHERE pf.vulnOpsSyncStatus IN :statuses "
            + "AND (pf.vulnOpsLastSyncAt IS NULL OR pf.vulnOpsLastSyncAt < :before) "
            + "ORDER BY pf.vulnOpsLastSyncAt ASC")
    List<ProjectFinding> findVulnOpsSyncRetryCandidates(
            @Param("statuses") List<String> statuses,
            @Param("before") java.time.LocalDateTime before,
            org.springframework.data.domain.Pageable pageable);

    Optional<ProjectFinding> findByProject_IdAndFingerprint(Long projectId, String fingerprint);

    Optional<ProjectFinding> findByVulnNo(String vulnNo);

    List<ProjectFinding> findByVulnNoIsNull();

    List<ProjectFinding> findByProject_Id(Long projectId);

    List<ProjectFinding> findByProject_IdIn(List<Long> projectIds);

    List<ProjectFinding> findByProject_IdAndKind(Long projectId, String kind);

    List<ProjectFinding> findByProject_IdAndStatus(Long projectId, String status);

    List<ProjectFinding> findByProject_IdAndKindAndStatus(Long projectId, String kind, String status);

    @Query("SELECT pf FROM ProjectFinding pf WHERE pf.project.id = :projectId "
            + "AND (:kind IS NULL OR pf.kind = :kind) "
            + "AND (:status IS NULL OR pf.status = :status) "
            + "AND (:severity IS NULL OR pf.severity = :severity)")
    org.springframework.data.domain.Page<ProjectFinding> findByProjectFilters(
            @Param("projectId") Long projectId,
            @Param("kind") String kind,
            @Param("status") String status,
            @Param("severity") String severity,
            org.springframework.data.domain.Pageable pageable);

    /* ───────── 台账列表完整筛选（结果体验重做，TODO-238）─────────
     * 既有 kind/status/severity 之外的增量条件全部做成「开关参数为 0、取值参数为 NULL 即不过滤」的可选谓词，
     * 三个排序变体共用同一段 WHERE。分页与总数都落在 SQL 里，筛选条件不能挪到内存做。 */

    /** AI 结论非空（空白串按未审计）。 */
    String CONCLUSION_HAS_TEXT = "(pf.aiAuditConclusion IS NOT NULL AND TRIM(pf.aiAuditConclusion) <> '')";

    /** AI 结论为空 = 未审计。 */
    String CONCLUSION_BLANK = "(pf.aiAuditConclusion IS NULL OR TRIM(pf.aiAuditConclusion) = '')";

    /** 豁免态：结论文本含「不适用/代码豁免」，或复核码含 EXEMPT_CODE_ZONE（与 NextStepResolver 同序）。 */
    String CONCLUSION_EXEMPT = "(pf.aiAuditConclusion LIKE '%不适用%' OR pf.aiAuditConclusion LIKE '%代码豁免%' "
            + "OR pf.reviewReasonCode LIKE '%EXEMPT_CODE_ZONE%')";

    /** 审计失败：复核码落在 infra 桶。 */
    String CONCLUSION_INFRA = "(pf.reviewReasonCode LIKE '%PATH_AUDIT_FAILED%' "
            + "OR pf.reviewReasonCode LIKE '%PATH_AUDIT_SKIPPED%')";

    /**
     * aiConclusion 过滤，口径与 {@code NextStepResolver#aiVerdictOf} 一致（豁免、审计失败先于子串分类）：
     * vulnerable = 含「存在漏洞」且不是豁免/审计失败/「不是漏洞」/「需人工复核」；
     * not_vulnerable = 含「不是漏洞」且不是豁免/审计失败；unaudited = 结论为空。
     */
    String AI_CONCLUSION_PREDICATES =
            "(:aiVulnerableFlag = 0 OR (" + CONCLUSION_HAS_TEXT + " AND NOT " + CONCLUSION_EXEMPT
                    + " AND NOT " + CONCLUSION_INFRA + " AND pf.aiAuditConclusion NOT LIKE '%不是漏洞%'"
                    + " AND pf.aiAuditConclusion NOT LIKE '%还不确定%'"
                    + " AND pf.aiAuditConclusion NOT LIKE '%需要人工复核%'"
                    + " AND pf.aiAuditConclusion LIKE '%存在漏洞%')) "
            + "AND (:aiNotVulnerableFlag = 0 OR (" + CONCLUSION_HAS_TEXT + " AND NOT " + CONCLUSION_EXEMPT
                    + " AND NOT " + CONCLUSION_INFRA + " AND pf.aiAuditConclusion LIKE '%不是漏洞%')) "
            + "AND (:aiUnauditedFlag = 0 OR " + CONCLUSION_BLANK + ") ";

    /** seenMode：0 = 不限；1 = 在 taskId 的出现记录里；2 = 历史任务回退——taskId 快照行关联的台账。 */
    String LEDGER_FILTER_WHERE = " WHERE pf.project.id = :projectId "
            + "AND (:kind IS NULL OR pf.kind = :kind) "
            + "AND (:status IS NULL OR pf.status = :status) "
            + "AND (:severity IS NULL OR pf.severity = :severity) "
            + "AND (:assigneeUserId IS NULL OR pf.assigneeUserId = :assigneeUserId) "
            // 逾期：dueDate < 今天 且 status IN (open, confirmed)，与 findOverdueByProject 同口径
            + "AND (:overdueFlag = 0 OR (pf.dueDate IS NOT NULL AND pf.dueDate < CURRENT_DATE "
            + "AND pf.status IN ('open', 'confirmed'))) "
            + "AND (:keywordPattern IS NULL OR (LOWER(COALESCE(pf.vulnNo, '')) LIKE :keywordPattern "
            + "OR LOWER(COALESCE(pf.title, '')) LIKE :keywordPattern)) "
            + "AND (" + AI_CONCLUSION_PREDICATES + ") "
            + "AND (:seenMode = 0 "
            + "OR (:seenMode = 1 AND pf.id IN (SELECT p.findingId FROM FindingTaskPresence p "
            + "WHERE p.taskId = :seenTaskId)) "
            + "OR (:seenMode = 2 AND pf.id IN (SELECT v.findingId FROM Vulnerability v "
            + "WHERE v.auditTask.id = :seenTaskId AND v.findingId IS NOT NULL))) "
            // ids 为空时传 idsFlag=0，:ids 仍需非空集合（IN () 在 MySQL 上是语法错误）
            + "AND (:idsFlag = 0 OR pf.id IN :ids)";

    /** 严重程度升序（CRITICAL→LOW；存量小写/别名归一后参与，未知等级排最后），同级按最近出现倒序。 */
    String SEVERITY_FIRST_ORDER = " ORDER BY CASE LOWER(COALESCE(pf.severity, '')) "
            + "WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'moderate' THEN 2 "
            + "WHEN 'low' THEN 3 ELSE 4 END ASC, pf.lastSeenAt DESC";

    /** 截止日期升序（最紧迫的在前；没有截止日期的排最后），同级按最近出现倒序。 */
    String DUE_DATE_FIRST_ORDER = " ORDER BY CASE WHEN pf.dueDate IS NULL THEN 1 ELSE 0 END ASC, "
            + "pf.dueDate ASC, pf.lastSeenAt DESC";

    /** 排序由 Pageable 携带（缺省 lastSeenAt DESC；firstSeen 同为倒序）。 */
    @Query("SELECT pf FROM ProjectFinding pf" + LEDGER_FILTER_WHERE)
    org.springframework.data.domain.Page<ProjectFinding> findByLedgerFilters(
            @Param("projectId") Long projectId,
            @Param("kind") String kind,
            @Param("status") String status,
            @Param("severity") String severity,
            @Param("assigneeUserId") Long assigneeUserId,
            @Param("overdueFlag") int overdueFlag,
            @Param("keywordPattern") String keywordPattern,
            @Param("aiVulnerableFlag") int aiVulnerableFlag,
            @Param("aiNotVulnerableFlag") int aiNotVulnerableFlag,
            @Param("aiUnauditedFlag") int aiUnauditedFlag,
            @Param("seenMode") int seenMode,
            @Param("seenTaskId") Long seenTaskId,
            @Param("idsFlag") int idsFlag,
            @Param("ids") java.util.Collection<Long> ids,
            org.springframework.data.domain.Pageable pageable);

    /** 同 {@link #findByLedgerFilters}，排序固定为严重程度优先；Pageable 不带 Sort。 */
    @Query("SELECT pf FROM ProjectFinding pf" + LEDGER_FILTER_WHERE + SEVERITY_FIRST_ORDER)
    org.springframework.data.domain.Page<ProjectFinding> findByLedgerFiltersSeverityFirst(
            @Param("projectId") Long projectId,
            @Param("kind") String kind,
            @Param("status") String status,
            @Param("severity") String severity,
            @Param("assigneeUserId") Long assigneeUserId,
            @Param("overdueFlag") int overdueFlag,
            @Param("keywordPattern") String keywordPattern,
            @Param("aiVulnerableFlag") int aiVulnerableFlag,
            @Param("aiNotVulnerableFlag") int aiNotVulnerableFlag,
            @Param("aiUnauditedFlag") int aiUnauditedFlag,
            @Param("seenMode") int seenMode,
            @Param("seenTaskId") Long seenTaskId,
            @Param("idsFlag") int idsFlag,
            @Param("ids") java.util.Collection<Long> ids,
            org.springframework.data.domain.Pageable pageable);

    /** 同 {@link #findByLedgerFilters}，排序固定为截止日期优先；Pageable 不带 Sort。 */
    @Query("SELECT pf FROM ProjectFinding pf" + LEDGER_FILTER_WHERE + DUE_DATE_FIRST_ORDER)
    org.springframework.data.domain.Page<ProjectFinding> findByLedgerFiltersDueDateFirst(
            @Param("projectId") Long projectId,
            @Param("kind") String kind,
            @Param("status") String status,
            @Param("severity") String severity,
            @Param("assigneeUserId") Long assigneeUserId,
            @Param("overdueFlag") int overdueFlag,
            @Param("keywordPattern") String keywordPattern,
            @Param("aiVulnerableFlag") int aiVulnerableFlag,
            @Param("aiNotVulnerableFlag") int aiNotVulnerableFlag,
            @Param("aiUnauditedFlag") int aiUnauditedFlag,
            @Param("seenMode") int seenMode,
            @Param("seenTaskId") Long seenTaskId,
            @Param("idsFlag") int idsFlag,
            @Param("ids") java.util.Collection<Long> ids,
            org.springframework.data.domain.Pageable pageable);

    /**
     * 项目台账的轻量投影（结果体验重做）：下一步计数、修复点聚合、服务端 nextStep 过滤用——
     * 逐列取数，不拉 aiAuditResult / absenceEvidence 等大字段。列序：
     * id / status / resolutionType / aiAuditConclusion / reviewReasonCode / severity / title / vulnNo /
     * lastSeenLocation / dueDate / assigneeUserId / vulnOpsSyncStatus。
     * （第 12 列 vulnOpsSyncStatus 为 TODO-240 增量：服务端 nextStep 判「待通报」需要通报状态。）
     */
    @Query("SELECT pf.id, pf.status, pf.resolutionType, pf.aiAuditConclusion, pf.reviewReasonCode, "
            + "pf.severity, pf.title, pf.vulnNo, pf.lastSeenLocation, pf.dueDate, pf.assigneeUserId, "
            + "pf.vulnOpsSyncStatus "
            + "FROM ProjectFinding pf WHERE pf.project.id = :projectId")
    List<Object[]> findLightRowsByProjectId(@Param("projectId") Long projectId);

    /**
     * 同 {@link #findLightRowsByProjectId}，跨项目变体（全局「扫描漏洞」台账用，TODO-240）——
     * 第 13 列追加 pf.project.id（跨范围行要知道归属项目）。
     */
    @Query("SELECT pf.id, pf.status, pf.resolutionType, pf.aiAuditConclusion, pf.reviewReasonCode, "
            + "pf.severity, pf.title, pf.vulnNo, pf.lastSeenLocation, pf.dueDate, pf.assigneeUserId, "
            + "pf.vulnOpsSyncStatus, pf.project.id "
            + "FROM ProjectFinding pf WHERE pf.project.id IN :projectIds")
    List<Object[]> findLightRowsByProjectIdIn(@Param("projectIds") Collection<Long> projectIds);

    /** 台账 id → 首次出现时间的窄列投影（处置进度「首次结论时延中位数」用，TODO-240）。 */
    @Query("SELECT pf.id, pf.firstSeenAt FROM ProjectFinding pf WHERE pf.project.id = :projectId")
    List<Object[]> findIdAndFirstSeenByProjectId(@Param("projectId") Long projectId);

    /** 同上，跨项目变体（治理面板的中位数合并各项目样本）。 */
    @Query("SELECT pf.id, pf.firstSeenAt FROM ProjectFinding pf WHERE pf.project.id IN :projectIds")
    List<Object[]> findIdAndFirstSeenByProjectIdIn(@Param("projectIds") Collection<Long> projectIds);

    /** 到期的处置：status 指定且到期时间早于给定时刻（风险接受到期重开用）。 */
    List<ProjectFinding> findByStatusAndStatusExpiresAtBefore(String status, java.time.LocalDateTime time);

    @Query("SELECT pf FROM ProjectFinding pf WHERE pf.dueDate IS NOT NULL "
            + "AND pf.dueDate < CURRENT_DATE "
            + "AND pf.status IN :statuses")
    List<ProjectFinding> findOverdue(@Param("statuses") List<String> statuses);

    @Query("SELECT pf FROM ProjectFinding pf WHERE pf.project.id = :projectId "
            + "AND pf.dueDate IS NOT NULL AND pf.dueDate < CURRENT_DATE "
            + "AND pf.status IN :statuses")
    List<ProjectFinding> findOverdueByProject(@Param("projectId") Long projectId,
                                              @Param("statuses") List<String> statuses);

    @Query("SELECT COUNT(pf) FROM ProjectFinding pf WHERE pf.project.id = :projectId "
            + "AND pf.dueDate IS NOT NULL AND pf.dueDate >= CURRENT_DATE "
            + "AND pf.dueDate <= :until AND pf.status IN :statuses")
    long countDueWithinByProject(@Param("projectId") Long projectId,
                                 @Param("until") java.time.LocalDate until,
                                 @Param("statuses") List<String> statuses);

    @Query("SELECT COUNT(pf) FROM ProjectFinding pf WHERE pf.project.id = :projectId "
            + "AND pf.aiSuggestedStatus IS NOT NULL AND pf.aiSuggestedStatus <> '' "
            + "AND pf.status <> pf.aiSuggestedStatus")
    long countSuggestionPendingByProjectId(@Param("projectId") Long projectId);

    long countByProject_Id(Long projectId);

    long countByProject_IdAndStatus(Long projectId, String status);

    @Query("SELECT DISTINCT pf.project.id FROM ProjectFinding pf "
            + "WHERE pf.project.id IN :projectIds AND pf.status IN :statuses")
    List<Long> findProjectIdsWithStatuses(@Param("projectIds") List<Long> projectIds,
                                          @Param("statuses") List<String> statuses);

    long countByProject_IdAndKind(Long projectId, String kind);

    @Query("SELECT COUNT(pf) FROM ProjectFinding pf WHERE pf.project.id = :projectId "
            + "AND pf.aiAuditResult IS NOT NULL AND pf.aiAuditResult <> ''")
    long countAuditedByProjectId(@Param("projectId") Long projectId);

    @Modifying
    @Transactional
    @Query("UPDATE ProjectFinding pf SET pf.aiAuditResult = :aiAuditResult, "
            + "pf.aiAuditConclusion = :aiAuditConclusion, "
            + "pf.aiSuggestedStatus = :aiSuggestedStatus, "
            + "pf.reviewReasonCode = :reviewReasonCode, "
            + "pf.updatedAt = :updatedAt WHERE pf.id = :id")
    int updateAiAuditById(@Param("id") Long id,
                          @Param("aiAuditResult") String aiAuditResult,
                          @Param("aiAuditConclusion") String aiAuditConclusion,
                          @Param("aiSuggestedStatus") String aiSuggestedStatus,
                          @Param("reviewReasonCode") String reviewReasonCode,
                          @Param("updatedAt") java.time.LocalDateTime updatedAt);

    @Query("SELECT COUNT(pf) FROM ProjectFinding pf WHERE pf.project.id = :projectId "
            + "AND pf.aiSuggestedStatus IS NOT NULL AND pf.aiSuggestedStatus <> ''")
    long countWithAiSuggestionByProjectId(@Param("projectId") Long projectId);

    List<ProjectFinding> findByProject_IdAndResolutionType(Long projectId, String resolutionType);

    long countByProject_IdAndResolutionType(Long projectId, String resolutionType);

    @Modifying
    @Transactional
    @Query("DELETE FROM ProjectFinding pf WHERE pf.project.id = :projectId")
    void deleteByProjectId(@Param("projectId") Long projectId);

    /* ───────── 跨项目台账（全局「扫描漏洞」页，TODO-240）─────────
     * 与单项目 LEDGER_FILTER_WHERE 同构，差异只有三点：范围是 projectIds 集合、status / severity
     * 为多值 IN（开关参数为 0 时集合不参与过滤）、没有 seenInTaskId / ids 范围参数。 */

    String GLOBAL_LEDGER_FILTER_WHERE = " WHERE pf.project.id IN :projectIds "
            + "AND (:kind IS NULL OR pf.kind = :kind) "
            + "AND (:statusesFlag = 0 OR pf.status IN :statuses) "
            + "AND (:severitiesFlag = 0 OR UPPER(COALESCE(pf.severity, '')) IN :severities) "
            + "AND (:assigneeUserId IS NULL OR pf.assigneeUserId = :assigneeUserId) "
            // 逾期：dueDate < 今天 且 status IN (open, confirmed)，与单项目列表同口径
            + "AND (:overdueFlag = 0 OR (pf.dueDate IS NOT NULL AND pf.dueDate < CURRENT_DATE "
            + "AND pf.status IN ('open', 'confirmed'))) "
            + "AND (:keywordPattern IS NULL OR (LOWER(COALESCE(pf.vulnNo, '')) LIKE :keywordPattern "
            + "OR LOWER(COALESCE(pf.title, '')) LIKE :keywordPattern)) "
            + "AND (" + AI_CONCLUSION_PREDICATES + ") "
            // nextStep 过滤在服务端算出 id 集后从这里收口；空集合由调用方传 singletonList(-1L) 占位
            + "AND (:idsFlag = 0 OR pf.id IN :ids)";

    /** 排序由 Pageable 携带（lastSeen / firstSeen 倒序）。 */
    @Query("SELECT pf FROM ProjectFinding pf" + GLOBAL_LEDGER_FILTER_WHERE)
    org.springframework.data.domain.Page<ProjectFinding> findByGlobalLedgerFilters(
            @Param("projectIds") Collection<Long> projectIds,
            @Param("kind") String kind,
            @Param("statusesFlag") int statusesFlag,
            @Param("statuses") Collection<String> statuses,
            @Param("severitiesFlag") int severitiesFlag,
            @Param("severities") Collection<String> severities,
            @Param("assigneeUserId") Long assigneeUserId,
            @Param("overdueFlag") int overdueFlag,
            @Param("keywordPattern") String keywordPattern,
            @Param("aiVulnerableFlag") int aiVulnerableFlag,
            @Param("aiNotVulnerableFlag") int aiNotVulnerableFlag,
            @Param("aiUnauditedFlag") int aiUnauditedFlag,
            @Param("idsFlag") int idsFlag,
            @Param("ids") Collection<Long> ids,
            org.springframework.data.domain.Pageable pageable);

    /** 同 {@link #findByGlobalLedgerFilters}，排序固定为严重程度优先（CRITICAL→LOW，同级最近出现倒序）。 */
    @Query("SELECT pf FROM ProjectFinding pf" + GLOBAL_LEDGER_FILTER_WHERE + SEVERITY_FIRST_ORDER)
    org.springframework.data.domain.Page<ProjectFinding> findByGlobalLedgerFiltersSeverityFirst(
            @Param("projectIds") Collection<Long> projectIds,
            @Param("kind") String kind,
            @Param("statusesFlag") int statusesFlag,
            @Param("statuses") Collection<String> statuses,
            @Param("severitiesFlag") int severitiesFlag,
            @Param("severities") Collection<String> severities,
            @Param("assigneeUserId") Long assigneeUserId,
            @Param("overdueFlag") int overdueFlag,
            @Param("keywordPattern") String keywordPattern,
            @Param("aiVulnerableFlag") int aiVulnerableFlag,
            @Param("aiNotVulnerableFlag") int aiNotVulnerableFlag,
            @Param("aiUnauditedFlag") int aiUnauditedFlag,
            @Param("idsFlag") int idsFlag,
            @Param("ids") Collection<Long> ids,
            org.springframework.data.domain.Pageable pageable);

    /** 同 {@link #findByGlobalLedgerFilters}，排序固定为截止日期优先（最紧迫在前，没有截止日期排最后）。 */
    @Query("SELECT pf FROM ProjectFinding pf" + GLOBAL_LEDGER_FILTER_WHERE + DUE_DATE_FIRST_ORDER)
    org.springframework.data.domain.Page<ProjectFinding> findByGlobalLedgerFiltersDueDateFirst(
            @Param("projectIds") Collection<Long> projectIds,
            @Param("kind") String kind,
            @Param("statusesFlag") int statusesFlag,
            @Param("statuses") Collection<String> statuses,
            @Param("severitiesFlag") int severitiesFlag,
            @Param("severities") Collection<String> severities,
            @Param("assigneeUserId") Long assigneeUserId,
            @Param("overdueFlag") int overdueFlag,
            @Param("keywordPattern") String keywordPattern,
            @Param("aiVulnerableFlag") int aiVulnerableFlag,
            @Param("aiNotVulnerableFlag") int aiNotVulnerableFlag,
            @Param("aiUnauditedFlag") int aiUnauditedFlag,
            @Param("idsFlag") int idsFlag,
            @Param("ids") Collection<Long> ids,
            org.springframework.data.domain.Pageable pageable);
}
