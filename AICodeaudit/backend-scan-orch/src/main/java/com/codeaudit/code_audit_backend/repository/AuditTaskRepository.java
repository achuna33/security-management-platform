package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditTask;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

@Repository
public interface AuditTaskRepository extends JpaRepository<AuditTask, Long> {

    String LIST_SELECT = "select t.id as id, t.project.id as projectId, t.project.name as projectName, "
            + "t.name as name, t.startTime as startTime, t.endTime as endTime, t.status as status, "
            + "t.scanType as scanType, t.filePath as filePath, t.revision as revision, "
            + "t.branchName as branchName, t.parentRevision as parentRevision, t.parentTaskId as parentTaskId, "
            + "t.engine as engine, t.idempotencyKey as idempotencyKey, t.progressPercent as progressPercent, "
            + "t.progressStage as progressStage, t.progressDetail as progressDetail, t.retryCount as retryCount, "
            + "t.maxRetries as maxRetries, t.timeoutSeconds as timeoutSeconds, t.cancelRequested as cancelRequested, "
            + "t.errorMessage as errorMessage, t.errorCode as errorCode, t.fileUuid as fileUuid, "
            + "t.artifactSha256 as artifactSha256, t.artifactSize as artifactSize, t.overwriteScan as overwriteScan, "
            + "t.skipCallGraph as skipCallGraph, t.triggerSource as triggerSource, t.scopeFingerprint as scopeFingerprint, "
            + "t.resultSummaryCard as resultSummaryCard, t.taskKind as taskKind "
            + "from AuditTask t";

    String META_SELECT = "select t.id as id, t.project.id as projectId, t.status as status, "
            + "t.startTime as startTime, t.endTime as endTime, t.errorMessage as errorMessage, "
            + "t.progressPercent as progressPercent, t.name as name, t.scanType as scanType, "
            + "t.engine as engine, t.revision as revision from AuditTask t";

    // 列表统一最新在前（id 倒序）：任务监控/任务页首屏应看到最新与运行中任务，而非最老任务
    @Query(LIST_SELECT + " order by t.id desc")
    List<AuditTaskListProjection> findAllListRows();

    @Query(LIST_SELECT + " where t.project.id = :projectId order by t.id desc")
    List<AuditTaskListProjection> findListRowsByProjectId(@Param("projectId") Long projectId);

    // 分页变体（监控页 5s 轮询只拉当前页，避免全量清单对后端的线性压力）
    @Query(LIST_SELECT + " order by t.id desc")
    org.springframework.data.domain.Page<AuditTaskListProjection> findAllListRowsPaged(
            org.springframework.data.domain.Pageable pageable);

    @Query(LIST_SELECT + " where t.status = :status order by t.id desc")
    org.springframework.data.domain.Page<AuditTaskListProjection> findListRowsByStatusPaged(
            @Param("status") AuditTask.TaskStatus status,
            org.springframework.data.domain.Pageable pageable);

    @Query(LIST_SELECT + " where t.project.id = :projectId and t.revision = :revision order by t.id desc")
    List<AuditTaskListProjection> findListRowsByProjectIdAndRevision(
            @Param("projectId") Long projectId, @Param("revision") String revision);

    @Query(META_SELECT + " where t.project.id = :projectId")
    List<AuditTaskMetaProjection> findMetaByProjectId(@Param("projectId") Long projectId);

    @Query(META_SELECT + " where t.project.id in :projectIds")
    List<AuditTaskMetaProjection> findMetaByProjectIdIn(@Param("projectIds") List<Long> projectIds);

    @Query("select t.id as id, t.project.id as projectId from AuditTask t where t.status in :statuses")
    List<AuditTaskIdProjection> findIdsByStatusIn(@Param("statuses") List<AuditTask.TaskStatus> statuses);

    @Query("select t.fileUuid as fileUuid, t.filePath as filePath from AuditTask t where t.project.id = :projectId")
    List<AuditTaskArtifactProjection> findArtifactsByProjectId(@Param("projectId") Long projectId);

    /** 台账「结论是否过期」判定用：按任务号批量取代码包哈希（两列：id、artifactSha256）。 */
    @Query("select t.id, t.artifactSha256 from AuditTask t where t.id in :ids")
    List<Object[]> findIdAndArtifactSha256ByIdIn(@Param("ids") List<Long> ids);

    @Query(value = "SELECT id FROM audit_tasks WHERE id > :lastId AND result_summary IS NOT NULL "
            + "AND JSON_CONTAINS_PATH(result_summary, 'one', '$.engineResult') ORDER BY id ASC",
            nativeQuery = true)
    List<Long> findIdsWithEngineResultAfter(@Param("lastId") long lastId, org.springframework.data.domain.Pageable pageable);

    @Query(value = "SELECT id FROM audit_tasks WHERE id > :lastId AND result_summary IS NOT NULL "
            + "AND result_summary_card IS NULL ORDER BY id ASC",
            nativeQuery = true)
    List<Long> findIdsMissingSummaryCardAfter(@Param("lastId") long lastId, org.springframework.data.domain.Pageable pageable);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Transactional
    @Query(value = "UPDATE audit_tasks SET result_summary = JSON_REMOVE(result_summary, '$.engineResult') "
            + "WHERE id IN :ids AND JSON_CONTAINS_PATH(result_summary, 'one', '$.engineResult')",
            nativeQuery = true)
    int stripEngineResultByIds(@Param("ids") List<Long> ids);

    List<AuditTask> findByProjectId(Long projectId);

    List<AuditTask> findByProjectIdIn(List<Long> projectIds);

    /** 图治理：项目最近一次扫描结束时间（冷图判定的活跃信号）。 */
    @Query("select max(t.endTime) from AuditTask t where t.project.id = :projectId")
    java.time.LocalDateTime findLastEndTimeByProjectId(@Param("projectId") Long projectId);

    /** 图治理：项目最近一次扫描开始时间（endTime 为空时兜底）。 */
    @Query("select max(t.startTime) from AuditTask t where t.project.id = :projectId")
    java.time.LocalDateTime findLastStartTimeByProjectId(@Param("projectId") Long projectId);

    @Modifying
    @Transactional
    @Query(value = "DELETE FROM audit_tasks WHERE project_id = :projectId", nativeQuery = true)
    void deleteByProjectId(@Param("projectId") Long projectId);

    Optional<AuditTask> findTopByIdempotencyKeyOrderByIdDesc(String idempotencyKey);

    boolean existsByProjectIdAndRevisionAndEngineAndStatusIn(
            Long projectId,
            String revision,
            String engine,
            List<AuditTask.TaskStatus> statuses
    );

    Optional<AuditTask> findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(Long projectId, AuditTask.TaskStatus status);

    /**
     * SAST 侧「最新 success」取数口径（TODO-114）：按 taskKind 分流，对话技能快照任务
     * （CHAT_SNAPSHOT）即使 endTime 更新也不参与——遮蔽缺陷见 ChatSkillScanIngestService。
     */
    Optional<AuditTask> findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
            Long projectId, AuditTask.TaskStatus status, AuditTask.TaskKind taskKind);

    Optional<AuditTask> findTopByProjectIdAndEngineAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
            Long projectId, String engine, AuditTask.TaskStatus status, AuditTask.TaskKind taskKind);

    /** 生命周期守卫（TODO-235）：同分支、同引擎族内是否有更晚的成功正式扫描。 */
    boolean existsByProject_IdAndStatusAndTaskKindAndIdGreaterThanAndBranchNameAndEngineIn(
            Long projectId,
            AuditTask.TaskStatus status,
            AuditTask.TaskKind taskKind,
            Long id,
            String branchName,
            java.util.Collection<String> engines);

    /** 同上，无分支任务的轨道。 */
    boolean existsByProject_IdAndStatusAndTaskKindAndIdGreaterThanAndBranchNameIsNullAndEngineIn(
            Long projectId,
            AuditTask.TaskStatus status,
            AuditTask.TaskKind taskKind,
            Long id,
            java.util.Collection<String> engines);

    long countByStatus(AuditTask.TaskStatus status);

    boolean existsByStatusIn(List<AuditTask.TaskStatus> statuses);

    /**
     * 摘要列大小聚合：只返回标量，禁止把 result_summary 拉进 JVM。
     * 不要改成 ORDER BY CHAR_LENGTH(result_summary)。
     */
    @Query(value = "SELECT COUNT(*) AS rowCount, "
            + "COALESCE(SUM(CHAR_LENGTH(result_summary)), 0) AS summaryChars, "
            + "COALESCE(MAX(CHAR_LENGTH(result_summary)), 0) AS maxSummaryChars "
            + "FROM audit_tasks", nativeQuery = true)
    List<Object[]> fetchResultSummarySizeStats();

    boolean existsByProjectIdAndStatusIn(Long projectId, List<AuditTask.TaskStatus> statuses);

    boolean existsByProjectIdAndStatus(Long projectId, AuditTask.TaskStatus status);

    Optional<AuditTask> findTopByProjectIdAndStatusInOrderByIdDesc(
            Long projectId,
            List<AuditTask.TaskStatus> statuses
    );

    List<AuditTask> findByStatusIn(List<AuditTask.TaskStatus> statuses);

    List<AuditTask> findByProjectIdAndRevisionOrderByIdDesc(Long projectId, String revision);

    @Query("select t.cancelRequested from AuditTask t where t.id = :id")
    Boolean findCancelRequestedById(@Param("id") Long id);

    /**
     * 终态守卫：仅 pending/running 允许进度写入。
     * 返回 0 行可能意味着"任务不存在"或"已终态（迟到写应丢弃）"，由调用方区分。
     */
    @Modifying
    @Transactional
    @Query("update AuditTask t set t.progressPercent = :progressPercent, t.progressStage = :stage, "
            + "t.progressDetail = :detail, t.lastHeartbeatAt = CURRENT_TIMESTAMP "
            + "where t.id = :id and t.status in :activeStatuses")
    int updateProgressById(@Param("id") Long id,
                           @Param("progressPercent") int progressPercent,
                           @Param("stage") String stage,
                           @Param("detail") String detail,
                           @Param("activeStatuses") java.util.Collection<AuditTask.TaskStatus> activeStatuses);

    java.util.Optional<AuditTask> findTopByProjectIdAndRevisionAndStatusOrderByIdDesc(
            Long projectId,
            String revision,
            AuditTask.TaskStatus status
    );

    java.util.Optional<AuditTask> findTopByProjectIdAndRevisionAndEngineAndStatusOrderByIdDesc(
            Long projectId,
            String revision,
            String engine,
            AuditTask.TaskStatus status
    );

    Optional<AuditTask> findTopByProjectIdAndBranchNameAndStatusAndIdLessThanOrderByIdDesc(
            Long projectId,
            String branchName,
            AuditTask.TaskStatus status,
            Long id
    );

    @Query(value = "SELECT * FROM audit_tasks FORCE INDEX (idx_audit_tasks_project_branch_engine_status_id) "
            + "WHERE project_id = :projectId "
            + "AND branch_name = :branchName "
            + "AND engine = :engine "
            + "AND status = :#{#status.name()} "
            + "AND id < :id "
            + "ORDER BY id DESC "
            + "LIMIT 1",
            nativeQuery = true)
    Optional<AuditTask> findTopByProjectIdAndBranchNameAndEngineAndStatusAndIdLessThanOrderByIdDesc(
            @Param("projectId") Long projectId,
            @Param("branchName") String branchName,
            @Param("engine") String engine,
            @Param("status") AuditTask.TaskStatus status,
            @Param("id") Long id
    );

    @Query(value = "SELECT * FROM audit_tasks FORCE INDEX (idx_audit_tasks_project_engine_status_id) "
            + "WHERE project_id = :projectId "
            + "AND engine = :engine "
            + "AND status = :#{#status.name()} "
            + "AND id < :id "
            + "ORDER BY id DESC "
            + "LIMIT 1",
            nativeQuery = true)
    Optional<AuditTask> findTopByProjectIdAndEngineAndStatusAndIdLessThanOrderByIdDesc(
            @Param("projectId") Long projectId,
            @Param("engine") String engine,
            @Param("status") AuditTask.TaskStatus status,
            @Param("id") Long id
    );

    Optional<AuditTask> findTopByProjectIdAndEngineAndStatusOrderByEndTimeDescIdDesc(
            Long projectId,
            String engine,
            AuditTask.TaskStatus status
    );

    @Query(value = "SELECT * FROM audit_tasks FORCE INDEX (idx_audit_tasks_project_status_id) "
            + "WHERE project_id = :projectId "
            + "AND status = :#{#status.name()} "
            + "AND id < :id "
            + "ORDER BY id DESC "
            + "LIMIT 1",
            nativeQuery = true)
    java.util.Optional<AuditTask> findTopByProjectIdAndStatusAndIdLessThanOrderByIdDesc(
            @Param("projectId") Long projectId,
            @Param("status") AuditTask.TaskStatus status,
            @Param("id") Long id
    );

    /** 增量线性基线的 SCAN 口径变体（TODO-114）：快照任务不作基线。 */
    @Query(value = "SELECT * FROM audit_tasks FORCE INDEX (idx_audit_tasks_project_engine_status_id) "
            + "WHERE project_id = :projectId "
            + "AND engine = :engine "
            + "AND status = :#{#status.name()} "
            + "AND task_kind = :#{#taskKind.name()} "
            + "AND id < :id "
            + "ORDER BY id DESC "
            + "LIMIT 1",
            nativeQuery = true)
    Optional<AuditTask> findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
            @Param("projectId") Long projectId,
            @Param("engine") String engine,
            @Param("status") AuditTask.TaskStatus status,
            @Param("taskKind") AuditTask.TaskKind taskKind,
            @Param("id") Long id
    );

    /** 增量线性基线的 SCAN 口径变体（TODO-114）：快照任务不作基线。 */
    @Query(value = "SELECT * FROM audit_tasks FORCE INDEX (idx_audit_tasks_project_status_id) "
            + "WHERE project_id = :projectId "
            + "AND status = :#{#status.name()} "
            + "AND task_kind = :#{#taskKind.name()} "
            + "AND id < :id "
            + "ORDER BY id DESC "
            + "LIMIT 1",
            nativeQuery = true)
    java.util.Optional<AuditTask> findTopByProjectIdAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
            @Param("projectId") Long projectId,
            @Param("status") AuditTask.TaskStatus status,
            @Param("taskKind") AuditTask.TaskKind taskKind,
            @Param("id") Long id
    );

    /* ───────── 复测闭环的只读取数（结果体验 v2，TODO-240）───────── */

    /**
     * 一个项目「成功的正式扫描」全列表（排除对话快照），按开始时间升序、同时间按 id 升序——
     * 「请求之后有没有完成过一次正式扫描」「这次扫描是不是请求之后的第一次」都以它为时间轴。
     */
    @Query("SELECT t FROM AuditTask t WHERE t.project.id = :projectId "
            + "AND t.status = :status AND t.taskKind = :scanKind "
            + "ORDER BY t.startTime ASC, t.id ASC")
    java.util.List<AuditTask> findCompletedFormalScans(
            @Param("projectId") Long projectId,
            @Param("status") AuditTask.TaskStatus status,
            @Param("scanKind") AuditTask.TaskKind scanKind);

    /** 跨项目的成功正式扫描窄列投影（projectId、startTime）：治理面板的「待复测」计数一次取齐。 */
    @Query("SELECT t.project.id, t.startTime FROM AuditTask t "
            + "WHERE t.project.id IN :projectIds AND t.status = :status AND t.taskKind = :scanKind")
    java.util.List<Object[]> findScanStartTimesByProjectIds(
            @Param("projectIds") java.util.Collection<Long> projectIds,
            @Param("status") AuditTask.TaskStatus status,
            @Param("scanKind") AuditTask.TaskKind scanKind);
}
