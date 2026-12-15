package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * 入口巡检逐入口结果行仓库（PR-H1）。
 */
@Repository
public interface EntryPatrolResultRepository extends JpaRepository<EntryPatrolResult, Long> {

    /**
     * 批次结果行（覆盖视图数据源）：同一 logicalId 只取最新一行——
     * 首轮失败落 failed 行、补跑成功另落新行，不去重则该入口出现
     * 「失败 + 最终结论」两条重复行。写端已自清理（deleteSupersededFailedRows），
     * 此处去重兜底存量数据与清理失败路径。
     */
    @Query("SELECT r FROM EntryPatrolResult r WHERE r.jobId = :jobId "
            + "AND r.id = (SELECT MAX(r2.id) FROM EntryPatrolResult r2 "
            + "WHERE r2.jobId = :jobId AND r2.logicalId = r.logicalId) "
            + "ORDER BY r.id ASC")
    List<EntryPatrolResult> findLatestRowsByJobId(@Param("jobId") Long jobId);

    /**
     * 补跑成功后清理同批次同入口的首轮 failed 旧行（写端自清理）——
     * 须在新结论行落库之后调用：新行为非 failed 结论，不受本删除影响；
     * 失败补跑本身不落行，故待清理旧行只会是首轮 failed 行。
     */
    @Modifying
    @Transactional
    @Query("DELETE FROM EntryPatrolResult r WHERE r.jobId = :jobId "
            + "AND r.logicalId = :logicalId AND r.verdict = 'failed'")
    int deleteSupersededFailedRows(@Param("jobId") Long jobId, @Param("logicalId") String logicalId);

    /**
     * 跨页反查（呈现设计 §7.4）：按项目 + 文件 + 方法前缀匹配逻辑键
     * （logicalId = filePath#methodName#line，行号以巡检时入口清单为准），
     * 取最新批次的一行——扫描漏洞页 LLM 行展开论证卡用。
     */
    @Query("SELECT r FROM EntryPatrolResult r WHERE r.projectId = :projectId "
            + "AND r.logicalId LIKE CONCAT(:prefix, '%') "
            + "AND r.id = (SELECT MAX(r2.id) FROM EntryPatrolResult r2 "
            + "WHERE r2.projectId = :projectId AND r2.logicalId LIKE CONCAT(:prefix, '%'))")
    EntryPatrolResult findLatestByProjectAndPrefix(@Param("projectId") Long projectId,
                                                   @Param("prefix") String prefix);

    /** 项目最新一次巡检批次的全部结果行（覆盖视图无 jobId 直达时的兜底；同上按 logicalId 去重取最新）。 */
    @Query("SELECT r FROM EntryPatrolResult r WHERE r.projectId = :projectId "
            + "AND r.jobId = (SELECT MAX(r2.jobId) FROM EntryPatrolResult r2 "
            + "WHERE r2.projectId = :projectId) "
            + "AND r.id = (SELECT MAX(r3.id) FROM EntryPatrolResult r3 "
            + "WHERE r3.jobId = r.jobId AND r3.logicalId = r.logicalId) "
            + "ORDER BY r.id ASC")
    List<EntryPatrolResult> findLatestJobResultsByProject(@Param("projectId") Long projectId);

    /**
     * 项目最近一次成功收尾的巡检批次的全部结果行（项目知识蒸馏语料来源；同上按 logicalId 去重取最新）。
     * 调用方传 success（及同为终态的 partial）；失败 / 取消的批次行不是终态结论，不进语料。
     */
    @Query("SELECT r FROM EntryPatrolResult r WHERE r.projectId = :projectId "
            + "AND r.jobId = (SELECT MAX(j.id) FROM EntryPatrolJob j "
            + "WHERE j.projectId = :projectId AND j.status IN :statuses) "
            + "AND r.id = (SELECT MAX(r3.id) FROM EntryPatrolResult r3 "
            + "WHERE r3.jobId = r.jobId AND r3.logicalId = r.logicalId) "
            + "ORDER BY r.id ASC")
    List<EntryPatrolResult> findLatestSuccessJobResultsByProject(
            @Param("projectId") Long projectId,
            @Param("statuses") java.util.Collection<EntryPatrolJob.JobStatus> statuses);


    /** round2 修复（2026-11-17，miss-analysis 杠杆 7）：断点续跑——跨全部批次按 logicalId
     * 去重取最新行（不只最新 job；批次中断重发时据此前跳过已审入口）。 */
    @Query("SELECT r FROM EntryPatrolResult r WHERE r.projectId = :projectId "
            + "AND r.id = (SELECT MAX(r3.id) FROM EntryPatrolResult r3 "
            + "WHERE r3.projectId = :projectId AND r3.logicalId = r.logicalId)")
    List<EntryPatrolResult> findLatestRowsPerLogicalId(@Param("projectId") Long projectId);

    /** 证据补建用：项目内指向某漏洞行的一审结果行（vulnerability_id），新批次在前。 */
    List<EntryPatrolResult> findByProjectIdAndVulnerabilityIdOrderByIdDesc(
            @Param("projectId") Long projectId, @Param("vulnerabilityId") Long vulnerabilityId);

    /** 证据补建用：项目内由某漏洞行承载的深审新建结果行（deep_vulnerability_id），新批次在前。 */
    List<EntryPatrolResult> findByProjectIdAndDeepVulnerabilityIdOrderByIdDesc(
            @Param("projectId") Long projectId, @Param("deepVulnerabilityId") Long deepVulnerabilityId);

    /** 批次累计 token（job 状态 tokenUsed 字段数据源，TODO-163 成本记账同源）。 */
    @Query("SELECT COALESCE(SUM(r.tokens), 0) FROM EntryPatrolResult r WHERE r.jobId = :jobId")
    long sumTokensByJobId(@Param("jobId") Long jobId);

    /**
     * 两段式深审候选（最新批次去重后的当前行）：权限类目 + confirmed/review + 未深审。
     * 同一 logicalId 跨批次只取最新一行——深审针对入口当前状态，旧批次行不重复消费。
     */
    @Query("SELECT r FROM EntryPatrolResult r WHERE r.projectId = :projectId "
            + "AND r.verdict IN :verdicts AND r.category IN :categories "
            + "AND r.deepVerdict IS NULL "
            + "AND r.id = (SELECT MAX(r2.id) FROM EntryPatrolResult r2 "
            + "WHERE r2.projectId = :projectId AND r2.logicalId = r.logicalId) "
            + "ORDER BY r.id ASC")
    List<EntryPatrolResult> findDeepAuditCandidates(@Param("projectId") Long projectId,
                                                    @Param("verdicts") List<String> verdicts,
                                                    @Param("categories") List<String> categories);

    /**
     * 项目深审行（统计/查询端点用）：每个 logicalId 取「最新的已深审行」。
     * 注意子查询必须带 deepVerdict IS NOT NULL 内过滤——同一 logicalId 常存在更晚的
     * 重复巡检行（批次重跑写 skipped/failed 新行），不带内过滤会被那些行顶掉 MAX(id)。
     */
    @Query("SELECT r FROM EntryPatrolResult r WHERE r.projectId = :projectId "
            + "AND r.deepVerdict IS NOT NULL "
            + "AND r.id = (SELECT MAX(r2.id) FROM EntryPatrolResult r2 "
            + "WHERE r2.projectId = :projectId AND r2.logicalId = r.logicalId "
            + "AND r2.deepVerdict IS NOT NULL) "
            + "ORDER BY r.id ASC")
    List<EntryPatrolResult> findDeepAuditedRows(@Param("projectId") Long projectId);
}
