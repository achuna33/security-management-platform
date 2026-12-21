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
 *
 * <p>按键取「每个入口最新一行」的查询（续跑 / 增量跳过、深审候选、回填、知识蒸馏）都按
 * <b>逻辑键 + 文件路径</b> 区分入口，不是只按逻辑键（2026-12-21，工作台整改第 27 条）：PHP 入口的逻辑键是
 * 「类名@方法名」，不同模块里的同名类共用一个键，只按逻辑键去重会把同名入口互相顶掉——一个审过了另一个被跳过，
 * 或者只取得到一行。文件路径为空的行（两侧都为空）仍按逻辑键归为一组。</p>
 */
@Repository
public interface EntryPatrolResultRepository extends JpaRepository<EntryPatrolResult, Long> {

    /**
     * 批次结果行：同一入口（逻辑键 + 文件路径）只取最新一行——
     * 首轮失败落 failed 行、补跑成功另落新行，不去重则该入口出现
     * 「失败 + 最终结论」两条重复行。写端已自清理（deleteSupersededFailedRows），
     * 此处去重兜底存量数据与清理失败路径。
     *
     * <p>续跑与增量跳过用它取「已有终态结论的入口」。按逻辑键 + 文件路径去重：PHP 入口的逻辑键是
     * 「类名@方法名」，不同模块里的同名类共用一个键（admin/controller/Order.php 与 api/controller/Order.php
     * 都是 Order@Delete），只按逻辑键的话每个键只留一行，另一个入口的终态结论就取不到。
     * 展示用的结果列表不走这里：取 {@link #findByJobIdOrderByIdAsc} 后按物理入口去重。</p>
     */
    @Query("SELECT r FROM EntryPatrolResult r WHERE r.jobId = :jobId "
            + "AND r.id = (SELECT MAX(r2.id) FROM EntryPatrolResult r2 "
            + "WHERE r2.jobId = :jobId AND r2.logicalId = r.logicalId "
            + "AND (r2.filePath = r.filePath OR (r2.filePath IS NULL AND r.filePath IS NULL))) "
            + "ORDER BY r.id ASC")
    List<EntryPatrolResult> findLatestRowsByJobId(@Param("jobId") Long jobId);

    /**
     * 批次的全部结果行，按落库先后——含首轮 failed 旧行，也含逻辑键相同、实际是不同入口的多行。
     * 展示端去重见 {@code EntryPatrolJobService#latestRowPerEntry}。
     */
    List<EntryPatrolResult> findByJobIdOrderByIdAsc(@Param("jobId") Long jobId);

    /** 项目内最近一个有结果行的批次号（没有结果行时返回 null）。 */
    @Query("SELECT MAX(r.jobId) FROM EntryPatrolResult r WHERE r.projectId = :projectId")
    Long findLatestJobIdWithResults(@Param("projectId") Long projectId);

    /**
     * 补跑成功后清理同批次同一入口（逻辑键 + 文件路径）的首轮 failed 旧行（写端自清理）——
     * 须在新结论行落库之后调用：新行为非 failed 结论，不受本删除影响；
     * 失败补跑本身不落行，故待清理旧行只会是首轮 failed 行。
     * 带上文件路径：同批次里另一个文件的同名入口（PHP 的逻辑键只有「类名@方法」）的失败行不会被一起删掉；
     * 入口没有文件路径（传 null）时只清理文件路径也为空的行，与原来只按逻辑键清理一致。
     */
    @Modifying
    @Transactional
    @Query("DELETE FROM EntryPatrolResult r WHERE r.jobId = :jobId "
            + "AND r.logicalId = :logicalId AND (r.filePath = :filePath "
            + "OR (:filePath IS NULL AND r.filePath IS NULL)) AND r.verdict = 'failed'")
    int deleteSupersededFailedRows(@Param("jobId") Long jobId, @Param("logicalId") String logicalId,
                                   @Param("filePath") String filePath);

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

    /**
     * 跨页反查的精确匹配：按项目 + 文件路径 + 方法名取最新一行（工作台整改第 27 条）。
     * PHP 的逻辑键是「类名@方法」，{@link #findLatestByProjectAndPrefix} 的「文件#方法#」前缀对它永远匹配不到；
     * 结果行一直带着文件路径和方法名，直接用它们找。同一文件同一方法有多行（首轮 failed + 补跑结论、跨批次重巡）取 id 最大的一行。
     */
    @Query("SELECT r FROM EntryPatrolResult r WHERE r.projectId = :projectId "
            + "AND r.filePath = :filePath AND r.methodName = :methodName "
            + "AND r.id = (SELECT MAX(r2.id) FROM EntryPatrolResult r2 "
            + "WHERE r2.projectId = :projectId AND r2.filePath = :filePath "
            + "AND r2.methodName = :methodName)")
    EntryPatrolResult findLatestByProjectFileAndMethod(@Param("projectId") Long projectId,
                                                       @Param("filePath") String filePath,
                                                       @Param("methodName") String methodName);

    /**
     * 项目最近一次成功收尾的巡检批次的全部结果行（项目知识蒸馏语料来源；同上按逻辑键 + 文件路径去重取最新）。
     * 调用方传 success（及同为终态的 partial）；失败 / 取消的批次行不是终态结论，不进语料。
     */
    @Query("SELECT r FROM EntryPatrolResult r WHERE r.projectId = :projectId "
            + "AND r.jobId = (SELECT MAX(j.id) FROM EntryPatrolJob j "
            + "WHERE j.projectId = :projectId AND j.status IN :statuses) "
            + "AND r.id = (SELECT MAX(r3.id) FROM EntryPatrolResult r3 "
            + "WHERE r3.jobId = r.jobId AND r3.logicalId = r.logicalId "
            + "AND (r3.filePath = r.filePath OR (r3.filePath IS NULL AND r.filePath IS NULL))) "
            + "ORDER BY r.id ASC")
    List<EntryPatrolResult> findLatestSuccessJobResultsByProject(
            @Param("projectId") Long projectId,
            @Param("statuses") java.util.Collection<EntryPatrolJob.JobStatus> statuses);


    /** round2 修复（2026-11-17，miss-analysis 杠杆 7）：断点续跑——跨全部批次按入口（逻辑键 + 文件路径）
     * 去重取最新行（不只最新 job；批次中断重发时据此前跳过已审入口）。方法名沿用，含义已含文件。 */
    @Query("SELECT r FROM EntryPatrolResult r WHERE r.projectId = :projectId "
            + "AND r.id = (SELECT MAX(r3.id) FROM EntryPatrolResult r3 "
            + "WHERE r3.projectId = :projectId AND r3.logicalId = r.logicalId "
            + "AND (r3.filePath = r.filePath OR (r3.filePath IS NULL AND r.filePath IS NULL)))")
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
     * 同一入口（逻辑键 + 文件路径）跨批次只取最新一行——深审针对入口当前状态，旧批次行不重复消费。
     * 按文件区分：PHP 同名入口各是各的候选，不会一个被深审过、另一个也跟着不算候选。
     */
    @Query("SELECT r FROM EntryPatrolResult r WHERE r.projectId = :projectId "
            + "AND r.verdict IN :verdicts AND r.category IN :categories "
            + "AND r.deepVerdict IS NULL "
            + "AND r.id = (SELECT MAX(r2.id) FROM EntryPatrolResult r2 "
            + "WHERE r2.projectId = :projectId AND r2.logicalId = r.logicalId "
            + "AND (r2.filePath = r.filePath OR (r2.filePath IS NULL AND r.filePath IS NULL))) "
            + "ORDER BY r.id ASC")
    List<EntryPatrolResult> findDeepAuditCandidates(@Param("projectId") Long projectId,
                                                    @Param("verdicts") List<String> verdicts,
                                                    @Param("categories") List<String> categories);

    /**
     * 项目深审行（统计/查询端点用）：每个入口（逻辑键 + 文件路径）取「最新的已深审行」。
     * 注意子查询必须带 deepVerdict IS NOT NULL 内过滤——同一 logicalId 常存在更晚的
     * 重复巡检行（批次重跑写 skipped/failed 新行），不带内过滤会被那些行顶掉 MAX(id)。
     */
    @Query("SELECT r FROM EntryPatrolResult r WHERE r.projectId = :projectId "
            + "AND r.deepVerdict IS NOT NULL "
            + "AND r.id = (SELECT MAX(r2.id) FROM EntryPatrolResult r2 "
            + "WHERE r2.projectId = :projectId AND r2.logicalId = r.logicalId "
            + "AND (r2.filePath = r.filePath OR (r2.filePath IS NULL AND r.filePath IS NULL)) "
            + "AND r2.deepVerdict IS NOT NULL) "
            + "ORDER BY r.id ASC")
    List<EntryPatrolResult> findDeepAuditedRows(@Param("projectId") Long projectId);
}
