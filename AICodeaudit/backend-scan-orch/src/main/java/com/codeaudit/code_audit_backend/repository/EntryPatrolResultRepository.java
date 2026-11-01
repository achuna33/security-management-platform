package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;

/**
 * 入口巡检逐入口结果行仓库（PR-H1）。
 */
@Repository
public interface EntryPatrolResultRepository extends JpaRepository<EntryPatrolResult, Long> {

    List<EntryPatrolResult> findByJobIdOrderByIdAsc(Long jobId);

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

    /** 项目最新一次巡检批次的全部结果行（覆盖视图无 jobId 直达时的兜底）。 */
    @Query("SELECT r FROM EntryPatrolResult r WHERE r.projectId = :projectId "
            + "AND r.jobId = (SELECT MAX(r2.jobId) FROM EntryPatrolResult r2 "
            + "WHERE r2.projectId = :projectId) ORDER BY r.id ASC")
    List<EntryPatrolResult> findLatestJobResultsByProject(@Param("projectId") Long projectId);
}
