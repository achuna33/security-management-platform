package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AnalysisRun;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.repository.query.Param;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

@Repository
public interface AnalysisRunRepository extends JpaRepository<AnalysisRun, Long>, JpaSpecificationExecutor<AnalysisRun> {

    Optional<AnalysisRun> findByAnalysisRunId(String analysisRunId);

    List<AnalysisRun> findByAuditTaskIdOrderByCreatedAtDesc(Long auditTaskId);

    List<AnalysisRun> findByProjectIdOrderByCreatedAtDesc(Long projectId);

    /** 删除项目时先清理运行审计记录，避免项目删除后遗留可枚举的分析元数据。 */
    @Modifying
    @Transactional
    @Query("delete from AnalysisRun r where r.projectId = :projectId")
    int deleteByProjectId(@Param("projectId") Long projectId);

    /** P2 告警接线 R1：时间窗内按引擎统计 run 总数与降级数（degraded_reason 非空即降级）。 */
    @Query("select r.engine as engineCode, count(r) as total, "
            + "sum(case when r.degradedReason is not null and r.degradedReason <> '' then 1 else 0 end) as degraded "
            + "from AnalysisRun r where r.createdAt >= :cutoff group by r.engine")
    List<FallbackRateProjection> aggregateFallbackStats(@Param("cutoff") LocalDateTime cutoff);

    /** P2 告警接线 R1：超阈值引擎的降级原因分组明细（告警摘要用）。 */
    @Query("select r.degradedReason as reason, count(r) as count from AnalysisRun r "
            + "where r.createdAt >= :cutoff and r.engine = :engine "
            + "and r.degradedReason is not null and r.degradedReason <> '' group by r.degradedReason")
    List<DegradedReasonProjection> aggregateDegradedReasons(@Param("cutoff") LocalDateTime cutoff,
                                                            @Param("engine") String engine);

    interface FallbackRateProjection {
        String getEngineCode();

        long getTotal();

        long getDegraded();
    }

    interface DegradedReasonProjection {
        String getReason();

        long getCount();
    }
}
