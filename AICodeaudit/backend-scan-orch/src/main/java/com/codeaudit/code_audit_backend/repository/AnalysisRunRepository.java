package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AnalysisRun;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.repository.query.Param;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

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
}
