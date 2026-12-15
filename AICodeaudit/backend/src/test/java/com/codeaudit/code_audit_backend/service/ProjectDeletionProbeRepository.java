package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.repository.Repository;
import org.springframework.transaction.annotation.Transactional;

/**
 * 项目删除清理事务用例的探针仓储：按项目删除的方法不带新事务，
 * 与 AuditReportRepository 等真实仓储里的删除方法同一写法（默认并入当前事务）。
 * Spring Data 默认不扫描嵌套的仓储接口，所以放在顶层。
 */
interface ProjectDeletionProbeRepository extends Repository<ProjectKnowledge, Long> {

    @Modifying
    @Transactional
    void deleteByProjectId(Long projectId);

    long count();

    <S extends ProjectKnowledge> S save(S entity);

    void deleteAll();
}
