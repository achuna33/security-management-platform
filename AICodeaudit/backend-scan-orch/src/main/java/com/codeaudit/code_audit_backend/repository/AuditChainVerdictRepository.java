package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditChainVerdictEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface AuditChainVerdictRepository extends JpaRepository<AuditChainVerdictEntity, Long> {

    /** 同链多轮判定按写入序取全部（读取侧取最新）。 */
    List<AuditChainVerdictEntity> findByChainEntityIdOrderByIdAsc(Long chainEntityId);

    List<AuditChainVerdictEntity> findByChainIdOrderByIdAsc(String chainId);
}
