package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditChainEdgeEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Repository
public interface AuditChainEdgeRepository extends JpaRepository<AuditChainEdgeEntity, Long> {

    List<AuditChainEdgeEntity> findByChainEntityIdOrderBySeqAsc(Long chainEntityId);

    @Modifying
    @Transactional
    void deleteByChainEntityId(Long chainEntityId);
}
