package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuditEdgeProposalEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface AuditEdgeProposalRepository extends JpaRepository<AuditEdgeProposalEntity, Long> {

    List<AuditEdgeProposalEntity> findByVulnerabilityIdOrderByIdAsc(Long vulnerabilityId);

    List<AuditEdgeProposalEntity> findByStatusOrderByIdAsc(String status);
}
