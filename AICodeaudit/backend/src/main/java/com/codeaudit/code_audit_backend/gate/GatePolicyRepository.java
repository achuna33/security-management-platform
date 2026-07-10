package com.codeaudit.code_audit_backend.gate;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface GatePolicyRepository extends JpaRepository<GatePolicy, Long> {

    Optional<GatePolicy> findByProjectId(Long projectId);
}
