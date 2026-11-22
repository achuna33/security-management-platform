package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AuthorizationPolicyPackEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface AuthorizationPolicyPackRepository extends JpaRepository<AuthorizationPolicyPackEntity, Long> {

    Optional<AuthorizationPolicyPackEntity> findFirstByProjectIdAndActiveTrueOrderByIdDesc(Long projectId);

    List<AuthorizationPolicyPackEntity> findByProjectIdOrderByIdDesc(Long projectId);
}
