package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.RoleEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface RoleRepository extends JpaRepository<RoleEntity, Long> {
    Optional<RoleEntity> findByRoleCode(String roleCode);
    List<RoleEntity> findByEnabledTrueOrderByIdAsc();
}
