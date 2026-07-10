package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.RolePermissionEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface RolePermissionRepository extends JpaRepository<RolePermissionEntity, Long> {
    List<RolePermissionEntity> findByRoleCode(String roleCode);
    void deleteByRoleCode(String roleCode);
}
