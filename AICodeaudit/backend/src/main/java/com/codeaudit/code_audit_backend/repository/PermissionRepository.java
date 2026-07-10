package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.PermissionEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface PermissionRepository extends JpaRepository<PermissionEntity, Long> {
    Optional<PermissionEntity> findByPermissionCode(String permissionCode);
    List<PermissionEntity> findByEnabledTrueOrderByIdAsc();
}
