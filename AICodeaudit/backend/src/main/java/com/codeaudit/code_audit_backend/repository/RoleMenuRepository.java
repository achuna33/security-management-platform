package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.RoleMenuEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface RoleMenuRepository extends JpaRepository<RoleMenuEntity, Long> {
    List<RoleMenuEntity> findByRoleCode(String roleCode);
    void deleteByRoleCode(String roleCode);
}
