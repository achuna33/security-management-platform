package com.audit.repository;

import com.audit.model.RolePermission;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Repository
public interface RolePermissionRepository extends JpaRepository<RolePermission, Long> {

    List<RolePermission> findByRole(String role);

    long countByRole(String role);

    @Transactional
    void deleteByRole(String role);

    boolean existsByRole(String role);
}
