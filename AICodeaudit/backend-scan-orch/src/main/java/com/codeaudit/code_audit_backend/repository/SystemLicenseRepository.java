package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.SystemLicenseEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.util.Optional;

public interface SystemLicenseRepository extends JpaRepository<SystemLicenseEntity, Long> {

    Optional<SystemLicenseEntity> findFirstByStatusOrderByUploadedAtDescIdDesc(String status);

    @Modifying
    @Query("update SystemLicenseEntity e set e.status = 'REVOKED' where e.status = 'ACTIVE'")
    int revokeAllActive();
}
