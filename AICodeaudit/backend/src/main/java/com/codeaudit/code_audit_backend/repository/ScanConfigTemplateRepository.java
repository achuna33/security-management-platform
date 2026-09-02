package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.ScanConfigTemplate;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface ScanConfigTemplateRepository extends JpaRepository<ScanConfigTemplate, Long> {

    Optional<ScanConfigTemplate> findByNameIgnoreCase(String name);
}
