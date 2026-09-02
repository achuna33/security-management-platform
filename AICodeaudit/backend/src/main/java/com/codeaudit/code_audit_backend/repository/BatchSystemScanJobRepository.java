package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.BatchSystemScanJob;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface BatchSystemScanJobRepository extends JpaRepository<BatchSystemScanJob, Long> {
    List<BatchSystemScanJob> findTop20ByOrderByCreatedAtDesc();
}
