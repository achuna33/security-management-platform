package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.PhpGraphSnapshot;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface PhpGraphSnapshotRepository extends JpaRepository<PhpGraphSnapshot, Long> {
    Optional<PhpGraphSnapshot> findByProjectIdAndBuildId(Long projectId, String buildId);
}
