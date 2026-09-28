package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.finding.VulnAiConclusionBackup;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

public interface VulnAiConclusionBackupRepository extends JpaRepository<VulnAiConclusionBackup, Long> {

    List<VulnAiConclusionBackup> findByProjectId(Long projectId);

    Optional<VulnAiConclusionBackup> findFirstByProjectIdAndFindingFingerprintOrderByIdDesc(
            Long projectId, String findingFingerprint);

    @Modifying
    @Transactional
    void deleteByProjectId(Long projectId);
}
