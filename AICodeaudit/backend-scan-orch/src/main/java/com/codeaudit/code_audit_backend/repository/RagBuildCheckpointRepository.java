package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.RagBuildCheckpoint;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Repository
public interface RagBuildCheckpointRepository extends JpaRepository<RagBuildCheckpoint, Long> {
    Optional<RagBuildCheckpoint> findByProjectId(Long projectId);

    @Modifying
    @Transactional
    void deleteByProjectId(Long projectId);
}
