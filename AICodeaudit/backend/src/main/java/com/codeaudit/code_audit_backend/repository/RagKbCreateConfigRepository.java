package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.RagKbCreateConfig;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Repository
public interface RagKbCreateConfigRepository extends JpaRepository<RagKbCreateConfig, Long> {
    Optional<RagKbCreateConfig> findByProjectId(Long projectId);

    @Modifying
    @Transactional
    void deleteByProjectId(Long projectId);
}

