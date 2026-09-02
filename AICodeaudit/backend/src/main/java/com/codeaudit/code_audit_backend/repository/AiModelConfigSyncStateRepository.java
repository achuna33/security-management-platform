package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.AiModelConfigSyncState;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface AiModelConfigSyncStateRepository extends JpaRepository<AiModelConfigSyncState, Long> {

    Optional<AiModelConfigSyncState> findBySyncTarget(String syncTarget);
}
