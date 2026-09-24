package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.model.AgentConversationLogEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface AgentConversationLogRepository extends JpaRepository<AgentConversationLogEntity, Long> {

    List<AgentConversationLogEntity> findByDefectIdOrderByTurnNumberAscIdAsc(Long defectId);

    List<AgentConversationLogEntity> findBySessionIdOrderByTurnNumberAscIdAsc(String sessionId);

    List<AgentConversationLogEntity> findTop50ByProjectIdOrderByCreatedAtDesc(Long projectId);
}
