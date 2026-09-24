package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.AiChatMessage;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Repository
public interface AiChatMessageRepository extends JpaRepository<AiChatMessage, Long> {
    List<AiChatMessage> findBySessionIdOrderByMessageTimeAscIdAsc(Long sessionId);

    Page<AiChatMessage> findBySessionId(Long sessionId, Pageable pageable);

    @Modifying
    @Transactional
    @Query("DELETE FROM AiChatMessage m WHERE m.sessionId = :sessionId")
    int deleteBySessionId(@Param("sessionId") Long sessionId);
}
