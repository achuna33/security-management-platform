package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.repository.AiChatMessageRepository;
import com.codeaudit.code_audit_backend.repository.AiChatSessionRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class AiChatSessionServiceTest {

    @Mock
    private AiChatSessionRepository sessionRepository;
    @Mock
    private AiChatMessageRepository messageRepository;
    @Mock
    private ProjectRepository projectRepository;

    @Test
    void resetForReauditDeletesOnlyCurrentSessionMessagesAndConversation() {
        AiAuditRuntimeCacheService cache = new AiAuditRuntimeCacheService();
        AiChatSessionService service = new AiChatSessionService(
                sessionRepository, messageRepository, projectRepository, cache, new ObjectMapper());
        AiChatSession session = new AiChatSession();
        session.setId(42L);
        session.setProjectId(56L);
        session.setScene("defect_audit:59843");
        session.setConversationId("previous-dify-conversation");
        String cacheKey = AiAuditRuntimeCacheService.projectConvKey(56L, session.getScene());
        cache.getConversationIds().put(cacheKey,
                new AiAuditRuntimeCacheService.ConvEntry(session.getConversationId()));

        service.resetForReaudit(session);

        verify(messageRepository).deleteBySessionId(42L);
        verify(sessionRepository).save(session);
        assertNull(session.getConversationId());
        assertFalse(cache.getConversationIds().containsKey(cacheKey));
    }

    @Test
    void defectPathSceneUsesShortHashAndFitsSessionColumn() {
        String scene = AiAuditRuntimeCacheService.defectAuditPathScene(
                9223372036854775807L,
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");

        assertEquals("defect_audit:9223372036854775807:p:0123456789ab", scene);
        assertFalse(scene.length() > 50);
    }
}
