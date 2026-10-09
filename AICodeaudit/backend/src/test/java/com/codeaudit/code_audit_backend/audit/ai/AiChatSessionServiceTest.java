package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.entity.AiChatMessage;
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

import java.util.Arrays;
import java.util.Date;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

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

    // ── 多会话（主聊天）──

    private AiChatSession activeSession(long id, long projectId, String scene, String conversationId, long lastMessageAt) {
        AiChatSession s = new AiChatSession();
        s.setId(id);
        s.setUserId("project-" + projectId);
        s.setSystemId(0L);
        s.setProjectId(projectId);
        s.setScene(scene);
        s.setProvider("native");
        s.setStatus("active");
        s.setConversationId(conversationId);
        s.setLastMessageAt(new Date(lastMessageAt));
        return s;
    }

    @Test
    void resolveChatSessionRoutesBySessionId() {
        AiChatSessionService service = new AiChatSessionService(
                sessionRepository, messageRepository, projectRepository,
                new AiAuditRuntimeCacheService(), new ObjectMapper());
        AiChatSession older = activeSession(21L, 7L, "audit_chat", "native:21", 1000L);
        when(sessionRepository.findById(21L)).thenReturn(Optional.of(older));

        AiChatSession resolved = service.resolveChatSession(
                21L, false, null, null, 7L, "audit_chat", null, null);

        assertEquals(21L, resolved.getId());
        verify(sessionRepository, never()).save(any(AiChatSession.class));
    }

    @Test
    void resolveChatSessionNewSessionFlagCreatesTitledSession() {
        AiChatSessionService service = new AiChatSessionService(
                sessionRepository, messageRepository, projectRepository,
                new AiAuditRuntimeCacheService(), new ObjectMapper());
        when(sessionRepository.save(any(AiChatSession.class)))
                .thenAnswer(inv -> inv.getArgument(0));

        AiChatSession created = service.resolveChatSession(
                null, true, null, 5L, 7L, "audit_chat",
                "梳理认证与\n鉴权链路，并给出加固建议", "alice");

        assertEquals("project-7", created.getUserId());
        assertEquals("audit_chat", created.getScene());
        assertEquals("active", created.getStatus());
        assertEquals("梳理认证与 鉴权链路，并给出加固建议", created.getTitle());
        assertEquals("alice", created.getCreatedBy());
    }

    @Test
    void resolveChatSessionStaleSessionIdCreatesNewInsteadOfMerging() {
        // 前端持有的会话已被删除：必须新建会话，而不是把消息串进最新 active
        AiChatSessionService service = new AiChatSessionService(
                sessionRepository, messageRepository, projectRepository,
                new AiAuditRuntimeCacheService(), new ObjectMapper());
        when(sessionRepository.findById(404L)).thenReturn(Optional.empty());
        when(sessionRepository.save(any(AiChatSession.class)))
                .thenAnswer(inv -> inv.getArgument(0));

        AiChatSession created = service.resolveChatSession(
                404L, false, null, 5L, 7L, "audit_chat", "新提问", null);

        assertEquals("audit_chat", created.getScene());
        assertEquals("新提问", created.getTitle());
        // 不得触碰任何已有 active 会话
        verify(sessionRepository, never()).findActiveByProjectAndScene(anyLong(), anyString());
    }

    @Test
    void resolveChatSessionLegacyFallbackKeepsAllActives() {
        // 旧调用方不传 sessionId：取最新 active；其余会话保持 active，不再被归档
        AiChatSessionService service = new AiChatSessionService(
                sessionRepository, messageRepository, projectRepository,
                new AiAuditRuntimeCacheService(), new ObjectMapper());
        AiChatSession older = activeSession(21L, 7L, "audit_chat", "native:21", 1000L);
        AiChatSession latest = activeSession(22L, 7L, "audit_chat", "native:22", 2000L);
        when(sessionRepository.findActiveByProjectAndScene(7L, "audit_chat"))
                .thenReturn(new java.util.ArrayList<>(Arrays.asList(latest, older)));

        AiChatSession resolved = service.resolveChatSession(
                null, false, null, 5L, 7L, "audit_chat", null, null);

        assertEquals(22L, resolved.getId());
        assertEquals("active", older.getStatus());
        verify(sessionRepository, never()).save(any(AiChatSession.class));
    }

    @Test
    void deleteChatSessionRemovesMessagesThenSessionAndEvictsCache() {
        AiAuditRuntimeCacheService cache = new AiAuditRuntimeCacheService();
        AiChatSessionService service = new AiChatSessionService(
                sessionRepository, messageRepository, projectRepository, cache, new ObjectMapper());
        AiChatSession target = activeSession(21L, 7L, "audit_chat", "native:21", 1000L);
        when(sessionRepository.findById(21L)).thenReturn(Optional.of(target));
        String convKey = AiAuditRuntimeCacheService.projectConvKey(7L, "audit_chat");
        cache.getConversationIds().put(convKey, new AiAuditRuntimeCacheService.ConvEntry("native:21"));

        assertTrue(service.deleteChatSession(21L));

        verify(messageRepository).deleteBySessionId(21L);
        verify(sessionRepository).deleteById(21L);
        assertFalse(cache.getConversationIds().containsKey(convKey));
        assertFalse(service.deleteChatSession(999L));
    }

    @Test
    void resolveTitleBackfillsFromFirstUserMessage() {
        AiChatSessionService service = new AiChatSessionService(
                sessionRepository, messageRepository, projectRepository,
                new AiAuditRuntimeCacheService(), new ObjectMapper());
        AiChatSession legacy = activeSession(21L, 7L, "audit_chat", "native:21", 1000L);
        AiChatMessage first = new AiChatMessage();
        first.setContent("评估 SQL 注入面\n并输出结论");
        when(messageRepository.findFirstBySessionIdAndRoleOrderByMessageTimeAscIdAsc(21L, "user"))
                .thenReturn(Optional.of(first));

        String title = service.resolveTitle(legacy);

        assertEquals("评估 SQL 注入面 并输出结论", title);
        assertEquals(title, legacy.getTitle());
        verify(sessionRepository).save(legacy);
        // 已有标题的会话不再查消息表（lenient：该桩若被调用才生效，未调用不视为冗余）
        org.mockito.Mockito.lenient()
                .when(messageRepository.findFirstBySessionIdAndRoleOrderByMessageTimeAscIdAsc(anyLong(), anyString()))
                .thenThrow(new IllegalStateException("不应再查询"));
        assertEquals(title, service.resolveTitle(legacy));
    }
}
