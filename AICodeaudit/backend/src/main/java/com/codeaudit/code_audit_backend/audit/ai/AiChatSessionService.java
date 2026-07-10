package com.codeaudit.code_audit_backend.audit.ai;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.codeaudit.code_audit_backend.entity.AiChatMessage;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.repository.AiChatMessageRepository;
import com.codeaudit.code_audit_backend.repository.AiChatSessionRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService;

import static com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService.defectAuditScene;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.Date;
import java.util.List;

/**
 * 按 projectId + scene 解析/持久化 Dify 会话（与主聊天隔离逻辑一致）。
 */
@Service
@RequiredArgsConstructor
public class AiChatSessionService {

    private final AiChatSessionRepository aiChatSessionRepository;
    private final AiChatMessageRepository aiChatMessageRepository;
    private final ProjectRepository projectRepository;
    private final AiAuditRuntimeCacheService runtimeCache;
    private final ObjectMapper objectMapper;

    private static final int MAX_MESSAGE_CHARS = 60000;

    public static long scopeId(Long v) {
        return v != null ? v : 0L;
    }

    public long resolveSystemIdByProject(Long projectId) {
        if (projectId == null || projectId <= 0) {
            return 0L;
        }
        try {
            return projectRepository.findById(projectId)
                    .map(p -> p.getSystemId() == null ? 0L : p.getSystemId())
                    .orElse(0L);
        } catch (Exception e) {
            return 0L;
        }
    }

    /** 单条漏洞独立会话：user=project-{id}，scene=defect_audit:{defectId}。 */
    public AiChatSession resolveOrCreateForDefect(Long systemId, Long projectId, Long defectId) {
        return resolveOrCreate(null, systemId, projectId, defectAuditScene(defectId));
    }

    public List<AiChatSession> findActiveDefectAuditSessions(long projectId) {
        if (projectId <= 0) {
            return java.util.Collections.emptyList();
        }
        return aiChatSessionRepository.findActiveDefectAuditSessionsByProject(projectId);
    }

    public AiChatSession resolveOrCreate(String userIdHint, Long systemId, Long projectId, String scene) {
        long sid = scopeId(systemId);
        long pid = scopeId(projectId);
        String scopedUserId = pid > 0 ? "project-" + pid : (userIdHint != null && !userIdHint.isEmpty() ? userIdHint : "anonymous");

        List<AiChatSession> existing = pid > 0
                ? aiChatSessionRepository.findActiveByProjectAndScene(pid, scene)
                : aiChatSessionRepository.findActiveByScope(scopedUserId, sid, pid, scene);

        if (!existing.isEmpty()) {
            AiChatSession primary = existing.stream()
                    .filter(s -> s.getConversationId() != null && !s.getConversationId().isEmpty())
                    .findFirst()
                    .orElse(existing.get(0));
            if (existing.size() > 1) {
                existing.stream()
                        .filter(s -> !s.getId().equals(primary.getId()))
                        .forEach(s -> {
                            s.setStatus("archived");
                            aiChatSessionRepository.save(s);
                        });
            }
            if (!scopedUserId.equals(primary.getUserId())) {
                primary.setUserId(scopedUserId);
                aiChatSessionRepository.save(primary);
            }
            warmMemoryCache(pid, scene, primary.getConversationId());
            return primary;
        }

        AiChatSession session = new AiChatSession();
        session.setUserId(scopedUserId);
        session.setSystemId(sid);
        session.setProjectId(pid);
        session.setScene(scene);
        session.setProvider("dify");
        session.setStatus("active");
        session.setLastMessageAt(new Date());
        return aiChatSessionRepository.save(session);
    }

    /**
     * DB 会话优先；仅当 DB 无 conversationId 时使用前端首次透传值。
     */
    public String resolveConversationId(AiChatSession session, String requestConversationId) {
        if (session == null) {
            return requestConversationId;
        }
        String fromDb = session.getConversationId();
        if (fromDb != null && !fromDb.isEmpty()) {
            return fromDb;
        }
        if (requestConversationId != null && !requestConversationId.isEmpty()) {
            return requestConversationId;
        }
        long pid = scopeId(session.getProjectId());
        if (pid > 0) {
            AiAuditRuntimeCacheService.ConvEntry entry =
                    runtimeCache.getConversationIds().get(AiAuditRuntimeCacheService.projectConvKey(pid, session.getScene()));
            if (entry != null && entry.id != null && !entry.id.isEmpty()) {
                return entry.id;
            }
        }
        return null;
    }

    public void persistConversationId(AiChatSession session, String conversationId) {
        if (session == null || conversationId == null || conversationId.isEmpty()) {
            return;
        }
        session.setConversationId(conversationId);
        session.setLastMessageAt(new Date());
        aiChatSessionRepository.save(session);
        warmMemoryCache(scopeId(session.getProjectId()), session.getScene(), conversationId);
    }

    /** 强制重审时清空 Dify conversation，保留 DB 消息记录。 */
    public void clearConversationId(AiChatSession session) {
        if (session == null) {
            return;
        }
        session.setConversationId(null);
        session.setLastMessageAt(new Date());
        aiChatSessionRepository.save(session);
        long pid = scopeId(session.getProjectId());
        if (pid > 0 && session.getScene() != null) {
            runtimeCache.getConversationIds().remove(
                    AiAuditRuntimeCacheService.projectConvKey(pid, session.getScene()));
        }
    }

    /**
     * 按主聊天相同规则落库单条消息（user/assistant + category + 可选 thinking）。
     */
    public void persistMessage(AiChatSession session, String role, String category, String content, String thinking) {
        persistMessage(session, role, category, content, thinking, null);
    }

    public void persistMessage(AiChatSession session, String role, String category, String content,
                               String thinking, HitDefectAuditModelSnapshot modelSnapshot) {
        if (session == null || content == null || content.trim().isEmpty()) {
            return;
        }
        String trimmed = content.length() > MAX_MESSAGE_CHARS ? content.substring(0, MAX_MESSAGE_CHARS) : content;
        AiChatMessage row = new AiChatMessage();
        row.setSessionId(session.getId());
        row.setRole(role);
        row.setCategory(category);
        row.setContent(trimmed);
        row.setThinking(thinking);
        row.setModelSnapshotJson(writeModelSnapshotJson(modelSnapshot));
        row.setMessageTime(new Date());
        aiChatMessageRepository.save(row);
        session.setLastMessageAt(new Date());
        aiChatSessionRepository.save(session);
    }

    private String writeModelSnapshotJson(HitDefectAuditModelSnapshot modelSnapshot) {
        if (modelSnapshot == null) {
            return null;
        }
        try {
            return objectMapper.writeValueAsString(modelSnapshot);
        } catch (JsonProcessingException e) {
            return null;
        }
    }

    /** 归档同项目下已废弃的 scene 会话（如历史 rag_build），避免与 defect_audit 并存多条 active。 */
    public void archiveLegacyScenesForProject(long projectId, String... legacyScenes) {
        if (projectId <= 0 || legacyScenes == null) {
            return;
        }
        for (String legacyScene : legacyScenes) {
            if (legacyScene == null || legacyScene.isEmpty()) {
                continue;
            }
            List<AiChatSession> legacy = aiChatSessionRepository.findActiveByProjectAndScene(projectId, legacyScene);
            for (AiChatSession s : legacy) {
                s.setStatus("archived");
                aiChatSessionRepository.save(s);
            }
        }
    }

    private void warmMemoryCache(long projectId, String scene, String conversationId) {
        if (projectId <= 0 || conversationId == null || conversationId.isEmpty()) {
            return;
        }
        String memKey = AiAuditRuntimeCacheService.projectConvKey(projectId, scene);
        runtimeCache.getConversationIds().put(memKey, new AiAuditRuntimeCacheService.ConvEntry(conversationId));
    }
}
