package com.codeaudit.code_audit_backend.audit.ai;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.codeaudit.code_audit_backend.entity.AiChatMessage;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.repository.AiChatMessageRepository;
import com.codeaudit.code_audit_backend.repository.AiChatSessionRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService;

import static com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService.defectAuditPathScene;
import static com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService.defectAuditScene;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Date;
import java.util.List;

/**
 * 按 projectId + scene 解析/持久化 NativeAgent 会话（与主聊天隔离逻辑一致）。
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

    /** 单条漏洞调用链路径独立会话：scene=defect_audit:{defectId}:p:{shortHash}。 */
    public AiChatSession resolveOrCreateForDefectPath(Long systemId, Long projectId,
                                                      Long defectId, String pathKeyHash) {
        return resolveOrCreate(null, systemId, projectId, defectAuditPathScene(defectId, pathKeyHash));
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
        session.setProvider("native");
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
        if (session == null) {
            return;
        }
        String conv = conversationId;
        if (session.getId() != null && (conv == null || conv.isEmpty() || !conv.startsWith("native:"))) {
            conv = "native:" + session.getId();
        }
        if (conv == null || conv.isEmpty()) {
            return;
        }
        session.setConversationId(conv);
        session.setLastMessageAt(new Date());
        aiChatSessionRepository.save(session);
        warmMemoryCache(scopeId(session.getProjectId()), session.getScene(), conv);
    }

    /** 强制重审时清空 conversationId，保留 DB 消息记录。 */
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
     * 会话是否残留上一轮审计状态（已绑定 conversationId 或写过消息）。
     * 新一轮 auditOne 的首轮 prompt 自含完整上下文，残留会话只会造成重复内容与旧结论污染。
     */
    public boolean hasPriorAuditState(AiChatSession session) {
        if (session == null) {
            return false;
        }
        if (session.getConversationId() != null && !session.getConversationId().isEmpty()) {
            return true;
        }
        return session.getLastMessageAt() != null;
    }

    /**
     * 重复 AI 审计从全新会话开始，并覆盖该漏洞上一轮的对话记录。
     * 普通补码/分段续审不得调用此方法，否则会丢失同一轮审计上下文。
     */
    @Transactional
    public void resetForReaudit(AiChatSession session) {
        if (session == null) {
            return;
        }
        if (session.getId() != null) {
            aiChatMessageRepository.deleteBySessionId(session.getId());
        }
        clearConversationId(session);
    }

    /**
     * 按主聊天相同规则落库单条消息（user/assistant + category + 可选 thinking）。
     */
    /** NativeAgent 内循环补码：把再审 prompt 写入同一会话，供历史回放。 */
    public void persistUserDelta(Long sessionId, String content) {
        if (sessionId == null || content == null || content.trim().isEmpty()) {
            return;
        }
        AiChatSession session = aiChatSessionRepository.findById(sessionId).orElse(null);
        persistMessage(session, "user", "prompt", content, null);
    }

    public void persistMessage(AiChatSession session, String role, String category, String content, String thinking) {
        persistMessage(session, role, category, content, thinking, null);
    }

    public void persistMessage(AiChatSession session, String role, String category, String content,
                               String thinking, HitDefectAuditModelSnapshot modelSnapshot) {
        persistMessage(session, role, category, content, thinking, modelSnapshot, null);
    }

    /** 带 SKILL 上下文元数据（§5.5）的消息持久化：contextMetadataJson 随消息同生命周期保留。 */
    public void persistMessage(AiChatSession session, String role, String category, String content,
                               String thinking, HitDefectAuditModelSnapshot modelSnapshot,
                               String contextMetadataJson) {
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
        row.setContextMetadataJson(contextMetadataJson);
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
