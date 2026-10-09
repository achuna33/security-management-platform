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

    // ── 主聊天多会话（audit_chat/stream_chat）：一项目多会话，sessionId 精确路由 ──

    public static final int TITLE_MAX_CHARS = 60;

    /** 标题种子：压缩空白后截断；空消息返回 null（由调用方决定是否留空标题） */
    public static String deriveTitleFromMessage(String message) {
        if (message == null) {
            return null;
        }
        String squeezed = message.replaceAll("\\s+", " ").trim();
        if (squeezed.isEmpty()) {
            return null;
        }
        return squeezed.length() > TITLE_MAX_CHARS ? squeezed.substring(0, TITLE_MAX_CHARS) : squeezed;
    }

    /** 项目 × 场景下的 active 会话列表（lastMessageAt DESC），供会话面板展示 */
    public List<AiChatSession> listChatSessions(long projectId, String scene) {
        if (projectId <= 0 || scene == null || scene.isEmpty()) {
            return java.util.Collections.emptyList();
        }
        return aiChatSessionRepository.findActiveByProjectAndScene(projectId, scene);
    }

    /**
     * 会话标题：显式标题优先；否则取首条用户消息推导并回填 DB（旧单会话数据的懒迁移），
     * 后续列表与排序不再依赖逐会话推导。
     */
    public String resolveTitle(AiChatSession session) {
        if (session == null || session.getId() == null) {
            return null;
        }
        if (session.getTitle() != null && !session.getTitle().trim().isEmpty()) {
            return session.getTitle().trim();
        }
        String derived = aiChatMessageRepository
                .findFirstBySessionIdAndRoleOrderByMessageTimeAscIdAsc(session.getId(), "user")
                .map(m -> deriveTitleFromMessage(m.getContent()))
                .orElse(null);
        if (derived != null) {
            session.setTitle(derived);
            aiChatSessionRepository.save(session);
        }
        return derived;
    }

    public AiChatSession createChatSession(Long systemId, Long projectId, String scene,
                                           String titleSeed, String createdBy) {
        long pid = scopeId(projectId);
        AiChatSession session = new AiChatSession();
        session.setUserId(pid > 0 ? "project-" + pid : "anonymous");
        session.setSystemId(scopeId(systemId));
        session.setProjectId(pid);
        session.setScene(scene);
        session.setProvider("native");
        session.setStatus("active");
        session.setLastMessageAt(new Date());
        session.setTitle(deriveTitleFromMessage(titleSeed));
        if (createdBy != null && !createdBy.trim().isEmpty()) {
            session.setCreatedBy(createdBy.trim());
        }
        return aiChatSessionRepository.save(session);
    }

    /** 重命名会话；返回更新后的实体，不存在返回 null */
    public AiChatSession renameChatSession(Long sessionId, String title) {
        AiChatSession session = aiChatSessionRepository.findById(sessionId).orElse(null);
        if (session == null) {
            return null;
        }
        session.setTitle(title);
        session.setLastMessageAt(new Date());
        return aiChatSessionRepository.save(session);
    }

    /**
     * 删除单个会话及其全部消息（旧 DELETE /chat/history 只删会话行，消息成为孤儿行，此处一并清理）。
     *
     * @return 会话不存在返回 false
     */
    @Transactional
    public boolean deleteChatSession(Long sessionId) {
        AiChatSession session = aiChatSessionRepository.findById(sessionId).orElse(null);
        if (session == null) {
            return false;
        }
        aiChatMessageRepository.deleteBySessionId(sessionId);
        aiChatSessionRepository.deleteById(sessionId);
        long pid = scopeId(session.getProjectId());
        if (pid > 0 && session.getScene() != null) {
            runtimeCache.getConversationIds().remove(
                    AiAuditRuntimeCacheService.projectConvKey(pid, session.getScene()));
        }
        return true;
    }

    /**
     * 主聊天多会话解析（替代控制器私有 resolveOrCreateChatSession 的单会话收敛逻辑）：
     * <ul>
     *   <li>newSession=true：强制新建（前端「新建会话」首条消息，标题取自消息）</li>
     *   <li>sessionId 有效且属于该项目+场景：精确路由到该会话；已删除/越权时新建，避免串会话</li>
     *   <li>未传 sessionId（旧调用方）：取最新 active 会话，无则新建——<b>不再归档多余 active</b></li>
     * </ul>
     */
    public AiChatSession resolveChatSession(Long sessionId, boolean newSession, String userIdHint,
                                            Long systemId, Long projectId, String scene,
                                            String titleSeed, String createdBy) {
        if (newSession) {
            return createChatSession(systemId, projectId, scene, titleSeed, createdBy);
        }
        if (sessionId != null && sessionId > 0) {
            AiChatSession found = aiChatSessionRepository.findById(sessionId).orElse(null);
            if (isActiveChatSessionOf(found, projectId, scene)) {
                warmMemoryCache(scopeId(found.getProjectId()), found.getScene(), found.getConversationId());
                return found;
            }
            return createChatSession(systemId, projectId, scene, titleSeed, createdBy);
        }
        return resolveLatestActiveOrCreate(userIdHint, systemId, projectId, scene);
    }

    /** 单会话时代的兼容路径：最新 active 优先（有 conversationId 者优先），其余保持 active 不再归档 */
    private AiChatSession resolveLatestActiveOrCreate(String userIdHint, Long systemId, Long projectId, String scene) {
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
            if (!scopedUserId.equals(primary.getUserId())) {
                primary.setUserId(scopedUserId);
                aiChatSessionRepository.save(primary);
            }
            warmMemoryCache(pid, scene, primary.getConversationId());
            return primary;
        }
        AiChatSession created = createChatSession(systemId, projectId, scene, null, null);
        // 无项目（pid=0）聊天沿旧口径：会话 user 记前端 userId，而非 anonymous
        if (pid <= 0 && scopedUserId != null && !scopedUserId.isEmpty() && !"anonymous".equals(scopedUserId)) {
            created.setUserId(scopedUserId);
            return aiChatSessionRepository.save(created);
        }
        return created;
    }

    /** sessionId 路由的合法性：存在、active、场景一致、项目归属一致（projectId 缺省时仅校验前两项） */
    private boolean isActiveChatSessionOf(AiChatSession session, Long projectId, String scene) {
        if (session == null || !"active".equals(session.getStatus())) {
            return false;
        }
        if (scene != null && !scene.equals(session.getScene())) {
            return false;
        }
        return projectId == null || projectId <= 0 || scopeId(projectId) == scopeId(session.getProjectId());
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
