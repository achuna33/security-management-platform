package com.codeaudit.code_audit_backend.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * AI 审计运行时内存缓存（conversationId、聊天队列等），供删项目时失效。
 */
@Service
public class AiAuditRuntimeCacheService {

    private static final Logger log = LoggerFactory.getLogger(AiAuditRuntimeCacheService.class);

    public static final String SCENE_AUDIT_CHAT = "audit_chat";
    public static final String SCENE_STREAM_CHAT = "stream_chat";
    public static final String SCENE_DEFECT_AUDIT = "defect_audit";
    /** 单条漏洞 AI 审计的 scene 前缀，完整键为 defect_audit:{vulnerabilityId} */
    public static final String SCENE_DEFECT_AUDIT_PREFIX = "defect_audit:";
    public static final String SCENE_RAG_CHAT = "rag_chat";
    /** RAG 知识库构建 LLM 轮次，与漏洞审计会话隔离 */
    public static final String SCENE_RAG_BUILD = "rag_build";
    /** 批量审计会话的 scene 前缀，完整键为 batch_audit:{jobId}（每个批次一个动态过程会话） */
    public static final String SCENE_BATCH_AUDIT = "batch_audit";
    public static final String SCENE_BATCH_AUDIT_PREFIX = "batch_audit:";

    private final Map<String, List<Map<String, Object>>> responseQueue = new ConcurrentHashMap<>();
    private final Map<String, Boolean> processingFlags = new ConcurrentHashMap<>();
    private final Map<String, ConvEntry> conversationIds = new ConcurrentHashMap<>();
    private final Map<String, Long> inFlightChatRequests = new ConcurrentHashMap<>();
    private final Map<String, Long> recentChatRequests = new ConcurrentHashMap<>();

    /**
     * 会话首次注册时间（内存优化阶段 3）。
     *
     * <p>{@link #responseQueue} / {@link #processingFlags} 原先只在会话「正常结束」的路径上
     * 移除；SSE 客户端异常断开（浏览器关闭、网络中断、进程被杀）时不会走到那些路径，
     * 条目将永久驻留——这是本服务唯一的真实内存泄漏点。
     *
     * <p>此处记录注册时刻，配合 {@link #evictStaleSessions(long)} 提供<b>兜底</b>清理。
     * 兜底阈值取得远大于正常会话时长，因此不会影响任何正在进行的会话。
     */
    private final Map<String, Long> sessionRegisteredAt = new ConcurrentHashMap<>();

    public Map<String, List<Map<String, Object>>> getResponseQueue() {
        return responseQueue;
    }

    public Map<String, Boolean> getProcessingFlags() {
        return processingFlags;
    }

    public Map<String, ConvEntry> getConversationIds() {
        return conversationIds;
    }

    public Map<String, Long> getInFlightChatRequests() {
        return inFlightChatRequests;
    }

    public Map<String, Long> getRecentChatRequests() {
        return recentChatRequests;
    }

    public static String projectConvKey(long projectId, String scene) {
        return "project-" + projectId + "-" + scene;
    }

    /** 单条漏洞独立 Dify 会话 scene（DB 键）；Dify user 仍为 project-{projectId}。 */
    public static String defectAuditScene(Long defectId) {
        if (defectId == null || defectId <= 0) {
            return SCENE_DEFECT_AUDIT;
        }
        return SCENE_DEFECT_AUDIT_PREFIX + defectId;
    }

    /** 单条调用链路径独立 Dify 会话 scene；保留短 hash，避免超过 ai_chat_sessions.scene(50)。 */
    public static String defectAuditPathScene(Long defectId, String pathKeyHash) {
        String base = defectAuditScene(defectId);
        if (pathKeyHash == null || pathKeyHash.trim().isEmpty()) {
            return base;
        }
        String hash = pathKeyHash.trim();
        if (hash.length() > 12) {
            hash = hash.substring(0, 12);
        }
        return base + ":p:" + hash;
    }

    public static boolean isDefectAuditScene(String scene) {
        return scene != null
                && (SCENE_DEFECT_AUDIT.equals(scene) || scene.startsWith(SCENE_DEFECT_AUDIT_PREFIX));
    }

    /** 批量审计动态会话 scene（batch_audit:{jobId}）。 */
    public static String batchAuditScene(Long jobId) {
        return SCENE_BATCH_AUDIT_PREFIX + jobId;
    }

    public static boolean isBatchAuditScene(String scene) {
        return scene != null && scene.startsWith(SCENE_BATCH_AUDIT_PREFIX);
    }

    /**
     * 删除项目后清理该项目相关的内存会话状态。
     */
    public void evictProject(long projectId) {
        if (projectId <= 0) {
            return;
        }
        String convPrefix = "project-" + projectId + "-";
        int convRemoved = 0;
        for (String key : conversationIds.keySet()) {
            if (key != null && key.startsWith(convPrefix)) {
                if (conversationIds.remove(key) != null) {
                    convRemoved++;
                }
            }
        }
        String pidSegment = "|" + projectId + "|";
        inFlightChatRequests.entrySet().removeIf(e -> e.getKey() != null && e.getKey().contains(pidSegment));
        recentChatRequests.entrySet().removeIf(e -> e.getKey() != null && e.getKey().contains(pidSegment));
        log.info("[AiAuditCache] evicted projectId={} conversationKeys={}", projectId, convRemoved);
    }

    public void evictStaleConversationIds(long maxAgeMs) {
        long cutoff = System.currentTimeMillis() - maxAgeMs;
        conversationIds.entrySet().removeIf(e -> e.getValue().createdAt < cutoff);
    }

    public void evictSessionQueues(List<String> sessionIds) {
        if (sessionIds == null) {
            return;
        }
        for (String sessionId : sessionIds) {
            if (sessionId != null) {
                responseQueue.remove(sessionId);
                processingFlags.remove(sessionId);
                sessionRegisteredAt.remove(sessionId);
            }
        }
    }

    /**
     * 注册一个 SSE 会话，记录其创建时刻以便兜底回收（内存优化阶段 3）。
     *
     * <p>调用方在创建 {@code responseQueue} 条目时一并调用；正常结束路径仍照旧
     * 直接 {@code remove}，本记录只在异常断开时发挥作用。
     */
    public void registerSession(String sessionId) {
        if (sessionId != null) {
            sessionRegisteredAt.put(sessionId, System.currentTimeMillis());
        }
    }

    /**
     * 兜底清理超龄会话残留（内存优化阶段 3）。
     *
     * <p>只清理注册时间早于 {@code maxAgeMs} 的会话。阈值应显著大于正常会话时长，
     * 确保不会打断进行中的会话——这里回收的都是客户端已经消失、永远不会再被读取的条目。
     *
     * @return 实际清理的会话数
     */
    public int evictStaleSessions(long maxAgeMs) {
        long cutoff = System.currentTimeMillis() - maxAgeMs;
        int removed = 0;
        for (Map.Entry<String, Long> e : sessionRegisteredAt.entrySet()) {
            Long registeredAt = e.getValue();
            if (registeredAt == null || registeredAt >= cutoff) {
                continue;
            }
            String sessionId = e.getKey();
            sessionRegisteredAt.remove(sessionId);
            responseQueue.remove(sessionId);
            processingFlags.remove(sessionId);
            removed++;
        }
        if (removed > 0) {
            log.info("[AiAuditCache] 兜底清理超龄会话 removed={} remainingQueues={} remainingFlags={}",
                    removed, responseQueue.size(), processingFlags.size());
        }
        return removed;
    }

    /** 仅供测试与观测：当前仍在跟踪的会话数。 */
    public int trackedSessionCount() {
        return sessionRegisteredAt.size();
    }

    public static final class ConvEntry {
        public final String id;
        public final long createdAt;

        public ConvEntry(String id) {
            this.id = id;
            this.createdAt = System.currentTimeMillis();
        }
    }
}
