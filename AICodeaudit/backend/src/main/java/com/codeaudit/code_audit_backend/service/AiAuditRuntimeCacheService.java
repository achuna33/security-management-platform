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

    private final Map<String, List<Map<String, Object>>> responseQueue = new ConcurrentHashMap<>();
    private final Map<String, Boolean> processingFlags = new ConcurrentHashMap<>();
    private final Map<String, ConvEntry> conversationIds = new ConcurrentHashMap<>();
    private final Map<String, Long> inFlightChatRequests = new ConcurrentHashMap<>();
    private final Map<String, Long> recentChatRequests = new ConcurrentHashMap<>();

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

    public static boolean isDefectAuditScene(String scene) {
        return scene != null
                && (SCENE_DEFECT_AUDIT.equals(scene) || scene.startsWith(SCENE_DEFECT_AUDIT_PREFIX));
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
            }
        }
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
