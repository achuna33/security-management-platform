package com.codeaudit.code_audit_backend.audit.ai;

import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * chat Agent 工具循环的取消注册表：requestId（优先）或 sessionId 置位后，
 * 循环在下一轮轮次边界（ChatAgentEventBridge.onTurnStarted 的取消检查）抛出中断。
 * <p>
 * 内存态（对齐 AiAuditRuntimeCacheService 的会话缓存定位）：单实例部署语义，
 * 重启丢失可接受——最坏情况是循环自然跑完（无轮次边界中断）。
 * 双 key 语义：前端「停止」按钮带 requestId 精确取消当前轮；断连兜底可按 sessionId
 * 取消该会话全部在跑循环。条目在读取命中或循环结束时清理，防泄漏。
 */
@Component
public class ChatAgentCancelRegistry {

    private final Map<String, Boolean> requestIdFlags = new ConcurrentHashMap<String, Boolean>();
    private final Map<String, Boolean> sessionIdFlags = new ConcurrentHashMap<String, Boolean>();

    /** 置取消标志（requestId 与 sessionId 任一非空即可）。 */
    public void cancel(String requestId, String sessionId) {
        if (requestId != null && !requestId.trim().isEmpty()) {
            requestIdFlags.put(requestId.trim(), Boolean.TRUE);
        }
        if (sessionId != null && !sessionId.trim().isEmpty()) {
            sessionIdFlags.put(sessionId.trim(), Boolean.TRUE);
        }
    }

    /** 轮次边界检查：已置位返回 true（调用方应抛出中断异常）。 */
    public boolean isCancelled(String requestId, String sessionId) {
        if (requestId != null && Boolean.TRUE.equals(requestIdFlags.get(requestId.trim()))) {
            return true;
        }
        return sessionId != null && Boolean.TRUE.equals(sessionIdFlags.get(sessionId.trim()));
    }

    /** 循环结束清理（幂等）。 */
    public void finish(String requestId, String sessionId) {
        if (requestId != null) {
            requestIdFlags.remove(requestId.trim());
        }
        if (sessionId != null) {
            sessionIdFlags.remove(sessionId.trim());
        }
    }
}
