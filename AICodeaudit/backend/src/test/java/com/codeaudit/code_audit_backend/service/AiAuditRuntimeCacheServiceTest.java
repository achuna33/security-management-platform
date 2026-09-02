package com.codeaudit.code_audit_backend.service;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 锁定 SSE 会话残留的兜底回收（内存优化阶段 3）。
 *
 * <p>{@code responseQueue} / {@code processingFlags} 原先只在会话正常结束时移除，
 * 客户端异常断开时条目永久驻留——本服务唯一的真实内存泄漏点。
 */
class AiAuditRuntimeCacheServiceTest {

    private static AiAuditRuntimeCacheService newService() {
        return new AiAuditRuntimeCacheService();
    }

    private static void openSession(AiAuditRuntimeCacheService svc, String sessionId) {
        svc.getResponseQueue().put(sessionId, new ArrayList<>());
        svc.getProcessingFlags().put(sessionId, true);
        svc.registerSession(sessionId);
    }

    @Test
    void evictStaleSessions_reclaimsAbandonedSseSessions() throws Exception {
        AiAuditRuntimeCacheService svc = newService();
        openSession(svc, "abandoned");

        assertEquals(1, svc.getResponseQueue().size());
        assertEquals(1, svc.trackedSessionCount());

        Thread.sleep(20L);
        // 阈值取 0 → 所有已注册会话都算超龄
        int removed = svc.evictStaleSessions(0L);

        assertEquals(1, removed, "超龄会话应被回收");
        assertTrue(svc.getResponseQueue().isEmpty(), "responseQueue 应被清空");
        assertTrue(svc.getProcessingFlags().isEmpty(), "processingFlags 应被清空");
        assertEquals(0, svc.trackedSessionCount(), "跟踪表本身不得泄漏");
    }

    @Test
    void evictStaleSessions_keepsFreshSessionsUntouched() {
        AiAuditRuntimeCacheService svc = newService();
        openSession(svc, "in-progress");

        // 阈值 1 小时：刚创建的会话不得被回收（否则会打断进行中的审计）
        int removed = svc.evictStaleSessions(3_600_000L);

        assertEquals(0, removed, "进行中的会话不得被回收");
        assertTrue(svc.getResponseQueue().containsKey("in-progress"));
        assertTrue(svc.getProcessingFlags().containsKey("in-progress"));
        assertEquals(1, svc.trackedSessionCount());
    }

    @Test
    void evictSessionQueues_alsoClearsRegistrationSoTrackerDoesNotLeak() {
        AiAuditRuntimeCacheService svc = newService();
        openSession(svc, "normal-exit");

        // 正常结束路径
        svc.evictSessionQueues(Collections.singletonList("normal-exit"));

        assertTrue(svc.getResponseQueue().isEmpty());
        assertTrue(svc.getProcessingFlags().isEmpty());
        assertEquals(0, svc.trackedSessionCount(),
                "正常结束也必须清掉注册记录，否则跟踪表会缓慢泄漏");
    }

    @Test
    void evictStaleSessions_onlyTouchesExpiredOnes() throws Exception {
        AiAuditRuntimeCacheService svc = newService();
        openSession(svc, "old");
        Thread.sleep(30L);
        long boundary = System.currentTimeMillis();
        Thread.sleep(10L);
        openSession(svc, "new");

        // maxAge 使 "old" 超龄、"new" 未超龄
        long maxAge = System.currentTimeMillis() - boundary;
        int removed = svc.evictStaleSessions(maxAge);

        assertEquals(1, removed);
        assertFalse(svc.getResponseQueue().containsKey("old"), "旧会话应被回收");
        assertTrue(svc.getResponseQueue().containsKey("new"), "新会话应保留");
    }
}
