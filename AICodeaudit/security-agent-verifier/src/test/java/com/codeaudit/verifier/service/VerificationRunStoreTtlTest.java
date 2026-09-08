package com.codeaudit.verifier.service;

import com.codeaudit.verifier.model.VerificationRunStatus;
import com.codeaudit.verifier.model.VerifyResult;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/** 本方案 S3-6：终态 TTL 淘汰 + 容量上限（VerificationRunStore 无界 map 治理）。 */
class VerificationRunStoreTtlTest {

    @Test
    void evictExpiredDropsTerminalRunsPastTtl() throws Exception {
        VerificationExecutor executor = null;
        VerificationRunStore store = new VerificationRunStore(executor, 1, 1, 4, 60, 200);
        // 直接注入一条终态记录（不经过真实执行）
        String runId = "run-ttl-1";
        statuses(store).put(runId, new VerificationRunStatus());
        completed(store).put(runId, new VerifyResult());
        terminalAt(store).put(runId, System.currentTimeMillis() - 120_000L);

        store.evictExpired();

        assertNull(terminalAt(store).get(runId));
        assertNull(completed(store).get(runId));
    }

    @Test
    void evictExpiredTrimsToCapacityKeepingNewest() throws Exception {
        VerificationRunStore store = new VerificationRunStore(null, 1, 1, 4, 1800, 2);
        for (int i = 0; i < 4; i++) {
            String runId = "run-cap-" + i;
            statuses(store).put(runId, new VerificationRunStatus());
            completed(store).put(runId, new VerifyResult());
            terminalAt(store).put(runId, System.currentTimeMillis() - (4 - i) * 60_000L);
        }

        store.evictExpired();

        assertEquals(2, terminalAt(store).size());
        assertNull(terminalAt(store).get("run-cap-0"));
        assertNull(terminalAt(store).get("run-cap-1"));
        assertEquals(Boolean.TRUE != null && terminalAt(store).containsKey("run-cap-3"), true);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> statuses(VerificationRunStore store) throws Exception {
        return (Map<String, Object>) field(store, "statuses");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> completed(VerificationRunStore store) throws Exception {
        return (Map<String, Object>) field(store, "completedResults");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> terminalAt(VerificationRunStore store) throws Exception {
        return (Map<String, Object>) field(store, "terminalAt");
    }

    private static Object field(VerificationRunStore store, String name) throws Exception {
        Field declared = VerificationRunStore.class.getDeclaredField(name);
        declared.setAccessible(true);
        return declared.get(store);
    }
}
