package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * W4/TODO-169 模型层韧性契约：
 * ① ShadowSampleGate：rate=1.0 零漂移全量；确定性采样（同 key 判定稳定）；花费窗触帽跳过；
 * ② 流池有界：上限 = max(8, 2×CPU)、队列有界、拒绝策略为调用线程内联（不再无界增殖）。
 */
class ModelResilienceW4Test {

    // ------------------------------------------------------------------
    // ① 影子采样门
    // ------------------------------------------------------------------

    @Test
    void 采样门_rate等于1_全量允许_零漂移() {
        ShadowSampleGate gate = new ShadowSampleGate(1.0, 200000, 60_000);
        for (long defectId = 1; defectId <= 50; defectId++) {
            assertTrue(gate.allows(defectId, null), "rate=1.0 必须全量（现状）");
        }
        assertTrue(gate.allows(null, 42L), "无 defectId 用会话 id 判定");
    }

    @Test
    void 采样门_rate等于0_全部拒绝() {
        ShadowSampleGate gate = new ShadowSampleGate(0.0, 200000, 60_000);
        assertFalse(gate.allows(1L, null));
        assertFalse(gate.allows(999L, null));
    }

    @Test
    void 采样门_确定性_同key判定稳定_比例近似() {
        ShadowSampleGate gate = new ShadowSampleGate(0.2, Long.MAX_VALUE, 60_000);
        // 同 key 判定稳定（对拍可复现）
        for (int i = 0; i < 10; i++) {
            assertEquals(gate.sampled(12345L, null), gate.sampled(12345L, null));
        }
        // 比例近似：1000 个 key 里命中数应在 0.2 附近（放宽到 ±8%）
        int hits = 0;
        for (long key = 1; key <= 1000; key++) {
            if (gate.sampled(key, null)) {
                hits++;
            }
        }
        assertTrue(hits > 120 && hits < 280, "命中数应在 200±80 附近，实际=" + hits);
    }

    @Test
    void 花费窗_触帽后跳过_主路径口径不受影响() {
        ShadowSampleGate gate = new ShadowSampleGate(1.0, 1000, 60_000);
        assertTrue(gate.allows(1L, null));
        gate.record(600, 500); // 1100 > 1000：触帽
        assertFalse(gate.allows(2L, null), "触帽后本窗跳过影子");
        assertEquals(1100, gate.getTokensInWindow());
    }

    @Test
    void 花费窗_零值与负值记账安全() {
        ShadowSampleGate gate = new ShadowSampleGate(1.0, 100, 60_000);
        gate.record(0, 0);
        gate.record(-5, -5);
        assertEquals(0, gate.getTokensInWindow());
        assertTrue(gate.allows(1L, null));
    }

    // ------------------------------------------------------------------
    // ② 流池有界
    // ------------------------------------------------------------------

    @Test
    void 流池_有界上限与队列() {
        assertTrue(com.codeaudit.code_audit_backend.audit.ai.engine.client.AbstractSseLlmClient
                        .streamPoolMaxThreads() >= 8,
                "上限至少 8");
        assertTrue(com.codeaudit.code_audit_backend.audit.ai.engine.client.AbstractSseLlmClient
                        .streamPoolMaxThreads()
                        <= 2 * Runtime.getRuntime().availableProcessors() + 1,
                "上限不超过 2×CPU（+取整容差）");
        assertTrue(com.codeaudit.code_audit_backend.audit.ai.engine.client.AbstractSseLlmClient
                .streamPoolQueueCapacity() > 0, "队列必须有界");
        assertEquals(4, com.codeaudit.code_audit_backend.audit.ai.engine.client.AbstractSseLlmClient
                .streamPoolCoreThreads());
    }
}
