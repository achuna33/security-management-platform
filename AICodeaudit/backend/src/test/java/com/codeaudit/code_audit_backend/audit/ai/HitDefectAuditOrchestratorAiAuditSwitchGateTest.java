package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 「AI 审计」总开关闸门口径：项目级关闭时仅拒绝整批判定入口；
 * 显式点名缺陷（详情抽屉单条 / 列表多选手动审计）不受此限。
 */
class HitDefectAuditOrchestratorAiAuditSwitchGateTest {

    @Test
    void switchOffRejectsBatchEntriesWithoutExplicitSelection() {
        // 整批入口：扫描后自动派发（PostScanAutoAiAuditListener）与整批 job 均不点名漏洞
        assertTrue(HitDefectAuditOrchestrator.rejectBatchByAiAuditSwitch(
                Boolean.FALSE, Collections.emptySet()));
        assertTrue(HitDefectAuditOrchestrator.rejectBatchByAiAuditSwitch(
                Boolean.FALSE, null));
    }

    @Test
    void switchOffStillAllowsExplicitlySelectedDefects() {
        // 用户点名即明确要 LLM 复核：单条（详情抽屉「开始 AI 审计」）与多选均放行
        assertFalse(HitDefectAuditOrchestrator.rejectBatchByAiAuditSwitch(
                Boolean.FALSE, new HashSet<>(Collections.singletonList(42L))));
        assertFalse(HitDefectAuditOrchestrator.rejectBatchByAiAuditSwitch(
                Boolean.FALSE, new HashSet<>(Arrays.asList(1L, 2L, 3L))));
    }

    @Test
    void switchOnOrNullNeverRejects() {
        // 缺省 null 按开启语义（与 DTO 归一化 !FALSE.equals 口径一致）
        assertFalse(HitDefectAuditOrchestrator.rejectBatchByAiAuditSwitch(
                Boolean.TRUE, Collections.emptySet()));
        assertFalse(HitDefectAuditOrchestrator.rejectBatchByAiAuditSwitch(
                null, Collections.emptySet()));
        assertFalse(HitDefectAuditOrchestrator.rejectBatchByAiAuditSwitch(
                Boolean.TRUE, new HashSet<>(Collections.singletonList(7L))));
    }

    @Test
    void selectionNormalizingToEmptyFallsBackToBatchSemantics() {
        // 点名了但全是非法 id（null/≤0）——归一化后为空集，按整批口径拒绝
        assertTrue(HitDefectAuditOrchestrator.rejectBatchByAiAuditSwitch(
                Boolean.FALSE, HitDefectAuditOrchestrator.normalizeDefectIds(
                        Arrays.asList(null, 0L, -1L))));
        // 合法 id 混入非法 id：仍算显式点名
        assertFalse(HitDefectAuditOrchestrator.rejectBatchByAiAuditSwitch(
                Boolean.FALSE, HitDefectAuditOrchestrator.normalizeDefectIds(
                        Arrays.asList(null, 0L, 9L))));
    }
}
