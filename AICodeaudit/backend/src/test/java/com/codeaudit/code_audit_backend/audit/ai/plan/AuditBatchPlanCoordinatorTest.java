package com.codeaudit.code_audit_backend.audit.ai.plan;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanService;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * S6/TODO-074 深接线：批次计划协调器——开关关闭零操作（现状等价）、
 * SAST_ONLY 单元与清单一一对应（守门恒过的构造保证）、处置推进与守门。
 */
class AuditBatchPlanCoordinatorTest {

    /** 在跑登记表是进程级的：用例之间清空，避免上一个用例的协调器替下一个让位。 */
    @BeforeEach
    @AfterEach
    void resetActiveBatches() {
        AuditBatchPlanCoordinator.resetActiveBatchesForTest();
    }

    private static VulnerabilityDTO defect(Long id, String severity) {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setId(id);
        dto.setSeverity(severity);
        return dto;
    }

    @Test
    void 开关关闭_全链路零操作_现状等价() {
        AuditPlanService service = mock(AuditPlanService.class);
        AuditBatchPlanCoordinator coordinator = new AuditBatchPlanCoordinator(
                service, false, "SAST_ONLY", 7L, "defect_audit");
        coordinator.begin(Arrays.asList(defect(1L, "HIGH")));
        coordinator.onDefectDone(1L, false);
        assertTrue(coordinator.gateMissing().isEmpty());
        coordinator.complete();
        verifyNoInteractions(service);
        assertFalse(coordinator.active());
        assertNull(coordinator.planId());
    }

    @Test
    void 服务缺席_自动退化为无计划() {
        AuditBatchPlanCoordinator coordinator = new AuditBatchPlanCoordinator(
                null, true, "SAST_ONLY", 7L, "defect_audit");
        coordinator.begin(Arrays.asList(defect(1L, "LOW")));
        assertTrue(coordinator.gateMissing().isEmpty());
    }

    @Test
    void SAST_ONLY_单元与清单一一对应_处置后守门恒过() {
        AuditPlanService service = mock(AuditPlanService.class);
        org.mockito.Mockito.doReturn(11L).when(service).beginOrMerge(
                org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any());
        when(service.mandatoryMissing(11L)).thenReturn(Collections.<String>emptyList());
        AuditBatchPlanCoordinator coordinator = new AuditBatchPlanCoordinator(
                service, true, "SAST_ONLY", 7L, "defect_audit");

        coordinator.begin(Arrays.asList(defect(1L, "HIGH"), defect(2L, "MEDIUM")));

        // 单元与缺陷 1:1（unitKey=vuln:{id}，全部 mandatory）
        verify(service).beginOrMerge(eq(7L), eq("defect_audit"), eq("SAST_ONLY"),
                org.mockito.ArgumentMatchers.<List<AuditPlanUnit>>argThat(units -> {
                    List<AuditPlanUnit> list = (List<AuditPlanUnit>) units;
                    return list.size() == 2
                            && "vuln:1".equals(list.get(0).getUnitKey())
                            && "vuln:2".equals(list.get(1).getUnitKey())
                            && list.get(0).isMandatory() && list.get(1).isMandatory();
                }), any(), any());

        // 每个派发缺陷处置后推进（skipped 也算处置——INV-1 含跳过留痕）
        coordinator.onDefectDone(1L, false);
        coordinator.onDefectDone(2L, true);
        verify(service).markUnit(11L, "vuln:1", AuditPlanUnit.UnitStatus.AUDITED);
        verify(service).markUnit(11L, "vuln:2", AuditPlanUnit.UnitStatus.SKIPPED);

        // 全处置 → 守门恒空（SAST_ONLY 与现状等价的构造保证）
        assertTrue(coordinator.gateMissing().isEmpty());
        assertTrue(coordinator.active());
        coordinator.complete();
        verify(service).complete(11L);
    }

    @Test
    void 台账三时点_派发终态记账与覆盖报告_失败不推进交守门() {
        AuditPlanService service = mock(AuditPlanService.class);
        when(service.beginOrMerge(anyLong(), anyString(), anyString(), anyList(), org.mockito.ArgumentMatchers.isNull(), org.mockito.ArgumentMatchers.isNull())).thenReturn(11L);
        when(service.mandatoryMissing(11L)).thenReturn(Collections.<String>emptyList());
        AuditBatchPlanCoordinator coordinator = new AuditBatchPlanCoordinator(
                service, true, "SAST_ONLY", 7L, "defect_audit");
        coordinator.begin(Arrays.asList(defect(1L, "HIGH"), defect(2L, "LOW"), defect(3L, "LOW")));

        // 派发时点（三时点之一）
        coordinator.onDefectDispatch(1L);
        coordinator.onDefectDispatch(2L);
        coordinator.onDefectDispatch(3L);

        // 终态：1 审计完成（带成本）、2 跳过、3 失败（不推进计划单元，交守门）
        coordinator.onDefectDone(1L, false, false, 3, 1200L, 4500L, 1200L); // token 级记账
        coordinator.onDefectDone(2L, true, false, 0, 0L, 0, 0);
        coordinator.onDefectDone(3L, false, true, 1, 500L, 800L, 200L);

        // 计划单元：1 AUDITED、2 SKIPPED、3 未推进（守门由 mandatoryMissing 决定）
        verify(service).markUnit(11L, "vuln:1", AuditPlanUnit.UnitStatus.AUDITED);
        verify(service).markUnit(11L, "vuln:2", AuditPlanUnit.UnitStatus.SKIPPED);
        verify(service, never()).markUnit(eq(11L), eq("vuln:3"), any());

        java.util.Map<String, Object> report = coordinator.coverageReport();
        // 3 条目全部终态（失败记 ENGINE_ERROR 非强制路径或保持非终态由守门对账）
        org.junit.jupiter.api.Assertions.assertTrue(report.containsKey("coverageRate"));
        org.junit.jupiter.api.Assertions.assertTrue(report.containsKey("skipReasons"));
        org.junit.jupiter.api.Assertions.assertTrue(report.containsKey("cost"));
        @SuppressWarnings("unchecked")
        java.util.Map<String, Long> cost = (java.util.Map<String, Long>) report.get("cost");
        org.junit.jupiter.api.Assertions.assertEquals(Long.valueOf(3L), cost.get("llmCalls"));
        org.junit.jupiter.api.Assertions.assertEquals(Long.valueOf(1200L), cost.get("durationMs"));
        // S7 token 级成本：真值非零占位
        org.junit.jupiter.api.Assertions.assertEquals(Long.valueOf(4500L), cost.get("tokensIn"));   // 仅缺陷 1（失败单元不进 SKIPPED 统计）
        org.junit.jupiter.api.Assertions.assertEquals(Long.valueOf(1200L), cost.get("tokensOut"));
    }

    @Test
    void 台账_开关关闭零记账() {
        AuditBatchPlanCoordinator coordinator = new AuditBatchPlanCoordinator(
                mock(AuditPlanService.class), false, "SAST_ONLY", 7L, "defect_audit");
        coordinator.onDefectDispatch(1L);
        coordinator.onDefectDone(1L, false, false, 2, 100L);
        java.util.Map<String, Object> report = coordinator.coverageReport();
        org.junit.jupiter.api.Assertions.assertEquals(0.0,
                (Double) report.get("coverageRate"), 1e-9); // 无条目：报告为空态不炸
    }

    @Test
    void 守门缺额透传_查询异常不得伪装通过() {
        AuditPlanService service = mock(AuditPlanService.class);
        when(service.beginOrMerge(anyLong(), anyString(), anyString(), anyList(), org.mockito.ArgumentMatchers.isNull(), org.mockito.ArgumentMatchers.isNull())).thenReturn(11L);
        when(service.mandatoryMissing(11L)).thenReturn(Arrays.asList("vuln:3", "vuln:4"));
        AuditBatchPlanCoordinator coordinator = new AuditBatchPlanCoordinator(
                service, true, "SAST_ONLY", 7L, "defect_audit");
        coordinator.begin(Collections.singletonList(defect(1L, "HIGH")));
        assertEquals(Arrays.asList("vuln:3", "vuln:4"), coordinator.gateMissing());

        when(service.mandatoryMissing(11L)).thenThrow(new RuntimeException("db down"));
        assertEquals(Collections.singletonList("GATE_UNKNOWN"), coordinator.gateMissing());
        // begin 失败：退化为无计划，后续零操作
        AuditPlanService failing = mock(AuditPlanService.class);
        when(failing.beginOrMerge(anyLong(), anyString(), anyString(), anyList()))
                ;
        AuditBatchPlanCoordinator degraded = new AuditBatchPlanCoordinator(
                failing, true, "SAST_ONLY", 7L, "defect_audit");
        degraded.begin(Collections.singletonList(defect(1L, "HIGH")));
        assertFalse(degraded.active());
        verify(failing, never()).markUnit(anyLong(), anyString(), org.mockito.ArgumentMatchers.any());
    }

    @Test
    void LLM_发现分类为非必选单元_派发清单不变() {
        // TODO-161/A3：discoverySource=LLM 的巡检行 → LLM_FINDING（非 mandatory）；
        // SAST/HYBRID/空 → SAST_FINDING（mandatory，INV-1 义务不稀释——HYBRID 主行承载 SAST 证据锚点）
        AuditPlanService service = mock(AuditPlanService.class);
        when(service.beginOrMerge(anyLong(), anyString(), anyString(), anyList(),
                org.mockito.ArgumentMatchers.isNull(), org.mockito.ArgumentMatchers.isNull())).thenReturn(11L);
        AuditBatchPlanCoordinator coordinator = new AuditBatchPlanCoordinator(
                service, true, "SAST_ONLY", 7L, "defect_audit");

        VulnerabilityDTO sast = defect(1L, "HIGH");                        // 空 source → SAST
        VulnerabilityDTO llm = defect(2L, "MEDIUM");
        llm.setDiscoverySource("LLM");
        VulnerabilityDTO hybrid = defect(3L, "HIGH");
        hybrid.setDiscoverySource("HYBRID");
        VulnerabilityDTO legacyBlank = defect(4L, "LOW");
        legacyBlank.setDiscoverySource(" ");
        coordinator.begin(Arrays.asList(sast, llm, hybrid, legacyBlank));

        verify(service).beginOrMerge(eq(7L), eq("defect_audit"), eq("SAST_ONLY"),
                org.mockito.ArgumentMatchers.<List<AuditPlanUnit>>argThat(units -> {
                    List<AuditPlanUnit> list = (List<AuditPlanUnit>) units;
                    return list.size() == 4
                            // 1:1 覆盖全部候选（派发清单不变，等价性不受影响）
                            && "vuln:1".equals(list.get(0).getUnitKey())
                            && "vuln:2".equals(list.get(1).getUnitKey())
                            && "vuln:3".equals(list.get(2).getUnitKey())
                            && "vuln:4".equals(list.get(3).getUnitKey())
                            // 分类：LLM 行非必选；SAST/HYBRID/空白行必选
                            && !list.get(1).isMandatory()
                            && list.get(1).getOrigins().contains(AuditPlanOrigin.LLM_FINDING)
                            && list.get(0).isMandatory() && list.get(2).isMandatory()
                            && list.get(3).isMandatory()
                            && list.get(2).getOrigins().contains(AuditPlanOrigin.SAST_FINDING);
                }), any(), any());

        // LLM 单元处置照样推进（skipped 也算处置）——台账可见
        coordinator.onDefectDone(2L, false);
        verify(service).markUnit(11L, "vuln:2", AuditPlanUnit.UnitStatus.AUDITED);
    }

    // ---- 并发审计共用计划：先结束的一方不替还在跑的一方挨守门 ----

    /** 两个协调器挂在同一份计划 11 上：batch=批次（缺陷 1-3），named=点名审计（缺陷 9）。 */
    private static AuditPlanService sharedPlanService() {
        AuditPlanService service = mock(AuditPlanService.class);
        when(service.beginOrMerge(anyLong(), anyString(), anyString(), anyList(),
                org.mockito.ArgumentMatchers.isNull(), org.mockito.ArgumentMatchers.isNull())).thenReturn(11L);
        return service;
    }

    @Test
    void 并发批次_先结束的只守自己的单元_最后结束的收口计划() {
        AuditPlanService service = sharedPlanService();
        // 计划缺处置：2、3 是 batch 还在跑的；77 是更早的批次留下的债，眼下没有人在跑它
        when(service.mandatoryMissing(11L)).thenReturn(Arrays.asList("vuln:2", "vuln:3", "vuln:77"));
        AuditBatchPlanCoordinator batch = new AuditBatchPlanCoordinator(
                service, true, "SAST_ONLY", 7L, "defect_audit");
        AuditBatchPlanCoordinator named = new AuditBatchPlanCoordinator(
                service, true, "SAST_ONLY", 7L, "defect_audit");
        batch.begin(Arrays.asList(defect(1L, "HIGH"), defect(2L, "HIGH"), defect(3L, "LOW")));
        named.begin(Collections.singletonList(defect(9L, "LOW")));

        // named 先结束：2、3 归 batch 管，不计入它的缺处置；没人认领的 77 照常暴露
        assertEquals(Collections.singletonList("vuln:77"), named.gateMissing());
        // batch 自己的单元从不排除；77 也不是别人在跑的
        assertEquals(Arrays.asList("vuln:2", "vuln:3", "vuln:77"), batch.gateMissing());

        // 计划上还有 batch 在跑：named 不收口（否则会把一份还有未完成必检项的计划标成完结）
        named.complete();
        verify(service, never()).complete(anyLong());

        // batch 最后结束：计划无缺处置 → 收口
        when(service.mandatoryMissing(11L)).thenReturn(Collections.<String>emptyList());
        assertEquals(Collections.emptyList(), batch.gateMissing());
        batch.complete();
        verify(service).complete(11L);
    }

    @Test
    void 清单交集_谁的清单里有谁负责() {
        AuditPlanService service = sharedPlanService();
        // 缺陷 1 同时在两个清单里（batch 把正被点名审计的它按「处理中」跳过，但它仍在 batch 清单里）
        when(service.mandatoryMissing(11L)).thenReturn(Collections.singletonList("vuln:1"));
        AuditBatchPlanCoordinator batch = new AuditBatchPlanCoordinator(
                service, true, "SAST_ONLY", 7L, "defect_audit");
        AuditBatchPlanCoordinator named = new AuditBatchPlanCoordinator(
                service, true, "SAST_ONLY", 7L, "defect_audit");
        batch.begin(Arrays.asList(defect(1L, "HIGH"), defect(2L, "HIGH")));
        named.begin(Collections.singletonList(defect(1L, "HIGH")));

        // 本批清单里的单元不排除：两边都能看到 1 未完成（点名审计失败时，批次报告照常暴露这笔债）
        assertEquals(Collections.singletonList("vuln:1"), named.gateMissing());
        assertEquals(Collections.singletonList("vuln:1"), batch.gateMissing());
    }

    @Test
    void 撤销登记_批次结束后别的批次恢复整份计划守门() {
        AuditPlanService service = sharedPlanService();
        when(service.mandatoryMissing(11L)).thenReturn(Collections.singletonList("vuln:9"));
        AuditBatchPlanCoordinator batch = new AuditBatchPlanCoordinator(
                service, true, "SAST_ONLY", 7L, "defect_audit");
        AuditBatchPlanCoordinator named = new AuditBatchPlanCoordinator(
                service, true, "SAST_ONLY", 7L, "defect_audit");
        batch.begin(Arrays.asList(defect(1L, "HIGH")));
        named.begin(Collections.singletonList(defect(9L, "LOW")));

        named.release();
        // named 已结束（它没处置完 9）：batch 守门时要看到这笔债，而不是继续替它让位
        assertEquals(Collections.singletonList("vuln:9"), batch.gateMissing());
        // 幂等
        named.release();
        assertEquals(Collections.singletonList("vuln:9"), batch.gateMissing());
    }

    @Test
    void 登记保活超时_持有方失联后不再替它让位() {
        java.util.concurrent.atomic.AtomicLong clock = new java.util.concurrent.atomic.AtomicLong();
        AuditPlanService service = sharedPlanService();
        when(service.mandatoryMissing(11L)).thenReturn(Collections.singletonList("vuln:2"));
        AuditBatchPlanCoordinator other = new AuditBatchPlanCoordinator(
                service, true, "SAST_ONLY", 7L, "defect_audit", clock::get);
        AuditBatchPlanCoordinator mine = new AuditBatchPlanCoordinator(
                service, true, "SAST_ONLY", 7L, "defect_audit", clock::get);
        other.begin(Arrays.asList(defect(1L, "HIGH"), defect(2L, "HIGH")));

        // 保活窗口内（且有单元活动）：other 在跑，2 不计入 mine 的缺处置
        clock.set(AuditBatchPlanCoordinator.ACTIVE_STALE_NANOS - 1);
        other.onDefectDispatch(2L);
        mine.begin(Collections.singletonList(defect(9L, "LOW")));
        assertEquals(Collections.emptyList(), mine.gateMissing());

        // 超过保活窗口没有任何活动：按持有方已异常退出处理
        clock.set(clock.get() + AuditBatchPlanCoordinator.ACTIVE_STALE_NANOS + 1);
        assertEquals(Collections.singletonList("vuln:2"), mine.gateMissing());
        // 也不再因为「计划上还有别的批次」而放弃收口
        mine.complete();
        verify(service).complete(11L);
    }

    @Test
    void scope单元派发后也算本批的() {
        AuditPlanService service = sharedPlanService();
        when(service.mandatoryMissing(11L)).thenReturn(Arrays.asList("entrypoint:app/index.php", "vuln:5"));
        AuditBatchPlanCoordinator batch = new AuditBatchPlanCoordinator(
                service, true, "STRUCTURED", 7L, "defect_audit");
        AuditBatchPlanCoordinator named = new AuditBatchPlanCoordinator(
                service, true, "SAST_ONLY", 7L, "defect_audit");
        batch.begin(Collections.singletonList(defect(1L, "HIGH")));
        named.begin(Collections.singletonList(defect(9L, "LOW")));

        // 派发前：scope 单元没人认领，照常计入 named 的缺处置
        assertEquals(Arrays.asList("entrypoint:app/index.php", "vuln:5"), named.gateMissing());
        // batch 派发了它：named 不再替 batch 挨这条
        batch.onScopeDispatch("entrypoint:app/index.php");
        assertEquals(Collections.singletonList("vuln:5"), named.gateMissing());
        assertEquals(Arrays.asList("entrypoint:app/index.php", "vuln:5"), batch.gateMissing());
        verify(service, times(1)).markUnit(11L, "entrypoint:app/index.php", AuditPlanUnit.UnitStatus.DISPATCHED);
    }
}
