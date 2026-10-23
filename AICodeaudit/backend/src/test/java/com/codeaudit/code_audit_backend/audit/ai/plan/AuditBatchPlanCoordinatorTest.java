package com.codeaudit.code_audit_backend.audit.ai.plan;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanService;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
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
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * S6/TODO-074 深接线：批次计划协调器——开关关闭零操作（现状等价）、
 * SAST_ONLY 单元与清单一一对应（守门恒过的构造保证）、处置推进与守门。
 */
class AuditBatchPlanCoordinatorTest {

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
    void 守门缺额透传_异常放行() {
        AuditPlanService service = mock(AuditPlanService.class);
        when(service.beginOrMerge(anyLong(), anyString(), anyString(), anyList(), org.mockito.ArgumentMatchers.isNull(), org.mockito.ArgumentMatchers.isNull())).thenReturn(11L);
        when(service.mandatoryMissing(11L)).thenReturn(Arrays.asList("vuln:3", "vuln:4"));
        AuditBatchPlanCoordinator coordinator = new AuditBatchPlanCoordinator(
                service, true, "SAST_ONLY", 7L, "defect_audit");
        coordinator.begin(Collections.singletonList(defect(1L, "HIGH")));
        assertEquals(Arrays.asList("vuln:3", "vuln:4"), coordinator.gateMissing());

        // 服务异常：放行（守门失败不阻塞批次——响亮失败由日志与事件承担）
        when(service.mandatoryMissing(11L)).thenThrow(new RuntimeException("db down"));
        assertTrue(coordinator.gateMissing().isEmpty());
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
}
