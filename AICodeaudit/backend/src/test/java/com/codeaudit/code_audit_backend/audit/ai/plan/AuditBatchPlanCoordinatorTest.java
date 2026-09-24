package com.codeaudit.code_audit_backend.audit.ai.plan;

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
        when(service.beginOrMerge(eq(7L), eq("defect_audit"), eq("SAST_ONLY"), anyList()))
                .thenReturn(11L);
        when(service.mandatoryMissing(11L)).thenReturn(Collections.<String>emptyList());
        AuditBatchPlanCoordinator coordinator = new AuditBatchPlanCoordinator(
                service, true, "SAST_ONLY", 7L, "defect_audit");

        coordinator.begin(Arrays.asList(defect(1L, "HIGH"), defect(2L, "MEDIUM")));

        // 单元与缺陷 1:1（unitKey=vuln:{id}，全部 mandatory）
        verify(service).beginOrMerge(eq(7L), eq("defect_audit"), eq("SAST_ONLY"),
                org.mockito.ArgumentMatchers.argThat(units -> {
                    List<AuditPlanUnit> list = (List<AuditPlanUnit>) units;
                    return list.size() == 2
                            && "vuln:1".equals(list.get(0).getUnitKey())
                            && "vuln:2".equals(list.get(1).getUnitKey())
                            && list.get(0).isMandatory() && list.get(1).isMandatory();
                }));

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
    void 守门缺额透传_异常放行() {
        AuditPlanService service = mock(AuditPlanService.class);
        when(service.beginOrMerge(anyLong(), anyString(), anyString(), anyList())).thenReturn(11L);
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
                .thenThrow(new RuntimeException("boom"));
        AuditBatchPlanCoordinator degraded = new AuditBatchPlanCoordinator(
                failing, true, "SAST_ONLY", 7L, "defect_audit");
        degraded.begin(Collections.singletonList(defect(1L, "HIGH")));
        assertFalse(degraded.active());
        verify(failing, never()).markUnit(anyLong(), anyString(), org.mockito.ArgumentMatchers.any());
    }
}
