package com.codeaudit.code_audit_backend.analysis.plan;

import com.codeaudit.code_audit_backend.model.AuditPlanEntity;
import com.codeaudit.code_audit_backend.model.AuditPlanUnitEntity;
import com.codeaudit.code_audit_backend.repository.AuditPlanRepository;
import com.codeaudit.code_audit_backend.repository.AuditPlanUnitRepository;
import com.codeaudit.code_audit_backend.service.Neo4jService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * S6/TODO-074 深接线：计划持久化与 loadOrMerge 语义、单元状态推进、INV-1 批末守门。
 */
class AuditPlanServiceTest {

    private AuditPlanRepository planRepository;
    private AuditPlanUnitRepository unitRepository;
    private AuditPlanService service;

    @BeforeEach
    void setUp() {
        planRepository = mock(AuditPlanRepository.class);
        unitRepository = mock(AuditPlanUnitRepository.class);
        service = new AuditPlanService(planRepository, unitRepository, new ObjectMapper(), null, null, null);
        when(planRepository.save(any(AuditPlanEntity.class)))
                .thenAnswer(inv -> {
                    AuditPlanEntity entity = inv.getArgument(0);
                    if (entity.getId() == null) {
                        entity.setId(1L);
                    }
                    return entity;
                });
        when(unitRepository.save(any(AuditPlanUnitEntity.class)))
                .thenAnswer(inv -> inv.getArgument(0));
    }

    private static AuditPlanUnit sastUnit(String key) {
        return AuditPlanUnit.of(key, AuditPlanOrigin.SAST_FINDING, 0.9,
                Collections.singletonList("finding:" + key));
    }

    @Test
    void 新建计划_SAST_ONLY单元与缺陷清单一一对应() {
        when(planRepository.findFirstByProjectIdAndSceneAndStatusOrderByIdDesc(7L, "defect_audit", "RUNNING"))
                .thenReturn(Optional.empty());

        Long planId = service.beginOrMerge(7L, "defect_audit", AuditPlanService.MODE_SAST_ONLY,
                Arrays.asList(sastUnit("vuln:1"), sastUnit("vuln:2")));

        assertEquals(Long.valueOf(1L), planId);
        // 两个 SAST 单元全部落库且 mandatory
        ArgumentCaptor<AuditPlanUnitEntity> unitCaptor = ArgumentCaptor.forClass(AuditPlanUnitEntity.class);
        verify(unitRepository, times(2)).save(unitCaptor.capture());
        for (AuditPlanUnitEntity unit : unitCaptor.getAllValues()) {
            assertTrue(unit.isMandatory());
            assertEquals("PENDING", unit.getStatus());
            assertTrue(unit.getOrigins().contains("SAST_FINDING"));
        }
        // STRUCTURED 才查 EntryPoint 源（无 Neo4j 时该源为空）——SAST_ONLY 不触发
        verify(planRepository).save(any(AuditPlanEntity.class));
    }

    @Test
    void loadOrMerge_未完结计划增量合并且保留既有状态() {
        AuditPlanEntity running = new AuditPlanEntity();
        running.setId(9L);
        running.setProjectId(7L);
        running.setScene("defect_audit");
        running.setMode("SAST_ONLY");
        running.setStatus("RUNNING");
        when(planRepository.findFirstByProjectIdAndSceneAndStatusOrderByIdDesc(7L, "defect_audit", "RUNNING"))
                .thenReturn(Optional.of(running));
        AuditPlanUnitEntity existingUnit = new AuditPlanUnitEntity();
        existingUnit.setPlanId(9L);
        existingUnit.setUnitKey("vuln:1");
        existingUnit.setOrigins("SAST_FINDING");
        existingUnit.setMandatory(true);
        existingUnit.setStatus("AUDITED"); // 既有处置状态
        when(unitRepository.findByPlanIdAndUnitKey(9L, "vuln:1")).thenReturn(Optional.of(existingUnit));
        when(unitRepository.findByPlanIdAndUnitKey(9L, "vuln:2")).thenReturn(Optional.empty());

        Long planId = service.beginOrMerge(7L, "defect_audit", AuditPlanService.MODE_SAST_ONLY,
                Arrays.asList(sastUnit("vuln:1"), sastUnit("vuln:2")));

        assertEquals(Long.valueOf(9L), planId); // 沿用未完结计划
        // 既有单元保留 AUDITED 状态（不清零）；新单元 vuln:2 写入 PENDING
        assertEquals("AUDITED", existingUnit.getStatus());
        ArgumentCaptor<AuditPlanUnitEntity> unitCaptor = ArgumentCaptor.forClass(AuditPlanUnitEntity.class);
        verify(unitRepository, times(2)).save(unitCaptor.capture());
        boolean newUnitSaved = false;
        for (AuditPlanUnitEntity unit : unitCaptor.getAllValues()) {
            if ("vuln:2".equals(unit.getUnitKey())) {
                newUnitSaved = true;
                assertEquals("PENDING", unit.getStatus());
            }
        }
        assertTrue(newUnitSaved, "新 mandatory 单元必须增量并入");
    }

    @Test
    void INV1守门_缺处置清单与比率_状态推进后清空() {
        when(unitRepository.findByPlanIdAndMandatoryTrue(1L)).thenReturn(Arrays.asList(
                unit("vuln:1", "AUDITED"),
                unit("vuln:2", "PENDING"),
                unit("vuln:3", "DISPATCHED")));
        // PENDING 与 DISPATCHED（非终态）均算缺处置——「派发无终态」不可证伪为已审
        List<String> missing = service.mandatoryMissing(1L);
        assertEquals(Arrays.asList("vuln:2", "vuln:3"), missing);
        assertEquals(1.0 / 3, service.mandatoryDispositionRate(1L), 1e-9);

        // 推进状态后守门通过
        when(unitRepository.findByPlanIdAndMandatoryTrue(1L)).thenReturn(Arrays.asList(
                unit("vuln:1", "AUDITED"), unit("vuln:2", "SKIPPED"), unit("vuln:3", "AUDITED")));
        assertTrue(service.mandatoryMissing(1L).isEmpty());
        assertEquals(1.0, service.mandatoryDispositionRate(1L), 1e-9);
        // 空计划：守门恒过
        when(unitRepository.findByPlanIdAndMandatoryTrue(2L))
                .thenReturn(Collections.<AuditPlanUnitEntity>emptyList());
        assertTrue(service.mandatoryMissing(2L).isEmpty());
        verify(planRepository, never()).findById(any(Long.class));
    }

    private static AuditPlanUnitEntity unit(String key, String status) {
        AuditPlanUnitEntity entity = new AuditPlanUnitEntity();
        entity.setPlanId(1L);
        entity.setUnitKey(key);
        entity.setMandatory(true);
        entity.setStatus(status);
        return entity;
    }

    @Test
    void markUnit_按计划与单元键推进() {
        AuditPlanUnitEntity entity = unit("vuln:1", "PENDING");
        when(unitRepository.findByPlanIdAndUnitKey(1L, "vuln:1")).thenReturn(Optional.of(entity));
        service.markUnit(1L, "vuln:1", AuditPlanUnit.UnitStatus.AUDITED);
        assertEquals("AUDITED", entity.getStatus());
        verify(unitRepository).save(entity);
        // 计划/键缺失：零操作不抛
        service.markUnit(null, "vuln:1", AuditPlanUnit.UnitStatus.AUDITED);
        service.markUnit(1L, null, AuditPlanUnit.UnitStatus.AUDITED);
    }

    /**
     * 2026-12-04（批次 #229 实例）：INV-1 债务清单——未完结计划中滞留非终态的
     * mandatory vuln 单元解析为缺陷 ID；已处置/非 vuln 键排除；无运行中计划返回空。
     */
    @Test
    void pendingMandatoryVulnDefectIds_只回收滞留非终态的vuln单元() {
        AuditPlanEntity running = new AuditPlanEntity();
        running.setId(1L);
        running.setProjectId(7L);
        running.setScene("defect_audit");
        running.setStatus(AuditPlanService.STATUS_RUNNING);
        when(planRepository.findFirstByProjectIdAndSceneAndStatusOrderByIdDesc(7L, "defect_audit", "RUNNING"))
                .thenReturn(Optional.of(running));
        when(unitRepository.findByPlanIdAndMandatoryTrue(1L)).thenReturn(Arrays.asList(
                unit("vuln:161804", "PENDING"),
                unit("vuln:161805", "DISPATCHED"),
                unit("vuln:161806", "AUDITED"),   // 已处置：不回收
                unit("vuln:161807", "SKIPPED"),   // 跳过留痕：不回收
                unit("ep:LoginController#login", "PENDING"))); // scope 通道键：不参与候选补录

        assertEquals(Arrays.asList(161804L, 161805L),
                service.pendingMandatoryVulnDefectIds(7L, "defect_audit"));

        // 无运行中计划：空清单（不是失败）
        when(planRepository.findFirstByProjectIdAndSceneAndStatusOrderByIdDesc(8L, "defect_audit", "RUNNING"))
                .thenReturn(Optional.empty());
        assertTrue(service.pendingMandatoryVulnDefectIds(8L, "defect_audit").isEmpty());
    }

    @Test
    void S7_depth由RiskScorePolicy落库_mandatory恒DEEP低分SAMPLE() {
        when(planRepository.findFirstByProjectIdAndSceneAndStatusOrderByIdDesc(7L, "defect_audit", "RUNNING"))
                .thenReturn(Optional.empty());
        // 非 mandatory 低分单元 → SAMPLE；mandatory（SAST）→ DEEP；diff → DIFF_ONLY
        AuditPlanUnit lowRisk = AuditPlanUnit.of("u-low", AuditPlanOrigin.HIGH_RISK_HEURISTIC, 0.1, null);
        AuditPlanUnit diffUnit = AuditPlanUnit.of("u-diff", AuditPlanOrigin.INCREMENTAL_DIFF, 0.9, null);
        service.beginOrMerge(7L, "defect_audit", "STRUCTURED",
                java.util.Arrays.asList(sastUnit("vuln:1"), lowRisk, diffUnit));
        org.mockito.ArgumentCaptor<AuditPlanUnitEntity> captor =
                org.mockito.ArgumentCaptor.forClass(AuditPlanUnitEntity.class);
        verify(unitRepository, org.mockito.Mockito.times(3)).save(captor.capture());
        java.util.Map<String, String> depths = new java.util.HashMap<String, String>();
        for (AuditPlanUnitEntity unit : captor.getAllValues()) {
            depths.put(unit.getUnitKey(), unit.getDepth());
        }
        org.junit.jupiter.api.Assertions.assertEquals("DEEP", depths.get("vuln:1")); // mandatory 恒 DEEP
        org.junit.jupiter.api.Assertions.assertEquals("SAMPLE", depths.get("u-low")); // 低分
        org.junit.jupiter.api.Assertions.assertEquals("DIFF_ONLY", depths.get("u-diff")); // 增量
    }

    @Test
    void STRUCTURED模式_ENTRYPOINT源无图时为空_不炸() {
        when(planRepository.findFirstByProjectIdAndSceneAndStatusOrderByIdDesc(any(), anyString(), anyString()))
                .thenReturn(Optional.empty());
        Long planId = service.beginOrMerge(7L, "defect_audit", AuditPlanService.MODE_STRUCTURED,
                Collections.singletonList(sastUnit("vuln:1")));
        assertEquals(Long.valueOf(1L), planId); // 无 Neo4j：ENTRYPOINT 源空，SAST 单元照常
    }

    /** scope 通道（WI-4）：非 SAST 待派发单元——ENTRYPOINT 优先、mandatory/已处置/纯 LLM 排除、上限截取。 */
    @Test
    void pendingScopeUnits_排序过滤与上限() {
        AuditPlanUnitEntity entrypoint = new AuditPlanUnitEntity();
        entrypoint.setUnitKey("ep:1");
        entrypoint.setOrigins("ENTRYPOINT");
        entrypoint.setMandatory(false);
        entrypoint.setStatus("PENDING");
        AuditPlanUnitEntity highRisk = new AuditPlanUnitEntity();
        highRisk.setUnitKey("hr:1");
        highRisk.setOrigins("HIGH_RISK_HEURISTIC");
        highRisk.setMandatory(false);
        highRisk.setStatus("PENDING");
        AuditPlanUnitEntity diff = new AuditPlanUnitEntity();
        diff.setUnitKey("diff:1");
        diff.setOrigins("INCREMENTAL_DIFF");
        diff.setMandatory(false);
        diff.setStatus("PENDING");
        AuditPlanUnitEntity llmOnly = new AuditPlanUnitEntity();
        llmOnly.setUnitKey("llm:1");
        llmOnly.setOrigins("LLM_FINDING");
        llmOnly.setMandatory(false);
        llmOnly.setStatus("PENDING");
        AuditPlanUnitEntity mandatorySast = new AuditPlanUnitEntity();
        mandatorySast.setUnitKey("vuln:1");
        mandatorySast.setOrigins("SAST_FINDING");
        mandatorySast.setMandatory(true);
        mandatorySast.setStatus("PENDING");
        AuditPlanUnitEntity audited = new AuditPlanUnitEntity();
        audited.setUnitKey("hr:0");
        audited.setOrigins("HIGH_RISK_HEURISTIC");
        audited.setMandatory(false);
        audited.setStatus("AUDITED");
        when(unitRepository.findByPlanIdOrderByIdAsc(1L))
                .thenReturn(Arrays.asList(mandatorySast, audited, diff, llmOnly, highRisk, entrypoint));

        List<AuditPlanUnitEntity> scope = service.pendingScopeUnits(1L, 2);

        assertEquals(Arrays.asList("ep:1", "hr:1"),
                Arrays.asList(scope.get(0).getUnitKey(), scope.get(1).getUnitKey()));
        // limit 放宽时 DIFF 单元排第三；纯 LLM/mandatory/已处置永不入选
        List<AuditPlanUnitEntity> all = service.pendingScopeUnits(1L, 10);
        assertEquals(3, all.size());
        assertEquals("diff:1", all.get(2).getUnitKey());
    }

    /**
     * INV-P6（TODO-227 / W3）：审计计划里的 ENTRYPOINT 单元必须 100% 属于本项目。
     * 图里同时存在多个项目的入口时，为项目 7 建的计划不得混入项目 9 的入口。
     */
    @Test
    void STRUCTURED模式_ENTRYPOINT单元只取本项目_不混入其他项目入口() {
        Neo4jService graph = mock(Neo4jService.class);
        AuditPlanService withGraph = new AuditPlanService(planRepository, unitRepository,
                new ObjectMapper(), graph, null, null);
        // 多项目图夹具：带 projectId 参数的查询按项目过滤，无参查询返回全图
        Map<String, Object> mine = new HashMap<String, Object>();
        mine.put("methodKey", "proj7.OrderController#detail");
        mine.put("logicalId", "proj7.OrderController#detail");
        mine.put("type", "http");
        Map<String, Object> theirs = new HashMap<String, Object>();
        theirs.put("methodKey", "proj9.OtherController#run");
        theirs.put("logicalId", "proj9.OtherController#run");
        theirs.put("type", "http");
        when(graph.executeQuery(anyString())).thenReturn(Arrays.asList(mine, theirs));
        when(graph.executeQuery(anyString(), anyMap())).thenAnswer(invocation -> {
            Map<String, Object> params = invocation.getArgument(1);
            Object projectId = params == null ? null : params.get("projectId");
            if (Long.valueOf(7L).equals(projectId)) {
                return Collections.singletonList(mine);
            }
            return Long.valueOf(9L).equals(projectId)
                    ? Collections.singletonList(theirs) : Collections.<Map<String, Object>>emptyList();
        });
        when(planRepository.findFirstByProjectIdAndSceneAndStatusOrderByIdDesc(any(), anyString(), anyString()))
                .thenReturn(Optional.empty());

        withGraph.beginOrMerge(7L, "defect_audit", AuditPlanService.MODE_STRUCTURED,
                Collections.<AuditPlanUnit>emptyList());

        ArgumentCaptor<AuditPlanUnitEntity> saved = ArgumentCaptor.forClass(AuditPlanUnitEntity.class);
        verify(unitRepository, atLeastOnce()).save(saved.capture());
        assertEquals(Collections.singleton("proj7.OrderController#detail"),
                saved.getAllValues().stream().map(AuditPlanUnitEntity::getUnitKey).collect(Collectors.toSet()),
                "计划只应包含本项目入口单元");
    }
}
