package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 2026-12 暂停续跑：buildAuditTargets 的 pausedOnly（续跑模式）行为——
 * 只重派挂起（paused）路径行并重置 pending；已审终态路径与无挂起行缺陷不重派；
 * 批次费用熔断桶码（AI_BUDGET_EXCEEDED → BUDGET_EXCEEDED）不落证据缺口兜底桶。
 */
@ExtendWith(MockitoExtension.class)
class HitDefectAuditOrchestratorPausedResumeTest {

    @Mock
    private VulnerabilityService vulnerabilityService;
    @Mock
    private ProjectConfigService projectConfigService;
    @Mock
    private VulnerabilityAuditPathService vulnerabilityAuditPathService;

    private HitDefectAuditOrchestrator orchestrator;

    @BeforeEach
    void setUp() {
        CallChainCodeExtractor extractor = new CallChainCodeExtractor();
        AuditTargetGrouper grouper = new AuditTargetGrouper(extractor);
        orchestrator = new HitDefectAuditOrchestrator(
                vulnerabilityService, projectConfigService, extractor,
                null, null, null, null, null, null, null, null, null, null,
                vulnerabilityAuditPathService, grouper, new PathVerdictDeriver(vulnerabilityAuditPathService),
                null, null, null, null, null, null, null, null, null, null, null);
        ReflectionTestUtils.setField(orchestrator, "pathGroupingEnabled", false);
        ReflectionTestUtils.setField(orchestrator, "pathGroupingMode", "class");
        ReflectionTestUtils.setField(orchestrator, "pathGroupingMaxPathsPerSession", 20);
    }

    @Test
    void resumeModeRedispatchesOnlyPausedPathsAndSkipsFullyAuditedDefects() {
        // 缺陷 101：一条已审（saved）+ 一条挂起（paused）→ 只重派挂起行；
        // 缺陷 102：全部已审（saved）→ 续跑整缺陷跳过
        when(vulnerabilityAuditPathService.materializePaths(any(VulnerabilityDTO.class), eq(false)))
                .thenAnswer(inv -> {
                    VulnerabilityDTO v = inv.getArgument(0);
                    if (Long.valueOf(101L).equals(v.getId())) {
                        return Arrays.asList(path(1L, 101L, "saved"), path(2L, 101L, "paused"));
                    }
                    return Collections.singletonList(path(3L, 102L, "saved"));
                });

        List<HitDefectAuditOrchestrator.AuditTarget> targets = orchestrator.buildAuditTargets(
                Arrays.asList(vuln(101L), vuln(102L)), false, null, null,
                new java.util.HashSet<Long>(), true);

        assertEquals(1, targets.size());
        HitDefectAuditOrchestrator.AuditTarget target = targets.get(0);
        assertEquals(Long.valueOf(101L), target.getVulnerability().getId());
        assertEquals(Long.valueOf(2L), target.getPath().getId());
        // 挂起行重置回 pending 派发；已审终态行不重置、不派发
        verify(vulnerabilityAuditPathService).resetPathForReaudit(2L);
        verify(vulnerabilityAuditPathService, never()).resetPathForReaudit(1L);
        verify(vulnerabilityAuditPathService, never()).resetPathForReaudit(3L);
        // pathCount 保持缺陷全路径口径（前端路径 i/n 展示语义不变）
        assertEquals(2, target.getPathCount());
    }

    @Test
    void budgetTripReasonMapsToDedicatedBucketNotEvidenceGap() {
        // P0 桶码：AI_BUDGET_EXCEEDED 归 BUDGET_EXCEEDED（infra 桶），不得落 EVIDENCE_GAP 兜底
        assertEquals("BUDGET_EXCEEDED", HitDefectAuditOrchestrator.reviewReasonCode(
                "批次 token 预算耗尽（AI_BUDGET_EXCEEDED），未审计目标挂起"));
        assertEquals("BUDGET_EXCEEDED", HitDefectAuditOrchestrator.reviewReasonCode(
                "AI_BUDGET_EXCEEDED"));
        // 既有桶不受影响
        assertEquals("EVIDENCE_GAP", HitDefectAuditOrchestrator.reviewReasonCode(
                "证据不完整（EVIDENCE_INCOMPLETE）"));
        assertEquals("PATH_AUDIT_FAILED", HitDefectAuditOrchestrator.reviewReasonCode(
                "PATH_AUDIT_FAILED[HTTP_429]"));
    }

    @Test
    void legacyEvidenGapRowWithBudgetReasonIsLazilyRebucketed() {
        // 存量懒修正：桶码错落 EVIDENCE_GAP 的历史行，按 review_reason 原文纠正
        String aiAuditResult = "{\"review_reason\":\"AI_BUDGET_EXCEEDED\",\"review_reason_code\":\"EVIDENCE_GAP\"}";
        assertEquals("BUDGET_EXCEEDED",
                com.codeaudit.code_audit_backend.finding.FindingAiSyncService
                        .resolveReviewReasonCode(aiAuditResult, "需要人工复核"));
        // 无熔断原文时保持原码
        String plain = "{\"review_reason\":\"证据不完整\",\"review_reason_code\":\"EVIDENCE_GAP\"}";
        assertEquals("EVIDENCE_GAP",
                com.codeaudit.code_audit_backend.finding.FindingAiSyncService
                        .resolveReviewReasonCode(plain, "需要人工复核"));
    }

    @Test
    void resumeModeAppendsNamedDefectsMissingFromLatestTaskCandidatesById() {
        // 多引擎项目：候选源只取最近一次成功扫描任务（后结束的前端引擎），原批次挂起的缺陷落在候选之外
        // ——续跑按 ID 直取补齐；只补本项目的行，已在候选里的不重复取
        VulnerabilityDTO namedOtherProject = vuln(103L);
        namedOtherProject.setProjectId(999L);
        when(vulnerabilityService.getVulnerabilityById(102L)).thenReturn(vuln(102L));
        when(vulnerabilityService.getVulnerabilityById(103L)).thenReturn(namedOtherProject);
        when(vulnerabilityService.getVulnerabilityById(104L)).thenReturn(null);

        List<VulnerabilityDTO> merged = HitDefectAuditOrchestrator.appendNamedDefectsById(
                new java.util.ArrayList<VulnerabilityDTO>(Collections.singletonList(vuln(101L))),
                new java.util.LinkedHashSet<Long>(Arrays.asList(101L, 102L, 103L, 104L)),
                72L, vulnerabilityService);

        assertEquals(2, merged.size());
        assertEquals(Long.valueOf(101L), merged.get(0).getId());
        assertEquals(Long.valueOf(102L), merged.get(1).getId());
        // 补进来的点名缺陷能通过显式点名筛选进入候选
        assertEquals(2, HitDefectAuditOrchestrator.selectCandidates(
                merged, new java.util.HashSet<Long>(Arrays.asList(101L, 102L)), 0.5, null, false, false).size());
        verify(vulnerabilityService, never()).getVulnerabilityById(101L);
    }

    // ---- fixtures ----

    private static VulnerabilityDTO vuln(Long id) {
        VulnerabilityDTO vuln = new VulnerabilityDTO();
        vuln.setId(id);
        vuln.setProjectId(72L);
        vuln.setProofStatus("CANDIDATE");
        vuln.setType("SQL_INJECTION");
        vuln.setFile("Dao.java");
        vuln.setMethodName("a");
        return vuln;
    }

    private static VulnerabilityAuditPath path(Long id, Long vulnId, String status) {
        VulnerabilityAuditPath row = new VulnerabilityAuditPath();
        row.setId(id);
        row.setVulnerabilityId(vulnId);
        row.setPathIndex(id.intValue());
        row.setPathKeyHash("hash-" + id);
        row.setStatus(status);
        row.setCallGraphJson("{\"n0\":{\"properties\":{\"logicalId\":\"e.run()V\"}},"
                + "\"n1\":{\"properties\":{\"logicalId\":\"s.exec()V\"}},"
                + "\"relationship\":\"n0->n1\"}");
        return row;
    }
}
