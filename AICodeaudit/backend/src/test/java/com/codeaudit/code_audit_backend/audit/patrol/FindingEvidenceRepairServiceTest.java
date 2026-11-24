package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.patrol.FindingEvidenceRepairService.RepairReport;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.model.FindingEvidence;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.FindingEvidenceRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 巡检证据行补建（存量归位）：只补缺失行、不改挂既有行；缺省预演不写库；
 * 一审 / 深审两轨各自按原锚点重建 findingKey，漏洞行本身不动。
 */
@ExtendWith(MockitoExtension.class)
class FindingEvidenceRepairServiceTest {

    private static final String LOGICAL_ID = "src/main/java/com/acme/mall/admin/AdminOrderController.java#close#49";

    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private FindingEvidenceRepository findingEvidenceRepository;
    @Mock
    private EntryPatrolResultRepository patrolResultRepository;
    @Mock
    private FindingEvidencePersistenceService findingPersistenceService;

    @InjectMocks
    private FindingEvidenceRepairService service;

    private static Vulnerability llmRow(long id, String slink) {
        Vulnerability row = new Vulnerability();
        row.setId(id);
        row.setName("AdminOrderController.close:L49.JWT_AUTH_BYPASS");
        row.setFile("src/main/java/com/acme/mall/admin/AdminOrderController.java");
        row.setLine("49");
        row.setMethodName("close");
        row.setSlink(slink);
        row.setProofStatus("CANDIDATE");
        row.setConfidenceScore(0.6d);
        row.setDescription("论证");
        row.setRecommendation("建议");
        return row;
    }

    private static EntryPatrolResult result(long id, Long vulnerabilityId, Long deepVulnerabilityId, String deepJson) {
        EntryPatrolResult result = new EntryPatrolResult();
        result.setId(id);
        result.setVulnerabilityId(vulnerabilityId);
        result.setDeepVulnerabilityId(deepVulnerabilityId);
        result.setLogicalId(LOGICAL_ID);
        result.setCategory("JWT_AUTH_BYPASS");
        result.setMethodName("close");
        result.setRoute("/api/admin/orders/close");
        result.setVerdict("confirmed");
        result.setDeepVerdict(deepJson == null ? null : "BYPASS_CONFIRMED");
        result.setDeepResultJson(deepJson);
        return result;
    }

    private static FindingEvidence evidence(long vulnerabilityId, String runId, String fingerprint) {
        FindingEvidence evidence = new FindingEvidence();
        evidence.setProjectId(226L);
        evidence.setVulnerabilityId(vulnerabilityId);
        evidence.setAnalysisRunId(runId);
        evidence.setFindingFingerprint(fingerprint);
        evidence.setEngine("AI_PATROL");
        return evidence;
    }

    @Test
    void 预演只出清单不写库_一审深审两轨各自归位_无结果行者列出原因() {
        Vulnerability oneStage = llmRow(160264L, "entry-patrol-jwt_auth_bypass");
        Vulnerability deepNew = llmRow(160333L, "entry-patrol-deep-auth-bypass");
        Vulnerability scope = llmRow(160267L, "plan-scope-audit");
        Vulnerability covered = llmRow(160275L, "entry-patrol-jwt_auth_bypass");
        when(vulnerabilityRepository.findPatrolLedgerRows(226L))
                .thenReturn(Arrays.asList(oneStage, deepNew, scope, covered));
        when(findingEvidenceRepository.findByProjectIdOrderByIdAsc(226L)).thenReturn(Collections.singletonList(
                evidence(160275L, "entry-patrol", "ai-patrol|covered#1|JWT_AUTH_BYPASS")));
        // 深审覆写分支把 deep_vulnerability_id 也写成一审行 id：有一审指针即一审轨
        when(patrolResultRepository.findByProjectIdAndVulnerabilityIdOrderByIdDesc(226L, 160264L))
                .thenReturn(Collections.singletonList(result(4557L, 160264L, 160264L,
                        "{\"pocRequest\":\"POST /api/admin/orders/close?id=1\"}")));
        when(patrolResultRepository.findByProjectIdAndDeepVulnerabilityIdOrderByIdDesc(226L, 160333L))
                .thenReturn(Collections.singletonList(result(4700L, null, 160333L,
                        "{\"pocRequest\":\"POST /api/x HTTP/1.1\"}")));

        RepairReport report = service.repair(226L, true);

        assertTrue(report.isDryRun());
        assertEquals(4, report.getTasklessRows());
        assertEquals(3, report.getGaps(), "已有证据行指向的行不算缺口");
        assertEquals(2, report.getRebuilt().size());
        assertEquals("patrol", report.getRebuilt().get(0).getTrack());
        assertEquals("deep", report.getRebuilt().get(1).getTrack());
        assertTrue(report.getRebuilt().stream().allMatch(item -> item.getEvidenceId() == null));
        assertEquals(1, report.getUnresolved().size());
        assertEquals(FindingEvidenceRepairService.REASON_NO_PATROL_RESULT,
                report.getUnresolved().get(0).getReason());
        assertEquals(160267L, report.getUnresolved().get(0).getVulnerabilityId());
        verifyNoInteractions(findingPersistenceService);
    }

    @Test
    void 实做时一审行按原锚点补建证据_漏洞行不动() {
        Vulnerability row = llmRow(160264L, "entry-patrol-jwt_auth_bypass");
        when(vulnerabilityRepository.findPatrolLedgerRows(226L)).thenReturn(Collections.singletonList(row));
        when(findingEvidenceRepository.findByProjectIdOrderByIdAsc(226L))
                .thenReturn(Collections.<FindingEvidence>emptyList());
        when(patrolResultRepository.findByProjectIdAndVulnerabilityIdOrderByIdDesc(226L, 160264L))
                .thenReturn(Collections.singletonList(result(4557L, 160264L, 160264L, null)));
        FindingEvidence saved = new FindingEvidence();
        saved.setId(9001L);
        when(findingEvidenceRepository.findFirstByVulnerabilityIdOrderByIdDesc(160264L)).thenReturn(Optional.of(saved));

        RepairReport report = service.repair(226L, false);

        assertEquals(1, report.getRebuilt().size());
        assertEquals(Long.valueOf(9001L), report.getRebuilt().get(0).getEvidenceId());
        ArgumentCaptor<UnifiedFinding> finding = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(findingPersistenceService).persist(eq("entry-patrol"), finding.capture(), isNull(), eq(false));
        UnifiedFinding value = finding.getValue();
        assertEquals("ai-patrol|" + LOGICAL_ID + "|JWT_AUTH_BYPASS", value.getFindingKey(), "与一审落库同 findingKey");
        assertEquals(Long.valueOf(226L), value.getProjectId());
        assertEquals(Long.valueOf(160264L), value.getVulnerabilityId(), "证据行指回既有漏洞行");
        assertEquals("entry-patrol-jwt_auth_bypass", value.getRuleCode());
        assertEquals(AnalysisEngineCodes.AI_PATROL, value.getEngine());
        assertEquals("论证", value.getDescription());
        assertEquals(FindingVerdict.CANDIDATE, value.getProofStatus());
        assertEquals("/api/admin/orders/close", value.getPatrolEvidence().get("route"));
        assertNull(value.getHttpRequests(), "一审不产出请求包，不凭空补");
    }

    @Test
    void 实做时深审新建行带归一化请求包() {
        Vulnerability row = llmRow(160333L, "entry-patrol-deep-auth-bypass");
        when(vulnerabilityRepository.findPatrolLedgerRows(226L)).thenReturn(Collections.singletonList(row));
        when(findingEvidenceRepository.findByProjectIdOrderByIdAsc(226L))
                .thenReturn(Collections.<FindingEvidence>emptyList());
        when(patrolResultRepository.findByProjectIdAndDeepVulnerabilityIdOrderByIdDesc(226L, 160333L))
                .thenReturn(Collections.singletonList(result(4700L, null, 160333L,
                        "{\"rootCause\":\"根因\",\"pocRequest\":\"POST /api/x?id=1\\nAuthorization: Bearer a.b.c\\n\"}")));
        FindingEvidence saved = new FindingEvidence();
        saved.setId(9002L);
        when(findingEvidenceRepository.findFirstByVulnerabilityIdOrderByIdDesc(160333L)).thenReturn(Optional.of(saved));

        RepairReport report = service.repair(226L, false);

        assertEquals(Long.valueOf(9002L), report.getRebuilt().get(0).getEvidenceId());
        ArgumentCaptor<UnifiedFinding> finding = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(findingPersistenceService).persist(eq("entry-patrol-deep"), finding.capture(), isNull(), eq(false));
        UnifiedFinding value = finding.getValue();
        assertEquals("ai-patrol-deep|" + LOGICAL_ID + "|JWT_AUTH_BYPASS", value.getFindingKey());
        assertEquals(FindingEvidenceRepairService.DEEP_RULE_CODE, value.getRuleCode());
        assertEquals(1, value.getHttpRequests().size());
        assertEquals("POST /api/x?id=1 HTTP/1.1\r\nHost: {{host}}\r\nAuthorization: Bearer a.b.c\r\n",
                value.getHttpRequests().get(0).get("raw"),
                "与深审落库同口径：请求包进 httpRequests（脱敏在落库 toEvidenceJson 统一做）");
        assertEquals("根因", value.getPatrolEvidence().get("rootCause"));
    }

    @Test
    void 项目内同键证据行已归属另一漏洞行时跳过不改挂() {
        Vulnerability row = llmRow(160267L, "entry-patrol-jwt_auth_bypass");
        when(vulnerabilityRepository.findPatrolLedgerRows(226L)).thenReturn(Collections.singletonList(row));
        when(findingEvidenceRepository.findByProjectIdOrderByIdAsc(226L)).thenReturn(Collections.singletonList(
                evidence(160339L, "entry-patrol", "ai-patrol|" + LOGICAL_ID + "|JWT_AUTH_BYPASS")));
        when(patrolResultRepository.findByProjectIdAndVulnerabilityIdOrderByIdDesc(226L, 160267L))
                .thenReturn(Collections.singletonList(result(4561L, 160267L, null, null)));

        RepairReport report = service.repair(226L, false);

        assertTrue(report.getRebuilt().isEmpty(), "同键证据行指向 #160339，不得改挂");
        assertEquals(1, report.getUnresolved().size());
        assertEquals(FindingEvidenceRepairService.REASON_SHARED_KEY, report.getUnresolved().get(0).getReason());
        assertTrue(report.getUnresolved().get(0).getDetail().contains("160339"));
        verifyNoInteractions(findingPersistenceService);
    }

    @Test
    void 空项目返回零缺口() {
        when(vulnerabilityRepository.findPatrolLedgerRows(7L)).thenReturn(Collections.<Vulnerability>emptyList());
        when(findingEvidenceRepository.findByProjectIdOrderByIdAsc(7L))
                .thenReturn(Collections.<FindingEvidence>emptyList());

        RepairReport report = service.repair(7L, true);

        assertEquals(0, report.getTasklessRows());
        assertEquals(0, report.getGaps());
        verifyNoInteractions(findingPersistenceService);
        verify(patrolResultRepository, never()).findByProjectIdAndVulnerabilityIdOrderByIdDesc(any(), any());
    }

    @Test
    void 同批两条同键重复行_只补第一条_第二条按同键已占用上报() {
        // 线上实做时暴露：两行漏洞同发现键（同位置重复行）且都无证据。第一条补建后键即被占用，
        // 第二条若继续落库，会按定位键复用第一条的新证据行并改挂走——第一条又变回无证据，
        // 而报告里两行都记成「已补建」
        Vulnerability first = llmRow(1L, "entry-patrol-idor");
        Vulnerability second = llmRow(2L, "entry-patrol-idor");
        when(vulnerabilityRepository.findPatrolLedgerRows(226L)).thenReturn(Arrays.asList(first, second));
        when(findingEvidenceRepository.findByProjectIdOrderByIdAsc(226L))
                .thenReturn(Collections.<FindingEvidence>emptyList());
        when(patrolResultRepository.findByProjectIdAndVulnerabilityIdOrderByIdDesc(eq(226L), any(Long.class)))
                .thenAnswer(invocation -> Collections.singletonList(
                        result(((Long) invocation.getArgument(1)) * 10, invocation.getArgument(1), null, null)));

        RepairReport planned = service.repair(226L, true);

        assertEquals(1, planned.getRebuilt().size(), "预演口径与实做一致：同键只补一条");
        assertEquals(1L, planned.getRebuilt().get(0).getVulnerabilityId());
        assertEquals(1, planned.getUnresolved().size());
        assertEquals(2L, planned.getUnresolved().get(0).getVulnerabilityId());
        assertEquals(FindingEvidenceRepairService.REASON_SHARED_KEY, planned.getUnresolved().get(0).getReason());
        assertTrue(planned.getUnresolved().get(0).getDetail().contains("#1"),
                "指明同键证据行归属第一条：" + planned.getUnresolved().get(0).getDetail());
        verifyNoInteractions(findingPersistenceService);

        FindingEvidence saved = new FindingEvidence();
        saved.setId(9004L);
        when(findingEvidenceRepository.findFirstByVulnerabilityIdOrderByIdDesc(1L)).thenReturn(Optional.of(saved));

        RepairReport applied = service.repair(226L, false);

        assertEquals(1, applied.getRebuilt().size());
        assertEquals(1L, applied.getRebuilt().get(0).getVulnerabilityId());
        assertEquals(Long.valueOf(9004L), applied.getRebuilt().get(0).getEvidenceId());
        assertEquals(FindingEvidenceRepairService.REASON_SHARED_KEY, applied.getUnresolved().get(0).getReason());
        ArgumentCaptor<UnifiedFinding> finding = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(findingPersistenceService, org.mockito.Mockito.times(1))
                .persist(eq("entry-patrol"), finding.capture(), isNull(), eq(false));
        assertEquals(Long.valueOf(1L), finding.getValue().getVulnerabilityId(), "只给第一条落证据，第二条不改挂");
    }

    private static EntryPatrolResult intelResult(long vulnerabilityId) {
        EntryPatrolResult result = new EntryPatrolResult();
        result.setId(9100L);
        result.setVulnerabilityId(vulnerabilityId);
        result.setLogicalId("project-intel");
        result.setCategory("AUTH_BYPASS");
        result.setVerdict("confirmed");
        return result;
    }

    @Test
    void 情报行按原始口径补建_运行号与发现键以公告号为准() {
        // 线上实做暴露：情报 pass 结果行的 logicalId 固定为 project-intel，若套用一审口径，发现键退化成
        // 「ai-patrol|project-intel|类别」且运行号写成 entry-patrol——与原始落库不同锚点，
        // 下次情报落库按键找不到这条证据，同项目多条情报发现还会互相撞键
        Vulnerability row = llmRow(131217L, "entry-patrol-known-cve");
        row.setDescription("[GHSA-p4ww-j4pr-qw6q] [com.ruoyi:ruoyi] 情报 GHSA-p4ww-j4pr-qw6q（Cross-site scripting）");
        when(vulnerabilityRepository.findPatrolLedgerRows(226L)).thenReturn(Collections.singletonList(row));
        when(findingEvidenceRepository.findByProjectIdOrderByIdAsc(226L))
                .thenReturn(Collections.<FindingEvidence>emptyList());
        when(patrolResultRepository.findByProjectIdAndVulnerabilityIdOrderByIdDesc(226L, 131217L))
                .thenReturn(Collections.singletonList(intelResult(131217L)));
        FindingEvidence saved = new FindingEvidence();
        saved.setId(9005L);
        when(findingEvidenceRepository.findFirstByVulnerabilityIdOrderByIdDesc(131217L)).thenReturn(Optional.of(saved));

        RepairReport report = service.repair(226L, false);

        assertEquals(1, report.getRebuilt().size());
        assertEquals("intel", report.getRebuilt().get(0).getTrack());
        ArgumentCaptor<UnifiedFinding> finding = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(findingPersistenceService).persist(eq(FindingEvidenceRepairService.INTEL_RUN_ID), finding.capture(),
                isNull(), eq(false));
        UnifiedFinding value = finding.getValue();
        assertEquals("ai-patrol|project-intel|GHSA-p4ww-j4pr-qw6q", value.getFindingKey(), "与原始情报落库同发现键");
        assertEquals("entry-patrol-intel/1", value.getAlgorithmVersion());
        assertEquals(FindingEvidenceRepairService.INTEL_RULE_CODE, value.getRuleCode());
        assertEquals("已知漏洞指纹: GHSA-p4ww-j4pr-qw6q AUTH_BYPASS", value.getTitle());
        assertEquals(row.getDescription(), value.getDescription(), "论证取漏洞行原文");
        assertEquals("GHSA-p4ww-j4pr-qw6q", value.getPatrolEvidence().get("advisoryId"));
    }

    @Test
    void 公告号只认description首段的CVE或GHSA() {
        assertEquals("CVE-2021-29441", FindingEvidenceRepairService.leadingAdvisoryOf(
                "[CVE-2021-29441] [com.alibaba:nacos] 服务端身份信任凭据可伪造"));
        assertEquals("GHSA-36hp-jr8h-556f", FindingEvidenceRepairService.leadingAdvisoryOf(" [GHSA-36hp-jr8h-556f] x"));
        assertEquals(null, FindingEvidenceRepairService.leadingAdvisoryOf("入口无属主校验（CVE-2021-29441 出现在正文里不算）"));
        assertEquals(null, FindingEvidenceRepairService.leadingAdvisoryOf(null));
    }

    @Test
    void 落库异常逐行隔离不中断整批() {
        Vulnerability first = llmRow(1L, "entry-patrol-idor");
        Vulnerability second = llmRow(2L, "entry-patrol-idor");
        List<Vulnerability> rows = Arrays.asList(first, second);
        when(vulnerabilityRepository.findPatrolLedgerRows(226L)).thenReturn(rows);
        when(findingEvidenceRepository.findByProjectIdOrderByIdAsc(226L))
                .thenReturn(Collections.<FindingEvidence>emptyList());
        when(patrolResultRepository.findByProjectIdAndVulnerabilityIdOrderByIdDesc(eq(226L), any(Long.class)))
                .thenAnswer(invocation -> Collections.singletonList(
                        result(((Long) invocation.getArgument(1)) * 10, invocation.getArgument(1), null, null)));
        when(findingPersistenceService.persist(any(), any(UnifiedFinding.class), isNull(), eq(false)))
                .thenThrow(new IllegalStateException("db down"))
                .thenReturn(2L);
        FindingEvidence saved = new FindingEvidence();
        saved.setId(9003L);
        when(findingEvidenceRepository.findFirstByVulnerabilityIdOrderByIdDesc(2L)).thenReturn(Optional.of(saved));

        RepairReport report = service.repair(226L, false);

        assertEquals(1, report.getUnresolved().size(), "首行落库失败只记该行");
        assertEquals(FindingEvidenceRepairService.REASON_PERSIST_FAILED, report.getUnresolved().get(0).getReason());
        assertEquals(1L, report.getUnresolved().get(0).getVulnerabilityId());
        assertEquals(1, report.getRebuilt().size(), "后续行照常补建");
        assertEquals(2L, report.getRebuilt().get(0).getVulnerabilityId());
    }
}
