package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.patrol.PatrolFindingBackfillService.BackfillReport;
import com.codeaudit.code_audit_backend.finding.FindingFingerprintService;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 孤儿巡检台账回填（TODO-226 / W0-4 接缝⑦）：重扫曾清空任务无关的 LLM 漏洞行，台账行
 * （project_findings kind='llm'）却留了下来——看板有、列表无。按台账指纹反查巡检结果行
 * 重建漏洞行。dryRun 只出清单不写库。
 *
 * <p>口径：以入口的<b>最新批次</b>结果行为准。基线项目 61 条孤儿里 58 条在历史某批次
 * confirmed，但只有 20 条最新仍是 confirmed——按"最近一条 confirmed 行"回填会把后续批次
 * 已否定（rejected）的发现复活成确认漏洞。</p>
 */
@ExtendWith(MockitoExtension.class)
class PatrolFindingBackfillServiceTest {

    private static final long PROJECT_ID = 226L;
    private static final String FILE = "src/main/java/com/acme/mall/admin/AdminOrderController.java";
    private static final String PATROL_FP =
            "sast|v3|226|" + FILE + "|method:close|AUTH_BYPASS|entry-patrol-auth_bypass";
    private static final String DEEP_FP =
            "sast|v3|226|" + FILE + "|method:close|AUTH_BYPASS|entry-patrol-deep-auth-bypass";

    @Mock private ProjectFindingRepository projectFindingRepository;
    @Mock private VulnerabilityRepository vulnerabilityRepository;
    @Mock private EntryPatrolResultRepository patrolResultRepository;
    @Mock private FindingEvidencePersistenceService findingPersistenceService;
    @Mock private FindingFingerprintService fingerprintService;

    private PatrolFindingBackfillService service;

    @BeforeEach
    void setUp() {
        service = new PatrolFindingBackfillService(projectFindingRepository, vulnerabilityRepository,
                patrolResultRepository, findingPersistenceService, fingerprintService);
    }

    @Test
    void 最新批次仍确认的孤儿台账_按巡检结果重建漏洞行并回链() {
        stubOrphans(ledger(22014L, PATROL_FP, "open", "AdminOrderController.close:L49.AUTH_BYPASS"));
        EntryPatrolResult latest = patrolResult("confirmed", "AUTH_BYPASS");
        latest.setRiskEvidence("入口直接按订单号关闭，未校验属主");
        latest.setFixSuggestions("关闭前校验订单属主");
        latest.setLineNumber(49);
        when(patrolResultRepository.findLatestRowsPerLogicalId(PROJECT_ID))
                .thenReturn(Collections.singletonList(latest));
        stubFingerprintEcho();
        when(findingPersistenceService.persist(eq(PatrolFindingBackfillService.RUN_ID), any(UnifiedFinding.class),
                isNull(), eq(true))).thenReturn(900L);
        Vulnerability rebuilt = new Vulnerability();
        rebuilt.setId(900L);
        when(vulnerabilityRepository.findById(900L)).thenReturn(Optional.of(rebuilt));
        when(vulnerabilityRepository.save(any(Vulnerability.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        BackfillReport report = service.backfill(PROJECT_ID, false);

        assertEquals(1, report.getCreated().size(), () -> "未重建: " + report.getUnresolved());
        assertEquals(Long.valueOf(900L), report.getCreated().get(0).getVulnerabilityId());
        assertEquals(Long.valueOf(22014L), report.getCreated().get(0).getFindingId());
        ArgumentCaptor<UnifiedFinding> finding = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(findingPersistenceService).persist(eq(PatrolFindingBackfillService.RUN_ID), finding.capture(),
                isNull(), eq(true));
        UnifiedFinding rebuiltFinding = finding.getValue();
        assertEquals(FILE, rebuiltFinding.getFile());
        assertEquals("close", rebuiltFinding.getMethodName());
        assertEquals("AUTH_BYPASS", rebuiltFinding.getType());
        assertEquals("entry-patrol-auth_bypass", rebuiltFinding.getRuleCode());
        assertEquals("入口直接按订单号关闭，未校验属主", rebuiltFinding.getDescription());
        assertEquals("关闭前校验订单属主", rebuiltFinding.getRecommendation());
        assertEquals("AdminOrderController.close:L49.AUTH_BYPASS", rebuiltFinding.getTitle(), "名称沿用台账标题");
        assertEquals(Long.valueOf(PROJECT_ID), rebuiltFinding.getProjectId());
        assertNull(rebuiltFinding.getAuditTaskId(), "巡检发现不属于任何扫描任务");
        assertEquals(Long.valueOf(22014L), rebuilt.getFindingId(), "重建行必须回链到原台账行，否则仍是孤儿");
        assertEquals("存在漏洞！", rebuilt.getAiAuditConclusion());
    }

    @Test
    void dryRun_只出将重建清单_不写库() {
        stubOrphans(ledger(22014L, PATROL_FP, "open", "AdminOrderController.close:L49.AUTH_BYPASS"));
        when(patrolResultRepository.findLatestRowsPerLogicalId(PROJECT_ID))
                .thenReturn(Collections.singletonList(patrolResult("confirmed", "AUTH_BYPASS")));
        stubFingerprintEcho();

        BackfillReport report = service.backfill(PROJECT_ID, true);

        assertTrue(report.isDryRun());
        assertEquals(1, report.getLedgerRows());
        assertEquals(1, report.getCreated().size(), () -> "未解析: " + report.getUnresolved());
        assertNull(report.getCreated().get(0).getVulnerabilityId(), "预演不落库，没有漏洞行 id");
        verify(findingPersistenceService, never())
                .persist(anyString(), any(UnifiedFinding.class), any(), anyBoolean());
        verify(vulnerabilityRepository, never()).save(any(Vulnerability.class));
    }

    @Test
    void 后续批次已否定或转复核的孤儿台账_不复活旧批次的确认() {
        ProjectFinding refuted = ledger(31L,
                "sast|v3|226|a/A.java|method:read|IDOR|entry-patrol-idor", "open", "A.read:L1.IDOR");
        ProjectFinding uncertain = ledger(32L,
                "sast|v3|226|b/B.java|method:write|IDOR|entry-patrol-idor", "open", "B.write:L2.IDOR");
        stubOrphans(refuted, uncertain);
        when(patrolResultRepository.findLatestRowsPerLogicalId(PROJECT_ID)).thenReturn(Arrays.asList(
                patrolResult("a/A.java", "read", "rejected", "IDOR"),
                patrolResult("b/B.java", "write", "review", "IDOR")));

        BackfillReport report = service.backfill(PROJECT_ID, false);

        assertTrue(report.getCreated().isEmpty(), "最新批次已不是 confirmed，旧批次的确认不得复活");
        assertEquals(Arrays.asList("LATEST_REJECTED", "LATEST_NOT_CONFIRMED"), reasons(report));
        verify(findingPersistenceService, never())
                .persist(anyString(), any(UnifiedFinding.class), any(), anyBoolean());
    }

    @Test
    void 无巡检结果_非巡检来源_台账已处置的孤儿_列为未解析并给原因() {
        stubOrphans(
                ledger(41L, "sast|v3|226|c/C.java|method:x|AUTH_BYPASS|entry-patrol-auth_bypass", "open", "C.x"),
                ledger(42L, "ai-scope|src/Orders.java#load", "open", "D.y"),
                ledger(43L, "sast|v3|226|e/E.java|method:z|AUTH_BYPASS|entry-patrol-auth_bypass", "fixed", "E.z"));
        when(patrolResultRepository.findLatestRowsPerLogicalId(PROJECT_ID)).thenReturn(
                Collections.singletonList(patrolResult("e/E.java", "z", "confirmed", "AUTH_BYPASS")));

        BackfillReport report = service.backfill(PROJECT_ID, false);

        assertEquals(Arrays.asList("NO_PATROL_RESULT", "NOT_PATROL_ORIGIN", "LEDGER_CLOSED"), reasons(report));
        assertTrue(report.getCreated().isEmpty());
    }

    @Test
    void 仍被漏洞行引用的台账行_跳过不重复重建() {
        ProjectFinding byId = ledger(51L, PATROL_FP, "open", "linked-by-id");
        ProjectFinding byFingerprint = ledger(52L,
                "sast|v3|226|f/F.java|method:m|IDOR|entry-patrol-idor", "open", "linked-by-fp");
        when(projectFindingRepository.findByProject_IdAndKind(PROJECT_ID, "llm")).thenReturn(Arrays.asList(byId, byFingerprint));
        when(vulnerabilityRepository.findFindingIdsReferencedByProject(eq(PROJECT_ID), any()))
                .thenReturn(Collections.singletonList(51L));
        when(vulnerabilityRepository.findFingerprintsHeldByProject(eq(PROJECT_ID), any()))
                .thenReturn(Collections.singletonList(byFingerprint.getFingerprint()));

        BackfillReport report = service.backfill(PROJECT_ID, false);

        assertEquals(2, report.getLedgerRows());
        assertEquals(0, report.getOrphans());
        assertEquals(2, report.getSkipped().size());
        verify(patrolResultRepository, never()).findLatestRowsPerLogicalId(any());
        verify(findingPersistenceService, never())
                .persist(anyString(), any(UnifiedFinding.class), any(), anyBoolean());
    }

    @Test
    void 深审来源的孤儿台账_按最新批次的深审确认结果重建() {
        stubOrphans(ledger(61L, DEEP_FP, "open", "AdminOrderController.close:L49.AUTH_BYPASS"));
        EntryPatrolResult latest = patrolResult("review", "AUTH_BYPASS");
        latest.setDeepVerdict("BYPASS_CONFIRMED");
        latest.setDeepResultJson("{\"verdict\":\"BYPASS_CONFIRMED\",\"rootCause\":\"订单属主未校验，任意用户可关闭他人订单\","
                + "\"triggerParams\":[{\"name\":\"orderId\",\"source\":\"path\",\"construction\":\"他人订单号\"}],"
                + "\"pocRequest\":\"POST /api/admin/orders/1001/close\",\"fixSuggestions\":\"服务层校验属主\"}");
        when(patrolResultRepository.findLatestRowsPerLogicalId(PROJECT_ID))
                .thenReturn(Collections.singletonList(latest));
        stubFingerprintEcho();
        when(findingPersistenceService.persist(eq(PatrolFindingBackfillService.RUN_ID), any(UnifiedFinding.class),
                isNull(), eq(true))).thenReturn(901L);

        BackfillReport report = service.backfill(PROJECT_ID, false);

        assertEquals(1, report.getCreated().size(), () -> "未重建: " + report.getUnresolved());
        ArgumentCaptor<UnifiedFinding> finding = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(findingPersistenceService).persist(eq(PatrolFindingBackfillService.RUN_ID), finding.capture(),
                isNull(), eq(true));
        assertEquals("entry-patrol-deep-auth-bypass", finding.getValue().getRuleCode());
        assertTrue(finding.getValue().getTitle().startsWith("深审确认: "));
        assertTrue(finding.getValue().getDescription().contains("订单属主未校验，任意用户可关闭他人订单"));
        assertTrue(finding.getValue().getDescription().contains("orderId"));
        assertTrue(finding.getValue().getDescription().contains("POST /api/admin/orders/1001/close"));
        assertEquals("服务层校验属主", finding.getValue().getRecommendation());
    }

    @Test
    void 入口已有同轨道现行漏洞行的孤儿台账_判为过时重复不重建() {
        // 旧批次判 JWT_AUTH_BYPASS；最新批次改判 AUTH_BYPASS 并已有现行漏洞行——旧类别台账行是重复项
        ProjectFinding stale = ledger(81L,
                "sast|v3|226|" + FILE + "|method:close|JWT_AUTH_BYPASS|entry-patrol-jwt_auth_bypass", "open", "x");
        stubOrphans(stale);
        when(vulnerabilityRepository.findPatrolLedgerRows(PROJECT_ID))
                .thenReturn(Collections.singletonList(liveRow(950L, FILE, "close", "entry-patrol-auth_bypass")));
        when(patrolResultRepository.findLatestRowsPerLogicalId(PROJECT_ID))
                .thenReturn(Collections.singletonList(patrolResult("confirmed", "AUTH_BYPASS")));

        BackfillReport report = service.backfill(PROJECT_ID, false);

        assertEquals(Collections.singletonList("LIVE_SIBLING"), reasons(report));
        assertEquals("entry-patrol-auth_bypass", report.getUnresolved().get(0).getDetail(),
                "细节给出该入口现行行的规则码，便于人工核对后关闭旧台账行");
        verify(findingPersistenceService, never())
                .persist(anyString(), any(UnifiedFinding.class), any(), anyBoolean());
    }

    @Test
    void 类别变了但没有现行行的孤儿台账_列为重新定性不按旧类别重建() {
        stubOrphans(ledger(82L,
                "sast|v3|226|" + FILE + "|method:close|JWT_AUTH_BYPASS|entry-patrol-jwt_auth_bypass", "open", "x"));
        when(patrolResultRepository.findLatestRowsPerLogicalId(PROJECT_ID))
                .thenReturn(Collections.singletonList(patrolResult("confirmed", "AUTH_BYPASS")));

        BackfillReport report = service.backfill(PROJECT_ID, false);

        assertEquals(Collections.singletonList("RECATEGORISED"), reasons(report),
                "按旧类别重建会与最新批次的定性并存，同一入口双计");
        assertEquals("AUTH_BYPASS", report.getUnresolved().get(0).getDetail());
        verify(findingPersistenceService, never())
                .persist(anyString(), any(UnifiedFinding.class), any(), anyBoolean());
    }

    @Test
    void 深审来源的孤儿台账_仅有同入口的一审现行行时仍按深审结果重建() {
        stubOrphans(ledger(83L, DEEP_FP, "open", "x"));
        when(vulnerabilityRepository.findPatrolLedgerRows(PROJECT_ID))
                .thenReturn(Collections.singletonList(liveRow(951L, FILE, "close", "entry-patrol-auth_bypass")));
        EntryPatrolResult latest = patrolResult("review", "AUTH_BYPASS");
        latest.setDeepVerdict("BYPASS_CONFIRMED");
        latest.setDeepResultJson("{\"verdict\":\"BYPASS_CONFIRMED\",\"rootCause\":\"订单属主未校验即可关闭他人订单\","
                + "\"triggerParams\":[],\"pocRequest\":\"POST /api/admin/orders/1001/close\",\"fixSuggestions\":\"校验属主\"}");
        when(patrolResultRepository.findLatestRowsPerLogicalId(PROJECT_ID))
                .thenReturn(Collections.singletonList(latest));
        stubFingerprintEcho();
        when(findingPersistenceService.persist(eq(PatrolFindingBackfillService.RUN_ID), any(UnifiedFinding.class),
                isNull(), eq(true))).thenReturn(902L);

        BackfillReport report = service.backfill(PROJECT_ID, false);

        assertEquals(1, report.getCreated().size(), () -> "深审发现与一审行是两条不同发现，一审现行行不构成重复: " + report.getUnresolved());
        assertEquals(Long.valueOf(902L), report.getCreated().get(0).getVulnerabilityId());
    }

    @Test
    void 重建指纹与台账指纹不一致时不落库() {
        stubOrphans(ledger(71L, PATROL_FP, "open", "x"));
        when(patrolResultRepository.findLatestRowsPerLogicalId(PROJECT_ID))
                .thenReturn(Collections.singletonList(patrolResult("confirmed", "AUTH_BYPASS")));
        when(fingerprintService.sastFingerprintV3(any(), any(), any(), any(), any(), any()))
                .thenReturn("sast|v3|226|other|method:other|AUTH_BYPASS|entry-patrol-auth_bypass");

        BackfillReport report = service.backfill(PROJECT_ID, false);

        assertEquals(Collections.singletonList("FINGERPRINT_MISMATCH"), reasons(report));
        verify(findingPersistenceService, never())
                .persist(anyString(), any(UnifiedFinding.class), any(), anyBoolean());
    }

    private void stubOrphans(ProjectFinding... rows) {
        when(projectFindingRepository.findByProject_IdAndKind(PROJECT_ID, "llm")).thenReturn(Arrays.asList(rows));
        when(vulnerabilityRepository.findFindingIdsReferencedByProject(eq(PROJECT_ID), any()))
                .thenReturn(Collections.<Long>emptyList());
        when(vulnerabilityRepository.findFingerprintsHeldByProject(eq(PROJECT_ID), any()))
                .thenReturn(Collections.<String>emptyList());
    }

    /** 指纹预检与落库同口径：按入参回显 sast|v3|项目|文件|method:方法|类型|规则码。 */
    private void stubFingerprintEcho() {
        when(fingerprintService.sastFingerprintV3(any(), any(), any(), any(), any(), any())).thenAnswer(invocation ->
                "sast|v3|" + invocation.getArgument(0) + "|" + invocation.getArgument(1)
                        + "|method:" + invocation.getArgument(3) + "|" + invocation.getArgument(4)
                        + "|" + invocation.getArgument(5));
    }

    private static Vulnerability liveRow(long id, String file, String method, String ruleCode) {
        Vulnerability live = new Vulnerability();
        live.setId(id);
        live.setFile(file);
        live.setMethodName(method);
        live.setSlink(ruleCode);
        live.setDiscoverySource("LLM");
        return live;
    }

    private static ProjectFinding ledger(long id, String fingerprint, String status, String title) {
        ProjectFinding ledger = new ProjectFinding();
        ledger.setId(id);
        ledger.setFingerprint(fingerprint);
        ledger.setStatus(status);
        ledger.setTitle(title);
        ledger.setSeverity("HIGH");
        ledger.setKind("llm");
        return ledger;
    }

    private static EntryPatrolResult patrolResult(String verdict, String category) {
        return patrolResult(FILE, "close", verdict, category);
    }

    private static EntryPatrolResult patrolResult(String file, String method, String verdict, String category) {
        EntryPatrolResult row = new EntryPatrolResult();
        row.setProjectId(PROJECT_ID);
        row.setLogicalId(file + "#" + method + "#1");
        row.setFilePath(file);
        row.setMethodName(method);
        row.setVerdict(verdict);
        row.setCategory(category);
        return row;
    }

    private static List<String> reasons(BackfillReport report) {
        List<String> reasons = new ArrayList<String>();
        for (PatrolFindingBackfillService.Item item : report.getUnresolved()) {
            reasons.add(item.getReason());
        }
        return reasons;
    }
}
