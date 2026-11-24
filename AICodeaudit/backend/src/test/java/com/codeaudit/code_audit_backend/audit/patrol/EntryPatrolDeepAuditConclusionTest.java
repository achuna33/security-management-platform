package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.DeepAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
 * TODO-226 / W0-2（接缝⑤ 深审落库）：深审 BYPASS_CONFIRMED 回写漏洞行时，结论列只写
 * 白名单规范值「存在漏洞！」，根因/触发/PoC 进 description。
 *
 * <p>背景：读侧结论归一只认 ≤24 字的「存在漏洞！」前缀；深审曾把根因、触发参数、PoC
 * 拼进结论列（400–500 字），读侧判为非终局并归并成「需要人工复核」——证据最充分的
 * 深审确认行反而在列表上显示为待复核。</p>
 */
@ExtendWith(MockitoExtension.class)
class EntryPatrolDeepAuditConclusionTest {

    private static final String FIRST_STAGE_TEXT = "一审论证：入口无属主校验";
    private static final String ROOT_CAUSE =
            "OrderController.cancel 直接按订单号取消，未校验订单属主，任意登录用户可取消他人订单";
    private static final String POC = "POST /api/orders/1001/cancel";

    @Mock private ProjectConfigService projectConfigService;
    @Mock private FindingEvidencePersistenceService findingPersistenceService;
    @Mock private SkillEngineInvoker skillEngineInvoker;
    @Mock private EntryPatrolResultRepository patrolResultRepository;
    @Mock private VulnerabilityRepository vulnerabilityRepository;
    @Mock private AiAuditLogService aiAuditLogService;

    private EntryPatrolDeepAuditService service;
    private EntryPatrolResult row;

    @BeforeEach
    void setUp() {
        service = new EntryPatrolDeepAuditService(projectConfigService, findingPersistenceService,
                skillEngineInvoker, patrolResultRepository, vulnerabilityRepository, aiAuditLogService);
        row = new EntryPatrolResult();
        row.setId(55L);
        row.setProjectId(226L);
        row.setLogicalId("Orders.java#cancel#1");
        row.setFilePath("Orders.java");
        row.setMethodName("cancel");
        row.setCategory("AUTH_BYPASS");
        row.setVerdict("confirmed");
    }

    @AfterEach
    void tearDown() {
        service.shutdown();
    }

    @Test
    void confirmedOnExistingRowWritesCanonicalConclusionAndMovesDetailsIntoDescription() {
        Vulnerability existing = existingRow(900L, FIRST_STAGE_TEXT);
        row.setVulnerabilityId(900L);
        stubExistingRow(existing);

        service.conclude(226L, row, outcome(answer(ROOT_CAUSE)), null, 120L, 800L, null);

        assertEquals(AiAuditAnswerParser.CONCLUSION_VULNERABLE, existing.getAiAuditConclusion());
        assertEquals(AiAuditAnswerParser.CONCLUSION_VULNERABLE,
                AiAuditAnswerParser.normalizeConclusion(existing.getAiAuditConclusion()),
                "读侧归一后必须是终局「存在漏洞！」");
        assertTrue(existing.getDescription().startsWith(FIRST_STAGE_TEXT),
                "一审论证不得被覆盖: " + existing.getDescription());
        assertTrue(existing.getDescription().contains(ROOT_CAUSE));
        assertTrue(existing.getDescription().contains("orderNo"));
        assertTrue(existing.getDescription().contains(POC));
        verify(vulnerabilityRepository).save(existing);
        verify(findingPersistenceService, never())
                .persist(anyString(), any(UnifiedFinding.class), anyString(), anyBoolean());
        assertEquals(DeepAuditAnswerParser.VERDICT_BYPASS_CONFIRMED, row.getDeepVerdict());
        assertEquals(Long.valueOf(900L), row.getDeepVulnerabilityId());
    }

    @Test
    @SuppressWarnings("unchecked")
    void overwriteBranchAlsoPutsTheNormalizedPacketOnTheExistingEvidenceRow() {
        // 与新建分支同口径：覆写分支不新建证据行，请求包补挂到一审落库的证据行（finding.httpRequests）
        Vulnerability existing = existingRow(900L, FIRST_STAGE_TEXT);
        row.setVulnerabilityId(900L);
        stubExistingRow(existing);

        service.conclude(226L, row, outcome(answer(ROOT_CAUSE)), null, 120L, 800L, null);

        ArgumentCaptor<List<Map<String, Object>>> packets = ArgumentCaptor.forClass(List.class);
        verify(findingPersistenceService).attachHttpRequestsToVulnerabilityEvidence(eq(226L), eq(900L), packets.capture());
        assertEquals(1, packets.getValue().size());
        assertEquals("POST /api/orders/1001/cancel HTTP/1.1\r\nHost: {{host}}",
                packets.getValue().get(0).get("raw"), "缺版本/缺 Host 的 PoC 归一化后再挂");
    }

    @Test
    void reRunningDeepAuditReplacesTheDetailBlockInsteadOfAppendingAgain() {
        Vulnerability existing = existingRow(900L, FIRST_STAGE_TEXT);
        row.setVulnerabilityId(900L);
        stubExistingRow(existing);
        String revisedRootCause = ROOT_CAUSE.replace("，未校验订单属主，", "，仍未校验订单属主，");

        service.conclude(226L, row, outcome(answer(ROOT_CAUSE)), null, 120L, 800L, null);
        service.conclude(226L, row, outcome(answer(revisedRootCause)), null, 120L, 800L, null);

        assertEquals(1, countOf(existing.getDescription(), PatrolConclusionWriter.DEEP_BLOCK_MARKER),
                "深审段落不得重复追加: " + existing.getDescription());
        assertTrue(existing.getDescription().contains(revisedRootCause));
        assertFalse(existing.getDescription().contains(ROOT_CAUSE), "旧深审段落应被整段替换");
        assertTrue(existing.getDescription().startsWith(FIRST_STAGE_TEXT));
    }

    @Test
    void confirmedOnReviewRowCreatesFindingWithDetailsAndCanonicalConclusion() {
        row.setVerdict("review");
        Vulnerability created = existingRow(901L, ROOT_CAUSE + "\n触发参数: orderNo(path)=任意他人订单号\nPoC: " + POC);
        when(findingPersistenceService.persist(eq("entry-patrol-deep"), any(UnifiedFinding.class), isNull(), eq(true)))
                .thenReturn(901L);
        when(vulnerabilityRepository.findById(901L)).thenReturn(Optional.of(created));
        when(vulnerabilityRepository.save(created)).thenAnswer(invocation -> invocation.getArgument(0));

        service.conclude(226L, row, outcome(answer(ROOT_CAUSE)), null, 120L, 800L, null);

        ArgumentCaptor<UnifiedFinding> finding = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(findingPersistenceService).persist(eq("entry-patrol-deep"), finding.capture(), isNull(), eq(true));
        assertTrue(finding.getValue().getDescription().contains(ROOT_CAUSE));
        assertTrue(finding.getValue().getDescription().contains(POC));
        assertEquals(AiAuditAnswerParser.CONCLUSION_VULNERABLE, created.getAiAuditConclusion());
        assertEquals(Long.valueOf(901L), row.getDeepVulnerabilityId());
    }

    @Test
    void oversizedDescriptionKeepsOriginalTextButStillGetsCanonicalConclusion() {
        StringBuilder huge = new StringBuilder();
        for (int i = 0; i < 21000; i++) {
            huge.append('论');
        }
        Vulnerability existing = existingRow(900L, huge.toString());
        row.setVulnerabilityId(900L);
        stubExistingRow(existing);

        service.conclude(226L, row, outcome(answer(ROOT_CAUSE)), null, 120L, 800L, null);

        assertEquals(AiAuditAnswerParser.CONCLUSION_VULNERABLE, existing.getAiAuditConclusion());
        assertEquals(huge.toString(), existing.getDescription(), "放不下时 description 原样保留");
    }

    private void stubExistingRow(Vulnerability existing) {
        when(vulnerabilityRepository.findById(900L)).thenReturn(Optional.of(existing));
        when(vulnerabilityRepository.save(existing)).thenAnswer(invocation -> invocation.getArgument(0));
    }

    private static Vulnerability existingRow(long id, String description) {
        Vulnerability existing = new Vulnerability();
        existing.setId(id);
        existing.setDescription(description);
        existing.setAiAuditConclusion("存在漏洞（入口巡检 Agent 确认）");
        return existing;
    }

    private static NativeAgentOutcome outcome(String fullAnswer) {
        NativeAgentOutcome outcome = new NativeAgentOutcome();
        outcome.setFullAnswer(fullAnswer);
        return outcome;
    }

    /** 过深审守门的 BYPASS_CONFIRMED 答案：根因实质长度 + 触发参数 + 带 code_ref 的路径 + PoC。 */
    private static String answer(String rootCause) {
        return "{\"verdict\":\"BYPASS_CONFIRMED\","
                + "\"root_cause\":\"" + rootCause + "\","
                + "\"trigger_params\":[{\"name\":\"orderNo\",\"source\":\"path\","
                + "\"construction\":\"任意他人订单号\"}],"
                + "\"bypass_path\":[{\"code_ref\":\"OrderController.java:88\",\"behavior\":\"未校验属主直接取消\"}],"
                + "\"poc_request\":\"" + POC + "\","
                + "\"fix_suggestions\":\"取消前校验订单属主\"}";
    }

    private static int countOf(String text, String needle) {
        int count = 0;
        for (int at = text.indexOf(needle); at >= 0; at = text.indexOf(needle, at + needle.length())) {
            count++;
        }
        return count;
    }
}
