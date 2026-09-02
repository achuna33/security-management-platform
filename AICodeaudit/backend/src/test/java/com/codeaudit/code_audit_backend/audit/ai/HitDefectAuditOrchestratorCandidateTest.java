package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.component.ComponentVulnerabilityAiBridgeService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.audit.ai.supplement.AuditSupplementRuntimeStore;
import com.codeaudit.code_audit_backend.audit.ai.supplement.AuditSupplementSession;
import com.codeaudit.code_audit_backend.audit.ai.supplement.AuditSupplementTokenService;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementInDifyPolicy;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HitDefectAuditOrchestratorCandidateTest {

    @Test
    void projectScopeControlsWhetherUnhitFindingsEnterBatchAudit() {
        VulnerabilityDTO hit = vulnerability(1L, true, "injection");
        VulnerabilityDTO unhit = vulnerability(2L, false, "xss");
        VulnerabilityDTO pending = vulnerability(3L, null, "path_traversal");
        VulnerabilityDTO taintFailed = vulnerability(4L, null, "sql_injection");
        taintFailed.setProofStatus(FindingVerdict.INCONCLUSIVE.name());
        List<VulnerabilityDTO> findings = Arrays.asList(hit, unhit, pending, taintFailed);

        List<VulnerabilityDTO> defaultScope = HitDefectAuditOrchestrator.selectCandidates(
                findings, Collections.emptySet(), false, false, false);
        List<VulnerabilityDTO> expandedScope = HitDefectAuditOrchestrator.selectCandidates(
                findings, Collections.emptySet(), true, false, false);

        assertEquals(Collections.singletonList(1L), ids(defaultScope));
        assertEquals(Arrays.asList(1L, 2L, 4L), ids(expandedScope));
    }

    @Test
    void explicitSelectionStillAllowsAnUnhitFinding() {
        VulnerabilityDTO unhit = vulnerability(2L, false, "xss");

        List<VulnerabilityDTO> selected = HitDefectAuditOrchestrator.selectCandidates(
                Collections.singletonList(unhit),
                new HashSet<>(Collections.singletonList(2L)),
                false,
                false,
                false);

        assertEquals(Collections.singletonList(2L), ids(selected));
    }

    @Test
    void scaFindingsRemainEligibleWithoutTheProjectFlag() {
        VulnerabilityDTO sca = vulnerability(
                3L, null, ComponentVulnerabilityAiBridgeService.SCA_VULN_TYPE);

        List<VulnerabilityDTO> selected = HitDefectAuditOrchestrator.selectCandidates(
                Collections.singletonList(sca), Collections.emptySet(), false, false, false);

        assertEquals(Collections.singletonList(3L), ids(selected));
    }

    @Test
    void incompleteEvidenceCannotPersistANegativeConclusion() {
        CallChainAuditContext incomplete = CallChainAuditContext.builder()
                .auditEvidence(AuditEvidenceContext.unavailable("INCONCLUSIVE", "CALL_TARGET_UNRESOLVED"))
                .build();
        AuditEvidenceContext completeEvidence = AuditEvidenceContext.builder()
                .available(true)
                .evidenceComplete(true)
                .proofStatus("NOT_REACHABLE")
                .build();
        CallChainAuditContext complete = CallChainAuditContext.builder()
                .auditEvidence(completeEvidence)
                .build();

        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(incomplete, "不是漏洞！"));
        assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                incomplete, "不是漏洞！", false));
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(
                incomplete, "不是漏洞！", true));
        assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(incomplete, "存在漏洞！"));
        assertFalse(HitDefectAuditOrchestrator.shouldForceNeedsReview(complete, "不是漏洞！"));

        CallChainAuditContext missingCode = CallChainAuditContext.builder()
                .auditEvidence(completeEvidence)
                .missingCode(true)
                .build();
        assertTrue(HitDefectAuditOrchestrator.shouldForceNeedsReview(missingCode, "不是漏洞！"));
    }

    @Test
    void nonTerminalConclusionIsForcedToNeedsReviewBeforePersist() {
        // 「还不确定」是补码中间态，不得作为最终结论落库
        assertEquals("MODEL_UNCERTAIN_NOT_TERMINAL",
                HitDefectAuditOrchestrator.forcedReviewReason(null, "还不确定～", false));
        assertEquals("MODEL_UNCERTAIN_NOT_TERMINAL",
                HitDefectAuditOrchestrator.forcedReviewReason(null, "uncertain", false));
        // 完全无法解析出结论
        assertEquals("CONCLUSION_UNPARSEABLE",
                HitDefectAuditOrchestrator.forcedReviewReason(null, null, false));
        assertEquals("CONCLUSION_UNPARSEABLE",
                HitDefectAuditOrchestrator.forcedReviewReason(null, "  ", false));
        // 终局三值放行，走归一而非强制改写
        assertNull(HitDefectAuditOrchestrator.forcedReviewReason(null, "存在漏洞！", false));
        assertNull(HitDefectAuditOrchestrator.forcedReviewReason(null, "不是漏洞！", false));
        assertNull(HitDefectAuditOrchestrator.forcedReviewReason(null, "需要人工复核", false));
        // 证据护栏优先于终局判定：否定结论 + 证据缺失时强制人工复核
        CallChainAuditContext incomplete = CallChainAuditContext.builder()
                .auditEvidence(AuditEvidenceContext.unavailable("INCONCLUSIVE", "CALL_TARGET_UNRESOLVED"))
                .build();
        assertEquals("FINDING_EVIDENCE_MISSING",
                HitDefectAuditOrchestrator.forcedReviewReason(incomplete, "不是漏洞！", true));
    }

    @Test
    void workflowControlEventsDoNotPolluteTheStructuredModelAnswer() {
        String json = "{\"is_vulnerable\":\"需要人工复核\",\"status\":\"processing\"}";

        assertEquals(null, HitDefectAuditOrchestrator.selectVisibleAnswerChunk(
                "node_finished", null, "false", json));
        assertEquals(null, HitDefectAuditOrchestrator.selectVisibleAnswerChunk(
                "workflow_finished", json, json, json));
        assertEquals("!", HitDefectAuditOrchestrator.selectVisibleAnswerChunk(
                "workflow_finished", json + "!", json + "!", json));
        assertEquals(json, HitDefectAuditOrchestrator.selectVisibleAnswerChunk(
                "workflow_finished", json, json, ""));
    }

    @Test
    void supplementRuntimeIsNotRegisteredWhenFlagIsOff() {
        AuditSupplementRuntimeStore store = runtimeStore();
        HitDefectAuditOrchestrator orchestrator = orchestrator(store, policy(false, ""));
        Map<String, Object> inputs = new HashMap<>();

        AuditSupplementSession session = ReflectionTestUtils.invokeMethod(orchestrator,
                "registerSupplementSessionIfNeeded",
                9L, 99L, 1L, null, CallChainAuditContext.builder().defectId(99L).build(), null, inputs);

        assertEquals(null, session);
        assertFalse(inputs.containsKey("audit_token"));
        assertFalse(inputs.containsKey("project_id"));
        assertFalse(inputs.containsKey("defect_id"));
    }

    @Test
    void supplementRuntimeIsRegisteredAndInjectedWhenFlagIsOn() {
        AuditSupplementRuntimeStore store = runtimeStore();
        HitDefectAuditOrchestrator orchestrator = orchestrator(store, policy(true, ""));
        Map<String, Object> inputs = new HashMap<>();

        AuditSupplementSession session = ReflectionTestUtils.invokeMethod(orchestrator,
                "registerSupplementSessionIfNeeded",
                9L, 99L, 1L, null, CallChainAuditContext.builder().defectId(99L).build(), null, inputs);

        assertTrue(session != null && session.getTokenId() != null);
        // 只下发 DSL 声明过的 audit_token；project/defect 上下文由 token 绑定在服务端还原
        assertEquals(session.getTokenId(), inputs.get("audit_token"));
        assertFalse(inputs.containsKey("project_id"));
        assertFalse(inputs.containsKey("defect_id"));
        assertTrue(store.resolve(session.getTokenId()).isPresent());

        ReflectionTestUtils.invokeMethod(orchestrator, "removeSupplementSession", session);

        assertFalse(store.resolve(session.getTokenId()).isPresent());
    }

    @Test
    void supplementRuntimeRegistersForAllowlistedProjectWhenGlobalOff() {
        AuditSupplementRuntimeStore store = runtimeStore();
        HitDefectAuditOrchestrator orchestrator = orchestrator(store, policy(false, "9"));
        Map<String, Object> inputs = new HashMap<>();

        AuditSupplementSession session = ReflectionTestUtils.invokeMethod(orchestrator,
                "registerSupplementSessionIfNeeded",
                9L, 99L, 1L, null, CallChainAuditContext.builder().defectId(99L).build(), null, inputs);

        assertTrue(session != null);
        assertEquals(session.getTokenId(), inputs.get("audit_token"));
    }

    @Test
    void filterSupplementedFramesDropsAlreadySupplementedOnes() {
        CallChainFrame kept = frame("com.example.Foo.a()V");
        CallChainFrame droppedByLogical = frame("com.example.Bar.b()V");
        CallChainFrame droppedByNormalized = frame("com.example.Baz.c()V", "com.example.Baz$c()V");

        List<CallChainFrame> batch = Arrays.asList(kept, droppedByLogical, droppedByNormalized);
        Set<String> supplemented = new HashSet<>(Arrays.asList(
                "com.example.Bar.b()V", "com.example.Baz$c()V"));

        List<CallChainFrame> pending = HitDefectAuditOrchestrator.filterSupplementedFrames(batch, supplemented);
        assertEquals(Collections.singletonList(kept), pending);

        // 全部已补码 → 空批（分段循环据此跳过该批，不再重复发送）
        Set<String> all = new HashSet<>(Arrays.asList(
                "com.example.Foo.a()V", "com.example.Bar.b()V", "com.example.Baz$c()V"));
        assertTrue(HitDefectAuditOrchestrator.filterSupplementedFrames(batch, all).isEmpty());
        // 无补码记录 → 原样返回
        assertEquals(batch, HitDefectAuditOrchestrator.filterSupplementedFrames(batch, null));
    }

    @Test
    void seedingMarksOnlyFramesWithVisibleMethodBlocksAsProvided() {
        CallChainFrame withCode = frame("com.example.Foo.a()V");
        ReflectionTestUtils.setField(withCode, "methodBlock", "public void a() {}");
        CallChainFrame withoutCode = frame("com.example.Bar.b()V");
        CallChainFrame normalizedOnly = frame("com.example.Baz.c()V", "com.example.Baz$c()V");
        ReflectionTestUtils.setField(normalizedOnly, "methodBlock", "void c() {}");

        CallChainAuditContext ctx = CallChainAuditContext.builder()
                .chainFrames(Collections.singletonList(withCode))
                .relatedFrames(Arrays.asList(withoutCode, normalizedOnly))
                .build();
        Set<String> seeds = new HashSet<>();

        HitDefectAuditOrchestrator.seedAlreadyProvidedFrameSignatures(ctx, seeds);

        // 有方法体的帧按逻辑签名+规范化签名登记；无代码帧不登记（模型仍可按需索要）
        assertEquals(new HashSet<>(Arrays.asList("com.example.Foo.a()V",
                "com.example.Baz.c()V", "com.example.Baz$c()V")), seeds);
    }

    @Test
    void duplicateRequestGuidanceIsRecognizedAsGuidanceOnly() {
        assertTrue(HitDefectAuditOrchestrator.isGuidanceOnlySupplementChunk(
                com.codeaudit.code_audit_backend.config.AuditPromptDefaults.DUPLICATE_REQUESTED_METHODS_GUIDANCE));
        assertTrue(HitDefectAuditOrchestrator.isGuidanceOnlySupplementChunk(
                "【你请求的方法此前已提供过完整代码（略）】"));
        assertFalse(HitDefectAuditOrchestrator.isGuidanceOnlySupplementChunk(
                "### 补充方法实现: com.example.Foo.a()V\n```java\nvoid a() {}\n```"));
        assertFalse(HitDefectAuditOrchestrator.isGuidanceOnlySupplementChunk(""));
    }

    @Test
    void sessionSeedsAreSharedWithSupplementRuntime() {
        AuditSupplementRuntimeStore store = runtimeStore();
        HitDefectAuditOrchestrator orchestrator = orchestrator(store, policy(true, ""));
        AuditSupplementSession session = ReflectionTestUtils.invokeMethod(orchestrator,
                "registerSupplementSessionIfNeeded",
                9L, 99L, 1L, null, CallChainAuditContext.builder().defectId(99L).build(), null, new HashMap<>());

        Set<String> seeds = new HashSet<>(Collections.singletonList("com.example.Foo.a()V"));
        HitDefectAuditOrchestrator.syncSessionSupplementSeeds(session, seeds);

        assertTrue(session.getSupplementedSignatures().contains("com.example.Foo.a()V"));
        // 空输入/空会话不抛错
        HitDefectAuditOrchestrator.syncSessionSupplementSeeds(null, seeds);
        HitDefectAuditOrchestrator.syncSessionSupplementSeeds(session, null);

        ReflectionTestUtils.invokeMethod(orchestrator, "removeSupplementSession", session);
    }

    @Test
    void pathScopeMatchesByPathIdFirstThenKeyHash() {
        VulnerabilityAuditPath path = new VulnerabilityAuditPath();
        path.setId(7L);
        path.setPathKeyHash("abc123");

        assertTrue(HitDefectAuditOrchestrator.matchesPathScope(path, 7L, null));
        assertTrue(HitDefectAuditOrchestrator.matchesPathScope(path, 7L, "other"));
        assertTrue(HitDefectAuditOrchestrator.matchesPathScope(path, null, "abc123"));
        // pathId 未命中时不回退 hash；hash 不匹配/为空不放行
        assertFalse(HitDefectAuditOrchestrator.matchesPathScope(path, 8L, "abc123"));
        assertFalse(HitDefectAuditOrchestrator.matchesPathScope(path, null, "nope"));
        assertFalse(HitDefectAuditOrchestrator.matchesPathScope(path, null, " "));
        assertFalse(HitDefectAuditOrchestrator.matchesPathScope(path, null, null));
        assertFalse(HitDefectAuditOrchestrator.matchesPathScope(null, 7L, "abc123"));
    }

    @Test
    void rateLimitRetryUsesExponentialBackoffWithCap() {
        // base=20s：20s / 40s / 80s，第 4 次封顶 120s（20*2^3=160 → 120）
        assertEquals(20_000L, HitDefectAuditOrchestrator.rateLimitRetryDelayMs(1, 20));
        assertEquals(40_000L, HitDefectAuditOrchestrator.rateLimitRetryDelayMs(2, 20));
        assertEquals(80_000L, HitDefectAuditOrchestrator.rateLimitRetryDelayMs(3, 20));
        assertEquals(120_000L, HitDefectAuditOrchestrator.rateLimitRetryDelayMs(4, 20));
        assertEquals(120_000L, HitDefectAuditOrchestrator.rateLimitRetryDelayMs(9, 20));
        // base<=0 兜底为 1s
        assertEquals(1_000L, HitDefectAuditOrchestrator.rateLimitRetryDelayMs(1, 0));
    }

    private static CallChainFrame frame(String logicalSignature) {
        return frame(logicalSignature, null);
    }

    private static CallChainFrame frame(String logicalSignature, String normalizedSignature) {
        return CallChainFrame.builder()
                .logicalSignature(logicalSignature)
                .normalizedSignature(normalizedSignature)
                .build();
    }

    private VulnerabilityDTO vulnerability(Long id, Boolean hit, String type) {
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(id);
        vulnerability.setHit(hit);
        vulnerability.setType(type);
        return vulnerability;
    }

    private List<Long> ids(List<VulnerabilityDTO> findings) {
        java.util.ArrayList<Long> ids = new java.util.ArrayList<>();
        for (VulnerabilityDTO finding : findings) {
            ids.add(finding.getId());
        }
        return ids;
    }

    private static AuditSupplementRuntimeStore runtimeStore() {
        AuditSupplementTokenService tokenService = new AuditSupplementTokenService();
        ReflectionTestUtils.setField(tokenService, "ttlSeconds", 1800L);
        ReflectionTestUtils.setField(tokenService, "secret", "orchestrator-test-secret");
        return new AuditSupplementRuntimeStore(tokenService);
    }

    private static SupplementInDifyPolicy policy(boolean global, String projectIds) {
        SupplementInDifyPolicy policy = new SupplementInDifyPolicy();
        policy.setGlobalEnabledForTests(global);
        policy.setProjectIdsRawForTests(projectIds);
        return policy;
    }

    private static HitDefectAuditOrchestrator orchestrator(AuditSupplementRuntimeStore store,
                                                           SupplementInDifyPolicy policy) {
        return new HitDefectAuditOrchestrator(
                null, null, null, null, null, null, null, null, null, null, store, policy, null, null, null, null, null, null);
    }
}
