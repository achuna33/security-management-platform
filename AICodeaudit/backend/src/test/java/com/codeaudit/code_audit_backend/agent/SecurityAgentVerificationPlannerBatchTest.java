package com.codeaudit.code_audit_backend.agent;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 本方案 S3-2：批量模式下 Planner 一次提交全部候选；
 * 缺席元素（verifier 侧隔离失败）回落本地静态并显式标注 VERIFIER_WORKER_FALLBACK。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SecurityAgentVerificationPlannerBatchTest {

    @Mock
    private SecurityAgentVerifyWorkerClient workerClient;

    @Test
    void batchPrefetchReplacesPerCandidateWorkerCallsAndMarksDegradation() throws Exception {
        SecurityAgentCandidate hit = candidate("fp-hit");
        SecurityAgentCandidate missing = candidate("fp-missing");
        SecurityAgentStaticVerifier local = new SecurityAgentStaticVerifier() {
            @Override
            public boolean supports(SecurityAgentCandidate candidate) {
                return true;
            }

            @Override
            public SecurityAgentVerifyResult verify(SecurityAgentAnalysisContext context,
                                                    SecurityAgentCandidate candidate) {
                return SecurityAgentVerifyResult.builder()
                        .fingerprint(candidate.getFingerprint())
                        .queryKey(candidate.getRuleKey() + ".STATIC_V0")
                        .queryVersion(SecurityAgentVerificationPlanner.QUERY_PACK_VERSION)
                        .status("INCONCLUSIVE")
                        .evidenceLevel("PARTIAL")
                        .reasonCode("LOCAL_ONLY")
                        .reason("本地静态验证")
                        .build();
            }
        };
        when(workerClient.available()).thenReturn(true);
        when(workerClient.isBatchEnabled()).thenReturn(true);
        Map<String, SecurityAgentVerifyResult> batch = new HashMap<String, SecurityAgentVerifyResult>();
        batch.put("fp-hit", SecurityAgentVerifyResult.builder()
                .fingerprint("fp-hit")
                .queryKey("SQLI_CONCAT.WORKER_V1")
                .queryVersion("2026.07.v1")
                .status("VERIFIED")
                .evidenceLevel("CONFIRMED")
                .reasonCode("TAINT_REACHABLE")
                .build());
        when(workerClient.verifyBatch(any(SecurityAgentAnalysisContext.class), anyList())).thenReturn(batch);

        SecurityAgentVerificationPlanner planner = new SecurityAgentVerificationPlanner(
                Arrays.asList(local), null, workerClient);
        SecurityAgentVerificationPlanResult result = planner.verify(context(), Arrays.asList(hit, missing));

        // 批量路径：不再逐候选调用 worker
        verify(workerClient, never()).verify(any(SecurityAgentAnalysisContext.class),
                any(SecurityAgentCandidate.class));
        // 命中候选走 worker 结果；缺席候选回落本地并带降级标注
        String hitEvidence = result.getCandidates().get(0).getEvidenceJson();
        String missingEvidence = result.getCandidates().get(1).getEvidenceJson();
        assertTrue(hitEvidence.contains("SQLI_CONCAT.WORKER_V1"), hitEvidence);
        assertTrue(hitEvidence.contains("WORKER"), hitEvidence);
        assertTrue(missingEvidence.contains("VERIFIER_WORKER_FALLBACK"), missingEvidence);
        assertTrue(missingEvidence.contains("LOCAL_STATIC_FALLBACK"), missingEvidence);
    }

    @Test
    void batchDisabledKeepsPerCandidatePath() throws Exception {
        when(workerClient.available()).thenReturn(true);
        when(workerClient.isBatchEnabled()).thenReturn(false);
        when(workerClient.verify(any(SecurityAgentAnalysisContext.class),
                any(SecurityAgentCandidate.class))).thenReturn(null);

        SecurityAgentStaticVerifier local = new SecurityAgentStaticVerifier() {
            @Override
            public boolean supports(SecurityAgentCandidate candidate) {
                return true;
            }

            @Override
            public SecurityAgentVerifyResult verify(SecurityAgentAnalysisContext context,
                                                    SecurityAgentCandidate candidate) {
                return SecurityAgentVerifyResult.builder()
                        .fingerprint(candidate.getFingerprint())
                        .status("INCONCLUSIVE")
                        .build();
            }
        };
        SecurityAgentVerificationPlanner planner = new SecurityAgentVerificationPlanner(
                Arrays.asList(local), null, workerClient);
        planner.verify(context(), Arrays.asList(candidate("fp-1")));

        verify(workerClient, never()).verifyBatch(any(SecurityAgentAnalysisContext.class), anyList());
        verify(workerClient).verify(any(SecurityAgentAnalysisContext.class), any(SecurityAgentCandidate.class));
    }

    private static SecurityAgentCandidate candidate(String fingerprint) {
        return SecurityAgentCandidate.builder()
                .module("web")
                .ruleKey("SQLI_CONCAT")
                .ruleVersion("1.0")
                .fingerprint(fingerprint)
                .title("SQL 注入候选")
                .severity("HIGH")
                .filePath("com/demo/UserDao.java")
                .lineNumber(88)
                .confidence(0.7D)
                .evidenceLevel("CANDIDATE")
                .verificationStatus("PENDING")
                .build();
    }

    private static SecurityAgentAnalysisContext context() {
        return SecurityAgentAnalysisContext.builder()
                .projectId(7L)
                .runId(42L)
                .auditTaskId(1043L)
                .artifactPath(java.nio.file.Paths.get("/tmp/demo.war"))
                .artifactSha256("abc")
                .build();
    }
}
