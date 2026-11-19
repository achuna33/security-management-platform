package com.codeaudit.code_audit_backend.agent;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 进程内复核器单测：启发式阈值、候选截断、响应强校验（未知/缺失/非法 decision）
 * 与 fail-open 装配语义——全部为 Sidecar 迁移时逐条保真的不变量。
 */
class InProcessSecurityAgentReviewerTest {

    private InProcessSecurityAgentReviewer reviewer;

    @BeforeEach
    void setUp() throws Exception {
        reviewer = new InProcessSecurityAgentReviewer(null, null, null);
        Field enabled = InProcessSecurityAgentReviewer.class.getDeclaredField("enabled");
        enabled.setAccessible(true);
        enabled.setBoolean(reviewer, true);
    }

    private SecurityAgentCandidate candidate(String fingerprint, double confidence) {
        return SecurityAgentCandidate.builder()
                .fingerprint(fingerprint)
                .title("t-" + fingerprint)
                .severity("HIGH")
                .confidence(confidence)
                .build();
    }

    @Test
    void disabledReviewerMarksAllUnreviewed() throws Exception {
        Field enabled = InProcessSecurityAgentReviewer.class.getDeclaredField("enabled");
        enabled.setAccessible(true);
        enabled.setBoolean(reviewer, false);
        List<SecurityAgentCandidate> candidates = new ArrayList<SecurityAgentCandidate>();
        candidates.add(candidate("fp-1", 0.9));
        SecurityAgentReviewResult result = reviewer.review(SecurityAgentReviewContext.builder()
                .runMode("STATIC_AI")
                .candidates(candidates)
                .build());
        assertEquals(1, result.getCandidates().size());
        assertEquals("UNREVIEWED", result.getDecisions().get(0).getStatus());
        assertEquals("REVIEWER_DISABLED", result.getDecisions().get(0).getReasonCode());
    }

    @Test
    void heuristicPreservesBelowThresholdAsUnreviewed() {
        List<SecurityAgentCandidate> candidates = new ArrayList<SecurityAgentCandidate>();
        candidates.add(candidate("fp-high", 0.9));
        candidates.add(candidate("fp-low", 0.3));
        InProcessSecurityAgentReviewer.ReviewPayload payload =
                reviewer.heuristicReview(candidates, 0.75);
        SecurityAgentReviewResult result = reviewer.toResult(candidates, payload, "heuristic");
        assertEquals(2, result.getDecisions().size());
        assertEquals(2, result.getCandidates().size());
        assertEquals("fp-high", result.getCandidates().get(0).getFingerprint());
        assertEquals("UNREVIEWED", result.getDecisions().get(0).getStatus());
        assertEquals("EVIDENCE_REVIEW_REQUIRED", result.getDecisions().get(0).getReasonCode());
        assertEquals("UNREVIEWED", result.getDecisions().get(1).getStatus());
        assertEquals("CONFIDENCE_BELOW_THRESHOLD", result.getDecisions().get(1).getReasonCode());
    }

    @Test
    void normalizeCandidatesSortsByConfidenceDescAndTruncates() {
        List<SecurityAgentCandidate> candidates = new ArrayList<SecurityAgentCandidate>();
        candidates.add(candidate("fp-b", 0.5));
        candidates.add(candidate("fp-a", 0.5));
        candidates.add(candidate("fp-c", 0.95));
        candidates.add(candidate("fp-d", 0.1));
        List<SecurityAgentCandidate> normalized = reviewer.normalizeCandidates(candidates, 2);
        assertEquals(2, normalized.size());
        assertEquals("fp-c", normalized.get(0).getFingerprint(), "置信度最高者优先");
        assertEquals("fp-a", normalized.get(1).getFingerprint(), "同置信度按 fingerprint 字典序");
    }

    @Test
    void parseExtractsJsonFromWrappedTextAndValidatesOk() {
        List<SecurityAgentCandidate> candidates = new ArrayList<SecurityAgentCandidate>();
        candidates.add(candidate("fp-1", 0.9));
        candidates.add(candidate("fp-2", 0.4));
        String content = "模型回复前缀 {\"decisions\":["
                + "{\"fingerprint\":\"fp-1\",\"decision\":\"ACCEPTED\",\"reasonCode\":\"EVIDENCE_CLEAR\","
                + "\"reason\":\"证据充分\",\"confidence\":1.7},"
                + "{\"fingerprint\":\"fp-2\",\"decision\":\"REJECTED\",\"reasonCode\":\"INSUFFICIENT_EVIDENCE\","
                + "\"reason\":\"证据不足\",\"confidence\":0.2}"
                + "],\"capabilityGaps\":[],\"summary\":\"ok\"} 后缀";
        InProcessSecurityAgentReviewer.ReviewPayload payload =
                reviewer.validateStrict(candidates, reviewer.parse(content));
        assertEquals(2, payload.getDecisions().size());
        assertEquals(Double.valueOf(1.0D), payload.getDecisions().get(0).getConfidence(),
                "置信度需钳制到 [0,1]");
        SecurityAgentReviewResult result = reviewer.toResult(candidates, payload, "default");
        assertEquals(2, result.getCandidates().size());
        assertEquals("UNREVIEWED", result.getDecisions().get(1).getStatus());
        assertEquals("fp-1", result.getCandidates().get(0).getFingerprint());
    }

    @Test
    void validateRejectsUnknownFingerprint() {
        List<SecurityAgentCandidate> candidates = new ArrayList<SecurityAgentCandidate>();
        candidates.add(candidate("fp-1", 0.9));
        InProcessSecurityAgentReviewer.ReviewPayload payload =
                new InProcessSecurityAgentReviewer.ReviewPayload();
        InProcessSecurityAgentReviewer.PayloadDecision decision =
                new InProcessSecurityAgentReviewer.PayloadDecision();
        decision.setFingerprint("fp-unknown");
        decision.setDecision("ACCEPTED");
        payload.getDecisions().add(decision);
        assertThrows(IllegalStateException.class,
                () -> reviewer.validateStrict(candidates, payload));
    }

    @Test
    void validateRejectsMissingDecision() {
        List<SecurityAgentCandidate> candidates = new ArrayList<SecurityAgentCandidate>();
        candidates.add(candidate("fp-1", 0.9));
        candidates.add(candidate("fp-2", 0.4));
        InProcessSecurityAgentReviewer.ReviewPayload payload =
                new InProcessSecurityAgentReviewer.ReviewPayload();
        InProcessSecurityAgentReviewer.PayloadDecision decision =
                new InProcessSecurityAgentReviewer.PayloadDecision();
        decision.setFingerprint("fp-1");
        decision.setDecision("ACCEPTED");
        payload.getDecisions().add(decision);
        assertThrows(IllegalStateException.class,
                () -> reviewer.validateStrict(candidates, payload));
    }

    @Test
    void validateRejectsInvalidDecisionValue() {
        List<SecurityAgentCandidate> candidates = new ArrayList<SecurityAgentCandidate>();
        candidates.add(candidate("fp-1", 0.9));
        InProcessSecurityAgentReviewer.ReviewPayload payload =
                new InProcessSecurityAgentReviewer.ReviewPayload();
        InProcessSecurityAgentReviewer.PayloadDecision decision =
                new InProcessSecurityAgentReviewer.PayloadDecision();
        decision.setFingerprint("fp-1");
        decision.setDecision("MAYBE");
        payload.getDecisions().add(decision);
        assertThrows(IllegalStateException.class,
                () -> reviewer.validateStrict(candidates, payload));
    }

    @Test
    void toResultKeepsUncoveredCandidatesAsFailOpenUnreviewed() {
        List<SecurityAgentCandidate> candidates = new ArrayList<SecurityAgentCandidate>();
        candidates.add(candidate("fp-covered", 0.9));
        candidates.add(candidate("fp-missing", 0.8));
        InProcessSecurityAgentReviewer.ReviewPayload payload =
                new InProcessSecurityAgentReviewer.ReviewPayload();
        InProcessSecurityAgentReviewer.PayloadDecision decision =
                new InProcessSecurityAgentReviewer.PayloadDecision();
        decision.setFingerprint("fp-covered");
        decision.setDecision("ACCEPTED");
        payload.getDecisions().add(decision);
        SecurityAgentReviewResult result = reviewer.toResult(candidates, payload, "default");
        assertEquals(2, result.getCandidates().size(), "缺决策的候选按 fail-open 保留");
        SecurityAgentReviewDecision missing = result.getDecisions().get(1);
        assertEquals("UNREVIEWED", missing.getStatus());
        assertEquals("NOT_REVIEWED", missing.getReasonCode());
    }

    @Test
    void systemPromptKeepsJsonOnlyContract() {
        String prompt = reviewer.systemPrompt();
        assertTrue(prompt.contains("只输出 JSON"));
        assertTrue(prompt.contains("UNREVIEWED"));
        assertEquals("2026.11.17.1", InProcessSecurityAgentReviewer.PROMPT_VERSION);
    }
}
