package com.codeaudit.code_audit_backend.analysis;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

class ConfidenceScoreDefaultsTest {

    @Test
    void dualEmptyBecomesCandidate045() {
        UnifiedFinding finding = new UnifiedFinding();
        ConfidenceScoreDefaults.applyBeforePersist(finding);
        assertEquals(FindingVerdict.CANDIDATE, finding.getProofStatus());
        assertEquals(0.45d, finding.getConfidenceScore(), 0.0001d);
        assertEquals(ConfidenceScoreDefaults.FORMULA_STATIC, finding.getScoreBreakdown().get("formula"));
        assertFalse(finding.getScoreBreakdown().containsKey("basePercent"));
    }

    @Test
    void candidate09SurvivesCaps() {
        UnifiedFinding finding = UnifiedFinding.builder()
                .proofStatus(FindingVerdict.CANDIDATE)
                .confidenceScore(0.9d)
                .build();
        ConfidenceScoreDefaults.applyBeforePersist(finding);
        assertEquals(0.9d, finding.getConfidenceScore(), 0.0001d);
    }

    @Test
    void candidateAboveCapIsClampedTo09Not045() {
        UnifiedFinding finding = UnifiedFinding.builder()
                .proofStatus(FindingVerdict.CANDIDATE)
                .confidenceScore(0.95d)
                .build();
        ConfidenceScoreDefaults.enforceCaps(finding);
        assertEquals(0.9d, finding.getConfidenceScore(), 0.0001d);
    }

    @Test
    void sanitizedAboveCapIsClampedTo04() {
        UnifiedFinding finding = UnifiedFinding.builder()
                .proofStatus(FindingVerdict.SANITIZED)
                .confidenceScore(0.8d)
                .build();
        ConfidenceScoreDefaults.enforceCaps(finding);
        assertEquals(0.4d, finding.getConfidenceScore(), 0.0001d);
    }

    @Test
    void provenMissingScoreFills095() {
        UnifiedFinding finding = UnifiedFinding.builder()
                .proofStatus(FindingVerdict.PROVEN)
                .build();
        ConfidenceScoreDefaults.fillIfMissing(finding);
        assertEquals(0.95d, finding.getConfidenceScore(), 0.0001d);
    }

    @Test
    void existingBreakdownIsNotReplaced() {
        java.util.Map<String, Object> existing = new java.util.LinkedHashMap<String, Object>();
        existing.put("formula", "go-deep");
        existing.put("basePercent", Integer.valueOf(50));
        UnifiedFinding finding = UnifiedFinding.builder()
                .proofStatus(FindingVerdict.PROVEN)
                .confidenceScore(1.0d)
                .scoreBreakdown(existing)
                .build();
        ConfidenceScoreDefaults.ensureMinimalBreakdown(finding);
        assertEquals("go-deep", finding.getScoreBreakdown().get("formula"));
        assertEquals(Integer.valueOf(50), finding.getScoreBreakdown().get("basePercent"));
    }

    @Test
    void staticBreakdownOmitsBasePercent() {
        java.util.Map<String, Object> breakdown =
                ConfidenceScoreDefaults.staticBreakdown(FindingVerdict.CANDIDATE, 0.45d);
        assertNull(breakdown.get("basePercent"));
        assertFalse(breakdown.containsKey("basePercent"));
        assertEquals(ConfidenceScoreDefaults.FORMULA_STATIC, breakdown.get("formula"));
    }
}
