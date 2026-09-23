package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintConfidencePolicy;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Last-mile confidence fill and upper-bound caps, invoked at persist entry
 * before any vulnerability DTO or evidence JSON is written.
 */
public final class ConfidenceScoreDefaults {

    public static final double CANDIDATE_CAP = 0.9d;
    public static final double NEGATIVE_CAP = 0.4d;
    public static final String FORMULA_STATIC = "staticVerdict";
    public static final String FORMULA_STATIC_BINARY = "staticVerdict+binaryRatio";

    private ConfidenceScoreDefaults() {
    }

    public static void applyBeforePersist(UnifiedFinding finding) {
        if (finding == null) {
            return;
        }
        if (finding.getProofStatus() == null) {
            finding.setProofStatus(FindingVerdict.CANDIDATE);
        }
        fillIfMissing(finding);
        enforceCaps(finding);
        ensureMinimalBreakdown(finding);
    }

    public static void fillIfMissing(UnifiedFinding finding) {
        if (finding == null || finding.getConfidenceScore() != null) {
            return;
        }
        finding.setConfidenceScore(TaintConfidencePolicy.staticVerdictConfidence(finding.getProofStatus()));
    }

    /**
     * Upper bounds only. CANDIDATE 0.9 is legal; never coerce it to 0.45.
     */
    public static void enforceCaps(UnifiedFinding finding) {
        if (finding == null || finding.getConfidenceScore() == null) {
            return;
        }
        FindingVerdict verdict = finding.getProofStatus();
        double score = finding.getConfidenceScore().doubleValue();
        if (verdict == FindingVerdict.CANDIDATE) {
            score = Math.min(score, CANDIDATE_CAP);
        } else if (verdict == FindingVerdict.SANITIZED || verdict == FindingVerdict.NOT_REACHABLE) {
            score = Math.min(score, NEGATIVE_CAP);
        }
        finding.setConfidenceScore(score);
    }

    public static void ensureMinimalBreakdown(UnifiedFinding finding) {
        if (finding == null || finding.getScoreBreakdown() != null) {
            return;
        }
        finding.setScoreBreakdown(staticBreakdown(finding.getProofStatus(),
                finding.getConfidenceScore() == null ? 0.45d : finding.getConfidenceScore().doubleValue()));
    }

    /**
     * Static-verdict breakdown: omits {@code basePercent}.
     */
    public static Map<String, Object> staticBreakdown(FindingVerdict verdict, double score) {
        boolean proven = verdict == FindingVerdict.PROVEN;
        boolean sinkish = proven || verdict == FindingVerdict.CANDIDATE;
        Map<String, Object> breakdown = new LinkedHashMap<String, Object>();
        breakdown.put("score", score);
        breakdown.put("propagationRatio", sinkish && proven ? 1.0d : 0.0d);
        breakdown.put("gapCreditRatio", 0.0d);
        breakdown.put("sinkConfirmed", Boolean.valueOf(proven));
        breakdown.put("totalChains", Integer.valueOf(1));
        breakdown.put("completedChains", Integer.valueOf(proven ? 1 : 0));
        breakdown.put("sinkConfirmedChains", Integer.valueOf(proven ? 1 : 0));
        breakdown.put("formula", FORMULA_STATIC);
        return breakdown;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> copyBreakdown(Object raw) {
        if (!(raw instanceof Map)) {
            return null;
        }
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        for (Map.Entry<?, ?> entry : ((Map<?, ?>) raw).entrySet()) {
            if (entry.getKey() != null) {
                out.put(String.valueOf(entry.getKey()), entry.getValue());
            }
        }
        return out.isEmpty() ? null : out;
    }
}
