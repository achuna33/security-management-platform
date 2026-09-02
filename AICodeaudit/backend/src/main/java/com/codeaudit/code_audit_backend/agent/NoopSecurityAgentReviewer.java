package com.codeaudit.code_audit_backend.agent;

import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collections;

@Component
public class NoopSecurityAgentReviewer implements SecurityAgentReviewer {

    @Override
    public String runMode() {
        return SecurityAgentModules.DEFAULT_RUN_MODE;
    }

    @Override
    public SecurityAgentReviewResult review(SecurityAgentReviewContext context) {
        java.util.List<SecurityAgentCandidate> candidates =
                context != null && context.getCandidates() != null
                        ? context.getCandidates()
                        : Collections.<SecurityAgentCandidate>emptyList();
        return SecurityAgentReviewResult.builder()
                .candidates(candidates)
                .decisions(unreviewed(candidates))
                .capabilityGaps(new ArrayList<String>())
                .summary("STATIC_ONLY")
                .build();
    }

    private java.util.List<SecurityAgentReviewDecision> unreviewed(
            java.util.List<SecurityAgentCandidate> candidates) {
        java.util.List<SecurityAgentReviewDecision> decisions =
                new ArrayList<SecurityAgentReviewDecision>();
        for (SecurityAgentCandidate candidate : candidates) {
            if (candidate == null) {
                continue;
            }
            decisions.add(SecurityAgentReviewDecision.builder()
                    .fingerprint(candidate.getFingerprint())
                    .status(SecurityAgentReviewStatus.UNREVIEWED.value())
                    .reasonCode("STATIC_ONLY")
                    .reason("静态模式未执行 AI 复核")
                    .build());
        }
        return decisions;
    }
}
