package com.codeaudit.reviewer.service;

import com.codeaudit.reviewer.config.ReviewerProperties;
import com.codeaudit.reviewer.config.ReviewerRuntimeConfigService;
import com.codeaudit.reviewer.model.CandidateDto;
import com.codeaudit.reviewer.model.ReviewRequest;
import com.codeaudit.reviewer.model.ReviewResponse;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityReviewServiceTest {

    @Test
    void localFallbackAcceptsHighConfidenceCandidates() {
        ReviewerProperties properties = new ReviewerProperties();
        properties.setModelEnabled(false);
        properties.setMinConfidence(0.8D);
        SecurityReviewService service = new SecurityReviewService(
                new ReviewerRuntimeConfigService(properties),
                (request, config) -> new ReviewResponse());

        ReviewResponse response = service.review(request(
                candidate("high", 0.91D),
                candidate("low", 0.51D)));

        assertThat(response.getAcceptedFingerprints()).containsExactly("high");
        assertThat(response.getRejectedFingerprints()).containsExactly("low");
        assertThat(response.getDecisions()).hasSize(2);
        assertThat(response.getPromptVersion()).isEqualTo("2026.07.3");
        assertThat(response.getCapabilityGaps()).hasSize(1);
    }

    @Test
    void modelFailureCanFailOpenToHeuristicReview() {
        ReviewerProperties properties = new ReviewerProperties();
        properties.setModelEnabled(true);
        properties.setFailOpen(true);
        SecurityReviewService service = new SecurityReviewService(
                new ReviewerRuntimeConfigService(properties),
                (request, config) -> {
            throw new IllegalStateException("boom");
        });

        ReviewResponse response = service.review(request(candidate("kept", 0.91D)));

        assertThat(response.getAcceptedFingerprints()).containsExactly("kept");
        assertThat(response.getDecisions()).hasSize(1);
        assertThat(response.getCapabilityGaps()).anyMatch(item -> item.contains("fail-open"));
    }

    private ReviewRequest request(CandidateDto... candidates) {
        ReviewRequest request = new ReviewRequest();
        request.setRunMode("STATIC_AI");
        request.setCandidates(Arrays.asList(candidates));
        return request;
    }

    private CandidateDto candidate(String fingerprint, Double confidence) {
        CandidateDto candidate = new CandidateDto();
        candidate.setFingerprint(fingerprint);
        candidate.setConfidence(confidence);
        return candidate;
    }
}
