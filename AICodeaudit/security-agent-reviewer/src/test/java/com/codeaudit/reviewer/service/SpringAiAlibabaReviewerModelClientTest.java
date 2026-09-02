package com.codeaudit.reviewer.service;

import com.codeaudit.reviewer.model.CandidateDto;
import com.codeaudit.reviewer.model.ReviewDecision;
import com.codeaudit.reviewer.model.ReviewRequest;
import com.codeaudit.reviewer.model.ReviewResponse;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.Collections;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SpringAiAlibabaReviewerModelClientTest {

    private final SpringAiAlibabaReviewerModelClient client =
            new SpringAiAlibabaReviewerModelClient(
                    new SecurityReviewPromptBuilder(new ObjectMapper()),
                    new ObjectMapper());

    @Test
    void validatesCompleteKnownDecisionSet() {
        ReviewResponse response = new ReviewResponse();
        response.setDecisions(Collections.singletonList(decision("known", "accepted")));

        ReviewResponse validated = client.validate(
                request(candidate("known")), response);

        assertThat(validated.getDecisions().get(0).getDecision()).isEqualTo("ACCEPTED");
        assertThat(validated.getPromptVersion()).isEqualTo("2026.07.3");
    }

    @Test
    void rejectsUnknownFingerprint() {
        ReviewResponse response = new ReviewResponse();
        response.setDecisions(Collections.singletonList(decision("unknown", "REJECTED")));

        assertThatThrownBy(() -> client.validate(request(candidate("known")), response))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("unknown review fingerprint");
    }

    @Test
    void rejectsIncompleteDecisionSet() {
        ReviewResponse response = new ReviewResponse();

        assertThatThrownBy(() -> client.validate(request(candidate("known")), response))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("incomplete");
    }

    private ReviewRequest request(CandidateDto candidate) {
        ReviewRequest request = new ReviewRequest();
        request.setRunMode("STATIC_AI");
        request.setCandidates(Collections.singletonList(candidate));
        return request;
    }

    private CandidateDto candidate(String fingerprint) {
        CandidateDto candidate = new CandidateDto();
        candidate.setFingerprint(fingerprint);
        candidate.setConfidence(0.9D);
        return candidate;
    }

    private ReviewDecision decision(String fingerprint, String value) {
        ReviewDecision decision = new ReviewDecision();
        decision.setFingerprint(fingerprint);
        decision.setDecision(value);
        return decision;
    }
}
