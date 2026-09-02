package com.codeaudit.reviewer.service;

import com.codeaudit.reviewer.model.CandidateDto;
import com.codeaudit.reviewer.model.ReviewRequest;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.Collections;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityReviewPromptBuilderTest {

    @Test
    void userPromptContainsLeanCandidateFactsAndOmitsRepeatedNarrative() {
        SecurityReviewPromptBuilder builder = new SecurityReviewPromptBuilder(new ObjectMapper());

        CandidateDto candidate = new CandidateDto();
        candidate.setFingerprint("agent:config:test");
        candidate.setModule("AUTHZ");
        candidate.setRuleKey("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED");
        candidate.setRuleVersion("2026.07.1");
        candidate.setEvidenceLevel("E1");
        candidate.setDescription("这段重复描述不应该再次发送给模型");
        candidate.setRecommendation("这段修复建议由平台展示，不需要占用复核上下文");
        candidate.setEvidenceJson("{"
                + "\"signal\":\"resource-id-without-scope-check\","
                + "\"facts\":{"
                + "\"entryLine\":8,"
                + "\"sinkLine\":10,"
                + "\"resourceParameter\":\"projectId\","
                + "\"detectedSink\":\"deleteById\","
                + "\"value\":\"super-secret\","
                + "\"rawValue\":\"another-secret\""
                + "},"
                + "\"limitations\":[\"当前为 Controller 局部启发式\"]"
                + "}");
        ReviewRequest request = new ReviewRequest();
        request.setRunId(1L);
        request.setProjectId(2L);
        request.setAuditTaskId(3L);
        request.setRunMode("STATIC_AI");
        request.setCandidates(Collections.singletonList(candidate));

        String prompt = builder.userPrompt(request, true);

        assertThat(prompt).contains("agent:config:test");
        assertThat(prompt).contains("2026.07.1");
        assertThat(prompt).contains("E1");
        assertThat(prompt).contains("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED");
        assertThat(prompt).contains("sinkLine");
        assertThat(prompt).contains("projectId");
        assertThat(prompt).contains("deleteById");
        assertThat(prompt).contains("2026.07.3");
        assertThat(prompt).doesNotContain("这段重复描述不应该再次发送给模型");
        assertThat(prompt).doesNotContain("这段修复建议由平台展示");
        assertThat(prompt).doesNotContain("super-secret");
        assertThat(prompt).doesNotContain("another-secret");
        assertThat(prompt).doesNotContain("evidenceJson");
        assertThat(builder.systemPrompt()).contains("decisions");
    }

    @Test
    void userPromptCanExcludeEvenDistilledEvidence() {
        SecurityReviewPromptBuilder builder = new SecurityReviewPromptBuilder(new ObjectMapper());
        CandidateDto candidate = new CandidateDto();
        candidate.setFingerprint("agent:config:test");
        candidate.setEvidenceJson("{\"facts\":{\"sinkLine\":10}}");

        ReviewRequest request = new ReviewRequest();
        request.setRunMode("STATIC_AI");
        request.setCandidates(Collections.singletonList(candidate));

        String prompt = builder.userPrompt(request, false);

        assertThat(prompt).doesNotContain("evidenceFacts");
        assertThat(prompt).doesNotContain("sinkLine");
    }
}
