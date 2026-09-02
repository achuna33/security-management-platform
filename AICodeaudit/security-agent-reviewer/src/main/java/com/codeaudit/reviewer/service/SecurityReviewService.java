package com.codeaudit.reviewer.service;

import com.codeaudit.reviewer.config.ReviewerRuntimeConfig;
import com.codeaudit.reviewer.config.ReviewerRuntimeConfigService;
import com.codeaudit.reviewer.model.CandidateDto;
import com.codeaudit.reviewer.model.ReviewDecision;
import com.codeaudit.reviewer.model.ReviewRequest;
import com.codeaudit.reviewer.model.ReviewResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

@Service
public class SecurityReviewService {

    private final ReviewerRuntimeConfigService configService;
    private final SecurityReviewerModelClient modelClient;

    @Autowired
    public SecurityReviewService(ReviewerRuntimeConfigService configService,
                                 SecurityReviewerModelClient modelClient) {
        this.configService = configService;
        this.modelClient = modelClient;
    }

    public ReviewResponse review(ReviewRequest request) {
        ReviewerRuntimeConfig config = configService.snapshot();
        return review(request, config);
    }

    public ReviewResponse test(ReviewerRuntimeConfig config) {
        ReviewRequest request = new ReviewRequest();
        request.setRunMode("STATIC_AI");
        request.setCandidates(new ArrayList<>());
        return modelClient.review(request, config);
    }

    private ReviewResponse review(ReviewRequest request, ReviewerRuntimeConfig config) {
        List<CandidateDto> candidates = normalizeCandidates(
                request.getCandidates(), config.getMaxCandidates());
        ReviewRequest normalized = new ReviewRequest();
        normalized.setRunId(request.getRunId());
        normalized.setProjectId(request.getProjectId());
        normalized.setAuditTaskId(request.getAuditTaskId());
        normalized.setRunMode(request.getRunMode());
        normalized.setCandidates(candidates);

        if (config.isModelEnabled()) {
            try {
                ReviewResponse response = modelClient.review(normalized, config);
                populateCompatibilityFields(response);
                response.setPromptVersion(SecurityReviewPromptBuilder.PROMPT_VERSION);
                return response;
            } catch (RuntimeException error) {
                return handleModelFailure(candidates, error, config);
            }
        }
        ReviewResponse response = heuristicReview(candidates, config.getMinConfidence());
        response.getCapabilityGaps().add("模型复核未启用，当前仅执行本地启发式筛选");
        response.setSummary("local heuristic review");
        response.setPromptVersion(SecurityReviewPromptBuilder.PROMPT_VERSION);
        return response;
    }

    private ReviewResponse handleModelFailure(List<CandidateDto> candidates,
                                              RuntimeException error,
                                              ReviewerRuntimeConfig config) {
        if (!config.isFailOpen()) {
            throw error;
        }
        ReviewResponse response = heuristicReview(candidates, config.getMinConfidence());
        response.getCapabilityGaps().add(
                "AI 模型复核失败，已按 fail-open 策略保留高置信候选: " + error.getMessage());
        response.setSummary("fallback heuristic review after model failure");
        response.setPromptVersion(SecurityReviewPromptBuilder.PROMPT_VERSION);
        return response;
    }

    private List<CandidateDto> normalizeCandidates(List<CandidateDto> input, int maxCandidates) {
        List<CandidateDto> candidates = input == null ? new ArrayList<>() : new ArrayList<>(input);
        candidates.sort(Comparator
                .comparing((CandidateDto item) -> score(item), Comparator.reverseOrder())
                .thenComparing(item -> item.getFingerprint() == null ? "" : item.getFingerprint()));
        int limit = Math.max(1, maxCandidates);
        return candidates.size() > limit ? new ArrayList<>(candidates.subList(0, limit)) : candidates;
    }

    private ReviewResponse heuristicReview(List<CandidateDto> candidates, double minConfidence) {
        ReviewResponse response = new ReviewResponse();
        for (CandidateDto candidate : candidates) {
            if (candidate == null || candidate.getFingerprint() == null || candidate.getFingerprint().trim().isEmpty()) {
                continue;
            }
            if (score(candidate) >= minConfidence) {
                addDecision(response, candidate, "ACCEPTED",
                        "CONFIDENCE_THRESHOLD_MET",
                        "候选置信度达到本地复核阈值");
            } else {
                addDecision(response, candidate, "REJECTED",
                        "CONFIDENCE_BELOW_THRESHOLD",
                        "候选置信度低于本地复核阈值");
            }
        }
        populateCompatibilityFields(response);
        return response;
    }

    private void addDecision(ReviewResponse response,
                             CandidateDto candidate,
                             String decision,
                             String reasonCode,
                             String reason) {
        ReviewDecision item = new ReviewDecision();
        item.setFingerprint(candidate.getFingerprint());
        item.setDecision(decision);
        item.setReasonCode(reasonCode);
        item.setReason(reason);
        item.setConfidence(score(candidate));
        response.getDecisions().add(item);
    }

    private void populateCompatibilityFields(ReviewResponse response) {
        if (response == null) {
            throw new IllegalStateException("model returned empty review response");
        }
        if (response.getAcceptedFingerprints() == null) {
            response.setAcceptedFingerprints(new ArrayList<>());
        }
        if (response.getRejectedFingerprints() == null) {
            response.setRejectedFingerprints(new ArrayList<>());
        }
        response.getAcceptedFingerprints().clear();
        response.getRejectedFingerprints().clear();
        if (response.getDecisions() == null) {
            response.setDecisions(new ArrayList<>());
            return;
        }
        for (ReviewDecision item : response.getDecisions()) {
            if (item == null || item.getFingerprint() == null) {
                continue;
            }
            if ("ACCEPTED".equalsIgnoreCase(item.getDecision())) {
                response.getAcceptedFingerprints().add(item.getFingerprint());
            } else if ("REJECTED".equalsIgnoreCase(item.getDecision())) {
                response.getRejectedFingerprints().add(item.getFingerprint());
            }
        }
    }

    private Double score(CandidateDto candidate) {
        return candidate != null && candidate.getConfidence() != null ? candidate.getConfidence() : 0D;
    }
}
