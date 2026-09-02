package com.codeaudit.reviewer.service;

import com.alibaba.cloud.ai.dashscope.api.DashScopeApi;
import com.alibaba.cloud.ai.dashscope.chat.DashScopeChatModel;
import com.alibaba.cloud.ai.dashscope.chat.DashScopeChatOptions;
import com.codeaudit.reviewer.config.ReviewerRuntimeConfig;
import com.codeaudit.reviewer.model.CandidateDto;
import com.codeaudit.reviewer.model.ReviewDecision;
import com.codeaudit.reviewer.model.ReviewRequest;
import com.codeaudit.reviewer.model.ReviewResponse;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

@Component
public class SpringAiAlibabaReviewerModelClient implements SecurityReviewerModelClient {

    private final SecurityReviewPromptBuilder promptBuilder;
    private final ObjectMapper objectMapper;
    private volatile ClientHolder currentClient;

    public SpringAiAlibabaReviewerModelClient(SecurityReviewPromptBuilder promptBuilder,
                                              ObjectMapper objectMapper) {
        this.promptBuilder = promptBuilder;
        this.objectMapper = objectMapper;
    }

    @Override
    public ReviewResponse review(ReviewRequest request, ReviewerRuntimeConfig config) {
        String content = chatClient(config).prompt()
                .system(promptBuilder.systemPrompt())
                .user(promptBuilder.userPrompt(request, config.isIncludeEvidence()))
                .call()
                .content();
        return validate(request, parse(content));
    }

    private ChatClient chatClient(ReviewerRuntimeConfig config) {
        String fingerprint = fingerprint(config);
        ClientHolder holder = currentClient;
        if (holder != null && holder.fingerprint.equals(fingerprint)) {
            return holder.client;
        }
        synchronized (this) {
            holder = currentClient;
            if (holder == null || !holder.fingerprint.equals(fingerprint)) {
                DashScopeApi.Builder apiBuilder = DashScopeApi.builder()
                        .apiKey(config.getApiKey());
                if (StringUtils.hasText(config.getEndpoint())) {
                    apiBuilder.baseUrl(config.getEndpoint());
                }
                DashScopeChatOptions options = DashScopeChatOptions.builder()
                        .model(config.getModelName())
                        .temperature(config.getTemperature())
                        .build();
                DashScopeChatModel model = DashScopeChatModel.builder()
                        .dashScopeApi(apiBuilder.build())
                        .defaultOptions(options)
                        .build();
                holder = new ClientHolder(fingerprint, ChatClient.create(model));
                currentClient = holder;
            }
            return holder.client;
        }
    }

    private String fingerprint(ReviewerRuntimeConfig config) {
        return Integer.toHexString((
                config.getProvider()
                        + "|" + config.getEndpoint()
                        + "|" + config.getApiKey()
                        + "|" + config.getModelName()
                        + "|" + config.getTemperature()).hashCode());
    }

    private ReviewResponse parse(String content) {
        if (content == null || content.trim().isEmpty()) {
            throw new IllegalStateException("empty model response");
        }
        String json = extractJson(content);
        try {
            return objectMapper.readValue(json, ReviewResponse.class);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("model response is not valid ReviewResponse JSON", e);
        }
    }

    ReviewResponse validate(ReviewRequest request, ReviewResponse response) {
        if (response == null || response.getDecisions() == null) {
            throw new IllegalStateException("model response decisions are required");
        }
        LinkedHashMap<String, CandidateDto> requested = new LinkedHashMap<>();
        if (request != null && request.getCandidates() != null) {
            for (CandidateDto candidate : request.getCandidates()) {
                if (candidate == null || !StringUtils.hasText(candidate.getFingerprint())) {
                    continue;
                }
                String fingerprint = candidate.getFingerprint().trim();
                if (requested.put(fingerprint, candidate) != null) {
                    throw new IllegalStateException("duplicate request fingerprint: " + fingerprint);
                }
            }
        }

        Map<String, ReviewDecision> decisions = new LinkedHashMap<>();
        for (ReviewDecision item : response.getDecisions()) {
            if (item == null || !StringUtils.hasText(item.getFingerprint())) {
                throw new IllegalStateException("review decision fingerprint is required");
            }
            String fingerprint = item.getFingerprint().trim();
            if (!requested.containsKey(fingerprint)) {
                throw new IllegalStateException("unknown review fingerprint: " + fingerprint);
            }
            String decision = normalizeDecision(item.getDecision());
            item.setFingerprint(fingerprint);
            item.setDecision(decision);
            item.setReasonCode(safeText(item.getReasonCode(), 64));
            item.setReason(safeText(item.getReason(), 1000));
            item.setConfidence(normalizeConfidence(item.getConfidence()));
            if (decisions.put(fingerprint, item) != null) {
                throw new IllegalStateException("duplicate review fingerprint: " + fingerprint);
            }
        }
        if (decisions.size() != requested.size()) {
            Set<String> missing = new HashSet<>(requested.keySet());
            missing.removeAll(decisions.keySet());
            throw new IllegalStateException("model response is incomplete, missing fingerprint: "
                    + (missing.isEmpty() ? "unknown" : missing.iterator().next()));
        }
        response.setPromptVersion(SecurityReviewPromptBuilder.PROMPT_VERSION);
        return response;
    }

    private String normalizeDecision(String value) {
        if ("ACCEPTED".equalsIgnoreCase(value)) {
            return "ACCEPTED";
        }
        if ("REJECTED".equalsIgnoreCase(value)) {
            return "REJECTED";
        }
        throw new IllegalStateException("invalid review decision: " + value);
    }

    private Double normalizeConfidence(Double value) {
        if (value == null) {
            return null;
        }
        return Math.max(0D, Math.min(1D, value));
    }

    private String safeText(String value, int maxLength) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        String normalized = value.trim();
        return normalized.length() > maxLength ? normalized.substring(0, maxLength) : normalized;
    }

    private String extractJson(String content) {
        String value = content.trim();
        int start = value.indexOf('{');
        int end = value.lastIndexOf('}');
        if (start >= 0 && end > start) {
            return value.substring(start, end + 1);
        }
        return value;
    }

    private static final class ClientHolder {
        private final String fingerprint;
        private final ChatClient client;

        private ClientHolder(String fingerprint, ChatClient client) {
            this.fingerprint = fingerprint;
            this.client = client;
        }
    }
}
