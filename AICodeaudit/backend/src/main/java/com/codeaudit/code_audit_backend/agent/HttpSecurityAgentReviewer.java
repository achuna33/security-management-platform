package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;
import lombok.Data;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestTemplate;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.time.LocalDateTime;

@Slf4j
@Component
public class HttpSecurityAgentReviewer implements SecurityAgentReviewer {

    @Value("${security-agent.reviewer.enabled:false}")
    private boolean enabled;

    @Value("${security-agent.reviewer.endpoint:}")
    private String endpoint;

    @Value("${security-agent.reviewer.run-mode:STATIC_AI}")
    private String configuredRunMode;

    @Value("${security-agent.reviewer.connect-timeout-ms:3000}")
    private int connectTimeoutMs;

    @Value("${security-agent.reviewer.read-timeout-ms:15000}")
    private int readTimeoutMs;

    @Value("${security-agent.reviewer.token:}")
    private String token;

    private volatile RestTemplate client;

    @Override
    public String runMode() {
        return StringUtils.hasText(configuredRunMode)
                ? configuredRunMode.trim().toUpperCase(Locale.ROOT)
                : "STATIC_AI";
    }

    @Override
    public SecurityAgentReviewResult review(SecurityAgentReviewContext context) {
        List<SecurityAgentCandidate> candidates = safeCandidates(context);
        if (!enabled || !StringUtils.hasText(endpoint)) {
            return SecurityAgentReviewResult.builder()
                    .candidates(candidates)
                    .decisions(unreviewed(candidates, "REVIEWER_DISABLED",
                            "AI 复核器未启用或 endpoint 未配置"))
                    .capabilityGaps(singletonGap("AI 复核器未启用或 endpoint 未配置"))
                    .summary("http reviewer disabled")
                    .build();
        }
        try {
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_JSON);
            if (StringUtils.hasText(token)) {
                headers.setBearerAuth(token.trim());
            }
            ResponseEntity<String> response = restTemplate().exchange(
                    endpoint.trim(),
                    HttpMethod.POST,
                    new HttpEntity<SecurityAgentReviewContext>(context, headers),
                    String.class);
            if (!response.getStatusCode().is2xxSuccessful() || !StringUtils.hasText(response.getBody())) {
                return SecurityAgentReviewResult.builder()
                        .candidates(candidates)
                        .decisions(unreviewed(candidates, "EMPTY_RESPONSE",
                                "AI 复核器返回空结果"))
                        .capabilityGaps(singletonGap("AI 复核器返回空结果: " + response.getStatusCodeValue()))
                        .summary("http reviewer empty response")
                        .build();
            }
            ReviewerHttpResponse body = JSON.parseObject(response.getBody(), ReviewerHttpResponse.class);
            if (body == null) {
                return SecurityAgentReviewResult.builder()
                        .candidates(candidates)
                        .decisions(unreviewed(candidates, "PARSE_FAILED",
                                "AI 复核器响应无法解析"))
                        .capabilityGaps(singletonGap("AI 复核器响应无法解析"))
                        .summary("http reviewer parse failed")
                        .build();
            }
            ValidatedReview validated = validate(candidates, body);
            return SecurityAgentReviewResult.builder()
                    .candidates(validated.retainedCandidates)
                    .decisions(validated.decisions)
                    .capabilityGaps(body.getCapabilityGaps() != null
                            ? body.getCapabilityGaps()
                            : new ArrayList<String>())
                    .summary(StringUtils.hasText(body.getSummary()) ? body.getSummary() : "http reviewer")
                    .build();
        } catch (Exception e) {
            log.warn("Security Agent HTTP reviewer failed: {}", e.getMessage());
            return SecurityAgentReviewResult.builder()
                    .candidates(candidates)
                    .decisions(unreviewed(candidates, "REVIEW_FAILED",
                            "AI 复核器调用或响应校验失败"))
                    .capabilityGaps(singletonGap("AI 复核器调用失败: " + e.getMessage()))
                    .summary("http reviewer failed")
                    .build();
        }
    }

    public SecurityAgentReviewerStatus probe() {
        LocalDateTime checkedAt = LocalDateTime.now();
        if (!enabled || !StringUtils.hasText(endpoint)) {
            return SecurityAgentReviewerStatus.builder()
                    .state("DISABLED")
                    .runMode(runMode())
                    .configured(false)
                    .reachable(false)
                    .summary("http reviewer disabled")
                    .capabilityGaps(singletonGap("AI 复核器未启用或 endpoint 未配置"))
                    .checkedAt(checkedAt)
                    .build();
        }

        SecurityAgentReviewResult result = review(SecurityAgentReviewContext.builder()
                .runMode(runMode())
                .candidates(Collections.<SecurityAgentCandidate>emptyList())
                .build());
        List<String> gaps = result != null && result.getCapabilityGaps() != null
                ? result.getCapabilityGaps()
                : new ArrayList<String>();
        String summary = result != null ? result.getSummary() : "http reviewer empty result";
        boolean reachable = !isProbeFailure(summary);
        return SecurityAgentReviewerStatus.builder()
                .state(reachable ? (gaps.isEmpty() ? "UP" : "DEGRADED") : "UNAVAILABLE")
                .runMode(runMode())
                .configured(true)
                .reachable(reachable)
                .summary(summary)
                .capabilityGaps(gaps)
                .checkedAt(checkedAt)
                .build();
    }

    private boolean isProbeFailure(String summary) {
        return !StringUtils.hasText(summary)
                || "http reviewer failed".equals(summary)
                || "http reviewer empty response".equals(summary)
                || "http reviewer parse failed".equals(summary)
                || "http reviewer empty result".equals(summary);
    }

    private RestTemplate restTemplate() {
        RestTemplate current = client;
        if (current != null) {
            return current;
        }
        synchronized (this) {
            if (client == null) {
                SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
                factory.setConnectTimeout(connectTimeoutMs);
                factory.setReadTimeout(readTimeoutMs);
                client = new RestTemplate(factory);
            }
            return client;
        }
    }

    private List<SecurityAgentCandidate> safeCandidates(SecurityAgentReviewContext context) {
        return context != null && context.getCandidates() != null
                ? context.getCandidates()
                : new ArrayList<SecurityAgentCandidate>();
    }

    private List<String> singletonGap(String message) {
        List<String> gaps = new ArrayList<String>();
        gaps.add(message);
        return gaps;
    }

    private ValidatedReview validate(List<SecurityAgentCandidate> candidates,
                                     ReviewerHttpResponse response) {
        LinkedHashMap<String, SecurityAgentCandidate> requested =
                new LinkedHashMap<String, SecurityAgentCandidate>();
        for (SecurityAgentCandidate candidate : candidates) {
            if (candidate == null || !StringUtils.hasText(candidate.getFingerprint())) {
                continue;
            }
            if (requested.put(candidate.getFingerprint(), candidate) != null) {
                throw new IllegalArgumentException("请求候选 fingerprint 重复: "
                        + candidate.getFingerprint());
            }
        }

        Map<String, SecurityAgentReviewDecision> decisions =
                new LinkedHashMap<String, SecurityAgentReviewDecision>();
        if (response.getDecisions() != null && !response.getDecisions().isEmpty()) {
            for (ReviewerDecision item : response.getDecisions()) {
                if (item == null || !StringUtils.hasText(item.getFingerprint())) {
                    throw new IllegalArgumentException("Reviewer decision 缺少 fingerprint");
                }
                String fingerprint = item.getFingerprint().trim();
                requireKnownFingerprint(requested, fingerprint);
                String status = SecurityAgentReviewStatus.normalize(item.getDecision());
                if (!SecurityAgentReviewStatus.ACCEPTED.value().equals(status)
                        && !SecurityAgentReviewStatus.REJECTED.value().equals(status)) {
                    throw new IllegalArgumentException("Reviewer decision 非法: " + item.getDecision());
                }
                SecurityAgentReviewDecision decision = SecurityAgentReviewDecision.builder()
                        .fingerprint(fingerprint)
                        .status(status)
                        .reasonCode(safeText(item.getReasonCode(), 64))
                        .reason(safeText(item.getReason(), 1000))
                        .confidence(normalizeConfidence(item.getConfidence()))
                        .build();
                if (decisions.put(fingerprint, decision) != null) {
                    throw new IllegalArgumentException("Reviewer decision fingerprint 重复: " + fingerprint);
                }
            }
        }

        Set<String> accepted = normalizedFingerprints(response.getAcceptedFingerprints(), requested);
        Set<String> rejected = normalizedFingerprints(response.getRejectedFingerprints(), requested);
        Set<String> conflicts = new HashSet<String>(accepted);
        conflicts.retainAll(rejected);
        if (!conflicts.isEmpty()) {
            throw new IllegalArgumentException("Reviewer 同时接受和驳回 fingerprint: " + conflicts.iterator().next());
        }
        for (String fingerprint : accepted) {
            mergeLegacyDecision(decisions, fingerprint, SecurityAgentReviewStatus.ACCEPTED.value());
        }
        for (String fingerprint : rejected) {
            mergeLegacyDecision(decisions, fingerprint, SecurityAgentReviewStatus.REJECTED.value());
        }

        List<SecurityAgentCandidate> retained = new ArrayList<SecurityAgentCandidate>();
        List<SecurityAgentReviewDecision> normalized = new ArrayList<SecurityAgentReviewDecision>();
        for (Map.Entry<String, SecurityAgentCandidate> entry : requested.entrySet()) {
            SecurityAgentReviewDecision decision = decisions.get(entry.getKey());
            if (decision == null) {
                decision = SecurityAgentReviewDecision.builder()
                        .fingerprint(entry.getKey())
                        .status(SecurityAgentReviewStatus.UNREVIEWED.value())
                        .reasonCode("NOT_REVIEWED")
                        .reason("候选未包含在 Reviewer 有效决策中，按 fail-open 保留")
                        .build();
            }
            normalized.add(decision);
            if (!SecurityAgentReviewStatus.REJECTED.value().equals(decision.getStatus())) {
                retained.add(entry.getValue());
            }
        }
        return new ValidatedReview(retained, normalized);
    }

    private void mergeLegacyDecision(Map<String, SecurityAgentReviewDecision> decisions,
                                     String fingerprint,
                                     String status) {
        SecurityAgentReviewDecision existing = decisions.get(fingerprint);
        if (existing != null && !status.equals(existing.getStatus())) {
            throw new IllegalArgumentException("Reviewer decision 与兼容字段冲突: " + fingerprint);
        }
        if (existing == null) {
            decisions.put(fingerprint, SecurityAgentReviewDecision.builder()
                    .fingerprint(fingerprint)
                    .status(status)
                    .reasonCode("LEGACY_FINGERPRINT_LIST")
                    .reason("Reviewer 使用兼容 fingerprint 列表返回决策")
                    .build());
        }
    }

    private Set<String> normalizedFingerprints(List<String> values,
                                               Map<String, SecurityAgentCandidate> requested) {
        Set<String> normalized = new HashSet<String>();
        if (values == null) {
            return normalized;
        }
        for (String value : values) {
            if (!StringUtils.hasText(value)) {
                throw new IllegalArgumentException("Reviewer fingerprint 不能为空");
            }
            String fingerprint = value.trim();
            requireKnownFingerprint(requested, fingerprint);
            if (!normalized.add(fingerprint)) {
                throw new IllegalArgumentException("Reviewer fingerprint 重复: " + fingerprint);
            }
        }
        return normalized;
    }

    private void requireKnownFingerprint(Map<String, SecurityAgentCandidate> requested,
                                         String fingerprint) {
        if (!requested.containsKey(fingerprint)) {
            throw new IllegalArgumentException("Reviewer 返回未知 fingerprint: " + fingerprint);
        }
    }

    private List<SecurityAgentReviewDecision> unreviewed(List<SecurityAgentCandidate> candidates,
                                                         String reasonCode,
                                                         String reason) {
        List<SecurityAgentReviewDecision> decisions = new ArrayList<SecurityAgentReviewDecision>();
        for (SecurityAgentCandidate candidate : candidates) {
            if (candidate != null && StringUtils.hasText(candidate.getFingerprint())) {
                decisions.add(SecurityAgentReviewDecision.builder()
                        .fingerprint(candidate.getFingerprint())
                        .status(SecurityAgentReviewStatus.UNREVIEWED.value())
                        .reasonCode(reasonCode)
                        .reason(reason)
                        .build());
            }
        }
        return decisions;
    }

    private Double normalizeConfidence(Double value) {
        if (value == null) {
            return null;
        }
        return Math.max(0D, Math.min(1D, value.doubleValue()));
    }

    private String safeText(String value, int maxLength) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        String normalized = value.trim();
        return normalized.length() > maxLength ? normalized.substring(0, maxLength) : normalized;
    }

    private static final class ValidatedReview {
        private final List<SecurityAgentCandidate> retainedCandidates;
        private final List<SecurityAgentReviewDecision> decisions;

        private ValidatedReview(List<SecurityAgentCandidate> retainedCandidates,
                                List<SecurityAgentReviewDecision> decisions) {
            this.retainedCandidates = retainedCandidates;
            this.decisions = decisions;
        }
    }

    @Data
    private static class ReviewerDecision {
        private String fingerprint;
        private String decision;
        private String reasonCode;
        private String reason;
        private Double confidence;
    }

    @Data
    private static class ReviewerHttpResponse {
        private List<ReviewerDecision> decisions;
        private List<String> acceptedFingerprints;
        private List<String> rejectedFingerprints;
        private List<String> capabilityGaps;
        private String summary;
        private String promptVersion;
    }
}
