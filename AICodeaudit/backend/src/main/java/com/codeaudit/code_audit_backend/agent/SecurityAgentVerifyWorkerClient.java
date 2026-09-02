package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

@Component
public class SecurityAgentVerifyWorkerClient {

    @Value("${security-agent.verifier.enabled:false}")
    private boolean enabled;

    @Value("${security-agent.verifier.endpoint:}")
    private String endpoint;

    @Value("${security-agent.verifier.token:}")
    private String token;

    @Value("${security-agent.verifier.auth-header-name:X-Worker-Token}")
    private String authHeaderName;

    @Value("${security-agent.verifier.connect-timeout-ms:3000}")
    private int connectTimeoutMs;

    @Value("${security-agent.verifier.read-timeout-ms:30000}")
    private int readTimeoutMs;

    @Value("${security-agent.verifier.fallback-to-static:true}")
    private boolean fallbackToStatic;

    @Value("${security-agent.verifier.async-enabled:false}")
    private boolean asyncEnabled;

    @Value("${security-agent.verifier.async-poll-interval-ms:500}")
    private int asyncPollIntervalMs;

    @Value("${security-agent.verifier.async-max-wait-ms:30000}")
    private int asyncMaxWaitMs;

    private volatile RestTemplate restTemplate;

    public boolean available() {
        return enabled && StringUtils.hasText(endpoint);
    }

    public boolean isFallbackToStatic() {
        return fallbackToStatic;
    }

    public SecurityAgentVerifyResult verify(SecurityAgentAnalysisContext context,
                                            SecurityAgentCandidate candidate) {
        if (!available()) {
            return null;
        }
        try {
            if (asyncEnabled) {
                return verifyAsync(context, candidate);
            }
            ResponseEntity<String> response = restTemplate().exchange(
                    normalizedEndpoint() + "/worker/v1/security-agent/verify",
                    HttpMethod.POST,
                    new HttpEntity<Map<String, Object>>(request(context, candidate), headers()),
                    String.class);
            return parseResult(response.getBody());
        } catch (RestClientException error) {
            if (fallbackToStatic) {
                return null;
            }
            throw new IllegalStateException("Security Agent Verify Worker 调用失败: "
                    + safeMessage(error), error);
        }
    }

    private SecurityAgentVerifyResult verifyAsync(SecurityAgentAnalysisContext context,
                                                  SecurityAgentCandidate candidate) {
        Map<String, Object> payload = request(context, candidate);
        ResponseEntity<String> submitResponse = restTemplate().exchange(
                normalizedEndpoint() + "/worker/v1/security-agent/runs",
                HttpMethod.POST,
                new HttpEntity<Map<String, Object>>(payload, headers()),
                String.class);
        JSONObject handle = JSON.parseObject(submitResponse.getBody());
        String workerRunId = handle != null ? handle.getString("runId") : null;
        if (!StringUtils.hasText(workerRunId)) {
            throw new IllegalStateException("Security Agent Verify Worker 未返回 runId");
        }
        long deadline = System.currentTimeMillis() + Math.max(1000, asyncMaxWaitMs);
        long pollInterval = Math.max(100, asyncPollIntervalMs);
        while (System.currentTimeMillis() <= deadline) {
            JSONObject status = pollStatus(workerRunId);
            String state = status != null ? status.getString("state") : null;
            if ("COMPLETED".equalsIgnoreCase(state)) {
                ResponseEntity<String> resultResponse = restTemplate().exchange(
                        normalizedEndpoint() + "/worker/v1/security-agent/runs/" + workerRunId + "/result",
                        HttpMethod.GET,
                        new HttpEntity<Void>(headers()),
                        String.class);
                return parseResult(resultResponse.getBody());
            }
            if ("FAILED".equalsIgnoreCase(state) || "CANCELLED".equalsIgnoreCase(state)) {
                String message = status != null ? status.getString("message") : state;
                throw new IllegalStateException("Security Agent Verify Worker 任务"
                        + state + ": " + message);
            }
            sleep(pollInterval);
        }
        throw new IllegalStateException("Security Agent Verify Worker 任务等待超时: " + workerRunId);
    }

    private JSONObject pollStatus(String workerRunId) {
        ResponseEntity<String> statusResponse = restTemplate().exchange(
                normalizedEndpoint() + "/worker/v1/security-agent/runs/" + workerRunId,
                HttpMethod.GET,
                new HttpEntity<Void>(headers()),
                String.class);
        return JSON.parseObject(statusResponse.getBody());
    }

    private Map<String, Object> request(SecurityAgentAnalysisContext context,
                                        SecurityAgentCandidate candidate) {
        Map<String, Object> request = new LinkedHashMap<String, Object>();
        request.put("projectId", context != null ? context.getProjectId() : null);
        request.put("runId", context != null ? context.getRunId() : null);
        request.put("auditTaskId", context != null ? context.getAuditTaskId() : null);
        request.put("artifactPath", context != null && context.getArtifactPath() != null
                ? context.getArtifactPath().toString() : null);
        request.put("artifactSha256", context != null ? context.getArtifactSha256() : null);
        request.put("candidate", candidate(candidate));
        return request;
    }

    @SuppressWarnings("unchecked")
    private SecurityAgentVerifyResult parseResult(String body) {
        if (!StringUtils.hasText(body)) {
            return null;
        }
        JSONObject json = JSON.parseObject(body);
        return SecurityAgentVerifyResult.builder()
                .fingerprint(json.getString("fingerprint"))
                .queryKey(json.getString("queryKey"))
                .queryVersion(json.getString("queryVersion"))
                .status(json.getString("status"))
                .evidenceLevel(json.getString("evidenceLevel"))
                .reasonCode(json.getString("reasonCode"))
                .reason(json.getString("reason"))
                .facts(json.getObject("facts", Map.class))
                .path(json.getObject("path", java.util.List.class))
                .limitations(json.getObject("limitations", java.util.List.class))
                .build();
    }

    private Map<String, Object> candidate(SecurityAgentCandidate candidate) {
        Map<String, Object> item = new LinkedHashMap<String, Object>();
        item.put("module", candidate.getModule());
        item.put("ruleKey", candidate.getRuleKey());
        item.put("ruleVersion", candidate.getRuleVersion());
        item.put("fingerprint", candidate.getFingerprint());
        item.put("filePath", candidate.getFilePath());
        item.put("lineNumber", candidate.getLineNumber());
        item.put("confidence", candidate.getConfidence());
        item.put("evidenceLevel", candidate.getEvidenceLevel());
        item.put("verificationStatus", candidate.getVerificationStatus());
        item.put("evidenceJson", candidate.getEvidenceJson());
        return item;
    }

    private HttpHeaders headers() {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setAccept(Collections.singletonList(MediaType.APPLICATION_JSON));
        if (StringUtils.hasText(token)) {
            headers.set(StringUtils.hasText(authHeaderName) ? authHeaderName : "X-Worker-Token", token.trim());
        }
        return headers;
    }

    private String normalizedEndpoint() {
        return endpoint.trim().replaceAll("/+$", "");
    }

    private RestTemplate restTemplate() {
        RestTemplate current = restTemplate;
        if (current != null) {
            return current;
        }
        synchronized (this) {
            if (restTemplate == null) {
                SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
                factory.setConnectTimeout(Math.max(100, connectTimeoutMs));
                factory.setReadTimeout(Math.max(1000, readTimeoutMs));
                restTemplate = new RestTemplate(factory);
            }
            return restTemplate;
        }
    }

    private void sleep(long intervalMs) {
        try {
            Thread.sleep(intervalMs);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Security Agent Verify Worker 轮询被中断", interrupted);
        }
    }

    private String safeMessage(Exception error) {
        String message = error.getMessage();
        if (!StringUtils.hasText(message)) {
            return error.getClass().getSimpleName();
        }
        return message.length() > 240 ? message.substring(0, 240) : message;
    }
}
