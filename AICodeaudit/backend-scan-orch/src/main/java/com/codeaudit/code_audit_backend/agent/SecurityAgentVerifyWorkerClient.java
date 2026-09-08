package com.codeaudit.code_audit_backend.agent;

import com.codeaudit.code_audit_backend.agent.worker.VerificationHandle;
import com.codeaudit.code_audit_backend.agent.worker.VerificationRunStatus;
import com.codeaudit.code_audit_backend.agent.worker.VerifyBatchRequest;
import com.codeaudit.code_audit_backend.agent.worker.VerifyBatchResponse;
import com.codeaudit.code_audit_backend.agent.worker.VerifyCandidate;
import com.codeaudit.code_audit_backend.agent.worker.VerifyRequest;
import com.codeaudit.code_audit_backend.agent.worker.VerifyResult;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;

import javax.annotation.PostConstruct;
import java.util.Collections;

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

    /** 批量验证开关（本方案 S3-2，回滚开关：false 即回到逐候选模式） */
    @Value("${security-agent.verifier.batch-enabled:false}")
    private boolean batchEnabled;

    /** 批量端点读超时（批量整体单次等待，默认 600s，独立于单候选 30s） */
    @Value("${security-agent.verifier.batch-read-timeout-ms:600000}")
    private int batchReadTimeoutMs;

    private volatile RestTemplate restTemplate;
    private volatile RestTemplate batchRestTemplate;

    /** 启用即必填（本方案 S3-4）：token 缺失直接启动失败，不允许裸奔。 */
    @PostConstruct
    void validateConfig() {
        if (enabled && StringUtils.hasText(endpoint) && !StringUtils.hasText(token)) {
            throw new IllegalStateException("security-agent.verifier.enabled=true 时 token 必填"
                    + "（security-agent.verifier.token / SECURITY_AGENT_VERIFIER_TOKEN），禁止无鉴权启用");
        }
    }

    public boolean available() {
        return enabled && StringUtils.hasText(endpoint);
    }

    public boolean isFallbackToStatic() {
        return fallbackToStatic;
    }

    public boolean isBatchEnabled() {
        return batchEnabled;
    }

    /**
     * 批量验证（本方案 S3-1/2）：一次提交全部候选，返回 fingerprint → 结果。
     * 返回 null = 批量整体失败且 fallback-to-static 生效（调用方按降级处理）；
     * 单候选失败由 verifier 侧隔离为 INCONCLUSIVE，不缺席元素。
     */
    public java.util.Map<String, SecurityAgentVerifyResult> verifyBatch(
            SecurityAgentAnalysisContext context, java.util.List<SecurityAgentCandidate> candidates) {
        if (!available() || candidates == null || candidates.isEmpty()) {
            return null;
        }
        try {
            java.util.List<VerifyCandidate> wireCandidates =
                    new java.util.ArrayList<VerifyCandidate>(candidates.size());
            for (SecurityAgentCandidate candidate : candidates) {
                wireCandidates.add(toWireCandidate(candidate));
            }
            VerifyBatchRequest body = VerifyBatchRequest.builder()
                    .projectId(context != null ? context.getProjectId() : null)
                    .runId(context != null ? context.getRunId() : null)
                    .auditTaskId(context != null ? context.getAuditTaskId() : null)
                    .artifactPath(context != null && context.getArtifactPath() != null
                            ? context.getArtifactPath().toString() : null)
                    .artifactSha256(context != null ? context.getArtifactSha256() : null)
                    .candidates(wireCandidates)
                    .build();
            ResponseEntity<VerifyBatchResponse> response = batchRestTemplate().exchange(
                    normalizedEndpoint() + "/worker/v1/security-agent/verify-batch",
                    HttpMethod.POST,
                    new HttpEntity<VerifyBatchRequest>(body, headers()),
                    VerifyBatchResponse.class);
            VerifyBatchResponse wire = response.getBody();
            java.util.Map<String, SecurityAgentVerifyResult> results =
                    new java.util.HashMap<String, SecurityAgentVerifyResult>();
            if (wire != null && wire.getResults() != null) {
                for (VerifyResult item : wire.getResults()) {
                    if (item != null && StringUtils.hasText(item.getFingerprint())) {
                        results.put(item.getFingerprint(), toDomain(item));
                    }
                }
            }
            return results;
        } catch (HttpClientErrorException.Unauthorized unauthorized) {
            throw new IllegalStateException("Security Agent Verify Worker 鉴权失败（401）："
                    + "请检查 security-agent.verifier.token 与 verifier 侧 ADMIN_TOKEN 是否一致", unauthorized);
        } catch (RestClientException error) {
            if (fallbackToStatic) {
                return null;
            }
            throw new IllegalStateException("Security Agent Verify Worker 批量调用失败: "
                    + safeMessage(error), error);
        }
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
            ResponseEntity<VerifyResult> response = restTemplate().exchange(
                    normalizedEndpoint() + "/worker/v1/security-agent/verify",
                    HttpMethod.POST,
                    new HttpEntity<VerifyRequest>(buildRequest(context, candidate), headers()),
                    VerifyResult.class);
            return toDomain(response.getBody());
        } catch (HttpClientErrorException.Unauthorized unauthorized) {
            // 401 是配置错误而非瞬时故障：fail-fast，不允许静默回落本地静态（本方案 S3-4）
            throw new IllegalStateException("Security Agent Verify Worker 鉴权失败（401）："
                    + "请检查 security-agent.verifier.token 与 verifier 侧 ADMIN_TOKEN 是否一致", unauthorized);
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
        VerifyRequest payload = buildRequest(context, candidate);
        ResponseEntity<VerificationHandle> submitResponse = restTemplate().exchange(
                normalizedEndpoint() + "/worker/v1/security-agent/runs",
                HttpMethod.POST,
                new HttpEntity<VerifyRequest>(payload, headers()),
                VerificationHandle.class);
        VerificationHandle handle = submitResponse.getBody();
        String workerRunId = handle != null ? handle.getRunId() : null;
        if (!StringUtils.hasText(workerRunId)) {
            throw new IllegalStateException("Security Agent Verify Worker 未返回 runId");
        }
        long deadline = System.currentTimeMillis() + Math.max(1000, asyncMaxWaitMs);
        long pollInterval = Math.max(100, asyncPollIntervalMs);
        while (System.currentTimeMillis() <= deadline) {
            VerificationRunStatus status = pollStatus(workerRunId);
            String state = status != null ? status.getState() : null;
            if ("COMPLETED".equalsIgnoreCase(state)) {
                ResponseEntity<VerifyResult> resultResponse = restTemplate().exchange(
                        normalizedEndpoint() + "/worker/v1/security-agent/runs/" + workerRunId + "/result",
                        HttpMethod.GET,
                        new HttpEntity<Void>(headers()),
                        VerifyResult.class);
                return toDomain(resultResponse.getBody());
            }
            if ("FAILED".equalsIgnoreCase(state) || "CANCELLED".equalsIgnoreCase(state)) {
                String message = status != null ? status.getMessage() : state;
                throw new IllegalStateException("Security Agent Verify Worker 任务"
                        + state + ": " + message);
            }
            sleep(pollInterval);
        }
        throw new IllegalStateException("Security Agent Verify Worker 任务等待超时: " + workerRunId);
    }

    private VerificationRunStatus pollStatus(String workerRunId) {
        ResponseEntity<VerificationRunStatus> statusResponse = restTemplate().exchange(
                normalizedEndpoint() + "/worker/v1/security-agent/runs/" + workerRunId,
                HttpMethod.GET,
                new HttpEntity<Void>(headers()),
                VerificationRunStatus.class);
        return statusResponse.getBody();
    }

    private VerifyRequest buildRequest(SecurityAgentAnalysisContext context,
                                       SecurityAgentCandidate candidate) {
        return VerifyRequest.builder()
                .projectId(context != null ? context.getProjectId() : null)
                .runId(context != null ? context.getRunId() : null)
                .auditTaskId(context != null ? context.getAuditTaskId() : null)
                .artifactPath(context != null && context.getArtifactPath() != null
                        ? context.getArtifactPath().toString() : null)
                .artifactSha256(context != null ? context.getArtifactSha256() : null)
                .candidate(toWireCandidate(candidate))
                .build();
    }

    private static VerifyCandidate toWireCandidate(SecurityAgentCandidate candidate) {
        if (candidate == null) {
            return null;
        }
        return VerifyCandidate.builder()
                .module(candidate.getModule())
                .ruleKey(candidate.getRuleKey())
                .ruleVersion(candidate.getRuleVersion())
                .fingerprint(candidate.getFingerprint())
                .filePath(candidate.getFilePath())
                .lineNumber(candidate.getLineNumber())
                .confidence(candidate.getConfidence())
                .evidenceLevel(candidate.getEvidenceLevel())
                .verificationStatus(candidate.getVerificationStatus())
                .evidenceJson(candidate.getEvidenceJson())
                .build();
    }

    private SecurityAgentVerifyResult toDomain(VerifyResult result) {
        if (result == null) {
            return null;
        }
        return SecurityAgentVerifyResult.builder()
                .fingerprint(result.getFingerprint())
                .queryKey(result.getQueryKey())
                .queryVersion(result.getQueryVersion())
                .status(result.getStatus())
                .evidenceLevel(result.getEvidenceLevel())
                .reasonCode(result.getReasonCode())
                .reason(result.getReason())
                .facts(result.getFacts())
                .path(result.getPath())
                .limitations(result.getLimitations())
                .build();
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

    private RestTemplate batchRestTemplate() {
        RestTemplate current = batchRestTemplate;
        if (current != null) {
            return current;
        }
        synchronized (this) {
            if (batchRestTemplate == null) {
                SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
                factory.setConnectTimeout(Math.max(100, connectTimeoutMs));
                factory.setReadTimeout(Math.max(1000, batchReadTimeoutMs));
                batchRestTemplate = new RestTemplate(factory);
            }
            return batchRestTemplate;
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
