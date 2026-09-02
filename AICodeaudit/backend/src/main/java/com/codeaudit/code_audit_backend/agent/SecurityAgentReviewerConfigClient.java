package com.codeaudit.code_audit_backend.agent;

import com.codeaudit.code_audit_backend.dto.SecurityAgentReviewerConfigStatusDTO;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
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

import java.util.LinkedHashMap;
import java.util.Map;

@Component
public class SecurityAgentReviewerConfigClient {

    private final ObjectMapper objectMapper;

    @Value("${security-agent.reviewer.endpoint:}")
    private String reviewEndpoint;

    @Value("${security-agent.reviewer.token:}")
    private String token;

    @Value("${security-agent.reviewer.connect-timeout-ms:3000}")
    private int connectTimeoutMs;

    @Value("${security-agent.reviewer.read-timeout-ms:15000}")
    private int readTimeoutMs;

    private volatile RestTemplate client;

    public SecurityAgentReviewerConfigClient(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public SecurityAgentReviewerConfigStatusDTO status() {
        if (!StringUtils.hasText(reviewEndpoint)) {
            return unavailable("Sidecar review endpoint 未配置");
        }
        try {
            ResponseEntity<SecurityAgentReviewerConfigStatusDTO> response = restTemplate().exchange(
                    configEndpoint() + "/status",
                    HttpMethod.GET,
                    new HttpEntity<Void>(headers()),
                    SecurityAgentReviewerConfigStatusDTO.class);
            if (response.getBody() == null) {
                return unavailable("Sidecar 配置状态响应为空");
            }
            return response.getBody();
        } catch (RestClientException error) {
            return unavailable(safeMessage(error));
        }
    }

    public SecurityAgentReviewerConfigStatusDTO update(SecurityAgentReviewerRuntimeConfig config) {
        ResponseEntity<SecurityAgentReviewerConfigStatusDTO> response = restTemplate().exchange(
                configEndpoint(),
                HttpMethod.PUT,
                new HttpEntity<SecurityAgentReviewerRuntimeConfig>(config, headers()),
                SecurityAgentReviewerConfigStatusDTO.class);
        if (response.getBody() == null) {
            throw new IllegalStateException("Sidecar 配置同步响应为空");
        }
        return response.getBody();
    }

    public Map<String, Object> test(SecurityAgentReviewerRuntimeConfig config) {
        ResponseEntity<String> response = restTemplate().exchange(
                configEndpoint() + "/test",
                HttpMethod.POST,
                new HttpEntity<SecurityAgentReviewerRuntimeConfig>(config, headers()),
                String.class);
        if (!StringUtils.hasText(response.getBody())) {
            throw new IllegalStateException("Sidecar 模型测试响应为空");
        }
        try {
            return objectMapper.readValue(
                    response.getBody(),
                    new TypeReference<LinkedHashMap<String, Object>>() { });
        } catch (Exception error) {
            throw new IllegalStateException("Sidecar 模型测试响应无法解析", error);
        }
    }

    String configEndpoint() {
        if (!StringUtils.hasText(reviewEndpoint)) {
            throw new IllegalStateException("Sidecar review endpoint 未配置");
        }
        String normalized = reviewEndpoint.trim();
        while (normalized.endsWith("/")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        if (normalized.endsWith("/review")) {
            return normalized.substring(0, normalized.length() - "/review".length()) + "/config";
        }
        if (normalized.endsWith("/config")) {
            return normalized;
        }
        return normalized + "/config";
    }

    private HttpHeaders headers() {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        if (StringUtils.hasText(token)) {
            headers.setBearerAuth(token.trim());
        }
        return headers;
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

    private SecurityAgentReviewerConfigStatusDTO unavailable(String message) {
        SecurityAgentReviewerConfigStatusDTO status = new SecurityAgentReviewerConfigStatusDTO();
        status.setState("UNAVAILABLE");
        status.setMessage("无法访问 Security Agent Sidecar: " + message);
        return status;
    }

    private String safeMessage(Exception error) {
        String message = error.getMessage();
        if (!StringUtils.hasText(message)) {
            return error.getClass().getSimpleName();
        }
        return message.length() > 240 ? message.substring(0, 240) : message;
    }
}
