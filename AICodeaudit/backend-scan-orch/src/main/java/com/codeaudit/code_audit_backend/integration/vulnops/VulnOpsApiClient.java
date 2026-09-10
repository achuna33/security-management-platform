package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.code_audit_backend.integration.vulnops.dto.VulnOpsSystemListItem;
import com.codeaudit.code_audit_backend.integration.vulnops.dto.VulnOpsSystemUpsertRequest;
import com.codeaudit.code_audit_backend.integration.vulnops.dto.VulnOpsSystemUpsertResponse;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.*;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpStatusCodeException;
import org.springframework.web.client.RestTemplate;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

@Component
public class VulnOpsApiClient {

    private static final Logger logger = LoggerFactory.getLogger(VulnOpsApiClient.class);
    private static final String INTEGRATION_TOKEN_HEADER = "X-Integration-Token";

    private final VulnOpsIntegrationProperties properties;
    private final RestTemplate restTemplate;
    private final ObjectMapper objectMapper;

    public VulnOpsApiClient(VulnOpsIntegrationProperties properties, ObjectMapper objectMapper) {
        this.properties = properties;
        this.objectMapper = objectMapper;
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(5000);
        factory.setReadTimeout(15000);
        this.restTemplate = new RestTemplate(factory);
    }

    public boolean isConfigured() {
        return properties.isConfigured();
    }

    public List<VulnOpsSystemListItem> listSystems() {
        String url = baseUrl() + "/api/integrations/sast/systems";
        ResponseEntity<VulnOpsSystemListItem[]> response = restTemplate.exchange(
                url, HttpMethod.GET, authEntity(null), VulnOpsSystemListItem[].class);
        VulnOpsSystemListItem[] body = response.getBody();
        if (body == null) {
            return Collections.emptyList();
        }
        return Arrays.asList(body);
    }

    /**
     * @return remote system if mapped; empty if 404 / not found
     */
    public java.util.Optional<VulnOpsSystemListItem> findSystemBySastId(Long sastSystemId) {
        if (sastSystemId == null) {
            return java.util.Optional.empty();
        }
        String url = baseUrl() + "/api/integrations/sast/systems/by-sast-id/" + sastSystemId;
        try {
            ResponseEntity<VulnOpsSystemListItem> response = restTemplate.exchange(
                    url, HttpMethod.GET, authEntity(null), VulnOpsSystemListItem.class);
            return java.util.Optional.ofNullable(response.getBody());
        } catch (HttpStatusCodeException ex) {
            if (ex.getStatusCode() == HttpStatus.NOT_FOUND) {
                return java.util.Optional.empty();
            }
            throw ex;
        }
    }

    public VulnOpsSystemUpsertResponse upsertSystem(VulnOpsSystemUpsertRequest request) {
        String url = baseUrl() + "/api/integrations/sast/systems/upsert";
        ResponseEntity<VulnOpsSystemUpsertResponse> response = restTemplate.exchange(
                url, HttpMethod.POST, authEntity(request), VulnOpsSystemUpsertResponse.class);
        return response.getBody();
    }

    public com.codeaudit.code_audit_backend.integration.vulnops.dto.VulnOpsFindingBatchSyncResult upsertFindingsBatch(
            com.codeaudit.code_audit_backend.integration.vulnops.dto.VulnOpsFindingBatchSyncRequest request) {
        String url = baseUrl() + "/api/integrations/sast/vulnerabilities/upsert-batch";
        ResponseEntity<com.codeaudit.code_audit_backend.integration.vulnops.dto.VulnOpsFindingBatchSyncResult> response =
                restTemplate.exchange(
                        url,
                        HttpMethod.POST,
                        authEntity(request),
                        com.codeaudit.code_audit_backend.integration.vulnops.dto.VulnOpsFindingBatchSyncResult.class);
        return response.getBody();
    }

    /**
     * 解析 report-system（vuln-ops）失败体文案：TODO-017 起子系统输出标准失败体
     * {@code {success:false, errorCode, message, retryable, requestId}}，
     * 按 message → 旧 {error} 方言（一个兼容周期）→ statusText 顺序取值。
     */
    public String extractErrorMessage(HttpStatusCodeException ex) {
        try {
            JsonNode node = objectMapper.readTree(ex.getResponseBodyAsString());
            String message = node.path("message").asText("");
            if (!message.isEmpty()) {
                return message;
            }
            String legacy = node.path("error").asText("");
            if (!legacy.isEmpty()) {
                return legacy;
            }
            String errorCode = node.path("errorCode").asText("");
            if (!errorCode.isEmpty()) {
                return errorCode;
            }
        } catch (Exception ignored) {
            // fall through
        }
        return ex.getStatusText();
    }

    private String baseUrl() {
        String base = properties.getApiBaseUrl();
        if (base.endsWith("/")) {
            return base.substring(0, base.length() - 1);
        }
        return base;
    }

    private <T> HttpEntity<T> authEntity(T body) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.set(INTEGRATION_TOKEN_HEADER, properties.getSyncToken());
        return new HttpEntity<>(body, headers);
    }
}
