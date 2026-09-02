package com.codeaudit.code_audit_backend.utils;

import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.client.RestTemplate;

import java.util.HashMap;
import java.util.Map;
import java.util.function.Supplier;

@Slf4j
public class DifyClient {

    private final String apiKey;
    private final String apiUrl;
    private final Supplier<String> apiKeySupplier;
    private final Supplier<String> apiUrlSupplier;
    private final RestTemplate restTemplate;

    public DifyClient(String apiKey, String apiUrl) {
        this.apiKey = apiKey;
        this.apiUrl = apiUrl;
        this.apiKeySupplier = null;
        this.apiUrlSupplier = null;
        this.restTemplate = new RestTemplate();
    }

    public DifyClient(Supplier<String> apiKeySupplier, Supplier<String> apiUrlSupplier) {
        this.apiKey = null;
        this.apiUrl = null;
        this.apiKeySupplier = apiKeySupplier;
        this.apiUrlSupplier = apiUrlSupplier;
        this.restTemplate = new RestTemplate();
    }

    public Map<String, Object> sendMessage(String query, Map<String, Object> inputs) {
        return sendMessage(query, inputs, "default-user", null);
    }

    public Map<String, Object> sendMessage(String query, Map<String, Object> inputs, String userId) {
        return sendMessage(query, inputs, userId, null);
    }

    public Map<String, Object> sendMessage(String query, Map<String, Object> inputs, String userId, String conversationId) {
        try {
            String currentApiKey = apiKeySupplier != null ? apiKeySupplier.get() : apiKey;
            String currentApiUrl = apiUrlSupplier != null ? apiUrlSupplier.get() : apiUrl;
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_JSON);
            headers.set("Authorization", "Bearer " + currentApiKey);

            Map<String, Object> requestBody = new HashMap<>();
            requestBody.put("query", query);
            requestBody.put("user", userId);
            requestBody.put("inputs", inputs);
            requestBody.put("response_mode", "blocking");

            if (conversationId != null && !conversationId.isEmpty()) {
                requestBody.put("conversation_id", conversationId);
            }

            HttpEntity<Map<String, Object>> requestEntity = new HttpEntity<>(requestBody, headers);

            Map<String, Object> response = restTemplate.postForObject(
                    currentApiUrl,
                    requestEntity,
                    Map.class
            );

            log.info("Dify response: {}", response);
            return response;
        } catch (Exception e) {
            log.error("Failed to send message to Dify: {}", e.getMessage());
            return null;
        }
    }

    public Map<String, Object> sendMessageWithConversation(String query, Map<String, Object> inputs, String conversationId) {
        return sendMessage(query, inputs, "audit-user", conversationId);
    }
}
