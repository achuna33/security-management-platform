package com.codeaudit.code_audit_backend.webhook.dto;

import lombok.Data;

import java.util.List;

@Data
public class WebhookEndpointRequest {

    private String name;
    private String url;
    private String secret;
    private Boolean enabled;
    private List<String> events;
    private Long projectId;
    private String contentType;
}
