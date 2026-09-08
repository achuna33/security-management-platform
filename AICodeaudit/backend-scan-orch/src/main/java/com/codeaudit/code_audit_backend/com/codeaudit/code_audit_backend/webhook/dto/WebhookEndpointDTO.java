package com.codeaudit.code_audit_backend.webhook.dto;

import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

@Data
public class WebhookEndpointDTO {

    private Long id;
    private String name;
    private String url;
    private Boolean enabled;
    private List<String> events;
    private Long projectId;
    private String scope;
    private String contentType;
    private String secretMasked;
    private String lastDeliveryAt;
    private String lastDeliveryStatus;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;
}
