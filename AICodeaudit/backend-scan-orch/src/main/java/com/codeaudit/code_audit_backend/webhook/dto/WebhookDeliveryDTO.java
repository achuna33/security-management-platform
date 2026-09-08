package com.codeaudit.code_audit_backend.webhook.dto;

import lombok.Data;

import java.time.LocalDateTime;

@Data
public class WebhookDeliveryDTO {

    private Long id;
    private Long endpointId;
    private String endpointName;
    private String eventType;
    private Integer responseStatus;
    private Integer durationMs;
    private String status;
    private Integer attempt;
    private LocalDateTime createdAt;
}
