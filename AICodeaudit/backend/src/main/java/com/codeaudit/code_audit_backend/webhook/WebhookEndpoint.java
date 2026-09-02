package com.codeaudit.code_audit_backend.webhook;

import lombok.Data;

import javax.persistence.*;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "webhook_endpoints")
public class WebhookEndpoint {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 128)
    private String name;

    @Column(nullable = false, length = 512)
    private String url;

    @Column(name = "signing_secret", length = 255)
    private String signingSecret;

    @Column(nullable = false)
    private Boolean enabled = Boolean.TRUE;

    @Column(name = "events_json", columnDefinition = "JSON", nullable = false)
    private String eventsJson;

    @Column(name = "project_id")
    private Long projectId;

    @Column(nullable = false, length = 16)
    @Enumerated(EnumType.STRING)
    private WebhookScope scope = WebhookScope.system;

    @Column(name = "owner_user_id")
    private Long ownerUserId;

    @Column(name = "content_type", length = 64)
    private String contentType = "application/json";

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt = LocalDateTime.now();

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt = LocalDateTime.now();

    @PreUpdate
    protected void onUpdate() {
        updatedAt = LocalDateTime.now();
    }
}
