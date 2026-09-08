package com.codeaudit.code_audit_backend.webhook;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface WebhookEndpointRepository extends JpaRepository<WebhookEndpoint, Long> {

    List<WebhookEndpoint> findByEnabledTrue();

    List<WebhookEndpoint> findByScopeOrderByCreatedAtDesc(WebhookScope scope);

    List<WebhookEndpoint> findByScopeAndOwnerUserIdOrderByCreatedAtDesc(WebhookScope scope, Long ownerUserId);

    long countByScopeAndOwnerUserId(WebhookScope scope, Long ownerUserId);
}
