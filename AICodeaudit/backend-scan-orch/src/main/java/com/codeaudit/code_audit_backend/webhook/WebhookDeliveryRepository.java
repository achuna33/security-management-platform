package com.codeaudit.code_audit_backend.webhook;

import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface WebhookDeliveryRepository extends JpaRepository<WebhookDelivery, Long> {

    List<WebhookDelivery> findByEndpointIdOrderByCreatedAtDesc(Long endpointId, Pageable pageable);

    List<WebhookDelivery> findAllByOrderByCreatedAtDesc(Pageable pageable);

    List<WebhookDelivery> findByEndpointIdInOrderByCreatedAtDesc(List<Long> endpointIds, Pageable pageable);
}
