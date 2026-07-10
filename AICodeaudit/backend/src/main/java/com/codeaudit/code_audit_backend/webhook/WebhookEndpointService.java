package com.codeaudit.code_audit_backend.webhook;

import com.codeaudit.code_audit_backend.webhook.dto.WebhookDeliveryDTO;
import com.codeaudit.code_audit_backend.webhook.dto.WebhookEndpointDTO;
import com.codeaudit.code_audit_backend.webhook.dto.WebhookEndpointRequest;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class WebhookEndpointService {

    private static final int MAX_USER_ENDPOINTS = 5;
    private static final DateTimeFormatter FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final WebhookEndpointRepository endpointRepository;
    private final WebhookDeliveryRepository deliveryRepository;
    private final WebhookDispatcher webhookDispatcher;
    private final ObjectMapper objectMapper;

    // ── 系统级 Webhook ────────────────────────────────────────────────────────

    public List<WebhookEndpointDTO> listSystemEndpoints() {
        return endpointRepository.findByScopeOrderByCreatedAtDesc(WebhookScope.system).stream()
                .map(this::toDto)
                .collect(Collectors.toList());
    }

    public WebhookEndpointDTO getSystemEndpoint(Long id) {
        return toDto(requireSystemEndpoint(id));
    }

    @Transactional
    public WebhookEndpointDTO createSystemEndpoint(WebhookEndpointRequest request) {
        validateRequest(request);
        WebhookEndpoint endpoint = new WebhookEndpoint();
        endpoint.setScope(WebhookScope.system);
        endpoint.setOwnerUserId(null);
        applyRequest(endpoint, request, true);
        return toDto(endpointRepository.save(endpoint));
    }

    @Transactional
    public WebhookEndpointDTO updateSystemEndpoint(Long id, WebhookEndpointRequest request) {
        validateRequest(request);
        WebhookEndpoint endpoint = requireSystemEndpoint(id);
        applyRequest(endpoint, request, false);
        return toDto(endpointRepository.save(endpoint));
    }

    @Transactional
    public void deleteSystemEndpoint(Long id) {
        WebhookEndpoint endpoint = requireSystemEndpoint(id);
        endpointRepository.delete(endpoint);
    }

    public WebhookDeliveryDTO testSystemEndpoint(Long id) {
        WebhookEndpoint endpoint = requireSystemEndpoint(id);
        return webhookDispatcher.sendTestDelivery(endpoint);
    }

    public List<WebhookDeliveryDTO> listSystemDeliveries(Long endpointId, int limit) {
        if (endpointId != null) {
            requireSystemEndpoint(endpointId);
        }
        return listDeliveriesForScope(WebhookScope.system, endpointId, limit);
    }

    // ── 个人 Webhook ──────────────────────────────────────────────────────────

    public List<WebhookEndpointDTO> listUserEndpoints(Long userId) {
        return endpointRepository
                .findByScopeAndOwnerUserIdOrderByCreatedAtDesc(WebhookScope.user, userId).stream()
                .map(this::toDto)
                .collect(Collectors.toList());
    }

    public WebhookEndpointDTO getUserEndpoint(Long userId, Long id) {
        return toDto(requireUserEndpoint(userId, id));
    }

    @Transactional
    public WebhookEndpointDTO createUserEndpoint(Long userId, WebhookEndpointRequest request) {
        validateRequest(request);
        long count = endpointRepository.countByScopeAndOwnerUserId(WebhookScope.user, userId);
        if (count >= MAX_USER_ENDPOINTS) {
            throw new IllegalArgumentException("个人 Webhook 端点数量已达上限（" + MAX_USER_ENDPOINTS + " 个）");
        }
        WebhookEndpoint endpoint = new WebhookEndpoint();
        endpoint.setScope(WebhookScope.user);
        endpoint.setOwnerUserId(userId);
        applyRequest(endpoint, request, true);
        return toDto(endpointRepository.save(endpoint));
    }

    @Transactional
    public WebhookEndpointDTO updateUserEndpoint(Long userId, Long id, WebhookEndpointRequest request) {
        validateRequest(request);
        WebhookEndpoint endpoint = requireUserEndpoint(userId, id);
        applyRequest(endpoint, request, false);
        return toDto(endpointRepository.save(endpoint));
    }

    @Transactional
    public void deleteUserEndpoint(Long userId, Long id) {
        WebhookEndpoint endpoint = requireUserEndpoint(userId, id);
        endpointRepository.delete(endpoint);
    }

    public WebhookDeliveryDTO testUserEndpoint(Long userId, Long id) {
        WebhookEndpoint endpoint = requireUserEndpoint(userId, id);
        return webhookDispatcher.sendTestDelivery(endpoint);
    }

    public List<WebhookDeliveryDTO> listUserDeliveries(Long userId, Long endpointId, int limit) {
        if (endpointId != null) {
            requireUserEndpoint(userId, endpointId);
        }
        return listDeliveriesForScope(WebhookScope.user, userId, endpointId, limit);
    }

    // ── 内部方法 ──────────────────────────────────────────────────────────────

    private WebhookEndpoint requireSystemEndpoint(Long id) {
        WebhookEndpoint endpoint = endpointRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Webhook 端点不存在: " + id));
        if (endpoint.getScope() != WebhookScope.system) {
            throw new IllegalArgumentException("无权访问该 Webhook 端点");
        }
        return endpoint;
    }

    private WebhookEndpoint requireUserEndpoint(Long userId, Long id) {
        WebhookEndpoint endpoint = endpointRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Webhook 端点不存在: " + id));
        if (endpoint.getScope() != WebhookScope.user
                || endpoint.getOwnerUserId() == null
                || !endpoint.getOwnerUserId().equals(userId)) {
            throw new IllegalArgumentException("无权访问该 Webhook 端点");
        }
        return endpoint;
    }

    private List<WebhookDeliveryDTO> listDeliveriesForScope(WebhookScope scope, Long endpointId, int limit) {
        return listDeliveriesForScope(scope, null, endpointId, limit);
    }

    private List<WebhookDeliveryDTO> listDeliveriesForScope(
            WebhookScope scope,
            Long ownerUserId,
            Long endpointId,
            int limit) {
        int size = Math.min(Math.max(limit, 1), 100);
        List<Long> endpointIds = resolveEndpointIds(scope, ownerUserId, endpointId);
        if (endpointIds.isEmpty()) {
            return Collections.emptyList();
        }
        List<WebhookDelivery> deliveries;
        if (endpointId != null) {
            deliveries = deliveryRepository.findByEndpointIdOrderByCreatedAtDesc(
                    endpointId, PageRequest.of(0, size));
        } else {
            deliveries = deliveryRepository.findByEndpointIdInOrderByCreatedAtDesc(
                    endpointIds, PageRequest.of(0, size));
        }
        return deliveries.stream().map(this::toDeliveryDto).collect(Collectors.toList());
    }

    private List<Long> resolveEndpointIds(WebhookScope scope, Long ownerUserId, Long endpointId) {
        if (endpointId != null) {
            return Collections.singletonList(endpointId);
        }
        if (scope == WebhookScope.user && ownerUserId != null) {
            return endpointRepository.findByScopeAndOwnerUserIdOrderByCreatedAtDesc(scope, ownerUserId).stream()
                    .map(WebhookEndpoint::getId)
                    .collect(Collectors.toList());
        }
        return endpointRepository.findByScopeOrderByCreatedAtDesc(scope).stream()
                .map(WebhookEndpoint::getId)
                .collect(Collectors.toList());
    }

    private void validateRequest(WebhookEndpointRequest request) {
        if (request == null || !StringUtils.hasText(request.getName())) {
            throw new IllegalArgumentException("名称不能为空");
        }
        if (!StringUtils.hasText(request.getUrl())) {
            throw new IllegalArgumentException("URL 不能为空");
        }
        WebhookUrlValidator.validate(request.getUrl());
        if (request.getEvents() == null || request.getEvents().isEmpty()) {
            throw new IllegalArgumentException("请至少选择一个事件");
        }
    }

    private void applyRequest(WebhookEndpoint endpoint, WebhookEndpointRequest request, boolean creating) {
        endpoint.setName(request.getName().trim());
        endpoint.setUrl(request.getUrl().trim());
        endpoint.setEnabled(request.getEnabled() == null ? Boolean.TRUE : request.getEnabled());
        endpoint.setProjectId(request.getProjectId());
        endpoint.setContentType(StringUtils.hasText(request.getContentType())
                ? request.getContentType().trim()
                : "application/json");
        try {
            endpoint.setEventsJson(objectMapper.writeValueAsString(request.getEvents()));
        } catch (Exception e) {
            throw new IllegalStateException("事件序列化失败", e);
        }
        if (creating || StringUtils.hasText(request.getSecret())) {
            endpoint.setSigningSecret(StringUtils.hasText(request.getSecret())
                    ? request.getSecret().trim()
                    : "whsec_" + UUID.randomUUID().toString().replace("-", ""));
        }
    }

    private WebhookEndpointDTO toDto(WebhookEndpoint endpoint) {
        WebhookEndpointDTO dto = new WebhookEndpointDTO();
        dto.setId(endpoint.getId());
        dto.setName(endpoint.getName());
        dto.setUrl(endpoint.getUrl());
        dto.setEnabled(endpoint.getEnabled());
        dto.setEvents(readEvents(endpoint.getEventsJson()));
        dto.setProjectId(endpoint.getProjectId());
        dto.setScope(endpoint.getScope() != null ? endpoint.getScope().name() : WebhookScope.system.name());
        dto.setContentType(endpoint.getContentType());
        dto.setSecretMasked(maskSecret(endpoint.getSigningSecret()));
        dto.setCreatedAt(endpoint.getCreatedAt());
        dto.setUpdatedAt(endpoint.getUpdatedAt());

        deliveryRepository.findByEndpointIdOrderByCreatedAtDesc(endpoint.getId(), PageRequest.of(0, 1))
                .stream()
                .findFirst()
                .ifPresent(delivery -> {
                    dto.setLastDeliveryAt(delivery.getCreatedAt().format(FORMATTER));
                    dto.setLastDeliveryStatus(delivery.getStatus().name());
                });
        return dto;
    }

    private WebhookDeliveryDTO toDeliveryDto(WebhookDelivery delivery) {
        WebhookDeliveryDTO dto = new WebhookDeliveryDTO();
        dto.setId(delivery.getId());
        dto.setEndpointId(delivery.getEndpointId());
        dto.setEventType(delivery.getEventType());
        dto.setResponseStatus(delivery.getResponseStatus());
        dto.setDurationMs(delivery.getDurationMs());
        dto.setStatus(delivery.getStatus().name());
        dto.setAttempt(delivery.getAttempt());
        dto.setCreatedAt(delivery.getCreatedAt());
        endpointRepository.findById(delivery.getEndpointId())
                .ifPresent(endpoint -> dto.setEndpointName(endpoint.getName()));
        return dto;
    }

    private List<String> readEvents(String eventsJson) {
        try {
            return objectMapper.readValue(eventsJson, new TypeReference<List<String>>() {
            });
        } catch (Exception e) {
            return new ArrayList<String>();
        }
    }

    private String maskSecret(String secret) {
        if (!StringUtils.hasText(secret)) {
            return "";
        }
        if (secret.length() <= 8) {
            return "••••";
        }
        return secret.substring(0, 6) + "••••" + secret.substring(secret.length() - 4);
    }
}
