package com.codeaudit.code_audit_backend.webhook;

import com.codeaudit.code_audit_backend.webhook.dto.WebhookDeliveryDTO;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestTemplate;
import com.codeaudit.code_audit_backend.utils.FileContentHashUtil;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
@Slf4j
public class WebhookDispatcher {

    private final WebhookEndpointRepository endpointRepository;
    private final WebhookDeliveryRepository deliveryRepository;
    private final ObjectMapper objectMapper;
    private final RestTemplate restTemplate;

    /**
     * P2 告警接线补强：原裸 RestTemplate 无限等待，一次故障端点即可挂死 @Async 线程
     * （core 4 / max 16），告警外发首当其冲。默认 connect 3s / read 5s。
     */
    public WebhookDispatcher(WebhookEndpointRepository endpointRepository,
                             WebhookDeliveryRepository deliveryRepository,
                             ObjectMapper objectMapper,
                             @Value("${webhook.dispatch.connect-timeout-ms:3000}") int connectTimeoutMs,
                             @Value("${webhook.dispatch.read-timeout-ms:5000}") int readTimeoutMs) {
        this.endpointRepository = endpointRepository;
        this.deliveryRepository = deliveryRepository;
        this.objectMapper = objectMapper;
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Math.max(100, connectTimeoutMs));
        factory.setReadTimeout(Math.max(100, readTimeoutMs));
        this.restTemplate = new RestTemplate(factory);
    }

    @Async
    public void dispatchEvent(String eventType, Long projectId, Map<String, Object> data) {
        dispatchEvent(eventType, projectId, data, null);
    }

    @Async
    public void dispatchEvent(String eventType, Long projectId, Map<String, Object> data, Long triggerUserId) {
        List<WebhookEndpoint> endpoints = endpointRepository.findByEnabledTrue();
        for (WebhookEndpoint endpoint : endpoints) {
            if (!matchesEndpoint(endpoint, eventType, projectId, triggerUserId)) {
                continue;
            }
            Map<String, Object> payloadData = enrichPayloadData(endpoint, data);
            deliver(endpoint, eventType, payloadData, 1);
        }
    }

    public WebhookDeliveryDTO sendTestDelivery(WebhookEndpoint endpoint) {
        Map<String, Object> data = new HashMap<String, Object>();
        data.put("message", "AICodeaudit webhook test delivery");
        data.put("endpointId", endpoint.getId());
        WebhookDelivery delivery = deliver(endpoint, "scan.task.completed", enrichPayloadData(endpoint, data), 1);
        return toDto(delivery, endpoint.getName());
    }

    private WebhookDelivery deliver(WebhookEndpoint endpoint, String eventType, Map<String, Object> data, int attempt) {
        WebhookDelivery delivery = new WebhookDelivery();
        delivery.setEndpointId(endpoint.getId());
        delivery.setEventType(eventType);
        delivery.setAttempt(attempt);
        delivery.setStatus(WebhookDelivery.DeliveryStatus.pending);

        String deliveryId = "del_" + UUID.randomUUID().toString().replace("-", "");
        String timestamp = Instant.now().toString();
        Map<String, Object> payload = new HashMap<String, Object>();
        payload.put("id", "evt_" + UUID.randomUUID().toString().replace("-", ""));
        payload.put("event", eventType);
        payload.put("timestamp", timestamp);
        payload.put("data", data);

        String body;
        try {
            body = objectMapper.writeValueAsString(payload);
            delivery.setPayloadJson(body);
        } catch (Exception e) {
            delivery.setStatus(WebhookDelivery.DeliveryStatus.failed);
            delivery.setResponseBody("payload serialize failed");
            return deliveryRepository.save(delivery);
        }

        long started = System.currentTimeMillis();
        try {
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_JSON);
            headers.set("X-AICodeaudit-Delivery-Id", deliveryId);
            headers.set("X-AICodeaudit-Event", eventType);
            headers.set("User-Agent", "AICodeaudit-Webhook/1.0");
            if (StringUtils.hasText(endpoint.getSigningSecret())) {
                headers.set("X-AICodeaudit-Signature", sign(endpoint.getSigningSecret(), timestamp, body));
            }

            HttpEntity<String> entity = new HttpEntity<String>(body, headers);
            ResponseEntity<String> response = restTemplate.postForEntity(endpoint.getUrl(), entity, String.class);
            delivery.setResponseStatus(response.getStatusCodeValue());
            delivery.setResponseBody(truncate(response.getBody(), 2000));
            delivery.setStatus(response.getStatusCode().is2xxSuccessful()
                    ? WebhookDelivery.DeliveryStatus.success
                    : WebhookDelivery.DeliveryStatus.failed);
        } catch (Exception ex) {
            delivery.setStatus(WebhookDelivery.DeliveryStatus.failed);
            delivery.setResponseBody(truncate(ex.getMessage(), 2000));
            log.warn("Webhook delivery failed endpointId={} event={}: {}", endpoint.getId(), eventType, ex.getMessage());
        } finally {
            delivery.setDurationMs((int) Math.max(0, System.currentTimeMillis() - started));
        }
        return deliveryRepository.save(delivery);
    }

    private Map<String, Object> enrichPayloadData(WebhookEndpoint endpoint, Map<String, Object> data) {
        if (endpoint.getScope() != WebhookScope.user || endpoint.getOwnerUserId() == null) {
            return data;
        }
        Map<String, Object> enriched = new HashMap<String, Object>(data);
        Map<String, Object> recipient = new HashMap<String, Object>();
        recipient.put("userId", endpoint.getOwnerUserId());
        enriched.put("recipient", recipient);
        return enriched;
    }

    private boolean matchesEndpoint(
            WebhookEndpoint endpoint,
            String eventType,
            Long projectId,
            Long triggerUserId) {
        if (!Boolean.TRUE.equals(endpoint.getEnabled())) {
            return false;
        }
        if (endpoint.getProjectId() != null && projectId != null
                && !endpoint.getProjectId().equals(projectId)) {
            return false;
        }
        if (endpoint.getScope() == WebhookScope.user && endpoint.getOwnerUserId() == null) {
            return false;
        }
        try {
            List<String> events = objectMapper.readValue(endpoint.getEventsJson(), new TypeReference<List<String>>() {
            });
            return events.contains(eventType);
        } catch (Exception e) {
            return false;
        }
    }

    private String sign(String secret, String timestamp, String body) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] digest = mac.doFinal((timestamp + "." + body).getBytes(StandardCharsets.UTF_8));
            return "sha256=" + FileContentHashUtil.toHex(digest);
        } catch (Exception e) {
            throw new IllegalStateException("Webhook 签名失败", e);
        }
    }

    private String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }

    private WebhookDeliveryDTO toDto(WebhookDelivery delivery, String endpointName) {
        WebhookDeliveryDTO dto = new WebhookDeliveryDTO();
        dto.setId(delivery.getId());
        dto.setEndpointId(delivery.getEndpointId());
        dto.setEndpointName(endpointName);
        dto.setEventType(delivery.getEventType());
        dto.setResponseStatus(delivery.getResponseStatus());
        dto.setDurationMs(delivery.getDurationMs());
        dto.setStatus(delivery.getStatus().name());
        dto.setAttempt(delivery.getAttempt());
        dto.setCreatedAt(delivery.getCreatedAt());
        return dto;
    }
}
