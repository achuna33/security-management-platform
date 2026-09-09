package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.codeaudit.code_audit_backend.security.CurrentUserResolver;
import com.codeaudit.code_audit_backend.webhook.WebhookEndpointService;
import com.codeaudit.code_audit_backend.webhook.dto.WebhookDeliveryDTO;
import com.codeaudit.code_audit_backend.webhook.dto.WebhookEndpointDTO;
import com.codeaudit.code_audit_backend.webhook.dto.WebhookEndpointRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/users/me/webhooks")
@RequiredArgsConstructor
public class UserWebhookController {

    private final WebhookEndpointService webhookEndpointService;
    private final CurrentUserResolver currentUserResolver;

    @GetMapping
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<List<WebhookEndpointDTO>> listMyWebhooks() {
        Long userId = currentUserResolver.requireCurrentUserId();
        return ResponseEntity.ok(webhookEndpointService.listUserEndpoints(userId));
    }

    @PostMapping
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<?> createMyWebhook(@RequestBody WebhookEndpointRequest request) {
        try {
            Long userId = currentUserResolver.requireCurrentUserId();
            return ResponseEntity.ok(webhookEndpointService.createUserEndpoint(userId, request));
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @GetMapping("/{id:\\d+}")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<?> getMyWebhook(@PathVariable Long id) {
        try {
            Long userId = currentUserResolver.requireCurrentUserId();
            return ResponseEntity.ok(webhookEndpointService.getUserEndpoint(userId, id));
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @PutMapping("/{id:\\d+}")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<?> updateMyWebhook(
            @PathVariable Long id,
            @RequestBody WebhookEndpointRequest request) {
        try {
            Long userId = currentUserResolver.requireCurrentUserId();
            return ResponseEntity.ok(webhookEndpointService.updateUserEndpoint(userId, id, request));
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @DeleteMapping("/{id:\\d+}")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<?> deleteMyWebhook(@PathVariable Long id) {
        try {
            Long userId = currentUserResolver.requireCurrentUserId();
            webhookEndpointService.deleteUserEndpoint(userId, id);
            return ResponseEntity.noContent().build();
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @PostMapping("/{id:\\d+}/test")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<?> testMyWebhook(@PathVariable Long id) {
        try {
            Long userId = currentUserResolver.requireCurrentUserId();
            return ResponseEntity.ok(webhookEndpointService.testUserEndpoint(userId, id));
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @GetMapping("/deliveries")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<List<WebhookDeliveryDTO>> listMyDeliveries(
            @RequestParam(required = false) Long endpointId,
            @RequestParam(defaultValue = "50") int limit) {
        Long userId = currentUserResolver.requireCurrentUserId();
        return ResponseEntity.ok(webhookEndpointService.listUserDeliveries(userId, endpointId, limit));
    }

    private ResponseEntity<Map<String, Object>> badRequest(String message) {
        Map<String, Object> body = new HashMap<String, Object>();
        return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, message, null));
    }
}
