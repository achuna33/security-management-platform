package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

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
@RequestMapping("/api/webhooks")
@RequiredArgsConstructor
public class WebhookController {

    private final WebhookEndpointService webhookEndpointService;

    @GetMapping("/endpoints")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:webhook:manage')")
    public ResponseEntity<List<WebhookEndpointDTO>> listEndpoints() {
        return ResponseEntity.ok(webhookEndpointService.listSystemEndpoints());
    }

    @PostMapping("/endpoints")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:webhook:manage')")
    public ResponseEntity<?> createEndpoint(@RequestBody WebhookEndpointRequest request) {
        try {
            return ResponseEntity.ok(webhookEndpointService.createSystemEndpoint(request));
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @PutMapping("/endpoints/{id}")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:webhook:manage')")
    public ResponseEntity<?> updateEndpoint(
            @PathVariable Long id,
            @RequestBody WebhookEndpointRequest request) {
        try {
            return ResponseEntity.ok(webhookEndpointService.updateSystemEndpoint(id, request));
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @DeleteMapping("/endpoints/{id}")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:webhook:manage')")
    public ResponseEntity<?> deleteEndpoint(@PathVariable Long id) {
        try {
            webhookEndpointService.deleteSystemEndpoint(id);
            return ResponseEntity.noContent().build();
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @PostMapping("/endpoints/{id}/test")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:webhook:manage')")
    public ResponseEntity<?> testEndpoint(@PathVariable Long id) {
        try {
            return ResponseEntity.ok(webhookEndpointService.testSystemEndpoint(id));
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @GetMapping("/deliveries")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:webhook:manage')")
    public ResponseEntity<List<WebhookDeliveryDTO>> listDeliveries(
            @RequestParam(required = false) Long endpointId,
            @RequestParam(defaultValue = "50") int limit) {
        return ResponseEntity.ok(webhookEndpointService.listSystemDeliveries(endpointId, limit));
    }

    @GetMapping("/endpoints/{id}")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:webhook:manage')")
    public ResponseEntity<?> getEndpoint(@PathVariable Long id) {
        try {
            return ResponseEntity.ok(webhookEndpointService.getSystemEndpoint(id));
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    private ResponseEntity<Map<String, Object>> badRequest(String message) {
        Map<String, Object> body = new HashMap<String, Object>();
        return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, message, null));
    }
}
