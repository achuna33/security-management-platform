package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.codeaudit.code_audit_backend.gate.GateEvaluationException;
import com.codeaudit.code_audit_backend.gate.GatePolicyConfig;
import com.codeaudit.code_audit_backend.gate.GatePolicyService;
import com.codeaudit.code_audit_backend.gate.dto.GateEvaluateRequest;
import com.codeaudit.code_audit_backend.gate.dto.GateEvaluateResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/projects/{projectId}/gate")
@RequiredArgsConstructor
public class GatePolicyController {

    private final GatePolicyService gatePolicyService;

    @PostMapping("/evaluate")
    public ResponseEntity<?> evaluate(
            @PathVariable Long projectId,
            @RequestBody GateEvaluateRequest request) {
        try {
            GateEvaluateResponse response = gatePolicyService.evaluate(projectId, request);
            HttpStatus status = response.isPassed() ? HttpStatus.OK : HttpStatus.UNPROCESSABLE_ENTITY;
            return ResponseEntity.status(status).body(response);
        } catch (GateEvaluationException ex) {
            return error(ex.getHttpStatus(), ex.getMessage());
        } catch (Exception ex) {
            return error(500, "门禁评估失败: " + ex.getMessage());
        }
    }

    @GetMapping("/policy")
    public ResponseEntity<GatePolicyConfig> getPolicy(@PathVariable Long projectId) {
        return ResponseEntity.ok(gatePolicyService.getProjectPolicy(projectId));
    }

    @PutMapping("/policy")
    public ResponseEntity<GatePolicyConfig> savePolicy(
            @PathVariable Long projectId,
            @RequestBody GatePolicyConfig policy) {
        return ResponseEntity.ok(gatePolicyService.saveProjectPolicy(projectId, policy));
    }

    private ResponseEntity<?> error(int status, String message) {
        Map<String, Object> body = new HashMap<String, Object>();
        return ResponseEntity.status(500).body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, message, null));
    }
}
