package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.supplement.AuditSupplementRuntimeBinding;
import com.codeaudit.code_audit_backend.audit.ai.supplement.AuditSupplementRuntimeStore;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementInDifyPolicy;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodRequest;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodResult;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodService;
import com.codeaudit.code_audit_backend.dto.SupplementMethodsApiRequest;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * 旁路补码 HTTP API，供 Dify HTTP 节点联调。默认批量审计不调用本接口。
 * <p>
 * Spring Security 对本接口 permitAll；鉴权依赖短 TTL {@code audit_token}，
 * 并以 {@link SupplementInDifyPolicy} 做全局/项目灰度门禁。
 */
@RestController
@RequestMapping("/api/ai-audit")
@RequiredArgsConstructor
public class SupplementMethodController {

    private final SupplementMethodService supplementMethodService;
    private final AuditSupplementRuntimeStore runtimeStore;
    private final SupplementInDifyPolicy supplementInDifyPolicy;

    @PostMapping("/supplement-methods")
    public ResponseEntity<Map<String, Object>> supplementMethods(
            @RequestBody SupplementMethodsApiRequest body) {
        boolean globallyEnabled = supplementInDifyPolicy.isGloballyEnabled();

        if (body == null || !StringUtils.hasText(body.getAuditToken())) {
            Map<String, Object> resp = ErrorResponses.toHttpBody(
                    ErrorCode.BAD_REQUEST, "auditToken required", null);
            resp.put("ok", false);
            resp.put("supplementInDifyGlobal", globallyEnabled);
            resp.put("supplementInDifyFlag", globallyEnabled);
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus()).body(resp);
        }
        Optional<AuditSupplementRuntimeBinding> binding = runtimeStore.resolve(body.getAuditToken());
        if (!binding.isPresent()) {
            Map<String, Object> resp = ErrorResponses.toHttpBody(
                    ErrorCode.UNAUTHORIZED, "invalid or expired auditToken", null);
            resp.put("ok", false);
            resp.put("supplementInDifyGlobal", globallyEnabled);
            resp.put("supplementInDifyFlag", globallyEnabled);
            return ResponseEntity.status(ErrorCode.UNAUTHORIZED.getHttpStatus()).body(resp);
        }
        AuditSupplementRuntimeBinding b = binding.get();
        Long projectId = b.getSession() != null ? b.getSession().getProjectId() : null;
        boolean effective = supplementInDifyPolicy.isEnabled(projectId);
        if (!effective) {
            Map<String, Object> resp = ErrorResponses.toHttpBody(
                    ErrorCode.FORBIDDEN, "supplement-in-dify disabled", null);
            resp.put("ok", false);
            resp.put("supplementInDifyGlobal", globallyEnabled);
            resp.put("supplementInDifyFlag", globallyEnabled);
            resp.put("supplementInDifyEffective", false);
            return ResponseEntity.status(ErrorCode.FORBIDDEN.getHttpStatus()).body(resp);
        }

        SupplementMethodRequest request = SupplementMethodRequest.builder()
                .projectId(projectId)
                .defectId(b.getSession().getDefectId())
                .pathId(b.getSession().getPathId())
                .pathKeyHash(b.getSession().getPathKeyHash())
                .reason(body.getReason())
                .requestedMethods(body.getRequestedMethods())
                .legacyMethod(body.getMethod())
                .alreadySupplemented(b.getSession().getSupplementedSignatures())
                .build();
        SupplementMethodResult result = supplementMethodService.resolve(
                b.getAuditContext(), b.getArchiveSession(), request);

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("supplementInDifyGlobal", globallyEnabled);
        resp.put("supplementInDifyFlag", globallyEnabled);
        resp.put("supplementInDifyEffective", true);
        resp.put("ok", result.isOk());
        resp.put("supplementText", result.getSupplementText());
        resp.put("guidance", result.getGuidance());
        resp.put("items", result.getItems() == null ? java.util.Collections.emptyList()
                : result.getItems().stream().map(item -> {
            Map<String, Object> m = new HashMap<>();
            m.put("requested", item.getRequested());
            m.put("resolvedSignature", item.getResolvedSignature());
            m.put("status", item.getStatus() != null ? item.getStatus().name() : null);
            m.put("message", item.getMessage());
            return m;
        }).collect(Collectors.toList()));
        Map<String, Object> quota = new LinkedHashMap<>();
        quota.put("maxPerRound", result.getMaxPerRound());
        quota.put("sentThisRound", result.getSentThisRound());
        quota.put("totalSent", result.getTotalSent());
        resp.put("quota", quota);
        return ResponseEntity.ok(resp);
    }
}
