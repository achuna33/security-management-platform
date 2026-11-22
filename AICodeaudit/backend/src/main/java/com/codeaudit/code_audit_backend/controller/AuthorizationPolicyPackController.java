package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuthorizationPolicyPack;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuthorizationPolicyPackService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 项目授权政策包上传与查询（authorization-policy-pack/1，方案 §5.4）。
 * 仅维护者级权限可写入；历史行不可变，构成审计日志。
 */
@RestController
@RequestMapping("/api/ai-audit/authorization-policy")
@RequiredArgsConstructor
public class AuthorizationPolicyPackController {

    private final AuthorizationPolicyPackService packs;

    @GetMapping("/{projectId}")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<Map<String, Object>> current(@PathVariable("projectId") Long projectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        AuthorizationPolicyPack pack = packs.activePack(projectId, false);
        body.put("present", pack != null);
        if (pack != null) {
            body.put("policyId", pack.getPolicyId());
            body.put("policyVersion", pack.getPolicyVersion());
            body.put("environment", pack.getEnvironment());
            body.put("approver", pack.getApprover());
            body.put("approvedAt", pack.getApprovedAt());
            body.put("packDigest", pack.digest());
            body.put("statementCount", pack.getStatements() == null ? 0 : pack.getStatements().size());
        }
        body.put("history", packs.history(projectId));
        return ResponseEntity.ok(body);
    }

    @PutMapping("/{projectId}")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
    public ResponseEntity<Map<String, Object>> upload(@PathVariable("projectId") Long projectId,
            @RequestBody String packJson, Authentication authentication) {
        String operator = authentication == null ? null : authentication.getName();
        return ResponseEntity.ok(packs.upload(projectId, packJson, operator));
    }
}
