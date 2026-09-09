package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.codeaudit.code_audit_backend.citoken.CiTokenCreateRequest;
import com.codeaudit.code_audit_backend.citoken.CiTokenCreateResponse;
import com.codeaudit.code_audit_backend.citoken.CiTokenService;
import com.codeaudit.code_audit_backend.citoken.CiTokenSummaryDTO;
import com.codeaudit.code_audit_backend.security.CurrentUserResolver;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/ci-tokens")
@RequiredArgsConstructor
public class CiTokenController {

    private final CiTokenService ciTokenService;
    private final CurrentUserResolver currentUserResolver;

    @PostMapping
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN')")
    public ResponseEntity<?> createToken(@RequestBody CiTokenCreateRequest request) {
        try {
            Long createdBy = currentUserResolver.resolveCurrentUserId();
            CiTokenCreateResponse response = ciTokenService.createToken(request, createdBy);
            return ResponseEntity.ok(response);
        } catch (IllegalArgumentException ex) {
            return badRequest(ex.getMessage());
        }
    }

    @GetMapping
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN')")
    public ResponseEntity<List<CiTokenSummaryDTO>> listTokens() {
        return ResponseEntity.ok(ciTokenService.listTokens());
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN')")
    public ResponseEntity<Void> revokeToken(@PathVariable Long id) {
        ciTokenService.revokeToken(id);
        return ResponseEntity.noContent().build();
    }

    private ResponseEntity<Map<String, Object>> badRequest(String message) {
        Map<String, Object> body = new HashMap<String, Object>();
        return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, message, null));
    }
}
