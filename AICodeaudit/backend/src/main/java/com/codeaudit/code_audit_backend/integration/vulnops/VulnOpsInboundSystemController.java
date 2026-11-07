package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.code_audit_backend.integration.vulnops.dto.VulnOpsInboundSystemUpsertRequest;
import com.codeaudit.code_audit_backend.integration.vulnops.dto.VulnOpsInboundSystemUpsertResponse;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/integrations/vuln-ops/systems")
@RequiredArgsConstructor
public class VulnOpsInboundSystemController {

    private final VulnOpsIntegrationProperties properties;
    private final VulnOpsInboundSystemService inboundSystemService;

    @PostMapping("/upsert")
    public ResponseEntity<?> upsert(
            @RequestHeader(value = IntegrationSyncConstants.TOKEN_HEADER, required = false) String token,
            @RequestBody VulnOpsInboundSystemUpsertRequest request) {
        if (!isAuthorized(token)) {
            return ResponseEntity.status(ErrorCode.UNAUTHORIZED.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.UNAUTHORIZED, "无效的 X-Integration-Token", null));
        }
        try {
            VulnOpsInboundSystemUpsertResponse response = inboundSystemService.upsert(request);
            return new ResponseEntity<Object>(response, response.isCreated() ? HttpStatus.CREATED : HttpStatus.OK);
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, ex.getMessage(), null));
        }
    }

    private boolean isAuthorized(String token) {
        // 2026-11-06 权限排查：token 比较改常数时间（对齐 EngineHeartbeatTokenFilter 的
        // MessageDigest.isEqual 口径），消除 permitAll 端点上的时序侧信道
        return properties.isEnabled()
                && StringUtils.hasText(properties.getSyncToken())
                && StringUtils.hasText(token)
                && java.security.MessageDigest.isEqual(
                        properties.getSyncToken().trim().getBytes(java.nio.charset.StandardCharsets.UTF_8),
                        token.trim().getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
}
