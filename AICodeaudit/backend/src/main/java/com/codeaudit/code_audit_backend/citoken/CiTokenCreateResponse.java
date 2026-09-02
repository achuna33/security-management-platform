package com.codeaudit.code_audit_backend.citoken;

import lombok.Builder;
import lombok.Value;

import java.time.LocalDateTime;
import java.util.List;

@Value
@Builder
public class CiTokenCreateResponse {

    Long id;
    String name;
    String token;
    String tokenPrefix;
    Long projectId;
    List<String> scopes;
    LocalDateTime expiresAt;
    LocalDateTime createdAt;
}
