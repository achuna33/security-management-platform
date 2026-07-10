package com.codeaudit.code_audit_backend.citoken;

import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

@Data
public class CiTokenCreateRequest {

    private String name;
    private Long projectId;
    private List<String> scopes;
    private LocalDateTime expiresAt;
}
