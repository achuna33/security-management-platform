package com.codeaudit.code_audit_backend.component.nexus;

import lombok.Builder;
import lombok.Value;

@Value
@Builder
public class NexusEndpointConfig {
    String baseUrl;
    String repository;
    String username;
    String password;
    int timeoutSeconds;
}
