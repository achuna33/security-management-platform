package com.codeaudit.code_audit_backend.agent;

import lombok.Builder;
import lombok.Value;

import java.nio.file.Path;

@Value
@Builder
public class SecurityAgentAnalysisContext {
    Long runId;
    Long projectId;
    Long auditTaskId;
    Path artifactPath;
    String artifactSha256;
}
