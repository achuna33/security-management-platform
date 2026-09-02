package com.codeaudit.code_audit_backend.agent;

import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.List;

@Data
@Builder
public class SecurityAgentReviewerStatus {

    private String state;
    private String runMode;
    private boolean configured;
    private boolean reachable;
    private String summary;
    private List<String> capabilityGaps;
    private LocalDateTime checkedAt;
}
