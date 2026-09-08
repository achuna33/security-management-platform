package com.codeaudit.code_audit_backend.agent;

public interface SecurityAgentReviewer {
    String runMode();

    SecurityAgentReviewResult review(SecurityAgentReviewContext context);
}
