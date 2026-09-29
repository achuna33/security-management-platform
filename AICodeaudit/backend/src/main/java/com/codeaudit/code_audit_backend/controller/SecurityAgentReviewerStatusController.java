package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.agent.InProcessSecurityAgentReviewer;
import com.codeaudit.code_audit_backend.agent.SecurityAgentReviewerStatus;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/security-agent/reviewer")
@PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:security-agent:view')")
@RequiredArgsConstructor
public class SecurityAgentReviewerStatusController {

    private final InProcessSecurityAgentReviewer reviewer;

    @GetMapping("/status")
    public ResponseEntity<SecurityAgentReviewerStatus> status() {
        return ResponseEntity.ok(reviewer.probe());
    }
}
