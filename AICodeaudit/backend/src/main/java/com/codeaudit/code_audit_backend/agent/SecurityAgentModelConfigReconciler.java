package com.codeaudit.code_audit_backend.agent;

import com.codeaudit.code_audit_backend.service.SecurityAgentModelSettingsService;
import lombok.RequiredArgsConstructor;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class SecurityAgentModelConfigReconciler {

    private final SecurityAgentModelSettingsService settingsService;

    @Scheduled(
            initialDelayString = "${security-agent.config.reconcile-initial-delay-ms:30000}",
            fixedDelayString = "${security-agent.config.reconcile-interval-ms:60000}")
    public void reconcile() {
        settingsService.reconcileIfNeeded();
    }
}
