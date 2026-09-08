package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.webhook.WebhookDispatcher;
import lombok.RequiredArgsConstructor;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class FindingWebhookNotifier {

    private final WebhookDispatcher webhookDispatcher;

    @Async
    @EventListener
    public void onFindingEvent(FindingDomainEvent event) {
        webhookDispatcher.dispatchEvent(event.getEventType(), event.getProjectId(), event.getPayload());
    }

    public static Map<String, Object> basePayload(ProjectFinding finding) {
        Map<String, Object> data = new HashMap<String, Object>();
        data.put("findingId", finding.getId());
        data.put("projectId", finding.getProject() != null ? finding.getProject().getId() : null);
        data.put("kind", finding.getKind());
        data.put("fingerprint", finding.getFingerprint());
        data.put("severity", finding.getSeverity());
        data.put("title", finding.getTitle());
        data.put("status", finding.getStatus());
        return data;
    }
}
