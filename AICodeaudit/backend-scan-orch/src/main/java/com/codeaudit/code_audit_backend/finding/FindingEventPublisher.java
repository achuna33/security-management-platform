package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.ProjectFinding;
import lombok.RequiredArgsConstructor;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class FindingEventPublisher {

    private final ApplicationEventPublisher applicationEventPublisher;

    public void statusChanged(ProjectFinding finding, String oldStatus, String newStatus, String operator) {
        Map<String, Object> payload = FindingWebhookNotifier.basePayload(finding);
        payload.put("oldStatus", oldStatus);
        payload.put("newStatus", newStatus);
        payload.put("operator", operator);
        publish("finding.status_changed", finding, payload);
    }

    public void assigned(ProjectFinding finding, Long assigneeUserId, String operator) {
        Map<String, Object> payload = FindingWebhookNotifier.basePayload(finding);
        payload.put("assigneeUserId", assigneeUserId);
        payload.put("operator", operator);
        publish("finding.assigned", finding, payload);
    }

    public void regressed(ProjectFinding finding, Long taskId, String previousStatus) {
        Map<String, Object> payload = FindingWebhookNotifier.basePayload(finding);
        payload.put("taskId", taskId);
        payload.put("previousStatus", previousStatus);
        publish("finding.regressed", finding, payload);
    }

    public void slaOverdue(ProjectFinding finding) {
        Map<String, Object> payload = FindingWebhookNotifier.basePayload(finding);
        payload.put("dueDate", finding.getDueDate() != null ? finding.getDueDate().toString() : null);
        publish("finding.sla_overdue", finding, payload);
    }

    private void publish(String eventType, ProjectFinding finding, Map<String, Object> payload) {
        Long projectId = finding.getProject() != null ? finding.getProject().getId() : null;
        applicationEventPublisher.publishEvent(new FindingDomainEvent(this, eventType, projectId, payload));
    }
}
