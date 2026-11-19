package com.codeaudit.code_audit_backend.audit.ai.evidence;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class AssessmentPublicationDispatcher {
    private final AssessmentPublisher publisher;
    private final AssessmentPublicationJournal journal;

    public Map<String, Object> publishOrDefer(Long projectId, Long planId, Long assessmentId) throws java.io.IOException {
        try {
            return publisher.publish(projectId, planId, assessmentId);
        } catch (Exception exception) {
            return journal.recordFailure(projectId, planId, assessmentId);
        }
    }
}
