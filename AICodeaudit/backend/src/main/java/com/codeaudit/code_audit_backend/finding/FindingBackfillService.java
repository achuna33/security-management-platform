package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class FindingBackfillService {

    private final FindingMergeService findingMergeService;
    private final AuditTaskRepository auditTaskRepository;
    private final VulnNumberAssignService vulnNumberAssignService;

    public FindingMergeResult backfillProject(Long projectId, Long taskId) {
        Long resolvedTaskId = taskId;
        if (resolvedTaskId == null) {
            resolvedTaskId = auditTaskRepository
                    .findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(projectId, AuditTask.TaskStatus.success)
                    .map(AuditTask::getId)
                    .orElse(null);
        }
        FindingMergeResult result = resolvedTaskId != null
                ? findingMergeService.mergeTask(projectId, resolvedTaskId)
                : FindingMergeResult.builder().build();
        vulnNumberAssignService.backfillProject(projectId);
        return result;
    }
}
