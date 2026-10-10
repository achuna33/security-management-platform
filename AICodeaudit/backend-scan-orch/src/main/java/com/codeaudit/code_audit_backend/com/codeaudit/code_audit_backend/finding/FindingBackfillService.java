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
            // SCAN 口径（TODO-114）：对话快照任务不作为默认回填任务
            resolvedTaskId = auditTaskRepository
                    .findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                            projectId, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN)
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
