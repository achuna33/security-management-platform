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
        // TODO-192：巡检行（kind='llm'）与扫描任务无关，随回填一并合并——
        // 看板手动「同步」不漏巡检发现
        FindingMergeResult patrol = findingMergeService.mergePatrolFindings(projectId);
        if (patrol != null && (patrol.getCreated() > 0 || patrol.getLinked() > 0)) {
            result = FindingMergeResult.builder()
                    .created(result.getCreated() + patrol.getCreated())
                    .linked(result.getLinked() + patrol.getLinked())
                    .regressed(result.getRegressed() + patrol.getRegressed())
                    .sastCount(result.getSastCount())
                    .scaCount(result.getScaCount())
                    .build();
        }
        vulnNumberAssignService.backfillProject(projectId);
        return result;
    }
}
