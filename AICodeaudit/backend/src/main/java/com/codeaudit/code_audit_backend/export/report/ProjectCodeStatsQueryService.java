package com.codeaudit.code_audit_backend.export.report;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.RequiredArgsConstructor;
import lombok.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

/**
 * 项目代码规模查询（增量能力，供漏洞审计页展示真实代码规模；不改既有接口）。
 *
 * <p>取数口径镜像 {@link VulnerabilityReportService} 的 collectFacts：指定任务须属于本项目且是扫描任务
 * 才采用，否则回退最近一次成功扫描任务；代码包取扫描任务、其次项目配置。统计本身复用
 * {@link ProjectCodeStatsService}，与导出报告同口径、同缓存。</p>
 */
@Service
@RequiredArgsConstructor
public class ProjectCodeStatsQueryService {

    private final ProjectRepository projectRepository;
    private final ProjectConfigService projectConfigService;
    private final AuditTaskRepository auditTaskRepository;
    private final ProjectCodeStatsService codeStatsService;

    public CodeStatsView measure(Long projectId, Long taskId) {
        Project project = projectId == null ? null : projectRepository.findById(projectId).orElse(null);
        if (project == null) {
            throw new ProjectCodeStatsNotFoundException("项目不存在");
        }
        // 传了任务就必须是本项目的：避免 A 项目读到 B 任务的代码包。
        // 不存在与不属于用同一话术，不向外暴露任务是否存在
        AuditTask scopeTask = taskId == null ? null : auditTaskRepository.findById(taskId).orElse(null);
        if (taskId != null && (scopeTask == null || scopeTask.getProject() == null
                || !projectId.equals(scopeTask.getProject().getId()))) {
            throw new ProjectCodeStatsNotFoundException("任务不存在或不属于该项目");
        }
        // 对话快照任务不是正式扫描，代码规模取最近一次成功扫描任务的代码包
        AuditTask scanTask = isScanTask(scopeTask) ? scopeTask
                : auditTaskRepository.findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                        projectId, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN).orElse(null);
        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
        String fileUuid = firstNonBlank(scanTask == null ? null : scanTask.getFileUuid(),
                config == null ? null : config.getFileUuid());
        ProjectCodeStats stats = codeStatsService.measure(project.getLanguage(), fileUuid);
        return toView(stats, project.getLanguage(), fileUuid);
    }

    private static CodeStatsView toView(ProjectCodeStats stats, String language, String fileUuid) {
        if (stats == null) {
            // measure 正常不会返回 null，这里只做防御，避免把 NPE 抛给页面
            return new CodeStatsView(false, "未获取到代码规模", language, fileUuid, 0L, 0L, 0L, false);
        }
        return new CodeStatsView(stats.isAvailable(), stats.getReason(), language, fileUuid,
                stats.getSourceFiles(), stats.getTotalLines(), stats.getNonBlankLines(), stats.isTruncated());
    }

    private static boolean isScanTask(AuditTask task) {
        // 存量行的 taskKind 可能为空，按扫描任务对待（与列默认值一致）
        return task != null && (task.getTaskKind() == null || task.getTaskKind() == AuditTask.TaskKind.SCAN);
    }

    private static String firstNonBlank(String first, String second) {
        return hasText(first) ? first.trim() : hasText(second) ? second.trim() : null;
    }

    private static boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }

    /** 接口视图：字段即 JSON 契约，前端按名取数（与报告「代码规模」同口径）。 */
    @Value
    public static class CodeStatsView {
        /** 归档可用且已完成统计。 */
        boolean available;
        /** 不可用原因（available=false 时有值）。 */
        String reason;
        String language;
        /** 实际参与统计的代码包；没有代码包时为 null。 */
        String fileUuid;
        long sourceFiles;
        long totalLines;
        long nonBlankLines;
        /** 触及读取上限，统计结果不完整。 */
        boolean truncated;
    }

    /** 项目或任务不存在：接口层映射为 404。 */
    public static class ProjectCodeStatsNotFoundException extends RuntimeException {

        private static final long serialVersionUID = 1L;

        public ProjectCodeStatsNotFoundException(String message) {
            super(message);
        }

        public int getStatus() {
            return HttpStatus.NOT_FOUND.value();
        }
    }
}
