package com.codeaudit.code_audit_backend.audit.ai.skill.chatctx;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 数据域 project-meta：项目配置与最近扫描任务摘要（语言/引擎/检测方式/扫描模式/最近任务状态）。
 * 轻量全 DB 查询，无 IO 遍历。
 */
@Component
@Slf4j
public class ProjectMetaContextProvider implements ProjectContextProvider {

    static final String KEY = "project-meta";

    private final ProjectConfigService projectConfigService;
    private final AuditTaskRepository auditTaskRepository;

    public ProjectMetaContextProvider(ProjectConfigService projectConfigService,
                                      AuditTaskRepository auditTaskRepository) {
        this.projectConfigService = projectConfigService;
        this.auditTaskRepository = auditTaskRepository;
    }

    @Override
    public String key() {
        return KEY;
    }

    @Override
    public String description() {
        return "项目配置与最近扫描任务摘要（语言/引擎/检测方式/最近任务状态）";
    }

    @Override
    public ProjectContextPiece build(ProjectContextRequest request) {
        Long projectId = request.getProjectId();
        try {
            ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
            if (config == null) {
                return null;
            }
            StringBuilder md = new StringBuilder();
            md.append("**项目**：").append(nullSafe(config.getProjectName()))
                    .append("（id=").append(projectId).append("）\n");
            md.append("- 语言：").append(nullSafe(config.getLanguage()))
                    .append("；引擎：").append(nullSafe(config.getEngine()))
                    .append("；检测方式：").append(nullSafe(config.getDetectionMethod())).append('\n');
            md.append("- 版本：").append(nullSafe(config.getVersion()))
                    .append("；扫描模式：").append(nullSafe(config.getDefaultScanMode())).append('\n');
            md.append("- SCA 依赖扫描：").append(Boolean.TRUE.equals(config.getScanDependencies()) ? "开启" : "关闭")
                    .append("；组件漏洞扫描：")
                    .append(Boolean.TRUE.equals(config.getScanComponentVulnerabilities()) ? "开启" : "关闭")
                    .append("；AI 审计：")
                    .append(Boolean.TRUE.equals(config.getAiAuditEnabled()) ? "开启" : "关闭").append('\n');
            Map<String, Object> latestTask = appendLatestTask(md, projectId);
            Map<String, Object> data = new LinkedHashMap<>();
            data.put("language", config.getLanguage());
            data.put("engine", config.getEngine());
            data.put("detectionMethod", config.getDetectionMethod());
            data.put("defaultScanMode", config.getDefaultScanMode());
            data.put("scanDependencies", config.getScanDependencies());
            data.put("scanComponentVulnerabilities", config.getScanComponentVulnerabilities());
            data.put("aiAuditEnabled", config.getAiAuditEnabled());
            if (latestTask != null) {
                data.put("latestTask", latestTask);
            }
            return ProjectContextPiece.builder()
                    .key(KEY).sourceLabel("项目配置与扫描任务")
                    .markdown(md.toString()).dataMap(data)
                    .truncated(false)
                    .build();
        } catch (Exception e) {
            log.warn("project-meta 数据域构建失败 projectId={}: {}", projectId, e.getMessage());
            return null;
        }
    }

    private Map<String, Object> appendLatestTask(StringBuilder md, Long projectId) {
        try {
            List<AuditTask> tasks = auditTaskRepository.findByProjectId(projectId);
            if (tasks == null || tasks.isEmpty()) {
                md.append("- 最近扫描任务：无记录\n");
                return null;
            }
            AuditTask latest = tasks.stream()
                    .max(Comparator.comparing(AuditTask::getId))
                    .orElse(tasks.get(0));
            md.append("- 最近扫描任务：#").append(latest.getId())
                    .append("（").append(nullSafe(latest.getName())).append("）状态=")
                    .append(latest.getStatus() != null ? latest.getStatus() : "-")
                    .append(" 开始=").append(latest.getStartTime() != null ? latest.getStartTime() : "-")
                    .append('\n');
            Map<String, Object> task = new LinkedHashMap<>();
            task.put("id", latest.getId());
            task.put("name", latest.getName());
            task.put("status", latest.getStatus() != null ? latest.getStatus().name() : null);
            task.put("startTime", latest.getStartTime() != null ? latest.getStartTime().toString() : null);
            return task;
        } catch (Exception e) {
            log.debug("最近任务查询失败 projectId={}: {}", projectId, e.getMessage());
            return null;
        }
    }

    private static String nullSafe(Object value) {
        return value != null ? String.valueOf(value) : "-";
    }
}
