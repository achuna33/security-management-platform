package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.config.CallGraphSettingsDefaults;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

/**
 * 解析项目级 / 全局默认扫描模式。优先级：任务显式指定 &gt; 首次全量 &gt; 项目配置 &gt; 全局配置。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class ProjectScanModeService {

    public static final String MODE_INCREMENTAL = ScanOptions.MODE_INCREMENTAL;

    private final ProjectConfigRepository projectConfigRepository;
    private final AuditTaskRepository auditTaskRepository;
    private final CallGraphRuntimeConfig callGraphRuntimeConfig;

    public boolean isFirstScan(Long projectId) {
        if (projectId == null) {
            return true;
        }
        ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
        if (config != null && Boolean.TRUE.equals(config.getFirstScanCompleted())) {
            return false;
        }
        return !auditTaskRepository.existsByProjectIdAndStatus(projectId, AuditTask.TaskStatus.success);
    }

    public String resolveEffectiveScanMode(Long projectId, ScanOptions requestOptions) {
        if (isFirstScan(projectId)) {
            return ScanOptions.MODE_FULL;
        }
        if (requestOptions != null && StringUtils.hasText(requestOptions.getScanMode())) {
            return CallGraphSettingsDefaults.normalizeScanMode(requestOptions.getScanMode());
        }
        ProjectConfig config = projectId != null ? projectConfigRepository.findByProjectId(projectId) : null;
        if (config != null && StringUtils.hasText(config.getDefaultScanMode())) {
            return CallGraphSettingsDefaults.normalizeScanMode(config.getDefaultScanMode());
        }
        if (hasSuccessfulScan(projectId, config)) {
            return MODE_INCREMENTAL;
        }
        return callGraphRuntimeConfig.resolvedDefaultScanMode();
    }

    public String getProjectDefaultScanMode(Long projectId) {
        ProjectConfig config = projectId != null ? projectConfigRepository.findByProjectId(projectId) : null;
        if (config != null && StringUtils.hasText(config.getDefaultScanMode())) {
            return CallGraphSettingsDefaults.normalizeScanMode(config.getDefaultScanMode());
        }
        if (hasSuccessfulScan(projectId, config)) {
            return MODE_INCREMENTAL;
        }
        return ScanOptions.MODE_FULL;
    }

    private boolean hasSuccessfulScan(Long projectId, ProjectConfig config) {
        if (config != null && Boolean.TRUE.equals(config.getFirstScanCompleted())) {
            return true;
        }
        return projectId != null
                && auditTaskRepository.existsByProjectIdAndStatus(projectId, AuditTask.TaskStatus.success);
    }

    @Transactional
    public void onScanSucceeded(Long projectId) {
        if (projectId == null) {
            return;
        }
        ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
        if (config == null) {
            return;
        }
        if (Boolean.TRUE.equals(config.getFirstScanCompleted())) {
            return;
        }
        config.setFirstScanCompleted(true);
        if (!StringUtils.hasText(config.getDefaultScanMode())) {
            config.setDefaultScanMode(MODE_INCREMENTAL);
        }
        projectConfigRepository.save(config);
        log.info("项目首次扫描完成 projectId={} 默认扫描模式设为 {}", projectId, config.getDefaultScanMode());
    }

    @Transactional
    public void updateProjectDefaultScanMode(Long projectId, String scanMode) {
        if (projectId == null) {
            throw new IllegalArgumentException("projectId 不能为空");
        }
        String normalized = CallGraphSettingsDefaults.normalizeScanMode(scanMode);
        if (ScanOptions.MODE_AUTO.equals(normalized)) {
            throw new IllegalArgumentException("项目级扫描模式仅支持 full 或 incremental");
        }
        ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
        if (config == null) {
            throw new IllegalStateException("项目配置不存在: " + projectId);
        }
        config.setDefaultScanMode(normalized);
        projectConfigRepository.save(config);
    }
}
