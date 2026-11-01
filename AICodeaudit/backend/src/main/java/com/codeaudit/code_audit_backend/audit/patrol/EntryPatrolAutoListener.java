package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ScanTaskSucceededEvent;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * 扫描成功 → 自动发起入口巡检（TODO-191 PR-D，巡检轨道专用监听器）。
 *
 * <p>独立于 {@code PostScanAutoAiAuditListener}（缺陷审计轨）而非其内嵌：M2 架构边界
 * 纪律——AI 审计域（audit.ai）不得直接依赖扫描编排域（scan），巡检域（audit.patrol）
 * 作为轨道自治域承载自身依赖与生命周期。行为契约与缺陷轨同款：全局旁路开关关闭时
 * 零查询；项目配置显式 TRUE 才派发（显式开启纪律）；批次日志/入口清单空静默跳过；
 * 整体 try/catch 不外抛。</p>
 */
@Component
@RequiredArgsConstructor
public class EntryPatrolAutoListener {

    private static final Logger log = LoggerFactory.getLogger(EntryPatrolAutoListener.class);

    private final EntryPatrolJobService entryPatrolJobService;
    private final EntryPatrolJobRepository entryPatrolJobRepository;
    private final ProjectConfigService projectConfigService;
    private final EntryInventoryService entryInventoryService;

    /** 扫描后自动巡检旁路（默认关——巡检烧 LLM，须显式打开；产品语义全默认关）。 */
    @Value("${ai.audit.entry-patrol.auto-start-after-scan:false}")
    private boolean autoStartPatrolAfterScan;

    @EventListener
    public void onScanTaskSucceeded(ScanTaskSucceededEvent event) {
        try {
            if (!autoStartPatrolAfterScan) {
                return; // 全局旁路：零查询（与缺陷轨同款契约）
            }
            Long projectId = event.getProjectId();
            ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
            if (config == null || !Boolean.TRUE.equals(config.getAiAuditEntryPatrolEnabled())) {
                return; // 项目未显式开启巡检（静默——未开启是常态）
            }
            if (hasActivePatrolJob(projectId)) {
                log.info("项目已有进行中的入口巡检批次，跳过自动派发 projectId={} taskId={}",
                        projectId, event.getTaskId());
                return;
            }
            if (entryInventoryService.loadEntries(projectId).isEmpty()) {
                log.info("项目入口清单为空（未扫描或无入口），跳过自动巡检 projectId={} taskId={}",
                        projectId, event.getTaskId());
                return;
            }
            EntryPatrolJobService.PatrolJobStartResult started =
                    entryPatrolJobService.createAndStart(projectId, null, null, null);
            log.info("扫描成功自动发起入口巡检 projectId={} taskId={} jobId={}",
                    projectId, event.getTaskId(), started.getJobId());
        } catch (Exception ex) {
            log.warn("扫描后自动入口巡检失败（不外抛）taskId={} projectId={}: {}",
                    event.getTaskId(), event.getProjectId(), ex.getMessage());
        }
    }

    private boolean hasActivePatrolJob(Long projectId) {
        for (EntryPatrolJob job : entryPatrolJobRepository.findTop3ByProjectIdOrderByCreatedAtDesc(projectId)) {
            if (job.getStatus() == EntryPatrolJob.JobStatus.pending
                    || job.getStatus() == EntryPatrolJob.JobStatus.running) {
                return true;
            }
        }
        return false;
    }
}
