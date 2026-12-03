package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ScanTaskSucceededEvent;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditContractMode;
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
 * 零查询；项目闸门继承式判定（显式 TRUE/FALSE 尊重，NULL 继承 aiAuditEnabled——
 * 无提示独立发现成为默认流）；批次日志/入口清单空静默跳过；整体 try/catch 不外抛。
 * AI 审计工作台「发起批量审计」的前置扫描（触发源
 * {@link ScanTaskSucceededEvent#TRIGGER_AI_AUDIT_PRESCAN}）不自动派发：扫描只是该发起流程内部
 * 的一步，巡检由发起方在扫描成功后显式创建，再自动派发就是同一动作派发两遍。</p>
 */
@Component
@RequiredArgsConstructor
public class EntryPatrolAutoListener {

    private static final Logger log = LoggerFactory.getLogger(EntryPatrolAutoListener.class);

    private final EntryPatrolJobService entryPatrolJobService;
    private final EntryPatrolJobRepository entryPatrolJobRepository;
    private final ProjectConfigService projectConfigService;
    private final EntryInventoryService entryInventoryService;

    /**
     * 扫描后自动巡检旁路（默认开——与缺陷轨 PostScanAutoAiAuditListener 对齐；
     * 成本护栏在批次内：token 预算/入口上限/优先级 floor 三重熔断）。
     */
    @Value("${ai.audit.entry-patrol.auto-start-after-scan:true}")
    private boolean autoStartPatrolAfterScan;

    @EventListener
    public void onScanTaskSucceeded(ScanTaskSucceededEvent event) {
        try {
            if (!autoStartPatrolAfterScan) {
                log.warn("全局开关 ai.audit.entry-patrol.auto-start-after-scan 已关闭，跳过自动巡检 "
                        + "projectId={} taskId={}", event.getProjectId(), event.getTaskId());
                return; // 全局旁路：不再零查询——跳过决策必须可观测（与缺陷轨同款契约）
            }
            if (ScanTaskSucceededEvent.isAiAuditPrescan(event.getTriggerSource())) {
                log.warn("前置扫描（AI 审计发起流程内）成功，巡检由发起方显式创建，跳过自动巡检 "
                        + "projectId={} taskId={}", event.getProjectId(), event.getTaskId());
                return;
            }
            Long projectId = event.getProjectId();
            ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
            if (config == null || !patrolEnabledFor(config)) {
                log.warn("项目巡检未启用，跳过自动派发 projectId={} taskId={}（configNull={} "
                                + "patrolFlag={} aiAuditEnabled={}：NULL 继承 aiAuditEnabled，关闭需显式 FALSE）",
                        projectId, event.getTaskId(), config == null,
                        config == null ? null : config.getAiAuditEntryPatrolEnabled(),
                        config == null ? null : config.getAiAuditEnabled());
                return;
            }
            if (hasActivePatrolJob(projectId)) {
                log.warn("项目已有进行中的入口巡检批次，跳过自动派发 projectId={} taskId={}",
                        projectId, event.getTaskId());
                return;
            }
            AuditContractMode mode = AuditContractMode.parse(config.getAiAuditContractMode());
            if (mode == AuditContractMode.LEGACY
                    && entryInventoryService.loadEntries(projectId).isEmpty()) {
                log.warn("项目入口清单为空（未扫描或无入口），跳过自动巡检 projectId={} taskId={}",
                        projectId, event.getTaskId());
                return;
            }
            EntryPatrolJobService.PatrolJobStartResult started =
                    entryPatrolJobService.createAndStartOrAttach(projectId, null, null, null);
            if (started.isAttached()) {
                log.warn("派发前项目已有进行中的入口巡检批次 #{}，跳过自动派发 projectId={} taskId={}",
                        started.getJobId(), projectId, event.getTaskId());
                return;
            }
            log.warn("扫描成功自动发起入口巡检 projectId={} taskId={} jobId={}",
                    projectId, event.getTaskId(), started.getJobId());
        } catch (Exception ex) {
            log.warn("扫描后自动入口巡检失败（不外抛）taskId={} projectId={}: {}",
                    event.getTaskId(), event.getProjectId(), ex.getMessage());
        }
    }

    /**
     * 项目闸门继承式判定：显式 TRUE/FALSE 尊重；NULL（存量项目/未配置）继承
     * aiAuditEnabled——「开了 AI 审计的项目默认获得无提示自主巡检」，关闭方式
     * 为显式置 FALSE（产品决策：默认自动开）。
     */
    static boolean patrolEnabledFor(ProjectConfigDTO config) {
        Boolean flag = config.getAiAuditEntryPatrolEnabled();
        if (flag != null) {
            return flag.booleanValue();
        }
        return Boolean.TRUE.equals(config.getAiAuditEnabled());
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
