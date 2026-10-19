package com.codeaudit.code_audit_backend.audit.ai;

import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

import com.codeaudit.code_audit_backend.audit.ScanTaskSucceededEvent;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.service.impl.ProjectConfigServiceImpl;

import lombok.RequiredArgsConstructor;

/**
 * 扫描成功 → 自动发起漏洞 AI 审计（缺陷逐条复核）。
 *
 * <p>行为契约：
 * <ul>
 *   <li>准入跟随「AI 审计」总开关：项目 {@code aiAuditEnabled=false}（关闭/缺省按关闭语义
 *       由调用方 {@link HitDefectAuditOrchestrator} 统一裁决）时不派发；本监听器只按
 *       「显式开启才自动跑」收口，避免从未配置过的项目被意外烧 LLM 调用；</li>
 *   <li>与手动入口的防重口径一致：项目已有 pending/running 批次时不叠加派发；</li>
 *   <li>增量语义：{@code skipAudited=true, force=false}——只补审未审漏洞，绝不覆盖已有结论；</li>
 *   <li>候选为空（无可审漏洞）时静默跳过；</li>
 *   <li>全局旁路开关 {@code ai.audit.auto-start-after-scan}（默认 true）供运维一键停用。</li>
 * </ul>
 *
 * <p>监听器整体 try/catch：任何异常不得传播回事件发布方（扫描完成主流程）。
 */
@Component
@RequiredArgsConstructor
public class PostScanAutoAiAuditListener {

    private static final Logger log = LoggerFactory.getLogger(PostScanAutoAiAuditListener.class);

    private final AiAuditBatchJobService aiAuditBatchJobService;
    private final AiAuditBatchJobRepository aiAuditBatchJobRepository;
    private final ProjectConfigService projectConfigService;
    private final VulnerabilityService vulnerabilityService;

    @Value("${ai.audit.auto-start-after-scan:true}")
    private boolean autoStartAfterScan;

    @EventListener
    public void onScanTaskSucceeded(ScanTaskSucceededEvent event) {
        try {
            autoStart(event.getTaskId(), event.getProjectId());
        } catch (Exception ex) {
            log.warn("扫描后自动发起 AI 审计失败 taskId={} projectId={}: {}",
                    event.getTaskId(), event.getProjectId(), ex.getMessage());
        }
    }

    private void autoStart(Long taskId, Long projectId) {
        if (!autoStartAfterScan) {
            return;
        }
        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
        if (config == null || !Boolean.TRUE.equals(config.getAiAuditEnabled())) {
            log.info("项目未显式开启 AI 审计，跳过自动派发 projectId={} taskId={}", projectId, taskId);
            return;
        }
        if (hasActiveBatchJob(projectId)) {
            log.info("项目已有进行中的 AI 审计批次，跳过自动派发 projectId={} taskId={}", projectId, taskId);
            return;
        }
        double threshold = ProjectConfigServiceImpl.normalizeAiAuditThreshold(
                config.getAiAuditConfidenceThreshold());
        // 与整批判定同口径：高级范围过滤（危害等级/漏洞类型/Web 输入源）未配置时全放行
        AiAuditScopeFilter scopeFilter = AiAuditScopeFilter.fromConfig(config);
        List<VulnerabilityDTO> all = vulnerabilityService.getVulnerabilitiesByProjectId(projectId);
        // inputSourceMark 运行时从证据派生：Web 维度过滤启用时先富化（与 auditBatch 同口径）
        if (scopeFilter.needsInputSourceMark() && all != null && !all.isEmpty()) {
            vulnerabilityService.enrichEvidence(all);
        }
        int pending = HitDefectAuditOrchestrator.selectCandidates(
                all, null, threshold, scopeFilter, true, false).size();
        if (pending == 0) {
            log.info("项目无待审漏洞，跳过自动派发 projectId={} taskId={}", projectId, taskId);
            return;
        }
        AiAuditBatchJobService.BatchJobStartResult started =
                aiAuditBatchJobService.createAndStart(projectId, true, false, 0);
        log.info("扫描成功自动发起 AI 漏洞审计 projectId={} taskId={} jobId={} 待审={} 条",
                projectId, taskId, started.getJobId(), pending);
    }

    private boolean hasActiveBatchJob(Long projectId) {
        return aiAuditBatchJobRepository
                .findTopByProjectIdAndStatusOrderByCreatedAtDesc(projectId, AiAuditBatchJob.JobStatus.pending)
                .isPresent()
                || aiAuditBatchJobRepository
                .findTopByProjectIdAndStatusOrderByCreatedAtDesc(projectId, AiAuditBatchJob.JobStatus.running)
                .isPresent();
    }
}
