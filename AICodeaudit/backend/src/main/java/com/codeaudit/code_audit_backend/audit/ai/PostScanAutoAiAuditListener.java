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
 *   <li>候选饥饿兜底：按置信度阈值无可审候选、但仍存在未审漏洞时（典型：快速引擎产物
 *       全为 CANDIDATE 低于阈值），按「严重级 → 置信度 → id」排序取 top-N 点名派发
 *       兜底批次（{@code ai.audit.auto-start-fallback-topn}，默认 20）——LLM 成本仍受
 *       项目级 aiAuditEnabled 与全局开关双重闸门约束；</li>
 *   <li>所有跳过/派发决策均记 WARN 日志（容器控制台默认 WARN 起），确保「扫描完成后
 *       为什么没自动深审」可从日志直接回答；</li>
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

    /** 候选饥饿兜底批次的点名上限：0 或负数视为关闭兜底 */
    @Value("${ai.audit.auto-start-fallback-topn:20}")
    private int fallbackTopN;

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
            log.warn("全局开关 ai.audit.auto-start-after-scan 已关闭，跳过自动派发 projectId={} taskId={}",
                    projectId, taskId);
            return;
        }
        ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
        if (config == null || !Boolean.TRUE.equals(config.getAiAuditEnabled())) {
            log.warn("项目未显式开启 AI 审计，跳过自动派发 projectId={} taskId={}", projectId, taskId);
            return;
        }
        if (hasActiveBatchJob(projectId)) {
            log.warn("项目已有进行中的 AI 审计批次，跳过自动派发 projectId={} taskId={}", projectId, taskId);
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
        if (pending > 0) {
            AiAuditBatchJobService.BatchJobStartResult started =
                    aiAuditBatchJobService.createAndStart(projectId, true, false, 0);
            log.warn("扫描成功自动发起 AI 漏洞审计 projectId={} taskId={} jobId={} 待审={} 条（阈值={} 漏洞总数={}）",
                    projectId, taskId, started.getJobId(), pending, threshold,
                    all == null ? 0 : all.size());
            return;
        }
        // 候选饥饿兜底：阈值口径无可审候选时，用 threshold=0 口径复核是否存在未审漏洞
        List<VulnerabilityDTO> unaudited = HitDefectAuditOrchestrator.selectCandidates(
                all, null, 0.0d, scopeFilter, true, false);
        if (unaudited.isEmpty()) {
            log.warn("项目无待审漏洞，跳过自动派发 projectId={} taskId={}（阈值={} 漏洞总数={}）",
                    projectId, taskId, threshold, all == null ? 0 : all.size());
            return;
        }
        if (fallbackTopN <= 0) {
            log.warn("待审候选为0但仍有 {} 条未审漏洞（均低于阈值 {}），兜底派发已由 "
                            + "ai.audit.auto-start-fallback-topn={} 关闭 projectId={} taskId={}",
                    unaudited.size(), threshold, fallbackTopN, projectId, taskId);
            return;
        }
        List<Long> fallbackDefectIds = new java.util.ArrayList<Long>();
        for (VulnerabilityDTO candidate : sortedFallbackCandidates(unaudited)) {
            if (fallbackDefectIds.size() >= fallbackTopN) {
                break;
            }
            if (candidate.getId() != null) {
                fallbackDefectIds.add(candidate.getId());
            }
        }
        if (fallbackDefectIds.isEmpty()) {
            log.warn("待审候选为0且兜底候选均无缺陷 id，跳过自动派发 projectId={} taskId={}", projectId, taskId);
            return;
        }
        AiAuditBatchJobService.BatchJobStartResult started =
                aiAuditBatchJobService.createAndStartWithDefectIds(projectId, fallbackDefectIds, 0);
        log.warn("待审候选为0但仍有 {} 条未审漏洞（均低于阈值 {}），自动兜底派发 topN={} jobId={} "
                        + "projectId={} taskId={}",
                unaudited.size(), threshold, fallbackDefectIds.size(), started.getJobId(), projectId, taskId);
    }

    /** 兜底批次排序：严重级升序（CRITICAL 优先）→ 置信度降序 → id 升序（稳定去随机） */
    private static List<VulnerabilityDTO> sortedFallbackCandidates(List<VulnerabilityDTO> unaudited) {
        List<VulnerabilityDTO> sorted = new java.util.ArrayList<VulnerabilityDTO>(unaudited);
        sorted.sort(java.util.Comparator
                .comparingInt((VulnerabilityDTO v) -> severityRank(v.getSeverity()))
                .thenComparing(v -> v.getConfidenceScore() == null
                        ? Double.valueOf(0.0d) : Double.valueOf(v.getConfidenceScore()),
                        java.util.Comparator.reverseOrder())
                .thenComparing(VulnerabilityDTO::getId,
                        java.util.Comparator.nullsLast(java.util.Comparator.naturalOrder())));
        return sorted;
    }

    private static int severityRank(String severity) {
        if (severity == null) {
            return 4;
        }
        switch (severity.toUpperCase(java.util.Locale.ROOT)) {
            case "CRITICAL":
                return 0;
            case "HIGH":
                return 1;
            case "MEDIUM":
                return 2;
            case "LOW":
            case "INFO":
                return 3;
            default:
                return 4;
        }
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
