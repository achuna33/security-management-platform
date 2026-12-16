package com.codeaudit.code_audit_backend.finding;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class FindingAiSyncService {

    private static final String CONCLUSION_NEEDS_REVIEW = "需要人工复核";

    private final FindingRegistryProperties properties;
    private final FindingAiSuggestionMapper suggestionMapper;
    private final ProjectFindingRepository projectFindingRepository;
    private final FindingActivityService findingActivityService;
    private final FindingDiffResultCache findingDiffResultCache;

    /**
     * 复核分桶码解析（TODO-121 S5c 透出）：优先取守门改写 JSON 的 review_reason_code；
     * 无码但归一化结论为「需要人工复核」= 模型自请复核/中间态 → MODEL_UNCERTAIN；
     * 终局结论（存在漏洞/不是漏洞）返回 null。
     * G9（2026-11-04）：public 化供 backend 批量重审筛选复用（与台账落库同一解析口径）。
     */
    public static String resolveReviewReasonCode(String aiAuditResult, String aiAuditConclusion) {
        if (StringUtils.hasText(aiAuditResult)) {
            String trimmed = aiAuditResult.trim();
            if (trimmed.startsWith("{")) {
                try {
                    JSONObject json = JSON.parseObject(trimmed);
                    // 存量懒修正（2026-12 预算熔断分桶）：桶码上线前预算熔断行兜底落了
                    // EVIDENCE_GAP，但 review_reason 原文携带 AI_BUDGET_EXCEEDED——按原文
                    // 优先归 BUDGET_EXCEEDED，避免与真证据缺口混桶（G9 定向重审依赖本口径）
                    String rawReason = json != null ? json.getString("review_reason") : null;
                    if (rawReason != null && rawReason.contains("AI_BUDGET_EXCEEDED")) {
                        return "BUDGET_EXCEEDED";
                    }
                    String code = json != null ? json.getString("review_reason_code") : null;
                    if (StringUtils.hasText(code)) {
                        return code.trim();
                    }
                } catch (Exception ignore) {
                    // 非 JSON / 半截 JSON：落入结论推导
                }
            }
        }
        if (aiAuditConclusion != null && aiAuditConclusion.contains(CONCLUSION_NEEDS_REVIEW)) {
            return "MODEL_UNCERTAIN";
        }
        return null;
    }

    @Transactional
    public void syncAiAuditResult(ProjectFinding finding,
                                  String aiAuditResult,
                                  String aiAuditConclusion,
                                  String operator) {
        if (finding == null) {
            return;
        }
        finding.setAiAuditResult(aiAuditResult);
        finding.setAiAuditConclusion(aiAuditConclusion);
        finding.setReviewReasonCode(resolveReviewReasonCode(aiAuditResult, aiAuditConclusion));
        String suggested = suggestionMapper.suggestStatus(aiAuditConclusion, aiAuditResult);
        finding.setAiSuggestedStatus(suggested);
        finding.setUpdatedAt(LocalDateTime.now());

        if (properties.isAiAutoApplySuggestion() && StringUtils.hasText(suggested)) {
            String oldStatus = finding.getStatus();
            finding.setStatus(suggested);
            finding.setLastStatusChangedAt(LocalDateTime.now());
            finding.setLastStatusChangedBy(operator != null ? operator : "ai_auto");
            findingActivityService.log(finding, "ai_auto_apply",
                    findingActivityService.snapshotFinding(finding),
                    findingActivityService.snapshotFinding(finding),
                    operator != null ? operator : "ai_auto",
                    finding.getLastSeenTaskId());
            if (!suggested.equals(oldStatus)) {
                // status already updated above; snapshot in log may be after - acceptable
            }
        } else if (StringUtils.hasText(suggested)) {
            findingActivityService.log(finding, "ai_suggest",
                    null,
                    findingActivityService.snapshotFinding(finding),
                    operator != null ? operator : "ai_audit",
                    finding.getLastSeenTaskId());
        }
        projectFindingRepository.save(finding);
        if (finding.getProject() != null) {
            findingDiffResultCache.invalidateProjectAfterCommit(finding.getProject().getId());
        }
    }

    @Transactional
    public void syncAiAuditByFindingId(Long findingId, String aiAuditResult, String aiAuditConclusion, String operator) {
        if (!properties.isRegistryEnabled() || findingId == null) {
            return;
        }
        if (!properties.isAiAutoApplySuggestion()) {
            String suggested = suggestionMapper.suggestStatus(aiAuditConclusion, aiAuditResult);
            projectFindingRepository.updateAiAuditById(
                    findingId, aiAuditResult, aiAuditConclusion, suggested,
                    resolveReviewReasonCode(aiAuditResult, aiAuditConclusion), LocalDateTime.now());
            return;
        }
        projectFindingRepository.findById(findingId).ifPresent(finding ->
                syncAiAuditResult(finding, aiAuditResult, aiAuditConclusion, operator));
    }
}
