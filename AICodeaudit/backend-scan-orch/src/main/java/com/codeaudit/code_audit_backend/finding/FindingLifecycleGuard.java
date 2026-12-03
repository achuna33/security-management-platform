package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * 缺席推断前的可比性守卫（TODO-235）。
 *
 * <p>「这次扫描没报出」只有在这次扫描本来能报出时才是修复的线索。四条都满足才允许做缺席推断
 * （再现重开不受影响——它只让漏洞回到 open，是安全方向）：</p>
 * <ul>
 *   <li>本次是正式扫描任务（对话 SCA 快照只有组件数据）；</li>
 *   <li>同分支、同引擎族没有更晚的成功正式扫描——迟到的旧任务不得覆盖新版本的结论；</li>
 *   <li>扫描范围指纹与上一个可比任务一致——规则停用、黑名单调整后的第一轮不做缺席推断；</li>
 *   <li>制品与上一个可比任务不同——同一份制品前后结果不一致是检测不稳定，不是修复。</li>
 * </ul>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class FindingLifecycleGuard {

    public static final String REASON_NOT_FORMAL_SCAN = "not_formal_scan";
    public static final String REASON_NEWER_SCAN_EXISTS = "newer_scan_exists";
    public static final String REASON_SCOPE_CHANGED = "scope_changed";
    public static final String REASON_ARTIFACT_IDENTICAL = "artifact_identical";
    public static final String REASON_GUARD_CHECK_FAILED = "guard_check_failed";

    private final FindingRegistryProperties properties;
    private final AuditTaskRepository auditTaskRepository;

    public Verdict evaluate(AuditTask currentTask,
                            AuditTask previousComparable,
                            String effectiveScopeFingerprint) {
        if (!properties.isLifecycleGuardsEnabled()) {
            return Verdict.allowed();
        }
        List<String> reasons = new ArrayList<String>();
        if (currentTask == null || currentTask.getTaskKind() != AuditTask.TaskKind.SCAN) {
            // 守卫关闭时由调用方按任务类型决定是否流转；这里只负责给出原因
            reasons.add(REASON_NOT_FORMAL_SCAN);
        } else {
            String newerReason = newerScanReason(currentTask);
            if (newerReason != null) {
                reasons.add(newerReason);
            }
        }

        String currentScope = StringUtils.hasText(effectiveScopeFingerprint)
                ? effectiveScopeFingerprint.trim()
                : trimToNull(currentTask != null ? currentTask.getScopeFingerprint() : null);
        String previousScope = trimToNull(previousComparable != null ? previousComparable.getScopeFingerprint() : null);
        // 任一侧没有范围指纹（存量任务）时无法比较：不阻断，证据按未知处理
        if (currentScope != null && previousScope != null && !currentScope.equals(previousScope)) {
            reasons.add(REASON_SCOPE_CHANGED);
        }

        String currentSha = trimToNull(currentTask != null ? currentTask.getArtifactSha256() : null);
        String previousSha = trimToNull(previousComparable != null ? previousComparable.getArtifactSha256() : null);
        if (currentSha != null && currentSha.equalsIgnoreCase(previousSha)) {
            reasons.add(REASON_ARTIFACT_IDENTICAL);
        }
        return reasons.isEmpty() ? Verdict.allowed() : Verdict.blocked(reasons);
    }

    /** 返回阻断原因；没有更晚的扫描返回 null。查询失败按「无法确认」处理，保守阻断。 */
    private String newerScanReason(AuditTask task) {
        if (task.getProject() == null || task.getProject().getId() == null || task.getId() == null) {
            return null;
        }
        try {
            List<String> family = engineFamily(task.getEngine());
            String branch = trimToNull(task.getBranchName());
            boolean exists = branch != null
                    ? auditTaskRepository.existsByProject_IdAndStatusAndTaskKindAndIdGreaterThanAndBranchNameAndEngineIn(
                            task.getProject().getId(), AuditTask.TaskStatus.success,
                            AuditTask.TaskKind.SCAN, task.getId(), branch, family)
                    : auditTaskRepository.existsByProject_IdAndStatusAndTaskKindAndIdGreaterThanAndBranchNameIsNullAndEngineIn(
                            task.getProject().getId(), AuditTask.TaskStatus.success,
                            AuditTask.TaskKind.SCAN, task.getId(), family);
            return exists ? REASON_NEWER_SCAN_EXISTS : null;
        } catch (Exception ex) {
            log.warn("Lifecycle guard: failed to check newer scans projectId={} taskId={}: {}",
                    task.getProject().getId(), task.getId(), ex.getMessage());
            return REASON_GUARD_CHECK_FAILED;
        }
    }

    /** 内置引擎的快慢档同族，其余按归一化后的引擎码精确匹配。 */
    private List<String> engineFamily(String engine) {
        String normalized = AnalysisEngineCodes.normalize(engine);
        if (AnalysisEngineCodes.INTERNAL.equals(normalized) || AnalysisEngineCodes.INTERNAL_FAST.equals(normalized)) {
            return Arrays.asList(AnalysisEngineCodes.INTERNAL, AnalysisEngineCodes.INTERNAL_FAST);
        }
        return Collections.singletonList(normalized);
    }

    private static String trimToNull(String value) {
        return StringUtils.hasText(value) ? value.trim() : null;
    }

    @Getter
    public static final class Verdict {
        private final boolean absenceInferenceAllowed;
        private final List<String> reasons;

        private Verdict(boolean absenceInferenceAllowed, List<String> reasons) {
            this.absenceInferenceAllowed = absenceInferenceAllowed;
            this.reasons = Collections.unmodifiableList(new ArrayList<String>(reasons));
        }

        static Verdict allowed() {
            return new Verdict(true, Collections.<String>emptyList());
        }

        static Verdict blocked(List<String> reasons) {
            return new Verdict(false, reasons);
        }
    }
}
