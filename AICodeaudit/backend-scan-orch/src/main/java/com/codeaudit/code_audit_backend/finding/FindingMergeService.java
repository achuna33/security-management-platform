package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsFindingSyncStatus;
import com.codeaudit.code_audit_backend.vulnintel.ThinkPhpFrameworkCveIntel;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.ProjectService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.Locale;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 台账合并。两个步骤严格分开：
 * <ul>
 *   <li><b>关联</b>（{@link #linkTaskSnapshot}）：把快照行新建/关联到台账，幂等，不改任何状态。
 *   回填、看板同步、启动回填一律走这里。</li>
 *   <li><b>流转</b>（{@link #mergeTask(Long, Long, FindingMergeCompleteness)} 的后半段）：再现重开、
 *   缺席关闭。只有扫描收尾这一处可以执行——缺席是否可信取决于这份快照是否完整、是否最新，
 *   而回填入口（历史任务、行已被覆盖清理的任务、不完整的扫描）不满足这些前提。</li>
 * </ul>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class FindingMergeService {

    private static final String DIFF_ADDED = "added";
    private static final String DIFF_UNCHANGED = "unchanged";
    private static final String DIFF_REGRESSED = "regressed";
    private static final String OPERATOR_SCAN_MERGE = "scan_merge";

    private final FindingRegistryProperties properties;
    private final FindingFingerprintService fingerprintService;
    private final ProjectFindingRepository projectFindingRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final ProjectService projectService;
    private final AuditTaskRepository auditTaskRepository;
    private final FindingEventPublisher findingEventPublisher;
    private final FindingActivityService findingActivityService;
    private final FindingSnapshotSyncService findingSnapshotSyncService;
    private final VulnNumberAssignService vulnNumberAssignService;
    private final FindingDiffResultCache findingDiffResultCache;
    private final CrossStreamMergeService crossStreamMergeService;
    private final FindingTaskPresenceService presenceService;
    private final FindingLifecycleGuard lifecycleGuard;
    private final FindingAbsenceEvidenceService evidenceService;

    // ───────────────────────── 任务快照合并 ─────────────────────────

    @Transactional
    public FindingMergeResult mergeTask(Long projectId, Long auditTaskId) {
        return mergeTask(projectId, auditTaskId, FindingMergeCompleteness.complete(), null);
    }

    @Transactional
    public FindingMergeResult mergeTask(Long projectId,
                                        Long auditTaskId,
                                        FindingMergeCompleteness completeness) {
        return mergeTask(projectId, auditTaskId, completeness, null);
    }

    /**
     * 流水线专用：关联 + 状态流转。对话 SCA 快照任务只有组件数据，不能对 SAST 台账作缺席推断，
     * 这类任务只关联不流转。
     *
     * @param effectiveScopeFingerprint 本次实际生效的扫描范围指纹（运行时采集；为空时用任务上保存的）。
     *                                  缺席推断只在它与上一个可比任务一致时进行。
     */
    @Transactional
    public FindingMergeResult mergeTask(Long projectId,
                                        Long auditTaskId,
                                        FindingMergeCompleteness completeness,
                                        String effectiveScopeFingerprint) {
        if (!mergeEnabled()) {
            return FindingMergeResult.builder().build();
        }
        Project project = projectService.getProjectEntityById(projectId);
        LocalDateTime now = LocalDateTime.now();
        SnapshotLink link = new SnapshotLink();
        AuditTask currentTask = resolveTask(auditTaskId);
        boolean lifecycle = isLifecycleEligible(currentTask);
        linkTaskRows(projectId, project, currentTask, auditTaskId, now, link, lifecycle);

        FindingMergeResult result = link.toResult(link.regressed);
        if (lifecycle) {
            syncEffectiveScope(currentTask, effectiveScopeFingerprint);
            applyAbsenceInference(projectId, auditTaskId, currentTask, link, now, completeness,
                    effectiveScopeFingerprint, result);
        } else {
            result.setGuardReasons(Collections.singletonList(FindingLifecycleGuard.REASON_NOT_FORMAL_SCAN));
        }

        log.info("Finding merge completed projectId={} taskId={} created={} linked={} regressed={} "
                        + "sast={} sca={} absenceInference={} reasons={}",
                projectId, auditTaskId, link.created, link.linked, link.regressed, link.sastCount, link.scaCount,
                result.isAbsenceInferenceApplied(), result.getGuardReasons());
        findingDiffResultCache.invalidateProjectAfterCommit(projectId);
        return result;
    }

    /**
     * 缺席推断：先过可比性守卫，再按证据分级流转。再现重开已在关联步骤完成，不受守卫影响。
     */
    private void applyAbsenceInference(Long projectId,
                                       Long auditTaskId,
                                       AuditTask currentTask,
                                       SnapshotLink link,
                                       LocalDateTime now,
                                       FindingMergeCompleteness completeness,
                                       String effectiveScopeFingerprint,
                                       FindingMergeResult result) {
        if (!properties.isAutoCloseEnabled()) {
            result.setGuardReasons(Collections.singletonList("auto_close_disabled"));
            return;
        }
        AuditTask previous = resolvePreviousComparableTask(projectId, auditTaskId, currentTask);
        FindingLifecycleGuard.Verdict verdict =
                lifecycleGuard.evaluate(currentTask, previous, effectiveScopeFingerprint);
        List<String> reasons = new ArrayList<String>(verdict.getReasons());
        if (previous == null) {
            reasons.add("no_comparable_baseline");
        }
        result.setAbsenceInferenceApplied(previous != null && verdict.isAbsenceInferenceAllowed());
        result.setGuardReasons(reasons);
        if (!result.isAbsenceInferenceApplied()) {
            log.info("Finding absence inference skipped projectId={} taskId={} reasons={}",
                    projectId, auditTaskId, reasons);
            return;
        }
        autoCloseAbsentFindings(projectId, auditTaskId, currentTask, previous, link.seenFindingIds, now,
                completeness != null ? completeness : FindingMergeCompleteness.complete(),
                evidenceService.open(currentTask));
    }

    /**
     * 任务上保存的范围指纹是入队时的快照；规则/模型可能在排队后热更新。以本次实际生效的为准回写，
     * 后续任务才能拿它做可比性比较。
     */
    private void syncEffectiveScope(AuditTask currentTask, String effectiveScopeFingerprint) {
        if (currentTask == null || currentTask.getId() == null || !StringUtils.hasText(effectiveScopeFingerprint)) {
            return;
        }
        String effective = effectiveScopeFingerprint.trim();
        if (!effective.equals(currentTask.getScopeFingerprint())) {
            currentTask.setScopeFingerprint(effective);
            auditTaskRepository.save(currentTask);
        }
    }

    /**
     * 幂等关联：把任务快照行新建/关联到台账并回写行，不做任何状态流转（不自动关闭、不回归重开）。
     * 同一任务重复执行结果不变——已按当前内容关联过的行不重复累计出现次数，也不重写。
     */
    @Transactional
    public FindingMergeResult linkTaskSnapshot(Long projectId, Long auditTaskId) {
        if (!mergeEnabled() || auditTaskId == null) {
            return FindingMergeResult.builder().build();
        }
        Project project = projectService.getProjectEntityById(projectId);
        SnapshotLink link = new SnapshotLink();
        linkTaskRows(projectId, project, resolveTask(auditTaskId), auditTaskId, LocalDateTime.now(), link, false);
        if (link.changed()) {
            findingDiffResultCache.invalidateProjectAfterCommit(projectId);
        }
        log.info("Finding snapshot link completed projectId={} taskId={} created={} linked={} relinked={} sast={} sca={}",
                projectId, auditTaskId, link.created, link.linked, link.relinked, link.sastCount, link.scaCount);
        FindingMergeResult result = link.toResult(0);
        result.setGuardReasons(Collections.singletonList("link_only"));
        return result;
    }

    private AuditTask resolveTask(Long auditTaskId) {
        return auditTaskId != null ? auditTaskRepository.findById(auditTaskId).orElse(null) : null;
    }

    /**
     * 该任务快照是否还有未关联的行。全部已关联时回填直接短路——看板每次打开都会触发回填，
     * 不应每次都走一遍写库。
     */
    public boolean needsLink(Long auditTaskId) {
        if (!mergeEnabled() || auditTaskId == null || !auditTaskRepository.existsById(auditTaskId)) {
            return false;
        }
        return vulnerabilityRepository.countByAuditTaskIdAndDiffStatusIsNull(auditTaskId) > 0
                || componentVulnerabilityRepository.countByAuditTaskIdAndDiffStatusIsNull(auditTaskId) > 0;
    }

    private boolean mergeEnabled() {
        return properties.isRegistryEnabled() && properties.isMergeOnPersist();
    }

    private boolean isLifecycleEligible(AuditTask task) {
        return task == null || task.getTaskKind() != AuditTask.TaskKind.CHAT_SNAPSHOT;
    }

    private void linkTaskRows(Long projectId,
                              Project project,
                              AuditTask currentTask,
                              Long auditTaskId,
                              LocalDateTime now,
                              SnapshotLink link,
                              boolean lifecycle) {
        link.currentTask = currentTask;
        link.presenceFindingIds = presenceService.findingIdsPresentIn(auditTaskId);
        List<Vulnerability> sastRows = auditTaskId != null
                ? vulnerabilityRepository.findByAuditTaskId(auditTaskId)
                : Collections.<Vulnerability>emptyList();
        List<ComponentVulnerability> scaRows = auditTaskId != null
                ? componentVulnerabilityRepository.findByAuditTaskId(auditTaskId)
                : Collections.<ComponentVulnerability>emptyList();
        boolean signaturePresent = ThinkPhpFrameworkCveIntel.hasSignature(sastRows);
        annotateSignatureWithCve(sastRows, scaRows);
        linkSastRows(projectId, project, currentTask, auditTaskId, sastRows, now, link, lifecycle);
        linkScaRows(projectId, project, currentTask, auditTaskId, scaRows, signaturePresent, now, link, lifecycle);
    }

    private void linkSastRows(Long projectId,
                              Project project,
                              AuditTask currentTask,
                              Long auditTaskId,
                              List<Vulnerability> rows,
                              LocalDateTime now,
                              SnapshotLink link,
                              boolean lifecycle) {
        link.sastCount = rows.size();
        for (Vulnerability row : rows) {
            ProjectFinding existing = resolveSastFinding(projectId, row);
            Map<String, Object> location = sastLocation(row);
            LinkOutcome outcome = linkRow(project, "sast",
                    fingerprintService.sastFingerprintV3(projectId, row),
                    row.getSeverity(), row.getName(), currentTask, auditTaskId, now, existing,
                    StringUtils.hasText(row.getDiffStatus()),
                    countsForTask(existing, link), lifecycle, location);
            account(outcome, link);
            link.sastRows.add(row);
            String rowDiffStatus = outcome.rowDiffStatus;
            registerSeen(outcome.finding, link);
            recordPresence(projectId, currentTask, outcome, link, location);
            if (outcome.relinked) {
                // 本任务此前已关联：行已带 diff_status，仅本次判定为回归时才回写
                if (DIFF_REGRESSED.equals(rowDiffStatus) && !DIFF_REGRESSED.equals(row.getDiffStatus())) {
                    row.setDiffStatus(DIFF_REGRESSED);
                    vulnerabilityRepository.save(row);
                }
                continue;
            }
            row.setFindingId(outcome.finding.getId());
            row.setStatus(outcome.finding.getStatus());
            row.setDiffStatus(rowDiffStatus);
            vulnerabilityRepository.save(row);
        }
    }

    private void linkScaRows(Long projectId,
                             Project project,
                             AuditTask currentTask,
                             Long auditTaskId,
                             List<ComponentVulnerability> rows,
                             boolean signaturePresent,
                             LocalDateTime now,
                             SnapshotLink link,
                             boolean lifecycle) {
        link.scaCount = rows.size();
        for (ComponentVulnerability row : rows) {
            if (signaturePresent && ThinkPhpFrameworkCveIntel.matchesComponentVuln(row)) {
                annotateCorrelatedScaRow(row);
                continue;
            }
            String fingerprint = fingerprintService.scaFingerprint(projectId, row);
            ProjectFinding existing = projectFindingRepository
                    .findByProject_IdAndFingerprint(projectId, fingerprint)
                    .orElse(null);
            LinkOutcome outcome = linkRow(project, "sca", fingerprint, row.getSeverity(),
                    FindingScaTitleHelper.buildTitle(row), currentTask, auditTaskId, now, existing,
                    StringUtils.hasText(row.getDiffStatus()),
                    countsForTask(existing, link), lifecycle, scaLocation(row));
            account(outcome, link);
            link.scaRows.add(row);
            String rowDiffStatus = outcome.rowDiffStatus;
            registerSeen(outcome.finding, link);
            recordPresence(projectId, currentTask, outcome, link, scaLocation(row));
            if (outcome.relinked) {
                if (DIFF_REGRESSED.equals(rowDiffStatus) && !DIFF_REGRESSED.equals(row.getDiffStatus())) {
                    row.setDiffStatus(DIFF_REGRESSED);
                    componentVulnerabilityRepository.save(row);
                }
                continue;
            }
            row.setFindingId(outcome.finding.getId());
            row.setStatus(outcome.finding.getStatus());
            row.setDiffStatus(rowDiffStatus);
            componentVulnerabilityRepository.save(row);
        }
    }

    private void account(LinkOutcome outcome, SnapshotLink link) {
        if (outcome.created) {
            link.created++;
        } else if (outcome.relinked) {
            link.relinked++;
        } else {
            link.linked++;
        }
        if (outcome.regressed) {
            link.regressed++;
        }
    }

    private void registerSeen(ProjectFinding finding, SnapshotLink link) {
        if (finding != null && finding.getId() != null) {
            link.seenFindingIds.add(finding.getId());
        }
    }

    /** 这条台账是否首次出现在本任务：出现记录里还没有（同一合并内多行只算一次）。 */
    private boolean countsForTask(ProjectFinding existing, SnapshotLink link) {
        if (existing == null || existing.getId() == null) {
            return true;
        }
        return !link.presenceFindingIds.contains(existing.getId())
                && !link.presenceRecorded.contains(existing.getId());
    }

    /** 首次出现的台账写入任务-台账出现记录；发现行会被后续扫描删除，这份记录不会。 */
    private void recordPresence(Long projectId,
                                AuditTask currentTask,
                                LinkOutcome outcome,
                                SnapshotLink link,
                                Map<String, Object> location) {
        if (outcome.relinked || currentTask == null || outcome.finding == null
                || outcome.finding.getId() == null
                || link.presenceFindingIds.contains(outcome.finding.getId())
                || link.presenceRecorded.contains(outcome.finding.getId())) {
            return;
        }
        try {
            presenceService.record(projectId, currentTask, outcome.finding, location);
            link.presenceRecorded.add(outcome.finding.getId());
        } catch (Exception ex) {
            // 出现记录是版本间差异的依据，写失败不阻断本次扫描的台账合并
            log.warn("写入任务-台账出现记录失败 projectId={} taskId={} findingId={}: {}",
                    projectId, currentTask.getId(), outcome.finding.getId(), ex.getMessage());
        }
    }

    private Map<String, Object> sastLocation(Vulnerability row) {
        Map<String, Object> location = new LinkedHashMap<String, Object>();
        location.put("kind", "sast");
        location.put("file", row.getFile());
        location.put("line", row.getLine());
        location.put("methodName", row.getMethodName());
        if (row.getColumnNumber() != null && row.getColumnNumber() > 0) {
            location.put("columnNumber", row.getColumnNumber());
        }
        location.put("type", row.getType());
        location.put("rule", row.getSlink());
        return location;
    }

    private Map<String, Object> scaLocation(ComponentVulnerability row) {
        Map<String, Object> location = new LinkedHashMap<String, Object>();
        location.put("kind", "sca");
        location.put("vulnId", row.getVulnId());
        if (row.getComponent() != null) {
            location.put("ecosystem", row.getComponent().getEcosystem());
            location.put("packageName", row.getComponent().getPackageName());
            location.put("version", row.getComponent().getVersion());
        }
        return location;
    }

    // ───────────────────────── 再现流转 ─────────────────────────

    /**
     * 已关闭台账再次被报出时的流转。
     * <ul>
     *   <li>fixed / 已过期的 risk_accepted：按策略重开并计回归。</li>
     *   <li>fixed_candidate（含引擎切换退役）：修复未经确认即再次出现，直接回到 open，不计回归。
     *   此前这个状态没有流转，漏洞会一直停在「疑似已修复」并被门禁排除。</li>
     *   <li>false_positive：保持误报，仅把行标成 regressed 供复核——引擎每次扫描都会重新报出误报，
     *   状态没变就不发回归事件、不记活动。</li>
     * </ul>
     */
    private ReappearanceOutcome transitionOnReappearance(ProjectFinding finding,
                                                         Long auditTaskId,
                                                         LocalDateTime now,
                                                         String operator) {
        String status = finding.getStatus();
        if (FindingStatus.FIXED.getValue().equals(status)) {
            if (!properties.isRegressionReopenOnFixed()) {
                return new ReappearanceOutcome(false, false, DIFF_UNCHANGED);
            }
            reopenAsRegression(finding, now, operator);
            return publishRegression(finding, auditTaskId, status, operator);
        }
        if (FindingStatus.FIXED_CANDIDATE.getValue().equals(status)) {
            withdrawFixedCandidate(finding, auditTaskId, now, operator);
            return new ReappearanceOutcome(true, false, DIFF_UNCHANGED);
        }
        if (FindingStatus.FALSE_POSITIVE.getValue().equals(status)) {
            if (!properties.isRegressionReopenFalsePositive()) {
                return new ReappearanceOutcome(false, false, DIFF_REGRESSED);
            }
            reopenAsRegression(finding, now, operator);
            return publishRegression(finding, auditTaskId, status, operator);
        }
        if (FindingStatus.RISK_ACCEPTED.getValue().equals(status)
                && finding.getStatusExpiresAt() != null
                && finding.getStatusExpiresAt().isBefore(now)) {
            reopenAsRegression(finding, now, operator);
            return publishRegression(finding, auditTaskId, status, operator);
        }
        return new ReappearanceOutcome(false, false, DIFF_UNCHANGED);
    }

    private void reopenAsRegression(ProjectFinding finding, LocalDateTime now, String operator) {
        finding.setStatus(FindingStatus.OPEN.getValue());
        finding.setResolutionType(null);
        finding.setRegressionCount(finding.getRegressionCount() + 1);
        clearAbsence(finding);
        finding.setLastStatusChangedAt(now);
        finding.setLastStatusChangedBy(operator);
        finding.setUpdatedAt(now);
        markVulnOpsSyncPending(finding);
        projectFindingRepository.save(finding);
    }

    private ReappearanceOutcome publishRegression(ProjectFinding finding,
                                                  Long auditTaskId,
                                                  String previousStatus,
                                                  String operator) {
        findingEventPublisher.regressed(finding, auditTaskId, previousStatus);
        findingActivityService.log(finding, "scan_merge",
                singleFieldMap("status", previousStatus),
                findingActivityService.snapshotFinding(finding),
                operator, auditTaskId);
        return new ReappearanceOutcome(true, true, DIFF_REGRESSED);
    }

    private void withdrawFixedCandidate(ProjectFinding finding,
                                        Long auditTaskId,
                                        LocalDateTime now,
                                        String operator) {
        String previousStatus = finding.getStatus();
        String previousResolution = finding.getResolutionType();
        finding.setStatus(FindingStatus.OPEN.getValue());
        finding.setResolutionType(null);
        clearAbsence(finding);
        finding.setLastStatusChangedAt(now);
        finding.setLastStatusChangedBy(operator);
        finding.setUpdatedAt(now);
        markVulnOpsSyncPending(finding);
        projectFindingRepository.save(finding);
        Map<String, Object> before = singleFieldMap("status", previousStatus);
        before.put("resolutionType", previousResolution);
        findingActivityService.log(finding, "candidate_withdrawn", before,
                findingActivityService.snapshotFinding(finding), operator, auditTaskId);
    }

    private void clearAbsence(ProjectFinding finding) {
        finding.setLastAbsentTaskId(null);
        finding.setLastAbsentAt(null);
        finding.setAbsentCount(0);
        finding.setFixedCandidateAt(null);
    }

    /**
     * 存量纠正（TODO-235）：最新正式扫描仍在报出的「疑似已修复」按再现处理，回到 open。
     * 这些条目来自修复前的两类缺陷——疑似已修复再现不重开、历史任务回填误标。只处理调用方
     * 明确指定的条目，由管理接口在非预演模式下触发，不在扫描流程里自动运行。
     *
     * @return 实际重开的条数
     */
    @Transactional
    public int withdrawCandidatesStillReported(Long projectId,
                                               List<ProjectFinding> candidates,
                                               Long reportedTaskId,
                                               String operator) {
        if (candidates == null || candidates.isEmpty()) {
            return 0;
        }
        LocalDateTime now = LocalDateTime.now();
        int withdrawn = 0;
        for (ProjectFinding finding : candidates) {
            if (finding == null || finding.getId() == null
                    || !FindingStatus.FIXED_CANDIDATE.getValue().equals(finding.getStatus())) {
                continue;
            }
            withdrawFixedCandidate(finding, reportedTaskId, now, operator);
            findingSnapshotSyncService.syncFindingStatusToLatestSnapshots(
                    projectId, finding.getId(), finding.getStatus());
            withdrawn++;
        }
        if (withdrawn > 0) {
            findingDiffResultCache.invalidateProjectAfterCommit(projectId);
        }
        log.info("Finding candidates withdrawn by reconcile projectId={} taskId={} withdrawn={}",
                projectId, reportedTaskId, withdrawn);
        return withdrawn;
    }

    // ───────────────────────── 巡检行合并 ─────────────────────────

    /**
     * 巡检行台账合并（TODO-192 主体 / 呈现设计 §七.4-iv）：无任务归属的 LLM 行
     * （入口巡检 Agent 发现）合入 kind='llm' 台账。
     *
     * <p>幂等口径：巡检行按指纹复用同一行且不随批次删除，而本方法在回填和巡检收尾都会被调用——
     * 行上的 diffStatus 是「已按当前内容合并过」的标记，带标记的行直接跳过；落库在后续批次再次
     * 确认同一发现时清空该标记（见 {@code VulnerabilityServiceImpl#saveTasklessLlmFinding}），
     * 于是只有真正的再次确认才累计出现次数、才走已关闭台账的回归重开。
     * vuln_no 经 {@link VulnNumberAssignService} 自动分配；auto-close 不作用于 kind='llm'
     * （canAutoCloseKind 白名单仅 sast/sca）。跨流合并开启时被并入 SAST 主行（HYBRID 代表）
     * 的巡检行跳过——同一 sink 由主行单条台账承载，避免双计。</p>
     */
    @Transactional
    public FindingMergeResult mergePatrolFindings(Long projectId) {
        if (!mergeEnabled()) {
            return FindingMergeResult.builder().build();
        }
        Project project = projectService.getProjectEntityById(projectId);
        LocalDateTime now = LocalDateTime.now();
        int created = 0;
        int linked = 0;
        int regressed = 0;
        int skippedAbsorbed = 0;
        int alreadyMerged = 0;
        Set<Long> absorbed = crossStreamAbsorbedPatrolIds(projectId);
        List<Vulnerability> patrolRows = vulnerabilityRepository.findPatrolLedgerRows(projectId);
        for (Vulnerability row : patrolRows) {
            if (row == null) {
                continue;
            }
            if (absorbed.contains(row.getId())) {
                skippedAbsorbed++;
                continue;
            }
            if (!needsPatrolMerge(row)) {
                alreadyMerged++;
                continue;
            }
            String fp = patrolFingerprint(projectId, row);
            ProjectFinding existing = projectFindingRepository
                    .findByProject_IdAndFingerprint(projectId, fp)
                    .orElse(null);
            LinkOutcome outcome = linkRow(project, "llm", fp, row.getSeverity(), row.getName(),
                    null, null, now, existing, false, true, true, null);
            if (outcome.created) {
                created++;
            } else {
                linked++;
            }
            if (outcome.regressed) {
                regressed++;
            }
            row.setFindingId(outcome.finding.getId());
            row.setDiffStatus(outcome.rowDiffStatus);
            vulnerabilityRepository.save(row);
        }
        if (created > 0 || linked > 0) {
            findingDiffResultCache.invalidateProjectAfterCommit(projectId);
        }
        log.info("Finding patrol merge completed projectId={} created={} linked={} regressed={} absorbedSkipped={} alreadyMerged={}",
                projectId, created, linked, regressed, skippedAbsorbed, alreadyMerged);
        return FindingMergeResult.builder()
                .created(created)
                .linked(linked)
                .regressed(regressed)
                .sastCount(patrolRows.size() - skippedAbsorbed)
                .scaCount(0)
                .build();
    }

    /** 巡检行尚未关联，或落库时清空了合并标记（本批次再次确认）。 */
    private boolean needsPatrolMerge(Vulnerability row) {
        return row.getFindingId() == null || !StringUtils.hasText(row.getDiffStatus());
    }

    /** 跨流合并视图里被并入主行的巡检行 id 集合（开关关/视图空 → 空集）。 */
    private Set<Long> crossStreamAbsorbedPatrolIds(Long projectId) {
        try {
            if (!crossStreamMergeService.isEnabled()) {
                return java.util.Collections.emptySet();
            }
            return new HashSet<Long>(crossStreamMergeService
                    .computeMergeView(projectId).collapseMapping().keySet());
        } catch (Exception e) {
            log.warn("读取跨流合并视图失败（巡检合并按无吸收处理）projectId={}: {}", projectId, e.getMessage());
            return java.util.Collections.emptySet();
        }
    }

    /** 巡检行台账指纹：优先落库 finding_fingerprint（findingKey 同源），缺失按行自身键重建。 */
    private String patrolFingerprint(Long projectId, Vulnerability row) {
        if (StringUtils.hasText(row.getFindingFingerprint())) {
            return row.getFindingFingerprint();
        }
        String category = row.getType() != null ? row.getType().toUpperCase(Locale.ROOT) : "UNKNOWN";
        return "ai-patrol|" + row.getFile() + "#" + row.getMethodName() + "#" + row.getLine()
                + "|" + category;
    }

    /**
     * 把项目最新成功任务的快照关联进台账（历史数据回填）。只关联，不做任何状态流转。
     */
    @Transactional
    public FindingMergeResult mergeProject(Long projectId) {
        if (!mergeEnabled()) {
            return FindingMergeResult.builder().build();
        }

        Project project = projectService.getProjectEntityById(projectId);
        // 双口径（TODO-114）：SAST 行取最新正式扫描（SCAN），SCA 行取组件口径最新任务（含对话快照）——
        // 对话 SCA 快照任务只有组件数据，若单池取最新会遮蔽 SAST 行合并
        AuditTask latestScanTask = auditTaskRepository
                .findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                        projectId, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN)
                .orElse(null);
        AuditTask latestTask = auditTaskRepository
                .findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(projectId, AuditTask.TaskStatus.success)
                .orElse(null);
        boolean noScanTask = latestScanTask == null || latestScanTask.getId() == null;
        if (noScanTask && (latestTask == null || latestTask.getId() == null)) {
            return FindingMergeResult.builder().build();
        }

        LocalDateTime now = LocalDateTime.now();
        SnapshotLink link = new SnapshotLink();
        List<Vulnerability> sastRows = new ArrayList<Vulnerability>();
        if (!noScanTask) {
            for (Vulnerability row : vulnerabilityRepository.findByAuditTaskId(latestScanTask.getId())) {
                if (row != null && !"SCA".equalsIgnoreCase(row.getType())) {
                    sastRows.add(row);
                }
            }
        }
        List<ComponentVulnerability> scaRows = latestTask != null && latestTask.getId() != null
                ? componentVulnerabilityRepository.findByAuditTaskId(latestTask.getId())
                : Collections.<ComponentVulnerability>emptyList();
        boolean signaturePresent = ThinkPhpFrameworkCveIntel.hasSignature(sastRows);
        annotateSignatureWithCve(sastRows, scaRows);
        if (!noScanTask) {
            linkSastRows(projectId, project, latestScanTask, latestScanTask.getId(), sastRows, now, link, false);
        }
        if (latestTask != null && latestTask.getId() != null) {
            linkScaRows(projectId, project, latestTask, latestTask.getId(), scaRows, signaturePresent, now, link, false);
        }

        log.info("Finding project link completed projectId={} created={} linked={} relinked={} sast={} sca={}",
                projectId, link.created, link.linked, link.relinked, link.sastCount, link.scaCount);
        findingDiffResultCache.invalidateProjectAfterCommit(projectId);
        return link.toResult(0);
    }

    /**
     * 项目分析引擎切换后，处置老引擎遗留的台账发现。
     *
     * <p>sameComparableScope 会让 last_seen_engine 与当前任务引擎不同的台账跳过自动关闭，
     * 因此老引擎的 open/confirmed SAST 台账在引擎切换后永远不会被新引擎扫描收敛，
     * 表现为"全量扫描无法覆盖老问题"。这里把老引擎遗留的 open/confirmed SAST 台账统一转为
     * fixed_candidate（resolution=engine_switch），保留人工在台账中复核、驳回的余地。</p>
     */
    @Transactional
    public EngineRetireResult retireEngineFindings(Long projectId,
                                                   String retiredEngine,
                                                   String nextEngine,
                                                   String actor) {
        if (!properties.isRegistryEnabled() || !StringUtils.hasText(retiredEngine)) {
            return EngineRetireResult.builder()
                    .projectId(projectId)
                    .retiredEngine(retiredEngine)
                    .nextEngine(nextEngine)
                    .retired(0)
                    .build();
        }
        String retired = AnalysisEngineCodes.normalize(retiredEngine);
        String operator = StringUtils.hasText(actor) ? actor : "engine_switch";
        int retiredCount = 0;
        try {
            LocalDateTime now = LocalDateTime.now();
            for (ProjectFinding finding : projectFindingRepository.findByProject_Id(projectId)) {
                if (!"sast".equalsIgnoreCase(finding.getKind())) {
                    continue;
                }
                String status = finding.getStatus();
                if (!FindingStatus.OPEN.getValue().equals(status)
                        && !FindingStatus.CONFIRMED.getValue().equals(status)) {
                    continue;
                }
                String seenEngine = finding.getLastSeenEngine();
                if (!StringUtils.hasText(seenEngine)
                        || !AnalysisEngineCodes.normalize(seenEngine).equals(retired)) {
                    continue;
                }
                String oldStatus = finding.getStatus();
                finding.setStatus(FindingStatus.FIXED_CANDIDATE.getValue());
                finding.setResolutionType(FindingResolutionTypes.ENGINE_SWITCH);
                if (finding.getFixedCandidateAt() == null) {
                    finding.setFixedCandidateAt(now);
                }
                finding.setLastStatusChangedAt(now);
                finding.setLastStatusChangedBy(operator);
                finding.setUpdatedAt(now);
                markVulnOpsSyncPending(finding);
                projectFindingRepository.save(finding);
                Map<String, Object> before = singleFieldMap("status", oldStatus);
                before.put("lastSeenEngine", seenEngine);
                Map<String, Object> after = findingActivityService.snapshotFinding(finding);
                after.put("resolutionType", FindingResolutionTypes.ENGINE_SWITCH);
                after.put("nextEngine", nextEngine);
                findingActivityService.log(finding, "engine_switch", before, after, operator, null);
                findingSnapshotSyncService.syncFindingStatusToLatestSnapshots(
                        projectId, finding.getId(), finding.getStatus());
                retiredCount++;
            }
            if (retiredCount > 0) {
                findingDiffResultCache.invalidateProjectAfterCommit(projectId);
            }
        } catch (Exception ex) {
            // 引擎切换处置是配置保存的附带动作，失败只记日志，不阻断主流程
            log.error("Retire findings for switched engine failed projectId={} retiredEngine={} retired={} reason={}",
                    projectId, retired, retiredCount, ex.getMessage(), ex);
        }
        log.info("Engine switch ledger retire projectId={} retiredEngine={} nextEngine={} retired={}",
                projectId, retired, nextEngine, retiredCount);
        return EngineRetireResult.builder()
                .projectId(projectId)
                .retiredEngine(retired)
                .nextEngine(nextEngine)
                .retired(retiredCount)
                .build();
    }

    /** 位置签名兜底：拉取项目 sast 台账（量级百条），解析存量指纹为位置签名匹配。 */
    private ProjectFinding resolveByLocationSignature(Long projectId, Vulnerability row) {
        try {
            String signature = fingerprintService.sastLocationSignature(projectId, row);
            if (!StringUtils.hasText(signature)) {
                return null;
            }
            for (ProjectFinding finding : projectFindingRepository.findByProject_IdAndKind(projectId, "sast")) {
                if (signature.equals(fingerprintService.locationSignatureOfFingerprint(finding.getFingerprint()))) {
                    return finding;
                }
            }
            // 二级兜底（双规则组重复落库修复）：CPG 组（file=类名，DEFAULT-* 规则）与行级组
            // （file=路径，java-* 规则）对同一 sink 的输出——严格签名文件段失配，按基名宽松匹配
            String relaxed = fingerprintService.sastRelaxedLocationSignature(projectId, row);
            for (ProjectFinding finding : projectFindingRepository.findByProject_IdAndKind(projectId, "sast")) {
                if (relaxed.equals(fingerprintService.relaxedSignatureOfFingerprint(finding.getFingerprint()))) {
                    return finding;
                }
            }
        } catch (Exception e) {
            log.warn("按位置签名匹配台账失败 projectId={}: {}", projectId, e.getMessage());
        }
        return null;
    }

    /**
     * 单行关联：解析到的台账不存在则新建，存在则在「本任务首次出现」时累计出现次数。
     * 流转模式下，已关闭台账再次出现在此就地处理（见 {@link #transitionOnReappearance}），
     * 台账与快照行各只落库一次；关联模式（回填）不做任何流转。
     * 行已带合并标记（rowAlreadyMerged）时不改台账、不重写行——出现次数、最近出现任务都保持不变。
     */
    private LinkOutcome linkRow(Project project,
                                String kind,
                                String fingerprint,
                                String severity,
                                String title,
                                AuditTask currentTask,
                                Long auditTaskId,
                                LocalDateTime now,
                                ProjectFinding existing,
                                boolean rowAlreadyMerged,
                                boolean countForTask,
                                boolean lifecycle,
                                Map<String, Object> location) {
        // 权威口径大写归一（外部引擎可能传小写/别名，防止 severity 大小写混存进台账与漏洞表）
        severity = FindingSeverity.lenient(severity);
        ProjectFinding finding = existing;
        boolean created = finding == null;
        if (created) {
            finding = new ProjectFinding();
            finding.setProject(project);
            finding.setKind(kind);
            finding.setFingerprint(fingerprint);
            finding.setStatus(FindingStatus.OPEN.getValue());
            finding.setSeverity(severity);
            finding.setTitle(title);
            finding.setFirstSeenTaskId(auditTaskId);
            finding.setFirstSeenAt(now);
            finding.setOccurrenceCount(1);
            finding.setCreatedAt(now);
            finding.setUpdatedAt(now);
        } else if (rowAlreadyMerged) {
            if (lifecycle && FindingStatus.isClosedStatus(finding.getStatus())) {
                // 行此前已被关联过（如扫描进行中被回填关联），再现流转仍要执行
                ReappearanceOutcome transition =
                        transitionOnReappearance(finding, auditTaskId, now, OPERATOR_SCAN_MERGE);
                return new LinkOutcome(finding, false, true, transition.rowDiffStatus, transition.regression);
            }
            return new LinkOutcome(finding, false, true, DIFF_UNCHANGED, false);
        } else {
            if (countForTask) {
                finding.setOccurrenceCount(finding.getOccurrenceCount() + 1);
            }
            finding.setUpdatedAt(now);
            if (!StringUtils.hasText(finding.getSeverity()) && StringUtils.hasText(severity)) {
                finding.setSeverity(severity);
            }
            if (!StringUtils.hasText(finding.getTitle()) && StringUtils.hasText(title)) {
                finding.setTitle(title);
            } else if ("sca".equals(kind) && StringUtils.hasText(title)) {
                finding.setTitle(title);
            }
        }
        // 最近出现只随更新的任务前移：对历史任务回填时不得把 last_seen 拉回旧版本
        if (auditTaskId == null
                || finding.getLastSeenTaskId() == null
                || finding.getLastSeenTaskId() < auditTaskId) {
            finding.setLastSeenTaskId(auditTaskId);
            finding.setLastSeenAt(now);
            finding.setLastSeenEngine(resolveEngine(currentTask));
            finding.setLastSeenBranch(resolveBranch(currentTask));
            finding.setLastSeenLocation(presenceService.toJson(location));
        }
        markVulnOpsSyncPending(finding);
        if (!created && lifecycle && FindingStatus.isClosedStatus(finding.getStatus())) {
            ReappearanceOutcome transition =
                    transitionOnReappearance(finding, auditTaskId, now, OPERATOR_SCAN_MERGE);
            if (transition.changed) {
                // 流转方法已连同上面的更新一并落库
                return new LinkOutcome(finding, false, false, transition.rowDiffStatus, transition.regression);
            }
            return new LinkOutcome(persist(finding), false, false, transition.rowDiffStatus, false);
        }
        return new LinkOutcome(persist(finding), created, false,
                created ? DIFF_ADDED : DIFF_UNCHANGED, false);
    }

    private ProjectFinding persist(ProjectFinding finding) {
        ProjectFinding saved = projectFindingRepository.save(finding);
        return vulnNumberAssignService.ensureAssigned(saved);
    }

    private ProjectFinding resolveSastFinding(Long projectId, Vulnerability row) {
        if (row.getFindingId() != null) {
            ProjectFinding linked = projectFindingRepository.findById(row.getFindingId()).orElse(null);
            if (linked != null && linked.getProject() != null
                    && projectId.equals(linked.getProject().getId())) {
                return linked;
            }
        }
        for (String candidate : fingerprintService.sastFingerprintCandidates(projectId, row)) {
            ProjectFinding exact = projectFindingRepository
                    .findByProject_IdAndFingerprint(projectId, candidate)
                    .orElse(null);
            if (exact != null) {
                return exact;
            }
        }
        // TODO-089：规则键口径切换/规则升级后（存量 pattern ↔ 新 ruleCode），精确指纹对不上——
        // 按位置签名（proj|file|anchor|TYPE）兜底匹配同位置台账，命中即同一漏洞
        ProjectFinding byLocation = resolveByLocationSignature(projectId, row);
        if (byLocation != null) {
            return byLocation;
        }
        if (!StringUtils.hasText(row.getFile())
                || !StringUtils.hasText(row.getMethodName())
                || !StringUtils.hasText(row.getType())) {
            return null;
        }
        List<Vulnerability> history = vulnerabilityRepository.findSastIdentityHistory(
                projectId, row.getFile(), row.getMethodName(), row.getType(), row.getSlink());
        Set<Long> findingIds = new LinkedHashSet<Long>();
        for (Vulnerability previous : history) {
            if (previous.getFindingId() != null) {
                findingIds.add(previous.getFindingId());
            }
        }
        if (findingIds.size() != 1) {
            return null;
        }
        return projectFindingRepository.findById(findingIds.iterator().next()).orElse(null);
    }

    private void markVulnOpsSyncPending(ProjectFinding finding) {
        finding.setVulnOpsSyncStatus(VulnOpsFindingSyncStatus.PENDING);
        finding.setVulnOpsLastSyncError(null);
    }

    private Map<String, Object> singleFieldMap(String key, Object value) {
        Map<String, Object> map = new HashMap<String, Object>();
        map.put(key, value);
        return map;
    }

    /**
     * 缺席流转（调用方已通过可比性守卫）。按证据分级：
     * <ul>
     *   <li>open/confirmed 缺席：强证据（落点文件删除、依赖包移除）且开关打开 → 直接 fixed；
     *       否则进入 fixed_candidate，并记录本次证据。</li>
     *   <li>fixed_candidate 再次缺席：累计连续缺席次数，达到 auto-verify-fixed-after-absent-scans
     *       且不要求人工复核时转 fixed。此前这个分支不存在，连续缺席次数永远停在 1。</li>
     *   <li>人工驳回过：证据强度没有超过驳回时的等级就不重提（证据升级时重提一次）。</li>
     * </ul>
     */
    private void autoCloseAbsentFindings(Long projectId,
                                         Long auditTaskId,
                                         AuditTask currentTask,
                                         AuditTask previous,
                                         Set<Long> seenFindingIds,
                                         LocalDateTime now,
                                         FindingMergeCompleteness completeness,
                                         FindingAbsenceEvidenceService.Context evidenceContext) {
        Set<String> currentFingerprints = new HashSet<String>();
        for (Vulnerability v : vulnerabilityRepository.findByAuditTaskId(auditTaskId)) {
            currentFingerprints.add(fingerprintService.sastFingerprintV3(projectId, v));
        }
        for (ComponentVulnerability cv : componentVulnerabilityRepository.findByAuditTaskId(auditTaskId)) {
            currentFingerprints.add(fingerprintService.scaFingerprint(projectId, cv));
        }

        List<ProjectFinding> findings = projectFindingRepository.findByProject_Id(projectId);
        for (ProjectFinding finding : findings) {
            if (seenFindingIds.contains(finding.getId())) {
                continue;
            }
            if (!canAutoCloseKind(finding.getKind(), completeness)) {
                continue;
            }
            String status = finding.getStatus();
            boolean active = FindingStatus.OPEN.getValue().equals(status)
                    || FindingStatus.CONFIRMED.getValue().equals(status);
            // 缺席推断所得的疑似已修复：再次缺席时继续累计连续缺席次数
            boolean pendingCandidate = FindingStatus.FIXED_CANDIDATE.getValue().equals(status)
                    && FindingResolutionTypes.PENDING_CODE_FIXED.equals(finding.getResolutionType());
            if (!active && !pendingCandidate) {
                continue;
            }
            if (currentFingerprints.contains(finding.getFingerprint())) {
                continue;
            }
            if (!sameComparableScope(finding, currentTask)) {
                continue;
            }
            FindingAbsenceEvidenceService.Evidence evidence = gradeEvidence(finding, evidenceContext);
            if (finding.getAbsenceDismissedAt() != null
                    && !evidence.isStrongerThan(FindingAbsenceEvidenceService.Evidence
                            .fromCode(finding.getAbsenceDismissedEvidence()))) {
                continue;
            }

            String oldStatus = finding.getStatus();
            finding.setLastAbsentTaskId(auditTaskId);
            finding.setLastAbsentAt(now);
            finding.setAbsentCount(finding.getAbsentCount() + 1);
            finding.setAbsenceEvidence(evidenceJson(evidence, finding, auditTaskId, now));

            boolean autoVerified = active
                    ? evidence.isStrong() && properties.isAutoVerifyStrongEvidence()
                    : shouldAutoVerifyFixed(finding);
            String action = null;
            if (autoVerified) {
                finding.setStatus(FindingStatus.FIXED.getValue());
                finding.setResolutionType(FindingResolutionTypes.CODE_FIXED);
                finding.setVerifiedFixedAt(now);
                action = "auto_close";
            } else if (active) {
                finding.setStatus(FindingStatus.FIXED_CANDIDATE.getValue());
                finding.setResolutionType(FindingResolutionTypes.PENDING_CODE_FIXED);
                if (finding.getFixedCandidateAt() == null) {
                    finding.setFixedCandidateAt(now);
                }
                action = "scan_absent";
            }
            if (action != null) {
                finding.setLastStatusChangedAt(now);
                finding.setLastStatusChangedBy(OPERATOR_SCAN_MERGE);
                markVulnOpsSyncPending(finding);
            }
            finding.setUpdatedAt(now);
            projectFindingRepository.save(finding);
            if (action != null) {
                Map<String, Object> before = singleFieldMap("status", oldStatus);
                before.put("absentCount", finding.getAbsentCount() - 1);
                Map<String, Object> after = findingActivityService.snapshotFinding(finding);
                if (after != null) {
                    after.put("evidence", evidence.name());
                    after.put("absentCount", finding.getAbsentCount());
                }
                findingActivityService.log(finding, action, before, after, OPERATOR_SCAN_MERGE, auditTaskId);
                findingSnapshotSyncService.syncFindingStatusToLatestSnapshots(
                        projectId, finding.getId(), finding.getStatus());
            }
        }
    }

    private FindingAbsenceEvidenceService.Evidence gradeEvidence(
            ProjectFinding finding, FindingAbsenceEvidenceService.Context evidenceContext) {
        FindingAbsenceEvidenceService.Evidence evidence = evidenceService.grade(finding, evidenceContext);
        return evidence != null ? evidence : FindingAbsenceEvidenceService.Evidence.UNKNOWN;
    }

    private String evidenceJson(FindingAbsenceEvidenceService.Evidence evidence,
                                ProjectFinding finding,
                                Long auditTaskId,
                                LocalDateTime now) {
        Map<String, Object> detail = new LinkedHashMap<String, Object>();
        detail.put("code", evidence.name());
        detail.put("strength", evidence.getStrength());
        detail.put("label", evidence.getLabel());
        detail.put("absentTaskId", auditTaskId);
        detail.put("referenceTaskId", finding.getLastSeenTaskId());
        detail.put("gradedAt", now.toString());
        return presenceService.toJson(detail);
    }

    private boolean shouldAutoVerifyFixed(ProjectFinding finding) {
        int threshold = properties.getAutoVerifyFixedAfterAbsentScans();
        return threshold > 0 && finding.getAbsentCount() >= threshold
                && !properties.isAutoCloseReviewRequired();
    }

    private AuditTask resolvePreviousComparableTask(Long projectId, Long auditTaskId, AuditTask currentTask) {
        try {
            String engine = resolveEngine(currentTask);
            String branch = resolveBranch(currentTask);
            if (StringUtils.hasText(engine) && StringUtils.hasText(branch)) {
                return auditTaskRepository
                        .findTopByProjectIdAndBranchNameAndEngineAndStatusAndIdLessThanOrderByIdDesc(
                                projectId, branch, engine, AuditTask.TaskStatus.success, auditTaskId)
                        .orElse(null);
            }
            if (StringUtils.hasText(engine)) {
                return auditTaskRepository
                        .findTopByProjectIdAndEngineAndStatusAndIdLessThanOrderByIdDesc(
                                projectId, engine, AuditTask.TaskStatus.success, auditTaskId)
                        .orElse(null);
            }
            return auditTaskRepository
                    .findTopByProjectIdAndStatusAndIdLessThanOrderByIdDesc(
                            projectId, AuditTask.TaskStatus.success, auditTaskId)
                    .orElse(null);
        } catch (Exception ex) {
            log.warn("Skip absent finding lifecycle check: failed to query previous comparable task projectId={} taskId={} reason={}",
                    projectId, auditTaskId, ex.getMessage());
            return null;
        }
    }

    private boolean sameComparableScope(ProjectFinding finding, AuditTask currentTask) {
        String currentEngine = resolveEngine(currentTask);
        if (StringUtils.hasText(finding.getLastSeenEngine())
                && StringUtils.hasText(currentEngine)
                && !finding.getLastSeenEngine().equals(currentEngine)) {
            return false;
        }
        String currentBranch = resolveBranch(currentTask);
        if (StringUtils.hasText(finding.getLastSeenBranch())
                && StringUtils.hasText(currentBranch)
                && !finding.getLastSeenBranch().equals(currentBranch)) {
            return false;
        }
        return true;
    }

    private String resolveEngine(AuditTask task) {
        return task != null && StringUtils.hasText(task.getEngine())
                ? AnalysisEngineCodes.normalize(task.getEngine())
                : null;
    }

    private String resolveBranch(AuditTask task) {
        return task != null && StringUtils.hasText(task.getBranchName())
                ? task.getBranchName().trim()
                : null;
    }

    private boolean canAutoCloseKind(String kind, FindingMergeCompleteness completeness) {
        if ("sast".equalsIgnoreCase(kind)) {
            return completeness.isSastComplete();
        }
        if ("sca".equalsIgnoreCase(kind)) {
            return completeness.isScaComplete();
        }
        return false;
    }

    private void annotateSignatureWithCve(List<Vulnerability> sastRows, List<ComponentVulnerability> scaRows) {
        if (!ThinkPhpFrameworkCveIntel.hasSignature(sastRows)) {
            return;
        }
        boolean scaCve = false;
        for (ComponentVulnerability row : scaRows) {
            if (ThinkPhpFrameworkCveIntel.matchesComponentVuln(row)) {
                scaCve = true;
                break;
            }
        }
        if (!scaCve) {
            return;
        }
        String marker = "关联 " + ThinkPhpFrameworkCveIntel.CVE_ID;
        for (Vulnerability row : sastRows) {
            if (row == null || !ThinkPhpFrameworkCveIntel.isSignatureSlink(row.getSlink())) {
                continue;
            }
            String desc = row.getDescription() == null ? "" : row.getDescription();
            if (desc.toUpperCase(Locale.ROOT).contains(ThinkPhpFrameworkCveIntel.CVE_ID)) {
                continue;
            }
            row.setDescription(desc.isEmpty() ? marker + "。" : desc + " " + marker + "。");
            vulnerabilityRepository.save(row);
        }
    }

    private void annotateCorrelatedScaRow(ComponentVulnerability row) {
        String summary = row.getSummary() == null ? "" : row.getSummary();
        if (!summary.contains(ThinkPhpFrameworkCveIntel.CORRELATED_NOTE)) {
            row.setSummary(summary.isEmpty()
                    ? ThinkPhpFrameworkCveIntel.CORRELATED_NOTE
                    : summary + " " + ThinkPhpFrameworkCveIntel.CORRELATED_NOTE);
        }
        componentVulnerabilityRepository.save(row);
    }

    /** 一次任务快照关联的结果：计数 + 本次出现的台账集合。 */
    private static class SnapshotLink {
        private AuditTask currentTask;
        private int created;
        private int linked;
        private int relinked;
        /** 流转模式下真正重开（回归）的台账数 */
        private int regressed;
        private int sastCount;
        private int scaCount;
        private final Set<Long> seenFindingIds = new HashSet<Long>();
        /** 本任务此前已记录过出现过的台账（进入本次关联前预加载） */
        private Set<Long> presenceFindingIds = Collections.emptySet();
        /** 本次关联内已写入出现记录的台账 */
        private final Set<Long> presenceRecorded = new HashSet<Long>();
        private final List<Vulnerability> sastRows = new ArrayList<Vulnerability>();
        private final List<ComponentVulnerability> scaRows = new ArrayList<ComponentVulnerability>();

        private boolean changed() {
            return created > 0 || linked > 0;
        }

        private FindingMergeResult toResult(int regressed) {
            return FindingMergeResult.builder()
                    .created(created)
                    .linked(linked)
                    .regressed(regressed)
                    .sastCount(sastCount)
                    .scaCount(scaCount)
                    .build();
        }
    }

    private static class LinkOutcome {
        private final ProjectFinding finding;
        private final boolean created;
        /** 本任务此前已关联过这一行：本次未改台账、未重写行 */
        private final boolean relinked;
        /** 应写入快照行的 diff_status */
        private final String rowDiffStatus;
        /** 本次关联触发了回归重开 */
        private final boolean regressed;

        private LinkOutcome(ProjectFinding finding,
                            boolean created,
                            boolean relinked,
                            String rowDiffStatus,
                            boolean regressed) {
            this.finding = finding;
            this.created = created;
            this.relinked = relinked;
            this.rowDiffStatus = rowDiffStatus;
            this.regressed = regressed;
        }
    }

    private static class ReappearanceOutcome {
        /** 台账状态是否实际变化 */
        private final boolean changed;
        /** 是否属于回归（曾确认关闭后再次出现） */
        private final boolean regression;
        /** 回写到快照行的 diff_status */
        private final String rowDiffStatus;

        private ReappearanceOutcome(boolean changed, boolean regression, String rowDiffStatus) {
            this.changed = changed;
            this.regression = regression;
            this.rowDiffStatus = rowDiffStatus;
        }
    }
}
