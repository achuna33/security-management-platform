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
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
@Slf4j
public class FindingMergeService {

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

    @Transactional
    public FindingMergeResult mergeTask(Long projectId, Long auditTaskId) {
        return mergeTask(projectId, auditTaskId, FindingMergeCompleteness.complete());
    }

    @Transactional
    public FindingMergeResult mergeTask(Long projectId,
                                        Long auditTaskId,
                                        FindingMergeCompleteness completeness) {
        if (!properties.isRegistryEnabled() || !properties.isMergeOnPersist()) {
            return FindingMergeResult.builder().build();
        }
        FindingMergeCompleteness effectiveCompleteness = completeness != null
                ? completeness
                : FindingMergeCompleteness.complete();

        Project project = projectService.getProjectEntityById(projectId);
        AuditTask currentTask = auditTaskRepository.findById(auditTaskId).orElse(null);
        LocalDateTime now = LocalDateTime.now();
        int created = 0;
        int linked = 0;
        int regressed = 0;
        Set<Long> seenFindingIds = new HashSet<Long>();

        List<Vulnerability> sastRows = vulnerabilityRepository.findByAuditTaskId(auditTaskId);
        for (Vulnerability row : sastRows) {
            String fp = fingerprintService.sastFingerprintV3(projectId, row);
            ProjectFinding existing = resolveSastFinding(projectId, row);
            MergeOutcome outcome = mergeRow(project, "sast", fp, row.getSeverity(), row.getName(),
                    currentTask, auditTaskId, now, row.getStatus(), existing);
            if (outcome.created) {
                created++;
            } else {
                linked++;
            }
            if (outcome.regressed) {
                regressed++;
            }
            row.setFindingId(outcome.finding.getId());
            row.setStatus(outcome.finding.getStatus());
            row.setDiffStatus(outcome.diffStatus);
            vulnerabilityRepository.save(row);
            seenFindingIds.add(outcome.finding.getId());
        }

        List<ComponentVulnerability> scaRows = componentVulnerabilityRepository.findByAuditTaskId(auditTaskId);
        boolean signaturePresent = ThinkPhpFrameworkCveIntel.hasSignature(sastRows);
        annotateSignatureWithCve(sastRows, scaRows);
        for (ComponentVulnerability row : scaRows) {
            if (signaturePresent && ThinkPhpFrameworkCveIntel.matchesComponentVuln(row)) {
                annotateCorrelatedScaRow(row);
                continue;
            }
            String fp = fingerprintService.scaFingerprint(projectId, row);
            String title = FindingScaTitleHelper.buildTitle(row);
            ProjectFinding existing = projectFindingRepository
                    .findByProject_IdAndFingerprint(projectId, fp)
                    .orElse(null);
            MergeOutcome outcome = mergeRow(project, "sca", fp, row.getSeverity(), title,
                    currentTask, auditTaskId, now, row.getStatus(), existing);
            if (outcome.created) {
                created++;
            } else {
                linked++;
            }
            if (outcome.regressed) {
                regressed++;
            }
            row.setFindingId(outcome.finding.getId());
            row.setStatus(outcome.finding.getStatus());
            row.setDiffStatus(outcome.diffStatus);
            componentVulnerabilityRepository.save(row);
            seenFindingIds.add(outcome.finding.getId());
        }

        if (properties.isAutoCloseEnabled()) {
            autoCloseAbsentFindings(
                    projectId, auditTaskId, currentTask, seenFindingIds, now, effectiveCompleteness);
        }

        log.info("Finding merge completed projectId={} taskId={} created={} linked={} regressed={} sast={} sca={}",
                projectId, auditTaskId, created, linked, regressed, sastRows.size(), scaRows.size());
        findingDiffResultCache.invalidateProjectAfterCommit(projectId);

        return FindingMergeResult.builder()
                .created(created)
                .linked(linked)
                .regressed(regressed)
                .sastCount(sastRows.size())
                .scaCount(scaRows.size())
                .build();
    }

    /**
     * 巡检行台账合并（TODO-192 主体 / 呈现设计 §七.4-iv）：无任务归属的 LLM 行
     * （入口巡检 Agent 发现）合入 kind='llm' 台账。
     *
     * <p>语义对齐：fingerprint 复用落库时的 finding_fingerprint（即 findingKey
     * {@code ai-patrol|logicalId|category}，缺失时按行自身键重建同形态）——
     * 重复巡检幂等关联（occurrenceCount 累计），已关闭台账复发时走既有回归重开；
     * vuln_no 经 {@link VulnNumberAssignService} 自动分配。auto-close 不作用于
     * kind='llm'（canAutoCloseKind 白名单仅 sast/sca，巡检行无扫描任务可比对，
     * 天然不误伤）。跨流合并开启时被并入 SAST 主行（HYBRID 代表）的巡检行跳过——
     * 同一 sink 由主行单条台账承载，避免双计。</p>
     */
    @Transactional
    public FindingMergeResult mergePatrolFindings(Long projectId) {
        if (!properties.isRegistryEnabled() || !properties.isMergeOnPersist()) {
            return FindingMergeResult.builder().build();
        }
        Project project = projectService.getProjectEntityById(projectId);
        LocalDateTime now = LocalDateTime.now();
        int created = 0;
        int linked = 0;
        int skippedAbsorbed = 0;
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
            String fp = patrolFingerprint(projectId, row);
            ProjectFinding existing = projectFindingRepository
                    .findByProject_IdAndFingerprint(projectId, fp)
                    .orElse(null);
            MergeOutcome outcome = mergeRow(project, "llm", fp, row.getSeverity(), row.getName(),
                    null, null, now, row.getStatus(), existing);
            if (outcome.created) {
                created++;
            } else {
                linked++;
            }
            if (row.getFindingId() == null || !row.getFindingId().equals(outcome.finding.getId())) {
                row.setFindingId(outcome.finding.getId());
                vulnerabilityRepository.save(row);
            }
        }
        if (created > 0 || linked > 0) {
            findingDiffResultCache.invalidateProjectAfterCommit(projectId);
        }
        log.info("Finding patrol merge completed projectId={} created={} linked={} absorbedSkipped={}",
                projectId, created, linked, skippedAbsorbed);
        return FindingMergeResult.builder()
                .created(created)
                .linked(linked)
                .regressed(0)
                .sastCount(patrolRows.size() - skippedAbsorbed)
                .scaCount(0)
                .build();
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
     * 将项目最新一次成功扫描的快照合并进台账（用于历史数据回填，不触发自动关闭）。
     */
    @Transactional
    public FindingMergeResult mergeProject(Long projectId) {
        if (!properties.isRegistryEnabled() || !properties.isMergeOnPersist()) {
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
        Long latestTaskId = latestTask != null ? latestTask.getId() : null;
        LocalDateTime now = LocalDateTime.now();
        int created = 0;
        int linked = 0;
        int regressed = 0;

        List<Vulnerability> sastRows = noScanTask
                ? java.util.Collections.<Vulnerability>emptyList()
                : vulnerabilityRepository.findByAuditTaskId(latestScanTask.getId());
        int sastMerged = 0;
        for (Vulnerability row : sastRows) {
            if (row == null || "SCA".equalsIgnoreCase(row.getType())) {
                continue;
            }
            String fp = fingerprintService.sastFingerprintV3(projectId, row);
            ProjectFinding existing = resolveSastFinding(projectId, row);
            MergeOutcome outcome = mergeRow(project, "sast", fp, row.getSeverity(), row.getName(),
                    latestScanTask, latestScanTask.getId(), now, row.getStatus(), existing);
            if (outcome.created) {
                created++;
            } else {
                linked++;
            }
            if (outcome.regressed) {
                regressed++;
            }
            row.setFindingId(outcome.finding.getId());
            row.setStatus(outcome.finding.getStatus());
            if (!StringUtils.hasText(row.getDiffStatus())) {
                row.setDiffStatus(outcome.diffStatus);
            }
            vulnerabilityRepository.save(row);
            sastMerged++;
        }

        List<ComponentVulnerability> scaRows = componentVulnerabilityRepository.findByAuditTaskId(latestTaskId);
        boolean signaturePresent = ThinkPhpFrameworkCveIntel.hasSignature(sastRows);
        annotateSignatureWithCve(sastRows, scaRows);
        for (ComponentVulnerability row : scaRows) {
            if (signaturePresent && ThinkPhpFrameworkCveIntel.matchesComponentVuln(row)) {
                annotateCorrelatedScaRow(row);
                continue;
            }
            String fp = fingerprintService.scaFingerprint(projectId, row);
            String title = FindingScaTitleHelper.buildTitle(row);
            ProjectFinding existing = projectFindingRepository
                    .findByProject_IdAndFingerprint(projectId, fp)
                    .orElse(null);
            MergeOutcome outcome = mergeRow(project, "sca", fp, row.getSeverity(), title,
                    latestTask, latestTaskId, now, row.getStatus(), existing);
            if (outcome.created) {
                created++;
            } else {
                linked++;
            }
            if (outcome.regressed) {
                regressed++;
            }
            row.setFindingId(outcome.finding.getId());
            row.setStatus(outcome.finding.getStatus());
            if (!StringUtils.hasText(row.getDiffStatus())) {
                row.setDiffStatus(outcome.diffStatus);
            }
            componentVulnerabilityRepository.save(row);
        }

        log.info("Finding project merge completed projectId={} created={} linked={} regressed={} sast={} sca={}",
                projectId, created, linked, regressed, sastMerged, scaRows.size());
        findingDiffResultCache.invalidateProjectAfterCommit(projectId);

        return FindingMergeResult.builder()
                .created(created)
                .linked(linked)
                .regressed(regressed)
                .sastCount(sastMerged)
                .scaCount(scaRows.size())
                .build();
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

    private MergeOutcome mergeRow(Project project,
                                  String kind,
                                  String fingerprint,
                                  String severity,
                                  String title,
                                  AuditTask currentTask,
                                  Long auditTaskId,
                                  LocalDateTime now,
                                  String snapshotStatus,
                                  ProjectFinding existingFinding) {
        // 权威口径大写归一（外部引擎可能传小写/别名，防止 severity 大小写混存进台账与漏洞表）
        severity = FindingSeverity.lenient(severity);
        ProjectFinding finding = existingFinding;
        boolean created = finding == null;
        boolean regressed = false;
        String diffStatus = created ? "added" : "unchanged";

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
        } else {
            finding.setOccurrenceCount(finding.getOccurrenceCount() + 1);
            finding.setUpdatedAt(now);
            if (!StringUtils.hasText(finding.getSeverity()) && StringUtils.hasText(severity)) {
                finding.setSeverity(severity);
            }
            if (!StringUtils.hasText(finding.getTitle()) && StringUtils.hasText(title)) {
                finding.setTitle(title);
            } else if ("sca".equals(kind) && StringUtils.hasText(title)) {
                finding.setTitle(title);
            }
            if (FindingStatus.isClosedStatus(finding.getStatus())) {
                String previousStatus = finding.getStatus();
                regressed = handleRegression(finding, auditTaskId, now);
                if (regressed) {
                    diffStatus = "regressed";
                    findingEventPublisher.regressed(finding, auditTaskId, previousStatus);
                    findingActivityService.log(finding, "scan_merge",
                            singleFieldMap("status", previousStatus),
                            findingActivityService.snapshotFinding(finding),
                            "scan_merge", auditTaskId);
                } else if (FindingStatus.FALSE_POSITIVE.getValue().equals(previousStatus)) {
                    diffStatus = "regressed";
                }
            }
        }

        finding.setLastSeenTaskId(auditTaskId);
        finding.setLastSeenAt(now);
        finding.setLastSeenEngine(resolveEngine(currentTask));
        finding.setLastSeenBranch(resolveBranch(currentTask));
        finding.setLastAbsentTaskId(null);
        finding.setLastAbsentAt(null);
        finding.setAbsentCount(0);
        finding.setFixedCandidateAt(null);
        markVulnOpsSyncPending(finding);
        ProjectFinding saved = projectFindingRepository.save(finding);
        saved = vulnNumberAssignService.ensureAssigned(saved);
        return new MergeOutcome(saved, created, regressed, diffStatus);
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

    private boolean handleRegression(ProjectFinding finding, Long auditTaskId, LocalDateTime now) {
        String status = finding.getStatus();
        if (FindingStatus.FIXED.getValue().equals(status)) {
            if (properties.isRegressionReopenOnFixed()) {
                finding.setStatus(FindingStatus.OPEN.getValue());
                finding.setResolutionType(null);
                finding.setRegressionCount(finding.getRegressionCount() + 1);
                finding.setLastStatusChangedAt(now);
                finding.setLastStatusChangedBy("scan_merge");
                return true;
            }
            return false;
        }
        if (FindingStatus.FALSE_POSITIVE.getValue().equals(status)) {
            if (properties.isRegressionReopenFalsePositive()) {
                finding.setStatus(FindingStatus.OPEN.getValue());
                finding.setRegressionCount(finding.getRegressionCount() + 1);
                finding.setLastStatusChangedAt(now);
                finding.setLastStatusChangedBy("scan_merge");
                return true;
            }
            return true;
        }
        if (FindingStatus.RISK_ACCEPTED.getValue().equals(status)) {
            if (finding.getStatusExpiresAt() != null && finding.getStatusExpiresAt().isBefore(now)) {
                finding.setStatus(FindingStatus.OPEN.getValue());
                finding.setRegressionCount(finding.getRegressionCount() + 1);
                finding.setLastStatusChangedAt(now);
                finding.setLastStatusChangedBy("scan_merge");
                return true;
            }
            return false;
        }
        return false;
    }

    private Map<String, Object> singleFieldMap(String key, Object value) {
        Map<String, Object> map = new HashMap<String, Object>();
        map.put(key, value);
        return map;
    }

    private void autoCloseAbsentFindings(Long projectId,
                                         Long auditTaskId,
                                         AuditTask currentTask,
                                         Set<Long> seenFindingIds,
                                         LocalDateTime now,
                                         FindingMergeCompleteness completeness) {
        AuditTask previous = resolvePreviousComparableTask(projectId, auditTaskId, currentTask);
        if (previous == null) {
            return;
        }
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
            if (!FindingStatus.OPEN.getValue().equals(status)
                    && !FindingStatus.CONFIRMED.getValue().equals(status)) {
                continue;
            }
            if (currentFingerprints.contains(finding.getFingerprint())) {
                continue;
            }
            if (!sameComparableScope(finding, currentTask)) {
                continue;
            }
            String oldStatus = finding.getStatus();
            finding.setLastAbsentTaskId(auditTaskId);
            finding.setLastAbsentAt(now);
            finding.setAbsentCount(finding.getAbsentCount() + 1);
            if (shouldAutoVerifyFixed(finding)) {
                finding.setStatus(FindingStatus.FIXED.getValue());
                finding.setResolutionType(FindingResolutionTypes.CODE_FIXED);
                finding.setVerifiedFixedAt(now);
            } else {
                finding.setStatus(FindingStatus.FIXED_CANDIDATE.getValue());
                finding.setResolutionType(FindingResolutionTypes.PENDING_CODE_FIXED);
                if (finding.getFixedCandidateAt() == null) {
                    finding.setFixedCandidateAt(now);
                }
            }
            finding.setLastStatusChangedAt(now);
            finding.setLastStatusChangedBy("scan_merge");
            finding.setUpdatedAt(now);
            markVulnOpsSyncPending(finding);
            projectFindingRepository.save(finding);
            findingActivityService.log(finding, "scan_absent",
                    singleFieldMap("status", oldStatus),
                    findingActivityService.snapshotFinding(finding),
                    "scan_merge", auditTaskId);
            findingSnapshotSyncService.syncFindingStatusToLatestSnapshots(
                    projectId, finding.getId(), finding.getStatus());
        }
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

    private static class MergeOutcome {
        private final ProjectFinding finding;
        private final boolean created;
        private final boolean regressed;
        private final String diffStatus;

        private MergeOutcome(ProjectFinding finding, boolean created, boolean regressed, String diffStatus) {
            this.finding = finding;
            this.created = created;
            this.regressed = regressed;
            this.diffStatus = diffStatus;
        }
    }
}
