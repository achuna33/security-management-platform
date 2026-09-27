package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsFindingSyncService;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.model.SecurityAgentFinding;
import com.codeaudit.code_audit_backend.model.SecurityAgentModelConfig;
import com.codeaudit.code_audit_backend.model.SecurityAgentRun;
import com.codeaudit.code_audit_backend.model.SecurityAgentVerificationResultRecord;
import com.codeaudit.code_audit_backend.model.SecurityAgentVerifyJobRecord;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentFindingRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentModelConfigRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentRunRepository;
import com.codeaudit.code_audit_backend.scan.CallGraphParseService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import javax.annotation.PreDestroy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

@Service
@Slf4j
@RequiredArgsConstructor
public class SecurityAgentRunService {

    private final SecurityAgentRunRepository runRepository;
    private final SecurityAgentFindingRepository findingRepository;
    private final ProjectConfigRepository projectConfigRepository;
    private final AuditTaskRepository auditTaskRepository;
    private final CallGraphParseService callGraphParseService;
    private final List<SecurityAgentAnalyzer> analyzers;
    private final List<SecurityAgentReviewer> reviewers;
    private final SecurityAgentVerificationPlanner verificationPlanner;
    private final SecurityAgentVerificationLedgerService verificationLedgerService;
    private final SecurityAgentFindingPersistenceService persistenceService;
    private final VulnOpsFindingSyncService vulnOpsFindingSyncService;
    private final SecurityAgentModelConfigRepository modelConfigRepository;

    private final ExecutorService executor = new ThreadPoolExecutor(
            1,
            4,
            60L,
            TimeUnit.SECONDS,
            new LinkedBlockingQueue<Runnable>(64),
            new ThreadPoolExecutor.AbortPolicy());

    public Optional<SecurityAgentRun> enqueueAfterAuditTask(Long auditTaskId) {
        if (auditTaskId == null) {
            return Optional.empty();
        }
        AuditTask task = auditTaskRepository.findById(auditTaskId).orElse(null);
        if (task == null || task.getProject() == null || task.getProject().getId() == null
                || task.getStatus() != AuditTask.TaskStatus.success) {
            return Optional.empty();
        }
        Long projectId = task.getProject().getId();
        ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
        // 配置页已下线 Security Agent 独立开关：自动派发挂靠「AI 审计」总开关
        // （AI 增强行为统一受其约束）；手动 Controller 入口不受此限。
        if (config == null
                || Boolean.FALSE.equals(config.getAiAuditEnabled())
                || !Boolean.TRUE.equals(config.getSecurityAgentEnabled())
                || !Boolean.TRUE.equals(config.getSecurityAgentAutoRun())) {
            return Optional.empty();
        }
        Path artifactPath = resolveArtifactPath(task.getFilePath(), task.getFileUuid(), task.getFileUuid());
        SecurityAgentRun run = createAndStart(
                projectId,
                task.getId(),
                artifactPath,
                task.getArtifactSha256(),
                config,
                task.getTriggerSource(),
                false);
        return Optional.ofNullable(run);
    }

    public SecurityAgentRun startForAuditTask(Long auditTaskId, boolean force) {
        AuditTask task = auditTaskRepository.findById(auditTaskId)
                .orElseThrow(() -> new IllegalArgumentException("扫描任务不存在: " + auditTaskId));
        Long projectId = requireTaskProjectId(task, auditTaskId);
        return startForResolvedTask(projectId, task, force);
    }

    public SecurityAgentRun startForAuditTask(Long projectId, Long auditTaskId, boolean force) {
        AuditTask task = auditTaskRepository.findById(auditTaskId)
                .orElseThrow(() -> new IllegalArgumentException("扫描任务不存在: " + auditTaskId));
        Long taskProjectId = requireTaskProjectId(task, auditTaskId);
        if (!taskProjectId.equals(projectId)) {
            throw new IllegalArgumentException("扫描任务不属于该项目: " + auditTaskId);
        }
        return startForResolvedTask(projectId, task, force);
    }

    private SecurityAgentRun startForResolvedTask(Long projectId, AuditTask task, boolean force) {
        if (task.getStatus() != AuditTask.TaskStatus.success) {
            throw new IllegalStateException("仅支持对已成功完成的扫描任务运行 Security Agent: " + task.getId());
        }
        ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
        if (config == null) {
            throw new IllegalArgumentException("项目配置不存在: " + projectId);
        }
        Path artifactPath = resolveArtifactPath(task.getFilePath(), task.getFileUuid(), task.getFileUuid());
        return createAndStart(
                projectId,
                task.getId(),
                artifactPath,
                task.getArtifactSha256(),
                config,
                "manual",
                force);
    }

    public SecurityAgentRun getRun(Long runId) {
        return runRepository.findById(runId)
                .orElseThrow(() -> new IllegalArgumentException("Security Agent 任务不存在: " + runId));
    }

    public SecurityAgentRun getRun(Long projectId, Long runId) {
        SecurityAgentRun run = getRun(runId);
        if (!projectId.equals(run.getProjectId())) {
            throw new IllegalArgumentException("Security Agent 任务不属于该项目: " + runId);
        }
        return run;
    }

    public List<SecurityAgentRun> listRuns(Long projectId) {
        return runRepository.findByProjectIdOrderByCreatedAtDesc(projectId);
    }

    public List<SecurityAgentFinding> listFindings(Long runId) {
        getRun(runId);
        return findingRepository.findByRunIdOrderByIdAsc(runId);
    }

    public List<SecurityAgentFinding> listFindings(Long projectId, Long runId) {
        getRun(projectId, runId);
        return findingRepository.findByRunIdOrderByIdAsc(runId);
    }

    public List<SecurityAgentFinding> listFindingEvidence(Long findingId) {
        return findingRepository.findByFindingIdOrderByCreatedAtDesc(findingId);
    }

    public List<SecurityAgentFinding> listFindingEvidence(Long projectId, Long findingId) {
        return findingRepository.findByProjectIdAndFindingIdOrderByCreatedAtDesc(projectId, findingId);
    }

    public List<SecurityAgentVerifyJobRecord> listVerifyJobs(Long projectId, Long runId) {
        getRun(projectId, runId);
        return verificationLedgerService.listJobs(projectId, runId);
    }

    public SecurityAgentVerifyJobRecord getVerifyJob(Long projectId, Long jobId) {
        return verificationLedgerService.getJob(projectId, jobId);
    }

    public List<SecurityAgentVerificationResultRecord> listVerifyResults(Long projectId, Long jobId) {
        return verificationLedgerService.listResults(projectId, jobId);
    }

    public SecurityAgentVerifyJobRecord retryVerifyJob(Long projectId, Long jobId) {
        SecurityAgentVerifyJobRecord job = verificationLedgerService.getJob(projectId, jobId);
        SecurityAgentRun run = getRun(projectId, job.getRunId());
        SecurityAgentFinding finding = findingRepository
                .findFirstByRunIdAndFingerprintOrderByIdDesc(run.getId(), job.getFingerprint())
                .orElseThrow(() -> new IllegalArgumentException("Verify Job 对应候选证据不存在: " + jobId));
        AuditTask task = auditTaskRepository.findById(run.getAuditTaskId())
                .orElseThrow(() -> new IllegalArgumentException("扫描任务不存在: " + run.getAuditTaskId()));
        Path artifactPath = resolveArtifactPath(task.getFilePath(), task.getFileUuid(), task.getFileUuid());
        if (artifactPath == null || !Files.exists(artifactPath)) {
            throw new IllegalStateException("Security Agent 扫描制品不存在: " + artifactPath);
        }
        SecurityAgentVerificationPlanResult result = verificationPlanner.verify(
                SecurityAgentAnalysisContext.builder()
                        .runId(run.getId())
                        .projectId(run.getProjectId())
                        .auditTaskId(run.getAuditTaskId())
                        .artifactPath(artifactPath)
                        .artifactSha256(run.getArtifactSha256())
                        .build(),
                java.util.Collections.singletonList(toCandidate(finding)));
        if (result.getJobs() == null || result.getJobs().isEmpty()
                || result.getJobs().get(0).getId() == null) {
            throw new IllegalStateException("Verify Job 重试未生成新任务");
        }
        return verificationLedgerService.getJob(projectId, result.getJobs().get(0).getId());
    }

    private Long requireTaskProjectId(AuditTask task, Long auditTaskId) {
        if (task.getProject() == null || task.getProject().getId() == null) {
            throw new IllegalArgumentException("扫描任务缺少项目信息: " + auditTaskId);
        }
        return task.getProject().getId();
    }

    private SecurityAgentCandidate toCandidate(SecurityAgentFinding finding) {
        return SecurityAgentCandidate.builder()
                .module(finding.getModule())
                .ruleKey(finding.getRuleKey())
                .ruleVersion(finding.getRuleVersion())
                .fingerprint(finding.getFingerprint())
                .title(finding.getTitle())
                .severity(finding.getSeverity())
                .filePath(finding.getFilePath())
                .lineNumber(finding.getLineNumber())
                .confidence(finding.getConfidence())
                .evidenceLevel(finding.getEvidenceLevel())
                .verificationStatus(finding.getVerificationStatus())
                .description(finding.getDescription())
                .recommendation(finding.getRecommendation())
                .evidenceJson(finding.getEvidenceJson())
                .build();
    }

    private SecurityAgentRun createAndStart(Long projectId,
                                            Long auditTaskId,
                                            Path artifactPath,
                                            String artifactSha256,
                                            ProjectConfig config,
                                            String triggerSource,
                                            boolean force) {
        Optional<SecurityAgentRun> existing = runRepository.findTopByAuditTaskIdOrderByIdDesc(auditTaskId);
        if (existing.isPresent() && !force) {
            return existing.get();
        }
        if (artifactPath == null || !Files.exists(artifactPath)) {
            throw new IllegalStateException("Security Agent 扫描制品不存在: " + artifactPath);
        }

        SecurityAgentRun run = new SecurityAgentRun();
        run.setProjectId(projectId);
        run.setAuditTaskId(auditTaskId);
        run.setArtifactSha256(artifactSha256);
        run.setModules(SecurityAgentModules.normalizeCsv(config.getSecurityAgentModules()));
        run.setRunMode(SecurityAgentModules.normalizeRunMode(config.getSecurityAgentRunMode()));
        run.setTriggerSource(triggerSource);
        run.setStatus(SecurityAgentRun.RunStatus.pending);
        run.setAnalysisSnapshotJson(buildAnalysisSnapshot(run, config));
        run = runRepository.save(run);

        final SecurityAgentRun submittedRun = run;
        final Path submittedArtifact = artifactPath;
        try {
            executor.submit(() -> execute(submittedRun.getId(), submittedArtifact, config));
        } catch (RejectedExecutionException rejected) {
            submittedRun.setStatus(SecurityAgentRun.RunStatus.failed);
            submittedRun.setErrorMessage("Security Agent 任务队列已满");
            submittedRun.setCompletedAt(LocalDateTime.now());
            runRepository.save(submittedRun);
        }
        return submittedRun;
    }

    private void execute(Long runId, Path artifactPath, ProjectConfig config) {
        SecurityAgentRun run = getRun(runId);
        run.setStatus(SecurityAgentRun.RunStatus.running);
        run.setProgressPercent(5);
        run.setStartedAt(LocalDateTime.now());
        runRepository.save(run);

        List<String> requestedModules = SecurityAgentModules.parse(run.getModules());
        Map<String, List<SecurityAgentAnalyzer>> analyzerByModule =
                new LinkedHashMap<String, List<SecurityAgentAnalyzer>>();
        for (SecurityAgentAnalyzer analyzer : analyzers) {
            if (analyzer == null || !StringUtils.hasText(analyzer.module())) {
                continue;
            }
            List<SecurityAgentAnalyzer> moduleAnalyzers = analyzerByModule.get(analyzer.module());
            if (moduleAnalyzers == null) {
                moduleAnalyzers = new ArrayList<SecurityAgentAnalyzer>();
                analyzerByModule.put(analyzer.module(), moduleAnalyzers);
            }
            moduleAnalyzers.add(analyzer);
        }

        List<SecurityAgentCandidate> staticCandidates = new ArrayList<SecurityAgentCandidate>();
        List<String> unsupportedModules = new ArrayList<String>();
        List<String> failedModules = new ArrayList<String>();
        List<String> capabilityGaps = new ArrayList<String>();
        if (SecurityAgentModules.DEFAULT_RUN_MODE.equals(run.getRunMode())) {
            // no-op
        } else if (!"VERIFY".equalsIgnoreCase(run.getRunMode())) {
            if (resolveReviewer(run.getRunMode()) == null) {
                capabilityGaps.add(run.getRunMode() + " 尚未接入 AI 复核器，当前仅做静态规则分析");
            }
        }
        double threshold = normalizeThreshold(config.getSecurityAgentConfidenceThreshold());
        int completed = 0;
        try {
            for (String module : requestedModules) {
                List<SecurityAgentAnalyzer> moduleAnalyzers = analyzerByModule.get(module);
                if (moduleAnalyzers == null || moduleAnalyzers.isEmpty()) {
                    unsupportedModules.add(module);
                } else {
                    for (SecurityAgentAnalyzer analyzer : moduleAnalyzers) {
                        try {
                            List<SecurityAgentCandidate> candidates = analyzer.analyze(
                                    SecurityAgentAnalysisContext.builder()
                                            .runId(run.getId())
                                            .projectId(run.getProjectId())
                                            .auditTaskId(run.getAuditTaskId())
                                            .artifactPath(artifactPath)
                                            .artifactSha256(run.getArtifactSha256())
                                            .build());
                            for (SecurityAgentCandidate candidate : candidates) {
                                if (candidate.getConfidence() == null
                                        || candidate.getConfidence().doubleValue() >= threshold) {
                                    staticCandidates.add(candidate);
                                }
                            }
                        } catch (Exception moduleError) {
                            failedModules.add(module + ": " + moduleError.getMessage());
                            log.warn("Security Agent module failed runId={} module={}: {}",
                                    runId, module, moduleError.getMessage());
                        }
                    }
                }
                completed++;
                run.setProgressPercent(10 + (completed * 65 / Math.max(requestedModules.size(), 1)));
                runRepository.save(run);
            }

            SecurityAgentVerificationPlanResult verificationPlan = null;
            if ("VERIFY".equalsIgnoreCase(run.getRunMode()) && verificationPlanner != null) {
                verificationPlan = verificationPlanner.verify(
                        SecurityAgentAnalysisContext.builder()
                                .runId(run.getId())
                                .projectId(run.getProjectId())
                                .auditTaskId(run.getAuditTaskId())
                                .artifactPath(artifactPath)
                                .artifactSha256(run.getArtifactSha256())
                                .build(),
                        staticCandidates);
                staticCandidates = verificationPlan.getCandidates();
                capabilityGaps.addAll(verificationPlan.getCapabilityGaps());
            }

            run.setProgressPercent(82);
            runRepository.save(run);
            SecurityAgentReviewResult reviewResult = review(run, staticCandidates, capabilityGaps);
            List<SecurityAgentCandidate> retainedCandidates =
                    reviewResult.getCandidates() != null
                            ? reviewResult.getCandidates()
                            : staticCandidates;
            List<SecurityAgentReviewDecision> reviewDecisions =
                    normalizeReviewDecisions(staticCandidates, retainedCandidates,
                            reviewResult.getDecisions());
            if (reviewResult.getCapabilityGaps() != null) {
                capabilityGaps.addAll(reviewResult.getCapabilityGaps());
            }
            persistenceService.persist(run, staticCandidates, reviewDecisions);
            run.setStaticCandidateCount(staticCandidates.size());
            run.setReviewedCandidateCount(countReviewed(reviewDecisions));
            run.setRejectedCandidateCount(countRejected(reviewDecisions));
            run.setFindingCount(retainedCandidates.size());
            run.setFailedModuleCount(failedModules.size() + unsupportedModules.size());

            Map<String, Object> summary = new HashMap<String, Object>();
            summary.put("requestedModules", requestedModules);
            summary.put("unsupportedModules", unsupportedModules);
            summary.put("failedModules", failedModules);
            summary.put("capabilityGaps", capabilityGaps);
            summary.put("staticCandidateCount", staticCandidates.size());
            summary.put("reviewedCandidateCount", run.getReviewedCandidateCount());
            summary.put("rejectedCandidateCount", run.getRejectedCandidateCount());
            summary.put("findingCount", retainedCandidates.size());
            if (verificationPlan != null) {
                summary.put("verifyJobCount", verificationPlan.getJobs().size());
                summary.put("verifiedCandidateCount", verificationPlan.getVerifiedCount());
                summary.put("disprovedCandidateCount", verificationPlan.getDisprovedCount());
                summary.put("inconclusiveCandidateCount", verificationPlan.getInconclusiveCount());
                summary.put("verifyErrorCount", verificationPlan.getErrorCount());
            }
            summary.put("confidenceThreshold", threshold);
            summary.put("runMode", run.getRunMode());
            summary.put("implementedModules", analyzerByModule.keySet());
            summary.put("reviewSummary", reviewResult.getSummary());
            run.setResultSummary(JSON.toJSONString(summary));
            run.setStatus(failedModules.isEmpty()
                    && unsupportedModules.isEmpty()
                    && capabilityGaps.isEmpty()
                    ? SecurityAgentRun.RunStatus.success
                    : SecurityAgentRun.RunStatus.partial_success);
            run.setProgressPercent(100);
            run.setCompletedAt(LocalDateTime.now());
            runRepository.save(run);

            if (Boolean.TRUE.equals(config.getSecurityAgentSyncToVulnOps())) {
                vulnOpsFindingSyncService.syncProjectIfEnabled(run.getProjectId(), run.getAuditTaskId());
            }
        } catch (Exception e) {
            run.setStatus(SecurityAgentRun.RunStatus.failed);
            run.setErrorMessage(e.getMessage());
            run.setFailedModuleCount(Math.max(1, failedModules.size()));
            run.setCompletedAt(LocalDateTime.now());
            runRepository.save(run);
            log.error("Security Agent run failed runId={}: {}", runId, e.getMessage(), e);
        }
    }

    private Path resolveArtifactPath(String pathValue, String filenameValue, String fileUuid) {
        if (StringUtils.hasText(pathValue)) {
            Path path = Paths.get(pathValue).normalize();
            if (Files.exists(path)) {
                return path;
            }
        }
        String filename = StringUtils.hasText(filenameValue) ? filenameValue.trim() : fileUuid;
        if (!StringUtils.hasText(filename)) {
            return null;
        }
        if (!filename.contains(".") && !filename.contains("/")) {
            filename = filename + ".zip";
        }
        return callGraphParseService.resolveUploadedArtifactPath(filename.replace('\\', '/'));
    }

    private double normalizeThreshold(Double value) {
        if (value == null) {
            return 0.75D;
        }
        return Math.max(0D, Math.min(1D, value.doubleValue()));
    }

    private SecurityAgentReviewer resolveReviewer(String runMode) {
        if (reviewers == null || reviewers.isEmpty() || !StringUtils.hasText(runMode)) {
            return null;
        }
        for (SecurityAgentReviewer reviewer : reviewers) {
            if (reviewer != null && runMode.equalsIgnoreCase(reviewer.runMode())) {
                return reviewer;
            }
        }
        return null;
    }

    private SecurityAgentReviewResult review(SecurityAgentRun run,
                                             List<SecurityAgentCandidate> accepted,
                                             List<String> capabilityGaps) {
        if ("VERIFY".equalsIgnoreCase(run.getRunMode())) {
            return SecurityAgentReviewResult.builder()
                    .candidates(accepted)
                    .decisions(unreviewedDecisions(accepted, "VERIFY_ONLY",
                            "Verification mode does not use AI reviewer"))
                    .capabilityGaps(new ArrayList<String>())
                    .summary("verification only")
                    .build();
        }
        SecurityAgentReviewer reviewer = resolveReviewer(run.getRunMode());
        if (reviewer == null) {
            if (SecurityAgentModules.DEFAULT_RUN_MODE.equals(run.getRunMode())) {
                return SecurityAgentReviewResult.builder()
                        .candidates(accepted)
                        .decisions(unreviewedDecisions(accepted, "REVIEWER_UNAVAILABLE",
                                run.getRunMode() + " reviewer unavailable"))
                        .capabilityGaps(new ArrayList<String>())
                        .summary(run.getRunMode() + " reviewer unavailable")
                        .build();
            }
            return SecurityAgentReviewResult.builder()
                    .candidates(accepted)
                    .decisions(unreviewedDecisions(accepted, "REVIEWER_UNAVAILABLE",
                            run.getRunMode() + " reviewer unavailable"))
                    .capabilityGaps(new ArrayList<String>())
                    .summary(run.getRunMode() + " reviewer unavailable")
                    .build();
        }
        try {
            SecurityAgentReviewResult result = reviewer.review(SecurityAgentReviewContext.builder()
                    .runId(run.getId())
                    .projectId(run.getProjectId())
                    .auditTaskId(run.getAuditTaskId())
                    .runMode(run.getRunMode())
                    .candidates(accepted)
                    .build());
            if (result == null) {
                return SecurityAgentReviewResult.builder()
                        .candidates(accepted)
                        .decisions(unreviewedDecisions(accepted, "EMPTY_REVIEW_RESULT",
                                "Reviewer 返回空结果"))
                        .capabilityGaps(new ArrayList<String>())
                        .summary("reviewer returned empty result")
                        .build();
            }
            return SecurityAgentReviewResult.builder()
                    .candidates(result.getCandidates() != null ? result.getCandidates() : accepted)
                    .decisions(result.getDecisions())
                    .capabilityGaps(result.getCapabilityGaps() != null
                            ? result.getCapabilityGaps() : new ArrayList<String>())
                    .summary(result.getSummary())
                    .build();
        } catch (Exception e) {
            capabilityGaps.add("AI 复核器执行失败: " + e.getMessage());
            return SecurityAgentReviewResult.builder()
                    .candidates(accepted)
                    .decisions(unreviewedDecisions(accepted, "REVIEW_ERROR",
                            "Reviewer 执行失败"))
                    .capabilityGaps(new ArrayList<String>())
                    .summary("review failed")
                    .build();
        }
    }

    private List<SecurityAgentReviewDecision> normalizeReviewDecisions(
            List<SecurityAgentCandidate> staticCandidates,
            List<SecurityAgentCandidate> retainedCandidates,
            List<SecurityAgentReviewDecision> decisions) {
        Map<String, SecurityAgentReviewDecision> byFingerprint =
                new LinkedHashMap<String, SecurityAgentReviewDecision>();
        if (decisions != null) {
            for (SecurityAgentReviewDecision decision : decisions) {
                if (decision != null && StringUtils.hasText(decision.getFingerprint())) {
                    byFingerprint.put(decision.getFingerprint(), decision);
                }
            }
        }
        Set<String> retained = new HashSet<String>();
        if (retainedCandidates != null) {
            for (SecurityAgentCandidate candidate : retainedCandidates) {
                if (candidate != null && StringUtils.hasText(candidate.getFingerprint())) {
                    retained.add(candidate.getFingerprint());
                }
            }
        }
        List<SecurityAgentReviewDecision> normalized =
                new ArrayList<SecurityAgentReviewDecision>();
        for (SecurityAgentCandidate candidate : staticCandidates) {
            if (candidate == null || !StringUtils.hasText(candidate.getFingerprint())) {
                continue;
            }
            SecurityAgentReviewDecision decision = byFingerprint.get(candidate.getFingerprint());
            if (decision == null) {
                boolean legacyAccepted = retained.contains(candidate.getFingerprint());
                decision = SecurityAgentReviewDecision.builder()
                        .fingerprint(candidate.getFingerprint())
                        .status(legacyAccepted
                                ? SecurityAgentReviewStatus.ACCEPTED.value()
                                : SecurityAgentReviewStatus.REJECTED.value())
                        .reasonCode("LEGACY_REVIEW_RESULT")
                        .reason("Reviewer 未返回逐候选决策，已按兼容候选列表转换")
                        .build();
            }
            normalized.add(decision);
        }
        return normalized;
    }

    private List<SecurityAgentReviewDecision> unreviewedDecisions(
            List<SecurityAgentCandidate> candidates,
            String reasonCode,
            String reason) {
        List<SecurityAgentReviewDecision> decisions =
                new ArrayList<SecurityAgentReviewDecision>();
        for (SecurityAgentCandidate candidate : candidates) {
            if (candidate != null && StringUtils.hasText(candidate.getFingerprint())) {
                decisions.add(SecurityAgentReviewDecision.builder()
                        .fingerprint(candidate.getFingerprint())
                        .status(SecurityAgentReviewStatus.UNREVIEWED.value())
                        .reasonCode(reasonCode)
                        .reason(reason)
                        .build());
            }
        }
        return decisions;
    }

    private int countReviewed(List<SecurityAgentReviewDecision> decisions) {
        int count = 0;
        for (SecurityAgentReviewDecision decision : decisions) {
            String status = SecurityAgentReviewStatus.normalize(decision.getStatus());
            if (SecurityAgentReviewStatus.ACCEPTED.value().equals(status)
                    || SecurityAgentReviewStatus.REJECTED.value().equals(status)) {
                count++;
            }
        }
        return count;
    }

    private int countRejected(List<SecurityAgentReviewDecision> decisions) {
        int count = 0;
        for (SecurityAgentReviewDecision decision : decisions) {
            if (SecurityAgentReviewStatus.REJECTED.value().equals(
                    SecurityAgentReviewStatus.normalize(decision.getStatus()))) {
                count++;
            }
        }
        return count;
    }

    private String buildAnalysisSnapshot(SecurityAgentRun run, ProjectConfig config) {
        Map<String, Object> snapshot = new LinkedHashMap<String, Object>();
        snapshot.put("schemaVersion", "1.0");
        snapshot.put("ruleVersion", SecurityAgentCandidateSupport.RULE_VERSION);
        snapshot.put("evidenceSchemaVersion", SecurityAgentCandidateSupport.EVIDENCE_SCHEMA_VERSION);
        snapshot.put("reviewContractVersion", "2.0");
        snapshot.put("reviewPromptVersion", "2026.07.3");
        snapshot.put("artifactSha256", run.getArtifactSha256());
        snapshot.put("modules", run.getModules());
        snapshot.put("runMode", run.getRunMode());

        Map<String, Object> projectSettings = new LinkedHashMap<String, Object>();
        projectSettings.put("confidenceThreshold",
                normalizeThreshold(config.getSecurityAgentConfidenceThreshold()));
        projectSettings.put("syncToVulnOps",
                Boolean.TRUE.equals(config.getSecurityAgentSyncToVulnOps()));
        projectSettings.put("updatedAt", config.getUpdateTime());
        snapshot.put("projectSettings", projectSettings);

        Optional<SecurityAgentModelConfig> configuredModel =
                modelConfigRepository.findTopByOrderByIdAsc();
        SecurityAgentModelConfig modelConfig =
                configuredModel != null ? configuredModel.orElse(null) : null;
        if (modelConfig != null) {
            Map<String, Object> model = new LinkedHashMap<String, Object>();
            model.put("provider", modelConfig.getProvider());
            model.put("endpoint", modelConfig.getEndpoint());
            model.put("modelName", modelConfig.getModelName());
            model.put("modelEnabled", Boolean.TRUE.equals(modelConfig.getModelEnabled()));
            model.put("temperature", modelConfig.getTemperature());
            model.put("failOpen", Boolean.TRUE.equals(modelConfig.getFailOpen()));
            model.put("maxCandidates", modelConfig.getMaxCandidates());
            model.put("minConfidence", modelConfig.getMinConfidence());
            model.put("includeEvidence", Boolean.TRUE.equals(modelConfig.getIncludeEvidence()));
            model.put("apiKeyConfigured", StringUtils.hasText(modelConfig.getApiKeyEncrypted()));
            model.put("updatedAt", modelConfig.getUpdatedAt());
            snapshot.put("reviewerModel", model);
        }
        return JSON.toJSONString(snapshot);
    }

    @PreDestroy
    public void shutdown() {
        executor.shutdown();
    }
}
