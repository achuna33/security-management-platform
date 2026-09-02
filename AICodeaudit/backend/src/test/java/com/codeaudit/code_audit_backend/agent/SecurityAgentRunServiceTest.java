package com.codeaudit.code_audit_backend.agent;

import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsFindingSyncService;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.model.SecurityAgentFinding;
import com.codeaudit.code_audit_backend.model.SecurityAgentRun;
import com.codeaudit.code_audit_backend.model.SecurityAgentVerifyJobRecord;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentFindingRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentModelConfigRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentRunRepository;
import com.codeaudit.code_audit_backend.scan.CallGraphParseService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SecurityAgentRunServiceTest {

    @Mock
    private SecurityAgentRunRepository runRepository;
    @Mock
    private SecurityAgentFindingRepository findingRepository;
    @Mock
    private ProjectConfigRepository projectConfigRepository;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private CallGraphParseService callGraphParseService;
    @Mock
    private SecurityAgentFindingPersistenceService persistenceService;
    @Mock
    private VulnOpsFindingSyncService vulnOpsFindingSyncService;
    @Mock
    private SecurityAgentModelConfigRepository modelConfigRepository;
    @Mock
    private SecurityAgentVerificationPlanner verificationPlanner;
    @Mock
    private SecurityAgentVerificationLedgerService verificationLedgerService;

    private SecurityAgentRunService service;

    @BeforeEach
    void setUp() {
        service = new SecurityAgentRunService(
                runRepository,
                findingRepository,
                projectConfigRepository,
                auditTaskRepository,
                callGraphParseService,
                Collections.<SecurityAgentAnalyzer>emptyList(),
                Collections.<SecurityAgentReviewer>emptyList(),
                verificationPlanner,
                verificationLedgerService,
                persistenceService,
                vulnOpsFindingSyncService,
                modelConfigRepository);
    }

    @AfterEach
    void tearDown() {
        service.shutdown();
    }

    @Test
    void manualRunRejectsAuditTaskThatHasNotSucceeded() {
        AuditTask task = new AuditTask();
        task.setId(9L);
        task.setProject(project(7L));
        task.setStatus(AuditTask.TaskStatus.running);
        when(auditTaskRepository.findById(9L)).thenReturn(Optional.of(task));

        IllegalStateException error = assertThrows(
                IllegalStateException.class,
                () -> service.startForAuditTask(9L, false));

        assertTrue(error.getMessage().contains("已成功完成"));
        verifyNoInteractions(projectConfigRepository, callGraphParseService, runRepository);
    }

    @Test
    void projectScopedManualRunRejectsTaskFromAnotherProject() {
        AuditTask task = new AuditTask();
        task.setId(9L);
        task.setProject(project(7L));
        task.setStatus(AuditTask.TaskStatus.success);
        when(auditTaskRepository.findById(9L)).thenReturn(Optional.of(task));

        IllegalArgumentException error = assertThrows(
                IllegalArgumentException.class,
                () -> service.startForAuditTask(8L, 9L, false));

        assertTrue(error.getMessage().contains("不属于该项目"));
        verifyNoInteractions(projectConfigRepository, callGraphParseService, runRepository);
    }

    @Test
    void staticAiRunModeDelegatesToReviewerBeforePersistence() throws Exception {
        SecurityAgentCandidate kept = candidate("CONFIG", "CONFIG_PLAINTEXT_SECRET", "kept", 0.92D);
        SecurityAgentCandidate dropped = candidate("CONFIG", "CONFIG_WEAK_LITERAL_SECRET", "dropped", 0.91D);
        SecurityAgentAnalyzer analyzer = new FixedAnalyzer("CONFIG", Arrays.asList(kept, dropped));
        SecurityAgentReviewer reviewer = new SecurityAgentReviewer() {
            @Override
            public String runMode() {
                return "STATIC_AI";
            }

            @Override
            public SecurityAgentReviewResult review(SecurityAgentReviewContext context) {
                return SecurityAgentReviewResult.builder()
                        .candidates(Collections.singletonList(context.getCandidates().get(0)))
                        .capabilityGaps(Collections.singletonList("VERIFY 动态验证待接入"))
                        .summary("spring-ai-alibaba reviewer reserved")
                        .build();
            }
        };
        service = new SecurityAgentRunService(
                runRepository,
                findingRepository,
                projectConfigRepository,
                auditTaskRepository,
                callGraphParseService,
                Collections.singletonList(analyzer),
                Collections.singletonList(reviewer),
                verificationPlanner,
                verificationLedgerService,
                persistenceService,
                vulnOpsFindingSyncService,
                modelConfigRepository);

        SecurityAgentRun run = new SecurityAgentRun();
        run.setId(31L);
        run.setProjectId(7L);
        run.setAuditTaskId(9L);
        run.setArtifactSha256("abc");
        run.setModules("CONFIG");
        run.setRunMode("STATIC_AI");
        when(runRepository.findById(31L)).thenReturn(Optional.of(run));
        when(runRepository.save(any(SecurityAgentRun.class))).thenAnswer(invocation -> invocation.getArgument(0));
        SecurityAgentFinding finding = new SecurityAgentFinding();
        when(persistenceService.persist(same(run), any(List.class), any(List.class)))
                .thenReturn(Collections.singletonList(finding));

        ProjectConfig config = new ProjectConfig();
        config.setSecurityAgentConfidenceThreshold(0.75D);
        config.setSecurityAgentSyncToVulnOps(false);
        Path artifact = Files.createTempFile("security-agent-reviewer", ".zip");

        Method execute = SecurityAgentRunService.class.getDeclaredMethod(
                "execute", Long.class, Path.class, ProjectConfig.class);
        execute.setAccessible(true);
        execute.invoke(service, run.getId(), artifact, config);

        assertEquals(SecurityAgentRun.RunStatus.partial_success, run.getStatus());
        assertEquals(Integer.valueOf(1), run.getFindingCount());
        assertEquals(Integer.valueOf(2), run.getStaticCandidateCount());
        assertEquals(Integer.valueOf(2), run.getReviewedCandidateCount());
        assertEquals(Integer.valueOf(1), run.getRejectedCandidateCount());
        assertTrue(run.getResultSummary().contains("spring-ai-alibaba reviewer reserved"));
        assertTrue(run.getResultSummary().contains("VERIFY 动态验证待接入"));
        verify(persistenceService).persist(same(run), any(List.class), any(List.class));
    }

    @Test
    void executeRunsAllAnalyzersForSameModule() throws Exception {
        SecurityAgentCandidate first = candidate("AUTHZ", "AUTHZ_OBJECT_SCOPE_NOT_ENFORCED", "first", 0.92D);
        SecurityAgentCandidate second = candidate("AUTHZ", "AUTHZ_DEPENDENCY_BYPASS", "second", 0.94D);
        SecurityAgentAnalyzer firstAnalyzer = new FixedAnalyzer("AUTHZ", Collections.singletonList(first));
        SecurityAgentAnalyzer secondAnalyzer = new FixedAnalyzer("AUTHZ", Collections.singletonList(second));
        service = new SecurityAgentRunService(
                runRepository,
                findingRepository,
                projectConfigRepository,
                auditTaskRepository,
                callGraphParseService,
                Arrays.asList(firstAnalyzer, secondAnalyzer),
                Collections.<SecurityAgentReviewer>emptyList(),
                verificationPlanner,
                verificationLedgerService,
                persistenceService,
                vulnOpsFindingSyncService,
                modelConfigRepository);

        SecurityAgentRun run = new SecurityAgentRun();
        run.setId(33L);
        run.setProjectId(7L);
        run.setAuditTaskId(9L);
        run.setArtifactSha256("abc");
        run.setModules("AUTHZ");
        run.setRunMode("STATIC_ONLY");
        when(runRepository.findById(33L)).thenReturn(Optional.of(run));
        when(runRepository.save(any(SecurityAgentRun.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(persistenceService.persist(same(run), any(List.class), any(List.class)))
                .thenReturn(Arrays.asList(new SecurityAgentFinding(), new SecurityAgentFinding()));

        ProjectConfig config = new ProjectConfig();
        config.setSecurityAgentConfidenceThreshold(0.75D);
        config.setSecurityAgentSyncToVulnOps(false);
        Path artifact = Files.createTempFile("security-agent-authz", ".zip");

        Method execute = SecurityAgentRunService.class.getDeclaredMethod(
                "execute", Long.class, Path.class, ProjectConfig.class);
        execute.setAccessible(true);
        execute.invoke(service, run.getId(), artifact, config);

        assertEquals(Integer.valueOf(2), run.getStaticCandidateCount());
        assertEquals(Integer.valueOf(2), run.getFindingCount());
        assertEquals(SecurityAgentRun.RunStatus.success, run.getStatus());
        verify(persistenceService).persist(same(run), any(List.class), any(List.class));
    }

    @Test
    void verifyRunModeDelegatesToVerificationPlannerBeforePersistence() throws Exception {
        SecurityAgentCandidate candidate = candidate("AUTHZ",
                "AUTHZ_OBJECT_SCOPE_NOT_ENFORCED", "verified", 0.92D);
        SecurityAgentCandidate verified = SecurityAgentCandidate.builder()
                .module(candidate.getModule())
                .ruleKey(candidate.getRuleKey())
                .ruleVersion(candidate.getRuleVersion())
                .fingerprint(candidate.getFingerprint())
                .title(candidate.getTitle())
                .severity(candidate.getSeverity())
                .filePath(candidate.getFilePath())
                .lineNumber(candidate.getLineNumber())
                .confidence(candidate.getConfidence())
                .evidenceLevel(SecurityAgentEvidenceLevel.E3.value())
                .verificationStatus(SecurityAgentVerificationStatus.VERIFIED.value())
                .description(candidate.getDescription())
                .recommendation(candidate.getRecommendation())
                .evidenceJson(candidate.getEvidenceJson())
                .build();
        SecurityAgentAnalyzer analyzer = new FixedAnalyzer("AUTHZ",
                Collections.singletonList(candidate));
        service = new SecurityAgentRunService(
                runRepository,
                findingRepository,
                projectConfigRepository,
                auditTaskRepository,
                callGraphParseService,
                Collections.singletonList(analyzer),
                Collections.<SecurityAgentReviewer>emptyList(),
                verificationPlanner,
                verificationLedgerService,
                persistenceService,
                vulnOpsFindingSyncService,
                modelConfigRepository);

        SecurityAgentRun run = new SecurityAgentRun();
        run.setId(32L);
        run.setProjectId(7L);
        run.setAuditTaskId(9L);
        run.setArtifactSha256("abc");
        run.setModules("AUTHZ");
        run.setRunMode("VERIFY");
        when(runRepository.findById(32L)).thenReturn(Optional.of(run));
        when(runRepository.save(any(SecurityAgentRun.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(verificationPlanner.verify(any(SecurityAgentAnalysisContext.class), any(List.class)))
                .thenReturn(SecurityAgentVerificationPlanResult.builder()
                        .candidates(Collections.singletonList(verified))
                        .jobs(Collections.singletonList(SecurityAgentVerifyJob.builder()
                                .fingerprint("verified")
                                .queryKey("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED.STATIC_V0")
                                .status(SecurityAgentVerificationStatus.VERIFY_PLANNED.value())
                                .build()))
                        .capabilityGaps(Collections.<String>emptyList())
                        .verifiedCount(1)
                        .build());
        when(persistenceService.persist(same(run), any(List.class), any(List.class)))
                .thenReturn(Collections.singletonList(new SecurityAgentFinding()));

        ProjectConfig config = new ProjectConfig();
        config.setSecurityAgentConfidenceThreshold(0.75D);
        config.setSecurityAgentSyncToVulnOps(false);
        Path artifact = Files.createTempFile("security-agent-verify", ".zip");

        Method execute = SecurityAgentRunService.class.getDeclaredMethod(
                "execute", Long.class, Path.class, ProjectConfig.class);
        execute.setAccessible(true);
        execute.invoke(service, run.getId(), artifact, config);

        assertEquals(SecurityAgentRun.RunStatus.success, run.getStatus());
        assertEquals(Integer.valueOf(1), run.getFindingCount());
        assertEquals(Integer.valueOf(0), run.getReviewedCandidateCount());
        assertTrue(run.getResultSummary().contains("\"verifyJobCount\":1"));
        assertTrue(run.getResultSummary().contains("\"verifiedCandidateCount\":1"));
        assertTrue(run.getResultSummary().contains("verification only"));
        verify(verificationPlanner).verify(any(SecurityAgentAnalysisContext.class), any(List.class));
        verify(persistenceService).persist(same(run), any(List.class), any(List.class));
    }

    @Test
    void retryVerifyJobReplaysCandidateThroughPlannerAndReturnsNewJob() throws Exception {
        Path artifact = Files.createTempFile("security-agent-retry", ".zip");
        SecurityAgentVerifyJobRecord original = verifyJob(71L, 31L, "agent|fp");
        SecurityAgentVerifyJobRecord retried = verifyJob(72L, 31L, "agent|fp");
        retried.setStatus(SecurityAgentVerificationStatus.VERIFIED.value());
        when(verificationLedgerService.getJob(7L, 71L)).thenReturn(original);
        when(verificationLedgerService.getJob(7L, 72L)).thenReturn(retried);

        SecurityAgentRun run = new SecurityAgentRun();
        run.setId(31L);
        run.setProjectId(7L);
        run.setAuditTaskId(9L);
        run.setArtifactSha256("abc");
        when(runRepository.findById(31L)).thenReturn(Optional.of(run));

        SecurityAgentFinding finding = new SecurityAgentFinding();
        finding.setRunId(31L);
        finding.setProjectId(7L);
        finding.setAuditTaskId(9L);
        finding.setFingerprint("agent|fp");
        finding.setModule(SecurityAgentModules.AUTHZ);
        finding.setRuleKey("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED");
        finding.setRuleVersion("2026.07.1");
        finding.setTitle("authz");
        finding.setSeverity("HIGH");
        finding.setFilePath("src/demo/ProjectController.java");
        finding.setLineNumber(8);
        finding.setConfidence(0.92D);
        finding.setEvidenceLevel(SecurityAgentEvidenceLevel.E1.value());
        finding.setVerificationStatus(SecurityAgentVerificationStatus.STATIC_DETECTED.value());
        finding.setEvidenceJson("{}");
        when(findingRepository.findFirstByRunIdAndFingerprintOrderByIdDesc(31L, "agent|fp"))
                .thenReturn(Optional.of(finding));

        AuditTask task = new AuditTask();
        task.setId(9L);
        task.setProject(project(7L));
        task.setStatus(AuditTask.TaskStatus.success);
        task.setFilePath(artifact.toString());
        when(auditTaskRepository.findById(9L)).thenReturn(Optional.of(task));
        when(verificationPlanner.verify(any(SecurityAgentAnalysisContext.class), any(List.class)))
                .thenReturn(SecurityAgentVerificationPlanResult.builder()
                        .candidates(Collections.<SecurityAgentCandidate>emptyList())
                        .jobs(Collections.singletonList(SecurityAgentVerifyJob.builder()
                                .id(72L)
                                .fingerprint("agent|fp")
                                .status(SecurityAgentVerificationStatus.VERIFIED.value())
                                .build()))
                        .verifiedCount(1)
                        .capabilityGaps(Collections.<String>emptyList())
                        .build());

        SecurityAgentVerifyJobRecord returned = service.retryVerifyJob(7L, 71L);

        assertEquals(Long.valueOf(72L), returned.getId());
        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), returned.getStatus());
        verify(verificationPlanner).verify(any(SecurityAgentAnalysisContext.class), any(List.class));
    }

    private Project project(Long id) {
        Project project = new Project();
        project.setId(id);
        return project;
    }

    private SecurityAgentVerifyJobRecord verifyJob(Long id, Long runId, String fingerprint) {
        SecurityAgentVerifyJobRecord job = new SecurityAgentVerifyJobRecord();
        job.setId(id);
        job.setRunId(runId);
        job.setProjectId(7L);
        job.setAuditTaskId(9L);
        job.setFingerprint(fingerprint);
        job.setModule(SecurityAgentModules.AUTHZ);
        job.setRuleKey("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED");
        job.setQueryKey("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED.STATIC_V0");
        job.setQueryVersion("2026.07.v0");
        job.setStatus(SecurityAgentVerificationStatus.INCONCLUSIVE.value());
        return job;
    }

    private SecurityAgentCandidate candidate(String module, String ruleKey, String fingerprint, Double confidence) {
        return SecurityAgentCandidate.builder()
                .module(module)
                .ruleKey(ruleKey)
                .fingerprint(fingerprint)
                .title(ruleKey)
                .severity("HIGH")
                .filePath("src/main/resources/application.yml")
                .lineNumber(12)
                .confidence(confidence)
                .verificationStatus("static")
                .description("desc")
                .recommendation("fix")
                .evidenceJson("{}")
                .build();
    }

    private static class FixedAnalyzer implements SecurityAgentAnalyzer {
        private final String module;
        private final List<SecurityAgentCandidate> candidates;

        private FixedAnalyzer(String module, List<SecurityAgentCandidate> candidates) {
            this.module = module;
            this.candidates = candidates;
        }

        @Override
        public String module() {
            return module;
        }

        @Override
        public List<SecurityAgentCandidate> analyze(SecurityAgentAnalysisContext context) {
            return candidates;
        }
    }
}
