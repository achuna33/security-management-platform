package com.codeaudit.code_audit_backend.audit.knowledge;

import com.codeaudit.code_audit_backend.audit.ai.AuditTargetGrouper;
import com.codeaudit.code_audit_backend.audit.ai.CallChainCodeExtractor;
import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditOrchestrator;
import com.codeaudit.code_audit_backend.audit.ai.PathVerdictDeriver;
import com.codeaudit.code_audit_backend.audit.ai.VulnerabilityAuditPathService;
import com.codeaudit.code_audit_backend.audit.ai.codestore.ContentBlobStoreFactory;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolJobService;
import com.codeaudit.code_audit_backend.audit.report.AuditReportRepository;
import com.codeaudit.code_audit_backend.audit.report.RagKnowledgeBaseService;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.repository.AiChatSessionRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreImportStateRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreMethodBlockRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreSourceFileRepository;
import com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository;
import com.codeaudit.code_audit_backend.repository.ProjectKnowledgeRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentFindingRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentRunRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentVerificationResultRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentVerifyJobRepository;
import com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.ProjectDeletionCleanupService;
import com.codeaudit.code_audit_backend.service.UploadStorageCleanupService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 触发与收尾接线（方案 §4.4）：批末 / 巡检末的触发决策、操作人透传、token 透传、删除项目清理知识行。
 * 批次与巡检的完整执行链路依赖几十个协作者，这里只验证收尾处的触发决策；
 * 两条路径（批次全部完成 / 计划门禁未过）都调用同一个入口。
 */
class KnowledgeWiringTest {

    @Test
    void batchEndTriggersDistillWithOperatorWhenDefectsWereAudited() {
        ProjectKnowledgeDistillService distill = mock(ProjectKnowledgeDistillService.class);
        HitDefectAuditOrchestrator orchestrator = orchestrator(distill);
        ReflectionTestUtils.invokeMethod(orchestrator, "triggerKnowledgeDistill", 72L, "alice", 3);
        verify(distill).triggerAsync(72L, "alice");
    }

    @Test
    void batchEndSkipsDistillWhenNothingWasAudited() {
        ProjectKnowledgeDistillService distill = mock(ProjectKnowledgeDistillService.class);
        HitDefectAuditOrchestrator orchestrator = orchestrator(distill);
        ReflectionTestUtils.invokeMethod(orchestrator, "triggerKnowledgeDistill", 72L, "alice", 0);
        verify(distill, never()).triggerAsync(anyLong(), anyString());
    }

    @Test
    void batchEndSwallowsDistillDispatchFailure() {
        ProjectKnowledgeDistillService distill = mock(ProjectKnowledgeDistillService.class);
        doThrow(new RuntimeException("executor down")).when(distill).triggerAsync(anyLong(), anyString());
        HitDefectAuditOrchestrator orchestrator = orchestrator(distill);
        // 蒸馏是加速器不是依赖：派发失败不阻塞批次收尾
        assertDoesNotThrow(() ->
                ReflectionTestUtils.invokeMethod(orchestrator, "triggerKnowledgeDistill", 72L, "alice", 3));
        // 未装配蒸馏服务（分离部署）：零行为
        assertDoesNotThrow(() ->
                ReflectionTestUtils.invokeMethod(orchestrator(null), "triggerKnowledgeDistill", 72L, "alice", 3));
    }

    @Test
    void patrolEndTriggersOnlyForSuccessfullyFinishedJobs() {
        ProjectKnowledgeDistillService distill = mock(ProjectKnowledgeDistillService.class);
        EntryPatrolJobRepository jobRepository = mock(EntryPatrolJobRepository.class);
        EntryPatrolJobService patrol = new EntryPatrolJobService(
                jobRepository, null, null, null, null, null, null, null, null);
        ReflectionTestUtils.setField(patrol, "projectKnowledgeDistillService", distill);

        for (EntryPatrolJob.JobStatus status : new EntryPatrolJob.JobStatus[]{
                EntryPatrolJob.JobStatus.success, EntryPatrolJob.JobStatus.partial}) {
            when(jobRepository.findById(5L)).thenReturn(Optional.of(job(status)));
            ReflectionTestUtils.invokeMethod(patrol, "triggerKnowledgeDistill", 5L, 72L, "bob");
        }
        verify(distill, org.mockito.Mockito.times(2)).triggerAsync(72L, "bob");

        // 失败、取消、暂停的批次不是终态结论：不触发
        for (EntryPatrolJob.JobStatus status : new EntryPatrolJob.JobStatus[]{
                EntryPatrolJob.JobStatus.failed, EntryPatrolJob.JobStatus.cancelled, EntryPatrolJob.JobStatus.paused}) {
            when(jobRepository.findById(5L)).thenReturn(Optional.of(job(status)));
            ReflectionTestUtils.invokeMethod(patrol, "triggerKnowledgeDistill", 5L, 72L, "bob");
        }
        when(jobRepository.findById(5L)).thenReturn(Optional.<EntryPatrolJob>empty());
        ReflectionTestUtils.invokeMethod(patrol, "triggerKnowledgeDistill", 5L, 72L, "bob");
        verify(distill, org.mockito.Mockito.times(2)).triggerAsync(anyLong(), anyString());
    }

    @Test
    void patrolEndSwallowsDispatchFailureAndWorksWithoutDistillService() {
        EntryPatrolJobRepository jobRepository = mock(EntryPatrolJobRepository.class);
        when(jobRepository.findById(5L)).thenReturn(Optional.of(job(EntryPatrolJob.JobStatus.success)));
        ProjectKnowledgeDistillService distill = mock(ProjectKnowledgeDistillService.class);
        doThrow(new RuntimeException("executor down")).when(distill).triggerAsync(anyLong(), anyString());
        EntryPatrolJobService patrol = new EntryPatrolJobService(
                jobRepository, null, null, null, null, null, null, null, null);
        ReflectionTestUtils.setField(patrol, "projectKnowledgeDistillService", distill);
        assertDoesNotThrow(() ->
                ReflectionTestUtils.invokeMethod(patrol, "triggerKnowledgeDistill", 5L, 72L, "bob"));
        assertDoesNotThrow(() ->
                ReflectionTestUtils.invokeMethod(new EntryPatrolJobService(
                        jobRepository, null, null, null, null, null, null, null, null),
                        "triggerKnowledgeDistill", 5L, 72L, "bob"));
    }

    @Test
    void deletingProjectRemovesKnowledgeRows() {
        ProjectKnowledgeRepository knowledgeRepository = mock(ProjectKnowledgeRepository.class);
        UploadStorageCleanupService storage = mock(UploadStorageCleanupService.class);
        AiChatSessionRepository chatSessions = mock(AiChatSessionRepository.class);
        AuditReportRepository reports = mock(AuditReportRepository.class);
        ProjectDeletionCleanupService cleanup = new ProjectDeletionCleanupService(
                mock(RagKnowledgeBaseService.class), storage, chatSessions,
                mock(AiAuditBatchJobRepository.class), reports, mock(CPGParserEngine.class),
                mock(AiAuditRuntimeCacheService.class), mock(SecurityAgentFindingRepository.class),
                mock(SecurityAgentRunRepository.class), mock(SecurityAgentVerifyJobRepository.class),
                mock(SecurityAgentVerificationResultRepository.class), mock(CodeStoreSourceFileRepository.class),
                mock(CodeStoreMethodBlockRepository.class), mock(CodeStoreImportStateRepository.class),
                mock(ContentBlobStoreFactory.class));
        ReflectionTestUtils.setField(cleanup, "projectKnowledgeRepository", knowledgeRepository);
        // 其他子步骤失败不阻断：知识行照样清理
        doThrow(new RuntimeException("neo4j down")).when(reports).deleteByProjectId(7L);

        cleanup.purgeProjectArtifacts(7L);

        verify(storage).purgeProjectStorage(7L);
        verify(knowledgeRepository).deleteByProjectId(7L);
        // 知识行清理失败同样只记日志
        doThrow(new RuntimeException("db down")).when(knowledgeRepository).deleteByProjectId(8L);
        assertDoesNotThrow(() -> cleanup.purgeProjectArtifacts(8L));
        // 未装配（分离部署）：跳过
        assertDoesNotThrow(() -> new ProjectDeletionCleanupService(
                mock(RagKnowledgeBaseService.class), mock(UploadStorageCleanupService.class),
                mock(AiChatSessionRepository.class), mock(AiAuditBatchJobRepository.class),
                mock(AuditReportRepository.class), mock(CPGParserEngine.class),
                mock(AiAuditRuntimeCacheService.class), mock(SecurityAgentFindingRepository.class),
                mock(SecurityAgentRunRepository.class), mock(SecurityAgentVerifyJobRepository.class),
                mock(SecurityAgentVerificationResultRepository.class), mock(CodeStoreSourceFileRepository.class),
                mock(CodeStoreMethodBlockRepository.class), mock(CodeStoreImportStateRepository.class),
                mock(ContentBlobStoreFactory.class)).purgeProjectArtifacts(7L));
    }

    @Test
    void singleShotOutcomeCarriesTokenUsage() {
        SkillEngineInvoker.EngineStreamOutcome source = new SkillEngineInvoker.EngineStreamOutcome();
        source.setFullAnswer("{\"facts\":[]}");
        source.setModel("glm-4.5");
        source.setPromptTokens(11277L);
        source.setCompletionTokens(16191L);
        NativeAgentOutcome outcome = NativeAgentOutcome.from(source);
        // 单发路径同样透传用量：不透传时蒸馏事件 token 恒为 0
        assertEquals(11277L, outcome.getTokensIn());
        assertEquals(16191L, outcome.getTokensOut());
        assertEquals(1, outcome.getLlmCalls());
        assertEquals("glm-4.5", outcome.getModel());
        // provider 未返回用量 → 0，而不是 NPE
        SkillEngineInvoker.EngineStreamOutcome noUsage = new SkillEngineInvoker.EngineStreamOutcome();
        noUsage.setFullAnswer("{}");
        assertEquals(0L, NativeAgentOutcome.from(noUsage).getTokensIn());
        assertEquals(0L, NativeAgentOutcome.from(noUsage).getTokensOut());
    }

    private static HitDefectAuditOrchestrator orchestrator(ProjectKnowledgeDistillService distill) {
        VulnerabilityService vulnerabilityService = mock(VulnerabilityService.class);
        ProjectConfigService projectConfigService = mock(ProjectConfigService.class);
        VulnerabilityAuditPathService pathService = mock(VulnerabilityAuditPathService.class);
        CallChainCodeExtractor extractor = new CallChainCodeExtractor();
        AuditTargetGrouper grouper = new AuditTargetGrouper(extractor);
        HitDefectAuditOrchestrator orchestrator = new HitDefectAuditOrchestrator(
                vulnerabilityService, projectConfigService, extractor,
                null, null, null, null, null, null, null, null, null, null,
                pathService, grouper, new PathVerdictDeriver(pathService),
                null, null, null, null, null, null, null, null, null, null, null);
        ReflectionTestUtils.setField(orchestrator, "projectKnowledgeDistillService", distill);
        return orchestrator;
    }

    private static EntryPatrolJob job(EntryPatrolJob.JobStatus status) {
        EntryPatrolJob job = new EntryPatrolJob();
        job.setId(5L);
        job.setProjectId(72L);
        job.setStatus(status);
        return job;
    }
}
