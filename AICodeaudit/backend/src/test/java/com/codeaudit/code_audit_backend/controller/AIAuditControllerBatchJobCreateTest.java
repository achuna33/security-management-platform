package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditBatchJobService;
import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditOrchestrator;
import com.codeaudit.code_audit_backend.audit.ai.NativeAgentReadinessService;
import com.codeaudit.code_audit_backend.audit.ai.VulnerabilityAuditPathService;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRuntime;
import com.codeaudit.code_audit_backend.audit.ai.rag.LocalRagIndexService;
import com.codeaudit.code_audit_backend.audit.ai.skill.ChatSkillPromptEnricher;
import com.codeaudit.code_audit_backend.audit.ai.skill.ChatSkillScanIngestService;
import com.codeaudit.code_audit_backend.model.AiAuditBatchJob;
import com.codeaudit.code_audit_backend.repository.AiAuditBatchJobRepository;
import com.codeaudit.code_audit_backend.repository.AiChatMessageRepository;
import com.codeaudit.code_audit_backend.repository.AiChatSessionRepository;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.scan.incremental.ProjectScanModeService;
import com.codeaudit.code_audit_backend.security.CurrentUserResolver;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRegistryCompatService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * POST /api/ai-audit/hit-defects/jobs 的发起防重接线：{@code attachIfActive=true} 走项目级互斥发起，
 * 复用进行中批次时回传该批次、attached=true，且 mode 如实回报被复用批次的口径；
 * 不带该参数保持原语义（总是新建，供需要专属批次承载 SSE 流的调用方使用）。
 */
@ExtendWith(MockitoExtension.class)
class AIAuditControllerBatchJobCreateTest {

    @Mock
    private AiAuditBatchJobService aiAuditBatchJobService;

    private AIAuditController controller;
    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        controller = new AIAuditController(
                mock(CurrentUserResolver.class),
                mock(NativeAgentRuntime.class),
                mock(EnvVariableRepository.class),
                mock(AiChatSessionRepository.class),
                mock(AiChatMessageRepository.class),
                mock(AiChatSessionService.class),
                mock(ProjectRepository.class),
                mock(HitDefectAuditOrchestrator.class),
                aiAuditBatchJobService,
                mock(AiAuditBatchJobRepository.class),
                mock(EntryPatrolJobRepository.class),
                mock(NativeAgentReadinessService.class),
                new AiAuditRuntimeCacheService(),
                mock(AiAuditLogService.class),
                mock(ChatSkillPromptEnricher.class),
                mock(ChatSkillScanIngestService.class),
                mock(com.codeaudit.code_audit_backend.audit.ai.ChatAgentCancelRegistry.class),
                mock(VulnerabilityAuditPathService.class),
                mock(VulnerabilityService.class),
                new ObjectMapper(),
                mock(ProjectConfigService.class),
                mock(ProjectScanModeService.class),
                mock(AiModelRegistryCompatService.class),
                mock(LocalRagIndexService.class));
        mockMvc = MockMvcBuilders.standaloneSetup(controller).build();
    }

    @AfterEach
    void tearDown() {
        controller.shutdownExecutors();
    }

    private static AiAuditBatchJob runningJob(long id, boolean force) {
        AiAuditBatchJob job = new AiAuditBatchJob();
        job.setId(id);
        job.setProjectId(68L);
        job.setStatus(AiAuditBatchJob.JobStatus.running);
        job.setOptionsJson("{\"skipAudited\":false,\"force\":" + force + ",\"trigger\":\"auto-fallback\"}");
        return job;
    }

    @Test
    void 带attachIfActive_复用进行中批次_回传该批次且mode如实为增量() throws Exception {
        // 请求的是全量重审，但项目已有自动派发的增量批次在跑：不新建，mode 不得回报成 full
        when(aiAuditBatchJobService.createAndStartOrAttach(68L, false, true, 0, null))
                .thenReturn(AiAuditBatchJobService.BatchJobStartResult.attached(runningJob(226L, false), 4067L));

        mockMvc.perform(post("/api/ai-audit/hit-defects/jobs")
                        .param("projectId", "68")
                        .param("skipAudited", "false").param("force", "true")
                        .param("attachIfActive", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.jobId").value(226))
                .andExpect(jsonPath("$.sessionId").value(4067))
                .andExpect(jsonPath("$.status").value("running"))
                .andExpect(jsonPath("$.attached").value(true))
                .andExpect(jsonPath("$.mode").value("increment"));

        verify(aiAuditBatchJobService, never())
                .createAndStart(anyLong(), anyBoolean(), anyBoolean(), anyInt(), any());
    }

    @Test
    void 带attachIfActive_无进行中批次_新建并按请求口径回报mode() throws Exception {
        when(aiAuditBatchJobService.createAndStartOrAttach(68L, false, true, 0, null))
                .thenReturn(new AiAuditBatchJobService.BatchJobStartResult(227L, 4070L));

        mockMvc.perform(post("/api/ai-audit/hit-defects/jobs")
                        .param("projectId", "68")
                        .param("skipAudited", "false").param("force", "true")
                        .param("attachIfActive", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.jobId").value(227))
                .andExpect(jsonPath("$.sessionId").value(4070))
                .andExpect(jsonPath("$.attached").value(false))
                .andExpect(jsonPath("$.mode").value("full"));
    }

    @Test
    void 不带attachIfActive_保持原语义总是新建() throws Exception {
        // 审计抽屉按缺陷审计：需要一个专属批次承载后续 SSE 流，不得被并入别的批次
        when(aiAuditBatchJobService.createAndStart(68L, true, false, 0, null))
                .thenReturn(new AiAuditBatchJobService.BatchJobStartResult(227L, 4070L));

        mockMvc.perform(post("/api/ai-audit/hit-defects/jobs")
                        .param("projectId", "68")
                        .param("skipAudited", "true").param("force", "false"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.jobId").value(227))
                .andExpect(jsonPath("$.sessionId").value(4070))
                .andExpect(jsonPath("$.attached").value(false))
                .andExpect(jsonPath("$.mode").value("increment"));

        verify(aiAuditBatchJobService, never())
                .createAndStartOrAttach(anyLong(), anyBoolean(), anyBoolean(), anyInt(), any());
    }
}
