package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditBatchJobService;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.audit.ai.ChatAgentCancelRegistry;
import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditOptions;
import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditOrchestrator;
import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditProgressReporter;
import com.codeaudit.code_audit_backend.audit.ai.NativeAgentReadinessService;
import com.codeaudit.code_audit_backend.audit.ai.VulnerabilityAuditPathService;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRuntime;
import com.codeaudit.code_audit_backend.audit.ai.rag.LocalRagIndexService;
import com.codeaudit.code_audit_backend.audit.ai.skill.ChatSkillPromptEnricher;
import com.codeaudit.code_audit_backend.audit.ai.skill.ChatSkillScanIngestService;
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
import com.codeaudit.code_audit_backend.utils.LogUtils;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Collections;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * GET /api/ai-audit/hit-defects（流式批量审计）在请求线程上发起、在控制器自己的线程池上执行：
 * 整批事件的操作人都取自 {@link LogUtils#resolveUsername()}，发起人必须在提交任务时带到执行线程，
 * 否则除了控制器自己记的 {@code HIT_DEFECTS_SSE}，批次开始 / 逐条审计 / 发布等事件全部记成 anonymous。
 * 作业批次那一侧的同类用例见 {@code AiAuditBatchJobOperatorTest}。
 */
@ExtendWith(MockitoExtension.class)
class AIAuditControllerSseBatchOperatorTest {

    @Mock
    private HitDefectAuditOrchestrator hitDefectAuditOrchestrator;
    @Mock
    private AiAuditLogService aiAuditLogService;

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
                hitDefectAuditOrchestrator,
                mock(AiAuditBatchJobService.class),
                mock(AiAuditBatchJobRepository.class),
                mock(EntryPatrolJobRepository.class),
                mock(NativeAgentReadinessService.class),
                new AiAuditRuntimeCacheService(),
                aiAuditLogService,
                mock(ChatSkillPromptEnricher.class),
                mock(ChatSkillScanIngestService.class),
                mock(ChatAgentCancelRegistry.class),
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
        SecurityContextHolder.clearContext();
    }

    @Test
    void batchThreadActsAsTheOperatorWhoStartedTheStream() throws Exception {
        loginAs("alice");
        AtomicReference<String> seenInsideBatch = new AtomicReference<String>();
        doAnswer(inv -> {
            seenInsideBatch.set(LogUtils.resolveUsername());
            return null;
        }).when(hitDefectAuditOrchestrator).auditBatch(any(HitDefectAuditOptions.class),
                any(HitDefectAuditProgressReporter.class));

        mockMvc.perform(get("/api/ai-audit/hit-defects")
                        .param("projectId", "68")
                        .param("defectIds", "5"))
                .andExpect(status().isOk());

        verify(hitDefectAuditOrchestrator, timeout(2000))
                .auditBatch(any(HitDefectAuditOptions.class), any(HitDefectAuditProgressReporter.class));
        assertEquals("alice", seenInsideBatch.get());
        // 发起线程上的登录态照旧
        assertEquals("alice", LogUtils.resolveUsername());
    }

    @Test
    void streamStartedWithoutLoginStaysAnonymous() throws Exception {
        // 没有登录态的调用不该凭空出现操作人
        AtomicReference<String> seenInsideBatch = new AtomicReference<String>();
        doAnswer(inv -> {
            seenInsideBatch.set(LogUtils.resolveUsername());
            return null;
        }).when(hitDefectAuditOrchestrator).auditBatch(any(HitDefectAuditOptions.class),
                any(HitDefectAuditProgressReporter.class));

        mockMvc.perform(get("/api/ai-audit/hit-defects")
                        .param("projectId", "68")
                        .param("defectIds", "5"))
                .andExpect(status().isOk());

        verify(hitDefectAuditOrchestrator, timeout(2000))
                .auditBatch(any(HitDefectAuditOptions.class), any(HitDefectAuditProgressReporter.class));
        assertEquals("anonymous", seenInsideBatch.get());
    }

    @Test
    void theControllersOwnEventStillCarriesTheOperator() throws Exception {
        // HIT_DEFECTS_SSE 在请求线程上记录、显式带操作人；带上批次之后两条口径要一致
        loginAs("alice");
        mockMvc.perform(get("/api/ai-audit/hit-defects")
                        .param("projectId", "68")
                        .param("defectIds", "5"))
                .andExpect(status().isOk());

        verify(aiAuditLogService).record(argThat(record -> record != null
                && AiAuditLogEventType.HIT_DEFECTS_SSE.equals(record.getEventType())
                && "alice".equals(record.getOperatorUsername())));
    }

    private static void loginAs(String username) {
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(username, "n/a", Collections.emptyList()));
    }
}
