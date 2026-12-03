package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditPatrolJobV2ViewService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolDeepAuditService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolJobService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolSettingsService;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 手动发起入口巡检：{@code attachIfActive=true}（AI 审计工作台「发起批量审计」的并行巡检）走
 * 项目级互斥发起，已有进行中批次时回传该批次与 attached=true；不带该参数保持原语义（总是新建）。
 */
@ExtendWith(MockitoExtension.class)
class EntryPatrolStartControllerTest {

    @Mock private EntryPatrolJobService entryPatrolJobService;
    @Mock private EntryPatrolDeepAuditService entryPatrolDeepAuditService;
    @Mock private EntryPatrolSettingsService entryPatrolSettingsService;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        EntryPatrolController controller = new EntryPatrolController(entryPatrolJobService,
                entryPatrolDeepAuditService, entryPatrolSettingsService);
        ReflectionTestUtils.setField(controller, "v2Views", null);
        mockMvc = MockMvcBuilders.standaloneSetup(controller).build();
    }

    @Test
    void 带attachIfActive_走互斥发起_已有批次时回传该批次与复用标记() throws Exception {
        EntryPatrolJob running = new EntryPatrolJob();
        running.setId(174L);
        running.setStatus(EntryPatrolJob.JobStatus.running);
        when(entryPatrolJobService.createAndStartOrAttach(68L, null, null, null, false))
                .thenReturn(EntryPatrolJobService.PatrolJobStartResult.attached(running, 4068L));

        mockMvc.perform(post("/api/ai-audit/entry-patrol/jobs")
                        .param("projectId", "68").param("attachIfActive", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.jobId").value(174))
                .andExpect(jsonPath("$.chatSessionId").value(4068))
                .andExpect(jsonPath("$.attached").value(true));

        verify(entryPatrolJobService, never()).createAndStart(anyLong(), any(), any(), any());
        verify(entryPatrolJobService, never()).createAndStart(anyLong(), any(), any(), any(), anyBoolean());
    }

    @Test
    void 不带attachIfActive_保持原语义总是新建() throws Exception {
        when(entryPatrolJobService.createAndStart(68L, null, null, null))
                .thenReturn(new EntryPatrolJobService.PatrolJobStartResult(175L, null));

        mockMvc.perform(post("/api/ai-audit/entry-patrol/jobs").param("projectId", "68"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.jobId").value(175))
                .andExpect(jsonPath("$.chatSessionId").value(""))
                .andExpect(jsonPath("$.attached").value(false));

        verify(entryPatrolJobService, never()).createAndStartOrAttach(anyLong(), any(), any(), any());
        verify(entryPatrolJobService, never()).createAndStartOrAttach(anyLong(), any(), any(), any(), anyBoolean());
    }

    @Test
    void 全量重巡带attachIfActive_走互斥发起并透传full() throws Exception {
        when(entryPatrolJobService.createAndStartOrAttach(68L, null, null, null, true))
                .thenReturn(new EntryPatrolJobService.PatrolJobStartResult(176L, 4071L));

        mockMvc.perform(post("/api/ai-audit/entry-patrol/jobs")
                        .param("projectId", "68").param("full", "true").param("attachIfActive", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.jobId").value(176))
                .andExpect(jsonPath("$.chatSessionId").value(4071))
                .andExpect(jsonPath("$.attached").value(false));

        verify(entryPatrolJobService, never()).createAndStart(anyLong(), any(), any(), any(), anyBoolean());
    }
}
