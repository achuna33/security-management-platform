package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditPatrolJobV2ViewService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolDeepAuditService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolJobService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolSettingsService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * TODO-228 / W4-2（INV-P9）：续跑接口——配额暂停的批次可续跑；非暂停批次 409、不存在 404，
 * 错误带稳定原因码供前端提示。
 */
@ExtendWith(MockitoExtension.class)
class EntryPatrolResumeControllerTest {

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
    void 续跑暂停的批次_返回新作业编号与来源批次() throws Exception {
        when(entryPatrolJobService.resume(153L))
                .thenReturn(new EntryPatrolJobService.PatrolJobStartResult(154L, null));

        mockMvc.perform(post("/api/ai-audit/entry-patrol/jobs/153/resume"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.jobId").value(154))
                .andExpect(jsonPath("$.resumedFromJobId").value(153));
    }

    @Test
    void 非暂停的批次不能续跑_返回冲突与原因码() throws Exception {
        when(entryPatrolJobService.resume(153L)).thenThrow(new IllegalStateException("JOB_NOT_PAUSABLE: success"));

        mockMvc.perform(post("/api/ai-audit/entry-patrol/jobs/153/resume"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("JOB_NOT_PAUSABLE"));
    }

    @Test
    void 批次不存在_返回未找到() throws Exception {
        when(entryPatrolJobService.resume(404L)).thenThrow(new IllegalArgumentException("JOB_NOT_FOUND: 404"));

        mockMvc.perform(post("/api/ai-audit/entry-patrol/jobs/404/resume"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("JOB_NOT_FOUND"));
    }
}
