package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.agent.SecurityAgentRunService;
import com.codeaudit.code_audit_backend.exception.GlobalExceptionHandler;
import com.codeaudit.code_audit_backend.model.SecurityAgentVerificationResultRecord;
import com.codeaudit.code_audit_backend.model.SecurityAgentVerifyJobRecord;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Collections;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@ExtendWith(MockitoExtension.class)
class ProjectSecurityAgentControllerTest {

    @Mock
    private SecurityAgentRunService runService;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders
                .standaloneSetup(new ProjectSecurityAgentController(runService))
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
    }

    @Test
    void listVerifyJobsReturnsRunScopedJobs() throws Exception {
        SecurityAgentVerifyJobRecord job = verifyJob(71L, 31L, 7L, "AUTHZ", "fp-authz");
        when(runService.listVerifyJobs(7L, 31L)).thenReturn(Collections.singletonList(job));

        mockMvc.perform(get("/api/projects/7/security-agent/runs/31/verify-jobs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(71))
                .andExpect(jsonPath("$[0].runId").value(31))
                .andExpect(jsonPath("$[0].projectId").value(7))
                .andExpect(jsonPath("$[0].queryKey").value("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED.STATIC_V0"))
                .andExpect(jsonPath("$[0].status").value("VERIFIED"));

        verify(runService).listVerifyJobs(7L, 31L);
    }

    @Test
    void getVerifyJobReturnsProjectScopedJob() throws Exception {
        SecurityAgentVerifyJobRecord job = verifyJob(71L, 31L, 7L, "AUTHZ", "fp-authz");
        when(runService.getVerifyJob(7L, 71L)).thenReturn(job);

        mockMvc.perform(get("/api/projects/7/security-agent/verify-jobs/71"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(71))
                .andExpect(jsonPath("$.fingerprint").value("fp-authz"))
                .andExpect(jsonPath("$.ruleKey").value("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED"));

        verify(runService).getVerifyJob(7L, 71L);
    }

    @Test
    void listVerifyResultsReturnsJobResults() throws Exception {
        SecurityAgentVerificationResultRecord result = verifyResult(101L, 71L, 31L, 7L, "fp-authz");
        when(runService.listVerifyResults(7L, 71L)).thenReturn(Collections.singletonList(result));

        mockMvc.perform(get("/api/projects/7/security-agent/verify-jobs/71/results"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(101))
                .andExpect(jsonPath("$[0].jobId").value(71))
                .andExpect(jsonPath("$[0].status").value("VERIFIED"))
                .andExpect(jsonPath("$[0].reasonCode").value("OBJECT_SCOPE_CHECK_MISSING"));

        verify(runService).listVerifyResults(7L, 71L);
    }

    @Test
    void retryVerifyJobReturnsNewJob() throws Exception {
        SecurityAgentVerifyJobRecord retried = verifyJob(72L, 31L, 7L, "AUTHZ", "fp-authz");
        retried.setAttemptCount(1);
        when(runService.retryVerifyJob(7L, 71L)).thenReturn(retried);

        mockMvc.perform(post("/api/projects/7/security-agent/verify-jobs/71/retry"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(72))
                .andExpect(jsonPath("$.attemptCount").value(1))
                .andExpect(jsonPath("$.fingerprint").value("fp-authz"));

        verify(runService).retryVerifyJob(7L, 71L);
    }

    private SecurityAgentVerifyJobRecord verifyJob(Long id,
                                                   Long runId,
                                                   Long projectId,
                                                   String module,
                                                   String fingerprint) {
        SecurityAgentVerifyJobRecord job = new SecurityAgentVerifyJobRecord();
        job.setId(id);
        job.setRunId(runId);
        job.setProjectId(projectId);
        job.setAuditTaskId(9L);
        job.setFingerprint(fingerprint);
        job.setModule(module);
        job.setRuleKey("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED");
        job.setRuleVersion("2026.07.1");
        job.setQueryKey("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED.STATIC_V0");
        job.setQueryVersion("2026.07.1");
        job.setFilePath("src/main/java/demo/OrderController.java");
        job.setLineNumber(42);
        job.setStatus("VERIFIED");
        job.setAttemptCount(0);
        return job;
    }

    private SecurityAgentVerificationResultRecord verifyResult(Long id,
                                                               Long jobId,
                                                               Long runId,
                                                               Long projectId,
                                                               String fingerprint) {
        SecurityAgentVerificationResultRecord result = new SecurityAgentVerificationResultRecord();
        result.setId(id);
        result.setJobId(jobId);
        result.setRunId(runId);
        result.setProjectId(projectId);
        result.setAuditTaskId(9L);
        result.setFingerprint(fingerprint);
        result.setQueryKey("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED.STATIC_V0");
        result.setQueryVersion("2026.07.1");
        result.setStatus("VERIFIED");
        result.setEvidenceLevel("E3");
        result.setReasonCode("OBJECT_SCOPE_CHECK_MISSING");
        result.setReason("No owner or tenant scope guard found before repository sink.");
        return result;
    }
}
