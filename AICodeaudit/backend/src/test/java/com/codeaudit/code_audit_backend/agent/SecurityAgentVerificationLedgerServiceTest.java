package com.codeaudit.code_audit_backend.agent;

import com.codeaudit.code_audit_backend.model.SecurityAgentVerificationResultRecord;
import com.codeaudit.code_audit_backend.model.SecurityAgentVerifyJobRecord;
import com.codeaudit.code_audit_backend.repository.SecurityAgentVerificationResultRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentVerifyJobRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.file.Paths;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SecurityAgentVerificationLedgerServiceTest {

    @Mock
    private SecurityAgentVerifyJobRepository jobRepository;
    @Mock
    private SecurityAgentVerificationResultRepository resultRepository;

    private SecurityAgentVerificationLedgerService service;

    @BeforeEach
    void setUp() {
        service = new SecurityAgentVerificationLedgerService(jobRepository, resultRepository);
    }

    @Test
    void createsRunsAndCompletesVerifyJobWithResultSnapshot() {
        when(jobRepository.save(any(SecurityAgentVerifyJobRecord.class))).thenAnswer(invocation -> {
            SecurityAgentVerifyJobRecord job = invocation.getArgument(0);
            if (job.getId() == null) {
                job.setId(101L);
            }
            return job;
        });
        when(resultRepository.save(any(SecurityAgentVerificationResultRecord.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        SecurityAgentVerifyJobRecord planned = service.createPlannedJob(
                context(), candidate(), "AUTHZ_OBJECT_SCOPE_NOT_ENFORCED.STATIC_V0", "2026.07.v0");

        assertEquals(SecurityAgentVerificationStatus.VERIFY_PLANNED.value(), planned.getStatus());
        assertEquals(Integer.valueOf(0), planned.getAttemptCount());

        SecurityAgentVerifyJobRecord running = service.markRunning(planned);

        assertEquals(SecurityAgentVerificationStatus.VERIFY_RUNNING.value(), running.getStatus());
        assertEquals(Integer.valueOf(1), running.getAttemptCount());
        assertNotNull(running.getStartedAt());

        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("guardDominatesSink", Boolean.FALSE);
        SecurityAgentVerifyResult result = SecurityAgentVerifyResult.builder()
                .fingerprint("agent|fp")
                .queryKey("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED.STATIC_V0")
                .queryVersion("2026.07.v0")
                .status(SecurityAgentVerificationStatus.VERIFIED.value())
                .evidenceLevel(SecurityAgentEvidenceLevel.E3.value())
                .reasonCode("SERVICE_SINK_WITHOUT_RESOURCE_GUARD")
                .reason("verified")
                .facts(facts)
                .path(Collections.<Map<String, Object>>emptyList())
                .limitations(Collections.singletonList("v0"))
                .build();

        SecurityAgentVerifyJobRecord completed = service.complete(running, result);

        assertEquals(SecurityAgentVerificationStatus.VERIFIED.value(), completed.getStatus());
        assertNotNull(completed.getCompletedAt());
        ArgumentCaptor<SecurityAgentVerificationResultRecord> resultCaptor =
                ArgumentCaptor.forClass(SecurityAgentVerificationResultRecord.class);
        verify(resultRepository).save(resultCaptor.capture());
        assertEquals(Long.valueOf(101L), resultCaptor.getValue().getJobId());
        assertEquals("agent|fp", resultCaptor.getValue().getFingerprint());
        assertEquals(SecurityAgentEvidenceLevel.E3.value(), resultCaptor.getValue().getEvidenceLevel());
        assertEquals("SERVICE_SINK_WITHOUT_RESOURCE_GUARD", resultCaptor.getValue().getReasonCode());
        assertEquals("{\"guardDominatesSink\":false}", resultCaptor.getValue().getFactsJson());
    }

    @Test
    void failKeepsLastErrorAndPersistsVerifyErrorResult() {
        when(jobRepository.save(any(SecurityAgentVerifyJobRecord.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
        when(resultRepository.save(any(SecurityAgentVerificationResultRecord.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        SecurityAgentVerifyJobRecord job = verifyJob();
        SecurityAgentVerifyResult result = SecurityAgentVerifyResult.builder()
                .fingerprint("agent|fp")
                .queryKey("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED.STATIC_V0")
                .queryVersion("2026.07.v0")
                .status(SecurityAgentVerificationStatus.INCONCLUSIVE.value())
                .evidenceLevel(SecurityAgentEvidenceLevel.E1.value())
                .reasonCode("VERIFY_EXCEPTION")
                .reason("source archive parse failed")
                .facts(Collections.<String, Object>emptyMap())
                .path(Collections.<Map<String, Object>>emptyList())
                .limitations(Collections.singletonList("exception"))
                .build();

        SecurityAgentVerifyJobRecord failed = service.fail(job, result);

        assertEquals(SecurityAgentVerificationStatus.VERIFY_ERROR.value(), failed.getStatus());
        assertEquals("source archive parse failed", failed.getLastError());
        assertNotNull(failed.getCompletedAt());

        ArgumentCaptor<SecurityAgentVerificationResultRecord> resultCaptor =
                ArgumentCaptor.forClass(SecurityAgentVerificationResultRecord.class);
        verify(resultRepository).save(resultCaptor.capture());
        assertEquals(SecurityAgentVerificationStatus.VERIFY_ERROR.value(), resultCaptor.getValue().getStatus());
        assertEquals("VERIFY_EXCEPTION", resultCaptor.getValue().getReasonCode());
        assertEquals("source archive parse failed", resultCaptor.getValue().getReason());
    }

    private SecurityAgentAnalysisContext context() {
        return SecurityAgentAnalysisContext.builder()
                .runId(31L)
                .projectId(7L)
                .auditTaskId(9L)
                .artifactPath(Paths.get("sample.zip"))
                .artifactSha256("abc")
                .build();
    }

    private SecurityAgentCandidate candidate() {
        return SecurityAgentCandidate.builder()
                .module(SecurityAgentModules.AUTHZ)
                .ruleKey("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED")
                .ruleVersion("2026.07.1")
                .fingerprint("agent|fp")
                .filePath("src/demo/ProjectController.java")
                .lineNumber(8)
                .evidenceLevel(SecurityAgentEvidenceLevel.E1.value())
                .verificationStatus(SecurityAgentVerificationStatus.STATIC_DETECTED.value())
                .build();
    }

    private SecurityAgentVerifyJobRecord verifyJob() {
        SecurityAgentVerifyJobRecord job = new SecurityAgentVerifyJobRecord();
        job.setId(101L);
        job.setRunId(31L);
        job.setProjectId(7L);
        job.setAuditTaskId(9L);
        job.setFingerprint("agent|fp");
        job.setModule(SecurityAgentModules.AUTHZ);
        job.setRuleKey("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED");
        job.setRuleVersion("2026.07.1");
        job.setQueryKey("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED.STATIC_V0");
        job.setQueryVersion("2026.07.v0");
        job.setStatus(SecurityAgentVerificationStatus.VERIFY_RUNNING.value());
        job.setAttemptCount(1);
        return job;
    }
}
