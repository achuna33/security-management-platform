package com.codeaudit.verifier.service;

import com.codeaudit.verifier.analysis.SourceReader;
import com.codeaudit.verifier.model.CandidateDto;
import com.codeaudit.verifier.model.VerificationHandle;
import com.codeaudit.verifier.model.VerificationRunStatus;
import com.codeaudit.verifier.model.VerifyRequest;
import com.codeaudit.verifier.model.VerifyResult;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

class VerificationRunStoreTest {

    private VerificationRunStore store;

    @AfterEach
    void tearDown() {
        if (store != null) {
            store.shutdown();
        }
    }

    @Test
    void submitsAndCompletesVerificationRun() throws Exception {
        store = new VerificationRunStore(new SlowVerificationExecutor(0));
        VerifyRequest request = request();
        Path artifact = Files.createTempFile("security-agent-verifier-", ".zip");
        request.setArtifactPath(artifact.toString());

        VerificationHandle handle = store.submit(request);
        assertNotNull(handle.getRunId());

        VerificationRunStatus status = awaitCompleted(handle.getRunId());
        assertEquals("COMPLETED", status.getState());
        assertEquals("COMPLETED", status.getStage());
        assertNull(status.getWorkspacePath());

        VerifyResult result = store.result(handle.getRunId());
        assertNotNull(result);
        assertEquals("VERIFIED", result.getStatus());
    }

    @Test
    void cancelsPendingVerificationRun() throws Exception {
        store = new VerificationRunStore(new SlowVerificationExecutor(1500));
        VerifyRequest request = request();
        Path artifact = Files.createTempFile("security-agent-verifier-", ".zip");
        request.setArtifactPath(artifact.toString());

        VerificationHandle handle = store.submit(request);
        store.cancel(handle.getRunId());

        VerificationRunStatus status = awaitTerminal(handle.getRunId());
        assertEquals("CANCELLED", status.getState());
        assertEquals("CANCELLED", status.getStage());
        assertNull(status.getWorkspacePath());
        assertNull(store.result(handle.getRunId()));
    }

    private VerificationRunStatus awaitCompleted(String runId) throws Exception {
        return awaitTerminal(runId);
    }

    private VerificationRunStatus awaitTerminal(String runId) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        VerificationRunStatus status = null;
        while (System.nanoTime() < deadline) {
            status = store.status(runId);
            if ("COMPLETED".equals(status.getState())
                    || "CANCELLED".equals(status.getState())
                    || "FAILED".equals(status.getState())) {
                return status;
            }
            Thread.sleep(50L);
        }
        throw new AssertionError("verification run did not finish in time: " + runId
                + ", lastState=" + (status != null ? status.getState() : null));
    }

    private VerifyRequest request() {
        CandidateDto candidate = new CandidateDto();
        candidate.setModule("CRYPTO_PRIVACY");
        candidate.setRuleKey("PRIVACY_MASKING_NOOP");
        candidate.setRuleVersion("2026.07.1");
        candidate.setFingerprint("worker|test");
        candidate.setFilePath("src/demo/MaskService.java");
        candidate.setLineNumber(3);
        candidate.setEvidenceLevel("E1");
        VerifyRequest request = new VerifyRequest();
        request.setProjectId(7L);
        request.setRunId(9L);
        request.setAuditTaskId(11L);
        request.setCandidate(candidate);
        return request;
    }

    private static final class SlowVerificationExecutor extends VerificationExecutor {
        private final long sleepMs;

        private SlowVerificationExecutor(long sleepMs) {
            super(new SourceReader());
            this.sleepMs = sleepMs;
        }

        @Override
        VerifyResult verifyInWorkspace(VerifyRequest request, Path workspace) throws Exception {
            if (sleepMs > 0) {
                Thread.sleep(sleepMs);
            }
            VerifyResult result = new VerifyResult();
            result.setStatus("VERIFIED");
            result.setReasonCode("TEST_OK");
            return result;
        }
    }
}
