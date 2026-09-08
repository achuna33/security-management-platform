package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.scan.ArtifactScanLimitExceededException;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.concurrent.ExecutionException;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditTaskProcessorLimitFailureTest {

    @Test
    void artifactLimitFailuresAreNotRetryableThroughWrappedCauses() {
        Throwable failure = new ExecutionException(
                new IOException("artifact detector entry exceeds max size: 52428800"));

        assertTrue(AuditTaskProcessor.isNonRetryableArtifactLimitFailure(failure));
    }

    @Test
    void unrelatedIoFailuresRemainRetryable() {
        assertFalse(AuditTaskProcessor.isNonRetryableArtifactLimitFailure(
                new IOException("connection reset")));
    }

    @Test
    void typedArtifactLimitFailuresAreNotRetryable() {
        assertTrue(AuditTaskProcessor.isNonRetryableArtifactLimitFailure(
                new ArtifactScanLimitExceededException("制品总大小超过限制")));
    }

    @Test
    void heapSpaceFailuresAreNotRetryableThroughWrappedCauses() {
        Throwable failure = new ExecutionException(
                new IOException("附加安全规则扫描失败: Java heap space",
                        new OutOfMemoryError("Java heap space")));

        assertTrue(AuditTaskProcessor.isNonRetryableMemoryFailure(failure));
    }

    @Test
    void unrelatedLimitFailuresRemainRetryableForMemoryClassifier() {
        assertFalse(AuditTaskProcessor.isNonRetryableMemoryFailure(
                new IOException("artifact detector entry exceeds max size")));
    }

    @Test
    void glmQuotaFailuresAreNotRetryableThroughExecutionException() {
        Throwable failure = new ExecutionException(
                new IllegalStateException("技能引擎模型调用失败：模型供应商余额不足或无可用资源包（GLM 错误码 1113），请充值或更换模型后重试。"));

        assertTrue(AuditTaskProcessor.isNonRetryableModelFailure(failure));
        String message = AuditTaskProcessor.buildModelFailureMessage(failure);
        assertTrue(message.contains("余额不足") || message.contains("1113"), message);
        assertFalse(message.startsWith("java.lang.IllegalStateException"));
    }

    @Test
    void unwrapsExecutionExceptionToRootCause() {
        IllegalStateException cause = new IllegalStateException("余额不足或无可用资源包,请充值。");
        Throwable wrapped = new ExecutionException(cause);
        assertTrue(AuditTaskProcessor.unwrapExecution(wrapped) == cause);
    }
}
