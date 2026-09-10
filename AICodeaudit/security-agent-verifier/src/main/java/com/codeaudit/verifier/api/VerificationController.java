package com.codeaudit.verifier.api;

import com.codeaudit.verifier.model.VerifierStatus;
import com.codeaudit.verifier.model.VerificationHandle;
import com.codeaudit.verifier.model.VerificationRunStatus;
import com.codeaudit.verifier.model.VerifyRequest;
import com.codeaudit.verifier.model.VerifyResult;
import com.codeaudit.verifier.service.VerificationExecutor;
import com.codeaudit.verifier.service.VerificationRunStore;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Arrays;

@RestController
@RequestMapping("/worker/v1/security-agent")
public class VerificationController {

    private final VerificationExecutor verificationExecutor;
    private final VerificationRunStore runStore;

    public VerificationController(VerificationExecutor verificationExecutor,
                                  VerificationRunStore runStore) {
        this.verificationExecutor = verificationExecutor;
        this.runStore = runStore;
    }

    @GetMapping("/status")
    public VerifierStatus status() {
        return new VerifierStatus("READY", VerificationExecutor.QUERY_VERSION,
                Arrays.asList("CONFIG_EFFECTIVE_VALUE", "AUTHZ_SIMPLE_STATIC",
                        "TOKEN_SIGNATURE_VERIFICATION_BYPASS",
                        "TOKEN_UNSIGNED_ALGORITHM_ALLOWED",
                        "TOKEN_CLAIM_VALIDATION_MISSING",
                        "SIGNATURE_INVALID_INPUT_ACCEPTED",
                        "CRYPTO_STATIC_IV",
                        "PRIVACY_MASKING_NOOP",
                        "CRYPTO_PRIVACY_STATIC"));
    }

    @PostMapping("/verify")
    public VerifyResult verify(@Valid @RequestBody VerifyRequest request) throws Exception {
        return verificationExecutor.verify(request);
    }

    /** 批量验证（本方案 S3-1）：单次提交多候选，结果下标对齐、逐候选隔离失败。 */
    @PostMapping("/verify-batch")
    public com.codeaudit.verifier.model.VerifyBatchResponse verifyBatch(
            @Valid @RequestBody com.codeaudit.verifier.model.VerifyBatchRequest request) {
        return runStore.verifyBatch(request);
    }

    @PostMapping("/runs")
    public VerificationHandle submit(@Valid @RequestBody VerifyRequest request) {
        return runStore.submit(request);
    }

    @GetMapping("/runs/{runId}")
    public VerificationRunStatus status(@PathVariable String runId) {
        return runStore.status(runId);
    }

    @GetMapping("/runs/{runId}/result")
    public VerifyResult result(@PathVariable String runId) {
        VerifyResult result = runStore.result(runId);
        if (result == null) {
            throw new com.codeaudit.verifier.common.WorkerHttpException(
                    com.codeaudit.verifier.common.WorkerErrorCode.WORKER_RESULT_NOT_READY,
                    "verification run not completed");
        }
        return result;
    }

    @PostMapping("/runs/{runId}/cancel")
    public void cancel(@PathVariable String runId) {
        runStore.cancel(runId);
    }
}
