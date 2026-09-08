package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.model.SecurityAgentVerifyJobRecord;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Component
public class SecurityAgentVerificationPlanner {

    public static final String QUERY_PACK_VERSION = "2026.07.v0";

    /** 降级码（本方案 S3-3）：worker 不可达/失败回落本地静态 */
    public static final String DEGRADED_WORKER_FALLBACK = "VERIFIER_WORKER_FALLBACK";
    /** 降级码：worker 不支持该模板（UNSUPPORTED_TEMPLATE）回落本地静态 */
    public static final String DEGRADED_TEMPLATE_FALLBACK = "VERIFIER_WORKER_TEMPLATE_UNSUPPORTED";

    private static final String FACT_VERIFICATION_SOURCE = "verificationSource";
    private static final String FACT_DEGRADED_REASON = "degradedReason";

    private final List<SecurityAgentStaticVerifier> verifiers;
    private final SecurityAgentVerificationLedgerService ledgerService;
    private final SecurityAgentVerifyWorkerClient workerClient;

    public SecurityAgentVerificationPlanner(List<SecurityAgentStaticVerifier> verifiers) {
        this(verifiers, null, null);
    }

    @Autowired
    public SecurityAgentVerificationPlanner(List<SecurityAgentStaticVerifier> verifiers,
                                            SecurityAgentVerificationLedgerService ledgerService,
                                            SecurityAgentVerifyWorkerClient workerClient) {
        this.verifiers = verifiers;
        this.ledgerService = ledgerService;
        this.workerClient = workerClient;
    }

    public SecurityAgentVerificationPlanResult verify(SecurityAgentAnalysisContext context,
                                                      List<SecurityAgentCandidate> candidates) {
        List<SecurityAgentCandidate> verifiedCandidates = new ArrayList<SecurityAgentCandidate>();
        List<SecurityAgentVerifyJob> jobs = new ArrayList<SecurityAgentVerifyJob>();
        List<String> capabilityGaps = new ArrayList<String>();
        int verifiedCount = 0;
        int disprovedCount = 0;
        int inconclusiveCount = 0;
        int errorCount = 0;
        if (candidates == null || candidates.isEmpty()) {
            return SecurityAgentVerificationPlanResult.builder()
                    .candidates(verifiedCandidates)
                    .jobs(jobs)
                    .capabilityGaps(capabilityGaps)
                    .build();
        }
        // 批量预取（本方案 S3-2）：batch-enabled 时一次提交全部候选，单次等待
        Map<String, SecurityAgentVerifyResult> batchResults = prefetchBatchResults(context, candidates);
        boolean batchAttempted = workerClient != null && workerClient.available()
                && workerClient.isBatchEnabled();
        for (SecurityAgentCandidate candidate : candidates) {
            SecurityAgentStaticVerifier verifier = resolveVerifier(candidate);
            if (verifier == null) {
                verifiedCandidates.add(candidate);
                continue;
            }
            String queryKey = candidate.getRuleKey() + ".STATIC_V0";
            SecurityAgentVerifyJobRecord persistedJob = createPlannedJob(context, candidate,
                    queryKey, QUERY_PACK_VERSION);
            SecurityAgentVerifyJob job = buildJob(context, candidate, persistedJob,
                    queryKey, QUERY_PACK_VERSION);
            jobs.add(job);
            try {
                markRunning(persistedJob);
                boolean workerAttempted = workerClient != null && workerClient.available();
                SecurityAgentVerifyResult result = batchAttempted
                        ? (batchResults != null ? batchResults.get(candidate.getFingerprint()) : null)
                        : verifyWithWorker(context, candidate);
                String degradedReason = null;
                String verificationSource;
                if (result == null) {
                    // worker 未启用属正常路径；启用但拿到 null = fallback-to-static 触发（V5 显式化）
                    degradedReason = workerAttempted ? DEGRADED_WORKER_FALLBACK : null;
                    verificationSource = workerAttempted ? "LOCAL_STATIC_FALLBACK" : "LOCAL_STATIC";
                    result = verifier.verify(context, candidate);
                } else if (shouldFallbackToLocalStatic(result)) {
                    degradedReason = DEGRADED_TEMPLATE_FALLBACK;
                    verificationSource = "LOCAL_STATIC_TEMPLATE_FALLBACK";
                    result = verifier.verify(context, candidate);
                } else {
                    verificationSource = "WORKER";
                }
                if (result != null) {
                    result = annotateProvenance(result, verificationSource, degradedReason);
                }
                if (persistedJob != null && result != null
                        && StringUtils.hasText(result.getQueryKey())) {
                    persistedJob.setQueryKey(result.getQueryKey());
                }
                complete(persistedJob, result);
                SecurityAgentCandidate updated = applyResult(candidate, result);
                verifiedCandidates.add(updated);
                String status = SecurityAgentVerificationStatus.normalize(updated.getVerificationStatus());
                if (SecurityAgentVerificationStatus.VERIFIED.value().equals(status)) {
                    verifiedCount++;
                } else if (SecurityAgentVerificationStatus.DISPROVED.value().equals(status)) {
                    disprovedCount++;
                } else if (SecurityAgentVerificationStatus.INCONCLUSIVE.value().equals(status)) {
                    inconclusiveCount++;
                }
            } catch (Exception error) {
                errorCount++;
                capabilityGaps.add(candidate.getRuleKey() + " verify error: " + error.getMessage());
                SecurityAgentVerifyResult errorResult = verifyError(candidate, error);
                complete(persistedJob, errorResult);
                verifiedCandidates.add(applyResult(candidate, errorResult));
            }
        }
        return SecurityAgentVerificationPlanResult.builder()
                .candidates(verifiedCandidates)
                .jobs(jobs)
                .capabilityGaps(capabilityGaps)
                .verifiedCount(verifiedCount)
                .disprovedCount(disprovedCount)
                .inconclusiveCount(inconclusiveCount)
                .errorCount(errorCount)
                .build();
    }

    private SecurityAgentStaticVerifier resolveVerifier(SecurityAgentCandidate candidate) {
        if (candidate == null || verifiers == null) {
            return null;
        }
        for (SecurityAgentStaticVerifier verifier : verifiers) {
            if (verifier != null && verifier.supports(candidate)) {
                return verifier;
            }
        }
        return null;
    }

    private SecurityAgentVerifyResult verifyWithWorker(SecurityAgentAnalysisContext context,
                                                       SecurityAgentCandidate candidate) {
        if (workerClient == null || !workerClient.available()) {
            return null;
        }
        return workerClient.verify(context, candidate);
    }

    /** 批量预取：null = 未启用/不可用/整体失败（整体失败按降级处理，不重复逐候选调用）。 */
    private Map<String, SecurityAgentVerifyResult> prefetchBatchResults(
            SecurityAgentAnalysisContext context, List<SecurityAgentCandidate> candidates) {
        if (workerClient == null || !workerClient.available() || !workerClient.isBatchEnabled()
                || candidates == null || candidates.isEmpty()) {
            return null;
        }
        // 只提交有对应 verifier 模板的候选；无模板的候选本就直通本地，不占用 worker 配额
        List<SecurityAgentCandidate> verifiable = new ArrayList<SecurityAgentCandidate>();
        for (SecurityAgentCandidate candidate : candidates) {
            if (candidate != null && resolveVerifier(candidate) != null) {
                verifiable.add(candidate);
            }
        }
        if (verifiable.isEmpty()) {
            return null;
        }
        return workerClient.verifyBatch(context, verifiable);
    }

    /** 来源与降级标注进 facts（台账 factsJson / 候选 evidenceJson 自动携带）+ 一等字段。 */
    private static SecurityAgentVerifyResult annotateProvenance(SecurityAgentVerifyResult result,
                                                                String verificationSource,
                                                                String degradedReason) {
        Map<String, Object> facts = result.getFacts() != null
                ? new LinkedHashMap<String, Object>(result.getFacts())
                : new LinkedHashMap<String, Object>();
        facts.put(FACT_VERIFICATION_SOURCE, verificationSource);
        if (degradedReason != null) {
            facts.put(FACT_DEGRADED_REASON, degradedReason);
        }
        return result.toBuilder()
                .facts(facts)
                .verificationSource(verificationSource)
                .degradedReason(degradedReason)
                .build();
    }

    private boolean shouldFallbackToLocalStatic(SecurityAgentVerifyResult result) {
        if (result == null || workerClient == null || !workerClient.isFallbackToStatic()) {
            return false;
        }
        return SecurityAgentVerificationStatus.INCONCLUSIVE.value().equals(
                SecurityAgentVerificationStatus.normalize(result.getStatus()))
                && "UNSUPPORTED_TEMPLATE".equals(result.getReasonCode());
    }

    private SecurityAgentVerifyJobRecord createPlannedJob(SecurityAgentAnalysisContext context,
                                                          SecurityAgentCandidate candidate,
                                                          String queryKey,
                                                          String queryVersion) {
        if (ledgerService == null) {
            return null;
        }
        return ledgerService.createPlannedJob(context, candidate, queryKey, queryVersion);
    }

    private void markRunning(SecurityAgentVerifyJobRecord job) {
        if (ledgerService != null && job != null) {
            ledgerService.markRunning(job);
        }
    }

    private void complete(SecurityAgentVerifyJobRecord job, SecurityAgentVerifyResult result) {
        if (ledgerService != null && job != null && result != null) {
            ledgerService.complete(job, result);
        }
    }

    private SecurityAgentVerifyJob buildJob(SecurityAgentAnalysisContext context,
                                            SecurityAgentCandidate candidate,
                                            SecurityAgentVerifyJobRecord persistedJob,
                                            String queryKey,
                                            String queryVersion) {
        return SecurityAgentVerifyJob.builder()
                .id(persistedJob != null ? persistedJob.getId() : null)
                .fingerprint(candidate.getFingerprint())
                .module(candidate.getModule())
                .ruleKey(candidate.getRuleKey())
                .ruleVersion(candidate.getRuleVersion())
                .queryKey(queryKey)
                .queryVersion(queryVersion)
                .artifactSha256(context != null ? context.getArtifactSha256() : null)
                .filePath(candidate.getFilePath())
                .lineNumber(candidate.getLineNumber())
                .status(SecurityAgentVerificationStatus.VERIFY_PLANNED.value())
                .build();
    }

    private SecurityAgentVerifyResult verifyError(SecurityAgentCandidate candidate, Exception error) {
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("verificationError", error.getMessage());
        return SecurityAgentVerifyResult.builder()
                .fingerprint(candidate.getFingerprint())
                .queryKey(candidate.getRuleKey() + ".STATIC_V0")
                .queryVersion(QUERY_PACK_VERSION)
                .status(SecurityAgentVerificationStatus.VERIFY_ERROR.value())
                .evidenceLevel(SecurityAgentEvidenceLevel.normalize(candidate.getEvidenceLevel()))
                .reasonCode("VERIFY_EXCEPTION")
                .reason("静态语义验证异常")
                .facts(facts)
                .limitations(Collections.singletonList("验证器异常，候选保持为未确认状态"))
                .build();
    }

    private SecurityAgentCandidate applyResult(SecurityAgentCandidate candidate,
                                               SecurityAgentVerifyResult result) {
        if (result == null || !StringUtils.hasText(result.getStatus())) {
            return candidate;
        }
        String verificationStatus = SecurityAgentVerificationStatus.normalize(result.getStatus());
        String evidenceLevel = SecurityAgentEvidenceLevel.normalize(result.getEvidenceLevel());
        String evidenceJson = mergeEvidence(candidate.getEvidenceJson(), result, evidenceLevel);
        return SecurityAgentCandidate.builder()
                .module(candidate.getModule())
                .ruleKey(candidate.getRuleKey())
                .ruleVersion(candidate.getRuleVersion())
                .fingerprint(candidate.getFingerprint())
                .title(candidate.getTitle())
                .severity(candidate.getSeverity())
                .filePath(candidate.getFilePath())
                .lineNumber(candidate.getLineNumber())
                .confidence(candidate.getConfidence())
                .evidenceLevel(evidenceLevel)
                .verificationStatus(verificationStatus)
                .description(candidate.getDescription())
                .recommendation(candidate.getRecommendation())
                .evidenceJson(evidenceJson)
                .build();
    }

    private String mergeEvidence(String evidenceJson,
                                 SecurityAgentVerifyResult result,
                                 String evidenceLevel) {
        JSONObject bundle;
        try {
            bundle = StringUtils.hasText(evidenceJson)
                    ? JSON.parseObject(evidenceJson)
                    : new JSONObject();
        } catch (Exception ignored) {
            bundle = new JSONObject();
        }
        bundle.put("evidenceLevel", evidenceLevel);
        JSONObject facts = bundle.getJSONObject("facts");
        if (facts == null) {
            facts = new JSONObject();
        }
        facts.put("verificationQuery", result.getQueryKey());
        facts.put("verificationQueryVersion", result.getQueryVersion());
        facts.put("verificationStatus", result.getStatus());
        facts.put("verificationReasonCode", result.getReasonCode());
        facts.put("verificationReason", result.getReason());
        if (result.getFacts() != null) {
            for (Map.Entry<String, Object> entry : result.getFacts().entrySet()) {
                facts.put(entry.getKey(), entry.getValue());
            }
        }
        if (result.getPath() != null && !result.getPath().isEmpty()) {
            facts.put("verificationPath", result.getPath());
        }
        bundle.put("facts", facts);
        if (result.getLimitations() != null && !result.getLimitations().isEmpty()) {
            JSONArray limitations = bundle.getJSONArray("limitations");
            if (limitations == null) {
                limitations = new JSONArray();
            }
            for (String limitation : result.getLimitations()) {
                if (StringUtils.hasText(limitation) && !limitations.contains(limitation)) {
                    limitations.add(limitation);
                }
            }
            bundle.put("limitations", limitations);
        }
        return bundle.toJSONString();
    }
}
