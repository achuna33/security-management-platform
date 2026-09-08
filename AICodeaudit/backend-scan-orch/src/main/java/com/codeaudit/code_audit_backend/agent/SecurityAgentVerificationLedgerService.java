package com.codeaudit.code_audit_backend.agent;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.model.SecurityAgentVerificationResultRecord;
import com.codeaudit.code_audit_backend.model.SecurityAgentVerifyJobRecord;
import com.codeaudit.code_audit_backend.repository.SecurityAgentVerificationResultRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentVerifyJobRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;

@Service
@RequiredArgsConstructor
public class SecurityAgentVerificationLedgerService {

    private final SecurityAgentVerifyJobRepository jobRepository;
    private final SecurityAgentVerificationResultRepository resultRepository;

    @Transactional
    public SecurityAgentVerifyJobRecord createPlannedJob(SecurityAgentAnalysisContext context,
                                                         SecurityAgentCandidate candidate,
                                                         String queryKey,
                                                         String queryVersion) {
        SecurityAgentVerifyJobRecord job = new SecurityAgentVerifyJobRecord();
        job.setRunId(context.getRunId());
        job.setProjectId(context.getProjectId());
        job.setAuditTaskId(context.getAuditTaskId());
        job.setFingerprint(candidate.getFingerprint());
        job.setModule(candidate.getModule());
        job.setRuleKey(candidate.getRuleKey());
        job.setRuleVersion(candidate.getRuleVersion());
        job.setQueryKey(queryKey);
        job.setQueryVersion(queryVersion);
        job.setArtifactSha256(context.getArtifactSha256());
        job.setFilePath(candidate.getFilePath());
        job.setLineNumber(candidate.getLineNumber());
        job.setStatus(SecurityAgentVerificationStatus.VERIFY_PLANNED.value());
        job.setAttemptCount(0);
        return jobRepository.save(job);
    }

    @Transactional
    public SecurityAgentVerifyJobRecord markRunning(SecurityAgentVerifyJobRecord job) {
        job.setStatus(SecurityAgentVerificationStatus.VERIFY_RUNNING.value());
        job.setAttemptCount(job.getAttemptCount() == null ? 1 : job.getAttemptCount() + 1);
        job.setStartedAt(LocalDateTime.now());
        job.setCompletedAt(null);
        job.setLastError(null);
        return jobRepository.save(job);
    }

    @Transactional
    public SecurityAgentVerifyJobRecord complete(SecurityAgentVerifyJobRecord job,
                                                 SecurityAgentVerifyResult result) {
        job.setStatus(SecurityAgentVerificationStatus.normalize(result.getStatus()));
        job.setCompletedAt(LocalDateTime.now());
        job.setLastError(null);
        SecurityAgentVerifyJobRecord savedJob = jobRepository.save(job);
        persistResult(savedJob, result, null);
        return savedJob;
    }

    @Transactional
    public SecurityAgentVerifyJobRecord fail(SecurityAgentVerifyJobRecord job,
                                             SecurityAgentVerifyResult result) {
        job.setStatus(SecurityAgentVerificationStatus.VERIFY_ERROR.value());
        job.setCompletedAt(LocalDateTime.now());
        job.setLastError(result != null ? result.getReason() : null);
        SecurityAgentVerifyJobRecord savedJob = jobRepository.save(job);
        if (result != null) {
            persistResult(savedJob, result, SecurityAgentVerificationStatus.VERIFY_ERROR.value());
        }
        return savedJob;
    }

    private void persistResult(SecurityAgentVerifyJobRecord job,
                               SecurityAgentVerifyResult result,
                               String statusOverride) {
        SecurityAgentVerificationResultRecord row = new SecurityAgentVerificationResultRecord();
        row.setJobId(job.getId());
        row.setRunId(job.getRunId());
        row.setProjectId(job.getProjectId());
        row.setAuditTaskId(job.getAuditTaskId());
        row.setFingerprint(job.getFingerprint());
        row.setQueryKey(result.getQueryKey() != null ? result.getQueryKey() : job.getQueryKey());
        row.setQueryVersion(result.getQueryVersion() != null ? result.getQueryVersion() : job.getQueryVersion());
        row.setStatus(SecurityAgentVerificationStatus.normalize(
                statusOverride != null ? statusOverride : result.getStatus()));
        row.setEvidenceLevel(SecurityAgentEvidenceLevel.normalize(result.getEvidenceLevel()));
        row.setReasonCode(result.getReasonCode());
        row.setReason(result.getReason());
        row.setFactsJson(JSON.toJSONString(result.getFacts()));
        row.setPathJson(JSON.toJSONString(result.getPath()));
        row.setLimitationsJson(JSON.toJSONString(result.getLimitations()));
        resultRepository.save(row);
    }

    public List<SecurityAgentVerifyJobRecord> listJobs(Long projectId, Long runId) {
        return jobRepository.findByProjectIdAndRunIdOrderByIdAsc(projectId, runId);
    }

    public SecurityAgentVerifyJobRecord getJob(Long projectId, Long jobId) {
        SecurityAgentVerifyJobRecord job = jobRepository.findById(jobId)
                .orElseThrow(() -> new IllegalArgumentException("Verify Job 不存在: " + jobId));
        if (!projectId.equals(job.getProjectId())) {
            throw new IllegalArgumentException("Verify Job 不属于该项目: " + jobId);
        }
        return job;
    }

    public List<SecurityAgentVerificationResultRecord> listResults(Long projectId, Long jobId) {
        SecurityAgentVerifyJobRecord job = getJob(projectId, jobId);
        return resultRepository.findByJobIdOrderByIdDesc(job.getId());
    }
}
