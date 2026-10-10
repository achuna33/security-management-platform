package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.BatchSystemScanPrecheckItem;
import com.codeaudit.code_audit_backend.dto.BatchSystemScanPrecheckRequest;
import com.codeaudit.code_audit_backend.dto.BatchSystemScanRequest;
import com.codeaudit.code_audit_backend.dto.BatchSystemScanResponse;

import java.util.List;

public interface BatchSystemScanService {
    BatchSystemScanResponse createJob(BatchSystemScanRequest request);
    List<BatchSystemScanPrecheckItem> precheckResetImpact(BatchSystemScanPrecheckRequest request);
    BatchSystemScanResponse getJob(Long jobId);
    List<BatchSystemScanResponse> listRecentJobs();
}
