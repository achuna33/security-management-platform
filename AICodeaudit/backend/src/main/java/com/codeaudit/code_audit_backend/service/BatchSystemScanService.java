package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.BatchSystemScanRequest;
import com.codeaudit.code_audit_backend.dto.BatchSystemScanResponse;

import java.util.List;

public interface BatchSystemScanService {
    BatchSystemScanResponse createJob(BatchSystemScanRequest request);
    BatchSystemScanResponse getJob(Long jobId);
    List<BatchSystemScanResponse> listRecentJobs();
}
