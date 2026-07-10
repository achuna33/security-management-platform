package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.model.ScanResult;
import java.util.List;

public interface ScanResultService {
    ScanResult createScanResult(ScanResult scanResult);
    List<ScanResult> getScanResultsByProjectId(Long projectId);
    List<ScanResult> getAllScanResults();
    ScanResult getScanResultById(Long id);
    void deleteScanResult(Long id);
}
