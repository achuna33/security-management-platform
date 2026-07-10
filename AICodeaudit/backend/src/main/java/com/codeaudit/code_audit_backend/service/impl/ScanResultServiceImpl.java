package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.model.ScanResult;
import com.codeaudit.code_audit_backend.repository.ScanResultRepository;
import com.codeaudit.code_audit_backend.service.ScanResultService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
@RequiredArgsConstructor
public class ScanResultServiceImpl implements ScanResultService {

    private final ScanResultRepository scanResultRepository;

    @Override
    public ScanResult createScanResult(ScanResult scanResult) {
        return scanResultRepository.save(scanResult);
    }

    @Override
    public List<ScanResult> getScanResultsByProjectId(Long projectId) {
        return scanResultRepository.findByProjectId(projectId);
    }

    @Override
    public List<ScanResult> getAllScanResults() {
        return scanResultRepository.findAll();
    }

    @Override
    public ScanResult getScanResultById(Long id) {
        return scanResultRepository.findById(id).orElse(null);
    }

    @Override
    public void deleteScanResult(Long id) {
        scanResultRepository.deleteById(id);
    }
}
