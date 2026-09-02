package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.PatternCandidateDTO;

import java.util.List;

public interface PatternGenerationService {
    List<PatternCandidateDTO> generate(String mode, String functionInput);
}
