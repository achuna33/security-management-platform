package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.ScanConfigTemplateDTO;

import java.util.List;

public interface ScanConfigTemplateService {

    List<ScanConfigTemplateDTO> listTemplates();

    ScanConfigTemplateDTO getTemplate(Long id);

    ScanConfigTemplateDTO saveTemplate(ScanConfigTemplateDTO dto);

    ScanConfigTemplateDTO updateTemplate(Long id, ScanConfigTemplateDTO dto);

    void deleteTemplate(Long id);
}
