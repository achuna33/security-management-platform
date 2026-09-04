package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.agent.SecurityAgentModules;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineLanguageSupport;
import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.config.CallGraphSettingsDefaults;
import com.codeaudit.code_audit_backend.dto.ScanConfigTemplateDTO;
import com.codeaudit.code_audit_backend.model.ScanConfigTemplate;
import com.codeaudit.code_audit_backend.repository.ScanConfigTemplateRepository;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.codeaudit.code_audit_backend.service.ScanConfigTemplateService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class ScanConfigTemplateServiceImpl implements ScanConfigTemplateService {

    private final ScanConfigTemplateRepository templateRepository;

    @Override
    public List<ScanConfigTemplateDTO> listTemplates() {
        return templateRepository.findAll().stream()
                .map(this::toDto)
                .collect(Collectors.toList());
    }

    @Override
    public ScanConfigTemplateDTO getTemplate(Long id) {
        return toDto(findTemplate(id));
    }

    @Override
    @Transactional
    public ScanConfigTemplateDTO saveTemplate(ScanConfigTemplateDTO dto) {
        ScanConfigTemplate template = new ScanConfigTemplate();
        ensureTemplateNameAvailable(dto, null);
        updateEntity(template, dto);
        return toDto(templateRepository.save(template));
    }

    @Override
    @Transactional
    public ScanConfigTemplateDTO updateTemplate(Long id, ScanConfigTemplateDTO dto) {
        ScanConfigTemplate template = findTemplate(id);
        ensureTemplateNameAvailable(dto, id);
        updateEntity(template, dto);
        return toDto(templateRepository.save(template));
    }

    @Override
    public void deleteTemplate(Long id) {
        templateRepository.delete(findTemplate(id));
    }

    ScanConfigTemplate findTemplate(Long id) {
        if (id == null) {
            throw new IllegalArgumentException("模板ID不能为空");
        }
        return templateRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("扫描模板不存在，ID: " + id));
    }

    ScanConfigTemplateDTO toDto(ScanConfigTemplate template) {
        if (template == null) {
            return null;
        }
        ScanConfigTemplateDTO dto = new ScanConfigTemplateDTO();
        dto.setId(template.getId());
        dto.setName(template.getName());
        dto.setDescription(template.getDescription());
        dto.setLanguage(template.getLanguage());
        dto.setEngine(template.getEngine());
        dto.setSecurityLevel(template.getSecurityLevel());
        dto.setSendEmail(template.getSendEmail());
        dto.setGitBranch(template.getGitBranch());
        dto.setCredentialId(template.getCredentialId());
        dto.setDefaultScanMode(template.getDefaultScanMode());
        dto.setScanDependencies(template.getScanComponentVulnerabilities());
        dto.setScanComponentVulnerabilities(template.getScanComponentVulnerabilities());
        dto.setAiAuditConfidenceThreshold(template.getAiAuditConfidenceThreshold());
        dto.setSecurityAgentEnabled(template.getSecurityAgentEnabled());
        dto.setSecurityAgentAutoRun(template.getSecurityAgentAutoRun());
        dto.setSecurityAgentModules(template.getSecurityAgentModules());
        dto.setSecurityAgentRunMode(template.getSecurityAgentRunMode());
        dto.setSecurityAgentConfidenceThreshold(template.getSecurityAgentConfidenceThreshold());
        dto.setSecurityAgentSyncToVulnOps(template.getSecurityAgentSyncToVulnOps());
        dto.setUnzipFileBlacklist(template.getUnzipFileBlacklist());
        dto.setForceGitRefresh(template.getForceGitRefresh());
        dto.setSdkSourceSearchEnabled(template.getSdkSourceSearchEnabled());
        dto.setCreateTime(template.getCreateTime());
        dto.setUpdateTime(template.getUpdateTime());
        return dto;
    }

    private void updateEntity(ScanConfigTemplate template, ScanConfigTemplateDTO dto) {
        if (dto == null) {
            throw new IllegalArgumentException("模板配置不能为空");
        }
        if (!StringUtils.hasText(dto.getName())) {
            throw new IllegalArgumentException("模板名称不能为空");
        }
        String language = LanguageCodes.normalize(dto.getLanguage());
        String engine = AnalysisEngineLanguageSupport.resolveEngineForLanguage(dto.getEngine(), language);
        template.setName(dto.getName().trim());
        template.setDescription(StringUtils.hasText(dto.getDescription()) ? dto.getDescription().trim() : null);
        template.setLanguage(language);
        template.setEngine(engine);
        template.setSecurityLevel(dto.getSecurityLevel() != null ? dto.getSecurityLevel() : 1);
        template.setSendEmail(StringUtils.hasText(dto.getSendEmail()) ? dto.getSendEmail().trim() : "否");
        template.setGitBranch(StringUtils.hasText(dto.getGitBranch()) ? dto.getGitBranch().trim() : "main");
        template.setCredentialId(dto.getCredentialId());
        template.setDefaultScanMode(resolveScanMode(dto.getDefaultScanMode()));
        boolean scanComponentVulnerabilities = Boolean.TRUE.equals(dto.getScanComponentVulnerabilities());
        template.setScanDependencies(scanComponentVulnerabilities);
        template.setScanComponentVulnerabilities(scanComponentVulnerabilities);
        template.setAiAuditConfidenceThreshold(dto.getAiAuditConfidenceThreshold() != null
                ? Math.max(0D, Math.min(1D, dto.getAiAuditConfidenceThreshold()))
                : 0.5D);
        template.setSecurityAgentEnabled(Boolean.TRUE.equals(dto.getSecurityAgentEnabled()));
        template.setSecurityAgentAutoRun(dto.getSecurityAgentAutoRun() == null
                || Boolean.TRUE.equals(dto.getSecurityAgentAutoRun()));
        template.setSecurityAgentModules(StringUtils.hasText(dto.getSecurityAgentModules())
                ? SecurityAgentModules.normalizeCsv(dto.getSecurityAgentModules())
                : "CONFIG");
        template.setSecurityAgentRunMode(StringUtils.hasText(dto.getSecurityAgentRunMode())
                ? SecurityAgentModules.normalizeRunMode(dto.getSecurityAgentRunMode())
                : "STATIC_ONLY");
        template.setSecurityAgentConfidenceThreshold(dto.getSecurityAgentConfidenceThreshold() != null
                ? Math.max(0D, Math.min(1D, dto.getSecurityAgentConfidenceThreshold()))
                : 0.75D);
        template.setSecurityAgentSyncToVulnOps(dto.getSecurityAgentSyncToVulnOps() == null
                || Boolean.TRUE.equals(dto.getSecurityAgentSyncToVulnOps()));
        template.setUnzipFileBlacklist(dto.getUnzipFileBlacklist());
        template.setForceGitRefresh(dto.getForceGitRefresh() == null
                || Boolean.TRUE.equals(dto.getForceGitRefresh()));
        template.setSdkSourceSearchEnabled(dto.getSdkSourceSearchEnabled() == null
                || Boolean.TRUE.equals(dto.getSdkSourceSearchEnabled()));
    }

    private void ensureTemplateNameAvailable(ScanConfigTemplateDTO dto, Long currentId) {
        if (dto == null) {
            throw new IllegalArgumentException("模板配置不能为空");
        }
        if (!StringUtils.hasText(dto.getName())) {
            throw new IllegalArgumentException("模板名称不能为空");
        }
        String requestedName = dto.getName().trim();
        Optional<ScanConfigTemplate> existing = templateRepository.findByNameIgnoreCase(requestedName);
        if (existing.isPresent() && (currentId == null || !currentId.equals(existing.get().getId()))) {
            throw new IllegalArgumentException("模板名称已存在，请更换名称");
        }
    }

    private String resolveScanMode(String requested) {
        if (!StringUtils.hasText(requested)) {
            return ScanOptions.MODE_INCREMENTAL;
        }
        String normalized = CallGraphSettingsDefaults.normalizeScanMode(requested);
        if (ScanOptions.MODE_AUTO.equals(normalized)) {
            return ScanOptions.MODE_INCREMENTAL;
        }
        return normalized;
    }
}
