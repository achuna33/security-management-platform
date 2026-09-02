package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.integration.vulnops.dto.*;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.client.HttpStatusCodeException;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

@Service
public class VulnOpsSystemSyncService {

    private static final Logger logger = LoggerFactory.getLogger(VulnOpsSystemSyncService.class);

    private final VulnOpsIntegrationProperties properties;
    private final VulnOpsApiClient apiClient;
    private final SystemMappingRepository mappingRepository;
    private final SystemRepository systemRepository;
    private final ProjectRepository projectRepository;
    private final SystemMappingMatcher matcher;
    private final ObjectProvider<VulnOpsFindingSyncService> findingSyncServiceProvider;

    public VulnOpsSystemSyncService(
            VulnOpsIntegrationProperties properties,
            VulnOpsApiClient apiClient,
            SystemMappingRepository mappingRepository,
            SystemRepository systemRepository,
            ProjectRepository projectRepository,
            SystemMappingMatcher matcher,
            ObjectProvider<VulnOpsFindingSyncService> findingSyncServiceProvider) {
        this.properties = properties;
        this.apiClient = apiClient;
        this.mappingRepository = mappingRepository;
        this.systemRepository = systemRepository;
        this.projectRepository = projectRepository;
        this.matcher = matcher;
        this.findingSyncServiceProvider = findingSyncServiceProvider;
    }

    public boolean isConfigured() {
        return apiClient.isConfigured();
    }

    public Page<SystemMappingDto> listMappings(Pageable pageable) {
        return mappingRepository.findAll(pageable).map(this::toDto);
    }

    public Optional<SystemMappingDto> getMappingBySastSystemId(Long sastSystemId) {
        return mappingRepository.findBySastSystemId(sastSystemId).map(this::toDto);
    }

    public List<SystemMappingSuggestionDto> previewSuggestions() {
        ensureConfigured();
        List<VulnOpsSystemListItem> remoteSystems = apiClient.listSystems();
        List<SystemMappingSuggestionDto> suggestions = new ArrayList<>();

        for (System sastSystem : systemRepository.findAll()) {
            Optional<SystemMapping> existing = mappingRepository.findBySastSystemId(sastSystem.getId());
            if (existing.isPresent() && SystemMappingStatus.CONFIRMED.getCode().equals(existing.get().getStatus())) {
                suggestions.add(SystemMappingSuggestionDto.builder()
                        .sastSystemId(sastSystem.getId())
                        .sastSystemName(sastSystem.getSystemName())
                        .sastBusinessLine(sastSystem.getBusinessLine())
                        .sastSystemOwner(sastSystem.getSystemOwner())
                        .suggestedVulnOpsSystemId(existing.get().getVulnOpsSystemId())
                        .matchScore(existing.get().getMatchScore() != null ? existing.get().getMatchScore() : 100)
                        .matchBasis(existing.get().getMatchBasis())
                        .alreadyMapped(true)
                        .build());
                continue;
            }

            Optional<SystemMappingMatcher.MatchResult> match = matcher.bestMatch(
                    sastSystem.getSystemName(),
                    sastSystem.getBusinessLine(),
                    sastSystem.getSystemOwner(),
                    remoteSystems);

            SystemMappingSuggestionDto.SystemMappingSuggestionDtoBuilder builder = SystemMappingSuggestionDto.builder()
                    .sastSystemId(sastSystem.getId())
                    .sastSystemName(sastSystem.getSystemName())
                    .sastBusinessLine(sastSystem.getBusinessLine())
                    .sastSystemOwner(sastSystem.getSystemOwner())
                    .alreadyMapped(false);

            match.ifPresent(result -> builder
                    .suggestedVulnOpsSystemId(result.getCandidate().getId())
                    .suggestedSystemName(result.getCandidate().getSystemName())
                    .matchScore(result.getScore())
                    .matchBasis(result.getBasis()));

            suggestions.add(builder.build());
        }
        return suggestions;
    }

    @Transactional
    public SystemMappingDto confirmMapping(Long sastSystemId, Long vulnOpsSystemId, boolean syncNow) {
        System sastSystem = requireSastSystem(sastSystemId);
        SystemMapping mapping = mappingRepository.findBySastSystemId(sastSystemId)
                .orElseGet(SystemMapping::new);
        applySastSnapshot(mapping, sastSystem);
        mapping.setVulnOpsSystemId(vulnOpsSystemId);
        mapping.setStatus(SystemMappingStatus.CONFIRMED.getCode());
        mapping.setMatchBasis("manual");
        mapping.setMatchScore(100);
        mapping.setUpdatedAt(LocalDateTime.now());
        SystemMapping saved = mappingRepository.save(mapping);
        if (syncNow) {
            return syncSystem(sastSystemId);
        }
        return toDto(saved);
    }

    @Transactional
    public SystemMappingDto syncSystem(Long sastSystemId) {
        SystemMappingDto saved = upsertSystemArchive(sastSystemId);
        pushFindingsAfterSystemSync(sastSystemId);
        return saved;
    }

    /**
     * 仅推送/修复系统档案映射，不连带推送漏洞（供漏洞同步前置对齐使用，避免递归）。
     */
    @Transactional
    public SystemMappingDto ensureSystemArchive(Long sastSystemId) {
        ensureConfigured();
        Optional<SystemMapping> mappingOpt = mappingRepository.findBySastSystemId(sastSystemId);
        if (mappingOpt.isPresent()
                && SystemMappingStatus.CONFIRMED.getCode().equals(mappingOpt.get().getStatus())
                && mappingOpt.get().getVulnOpsSystemId() != null
                && apiClient.findSystemBySastId(sastSystemId).isPresent()) {
            return toDto(mappingOpt.get());
        }
        return upsertSystemArchive(sastSystemId);
    }

    @Transactional
    public SystemMappingDto upsertSystemArchive(Long sastSystemId) {
        ensureConfigured();
        System sastSystem = requireSastSystem(sastSystemId);
        SystemMapping mapping = mappingRepository.findBySastSystemId(sastSystemId)
                .orElseGet(SystemMapping::new);
        applySastSnapshot(mapping, sastSystem);

        try {
            VulnOpsSystemUpsertRequest request = buildUpsertRequest(sastSystem);
            VulnOpsSystemUpsertResponse response = apiClient.upsertSystem(request);
            if (response == null || response.getVulnOpsSystemId() == null) {
                throw new IllegalStateException("漏洞运营系统未返回有效 systemId");
            }
            mapping.setVulnOpsSystemId(response.getVulnOpsSystemId());
            mapping.setStatus(SystemMappingStatus.CONFIRMED.getCode());
            mapping.setMatchBasis(response.getMatchedBy());
            mapping.setMatchScore(scoreFromMatchedBy(response.getMatchedBy()));
            mapping.setLastSyncAt(LocalDateTime.now());
            mapping.setLastSyncError(null);
            mapping.setUpdatedAt(LocalDateTime.now());
            SystemMapping saved = mappingRepository.save(mapping);
            logger.info("Synced SAST system {} -> vuln-ops system {}", sastSystemId, response.getVulnOpsSystemId());
            return toDto(saved);
        } catch (HttpStatusCodeException ex) {
            String message = apiClient.extractErrorMessage(ex);
            mapping.setLastSyncError(message);
            mapping.setStatus(SystemMappingStatus.CONFLICT.getCode());
            mapping.setUpdatedAt(LocalDateTime.now());
            mappingRepository.save(mapping);
            throw new IllegalStateException("同步失败: " + message, ex);
        } catch (RuntimeException ex) {
            mapping.setLastSyncError(ex.getMessage());
            mapping.setStatus(SystemMappingStatus.CONFLICT.getCode());
            mapping.setUpdatedAt(LocalDateTime.now());
            mappingRepository.save(mapping);
            throw ex;
        }
    }

    @Transactional
    public SystemSyncBatchResultDto syncAll() {
        ensureConfigured();
        List<System> systems = systemRepository.findAll();
        int synced = 0;
        int failed = 0;
        int skipped = 0;
        List<String> errors = new ArrayList<>();

        for (System system : systems) {
            Optional<SystemMapping> mappingOpt = mappingRepository.findBySastSystemId(system.getId());
            if (mappingOpt.isPresent()
                    && Boolean.FALSE.equals(mappingOpt.get().getSyncEnabled())
                    && SystemMappingStatus.CONFIRMED.getCode().equals(mappingOpt.get().getStatus())) {
                skipped++;
                continue;
            }
            try {
                syncSystem(system.getId());
                synced++;
            } catch (Exception ex) {
                failed++;
                errors.add(system.getSystemName() + ": " + ex.getMessage());
            }
        }

        return SystemSyncBatchResultDto.builder()
                .total(systems.size())
                .synced(synced)
                .failed(failed)
                .skipped(skipped)
                .errors(errors)
                .build();
    }

    public void syncIfEnabled(Long sastSystemId) {
        if (!properties.isAutoSyncOnChange() || !isConfigured()) {
            return;
        }
        Optional<SystemMapping> mappingOpt = mappingRepository.findBySastSystemId(sastSystemId);
        if (mappingOpt.isPresent()
                && Boolean.FALSE.equals(mappingOpt.get().getSyncEnabled())
                && SystemMappingStatus.CONFIRMED.getCode().equals(mappingOpt.get().getStatus())) {
            logger.debug("Auto sync skipped for SAST system {} (sync disabled)", sastSystemId);
            return;
        }
        try {
            syncSystem(sastSystemId);
        } catch (Exception ex) {
            logger.warn("Auto sync failed for SAST system {}: {}", sastSystemId, ex.getMessage());
        }
    }

    @Transactional
    public SystemMappingDto updateSyncEnabled(Long sastSystemId, boolean syncEnabled) {
        System sastSystem = requireSastSystem(sastSystemId);
        SystemMapping mapping = mappingRepository.findBySastSystemId(sastSystemId)
                .orElseGet(SystemMapping::new);
        applySastSnapshot(mapping, sastSystem);
        mapping.setSyncEnabled(syncEnabled);
        mapping.setUpdatedAt(LocalDateTime.now());
        return toDto(mappingRepository.save(mapping));
    }

    private System requireSastSystem(Long sastSystemId) {
        return systemRepository.findById(sastSystemId)
                .orElseThrow(() -> new IllegalArgumentException("SAST 系统不存在，ID: " + sastSystemId));
    }

    private void applySastSnapshot(SystemMapping mapping, System sastSystem) {
        mapping.setSastSystemId(sastSystem.getId());
        mapping.setSastSystemName(sastSystem.getSystemName());
        mapping.setSastBusinessLine(sastSystem.getBusinessLine());
        mapping.setSastSystemOwner(sastSystem.getSystemOwner());
        if (mapping.getSyncEnabled() == null) {
            mapping.setSyncEnabled(Boolean.TRUE);
        }
        if (mapping.getStatus() == null) {
            mapping.setStatus(SystemMappingStatus.PENDING.getCode());
        }
    }

    private VulnOpsSystemUpsertRequest buildUpsertRequest(System sastSystem) {
        VulnOpsSystemUpsertRequest request = new VulnOpsSystemUpsertRequest();
        request.setSastSystemId(sastSystem.getId());
        request.setSystemName(sastSystem.getSystemName());
        request.setSystemAbbreviation(sastSystem.getSystemShortName());
        request.setBusinessLineName(resolveBusinessLineName(sastSystem));
        request.setSystemOwner(sastSystem.getSystemOwner());
        request.setRepositoryUrl(sastSystem.getRepositoryUrl());
        request.setInternetFacing(sastSystem.getInternetFacing() != null
                ? sastSystem.getInternetFacing() : Boolean.FALSE);
        request.setVersions(projectRepository.findBySystemId(sastSystem.getId()).stream()
                .map(Project::getVersion)
                .distinct()
                .collect(Collectors.toList()));
        return request;
    }

    private String resolveBusinessLineName(System sastSystem) {
        String name = sastSystem.getBusinessLine();
        if (name != null && !name.trim().isEmpty()) {
            return name.trim();
        }
        Long businessLineId = sastSystem.getBusinessLineId();
        if (businessLineId == null) {
            throw new IllegalStateException("系统未绑定战队，无法同步: systemId=" + sastSystem.getId());
        }
        return systemRepository.findById(sastSystem.getId())
                .map(System::getBusinessLine)
                .filter(n -> n != null && !n.trim().isEmpty())
                .orElseThrow(() -> new IllegalStateException(
                        "无法解析战队名称，请检查系统绑定: systemId=" + sastSystem.getId()));
    }

    /**
     * 系统档案对齐后，顺带推送该系统下项目的可同步漏洞台账，
     * 避免远端系统被清空后仅战队残留、漏洞长期无法落库。
     */
    private void pushFindingsAfterSystemSync(Long sastSystemId) {
        if (!properties.isAutoSyncFindingsOnScan()) {
            return;
        }
        VulnOpsFindingSyncService findingSync = findingSyncServiceProvider.getIfAvailable();
        if (findingSync == null) {
            return;
        }
        try {
            findingSync.syncProjectsForSystem(sastSystemId);
        } catch (Exception ex) {
            logger.warn("System synced but finding push failed for SAST system {}: {}",
                    sastSystemId, ex.getMessage());
        }
    }

    private SystemMappingDto toDto(SystemMapping mapping) {
        List<String> versions = projectRepository.findBySystemId(mapping.getSastSystemId()).stream()
                .map(Project::getVersion)
                .distinct()
                .collect(Collectors.toList());
        return SystemMappingDto.builder()
                .id(mapping.getId())
                .sastSystemId(mapping.getSastSystemId())
                .vulnOpsSystemId(mapping.getVulnOpsSystemId())
                .sastSystemName(mapping.getSastSystemName())
                .sastBusinessLine(mapping.getSastBusinessLine())
                .sastSystemOwner(mapping.getSastSystemOwner())
                .matchScore(mapping.getMatchScore())
                .matchBasis(mapping.getMatchBasis())
                .status(mapping.getStatus())
                .syncEnabled(mapping.getSyncEnabled())
                .lastSyncAt(mapping.getLastSyncAt())
                .lastSyncError(mapping.getLastSyncError())
                .versions(versions)
                .build();
    }

    private int scoreFromMatchedBy(String matchedBy) {
        if ("sast_system_id".equals(matchedBy)) {
            return 100;
        }
        if ("name+businessLine+owner".equals(matchedBy)) {
            return 95;
        }
        if ("created".equals(matchedBy)) {
            return 100;
        }
        return 80;
    }

    private void ensureConfigured() {
        if (!isConfigured()) {
            throw new IllegalStateException("漏洞运营集成未配置，请在系统设置 → 漏洞运营集成中配置 API 地址");
        }
    }
}
