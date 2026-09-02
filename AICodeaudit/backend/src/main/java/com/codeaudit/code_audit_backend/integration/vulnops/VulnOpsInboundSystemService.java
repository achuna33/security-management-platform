package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.code_audit_backend.entity.BusinessLine;
import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.integration.vulnops.dto.VulnOpsInboundSystemUpsertRequest;
import com.codeaudit.code_audit_backend.integration.vulnops.dto.VulnOpsInboundSystemUpsertResponse;
import com.codeaudit.code_audit_backend.repository.BusinessLineRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;
import java.util.Date;
import java.util.Optional;

@Service
@RequiredArgsConstructor
public class VulnOpsInboundSystemService {

    private final SystemRepository systemRepository;
    private final BusinessLineRepository businessLineRepository;
    private final SystemMappingRepository mappingRepository;

    @Transactional
    public VulnOpsInboundSystemUpsertResponse upsert(VulnOpsInboundSystemUpsertRequest request) {
        validate(request);

        String systemName = trim(request.getSystemName());
        String systemShortName = trim(firstText(request.getSystemShortName(), request.getSystemAbbreviation()));
        String businessLineName = trim(firstText(request.getBusinessLineName(), request.getBusinessLine()));

        Match match = findMatch(request, systemName, systemShortName, businessLineName);
        boolean created = false;
        System system = match.system;
        if (system == null) {
            system = new System();
            created = true;
        }

        BusinessLine businessLine = ensureBusinessLine(businessLineName);
        system.setSystemName(systemName);
        system.setSystemShortName(systemShortName);
        system.setBusinessLineEntity(businessLine);
        system.setSystemOwner(trimToDefault(request.getSystemOwner(), ""));
        system.setRepositoryUrl(trimToNull(request.getRepositoryUrl()));
        system.setTestInfo(trimToNull(request.getTestInfo()));
        system.setInternetFacing(request.getInternetFacing() != null ? request.getInternetFacing() : Boolean.FALSE);
        System saved = systemRepository.save(system);

        upsertMapping(saved, request, businessLineName, match.matchedBy, created);

        return VulnOpsInboundSystemUpsertResponse.builder()
                .sastSystemId(saved.getId())
                .vulnOpsSystemId(request.getVulnOpsSystemId())
                .systemName(saved.getSystemName())
                .businessLine(businessLineName)
                .created(created)
                .updated(!created)
                .matchedBy(created ? "created" : match.matchedBy)
                .build();
    }

    private Match findMatch(VulnOpsInboundSystemUpsertRequest request,
                            String systemName,
                            String systemShortName,
                            String businessLineName) {
        if (request.getSastSystemId() != null) {
            Optional<System> bySastId = systemRepository.findById(request.getSastSystemId());
            if (bySastId.isPresent()) {
                return new Match(bySastId.get(), "sast_system_id");
            }
        }
        if (request.getVulnOpsSystemId() != null) {
            Optional<SystemMapping> mapping = mappingRepository.findByVulnOpsSystemId(request.getVulnOpsSystemId());
            if (mapping.isPresent()) {
                Optional<System> byMapping = systemRepository.findById(mapping.get().getSastSystemId());
                if (byMapping.isPresent()) {
                    return new Match(byMapping.get(), "vuln_ops_system_id");
                }
            }
        }
        Optional<System> byIdentity = systemRepository
                .findFirstBySystemNameIgnoreCaseAndSystemShortNameIgnoreCaseAndBusinessLineEntity_NameIgnoreCaseOrderByIdAsc(
                        systemName, systemShortName, businessLineName);
        if (byIdentity.isPresent()) {
            return new Match(byIdentity.get(), "name+shortName+businessLine");
        }
        Optional<System> byNameAndShortName = systemRepository
                .findFirstBySystemNameAndSystemShortNameOrderByIdAsc(systemName, systemShortName);
        if (byNameAndShortName.isPresent()) {
            return new Match(byNameAndShortName.get(), "name+shortName");
        }
        return new Match(null, "created");
    }

    private void upsertMapping(System system,
                               VulnOpsInboundSystemUpsertRequest request,
                               String businessLineName,
                               String matchedBy,
                               boolean created) {
        if (request.getVulnOpsSystemId() == null || system.getId() == null) {
            return;
        }
        SystemMapping mapping = mappingRepository.findBySastSystemId(system.getId())
                .orElseGet(SystemMapping::new);
        mapping.setSastSystemId(system.getId());
        mapping.setVulnOpsSystemId(request.getVulnOpsSystemId());
        mapping.setSastSystemName(system.getSystemName());
        mapping.setSastBusinessLine(businessLineName);
        mapping.setSastSystemOwner(system.getSystemOwner());
        mapping.setMatchBasis(created ? "created-by-vuln-ops" : matchedBy);
        mapping.setMatchScore(100);
        mapping.setStatus(SystemMappingStatus.CONFIRMED.getCode());
        mapping.setSyncEnabled(Boolean.TRUE);
        mapping.setLastSyncAt(LocalDateTime.now());
        mapping.setLastSyncError(null);
        mapping.setUpdatedAt(LocalDateTime.now());
        mappingRepository.save(mapping);
    }

    private BusinessLine ensureBusinessLine(String name) {
        return businessLineRepository.findByName(name).orElseGet(() -> {
            BusinessLine line = new BusinessLine();
            line.setName(name);
            line.setType("business_line");
            line.setEnabled(Boolean.TRUE);
            line.setSortOrder(0);
            line.setDescription("漏洞管理平台推送时自动创建");
            Date now = new Date();
            line.setCreateTime(now);
            line.setUpdateTime(now);
            return businessLineRepository.save(line);
        });
    }

    private void validate(VulnOpsInboundSystemUpsertRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("请求体不能为空");
        }
        if (request.getVulnOpsSystemId() == null) {
            throw new IllegalArgumentException("vulnOpsSystemId 不能为空");
        }
        if (!StringUtils.hasText(request.getSystemName())) {
            throw new IllegalArgumentException("systemName 不能为空");
        }
        if (!StringUtils.hasText(firstText(request.getSystemShortName(), request.getSystemAbbreviation()))) {
            throw new IllegalArgumentException("systemShortName 不能为空");
        }
        if (!StringUtils.hasText(firstText(request.getBusinessLineName(), request.getBusinessLine()))) {
            throw new IllegalArgumentException("businessLineName 不能为空");
        }
    }

    private static String firstText(String first, String second) {
        return StringUtils.hasText(first) ? first : second;
    }

    private static String trim(String value) {
        return value == null ? "" : value.trim();
    }

    private static String trimToDefault(String value, String defaultValue) {
        return StringUtils.hasText(value) ? value.trim() : defaultValue;
    }

    private static String trimToNull(String value) {
        return StringUtils.hasText(value) ? value.trim() : null;
    }

    private static class Match {
        private final System system;
        private final String matchedBy;

        private Match(System system, String matchedBy) {
            this.system = system;
            this.matchedBy = matchedBy;
        }
    }
}
