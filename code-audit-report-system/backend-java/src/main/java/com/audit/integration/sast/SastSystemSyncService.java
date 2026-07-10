package com.audit.integration.sast;

import com.audit.integration.sast.dto.SastSystemListItemDto;
import com.audit.integration.sast.dto.SastSystemUpsertRequestDto;
import com.audit.integration.sast.dto.SastSystemUpsertResponseDto;
import com.audit.model.BusinessLine;
import com.audit.model.System;
import com.audit.repository.BusinessLineRepository;
import com.audit.repository.SystemRepository;
import com.audit.service.BusinessLineService;
import com.audit.service.ProjectService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

@Service
public class SastSystemSyncService {

    private static final Logger logger = LoggerFactory.getLogger(SastSystemSyncService.class);

    @Autowired
    private SystemRepository systemRepository;

    @Autowired
    private BusinessLineRepository businessLineRepository;

    @Autowired
    private ProjectService projectService;

    public List<SastSystemListItemDto> listAllForMatching() {
        return systemRepository.findAll().stream()
                .map(this::toListItem)
                .collect(Collectors.toList());
    }

    public Optional<SastSystemListItemDto> findBySastSystemId(Long sastSystemId) {
        if (sastSystemId == null) {
            return Optional.empty();
        }
        return systemRepository.findBySastSystemId(sastSystemId).map(this::toListItem);
    }

    @Transactional
    public SastSystemUpsertResponseDto upsert(SastSystemUpsertRequestDto request) {
        validateRequest(request);

        Optional<System> bySastId = systemRepository.findBySastSystemId(request.getSastSystemId());
        if (bySastId.isPresent()) {
            return updateExisting(bySastId.get(), request, "sast_system_id");
        }

        Optional<System> byIdentity = findByIdentity(
                request.getSystemName(),
                request.getBusinessLineName(),
                request.getSystemOwner());
        if (byIdentity.isPresent()) {
            System existing = byIdentity.get();
            if (existing.getSastSystemId() != null
                    && !existing.getSastSystemId().equals(request.getSastSystemId())) {
                throw new IllegalArgumentException(
                        "系统「" + existing.getSystemName() + "」已关联其他 SAST 系统 ID: "
                                + existing.getSastSystemId());
            }
            existing.setSastSystemId(request.getSastSystemId());
            return updateExisting(existing, request, "name+businessLine+owner");
        }

        BusinessLine businessLine = ensureBusinessLine(request.getBusinessLineName());
        System created = new System();
        created.setSastSystemId(request.getSastSystemId());
        created.setSystemName(request.getSystemName().trim());
        created.setSystemAbbreviation(resolveAbbreviation(request));
        created.setSystemOwner(request.getSystemOwner().trim());
        created.setBusinessLineId(businessLine.getId());
        created.setBusinessLine(businessLine.getName());
        applyOptionalFields(created, request);
        created.setCreatedAt(new Date());
        created.setUpdatedAt(new Date());
        System saved = systemRepository.save(created);
        // 同步系统也需要绑定审计项目，否则需求评审创建会因缺少 projectId 失败
        projectService.ensureProjectForSystem(saved);
        logger.info("Created vuln-ops system from SAST sync: sastSystemId={}, id={}",
                request.getSastSystemId(), saved.getId());
        return SastSystemUpsertResponseDto.builder()
                .vulnOpsSystemId(saved.getId())
                .sastSystemId(saved.getSastSystemId())
                .systemName(saved.getSystemName())
                .businessLine(saved.getBusinessLine())
                .created(true)
                .updated(false)
                .matchedBy("created")
                .build();
    }

    private SastSystemUpsertResponseDto updateExisting(System existing, SastSystemUpsertRequestDto request, String matchedBy) {
        BusinessLine businessLine = ensureBusinessLine(request.getBusinessLineName());
        existing.setSystemName(request.getSystemName().trim());
        existing.setSystemAbbreviation(resolveAbbreviation(request));
        existing.setSystemOwner(request.getSystemOwner().trim());
        existing.setBusinessLineId(businessLine.getId());
        existing.setBusinessLine(businessLine.getName());
        existing.setSastSystemId(request.getSastSystemId());
        applyOptionalFields(existing, request);
        existing.setUpdatedAt(new Date());
        System saved = systemRepository.save(existing);
        projectService.ensureProjectForSystem(saved);
        logger.info("Updated vuln-ops system from SAST sync: sastSystemId={}, id={}",
                request.getSastSystemId(), saved.getId());
        return SastSystemUpsertResponseDto.builder()
                .vulnOpsSystemId(saved.getId())
                .sastSystemId(saved.getSastSystemId())
                .systemName(saved.getSystemName())
                .businessLine(saved.getBusinessLine())
                .created(false)
                .updated(true)
                .matchedBy(matchedBy)
                .build();
    }

    private Optional<System> findByIdentity(String systemName, String businessLine, String systemOwner) {
        String normName = normalize(systemName);
        String normLine = normalize(businessLine);
        String normOwner = normalize(systemOwner);
        return systemRepository.findAll().stream()
                .filter(s -> normalize(s.getSystemName()).equals(normName))
                .filter(s -> normalize(s.getBusinessLine()).equals(normLine))
                .filter(s -> normalize(s.getSystemOwner()).equals(normOwner))
                .findFirst();
    }

    private BusinessLine ensureBusinessLine(String businessLineName) {
        String name = businessLineName.trim();
        return businessLineRepository.findByName(name)
                .orElseGet(() -> {
                    BusinessLine bl = new BusinessLine();
                    bl.setName(name);
                    bl.setType(BusinessLineService.TYPE_BUSINESS_LINE);
                    bl.setEnabled(true);
                    bl.setSortOrder(0);
                    bl.setCreatedAt(new Date());
                    bl.setUpdatedAt(new Date());
                    BusinessLine saved = businessLineRepository.save(bl);
                    logger.info("Auto-created business line for SAST sync: {}", name);
                    return saved;
                });
    }

    private String resolveAbbreviation(SastSystemUpsertRequestDto request) {
        if (StringUtils.hasText(request.getSystemAbbreviation())) {
            return request.getSystemAbbreviation().trim();
        }
        String name = request.getSystemName().trim();
        return name.length() <= 20 ? name : name.substring(0, 20);
    }

    /** 同步侧可选字段：仓库地址、是否面向互联网（缺省否）。测试信息由漏洞平台侧维护，不覆盖。 */
    private void applyOptionalFields(System system, SastSystemUpsertRequestDto request) {
        if (request.getRepositoryUrl() != null) {
            String url = request.getRepositoryUrl().trim();
            system.setRepositoryUrl(url.isEmpty() ? null : url);
        }
        if (request.getInternetFacing() != null) {
            system.setInternetFacing(request.getInternetFacing());
        } else if (system.getInternetFacing() == null) {
            system.setInternetFacing(Boolean.FALSE);
        }
    }

    private void validateRequest(SastSystemUpsertRequestDto request) {
        if (request == null || request.getSastSystemId() == null) {
            throw new IllegalArgumentException("sastSystemId is required");
        }
        if (!StringUtils.hasText(request.getSystemName())) {
            throw new IllegalArgumentException("systemName is required");
        }
        if (!StringUtils.hasText(request.getBusinessLineName())) {
            throw new IllegalArgumentException("businessLineName is required");
        }
        if (!StringUtils.hasText(request.getSystemOwner())) {
            throw new IllegalArgumentException("systemOwner is required");
        }
    }

    static String normalize(String value) {
        if (value == null) {
            return "";
        }
        return value.trim().toLowerCase().replaceAll("\\s+", " ");
    }

    private SastSystemListItemDto toListItem(System system) {
        return SastSystemListItemDto.builder()
                .id(system.getId())
                .sastSystemId(system.getSastSystemId())
                .systemName(system.getSystemName())
                .systemAbbreviation(system.getSystemAbbreviation())
                .businessLine(system.getBusinessLine())
                .systemOwner(system.getSystemOwner())
                .build();
    }
}
