package com.audit.service;

import com.audit.dto.DateRangeDTO;
import com.audit.dto.PeriodRequirementItemDto;
import com.audit.dto.PeriodStatisticsDto;
import com.audit.dto.PeriodVulnerabilityItemDto;
import com.audit.model.Requirement;
import com.audit.model.User;
import com.audit.model.Vulnerability;
import com.audit.util.DateUtil;
import com.audit.util.VulnerabilityStatus;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.Comparator;
import java.util.List;
import java.util.stream.Collectors;

@Service
public class PeriodStatisticsService {

    @Autowired
    private VulnerabilityService vulnerabilityService;

    @Autowired
    private RequirementService requirementService;

    public PeriodStatisticsDto getPeriodStatistics(User user, String startDate, String endDate) {
        if (!StringUtils.hasText(startDate) || !StringUtils.hasText(endDate)) {
            throw new IllegalArgumentException("开始日期与结束日期不能为空");
        }

        List<PeriodVulnerabilityItemDto> vulnerabilities = vulnerabilityService.getAllVulnerabilities(user).stream()
                .filter(VulnerabilityService::isEffectiveVulnerability)
                .filter(v -> DateUtil.isDateStringInRange(v.getDiscoveryDate(), startDate, endDate))
                .sorted(Comparator.comparing(Vulnerability::getDiscoveryDate,
                        Comparator.nullsLast(Comparator.reverseOrder())))
                .map(this::toVulnerabilityItem)
                .collect(Collectors.toList());

        List<PeriodRequirementItemDto> requirements = requirementService.getAllRequirementsForUser(user).stream()
                .filter(r -> DateUtil.isDateInRange(r.getCreatedAt(), startDate, endDate))
                .sorted(Comparator.comparing(Requirement::getCreatedAt,
                        Comparator.nullsLast(Comparator.reverseOrder())))
                .map(this::toRequirementItem)
                .collect(Collectors.toList());

        return new PeriodStatisticsDto(
                new DateRangeDTO(startDate, endDate),
                vulnerabilities.size(),
                requirements.size(),
                vulnerabilities,
                requirements);
    }

    private PeriodVulnerabilityItemDto toVulnerabilityItem(Vulnerability v) {
        return new PeriodVulnerabilityItemDto(
                v.getId() != null ? v.getId().toString() : null,
                v.getSystemName(),
                v.getSystemVersion(),
                v.getName(),
                v.getSeverity(),
                v.getType(),
                v.getDiscoveryDate(),
                v.getDiscoveryType(),
                v.getStatus(),
                VulnerabilityStatus.toDisplayLabel(v.getStatus()),
                StringUtils.hasText(v.getFixStatus())
                        ? v.getFixStatus()
                        : VulnerabilityStatus.toFixStatus(v.getStatus()),
                v.getVulContent(),
                v.getSystemOwner());
    }

    private PeriodRequirementItemDto toRequirementItem(Requirement r) {
        String systemName = r.getSystem() != null ? r.getSystem().getSystemName() : null;
        String businessLine = r.getSystem() != null ? r.getSystem().getBusinessLine() : null;
        String reviewerName = r.getReviewer() != null ? r.getReviewer().getUsername() : null;
        return new PeriodRequirementItemDto(
                r.getId(),
                r.getName(),
                systemName,
                businessLine,
                r.getStatus(),
                r.getResult(),
                reviewerName,
                r.getCreatedAt(),
                r.getReviewNotes());
    }
}
