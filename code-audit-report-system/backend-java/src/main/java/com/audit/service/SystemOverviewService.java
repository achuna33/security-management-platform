package com.audit.service;

import com.audit.dto.*;
import com.audit.exception.ResourceNotFoundException;
import com.audit.model.Project;
import com.audit.model.Requirement;
import com.audit.model.System;
import com.audit.model.User;
import com.audit.model.Vulnerability;
import com.audit.model.VersionStatistics;
import com.audit.repository.ProjectRepository;
import com.audit.repository.RequirementRepository;
import com.audit.repository.VulnerabilityRepository;
import com.audit.util.DateUtil;
import com.audit.util.VulnerabilityStatus;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.time.ZoneId;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.stream.Collectors;

@Service
public class SystemOverviewService {

  private static final String[] MONTH_NAMES_CN = {
      "一月", "二月", "三月", "四月", "五月", "六月",
      "七月", "八月", "九月", "十月", "十一月", "十二月"
  };

  @Autowired
  private SystemService systemService;

  @Autowired
  private DashboardService dashboardService;

  @Autowired
  private VulnerabilityRepository vulnerabilityRepository;

  @Autowired
  private RequirementRepository requirementRepository;

  @Autowired
  private ProjectRepository projectRepository;

  @Autowired
  private VulnerabilityService vulnerabilityService;

  @Autowired
  private SystemOverviewExportService systemOverviewExportService;

  public SystemOverviewDto getOverview(Long systemId, Integer year, User user) {
    System system = systemService.getAccessibleSystemById(systemId, user)
        .orElseThrow(() -> new ResourceNotFoundException("System not found with id: " + systemId));

    String systemName = system.getSystemName();
    int selectedYear = year != null ? year : LocalDate.now().getYear();

    Optional<Project> project = projectRepository.findBySystemId(system.getId());
    if (!project.isPresent()) {
      project = projectRepository.findFirstByName(systemName);
    }
    Long projectId = project.map(Project::getId).orElse(null);

    List<Vulnerability> allSystemRecords = vulnerabilityRepository.findBySystemName(systemName);
    List<Vulnerability> systemVulns = allSystemRecords.stream()
        .filter(VulnerabilityService::isEffectiveVulnerability)
        .collect(Collectors.toList());

    SystemOverviewKpiDto kpi = buildKpi(system, systemVulns);
    List<CountItemDto> byStatus = buildStatusCounts(systemName);
    List<CountItemDto> bySeverity = buildSeverityCounts(systemName);
    List<SystemTrendDTO> monthlyTrend = dashboardService.getSystemTrendBySystemName(systemName, selectedYear, user);
    VulnerabilityComplianceDto compliance = buildCompliance(systemVulns);
    List<PeriodVulnerabilityItemDto> recent = buildRecentVulnerabilities(systemVulns);
    List<Requirement> requirements = requirementRepository.findBySystemId(system.getId());
    List<CountItemDto> requirementByStatus = buildRequirementStatusCounts(requirements);
    List<PeriodRequirementItemDto> requirementItems = buildRequirementItems(requirements);
    List<SystemVersionSummaryDto> versions = buildVersionSummaries(systemName, allSystemRecords, user);

    return new SystemOverviewDto(
        system,
        projectId,
        selectedYear,
        kpi,
        byStatus,
        bySeverity,
        monthlyTrend,
        compliance,
        recent,
        requirementByStatus,
        requirementItems,
        versions);
  }

  public SystemCompareDto compareSystems(List<Long> ids, Integer year, User user) {
    if (ids == null || ids.size() < 2 || ids.size() > 8) {
      throw new IllegalArgumentException("请选择 2-8 个系统进行对比");
    }
    int selectedYear = year != null ? year : LocalDate.now().getYear();
    LocalDate today = LocalDate.now();

    List<SystemCompareItemDto> items = new ArrayList<>();
    List<String> systemNames = new ArrayList<>();

    for (Long id : ids) {
      System system = systemService.getAccessibleSystemById(id, user)
          .orElseThrow(() -> new ResourceNotFoundException("System not found with id: " + id));
      systemNames.add(system.getSystemName());

      List<Vulnerability> systemVulns = vulnerabilityRepository.findBySystemName(system.getSystemName()).stream()
          .filter(VulnerabilityService::isEffectiveVulnerability)
          .collect(Collectors.toList());

      List<Vulnerability> active = systemVulns.stream()
          .filter(v -> VulnerabilityStatus.isActive(v.getStatus()))
          .collect(Collectors.toList());
      long overdue = active.stream().filter(v -> isOverdue(v, today)).count();
      long pendingRequirements = requirementRepository.countPendingBySystemId(system.getId());

      List<Vulnerability> closed = systemVulns.stream()
          .filter(v -> VulnerabilityStatus.CLOSED.equals(v.getStatus()))
          .collect(Collectors.toList());
      long compliant = closed.stream().filter(this::isSlaCompliant).count();
      double slaRate = closed.isEmpty() ? 100.0 : (compliant * 100.0 / closed.size());

      items.add(new SystemCompareItemDto(
          system.getId(),
          system.getSystemName(),
          system.getSystemAbbreviation(),
          system.getBusinessLine(),
          active.size(),
          overdue,
          Math.round(slaRate * 100.0) / 100.0,
          pendingRequirements));
    }

    return new SystemCompareDto(selectedYear, items, buildCombinedTrend(systemNames, selectedYear));
  }

  public byte[] exportOverview(Long systemId, Integer year, User user) throws java.io.IOException {
    SystemOverviewDto overview = getOverview(systemId, year, user);
    return systemOverviewExportService.exportOverview(overview);
  }

  public List<SystemListItemDto> getAllSystemsWithSummary(User user) {
    List<System> systems = systemService.getAllSystems(user);

    Map<String, Long> activeBySystemName = vulnerabilityRepository.countActiveGroupBySystemName().stream()
        .collect(Collectors.toMap(row -> (String) row[0], row -> (Long) row[1]));

    Map<Long, Long> pendingBySystemId = requirementRepository.countPendingGroupBySystemId().stream()
        .collect(Collectors.toMap(row -> (Long) row[0], row -> (Long) row[1]));

    return systems.stream()
        .map(system -> {
          long activeVulnCount = activeBySystemName.getOrDefault(system.getSystemName(), 0L);
          long pendingRequirementCount = pendingBySystemId.getOrDefault(system.getId(), 0L);
          return toListItem(system, activeVulnCount, pendingRequirementCount);
        })
        .collect(Collectors.toList());
  }

  private SystemListItemDto toListItem(System system, long activeVulnCount, long pendingRequirementCount) {
    return new SystemListItemDto(
        system.getId(),
        system.getSystemName(),
        system.getSystemAbbreviation(),
        system.getSystemOwner(),
        system.getBusinessLine(),
        system.getBusinessLineId(),
        system.getRepositoryUrl(),
        system.getTestInfo(),
        system.getInternetFacing() != null ? system.getInternetFacing() : Boolean.FALSE,
        system.getCreatedAt(),
        system.getUpdatedAt(),
        activeVulnCount,
        pendingRequirementCount);
  }

  private SystemOverviewKpiDto buildKpi(System system, List<Vulnerability> systemVulns) {
    LocalDate today = LocalDate.now();
    List<Vulnerability> active = systemVulns.stream()
        .filter(v -> VulnerabilityStatus.isActive(v.getStatus()))
        .collect(Collectors.toList());

    long overdue = active.stream().filter(v -> isOverdue(v, today)).count();
    long pendingRequirements = requirementRepository.countPendingBySystemId(system.getId());
    Set<String> versions = systemVulns.stream()
        .map(Vulnerability::getSystemVersion)
        .filter(Objects::nonNull)
        .filter(v -> !v.isEmpty())
        .collect(Collectors.toCollection(LinkedHashSet::new));
    LocalDate lastAuditDateValue = vulnerabilityRepository
        .findLatestDiscoveryDateValueBySystemName(system.getSystemName());
    String lastAuditDate = DateUtil.toChineseDate(lastAuditDateValue);

    List<Vulnerability> closed = systemVulns.stream()
        .filter(v -> VulnerabilityStatus.CLOSED.equals(v.getStatus()))
        .collect(Collectors.toList());
    long compliant = closed.stream().filter(this::isSlaCompliant).count();
    double slaRate = closed.isEmpty() ? 100.0 : (compliant * 100.0 / closed.size());

    return new SystemOverviewKpiDto(
        active.size(),
        overdue,
        Math.round(slaRate * 100.0) / 100.0,
        pendingRequirements,
        versions.size(),
        lastAuditDate);
  }

  private List<SystemTrendDTO> buildCombinedTrend(List<String> systemNames, int year) {
    String yearStr = String.valueOf(year);
    Map<String, Map<String, Long>> perSystemMonth = new LinkedHashMap<>();
    for (String name : systemNames) {
      Map<String, Long> monthMap = initMonthCountMap();
      for (Object[] row : vulnerabilityRepository.countByYearAndSystemNameGroupByMonth(yearStr, name)) {
        String monthNum = toMonthKey(row[0]);
        Long count = toLong(row[1]);
        if (monthMap.containsKey(monthNum)) {
          monthMap.put(monthNum, count);
        }
      }
      perSystemMonth.put(name, monthMap);
    }

    List<SystemTrendDTO> trends = new ArrayList<>();
    for (int i = 1; i <= 12; i++) {
      String monthKey = String.format("%02d", i);
      Map<String, Long> counts = new LinkedHashMap<>();
      for (String name : systemNames) {
        counts.put(name, perSystemMonth.get(name).getOrDefault(monthKey, 0L));
      }
      trends.add(new SystemTrendDTO(MONTH_NAMES_CN[i - 1], counts));
    }
    return trends;
  }

  private Map<String, Long> initMonthCountMap() {
    Map<String, Long> map = new LinkedHashMap<>();
    for (int i = 1; i <= 12; i++) {
      map.put(String.format("%02d", i), 0L);
    }
    return map;
  }

  private String toMonthKey(Object value) {
    if (value == null) {
      return null;
    }
    if (value instanceof Number) {
      return String.format("%02d", ((Number) value).intValue());
    }
    String text = value.toString().trim();
    if (text.isEmpty()) {
      return null;
    }
    try {
      return String.format("%02d", Integer.parseInt(text));
    } catch (NumberFormatException ex) {
      return text;
    }
  }

  private Long toLong(Object value) {
    if (value == null) {
      return 0L;
    }
    if (value instanceof Number) {
      return ((Number) value).longValue();
    }
    return Long.parseLong(value.toString());
  }

  private List<CountItemDto> buildStatusCounts(String systemName) {
    return vulnerabilityRepository.countByStatusAndSystemName(systemName).stream()
        .map(row -> new CountItemDto(
            VulnerabilityStatus.toDisplayLabel((String) row[0]),
            (Long) row[1]))
        .sorted(Comparator.comparing(CountItemDto::getLabel))
        .collect(Collectors.toList());
  }

  private List<CountItemDto> buildSeverityCounts(String systemName) {
    return vulnerabilityRepository.countActiveBySeverityAndSystemName(systemName).stream()
        .map(row -> new CountItemDto(
            row[0] != null ? (String) row[0] : "未知",
            (Long) row[1]))
        .sorted((a, b) -> Long.compare(b.getCount(), a.getCount()))
        .collect(Collectors.toList());
  }

  private VulnerabilityComplianceDto buildCompliance(List<Vulnerability> systemVulns) {
    LocalDate today = LocalDate.now();
    List<Vulnerability> closed = systemVulns.stream()
        .filter(v -> VulnerabilityStatus.CLOSED.equals(v.getStatus()))
        .collect(Collectors.toList());

    long compliant = closed.stream().filter(this::isSlaCompliant).count();
    long violated = closed.size() - compliant;
    double complianceRate = closed.isEmpty() ? 0.0 : (compliant * 100.0 / closed.size());

    double avgMttr = closed.stream()
        .mapToDouble(this::mttrDays)
        .filter(d -> d >= 0)
        .average()
        .orElse(0.0);

    List<Vulnerability> active = systemVulns.stream()
        .filter(v -> VulnerabilityStatus.isActive(v.getStatus()))
        .collect(Collectors.toList());
    long activeOverdue = active.stream().filter(v -> isOverdue(v, today)).count();

    Map<String, List<Vulnerability>> bySeverity = closed.stream()
        .collect(Collectors.groupingBy(v -> v.getSeverity() != null ? v.getSeverity() : "未知"));

    List<VulnerabilityComplianceDto.SeverityComplianceItem> severityItems = bySeverity.entrySet().stream()
        .map(entry -> {
          List<Vulnerability> items = entry.getValue();
          long sevCompliant = items.stream().filter(this::isSlaCompliant).count();
          double sevRate = items.isEmpty() ? 0.0 : (sevCompliant * 100.0 / items.size());
          double sevMttr = items.stream().mapToDouble(this::mttrDays).filter(d -> d >= 0).average().orElse(0.0);
          return new VulnerabilityComplianceDto.SeverityComplianceItem(
              entry.getKey(), items.size(), sevCompliant, sevRate, sevMttr);
        })
        .sorted(Comparator.comparing(VulnerabilityComplianceDto.SeverityComplianceItem::getSeverity))
        .collect(Collectors.toList());

    return new VulnerabilityComplianceDto(
        closed.size(), compliant, violated, complianceRate, avgMttr,
        activeOverdue, active.size(), severityItems);
  }

  private List<PeriodVulnerabilityItemDto> buildRecentVulnerabilities(List<Vulnerability> systemVulns) {
    return systemVulns.stream()
        .filter(v -> VulnerabilityStatus.isActive(v.getStatus()))
        .sorted(Comparator.comparing(Vulnerability::getCreatedAt, Comparator.nullsLast(Comparator.reverseOrder())))
        .limit(10)
        .map(this::toPeriodItem)
        .collect(Collectors.toList());
  }

  private List<CountItemDto> buildRequirementStatusCounts(List<Requirement> requirements) {
    return requirements.stream()
        .collect(Collectors.groupingBy(
            r -> r.getStatus() != null ? r.getStatus() : "unknown",
            Collectors.counting()))
        .entrySet().stream()
        .map(e -> new CountItemDto(toRequirementStatusLabel(e.getKey()), e.getValue()))
        .sorted(Comparator.comparing(CountItemDto::getLabel))
        .collect(Collectors.toList());
  }

  private List<PeriodRequirementItemDto> buildRequirementItems(List<Requirement> requirements) {
    return requirements.stream()
        .sorted(Comparator.comparing(Requirement::getUpdatedAt, Comparator.nullsLast(Comparator.reverseOrder())))
        .map(this::toRequirementItem)
        .collect(Collectors.toList());
  }

  private List<SystemVersionSummaryDto> buildVersionSummaries(
      String systemName, List<Vulnerability> allSystemRecords, User user) {
    List<VersionStatistics> stats = vulnerabilityService.getVersionStatistics(systemName, user);
    Map<String, List<Vulnerability>> byVersion = allSystemRecords.stream()
        .filter(v -> v.getSystemVersion() != null && !v.getSystemVersion().isEmpty())
        .collect(Collectors.groupingBy(Vulnerability::getSystemVersion));

    return stats.stream()
        .map(stat -> {
          List<Vulnerability> versionVulns = byVersion.getOrDefault(stat.getVersion(), Collections.emptyList());
          boolean noVulnRecord = versionVulns.stream().anyMatch(VulnerabilityService::isNoVulnerabilityRecord);
          Vulnerability latest = versionVulns.stream()
              .filter(v -> VulnerabilityService.isEffectiveVulnerability(v)
                  || VulnerabilityService.isNoVulnerabilityRecord(v))
              .filter(v -> v.getDiscoveryDate() != null)
              .max(Comparator.comparing(Vulnerability::getDiscoveryDate))
              .orElse(null);
          return new SystemVersionSummaryDto(
              stat.getVersion(),
              stat.getTotalVulnerabilities(),
              stat.getUnfixedVulnerabilities(),
              latest != null ? latest.getDiscoveryType() : null,
              latest != null ? latest.getDiscoveryDate() : null,
              noVulnRecord);
        })
        .sorted(Comparator.comparing(SystemVersionSummaryDto::getLastDiscoveryDate, Comparator.nullsLast(Comparator.reverseOrder())))
        .collect(Collectors.toList());
  }

  private String toRequirementStatusLabel(String status) {
    if (status == null) {
      return "未知";
    }
    switch (status) {
      case "pending":
        return "待评审";
      case "approved":
        return "已通过";
      case "rejected":
        return "已拒绝";
      case "in_progress":
        return "进行中";
      case "completed":
        return "已完成";
      default:
        return status;
    }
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

  private PeriodVulnerabilityItemDto toPeriodItem(Vulnerability v) {
    return new PeriodVulnerabilityItemDto(
        v.getId() != null ? String.valueOf(v.getId()) : null,
        v.getSystemName(),
        v.getSystemVersion(),
        v.getName(),
        v.getSeverity(),
        v.getType(),
        v.getDiscoveryDate(),
        v.getDiscoveryType(),
        v.getStatus(),
        VulnerabilityStatus.toDisplayLabel(v.getStatus()),
        org.springframework.util.StringUtils.hasText(v.getFixStatus())
            ? v.getFixStatus()
            : VulnerabilityStatus.toFixStatus(v.getStatus()),
        v.getVulContent(),
        v.getSystemOwner());
  }

  private boolean isSlaCompliant(Vulnerability v) {
    if (v.getClosedAt() == null || v.getDueDate() == null) {
      return false;
    }
    LocalDate due = v.getDueDateValue() != null
        ? v.getDueDateValue()
        : DateUtil.parseFlexibleDate(v.getDueDate()).orElse(null);
    if (due == null) {
      return false;
    }
    LocalDate closed = v.getClosedAt().toInstant().atZone(ZoneId.systemDefault()).toLocalDate();
    return !closed.isAfter(due);
  }

  private double mttrDays(Vulnerability v) {
    if (v.getCreatedAt() == null || v.getClosedAt() == null) {
      return -1;
    }
    LocalDate start = v.getCreatedAt().toInstant().atZone(ZoneId.systemDefault()).toLocalDate();
    LocalDate end = v.getClosedAt().toInstant().atZone(ZoneId.systemDefault()).toLocalDate();
    return ChronoUnit.DAYS.between(start, end);
  }

  private boolean isOverdue(Vulnerability v, LocalDate today) {
    if (v.getDueDate() == null) {
      return false;
    }
    LocalDate due = v.getDueDateValue() != null
        ? v.getDueDateValue()
        : DateUtil.parseFlexibleDate(v.getDueDate()).orElse(null);
    return due != null && due.isBefore(today);
  }
}
