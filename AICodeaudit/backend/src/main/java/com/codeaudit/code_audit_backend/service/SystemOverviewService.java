package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.SystemOverviewDto;
import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.finding.FindingStatus;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;

@Service
public class SystemOverviewService {

    private static final String[] MONTH_NAMES_CN = {
            "一月", "二月", "三月", "四月", "五月", "六月",
            "七月", "八月", "九月", "十月", "十一月", "十二月"
    };

    private static final DateTimeFormatter DT_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    private static final Map<String, String> STATUS_LABELS = new LinkedHashMap<>();
    private static final Map<String, String> SEVERITY_LABELS = new LinkedHashMap<>();
    private static final Map<String, String> KIND_LABELS = new LinkedHashMap<>();

    static {
        STATUS_LABELS.put(FindingStatus.OPEN.getValue(), "待处理");
        STATUS_LABELS.put(FindingStatus.CONFIRMED.getValue(), "已确认");
        STATUS_LABELS.put(FindingStatus.FIXED.getValue(), "已修复");
        STATUS_LABELS.put(FindingStatus.FALSE_POSITIVE.getValue(), "误报");
        STATUS_LABELS.put(FindingStatus.RISK_ACCEPTED.getValue(), "风险接受");
        STATUS_LABELS.put(FindingStatus.IGNORED.getValue(), "已忽略");

        SEVERITY_LABELS.put("critical", "严重");
        SEVERITY_LABELS.put("high", "高危");
        SEVERITY_LABELS.put("medium", "中危");
        SEVERITY_LABELS.put("low", "低危");
        SEVERITY_LABELS.put("info", "提示");

        KIND_LABELS.put("sast", "SAST");
        KIND_LABELS.put("sca", "SCA");
    }

    private final SystemRepository systemRepository;
    private final ProjectRepository projectRepository;
    private final ProjectFindingRepository projectFindingRepository;
    private final AuditTaskRepository auditTaskRepository;

    public SystemOverviewService(
            SystemRepository systemRepository,
            ProjectRepository projectRepository,
            ProjectFindingRepository projectFindingRepository,
            AuditTaskRepository auditTaskRepository) {
        this.systemRepository = systemRepository;
        this.projectRepository = projectRepository;
        this.projectFindingRepository = projectFindingRepository;
        this.auditTaskRepository = auditTaskRepository;
    }

    public SystemOverviewDto getOverview(Long systemId, Integer year) {
        System system = systemRepository.findById(systemId)
                .orElseThrow(() -> new IllegalArgumentException("系统不存在: " + systemId));
        int selectedYear = year != null ? year : LocalDate.now().getYear();

        List<Project> projects = projectRepository.findBySystemId(systemId);
        List<Long> projectIds = projects.stream().map(Project::getId).collect(Collectors.toList());

        List<ProjectFinding> findings = new ArrayList<>();
        for (Long projectId : projectIds) {
            findings.addAll(projectFindingRepository.findByProject_Id(projectId));
        }

        Map<Long, Project> projectById = projects.stream()
                .collect(Collectors.toMap(Project::getId, p -> p, (a, b) -> a));

        List<AuditTask> allTasks = new ArrayList<>();
        for (Long projectId : projectIds) {
            allTasks.addAll(auditTaskRepository.findByProjectId(projectId));
        }
        allTasks.sort(Comparator
                .comparing(AuditTask::getEndTime, Comparator.nullsLast(Comparator.reverseOrder()))
                .thenComparing(AuditTask::getId, Comparator.nullsLast(Comparator.reverseOrder())));

        return SystemOverviewDto.builder()
                .system(toSystemInfo(system))
                .selectedYear(selectedYear)
                .kpi(buildKpi(findings, projects, allTasks))
                .ai(buildAiSummary(findings))
                .findingsByStatus(buildStatusCounts(findings))
                .findingsBySeverity(buildSeverityCounts(findings, true))
                .findingsByKind(buildKindCounts(findings))
                .monthlyTrend(buildMonthlyTrend(findings, selectedYear))
                .recentFindings(buildRecentFindings(findings, projectById, 20))
                .projects(buildProjectSummaries(projects, findings, allTasks))
                .recentScans(buildRecentScans(allTasks, projectById, 20))
                .build();
    }

    private SystemOverviewDto.SystemInfo toSystemInfo(System system) {
        return SystemOverviewDto.SystemInfo.builder()
                .id(system.getId())
                .systemName(system.getSystemName())
                .systemShortName(system.getSystemShortName())
                .businessLine(system.getBusinessLine())
                .businessLineId(system.getBusinessLineId())
                .systemOwner(system.getSystemOwner())
                .repositoryUrl(system.getRepositoryUrl())
                .internetFacing(system.getInternetFacing())
                .createTime(formatDate(system.getCreateTime()))
                .updateTime(formatDate(system.getUpdateTime()))
                .build();
    }

    private SystemOverviewDto.Kpi buildKpi(
            List<ProjectFinding> findings,
            List<Project> projects,
            List<AuditTask> tasks) {
        int open = 0;
        int confirmed = 0;
        int fixed = 0;
        int highAndAbove = 0;
        for (ProjectFinding f : findings) {
            String status = normalizeStatus(f.getStatus());
            if (FindingStatus.OPEN.getValue().equals(status)) {
                open++;
            } else if (FindingStatus.CONFIRMED.getValue().equals(status)) {
                confirmed++;
            } else if (FindingStatus.FIXED.getValue().equals(status)) {
                fixed++;
            }
            if (isActive(status) && isHighOrAbove(f.getSeverity())) {
                highAndAbove++;
            }
        }
        String lastScanAt = tasks.stream()
                .map(t -> t.getEndTime() != null ? t.getEndTime() : t.getStartTime())
                .filter(Objects::nonNull)
                .max(LocalDateTime::compareTo)
                .map(this::formatDateTime)
                .orElse(null);
        return SystemOverviewDto.Kpi.builder()
                .openCount(open)
                .confirmedCount(confirmed)
                .highAndAboveCount(highAndAbove)
                .fixedCount(fixed)
                .totalFindings(findings.size())
                .projectCount(projects.size())
                .lastScanAt(lastScanAt)
                .build();
    }

    private SystemOverviewDto.AiSummary buildAiSummary(List<ProjectFinding> findings) {
        int audited = 0;
        int pending = 0;
        for (ProjectFinding f : findings) {
            if (!isActive(normalizeStatus(f.getStatus()))) {
                continue;
            }
            if (StringUtils.hasText(f.getAiAuditConclusion()) || StringUtils.hasText(f.getAiAuditResult())) {
                audited++;
            } else {
                pending++;
            }
        }
        return SystemOverviewDto.AiSummary.builder()
                .auditedCount(audited)
                .pendingCount(pending)
                .totalEligible(audited + pending)
                .build();
    }

    private List<SystemOverviewDto.CountItem> buildStatusCounts(List<ProjectFinding> findings) {
        Map<String, Long> counts = new LinkedHashMap<>();
        for (String key : STATUS_LABELS.keySet()) {
            counts.put(key, 0L);
        }
        for (ProjectFinding f : findings) {
            String status = normalizeStatus(f.getStatus());
            counts.put(status, counts.getOrDefault(status, 0L) + 1);
        }
        List<SystemOverviewDto.CountItem> items = new ArrayList<>();
        for (Map.Entry<String, Long> e : counts.entrySet()) {
            if (e.getValue() <= 0) {
                continue;
            }
            items.add(SystemOverviewDto.CountItem.builder()
                    .key(e.getKey())
                    .name(STATUS_LABELS.getOrDefault(e.getKey(), e.getKey()))
                    .value(e.getValue())
                    .build());
        }
        return items;
    }

    private List<SystemOverviewDto.CountItem> buildSeverityCounts(List<ProjectFinding> findings, boolean activeOnly) {
        Map<String, Long> counts = new LinkedHashMap<>();
        for (String key : SEVERITY_LABELS.keySet()) {
            counts.put(key, 0L);
        }
        for (ProjectFinding f : findings) {
            if (activeOnly && !isActive(normalizeStatus(f.getStatus()))) {
                continue;
            }
            String sev = normalizeSeverity(f.getSeverity());
            counts.put(sev, counts.getOrDefault(sev, 0L) + 1);
        }
        List<SystemOverviewDto.CountItem> items = new ArrayList<>();
        for (Map.Entry<String, Long> e : counts.entrySet()) {
            items.add(SystemOverviewDto.CountItem.builder()
                    .key(e.getKey())
                    .name(SEVERITY_LABELS.getOrDefault(e.getKey(), e.getKey()))
                    .value(e.getValue())
                    .build());
        }
        return items;
    }

    private List<SystemOverviewDto.CountItem> buildKindCounts(List<ProjectFinding> findings) {
        Map<String, Long> counts = new LinkedHashMap<>();
        for (String key : KIND_LABELS.keySet()) {
            counts.put(key, 0L);
        }
        for (ProjectFinding f : findings) {
            String kind = f.getKind() == null ? "" : f.getKind().trim().toLowerCase(Locale.ROOT);
            if (!counts.containsKey(kind)) {
                continue;
            }
            counts.put(kind, counts.get(kind) + 1);
        }
        List<SystemOverviewDto.CountItem> items = new ArrayList<>();
        for (Map.Entry<String, Long> e : counts.entrySet()) {
            items.add(SystemOverviewDto.CountItem.builder()
                    .key(e.getKey())
                    .name(KIND_LABELS.get(e.getKey()))
                    .value(e.getValue())
                    .build());
        }
        return items;
    }

    private List<SystemOverviewDto.MonthlyTrend> buildMonthlyTrend(List<ProjectFinding> findings, int year) {
        long[] news = new long[12];
        long[] confirmed = new long[12];
        long[] fixed = new long[12];
        for (ProjectFinding f : findings) {
            LocalDateTime t = f.getFirstSeenAt() != null ? f.getFirstSeenAt() : f.getCreatedAt();
            if (t == null || t.getYear() != year) {
                continue;
            }
            int idx = t.getMonthValue() - 1;
            news[idx]++;
            String status = normalizeStatus(f.getStatus());
            if (FindingStatus.CONFIRMED.getValue().equals(status)) {
                confirmed[idx]++;
            } else if (FindingStatus.FIXED.getValue().equals(status)) {
                LocalDateTime changed = f.getLastStatusChangedAt() != null ? f.getLastStatusChangedAt() : t;
                if (changed.getYear() == year) {
                    fixed[changed.getMonthValue() - 1]++;
                }
            }
        }
        List<SystemOverviewDto.MonthlyTrend> trend = new ArrayList<>();
        for (int i = 0; i < 12; i++) {
            trend.add(SystemOverviewDto.MonthlyTrend.builder()
                    .month(MONTH_NAMES_CN[i])
                    .monthIndex(i + 1)
                    .newFindings(news[i])
                    .confirmed(confirmed[i])
                    .fixed(fixed[i])
                    .build());
        }
        return trend;
    }

    private List<SystemOverviewDto.RecentFinding> buildRecentFindings(
            List<ProjectFinding> findings,
            Map<Long, Project> projectById,
            int limit) {
        return findings.stream()
                .sorted(Comparator
                        .comparing(ProjectFinding::getUpdatedAt, Comparator.nullsLast(Comparator.reverseOrder()))
                        .thenComparing(ProjectFinding::getId, Comparator.nullsLast(Comparator.reverseOrder())))
                .limit(limit)
                .map(f -> {
                    Project p = f.getProject() != null ? f.getProject() : projectById.get(
                            f.getProject() != null ? f.getProject().getId() : null);
                    Long projectId = f.getProject() != null ? f.getProject().getId() : null;
                    if (p == null && projectId != null) {
                        p = projectById.get(projectId);
                    }
                    return SystemOverviewDto.RecentFinding.builder()
                            .id(f.getId())
                            .projectId(p != null ? p.getId() : projectId)
                            .projectName(p != null ? p.getName() : null)
                            .projectVersion(p != null ? p.getVersion() : null)
                            .kind(f.getKind())
                            .status(normalizeStatus(f.getStatus()))
                            .severity(normalizeSeverity(f.getSeverity()))
                            .title(f.getTitle())
                            .vulnNo(f.getVulnNo())
                            .firstSeenAt(formatDateTime(f.getFirstSeenAt() != null ? f.getFirstSeenAt() : f.getCreatedAt()))
                            .aiAudited(StringUtils.hasText(f.getAiAuditConclusion())
                                    || StringUtils.hasText(f.getAiAuditResult()))
                            .build();
                })
                .collect(Collectors.toList());
    }

    private List<SystemOverviewDto.ProjectVersionSummary> buildProjectSummaries(
            List<Project> projects,
            List<ProjectFinding> findings,
            List<AuditTask> tasks) {
        Map<Long, List<ProjectFinding>> byProject = findings.stream()
                .filter(f -> f.getProject() != null && f.getProject().getId() != null)
                .collect(Collectors.groupingBy(f -> f.getProject().getId()));
        Map<Long, AuditTask> lastTaskByProject = new HashMap<>();
        for (AuditTask task : tasks) {
            if (task.getProject() == null || task.getProject().getId() == null) {
                continue;
            }
            Long pid = task.getProject().getId();
            if (!lastTaskByProject.containsKey(pid)) {
                lastTaskByProject.put(pid, task);
            }
        }

        List<SystemOverviewDto.ProjectVersionSummary> result = new ArrayList<>();
        for (Project p : projects) {
            List<ProjectFinding> pf = byProject.getOrDefault(p.getId(), java.util.Collections.emptyList());
            int open = 0;
            int confirmed = 0;
            int high = 0;
            for (ProjectFinding f : pf) {
                String status = normalizeStatus(f.getStatus());
                if (FindingStatus.OPEN.getValue().equals(status)) {
                    open++;
                } else if (FindingStatus.CONFIRMED.getValue().equals(status)) {
                    confirmed++;
                }
                if (isActive(status) && isHighOrAbove(f.getSeverity())) {
                    high++;
                }
            }
            AuditTask last = lastTaskByProject.get(p.getId());
            result.add(SystemOverviewDto.ProjectVersionSummary.builder()
                    .projectId(p.getId())
                    .name(p.getName())
                    .version(p.getVersion())
                    .language(p.getLanguage())
                    .status(p.getStatus() != null ? p.getStatus().name() : null)
                    .configCompleted(Boolean.TRUE.equals(p.getConfigCompleted()))
                    .auditCompleted(Boolean.TRUE.equals(p.getAuditCompleted()))
                    .totalFindings(pf.size())
                    .openCount(open)
                    .confirmedCount(confirmed)
                    .highAndAboveCount(high)
                    .lastScanAt(last == null ? null : formatDateTime(
                            last.getEndTime() != null ? last.getEndTime() : last.getStartTime()))
                    .lastTaskId(last == null ? null : last.getId())
                    .build());
        }
        result.sort(Comparator.comparing(SystemOverviewDto.ProjectVersionSummary::getVersion,
                Comparator.nullsLast(String::compareTo)).reversed());
        return result;
    }

    private List<SystemOverviewDto.RecentScan> buildRecentScans(
            List<AuditTask> tasks,
            Map<Long, Project> projectById,
            int limit) {
        List<SystemOverviewDto.RecentScan> result = new ArrayList<>();
        for (AuditTask task : tasks) {
            if (result.size() >= limit) {
                break;
            }
            Project p = task.getProject();
            if (p == null && task.getProject() != null) {
                p = projectById.get(task.getProject().getId());
            } else if (p != null && p.getId() != null) {
                p = projectById.getOrDefault(p.getId(), p);
            }
            result.add(SystemOverviewDto.RecentScan.builder()
                    .taskId(task.getId())
                    .projectId(p != null ? p.getId() : null)
                    .projectName(p != null ? p.getName() : null)
                    .projectVersion(p != null ? p.getVersion() : null)
                    .taskName(task.getName())
                    .status(task.getStatus() != null ? task.getStatus().name() : null)
                    .scanType(task.getScanType() != null ? task.getScanType().name() : null)
                    .engine(task.getEngine())
                    .revision(task.getRevision())
                    .startTime(formatDateTime(task.getStartTime()))
                    .endTime(formatDateTime(task.getEndTime()))
                    .progressPercent(task.getProgressPercent())
                    .build());
        }
        return result;
    }

    private static boolean isActive(String status) {
        return FindingStatus.OPEN.getValue().equals(status)
                || FindingStatus.CONFIRMED.getValue().equals(status);
    }

    private static boolean isHighOrAbove(String severity) {
        String sev = normalizeSeverity(severity);
        return "critical".equals(sev) || "high".equals(sev);
    }

    private static String normalizeStatus(String status) {
        if (!StringUtils.hasText(status)) {
            return FindingStatus.OPEN.getValue();
        }
        String v = status.trim().toLowerCase(Locale.ROOT);
        return FindingStatus.isValid(v) ? v : FindingStatus.OPEN.getValue();
    }

    private static String normalizeSeverity(String severity) {
        if (!StringUtils.hasText(severity)) {
            return "medium";
        }
        String v = severity.trim().toLowerCase(Locale.ROOT);
        if ("严重".equals(severity.trim()) || "critical".equals(v)) {
            return "critical";
        }
        if ("高危".equals(severity.trim()) || "高".equals(severity.trim()) || "high".equals(v)) {
            return "high";
        }
        if ("中危".equals(severity.trim()) || "中".equals(severity.trim()) || "medium".equals(v)) {
            return "medium";
        }
        if ("低危".equals(severity.trim()) || "低".equals(severity.trim()) || "low".equals(v)) {
            return "low";
        }
        if ("提示".equals(severity.trim()) || "info".equals(v) || "informational".equals(v)) {
            return "info";
        }
        return v;
    }

    private String formatDateTime(LocalDateTime time) {
        return time == null ? null : time.format(DT_FMT);
    }

    private String formatDate(java.util.Date date) {
        if (date == null) {
            return null;
        }
        return DT_FMT.format(LocalDateTime.ofInstant(date.toInstant(), java.time.ZoneId.systemDefault()));
    }
}
