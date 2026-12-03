package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.dto.AuditStatus;
import com.codeaudit.code_audit_backend.dto.DefectAuditResponse;
import com.codeaudit.code_audit_backend.dto.DefectType;
import com.codeaudit.code_audit_backend.dto.DetectionDetails;
import com.codeaudit.code_audit_backend.dto.DetectionSummary;
import com.codeaudit.code_audit_backend.dto.OpsMetricsResponse;
import com.codeaudit.code_audit_backend.dto.RiskDistribution;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.repository.FindingActivityLogRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class OpsMetricsService {

    private static final DateTimeFormatter DT_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final ProjectFindingRepository projectFindingRepository;
    private final VulnerabilityRepository vulnerabilityRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final ProjectComponentRepository projectComponentRepository;
    private final AuditTaskRepository auditTaskRepository;
    private final FindingActivityLogRepository findingActivityLogRepository;
    private final FindingDiffService findingDiffService;
    private final FindingRegistryProperties findingRegistryProperties;

    public OpsMetricsResponse getProjectMetrics(Long projectId, Long taskId) {
        return getProjectMetrics(projectId, taskId, null);
    }

    public OpsMetricsResponse getProjectMetrics(Long projectId, Long taskId, String engine) {
        AuditTask task = resolveTask(projectId, taskId, engine);
        Long resolvedTaskId = task != null ? task.getId() : null;
        AuditTask componentTask = resolveComponentTask(projectId, taskId, engine);
        Long componentTaskId = componentTask != null ? componentTask.getId() : null;

        List<Vulnerability> sastRows = resolvedTaskId != null
                ? vulnerabilityRepository.findByAuditTaskId(resolvedTaskId)
                : new ArrayList<Vulnerability>();
        List<ComponentVulnerability> scaRows = componentTaskId != null
                ? componentVulnerabilityRepository.findByAuditTaskId(componentTaskId)
                : new ArrayList<ComponentVulnerability>();

        OpsMetricsResponse response = new OpsMetricsResponse();
        response.setDetection(buildDetection(sastRows, scaRows));
        response.setTriage(buildTriage(projectId));
        response.setAi(buildAi(projectId, sastRows, scaRows));
        response.setSla(buildSla(projectId));
        response.setScan(buildScan(projectId, task));
        response.setPolicy(buildPolicy());
        return response;
    }

    /** 处置策略（结果体验重做）：只读下发台账配置，前端据此做默认值与入口显隐，不回写。 */
    private OpsMetricsResponse.Policy buildPolicy() {
        OpsMetricsResponse.Policy policy = new OpsMetricsResponse.Policy();
        if (findingRegistryProperties != null) {
            policy.setRiskAcceptanceDefaultDays(findingRegistryProperties.getRiskAcceptanceDefaultDays());
            policy.setAiAutoApplySuggestion(findingRegistryProperties.isAiAutoApplySuggestion());
        }
        return policy;
    }

    public DefectAuditResponse getDefectAuditData(Long projectId, Long taskId, String engine) {
        AuditTask task = resolveTask(projectId, taskId, engine);
        Long resolvedTaskId = task != null ? task.getId() : null;
        List<Vulnerability> sastRows = resolvedTaskId != null
                ? vulnerabilityRepository.findByAuditTaskId(resolvedTaskId)
                : new ArrayList<Vulnerability>();
        OpsMetricsResponse metrics = getProjectMetrics(projectId, resolvedTaskId, engine);
        DefectAuditResponse response = new DefectAuditResponse();
        response.setTaskId(resolvedTaskId);
        response.setEngine(task != null
                ? AnalysisEngineCodes.normalize(task.getEngine())
                : AnalysisEngineCodes.normalize(engine));
        response.setDefectTypes(buildDefectTypes(task, metrics));
        response.setDetectionSummary(toDetectionSummary(metrics));
        response.setDetectionDetails(toDetectionDetails(metrics));
        response.setRiskDistribution(toRiskDistribution(metrics));
        response.setAuditStatus(toAuditStatus(sastRows));
        return response;
    }

    private AuditTask resolveTask(Long projectId, Long taskId, String engine) {
        if (taskId != null) {
            return auditTaskRepository.findById(taskId)
                    .filter(t -> t.getProject() != null && projectId.equals(t.getProject().getId()))
                    .filter(t -> !StringUtils.hasText(engine)
                            || AnalysisEngineCodes.normalize(engine)
                            .equals(AnalysisEngineCodes.normalize(t.getEngine())))
                    .orElse(null);
        }
        // SCAN 口径（TODO-114）：默认任务取最新正式扫描，对话快照不遮蔽 SAST 指标
        if (StringUtils.hasText(engine)) {
            return auditTaskRepository
                    .findTopByProjectIdAndEngineAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                            projectId,
                            AnalysisEngineCodes.normalize(engine),
                            AuditTask.TaskStatus.success,
                            AuditTask.TaskKind.SCAN)
                    .orElse(null);
        }
        return auditTaskRepository
                .findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                        projectId, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN)
                .orElse(null);
    }

    /** 组件口径（含对话快照，TODO-114）：SCA 行取数用；指定 taskId 时与 SAST 同任务。 */
    private AuditTask resolveComponentTask(Long projectId, Long taskId, String engine) {
        if (taskId != null) {
            return resolveTask(projectId, taskId, engine);
        }
        if (StringUtils.hasText(engine)) {
            return auditTaskRepository
                    .findTopByProjectIdAndEngineAndStatusOrderByEndTimeDescIdDesc(
                            projectId,
                            AnalysisEngineCodes.normalize(engine),
                            AuditTask.TaskStatus.success)
                    .orElse(null);
        }
        return auditTaskRepository
                .findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(projectId, AuditTask.TaskStatus.success)
                .orElse(null);
    }

    private OpsMetricsResponse.DetectionMetrics buildDetection(List<Vulnerability> sastRows,
                                                                List<ComponentVulnerability> scaRows) {
        OpsMetricsResponse.DetectionMetrics detection = new OpsMetricsResponse.DetectionMetrics();
        Map<String, Integer> bySeverity = new LinkedHashMap<String, Integer>();
        int critical = 0;
        int high = 0;
        int medium = 0;
        int low = 0;
        for (Vulnerability v : sastRows) {
            incrementSeverity(bySeverity, v.getSeverity());
            switch (normalizeSeverity(v.getSeverity())) {
                case "CRITICAL":
                    critical++;
                    break;
                case "HIGH":
                    high++;
                    break;
                case "MEDIUM":
                    medium++;
                    break;
                default:
                    low++;
                    break;
            }
        }
        for (ComponentVulnerability cv : scaRows) {
            incrementSeverity(bySeverity, cv.getSeverity());
            switch (normalizeSeverity(cv.getSeverity())) {
                case "CRITICAL":
                    critical++;
                    break;
                case "HIGH":
                    high++;
                    break;
                case "MEDIUM":
                    medium++;
                    break;
                default:
                    low++;
                    break;
            }
        }
        detection.setTotalFindings(sastRows.size() + scaRows.size());
        detection.setSast(sastRows.size());
        detection.setSca(scaRows.size());
        detection.setCritical(critical);
        detection.setHigh(high);
        detection.setMedium(medium);
        detection.setLow(low);
        detection.setBySeverity(bySeverity);
        return detection;
    }

    private OpsMetricsResponse.TriageMetrics buildTriage(Long projectId) {
        OpsMetricsResponse.TriageMetrics triage = new OpsMetricsResponse.TriageMetrics();
        triage.setOpen((int) projectFindingRepository.countByProject_IdAndStatus(projectId, FindingStatus.OPEN.getValue()));
        triage.setConfirmed((int) projectFindingRepository.countByProject_IdAndStatus(projectId, FindingStatus.CONFIRMED.getValue()));
        triage.setFalsePositive((int) projectFindingRepository.countByProject_IdAndStatus(projectId, FindingStatus.FALSE_POSITIVE.getValue()));
        triage.setRiskAccepted((int) projectFindingRepository.countByProject_IdAndStatus(projectId, FindingStatus.RISK_ACCEPTED.getValue()));
        triage.setIgnored((int) projectFindingRepository.countByProject_IdAndStatus(projectId, FindingStatus.IGNORED.getValue()));
        triage.setFixed((int) projectFindingRepository.countByProject_IdAndStatus(projectId, FindingStatus.FIXED.getValue()));
        triage.setPendingAutoClose((int) projectFindingRepository.countByProject_IdAndResolutionType(
                projectId, FindingResolutionTypes.PENDING_CODE_FIXED));
        return triage;
    }

    private OpsMetricsResponse.AiMetrics buildAi(Long projectId,
                                                  List<Vulnerability> sastRows,
                                                  List<ComponentVulnerability> scaRows) {
        OpsMetricsResponse.AiMetrics ai = new OpsMetricsResponse.AiMetrics();
        int audited = 0;
        for (Vulnerability v : sastRows) {
            if (StringUtils.hasText(v.getAiAuditResult())) {
                audited++;
            }
        }
        for (ComponentVulnerability cv : scaRows) {
            if (StringUtils.hasText(cv.getAiAuditResult())) {
                audited++;
            }
        }
        int total = sastRows.size() + scaRows.size();
        ai.setAudited(audited);
        ai.setPending(Math.max(0, total - audited));
        ai.setSuggestionPending((int) projectFindingRepository.countSuggestionPendingByProjectId(projectId));
        ai.setSuggestionAccepted((int) findingActivityLogRepository.countAcceptedSuggestionsByProjectId(projectId));
        return ai;
    }

    private OpsMetricsResponse.SlaMetrics buildSla(Long projectId) {
        OpsMetricsResponse.SlaMetrics sla = new OpsMetricsResponse.SlaMetrics();
        List<String> activeStatuses = java.util.Arrays.asList(
                FindingStatus.OPEN.getValue(),
                FindingStatus.CONFIRMED.getValue());
        sla.setOverdue(projectFindingRepository.findOverdueByProject(projectId, activeStatuses).size());
        LocalDate within7 = LocalDate.now().plusDays(7);
        sla.setDueWithin7Days((int) projectFindingRepository.countDueWithinByProject(
                projectId, within7, activeStatuses));
        return sla;
    }

    private OpsMetricsResponse.ScanMetrics buildScan(Long projectId, AuditTask task) {
        OpsMetricsResponse.ScanMetrics scan = new OpsMetricsResponse.ScanMetrics();
        if (task == null) {
            return scan;
        }
        scan.setLastTaskId(task.getId());
        scan.setEngine(AnalysisEngineCodes.normalize(task.getEngine()));
        if (task.getEndTime() != null) {
            scan.setLastScanAt(task.getEndTime().toString());
        }
        Map<String, Object> diff = findingDiffService.diffFromPrevious(projectId, task.getId());
        Object summary = diff.get("summary");
        if (summary instanceof Map) {
            @SuppressWarnings("unchecked")
            Map<String, Object> summaryMap = (Map<String, Object>) summary;
            OpsMetricsResponse.DiffSummary diffSummary = new OpsMetricsResponse.DiffSummary();
            diffSummary.setAdded(toInt(summaryMap.get("added")));
            diffSummary.setFixed(toInt(summaryMap.get("fixed")));
            diffSummary.setRegressed(toInt(summaryMap.get("regressed")));
            scan.setDiffFromPrevious(diffSummary);
        }
        return scan;
    }

    private List<DefectType> buildDefectTypes(AuditTask task, OpsMetricsResponse metrics) {
        Map<String, Integer> byType = new HashMap<String, Integer>();
        if (task != null) {
            for (Vulnerability v : vulnerabilityRepository.findByAuditTaskId(task.getId())) {
                String type = v.getType() != null ? v.getType() : "other";
                byType.put(type, byType.getOrDefault(type, 0) + 1);
            }
        }
        List<DefectType> types = new ArrayList<DefectType>();
        DefectType all = new DefectType();
        all.setValue("all");
        all.setLabel("所有");
        all.setCount(metrics.getDetection().getSast());
        types.add(all);
        for (Map.Entry<String, Integer> entry : byType.entrySet()) {
            DefectType type = new DefectType();
            type.setValue(entry.getKey());
            type.setLabel(entry.getKey());
            type.setCount(entry.getValue());
            types.add(type);
        }
        return types;
    }

    private DetectionSummary toDetectionSummary(OpsMetricsResponse metrics) {
        DetectionSummary summary = new DetectionSummary();
        OpsMetricsResponse.DetectionMetrics d = metrics.getDetection();
        summary.setTotal(d.getTotalFindings());
        summary.setHigh(d.getCritical() + d.getHigh());
        summary.setMedium(d.getMedium());
        summary.setLow(d.getLow());
        return summary;
    }

    private DetectionDetails toDetectionDetails(OpsMetricsResponse metrics) {
        DetectionDetails details = new DetectionDetails();
        OpsMetricsResponse.ScanMetrics scan = metrics.getScan();
        AuditTask task = scan.getLastTaskId() != null
                ? auditTaskRepository.findById(scan.getLastTaskId()).orElse(null)
                : null;
        if (task != null) {
            if (task.getStartTime() != null) {
                details.setStartTime(task.getStartTime().format(DT_FMT));
            }
            if (task.getEndTime() != null) {
                details.setEndTime(task.getEndTime().format(DT_FMT));
            }
            if (task.getStartTime() != null && task.getEndTime() != null) {
                Duration duration = Duration.between(task.getStartTime(), task.getEndTime());
                long totalSeconds = duration.getSeconds();
                long hours = totalSeconds / 3600;
                long minutes = (totalSeconds % 3600) / 60;
                long seconds = totalSeconds % 60;
                details.setDuration(String.format("%02d:%02d:%02d", hours, minutes, seconds));
            }
            if (task.getId() != null) {
                details.setOpenComponents((int) projectComponentRepository.findByAuditTaskId(task.getId()).size());
            }
        }
        details.setVulnerabilities(metrics.getDetection().getSca());
        details.setTotalLines(0);
        details.setExecutableLines(0);
        return details;
    }

    private RiskDistribution toRiskDistribution(OpsMetricsResponse metrics) {
        RiskDistribution distribution = new RiskDistribution();
        OpsMetricsResponse.DetectionMetrics d = metrics.getDetection();
        distribution.setHigh(d.getCritical() + d.getHigh());
        distribution.setHighTotal(d.getCritical() + d.getHigh());
        distribution.setMedium(d.getMedium());
        distribution.setMediumTotal(d.getMedium());
        distribution.setLow(d.getLow());
        distribution.setLowTotal(d.getLow());
        return distribution;
    }

    private AuditStatus toAuditStatus(List<Vulnerability> sastRows) {
        AuditStatus status = new AuditStatus();
        int pending = 0;
        int falsePositive = 0;
        int confirmed = 0;
        int audited = 0;
        for (Vulnerability vulnerability : sastRows) {
            String current = vulnerability.getStatus() != null
                    ? vulnerability.getStatus().trim().toLowerCase(Locale.ROOT)
                    : FindingStatus.OPEN.getValue();
            if (FindingStatus.OPEN.getValue().equals(current)) {
                pending++;
            } else {
                audited++;
            }
            if (FindingStatus.FALSE_POSITIVE.getValue().equals(current)) {
                falsePositive++;
            } else if (FindingStatus.CONFIRMED.getValue().equals(current)) {
                confirmed++;
            }
        }
        status.setTotal(sastRows.size());
        status.setAudited(audited);
        status.setPending(pending);
        status.setFalsePositive(falsePositive);
        status.setConfirmed(confirmed);
        return status;
    }

    private void incrementSeverity(Map<String, Integer> bySeverity, String severity) {
        String key = normalizeSeverity(severity);
        bySeverity.put(key, bySeverity.getOrDefault(key, 0) + 1);
    }

    private String normalizeSeverity(String severity) {
        if (!StringUtils.hasText(severity)) {
            return "LOW";
        }
        return severity.trim().toUpperCase(Locale.ROOT);
    }

    private int toInt(Object value) {
        if (value instanceof Number) {
            return ((Number) value).intValue();
        }
        return 0;
    }
}
