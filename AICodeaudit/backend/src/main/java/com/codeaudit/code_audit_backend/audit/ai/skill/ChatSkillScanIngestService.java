package com.codeaudit.code_audit_backend.audit.ai.skill;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.component.ComponentPersistenceService;
import com.codeaudit.code_audit_backend.component.ComponentVulnerabilityAiBridgeService;
import com.codeaudit.code_audit_backend.component.ResolvedDependency;
import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import com.codeaudit.code_audit_backend.dto.ComponentRiskFindingDTO;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 对话技能扫描快照落库：chat 钩子脚本回传的 {@code data.ingest}（组件清单 + 漏洞明细，
 * 通用契约，任何技能可声明）经既有 SCA 落库链路写入 project_components / component_vulnerabilities，
 * 组件风险页读链零改动即可展示。
 * <p>
 * 快照任务：每项目查找/复用一个「AI 对话 SCA」AuditTask（status=success，endTime 随轮次刷新）——
 * persistScan 的 deleteByAuditTaskId 天然获得「每次对话扫描替换快照」语义；
 * resolveTaskId 按 endTime 取最新 success 任务，故对话扫描后组件风险默认视图即显示最新结果，
 * 之后的正式扫描以更新任务自然接管。
 * <p>
 * 口径拆分（TODO-114）：快照任务 taskKind=CHAT_SNAPSHOT，只参与组件风险等组件口径取数；
 * SAST 侧读链（漏洞列表/增量基线/finding 合并等）按 taskKind=SCAN 查询，不被快照遮蔽。
 * <p>
 * 失败开放：任何异常仅记日志（CHAT_SKILL_SCAN_INGESTED failed），不影响对话主流程。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class ChatSkillScanIngestService {

    /** 快照任务名（每项目唯一复用）；追加技能名便于任务下拉辨识。 */
    static final String TASK_NAME_PREFIX = "AI 对话 SCA（";
    static final String TASK_NAME_SUFFIX = "）";
    /** 引擎缺省（AuditTask.engine 非空约束兜底）；项目配置引擎可得时用其值。 */
    private static final String DEFAULT_ENGINE = "INTERNAL";

    private final ComponentPersistenceService componentPersistenceService;
    private final ComponentVulnerabilityAiBridgeService componentVulnerabilityAiBridgeService;
    private final AuditTaskRepository auditTaskRepository;
    private final com.codeaudit.code_audit_backend.service.ProjectService projectService;
    private final com.codeaudit.code_audit_backend.service.ProjectConfigService projectConfigService;
    private final ScaRuntimeConfig scaRuntimeConfig;
    private final AiAuditLogService aiAuditLogService;

    /** 落库结果摘要（SSE/历史 skillHit 附带；全量数据不重复下发）。 */
    public static class IngestSummary {
        private final Long taskId;
        private final int components;
        private final int vulns;

        IngestSummary(Long taskId, int components, int vulns) {
            this.taskId = taskId;
            this.components = components;
            this.vulns = vulns;
        }

        public Long getTaskId() { return taskId; }
        public int getComponents() { return components; }
        public int getVulns() { return vulns; }
    }

    /**
     * 把命中结果中的 ingestData（data.ingest：components + findings）落库为项目的对话 SCA 快照。
     * 无 ingestData / 映射为空 / 异常 → 返回 null（失败开放）。
     */
    public IngestSummary ingest(Long projectId, Long sessionId,
                                ChatSkillPromptEnricher.ChatSkillHit hit) {
        if (projectId == null || hit == null || hit.getIngestData() == null
                || hit.getIngestData().isEmpty() || hit.getSkillIds().isEmpty()) {
            return null;
        }
        long startedAt = System.currentTimeMillis();
        String skillId = hit.getSkillIds().get(0);
        try {
            ParsedIngest parsed = parse(hit.getIngestData());
            if (parsed.dependencies.isEmpty()) {
                return null;
            }
            AuditTask task = resolveSnapshotTask(projectId, skillId);
            List<String> warnings = new ArrayList<>(Arrays.asList(
                    "AI 对话扫描口径：仅清单直接依赖 + BOM 解析版本，未含传递依赖展开与可达性标注"));
            com.codeaudit.code_audit_backend.component.ComponentScanResult result =
                    componentPersistenceService.persistScan(projectId, task.getId(),
                            parsed.dependencies, parsed.findingsByDep, warnings);
            // 与正式扫描同法：受 sca.scan.sync-to-ai-queue 开关门控（默认关）
            int synced = 0;
            if (scaRuntimeConfig.isSyncToAiQueue()) {
                synced = componentVulnerabilityAiBridgeService.syncTaskToAiQueue(projectId, task.getId());
            }
            IngestSummary summary = new IngestSummary(task.getId(),
                    parsed.dependencies.size(), countFindings(parsed.findingsByDep));
            record(projectId, sessionId, skillId, summary, synced, result != null ? result.getWarnings() : null,
                    System.currentTimeMillis() - startedAt, true, null);
            return summary;
        } catch (Exception e) {
            log.warn("对话技能扫描快照落库失败（不影响对话） projectId={} skill={}: {}",
                    projectId, skillId, e.getMessage());
            record(projectId, sessionId, skillId, null, 0, null,
                    System.currentTimeMillis() - startedAt, false, e.getMessage());
            return null;
        }
    }

    // ---------------------------------------------------------------- 映射

    private static final class ParsedIngest {
        final List<ResolvedDependency> dependencies = new ArrayList<>();
        final Map<ResolvedDependency, List<ComponentRiskFindingDTO>> findingsByDep = new LinkedHashMap<>();
    }

    @SuppressWarnings("unchecked")
    private ParsedIngest parse(Map<String, Object> ingestData) {
        ParsedIngest out = new ParsedIngest();
        Map<ResolvedDependency, List<Map<String, Object>>> findingsByDepRaw = new LinkedHashMap<>();
        Object componentsRaw = ingestData.get("components");
        if (componentsRaw instanceof List) {
            for (Object compObj : (List<Object>) componentsRaw) {
                if (!(compObj instanceof Map)) {
                    continue;
                }
                Map<String, Object> comp = (Map<String, Object>) compObj;
                String eco = str(comp.get("ecosystem"));
                String pkg = str(comp.get("packageName"));
                if (!StringUtils.hasText(eco) || !StringUtils.hasText(pkg)) {
                    continue;
                }
                String ver = str(comp.get("version"));
                ResolvedDependency existing = findByCoordinate(out.dependencies, eco, pkg, ver);
                if (existing != null) {
                    continue;
                }
                out.dependencies.add(ResolvedDependency.builder()
                        .ecosystem(eco).packageName(pkg).version(ver)
                        .scope(StringUtils.hasText(str(comp.get("scope"))) ? str(comp.get("scope")) : "compile")
                        .sourcePath(str(comp.get("sourcePath")))
                        .direct(!Boolean.FALSE.equals(comp.get("direct")))
                        .versionResolved(!Boolean.FALSE.equals(comp.get("versionResolved"))
                                && StringUtils.hasText(ver))
                        .resolutionConfidence(StringUtils.hasText(ver) ? "medium" : "unresolved")
                        .resolutionSource(StringUtils.hasText(str(comp.get("resolutionSource")))
                                ? str(comp.get("resolutionSource")) : "chat-hook")
                        .build());
            }
        }
        Object findingsRaw = ingestData.get("findings");
        if (findingsRaw instanceof List) {
            for (Object findingObj : (List<Object>) findingsRaw) {
                if (!(findingObj instanceof Map)) {
                    continue;
                }
                Map<String, Object> finding = (Map<String, Object>) findingObj;
                String eco = str(finding.get("ecosystem"));
                String pkg = str(finding.get("packageName"));
                String ver = str(finding.get("version"));
                ResolvedDependency dep = findByCoordinate(out.dependencies, eco, pkg, ver);
                if (dep == null) {
                    dep = ResolvedDependency.builder()
                            .ecosystem(eco).packageName(pkg).version(ver)
                            .scope("compile").direct(true)
                            .versionResolved(StringUtils.hasText(ver))
                            .resolutionSource("chat-hook").build();
                    out.dependencies.add(dep);
                }
                findingsByDepRaw.computeIfAbsent(dep, k -> new ArrayList<>()).add(finding);
            }
        }
        for (Map.Entry<ResolvedDependency, List<Map<String, Object>>> entry : findingsByDepRaw.entrySet()) {
            List<ComponentRiskFindingDTO> dtos = new ArrayList<>();
            for (Map<String, Object> finding : entry.getValue()) {
                dtos.add(toFindingDto(entry.getKey(), finding));
            }
            out.findingsByDep.put(entry.getKey(), dtos);
        }
        return out;
    }

    private static ComponentRiskFindingDTO toFindingDto(ResolvedDependency dep, Map<String, Object> finding) {
        ComponentRiskFindingDTO dto = new ComponentRiskFindingDTO();
        dto.setEcosystem(dep.getEcosystem());
        dto.setPackageName(dep.getPackageName());
        dto.setVulnId(StringUtils.hasText(str(finding.get("vulnId")))
                ? str(finding.get("vulnId")) : "CHAT-UNKNOWN");
        Object cves = finding.get("cveIds");
        if (cves instanceof List) {
            for (Object cve : (List<Object>) cves) {
                if (cve != null && StringUtils.hasText(String.valueOf(cve))) {
                    dto.getCveIds().add(String.valueOf(cve).trim());
                }
            }
        }
        dto.setSeverity(normalizeSeverity(str(finding.get("severity"))));
        dto.setSummary(str(finding.get("summary")));
        dto.setPublished(str(finding.get("published")));
        dto.setDetailsUrl(str(finding.get("detailsUrl")));
        Object score = finding.get("cvssScore");
        if (score instanceof Number) {
            dto.setCvssScore(((Number) score).doubleValue());
        }
        Object affected = finding.get("affectedVersions");
        if (affected instanceof List) {
            for (Object a : (List<Object>) affected) {
                if (a != null && StringUtils.hasText(String.valueOf(a))) {
                    dto.getAffectedVersions().add(String.valueOf(a).trim());
                }
            }
        }
        return dto;
    }

    /** 平台 severity 域：CRITICAL/HIGH/MEDIUM/LOW（兼容中文标签与常见别名）。 */
    static String normalizeSeverity(String raw) {
        if (!StringUtils.hasText(raw)) {
            return "LOW";
        }
        switch (raw.trim().toUpperCase(Locale.ROOT)) {
            case "严重":
            case "CRITICAL":
                return "CRITICAL";
            case "高危":
            case "HIGH":
                return "HIGH";
            case "中危":
            case "MEDIUM":
            case "MODERATE":
                return "MEDIUM";
            default:
                return "LOW";
        }
    }

    private static String str(Object value) {
        if (value == null) {
            return null;
        }
        String s = String.valueOf(value).trim();
        return s.isEmpty() ? null : s;
    }

    private static ResolvedDependency findByCoordinate(List<ResolvedDependency> deps,
                                                       String eco, String pkg, String ver) {
        for (ResolvedDependency dep : deps) {
            if (dep.getEcosystem() != null && dep.getEcosystem().equalsIgnoreCase(eco)
                    && dep.getPackageName() != null && dep.getPackageName().equals(pkg)
                    && (ver == null ? dep.getVersion() == null : ver.equals(dep.getVersion()))) {
                return dep;
            }
        }
        return null;
    }

    private static int countFindings(Map<ResolvedDependency, List<ComponentRiskFindingDTO>> findingsByDep) {
        int total = 0;
        for (List<ComponentRiskFindingDTO> list : findingsByDep.values()) {
            total += list.size();
        }
        return total;
    }

    // ---------------------------------------------------------------- 快照任务

    /** 查找/创建项目的对话 SCA 快照任务（幂等键复用；endTime 刷新以参与「最新 success」排序）。 */
    private AuditTask resolveSnapshotTask(Long projectId, String skillId) {
        com.codeaudit.code_audit_backend.model.Project project =
                projectService.getProjectEntityById(projectId);
        String idempotencyKey = "chat-sca-" + projectId + "-" + skillId;
        AuditTask task = auditTaskRepository
                .findTopByIdempotencyKeyOrderByIdDesc(idempotencyKey).orElse(null);
        LocalDateTime now = LocalDateTime.now();
        if (task == null) {
            task = new AuditTask();
            task.setProject(project);
            task.setName(TASK_NAME_PREFIX + skillId + TASK_NAME_SUFFIX);
            task.setStartTime(now);
            task.setScanType(AuditTask.ScanType.STATIC);
            task.setIdempotencyKey(idempotencyKey);
        }
        task.setEngine(resolveEngine(projectId));
        task.setStatus(AuditTask.TaskStatus.success);
        task.setEndTime(now);
        // 无条件标记（复用存量任务也覆盖）：快照任务不参与 SAST 侧「最新 success」取数（TODO-114）
        task.setTaskKind(AuditTask.TaskKind.CHAT_SNAPSHOT);
        task.setProgressPercent(100);
        task.setProgressStage("completed");
        task.setProgressDetail("AI 对话技能扫描快照（chat hook ingest）");
        return auditTaskRepository.save(task);
    }

    /** 与组件风险读链（ComponentScanController.resolveEngine）同口径：项目配置 engine 归一化，缺省 INTERNAL。 */
    private String resolveEngine(Long projectId) {
        try {
            com.codeaudit.code_audit_backend.dto.ProjectConfigDTO config =
                    projectConfigService.getProjectConfigByProjectId(projectId);
            return config != null && StringUtils.hasText(config.getEngine())
                    ? com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes.normalize(config.getEngine())
                    : DEFAULT_ENGINE;
        } catch (Exception e) {
            return DEFAULT_ENGINE;
        }
    }

    private void record(Long projectId, Long sessionId, String skillId, IngestSummary summary,
                        int synced, List<String> warnings, long durationMs, boolean ok, String error) {
        if (aiAuditLogService == null) {
            return;
        }
        AiAuditLogRecord record = AiAuditLogRecord.of(
                        AiAuditLogEventType.CHAT_SKILL_SCAN_INGESTED,
                        ok ? AiAuditLogEventType.STATUS_SUCCESS : AiAuditLogEventType.STATUS_FAILED)
                .projectId(projectId)
                .sessionId(sessionId != null ? String.valueOf(sessionId) : null)
                .scene(AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT)
                .durationMs(durationMs)
                .detail("skillId", skillId)
                .detail("taskId", summary != null ? summary.getTaskId() : null)
                .detail("components", summary != null ? summary.getComponents() : 0)
                .detail("vulns", summary != null ? summary.getVulns() : 0)
                .detail("syncedToAiQueue", synced)
                .detail("warnings", warnings)
                .detail("message", error);
        aiAuditLogService.record(record);
    }
}
