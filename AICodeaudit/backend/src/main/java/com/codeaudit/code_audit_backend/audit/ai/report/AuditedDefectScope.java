package com.codeaudit.code_audit_backend.audit.ai.report;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/**
 * 批次报告 / 复盘的取数口径（2026-12-17 工作台整改 H2）：与漏洞台账同范围——
 * <b>项目配置引擎的最近一次成功扫描任务</b>里的漏洞行（台账见 DefectController：先按项目配置解析引擎，再取该引擎的任务）。
 * <p>
 * 此前报告不带引擎去解析任务，会落到其它引擎的任务上：项目 #64 落到一个 5 行的任务，报告显示
 * 「已审 0 / 项目发现 5」，而台账里是 48 行、45 行有结论。引擎口径下没有成功任务（或取不到配置）时，
 * 回退到不限引擎的口径。
 * <p>
 * 「已审」= 其中有 AI 结论的行，最新判定（id 最大）在前。分子分母同范围，报告头不会出现「已审 45 / 项目发现 5」。
 */
@Slf4j
public final class AuditedDefectScope {

    private AuditedDefectScope() {
    }

    /** 台账范围内的全部行（项目配置引擎的任务行；取不到回退到不限引擎）。 */
    public static List<VulnerabilityDTO> rows(VulnerabilityService vulnerabilityService,
                                        ProjectConfigService projectConfigService, Long projectId) {
        if (vulnerabilityService == null || projectId == null) {
            return new ArrayList<VulnerabilityDTO>();
        }
        String engine = resolveEngine(projectConfigService, projectId);
        List<VulnerabilityDTO> rows = null;
        if (engine != null) {
            rows = vulnerabilityService.getVulnerabilitiesByProjectId(projectId, engine);
        }
        if (rows == null || rows.isEmpty()) {
            rows = vulnerabilityService.getVulnerabilitiesByProjectId(projectId);
        }
        return rows == null ? new ArrayList<VulnerabilityDTO>() : rows;
    }

    /** 台账范围内有 AI 结论的行，最新判定在前，最多 limit 条。 */
    public static List<VulnerabilityDTO> audited(VulnerabilityService vulnerabilityService,
                                           ProjectConfigService projectConfigService, Long projectId, int limit) {
        return auditedOf(rows(vulnerabilityService, projectConfigService, projectId), limit);
    }

    /** 从台账范围的行里挑出有 AI 结论的，最新判定在前，最多 limit 条（已取到行时复用，免得再查一次）。 */
    public static List<VulnerabilityDTO> auditedOf(List<VulnerabilityDTO> rows, int limit) {
        List<VulnerabilityDTO> audited = new ArrayList<VulnerabilityDTO>();
        List<VulnerabilityDTO> candidates = new ArrayList<VulnerabilityDTO>();
        if (rows == null) {
            return audited;
        }
        for (VulnerabilityDTO v : rows) {
            if (v != null && v.getId() != null && StringUtils.hasText(v.getAiAuditConclusion())) {
                candidates.add(v);
            }
        }
        Collections.sort(candidates, Comparator.comparing(VulnerabilityDTO::getId, Comparator.reverseOrder()));
        for (VulnerabilityDTO v : candidates) {
            if (audited.size() >= limit) {
                break;
            }
            audited.add(v);
        }
        return audited;
    }

    /** 项目配置的引擎（与台账同一解析：缺省 INTERNAL）；配置取不到返回 null（调用方回退到不限引擎）。 */
    public static String resolveEngine(ProjectConfigService projectConfigService, Long projectId) {
        if (projectConfigService == null) {
            return null;
        }
        try {
            ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
            return config == null ? AnalysisEngineCodes.INTERNAL : AnalysisEngineCodes.normalize(config.getEngine());
        } catch (Exception e) {
            // 配置读取失败不应让整份报告失败：退回不带引擎的口径
            log.warn("读取项目配置的引擎失败，报告按不限引擎口径取数 projectId={} reason={}", projectId, e.getMessage());
            return null;
        }
    }
}
