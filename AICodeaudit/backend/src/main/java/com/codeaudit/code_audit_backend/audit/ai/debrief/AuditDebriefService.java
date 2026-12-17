package com.codeaudit.code_audit_backend.audit.ai.debrief;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRuntime;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 11-跨缺陷复盘 Agent——批次/项目审计完成后独立二阶审视：通读全部已审判定，
 * 找系统性模式（同根因聚类/疑似误报簇）。单轮 LLM（REPORT 场景），结构化输出，
 * 留痕 DEBRIEF_COMPLETED。只读审视——不反写任何判定。
 */
@Service
@Slf4j
public class AuditDebriefService {

    private static final int MAX_DEFECTS = 50;

    private final com.codeaudit.code_audit_backend.service.VulnerabilityService vulnerabilityService;
    private final AiAuditLogService aiAuditLogService;
    private final NativeAgentRuntime nativeAgentRuntime;
    /** 项目配置引擎：复盘取数与台账、批次报告同范围；缺省时退回不带引擎的口径 */
    private final com.codeaudit.code_audit_backend.service.ProjectConfigService projectConfigService;

    public AuditDebriefService(
            @Autowired(required = false) com.codeaudit.code_audit_backend.service.VulnerabilityService vulnerabilityService,
            @Autowired(required = false) AiAuditLogService aiAuditLogService,
            @Autowired(required = false) NativeAgentRuntime nativeAgentRuntime,
            @Autowired(required = false) com.codeaudit.code_audit_backend.service.ProjectConfigService projectConfigService) {
        this.vulnerabilityService = vulnerabilityService;
        this.aiAuditLogService = aiAuditLogService;
        this.nativeAgentRuntime = nativeAgentRuntime;
        this.projectConfigService = projectConfigService;
    }

    /** 执行复盘。无已审结论抛 IllegalArgumentException（400 语义）；LLM 失败抛 IllegalStateException。 */
    public Map<String, Object> debrief(Long projectId) {
        List<VulnerabilityDTO> audited = collectAudited(projectId);
        if (audited.isEmpty()) {
            throw new IllegalArgumentException("该项目暂无已审计结论，无法复盘");
        }
        if (nativeAgentRuntime == null) {
            throw new IllegalStateException("自建 Agent 未装配，复盘不可用");
        }
        String prompt = buildPrompt(projectId, audited);
        com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome outcome =
                nativeAgentRuntime.run(NativeAgentRequest.report(prompt, projectId), null);
        if (outcome == null || !StringUtils.hasText(outcome.getFullAnswer())) {
            recordDebrief(projectId, false, audited.size(), 0, "empty-answer");
            throw new IllegalStateException("复盘模型未返回内容"
                    + (outcome != null && StringUtils.hasText(outcome.getError())
                    ? "：" + outcome.getError() : ""));
        }
        DebriefAnswer answer = DebriefAnswerParser.parse(outcome.getFullAnswer());
        recordDebrief(projectId, true, audited.size(), answer.getPatterns().size(), null);

        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("projectId", projectId);
        body.put("defectCount", Integer.valueOf(audited.size()));
        body.put("summary", answer.getSummary());
        List<Map<String, Object>> patterns = new ArrayList<Map<String, Object>>();
        for (DebriefAnswer.DebriefPattern p : answer.getPatterns()) {
            Map<String, Object> m = new LinkedHashMap<String, Object>();
            m.put("title", p.getTitle());
            m.put("severity", p.getSeverity());
            m.put("analysis", p.getAnalysis());
            m.put("suggestion", p.getSuggestion());
            m.put("affectedDefectIds", p.getAffectedDefectIds());
            patterns.add(m);
        }
        body.put("patterns", patterns);
        List<Map<String, Object>> suspects = new ArrayList<Map<String, Object>>();
        for (DebriefAnswer.FalsePositiveSuspect s : answer.getFalsePositiveSuspects()) {
            Map<String, Object> m = new LinkedHashMap<String, Object>();
            m.put("defectId", s.getDefectId());
            m.put("reason", s.getReason());
            suspects.add(m);
        }
        body.put("falsePositiveSuspects", suspects);
        body.put("structured", Boolean.valueOf(answer.isJsonPresent()));
        body.put("rawAnswer", outcome.getFullAnswer());
        body.put("model", outcome.getModel());
        return body;
    }

    /**
     * 项目已审缺陷（结论非空），按 id 倒序取前 50。
     * 取数范围与台账、批次报告一致：项目配置引擎的最近一次成功扫描任务（2026-12-17 H2，
     * 见 {@link com.codeaudit.code_audit_backend.audit.ai.report.AuditedDefectScope}）。
     */
    private List<VulnerabilityDTO> collectAudited(Long projectId) {
        if (vulnerabilityService == null) {
            return new ArrayList<VulnerabilityDTO>();
        }
        return com.codeaudit.code_audit_backend.audit.ai.report.AuditedDefectScope.audited(
                vulnerabilityService, projectConfigService, projectId, MAX_DEFECTS);
    }

    private String buildPrompt(Long projectId, List<VulnerabilityDTO> audited) {
        StringBuilder sb = new StringBuilder();
        sb.append("你是安全审计复盘专家。以下是一个项目全部缺陷的 AI 审计判定清单，")
                .append("请跳出单点视角，做跨缺陷的系统性复盘：识别同根因聚类、疑似误报簇、")
                .append("值得批量修复的共性问题。\n\n");
        sb.append("项目 ID：").append(projectId).append("；已审缺陷 ").append(audited.size()).append(" 条：\n");
        for (VulnerabilityDTO v : audited) {
            sb.append("- #").append(v.getId());
            if (StringUtils.hasText(v.getType())) {
                sb.append(' ').append(clip(v.getType(), 40));
            }
            if (StringUtils.hasText(v.getFile())) {
                sb.append(" | ").append(clip(v.getFile(), 60));
            }
            if (StringUtils.hasText(v.getMethodName())) {
                sb.append('#').append(clip(v.getMethodName(), 40));
            }
            sb.append(" | 判定：").append(clip(v.getAiAuditConclusion(), 40));
            if (StringUtils.hasText(v.getAiAuditResult())) {
                sb.append(" | ").append(clip(v.getAiAuditResult().replaceAll("\\s+", " "), 100));
            }
            sb.append('\n');
        }
        sb.append("\n请只输出一个 JSON 对象（不要多余文字），结构：\n")
                .append("{\"summary\":\"整体复盘摘要\",\"patterns\":[{\"title\":\"模式标题\",")
                .append("\"severity\":\"high|medium|low\",\"analysis\":\"跨缺陷分析\",\"suggestion\":\"建议\",")
                .append("\"affectedDefectIds\":[缺陷ID]}],\"falsePositiveSuspects\":[{\"defectId\":ID,\"reason\":\"疑似误报理由\"}]}\n")
                .append("patterns 给 1-6 条；没有依据的字段给空值，不要编造。");
        return sb.toString();
    }

    private void recordDebrief(Long projectId, boolean success, int defectCount, int patternCount, String error) {
        try {
            aiAuditLogService.record(AiAuditLogRecord.of(
                            AiAuditLogEventType.DEBRIEF_COMPLETED,
                            success ? AiAuditLogEventType.STATUS_SUCCESS : AiAuditLogEventType.STATUS_FAILED)
                    .operator(LogUtils.resolveUsername())
                    .projectId(projectId)
                    .detail("defectCount", Integer.valueOf(defectCount))
                    .detail("patternCount", Integer.valueOf(patternCount)));
        } catch (Exception e) {
            log.warn("复盘事件留痕失败 projectId={}：{}", projectId, e.getMessage());
        }
    }

    private static String clip(String text, int max) {
        if (text == null || text.length() <= max) {
            return text;
        }
        return text.substring(0, max) + "…";
    }
}
