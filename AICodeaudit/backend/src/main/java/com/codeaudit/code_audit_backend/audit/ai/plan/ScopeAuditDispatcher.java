package com.codeaudit.code_audit_backend.audit.ai.plan;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditTrackDispatch;
import java.util.Arrays;
import java.util.Collections;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentGraphRunner;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.PiScenePolicy;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.SkillEngineStreamingTurnRunner;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.ArchiveSearchTools;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.SecurityConfigPatternLibrary;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.model.AuditPlanUnitEntity;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * S6/TODO-074 落地：scope_audit 场景派发器——非 SAST 计划单元（ENTRYPOINT/HIGH_RISK/
 * INCREMENTAL_DIFF）的开放式审计路径（无提示自主选题的通用化通道）。
 *
 * <p>与 SAST finding 审计的差异：无漏洞/调用链上下文，按单元的文件/方法范围组装
 * scope prompt，挂归档检索工具（search_security_config/read_source_file/grep_source）
 * 走 {@link AgentGraphRunner} 公共循环；发现为 0 是合法结论但必须给出审了什么/为什么
 * 干净的明细。「存在漏洞」结论经 {@link FindingEvidencePersistenceService} 统一落库
 * （engine={@code AI_SCOPE} → discovery_source=LLM，可直接新建漏洞行）。</p>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class ScopeAuditDispatcher {

    private static final int MAX_UNIT_SOURCE_CHARS = 24 * 1024;
    /** scope 结论最低论证长度（防「存在漏洞」无证据断言）。 */
    private static final int MIN_RISK_EVIDENCE_CHARS = 30;

    private final SkillEngineInvoker skillEngineInvoker;
    private final FindingEvidencePersistenceService findingPersistenceService;
    private final VulnerabilityRepository vulnerabilityRepository;

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    @Value("${ai.audit.plan.scope-max-turns:10}")
    private int maxTurns;

    public static class ScopeResult {
        public final String unitKey;
        public final boolean clean;      // true = 未发现问题（或未落库）
        public final String summary;
        public final Long vulnerabilityId;
        public final long tokens;
        public final int llmCalls;
        public final String error;

        ScopeResult(String unitKey, boolean clean, String summary, Long vulnerabilityId,
                    long tokens, int llmCalls, String error) {
            this.unitKey = unitKey;
            this.clean = clean;
            this.summary = summary;
            this.vulnerabilityId = vulnerabilityId;
            this.tokens = tokens;
            this.llmCalls = llmCalls;
            this.error = error;
        }
    }

    /**
     * @param unit     计划单元（unitKey = 文件路径 / 方法键 / 入口标识）
     * @param projectId 项目上下文
     * @param fileUuid 制品归档（源码读取与检索）
     */
    public ScopeResult dispatch(AuditPlanUnitEntity unit, Long projectId, String fileUuid) {
        if (unit == null || unit.getUnitKey() == null) {
            return new ScopeResult("(null)", false, "空单元", null, 0, 0, "INVALID_UNIT");
        }
        if (fileUuid == null || fileUuid.trim().isEmpty()) {
            return new ScopeResult(unit.getUnitKey(), false, "项目无制品归档", null, 0, 0, "ARCHIVE_UNAVAILABLE");
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                uploadFilePath, fileUuid.trim(), new DefaultCodeParser())) {
            SecurityConfigPatternLibrary patternLibrary = SecurityConfigPatternLibrary.builtin();
            AgentToolbox toolbox = new AgentToolbox()
                    .register(ArchiveSearchTools.searchSecurityConfig(session, patternLibrary))
                    .register(ArchiveSearchTools.readSourceFile(session))
                    .register(ArchiveSearchTools.discoverSource(session))
                    .register(ArchiveSearchTools.grepSource(session));
            AgentGraphRunner runner = new AgentGraphRunner(
                    new SkillEngineStreamingTurnRunner(skillEngineInvoker), toolbox);
            runner.setMaxToolOutputChars(PiScenePolicy.INSPECTION_TOOL_OUTPUT_MAX_CHARS);
            String systemPrompt = buildSystemPrompt();
            String userPrompt = buildUserPrompt(unit, session);
            com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome outcome = null;
            boolean entry = unit.getOrigins() != null && Arrays.asList(unit.getOrigins().split(",")).contains("ENTRYPOINT");
            AuditTrackDispatch.record("SCOPE", projectId, unit.getPlanId(),
                    entry ? Collections.singletonList(unit.getUnitKey()) : Collections.emptyList());
            for (int attempt = 0; attempt < 2 && outcome == null; attempt++) {
                try {
                    outcome = runner.run(systemPrompt, userPrompt,
                            PiScenePolicy.forInspection(maxTurns), null, null, null);
                } catch (Exception llmEx) {
                    log.warn("[ScopeAudit] LLM 调用失败 unit={} attempt={} reason={}",
                            unit.getUnitKey(), attempt, llmEx.getMessage());
                    if (attempt == 0) {
                        try {
                            Thread.sleep(3000L);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                            break;
                        }
                    }
                }
            }
            long tokens = outcome != null
                    ? Math.max(0, outcome.getTokensIn()) + Math.max(0, outcome.getTokensOut()) : 0;
            int llmCalls = outcome != null ? outcome.getLlmCalls() : 0;
            if (outcome == null || !outcome.hasAnswer() || outcome.getFullAnswer() == null) {
                return new ScopeResult(unit.getUnitKey(), false,
                        "无返回: " + (outcome != null ? outcome.getError() : "-"), null,
                        tokens, llmCalls, outcome != null && outcome.getError() != null ? outcome.getError() : "NO_ANSWER");
            }
            return conclude(unit, projectId, outcome.getFullAnswer(), tokens, llmCalls);
        } catch (Exception e) {
            log.warn("[ScopeAudit] 派发失败 unit={}: {}", unit.getUnitKey(), e.getMessage());
            return new ScopeResult(unit.getUnitKey(), false, "派发异常：" + e.getMessage(), null, 0, 0,
                    e.getMessage() != null ? e.getMessage() : "DISPATCH_FAILED");
        }
    }

    ScopeResult conclude(AuditPlanUnitEntity unit, Long projectId,
                                            String fullAnswer, long tokens, int llmCalls) {
        JSONObject parsed = extractJson(fullAnswer);
        if (parsed == null) {
            return new ScopeConclusion(unit.getUnitKey(), false, "结论不可解析",
                    null, tokens, llmCalls, "UNPARSEABLE");
        }
        String verdict = parsed.getString("verdict");
        boolean vulnerable = "存在漏洞".equals(verdict);
        String riskEvidence = parsed.getString("risk_evidence");
        if (!vulnerable) {
            boolean clean = "不是漏洞".equals(verdict) && riskEvidence != null && !riskEvidence.trim().isEmpty();
            return new ScopeConclusion(unit.getUnitKey(), clean,
                    (clean ? "本范围未发现问题" : "尚未闭合") + ": " + firstLine(riskEvidence),
                    null, tokens, llmCalls, clean ? null : "SCOPE_EVIDENCE_GAP");
        }
        if (riskEvidence == null || riskEvidence.trim().length() < MIN_RISK_EVIDENCE_CHARS) {
            return new ScopeConclusion(unit.getUnitKey(), false,
                    "SCOPE_EVIDENCE_GAP: 论证不足不落库（" + firstLine(riskEvidence) + "）", null,
                    tokens, llmCalls, "SCOPE_EVIDENCE_GAP");
        }
        Long vulnerabilityId = persistScopeFinding(projectId, unit, parsed, riskEvidence);
        return new ScopeConclusion(unit.getUnitKey(), false,
                vulnerabilityId != null ? "存在漏洞（已落库 #" + vulnerabilityId + "）: " + firstLine(riskEvidence)
                        : "落库失败: " + firstLine(riskEvidence),
                vulnerabilityId, tokens, llmCalls, vulnerabilityId == null ? "PUBLICATION_FAILED" : null);
    }

    /** 轻量结论形态（scope 专用，不复用污点三元组契约）。 */
    private static final class ScopeConclusion extends ScopeResult {
        ScopeConclusion(String unitKey, boolean clean, String summary, Long vulnerabilityId,
                        long tokens, int llmCalls, String error) {
            super(unitKey, clean, summary, vulnerabilityId, tokens, llmCalls, error);
        }
    }

    private Long persistScopeFinding(Long projectId, AuditPlanUnitEntity unit, JSONObject parsed,
                                     String riskEvidence) {
        UnifiedFinding finding = new UnifiedFinding();
        finding.setFindingKey("ai-scope|" + unit.getUnitKey());
        finding.setProjectId(projectId);
        finding.setEngine(AnalysisEngineCodes.AI_SCOPE);
        finding.setAlgorithmVersion("plan-scope/1");
        finding.setRuleCode("plan-scope-audit");
        finding.setType(parsed.getString("vuln_category") != null
                ? parsed.getString("vuln_category") : "SCOPE_AUDIT");
        finding.setSeverity("HIGH".equalsIgnoreCase(parsed.getString("severity")) ? "HIGH" : "MEDIUM");
        finding.setTitle("范围审计: " + finding.getType() + " @ " + firstLine(unit.getUnitKey(), 60));
        finding.setDescription(riskEvidence);
        finding.setRecommendation(parsed.getString("fix_suggestions"));
        JSONObject codeRef = firstCodeRef(parsed);
        if (codeRef != null) {
            finding.setFile(codeRef.getString("file"));
            Object line = codeRef.get("line");
            if (line instanceof Number) {
                finding.setLine(((Number) line).intValue());
            }
            finding.setMethodName(codeRef.getString("method"));
        }
        finding.setProofStatus(FindingVerdict.CANDIDATE);
        finding.setConfidenceScore(0.5d);
        try {
            Long vulnerabilityId = findingPersistenceService.persist("plan-scope", finding, null, true);
            if (vulnerabilityId == null || vulnerabilityId <= 0) {
                return null;
            }
            writeBackConclusion(vulnerabilityId);
            return vulnerabilityId;
        } catch (Exception e) {
            log.warn("[ScopeAudit] 发现落库失败 unit={} reason={}", unit.getUnitKey(), e.getMessage());
            return null;
        }
    }

    private void writeBackConclusion(Long vulnerabilityId) {
        if (vulnerabilityId == null) {
            return;
        }
        try {
            vulnerabilityRepository.findById(vulnerabilityId).ifPresent(v -> {
                // TODO-226：只写白名单规范值（读侧归一与精确匹配消费方口径一致；来源由 rule_code 承担）
                v.setAiAuditConclusion(AiAuditAnswerParser.CONCLUSION_VULNERABLE);
                vulnerabilityRepository.save(v);
            });
        } catch (Exception e) {
            log.warn("[ScopeAudit] 结论回写失败 vulnerabilityId={} reason={}", vulnerabilityId, e.getMessage());
        }
    }

    private static JSONObject firstCodeRef(JSONObject parsed) {
        com.alibaba.fastjson2.JSONArray refs = parsed.getJSONArray("evidence_refs");
        if (refs == null) {
            return null;
        }
        for (int i = 0; i < refs.size(); i++) {
            JSONObject ref = refs.getJSONObject(i);
            if (ref != null && ref.getString("file") != null) {
                return ref;
            }
        }
        return null;
    }

    private static JSONObject extractJson(String fullAnswer) {
        if (fullAnswer == null) {
            return null;
        }
        String text = fullAnswer.trim();
        int start = text.indexOf('{');
        int end = text.lastIndexOf('}');
        if (start >= 0 && end > start) {
            try {
                return JSON.parseObject(text.substring(start, end + 1));
            } catch (Exception ignored) {
                return null;
            }
        }
        return null;
    }

    private static String firstLine(String text) {
        return firstLine(text, 80);
    }

    private static String firstLine(String text, int cap) {
        if (text == null) {
            return "";
        }
        String trimmed = text.trim();
        int nl = trimmed.indexOf('\n');
        String line = nl > 0 ? trimmed.substring(0, nl) : trimmed;
        return line.length() > cap ? line.substring(0, cap) : line;
    }

    private static String buildSystemPrompt() {
        return "你是安全审计智能体，对一个给定代码范围（入口方法/高风险文件/变更文件）做开放式审计——"
                + "不预设漏洞类型，回答「这段代码有什么安全问题，干净也要说明为什么」。\n"
                + "工作方式：先读范围源码（已随任务注入或用 read_source_file 读取），"
                + "追链时用 read_source_file 读调用到的 Service/DAO 实现，"
                + "需要鉴权上下文时用 search_security_config，需要定位特征 API 时用 grep_source。\n"
                + "关注面（非穷尽）：注入（SQL/命令/表达式/XPath/模板）、越权与鉴权缺失、"
                + "反序列化、SSRF/路径穿越、敏感信息泄露、不安全加密。\n"
                + "裁决纪律：能给出「缺陷 + file:line 证据 + 可达输入」才判存在漏洞；"
                + "确认有有效防护或确无风险判不是漏洞并说明审了什么；"
                + "关键代码不可得或无法确认时判需要人工复核——宁可复核不可无证据断言。\n"
                + "输出纪律：最终回答只输出一个 JSON 对象（无围栏无多余文字）：\n"
                + "{\"verdict\":\"存在漏洞|不是漏洞|需要人工复核\","
                + "\"vuln_category\":\"漏洞类型（如 SQL_INJECTION/AUTH_BYPASS/RCE/PATH_TRAVERSAL/…）\","
                + "\"severity\":\"HIGH|MEDIUM|LOW\","
                + "\"risk_evidence\":\"风险论证：缺陷位置+数据流+危害（≥30字）\","
                + "\"evidence_refs\":[{\"file\":\"相对路径\",\"line\":123,\"method\":\"类#方法\","
                + "\"quote\":\"关键代码（≤200字）\",\"note\":\"该证据支撑什么\"}],"
                + "\"fix_suggestions\":\"修复建议\"}";
    }

    private String buildUserPrompt(AuditPlanUnitEntity unit, ProjectArchiveSession session) {
        StringBuilder sb = new StringBuilder();
        sb.append("【审计范围】").append(unit.getUnitKey()).append('\n');
        if (unit.getOrigins() != null && !unit.getOrigins().isEmpty()) {
            sb.append("【入选原因】").append(unit.getOrigins()).append('\n');
        }
        String unitKey = unit.getUnitKey();
        if (unitKey.contains("/") || unitKey.endsWith(".java") || unitKey.endsWith(".go")
                || unitKey.endsWith(".php") || unitKey.endsWith(".py") || unitKey.endsWith(".js")) {
            String source = null;
            try {
                source = session.readEntryText(unitKey, MAX_UNIT_SOURCE_CHARS);
            } catch (Exception ignored) {
                // 读取失败交给工具通道
            }
            if (source != null) {
                sb.append("【范围源码】\n").append(source).append("\n");
            }
        } else {
            sb.append("范围是方法键/入口标识——请用 read_source_file 按类名读取源码后再审计。\n");
        }
        sb.append("任务：按系统提示对该范围做开放式安全审计，仅输出 JSON 结论。");
        return sb.toString();
    }
}
