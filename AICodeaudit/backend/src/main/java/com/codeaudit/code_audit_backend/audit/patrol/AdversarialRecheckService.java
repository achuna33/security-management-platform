package com.codeaudit.code_audit_backend.audit.patrol;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentGraphRunner;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.PiScenePolicy;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.SkillEngineStreamingTurnRunner;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.ArchiveSearchTools;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * TODO-212/PR-E（TODO-217）：对抗复核执行器——confirmed 结论的独立反驳者会话。
 *
 * <p>形态：同模型独立上下文（只喂结论 + 证据引用 + 覆盖事实，不喂一审思考过程——防锚定），
 * 带检索工具面（search_security_config/read_source_file——反驳者须自己读代码）。</p>
 *
 * <p>失败纪律：会话失败/解析失败一律 uncertain（不动作）——反驳基础设施故障不得影响一审结论；
 * uncertain 不加「对抗通过」标记（沉默≠通过，防假安心）。</p>
 */
@Slf4j
@Service
public class AdversarialRecheckService {

    public static final String VERDICT_SUSTAIN = "sustain";
    public static final String VERDICT_OVERTURN = "overturn";
    public static final String VERDICT_UNCERTAIN = "uncertain";

    /** 复核结论（sustain/overturn/uncertain + 推翻证据 + token 计量）。 */
    public static final class RecheckResult {
        public final String verdict;
        public final String refutationEvidence;
        public final String missedControlRef;
        public final long tokens;

        RecheckResult(String verdict, String refutationEvidence, String missedControlRef, long tokens) {
            this.verdict = verdict;
            this.refutationEvidence = refutationEvidence;
            this.missedControlRef = missedControlRef;
            this.tokens = tokens;
        }

        public boolean isOverturn() {
            return VERDICT_OVERTURN.equals(verdict);
        }

        public boolean isSustain() {
            return VERDICT_SUSTAIN.equals(verdict);
        }
    }

    @Value("${ai.audit.entry-patrol.adversarial-recheck-enabled:false}")
    private boolean enabled;

    /** TODO-217 主轨道侧（TODO-212/PR-E）：命中缺陷审计（控制范式 confirmed）的复核开关。 */
    @Value("${ai.audit.hit-defect.adversarial-recheck-enabled:false}")
    private boolean mainTrackEnabled;

    @Value("${uploadFilePath:}")
    private String uploadFilePath;

    @Value("${ai.audit.entry-patrol.adversarial-recheck-max-turns:8}")
    private int recheckMaxTurns;

    @Autowired(required = false)
    private SkillEngineInvoker skillEngineInvoker;

    @Autowired(required = false)
    private com.codeaudit.code_audit_backend.service.ProjectConfigService projectConfigService;

    public boolean isEnabled() {
        return enabled;
    }

    public boolean isMainTrackEnabled() {
        return mainTrackEnabled;
    }

    /**
     * 对一审 confirmed 结论执行反驳复核。任何失败 → uncertain（不动作）。
     */
    public RecheckResult recheck(ProjectConfigDTO config, EntryRecord entry,
                                 String conclusionJson, String evidenceRefsJson, String coverageFact) {
        return recheck(config, entry, conclusionJson, evidenceRefsJson, coverageFact, null);
    }

    public RecheckResult recheck(ProjectConfigDTO config, EntryRecord entry,
                                 String conclusionJson, String evidenceRefsJson, String coverageFact,
                                 String expectedSourceFingerprint) {
        if (skillEngineInvoker == null || config == null
                || config.getFileUuid() == null || config.getFileUuid().trim().isEmpty()) {
            return uncertain("复核设施缺席");
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                uploadFilePath, config.getFileUuid(), new DefaultCodeParser())) {
            if (expectedSourceFingerprint != null
                    && !expectedSourceFingerprint.equals(session.verifySourceIdentity().fingerprint()))
                return uncertain("RECHECK_SOURCE_CHANGED");
            AgentToolbox toolbox = new AgentToolbox()
                    .register(ArchiveSearchTools.searchSecurityConfig(session))
                    .register(ArchiveSearchTools.grepSource(session))
                    .register(ArchiveSearchTools.readSourceFile(session));
            AgentGraphRunner runner = new AgentGraphRunner(
                    new SkillEngineStreamingTurnRunner(skillEngineInvoker), toolbox);
            runner.setMaxToolOutputChars(PiScenePolicy.INSPECTION_TOOL_OUTPUT_MAX_CHARS);
            NativeAgentOutcome outcome = runner.run(
                    AdversarialRecheckPrompts.SYSTEM_PROMPT,
                    AdversarialRecheckPrompts.buildUserPrompt(entry, conclusionJson, evidenceRefsJson, coverageFact),
                    PiScenePolicy.forInspection(recheckMaxTurns), null, null, null);
            if (expectedSourceFingerprint != null
                    && !expectedSourceFingerprint.equals(session.verifySourceIdentity().fingerprint()))
                return uncertain("RECHECK_SOURCE_CHANGED");
            if (outcome == null || !outcome.hasAnswer() || outcome.getFullAnswer() == null) {
                return uncertain("反驳会话无答案");
            }
            RecheckResult parsed = parseVerdict(outcome.getFullAnswer());
            if (parsed == null) {
                return uncertain("反驳裁决解析失败");
            }
            long tokens = Math.max(0, outcome.getTokensIn()) + Math.max(0, outcome.getTokensOut());
            return new RecheckResult(parsed.verdict, parsed.refutationEvidence,
                    parsed.missedControlRef, tokens);
        } catch (Exception e) {
            log.warn("[AdversarialRecheck] 反驳会话异常（按 uncertain 不动作）entry={} reason={}",
                    entry != null ? entry.getLogicalId() : "?", e.getMessage());
            return uncertain("反驳会话异常: " + e.getMessage());
        }
    }

    /**
     * TODO-217 主轨道侧（TODO-212/PR-E）：对命中缺陷审计（污点轨道范式路由缺陷）的
     * 「存在漏洞」终局执行反驳复核。任何失败 → uncertain（不动作）。
     */
    public RecheckResult recheckMainTrack(Long projectId, String file, String methodName,
                                          String vulnType, String conclusionJson,
                                          String evidenceJson, String coverageFact) {
        return recheckMainTrackCommon(projectId, file,
                AdversarialRecheckPrompts.SYSTEM_PROMPT,
                AdversarialRecheckPrompts.buildMainTrackUserPrompt(
                        file, methodName, vulnType, conclusionJson, evidenceJson, coverageFact),
                false);
    }

    /**
     * TODO-222：主轨道秘密范式（硬编码凭证族 confirmed）反驳复核入口——
     * 判定主轴从控制存在性换为秘密存在性三问，工具面换 grep_source/read_source_file。
     * 任何失败 → uncertain（不动作），开关与 recheckMainTrack 共用
     * {@code ai.audit.hit-defect.adversarial-recheck-enabled}。
     */
    public RecheckResult recheckMainTrackSecret(Long projectId, String file, String methodName,
                                                String vulnType, String conclusionJson,
                                                String evidenceJson, String secretFact) {
        return recheckMainTrackCommon(projectId, file,
                AdversarialRecheckPrompts.SECRET_SYSTEM_PROMPT,
                AdversarialRecheckPrompts.buildMainTrackSecretUserPrompt(
                        file, methodName, vulnType, conclusionJson, evidenceJson, secretFact),
                true);
    }

    /** 主轨道反驳会话公共路径：开制品 → 按范式装配工具面 → 独立会话 → 解析裁决。 */
    private RecheckResult recheckMainTrackCommon(Long projectId, String file,
                                                 String systemPrompt, String userPrompt,
                                                 boolean secretToolbox) {
        if (skillEngineInvoker == null) {
            return uncertain("复核设施缺席");
        }
        try {
            com.codeaudit.code_audit_backend.dto.ProjectConfigDTO config =
                    projectConfigService != null
                            ? projectConfigService.getProjectConfigByProjectId(projectId) : null;
            if (config == null || config.getFileUuid() == null || config.getFileUuid().trim().isEmpty()) {
                return uncertain("项目制品未配置");
            }
            try (ProjectArchiveSession session = ProjectArchiveSession.open(
                    uploadFilePath, config.getFileUuid(), new DefaultCodeParser())) {
                AgentToolbox toolbox;
                if (secretToolbox) {
                    toolbox = new AgentToolbox()
                            .register(ArchiveSearchTools.readSourceFile(session))
                            .register(ArchiveSearchTools.grepSource(session));
                } else {
                    toolbox = new AgentToolbox()
                            .register(ArchiveSearchTools.searchSecurityConfig(session))
                            .register(ArchiveSearchTools.grepSource(session))
                            .register(ArchiveSearchTools.readSourceFile(session));
                }
                AgentGraphRunner runner = new AgentGraphRunner(
                        new SkillEngineStreamingTurnRunner(skillEngineInvoker), toolbox);
                runner.setMaxToolOutputChars(PiScenePolicy.INSPECTION_TOOL_OUTPUT_MAX_CHARS);
                NativeAgentOutcome outcome = runner.run(systemPrompt, userPrompt,
                        PiScenePolicy.forInspection(recheckMaxTurns), null, null, null);
                if (outcome == null || !outcome.hasAnswer() || outcome.getFullAnswer() == null) {
                    return uncertain("反驳会话无答案");
                }
                RecheckResult parsed = parseVerdict(outcome.getFullAnswer());
                if (parsed == null) {
                    return uncertain("反驳裁决解析失败");
                }
                long tokens = Math.max(0, outcome.getTokensIn()) + Math.max(0, outcome.getTokensOut());
                return new RecheckResult(parsed.verdict, parsed.refutationEvidence,
                        parsed.missedControlRef, tokens);
            }
        } catch (Exception e) {
            log.warn("[AdversarialRecheck] 主轨道反驳会话异常（按 uncertain 不动作）defectFile={} reason={}",
                    file, e.getMessage());
            return uncertain("主轨道反驳会话异常: " + e.getMessage());
        }
    }

    private static RecheckResult uncertain(String reason) {
        return new RecheckResult(VERDICT_UNCERTAIN, reason, null, 0);
    }

    /** 解析反驳者裁决 JSON（围栏/前后缀噪声容错）。 */
    static RecheckResult parseVerdict(String answer) {
        if (answer == null || answer.trim().isEmpty()) {
            return null;
        }
        String text = answer.trim();
        if (text.startsWith("```")) {
            int first = text.indexOf('\n');
            int closing = text.lastIndexOf("```");
            if (first > 0 && closing > first) {
                text = text.substring(first + 1, closing);
            }
        }
        int start = text.indexOf('{');
        int end = text.lastIndexOf('}');
        if (start < 0 || end <= start) {
            return null;
        }
        try {
            JSONObject obj = JSON.parseObject(text.substring(start, end + 1));
            if (obj == null) {
                return null;
            }
            String verdict = obj.getString("verdict");
            if (VERDICT_SUSTAIN.equalsIgnoreCase(verdict)) {
                verdict = VERDICT_SUSTAIN;
            } else if (VERDICT_OVERTURN.equalsIgnoreCase(verdict)) {
                verdict = VERDICT_OVERTURN;
            } else if (VERDICT_UNCERTAIN.equalsIgnoreCase(verdict)) {
                verdict = VERDICT_UNCERTAIN;
            } else {
                return null;
            }
            return new RecheckResult(verdict,
                    obj.getString("refutation_evidence"),
                    obj.getString("missed_control_ref"), 0);
        } catch (Exception e) {
            return null;
        }
    }
}
