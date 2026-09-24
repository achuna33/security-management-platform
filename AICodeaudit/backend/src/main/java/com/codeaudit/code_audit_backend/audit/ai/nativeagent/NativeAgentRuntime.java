package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker.StreamDeltaListener;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagRetriever;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentGraphRunner;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.PiScenePolicy;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.SkillEngineStreamingTurnRunner;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodService;
import com.codeaudit.code_audit_backend.config.AuditPromptDefaults;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.Map;

/**
 * 自建 Agent 运行时。聊天/报告为单次 LLM；审计图可在进程内补码再审。
 */
@Service
@Slf4j
public class NativeAgentRuntime {

    private final SkillEngineInvoker skillEngineInvoker;
    private final SupplementMethodsTool supplementMethodsTool;
    private final RagSearchTool ragSearchTool;
    private final AiChatSessionService aiChatSessionService;

    @Autowired(required = false)
    private NativeAgentMetrics metrics;

    @Value("${ai.audit.native-inner-supplement:true}")
    private boolean defaultInnerSupplement;

    /** S9/TODO-077 Phase B：运行时路由——NATIVE（旧手卷内循环，默认）/ PI（公共循环驱动）。 */
    @Value("${ai.audit.agent-runtime:NATIVE}")
    private String agentRuntime;

    /** S9 Phase B：统一工具箱（supplement_methods + 图工具 + 传感器；缺席时 PI 路径自动降级 NATIVE）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private AgentToolbox auditAgentToolbox;

    public NativeAgentRuntime(SkillEngineInvoker skillEngineInvoker,
                              SupplementMethodService supplementMethodService,
                              RagRetriever ragRetriever,
                              AiChatSessionService aiChatSessionService) {
        this.skillEngineInvoker = skillEngineInvoker;
        this.supplementMethodsTool = new SupplementMethodsTool(supplementMethodService);
        this.ragSearchTool = new RagSearchTool(ragRetriever);
        this.aiChatSessionService = aiChatSessionService;
    }

    public NativeAgentOutcome run(NativeAgentRequest request, StreamDeltaListener listener) {
        if (request == null || request.getPrompt() == null) {
            return NativeAgentOutcome.failed("prompt 为空", "BAD_REQUEST");
        }
        if (skillEngineInvoker == null) {
            return NativeAgentOutcome.failed("技能引擎调用器未装配", "ENGINE_NOT_CONFIGURED");
        }
        NativeAgentAuditContext auditContext = request.getAuditContext();
        boolean inner = defaultInnerSupplement
                && request.getScene() == NativeAgentRequest.Scene.AUDIT
                && auditContext != null
                && auditContext.isInnerSupplementEnabled();
        if (!inner) {
            SkillEngineInvoker.EngineStreamOutcome engineOutcome = streamOnce(request, enrichWithRag(request), listener);
            NativeAgentOutcome outcome = NativeAgentOutcome.from(engineOutcome);
            if (request.getScene() == NativeAgentRequest.Scene.AUDIT && outcome.hasAnswer()) {
                outcome.setParsed(AiAuditAnswerParser.parse(outcome.getFullAnswer()));
            }
            return outcome;
        }
        // S9/TODO-077 Phase B：PI 路由——AUDIT 内脏替换为公共循环（AgentGraphRunner），
        // 工具经统一 AgentToolbox 分发（补码/图工具/传感器）；工具箱缺席自动降级 NATIVE
        if ("PI".equalsIgnoreCase(agentRuntime) && auditAgentToolbox != null) {
            return runViaAgentGraph(request, auditContext, listener);
        }
        return runAuditGraph(request, auditContext, listener);
    }

    /**
     * S9/TODO-077 Phase B：PI 路径——公共循环驱动器替换 AUDIT 内脏。
     * PiScenePolicy 决定轮次/工具门控；SkillEngineStreamingTurnRunner 桥流式；
     * 补码从「need_more 解析→外循环取码」变为模型 function call（进程内工具直出）。
     * 返回值映射到 NativeAgentOutcome 门面——编排器/前端零改动。
     */
    private NativeAgentOutcome runViaAgentGraph(NativeAgentRequest request,
                                                NativeAgentAuditContext ctx,
                                                StreamDeltaListener listener) {
        try {
            PiScenePolicy policy = PiScenePolicy.forScene(request.getScene(),
                    ctx != null ? ctx.getMaxInnerRounds() : 3);
            AgentGraphRunner runner = new AgentGraphRunner(
                    new SkillEngineStreamingTurnRunner(skillEngineInvoker), auditAgentToolbox);
            NativeAgentOutcome outcome = runner.run(
                    request.getPrompt(), // systemPrompt 由调用方组装好的完整 prompt
                    request.getPrompt(), // userPrompt 同源——编排器单 prompt 模型
                    policy, listener,
                    new AgentGraphRunner.GraphListener() {
                        @Override
                        public void onToolExecuted(int turn, String toolName, long durationMs, boolean success) {
                            if (metrics != null) {
                                metrics.supplementRound();
                            }
                        }
                    }, null);
            log.info("S9 PI 路径完成 scene={} turns={} toolCalls 在 GraphListener 内记账 defectId={}",
                    request.getScene(), outcome.getLlmCalls(), ctx != null ? ctx.getDefectId() : null);
            return outcome;
        } catch (Exception e) {
            log.warn("S9 PI 路径失败（回退 NATIVE 手卷内循环）: {}", e.getMessage(), e);
            return runAuditGraph(request, ctx, listener);
        }
    }

    private NativeAgentOutcome runAuditGraph(NativeAgentRequest request,
                                             NativeAgentAuditContext ctx,
                                             StreamDeltaListener listener) {
        int llmCalls = 0;
        SkillEngineInvoker.EngineStreamOutcome last = streamOnce(request, enrichWithRag(request), listener);
        llmCalls++;
        NativeAgentOutcome outcome = NativeAgentOutcome.from(last);
        outcome.setLlmCalls(llmCalls);
        if (last.getError() != null && (last.getFullAnswer() == null || last.getFullAnswer().trim().isEmpty())) {
            return outcome;
        }
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(outcome.getFullAnswer());
        int consecutiveGuidance = 0;
        int inner = 0;
        int maxInner = ctx.getMaxInnerRounds();
        while (parsed != null && parsed.needsMoreInformation() && inner < maxInner) {
            Map<String, Object> args = new HashMap<String, Object>();
            args.put("context", ctx);
            args.put("parsed", parsed);
            String chunk = supplementMethodsTool.execute(args);
            if (chunk == null || chunk.trim().isEmpty()) {
                break;
            }
            if (isGuidanceOnly(chunk)) {
                consecutiveGuidance++;
                if (consecutiveGuidance >= 2) {
                    log.warn("NativeAgent 连续引导文案，停止内循环补码 defectId={}", ctx.getDefectId());
                    break;
                }
            } else {
                consecutiveGuidance = 0;
            }
            chunk = applyCharCap(chunk, ctx.getMaxCharsPerRound());
            inner++;
            if (metrics != null) {
                metrics.supplementRound();
            }
            String delta = deltaPrompt(inner, chunk);
            persistUserDelta(request.getSessionId(), delta);
            last = streamOnce(request, delta, listener);
            llmCalls++;
            NativeAgentOutcome next = NativeAgentOutcome.from(last);
            if (next.hasAnswer()) {
                outcome = next;
                parsed = AiAuditAnswerParser.parse(next.getFullAnswer());
            } else if (next.getError() != null) {
                outcome.setError(next.getError());
                outcome.setErrorCode(next.getErrorCode());
                break;
            }
        }
        outcome.setParsed(parsed);
        outcome.setLlmCalls(llmCalls);
        return outcome;
    }

    private String enrichWithRag(NativeAgentRequest request) {
        String prompt = request.getPrompt();
        if (prompt == null || request.getProjectId() == null) {
            return prompt;
        }
        NativeAgentRequest.Scene scene = request.getScene();
        boolean chatOrReport = scene == NativeAgentRequest.Scene.CHAT
                || scene == NativeAgentRequest.Scene.REPORT;
        boolean audit = scene == NativeAgentRequest.Scene.AUDIT;
        if (!chatOrReport && !audit) {
            return prompt;
        }
        Map<String, Object> args = new HashMap<String, Object>();
        args.put("projectId", request.getProjectId());
        String query = prompt;
        if (audit && query.length() > 1200) {
            query = query.substring(0, 1200);
        }
        args.put("query", query);
        args.put("topK", Integer.valueOf(audit ? 2 : 3));
        args.put("minScore", Double.valueOf(audit ? 0.12d : 0.08d));
        try {
            String excerpt = ragSearchTool.execute(args);
            if (excerpt == null || excerpt.trim().isEmpty()) {
                return prompt;
            }
            if (audit) {
                return excerpt + "【以下为待审代码，结论必须以调用链为准，知识库仅作背景】\n" + prompt;
            }
            return excerpt + "【用户问题】\n" + prompt;
        } catch (Exception e) {
            log.warn("rag_search 失败，按无检索继续 projectId={}: {}", request.getProjectId(), e.getMessage());
            return prompt;
        }
    }

    private void persistUserDelta(Long sessionId, String content) {
        if (aiChatSessionService == null) {
            return;
        }
        try {
            aiChatSessionService.persistUserDelta(sessionId, content);
        } catch (Exception e) {
            log.warn("补码再审 prompt 落库失败 sessionId={}: {}", sessionId, e.getMessage());
        }
    }

    private SkillEngineInvoker.EngineStreamOutcome streamOnce(NativeAgentRequest request, String prompt,
                                                              StreamDeltaListener listener) {
        long t0 = System.currentTimeMillis();
        SkillEngineInvoker.EngineStreamOutcome outcome = skillEngineInvoker.stream(
                request.getSessionId(),
                prompt,
                request.getSnapshotModel(),
                request.getSnapshotProvider(),
                request.getSnapshotBinding(),
                listener,
                request.requireIntactContextChain());
        if (metrics != null) {
            metrics.llmCall(System.currentTimeMillis() - t0);
            if (outcome != null && "AUDIT_CONTEXT_INCOMPLETE".equals(outcome.getErrorCode())) {
                metrics.contextIncomplete();
            }
        }
        return outcome;
    }

    static boolean isGuidanceOnly(String chunk) {
        if (chunk == null || chunk.trim().isEmpty()) {
            return false;
        }
        String trimmed = chunk.trim();
        return trimmed.equals(AuditPromptDefaults.EMPTY_REQUESTED_METHODS_GUIDANCE)
                || trimmed.equals(AuditPromptDefaults.DUPLICATE_REQUESTED_METHODS_GUIDANCE)
                || trimmed.startsWith("【模型声明需要更多信息")
                || trimmed.startsWith("【你声明需要更多信息")
                || trimmed.startsWith("【你请求的方法此前已提供过");
    }

    static String applyCharCap(String chunk, int maxChars) {
        if (chunk == null || maxChars <= 0 || chunk.length() <= maxChars) {
            return chunk;
        }
        String notice = "\n\n【本轮增量补码已达字符上限（" + maxChars
                + "），其余方法请在下一轮 requested_methods 中继续请求】";
        int bodyLimit = Math.max(0, maxChars - notice.length());
        return chunk.substring(0, bodyLimit) + notice;
    }

    static String deltaPrompt(int supplementRound, String chunk) {
        String body = chunk != null ? chunk : "";
        return AuditPromptDefaults.DELTA_SUPPLEMENT_HEADER_PREFIX
                + "（第 " + supplementRound + " 轮）\n"
                + body + "\n\n" + AuditPromptDefaults.SUPPLEMENT_REAUDIT_SUFFIX;
    }
}
