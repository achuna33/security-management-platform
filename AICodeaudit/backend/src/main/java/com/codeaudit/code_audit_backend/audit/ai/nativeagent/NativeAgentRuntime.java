package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker.StreamDeltaListener;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagRetriever;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentGraphRunner;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.PiScenePolicy;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.SessionSeed;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.ShadowComparison;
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

    /** PI Agent 对话日志（逐轮逐消息写入 agent_conversation_log 表）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentConversationLogService conversationLogService;

    /** 执行事件留痕（工具/轮次写 agent_execution_events，带 defectId，驱动执行黑板）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.agent.record.AgentExecutionEventService executionEventService;

    /** 执行事件 SSE 广播（按缺陷推送 turn/tool/done，黑板实时轨；缺席仅落库）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.ai.agentloop.ExecutionEventBroadcaster executionEventBroadcaster;

    /** S9 Phase C：场景级翻转——audit 场景是否走 PI（三态开关的场景级覆盖）。 */
    @Value("${ai.audit.agent-runtime-pi-audit:true}")
    private boolean piEnabledForAudit;

    /** S9 Phase C：chat 场景 PI 翻转。 */
    @Value("${ai.audit.agent-runtime-pi-chat:false}")
    private boolean piEnabledForChat;

    /** S9 Phase C：report 场景 PI 翻转。 */
    @Value("${ai.audit.agent-runtime-pi-report:false}")
    private boolean piEnabledForReport;

    /** 对话链路技能段注入（命中消息关键词的可插拔技能前置到当轮 prompt；缺席时对话不注入）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.ai.skill.ChatSkillPromptEnricher chatSkillEnricher;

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
            SkillEngineInvoker.EngineStreamOutcome engineOutcome =
                    streamOnce(request, enrichWithChatSkills(request, enrichWithRag(request)), listener);
            NativeAgentOutcome outcome = NativeAgentOutcome.from(engineOutcome);
            if (request.getScene() == NativeAgentRequest.Scene.AUDIT && outcome.hasAnswer()) {
                outcome.setParsed(AiAuditAnswerParser.parse(outcome.getFullAnswer()));
            }
            return outcome;
        }
        // S9/TODO-077 Phase C：三态路由 + 场景级翻转
        boolean piActive = isPiActiveForScene(request.getScene());
        if (piActive && auditAgentToolbox != null) {
            if ("PI_SHADOW".equalsIgnoreCase(agentRuntime)) {
                return runShadowComparison(request, auditContext, listener);
            }
            return runViaAgentGraph(request, auditContext, listener);
        }
        if ("PI_SHADOW".equalsIgnoreCase(agentRuntime) && auditAgentToolbox != null
                && request.getScene() != NativeAgentRequest.Scene.AUDIT) {
            // CHAT/REPORT 的影子对照（单轮场景也可比对时延/schema）
            return runShadowComparison(request, auditContext, listener);
        }
        return runAuditGraph(request, auditContext, listener);
    }

    /** S9 Phase C：场景级翻转判定（PI 或 PI_SHADOW 且该场景已开）。 */
    private boolean isPiActiveForScene(NativeAgentRequest.Scene scene) {
        if (!"PI".equalsIgnoreCase(agentRuntime) && !"PI_SHADOW".equalsIgnoreCase(agentRuntime)) {
            return false;
        }
        switch (scene) {
            case AUDIT:
                return piEnabledForAudit;
            case CHAT:
                return piEnabledForChat;
            case REPORT:
                return piEnabledForReport;
            default:
                return false;
        }
    }

    /**
     * S9 Phase C：影子对照——主路径 NATIVE（返回值），影子 PI（仅比对）。
     * 契约等价四维：schema 合法 / 错误码分布 / 链契约覆盖 / 时延偏差。
     * 影子失败不阻塞主路径（安全网）。
     */
    private NativeAgentOutcome runShadowComparison(NativeAgentRequest request,
                                                   NativeAgentAuditContext ctx,
                                                   StreamDeltaListener listener) {
        long nativeStart = System.currentTimeMillis();
        NativeAgentOutcome nativeOutcome;
        if (request.getScene() == NativeAgentRequest.Scene.AUDIT && ctx != null) {
            nativeOutcome = runAuditGraph(request, ctx, listener);
        } else {
            nativeOutcome = NativeAgentOutcome.from(streamOnce(request,
                    enrichWithChatSkills(request, enrichWithRag(request)), listener));
        }
        long nativeMs = System.currentTimeMillis() - nativeStart;

        NativeAgentOutcome piOutcome = null;
        long piMs = 0;
        try {
            long piStart = System.currentTimeMillis();
            piOutcome = runViaAgentGraphQuiet(request, ctx, listener);
            piMs = System.currentTimeMillis() - piStart;
        } catch (Exception shadowError) {
            log.warn("S9 影子 PI 路径失败（不影响主路径）: {}", shadowError.getMessage());
        }

        if (piOutcome != null) {
            try {
                ShadowComparison.compare(nativeOutcome, piOutcome, nativeMs, piMs);
            } catch (Exception compareError) {
                log.warn("S9 影子比对失败: {}", compareError.getMessage());
            }
        }
        return nativeOutcome; // 主路径结果永远是权威
    }

    /** 影子路径静默版（不递归影子）。 */
    private NativeAgentOutcome runViaAgentGraphQuiet(NativeAgentRequest request,
                                                     NativeAgentAuditContext ctx,
                                                     StreamDeltaListener listener) {
        PiScenePolicy policy = PiScenePolicy.forScene(request.getScene(),
                ctx != null ? ctx.getMaxInnerRounds() : 3);
        AgentGraphRunner runner = new AgentGraphRunner(
                new SkillEngineStreamingTurnRunner(skillEngineInvoker), auditAgentToolbox);
        // S9 Phase B 会话种子桥：request 已携带 prompt（含历史拼装），此处不重复注入
        return runner.run(request.getPrompt(), request.getPrompt(), policy, listener, null, null);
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
            // 执行事件先行：recorder 生成 runId（执行事件与对话日志共用同一运行分组）
            final com.codeaudit.code_audit_backend.audit.ai.agentloop.AuditExecutionEventRecorder execRecorder =
                    com.codeaudit.code_audit_backend.audit.ai.agentloop.AuditExecutionEventRecorder.start(
                            executionEventService, executionEventBroadcaster,
                            request.getProjectId(), ctx != null ? ctx.getDefectId() : null);
            runner.setRunId(execRecorder.getRunId());
            // 对话日志：逐轮逐消息写入（v2 带 runId/耗时，落库成功经 SSE conversation 通知）
            if (conversationLogService != null) {
                final Long projId = request.getProjectId();
                final NativeAgentAuditContext ctxRef = ctx;
                final String convSessionId =
                        request.getSessionId() != null ? String.valueOf(request.getSessionId()) : null;
                runner.setMessageListener(new AgentGraphRunner.MessageListener() {
                    @Override
                    public void onMessage(int turn, com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage message,
                                          com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult result) {
                        conversationLogService.logMessage(projId,
                                ctxRef != null ? ctxRef.getDefectId() : null, convSessionId, turn, message, result);
                    }

                    @Override
                    public void onMessage(String runId, int turn,
                                          com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage message,
                                          com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult result,
                                          Long durationMs) {
                        conversationLogService.logMessage(runId, projId,
                                ctxRef != null ? ctxRef.getDefectId() : null, convSessionId,
                                turn, message, result, durationMs);
                    }
                });
            }
            NativeAgentOutcome outcome = runner.run(
                    request.getPrompt(), // systemPrompt 由调用方组装好的完整 prompt
                    request.getPrompt(), // userPrompt 同源——编排器单 prompt 模型
                    policy, listener,
                    new AgentGraphRunner.GraphListener() {
                        @Override
                        public void onTurnStarted(int turn) {
                            // S9 取消桥：逐轮回查——编排器取消经 reporter 传导后此处可感知
                            if (request.getAuditContext() != null
                                    && request.getAuditContext().isCancelled()) {
                                throw new RuntimeException("AUDIT_CANCELLED");
                            }
                            execRecorder.turnStart(turn);
                        }

                        @Override
                        public void onToolExecuted(int turn, String toolName, long durationMs, boolean success) {
                            if (metrics != null) {
                                metrics.supplementRound();
                            }
                            execRecorder.toolResult(turn, toolName, durationMs, success);
                        }

                        @Override
                        public void onTurnCompleted(int turn, int promptTokens, int completionTokens) {
                            execRecorder.turnEnd(turn, promptTokens, completionTokens);
                        }
                    }, null);
            execRecorder.runEnd(outcome.getError() == null, outcome.getLlmCalls(),
                    outcome.getTokensIn(), outcome.getTokensOut());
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

    /**
     * 对话技能段注入：仅 CHAT 场景，把命中消息关键词的可插拔技能规则段前置到
     * （RAG 增强后的）当轮 prompt。与 RAG 同层——持久化之后拼接，不污染会话历史；失败开放。
     */
    private String enrichWithChatSkills(NativeAgentRequest request, String prompt) {
        if (chatSkillEnricher == null
                || request.getScene() != NativeAgentRequest.Scene.CHAT
                || request.getProjectId() == null) {
            return prompt;
        }
        return chatSkillEnricher.enrich(request.getProjectId(), request.getSessionId(),
                request.getPrompt(), prompt);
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
        // 聊天场景按 RAG_LLM 绑定的完整配置调用（跨 Provider 支持：模型/端点/密钥一起切换）
        boolean chatModelScope = request.getScene() == NativeAgentRequest.Scene.CHAT;
        SkillEngineInvoker.EngineStreamOutcome outcome = skillEngineInvoker.stream(
                request.getSessionId(),
                prompt,
                request.getSnapshotModel(),
                request.getSnapshotProvider(),
                request.getSnapshotBinding(),
                listener,
                request.requireIntactContextChain(),
                chatModelScope);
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
