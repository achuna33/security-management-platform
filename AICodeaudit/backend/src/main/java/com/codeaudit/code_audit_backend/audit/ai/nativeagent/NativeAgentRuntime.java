package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditChatHistoryReplayer;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfig;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigResolver;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker.StreamDeltaListener;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagHit;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagQuery;
import com.codeaudit.code_audit_backend.audit.ai.rag.RagRetriever;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentConversationLogService;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentGraphRunner;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AuditExecutionEventRecorder;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AuditHistorySeed;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.AuditRunResume;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.ChatAgentEventBridge;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.ChatAgentEventListener;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.PiScenePolicy;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.SessionSeed;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.ShadowComparison;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.SkillEngineStreamingTurnRunner;
import com.codeaudit.code_audit_backend.audit.ai.supplement.SupplementMethodService;
import com.codeaudit.code_audit_backend.config.AuditPromptDefaults;
import com.codeaudit.common.error.ErrorCode;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 自建 Agent 运行时。聊天/报告为单次 LLM；审计图可在进程内补码再审。
 */
@Service
@Slf4j
public class NativeAgentRuntime {

    private final SkillEngineInvoker skillEngineInvoker;
    private final SupplementMethodsTool supplementMethodsTool;
    private final RagSearchTool ragSearchTool;
    /** A4：enrichWithRag 直连检索器（预取需要按调用链排除过滤，经工具串参数做不到）。 */
    private final RagRetriever ragRetriever;
    private final AiChatSessionService aiChatSessionService;

    @Autowired(required = false)
    private NativeAgentMetrics metrics;

    @Value("${ai.audit.native-inner-supplement:true}")
    private boolean defaultInnerSupplement;

    /** S9/TODO-077 Phase B：运行时路由——NATIVE（旧手卷内循环，默认）/ PI（公共循环驱动）。 */
    @Value("${ai.audit.agent-runtime:NATIVE}")
    private String agentRuntime;

    /** 聊天会话级 token 预算(内存态;重启清零可接受——预算是费用护栏不是配额账本)。 */
    @Value("${ai.audit.chat.session-max-tokens:2000000}")
    private long chatSessionMaxTokens;

    private final ChatSessionBudget chatSessionBudget = new ChatSessionBudget();

    /** CHAT 会话 token 记账与超限判定(按 sessionId 累计)。 */
    final class ChatSessionBudget {
        private final java.util.concurrent.ConcurrentHashMap<Long, java.util.concurrent.atomic.AtomicLong>
                usedBySession = new java.util.concurrent.ConcurrentHashMap<>();

        boolean isOverLimit(Long sessionId) {
            if (sessionId == null || chatSessionMaxTokens <= 0) {
                return false;
            }
            java.util.concurrent.atomic.AtomicLong used = usedBySession.get(sessionId);
            return used != null && used.get() >= chatSessionMaxTokens;
        }

        void record(Long sessionId, Long tokensIn, Long tokensOut) {
            if (sessionId == null || chatSessionMaxTokens <= 0) {
                return;
            }
            long add = (tokensIn != null ? tokensIn : 0L) + (tokensOut != null ? tokensOut : 0L);
            if (add <= 0) {
                return;
            }
            usedBySession.computeIfAbsent(sessionId, k -> new java.util.concurrent.atomic.AtomicLong())
                    .addAndGet(add);
        }

        long maxTokens() {
            return chatSessionMaxTokens;
        }
    }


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

    /** chat Agent 工具循环（chat-agent-loop）：CHAT 场景多轮 function calling，独立于三态开关，默认开。 */
    @Value("${ai.audit.chat-agent-loop:true}")
    private boolean chatAgentLoop;

    /** chat Agent 循环轮次预算（含收束轮）。 */
    @Value("${ai.audit.chat-agent-max-turns:8}")
    private int chatAgentMaxTurns;

    /** chat Agent 循环单工具输出字符上限（低于审计 24000：对话模型多为轻量档，控上下文压力）。 */
    @Value("${ai.audit.chat-agent-tool-output-max-chars:8000}")
    private int chatAgentToolOutputMaxChars;

    /** W1/TODO-166：审计 PI 轮次硬上限（scene.* 配置族；默认 16=旧 forScene 钳制，零漂移）。 */
    @Value("${ai.audit.scene.audit.max-turns:16}")
    private int auditSceneMaxTurns;

    /**
     * 审计 PI 轮次预算（scene.* 配置族；钳 3..max-turns，默认 10）。
     * 解耦整改：此前公式 maxInnerRounds+2 导致实际仅 4 轮且与本上限隐性耦合；
     * 遗留单发内循环（runAuditGraph）仍用 maxInnerRounds，两层预算自此分离。
     */
    @Value("${ai.audit.scene.audit.turns:10}")
    private int auditSceneTurns;

    /** W1/TODO-166：审计 PI 单工具输出上限（默认 24000=AgentGraphRunner 旧默认，零漂移）。 */
    @Value("${ai.audit.scene.audit.tool-output-max-chars:24000}")
    private int auditSceneToolOutputMaxChars;

    /** W2/TODO-167：对话级上下文 token 账本与压缩（默认 false=零拦截零压缩，行为=现状）。 */
    @Value("${ai.audit.context-ledger-enabled:false}")
    private boolean contextLedgerEnabled;

    /** W2/TODO-167：上下文窗口预算（token 估算）。 */
    @Value("${ai.audit.context-window-tokens:131072}")
    private long contextWindowTokens;

    /** W2/TODO-167：收束轮答案预留（token）。 */
    @Value("${ai.audit.context-reserve-tokens:8192}")
    private long contextReserveTokens;

    /** 按模型窗口覆盖表：「模型名片段:窗口token」逗号分隔，最长片段匹配优先；未命中回退 context-window-tokens。 */
    @Value("${ai.audit.context-window-model-overrides:}")
    private String contextWindowModelOverrides;

    /** W3/TODO-168：失败恢复（就地恢复 + 跨 run 续跑；默认 false=现状：错误即终止整 run）。 */
    @Value("${ai.audit.run-resume-enabled:false}")
    private boolean runResumeEnabled;

    /** W3/TODO-168：跨 run 续跑种子条数上限（对话留痕尾部截断，起点回退到 user/system 边界）。 */
    @Value("${ai.audit.run-resume-seed-max-messages:60}")
    private int runResumeSeedMaxMessages;

    /**
     * S9 Phase B 会话桥：审计 PI 路径跨轮会话历史种子。编排器每轮新建循环，后续轮（FULL_ONCE 补码轮 /
     * SEGMENTED 后续批次）的 prompt 是「依赖同一会话记忆」的增量短消息——开启后以会话历史为种子。
     * 默认 false=后续轮不带历史（行为=现状）；首轮无历史，任何取值下零漂移。
     */
    @Value("${ai.audit.agent-history-seed-enabled:false}")
    private boolean agentHistorySeedEnabled;

    /** W4/TODO-169：PI_SHADOW 影子采样比例（1.0=现状全量；灰度降 0.2 起步）。 */
    @Value("${ai.audit.agent-shadow-sample-rate:1.0}")
    private double agentShadowSampleRate;

    /** W4/TODO-169：影子侧滚动 60s 花费窗 token 帽（≤0=不限）。 */
    @Value("${ai.audit.agent-shadow-max-tokens-per-window:200000}")
    private long agentShadowMaxTokensPerWindow;

    /**
     * TODO-212/PR-A（TODO-213）：主轨道控制范式缺陷检索工具接线开关——
     * 开启后控制缺失型（AUTH_BYPASS/IDOR/逻辑类）审计的 PI 路径派生
     * scoped 工具箱视图挂载 search_security_config/read_source_file（决策树
     * 「跨文件上下文用 search_security_config 获取」指令的工具面闭合）。
     * 默认 false=行为零漂移（污点类缺陷与非审计场景工具面恒不变）。
     */
    @Value("${ai.audit.control-paradigm-tools.enabled:false}")
    private boolean controlParadigmToolsEnabled;

    /**
     * TODO-222：主轨道秘密范式（硬编码凭证族）缺陷检索工具接线开关——
     * 开启后秘密存在性审计的 PI 路径派生 scoped 工具箱视图挂载
     * read_source_file/grep_source（三问中 credential_usage 常量用途追踪与
     * exposure_context 配置覆盖核查的跨文件自证工具面）。
     * 默认 false=行为零漂移（application.properties 显式 true 启用）。
     */
    @Value("${ai.audit.secret-paradigm-tools.enabled:false}")
    private boolean secretParadigmToolsEnabled;

    /**
     * TODO-224：通用归档读开关——开启后 read_source_file/grep_source 对<b>所有范式</b>缺陷
     * （含常规 SAST 污点缺陷）挂载：污点判真/判伪常需链外事实（全局拦截器/常量定义/配置放行），
     * 此前仅控制/秘密范式有"眼睛"。默认 false=行为零漂移（application.properties 显式 true 启用）。
     */
    @Value("${ai.audit.archive-read-tools.enabled:false}")
    private boolean archiveReadToolsEnabled;

    /**
     * TODO-225：末轮收割——末轮保留工具+收束指令+有界收割调用（模型可取最后一块证据后
     * 仍给最终答案）。默认 false=行为零漂移（application.properties 显式 true 启用）。
     */
    @Value("${ai.audit.agent-final-turn-harvest-enabled:false}")
    private boolean agentFinalTurnHarvest;

    /** TODO-225：run 墙钟联动因子（键已存在，仅补绑定——审计路径按 max(配置, 轮数×单轮帽) 放大预算）。 */
    @Value("${ai.audit.agent-run-timeout-seconds:1800}")
    private int agentRunTimeoutSeconds;

    /** TODO-225：run 墙钟联动因子（Agent 单轮墙钟帽，见 SkillEngineInvoker 配置）。 */
    @Value("${ai.audit.agent-turn-timeout-seconds:300}")
    private int agentTurnTimeoutSeconds;

    /**
     * TODO-212/PR-B（TODO-214）：主轨道模式库项目级增量文件（可选路径；空=纯内置层）。
     * 开关 ai.audit.security-config-patterns.project-overrides-enabled 同管巡检侧。
     */
    @Value("${ai.audit.control-paradigm-tools.pattern-overrides-file:}")
    private String controlParadigmPatternOverridesFile;

    /** 模式库懒解析缓存（配置运行期不变——解析一次；失败已回落内置层）。 */
    private volatile com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.SecurityConfigPatternLibrary
            controlParadigmPatternLibrary;

    /** 模式库项目级增量总开关（与巡检侧同键同默认）。 */
    @Value("${ai.audit.security-config-patterns.project-overrides-enabled:false}")
    private boolean securityConfigPatternOverridesEnabled;

    /** 模式库懒解析（双检锁；resolveForFile 失败一律回落内置层，不炸审计）。 */
    private com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.SecurityConfigPatternLibrary
            controlParadigmPatternLibrary() {
        com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.SecurityConfigPatternLibrary lib =
                controlParadigmPatternLibrary;
        if (lib == null) {
            synchronized (this) {
                lib = controlParadigmPatternLibrary;
                if (lib == null) {
                    lib = com.codeaudit.code_audit_backend.audit.ai.agentloop.tools.SecurityConfigPatternResolver
                            .resolveForFile(controlParadigmPatternOverridesFile,
                                    securityConfigPatternOverridesEnabled);
                    controlParadigmPatternLibrary = lib;
                }
            }
        }
        return lib;
    }

    /** chat Agent 工具箱（Bean 名匹配 chatAgentToolbox；与审计工具箱互不复用）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private AgentToolbox chatAgentToolbox;

    /** 会话历史回放（chat 循环 seed 消息组装，与单发路径同源同截断）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private AuditChatHistoryReplayer chatHistoryReplayer;

    /** 共享模型配置解析器（get_current_model 工具的实时事实源；与 streamOnce 同一解析口径）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private SharedModelConfigResolver modelConfigResolver;

    /** chat Agent 循环工具白名单：W0/TODO-165 改由 chatAgentToolbox 注册清单派生（单一事实源），
     *  静态硬编码副本已删除——注册新工具即自动进白名单，不再有两处清单漂移导致 UNKNOWN_TOOL。 */

    public NativeAgentRuntime(SkillEngineInvoker skillEngineInvoker,
                              SupplementMethodService supplementMethodService,
                              RagRetriever ragRetriever,
                              AiChatSessionService aiChatSessionService) {
        this.skillEngineInvoker = skillEngineInvoker;
        this.supplementMethodsTool = new SupplementMethodsTool(supplementMethodService);
        this.ragSearchTool = new RagSearchTool(ragRetriever);
        this.ragRetriever = ragRetriever;
        this.aiChatSessionService = aiChatSessionService;
    }

    /**
     * W2/TODO-167：治理器工厂（关闭时返回 null——循环内核按「治理关闭」零漂移运行）。
     * 窗口按生效模型对齐：快照模型优先，其次解析当前配置的生效模型
     * （audit/report 走 AUDIT_LLM 解析，chat 走 RAG_LLM 解析），命中
     * context-window-model-overrides 覆盖表则用模型实际窗口，未命中回退全局兜底。
     */
    private com.codeaudit.code_audit_backend.audit.ai.agentloop.ContextGovernor newContextGovernorOrNull(
            boolean chatScope, String snapshotModel) {
        if (!contextLedgerEnabled) {
            return null;
        }
        long window = com.codeaudit.code_audit_backend.audit.ai.agentloop.ContextWindowResolver.resolve(
                effectiveModelNameOrNull(chatScope, snapshotModel),
                contextWindowModelOverrides, contextWindowTokens);
        com.codeaudit.code_audit_backend.audit.ai.agentloop.ContextGovernor governor =
                new com.codeaudit.code_audit_backend.audit.ai.agentloop.ContextGovernor(
                        window, contextReserveTokens);
        // 请求侧输出预留（skillMaxTokens）计入阈值：配置了大输出上限时固定预留不够
        Integer completionCap = skillEngineInvoker.currentCompletionCapTokens();
        if (completionCap != null) {
            governor.reserveCompletionTokens(completionCap.longValue());
        }
        return governor;
    }

    /** 生效模型名（快照优先，其次共享配置解析；解析失败/未配置返回 null——回退兜底窗口）。 */
    private String effectiveModelNameOrNull(boolean chatScope, String snapshotModel) {
        if (snapshotModel != null && !snapshotModel.trim().isEmpty()) {
            return snapshotModel;
        }
        if (modelConfigResolver == null) {
            return null;
        }
        try {
            SharedModelConfig resolved = chatScope
                    ? modelConfigResolver.resolveForChat(null, null, null)
                    : modelConfigResolver.resolve(null, null, null);
            return resolved != null && resolved.isOk() ? resolved.getModel() : null;
        } catch (Exception e) {
            log.debug("窗口按模型对齐：生效模型解析失败，回退兜底窗口：{}", e.getMessage());
            return null;
        }
    }

    /** TODO-121 S5a：可选注入审计日志服务（setter 注入，存量构造/测试零改动）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setAiAuditLogService(com.codeaudit.code_audit_backend.service.AiAuditLogService aiAuditLogService) {
        if (aiAuditLogService != null && this.supplementMethodsTool != null) {
            this.supplementMethodsTool.setAiAuditLogService(aiAuditLogService);
        }
    }

    public NativeAgentOutcome run(NativeAgentRequest request, StreamDeltaListener listener) {
        return run(request, listener, null);
    }

    /**
     * chat Agent 工具循环入口重载：chatListener 携带工具起止/轮次事件（controller 桥接 SSE）
     * 与取消检查。仅在 CHAT 场景 + chat-agent-loop 开关开启时生效，其余场景忽略。
     */
    public NativeAgentOutcome run(NativeAgentRequest request, StreamDeltaListener listener,
                                  ChatAgentEventListener chatListener) {
        if (request == null || request.getPrompt() == null) {
            return NativeAgentOutcome.failed("prompt 为空", "BAD_REQUEST");
        }
        if (skillEngineInvoker == null) {
            return NativeAgentOutcome.failed("技能引擎调用器未装配", "ENGINE_NOT_CONFIGURED");
        }
        // 会话级费用预算(2026-10 补全:批量已有 BatchBudgetBreaker,聊天是无限轮费用面):
        // CHAT 场景按 sessionId 累计,超限拒绝继续(请新建会话);非 CHAT 不受限
        if (request.getScene() == NativeAgentRequest.Scene.CHAT
                && chatSessionBudget.isOverLimit(request.getSessionId())) {
            return NativeAgentOutcome.failed(
                    "本会话 token 预算已用尽（" + chatSessionBudget.maxTokens()
                            + "），请新建会话继续", "CHAT_BUDGET_EXCEEDED");
        }
        if (request.getAuditContext() != null) request.getAuditContext().getEvidenceLedger().reset();
        NativeAgentOutcome outcome = runInternal(request, listener, chatListener);
        if (request.getScene() == NativeAgentRequest.Scene.CHAT) {
            chatSessionBudget.record(request.getSessionId(),
                    outcome.getTokensIn(), outcome.getTokensOut());
        }
        return outcome;
    }

    private NativeAgentOutcome runInternal(NativeAgentRequest request, StreamDeltaListener listener,
                                           ChatAgentEventListener chatListener) {
        // chat Agent 工具循环：独立开关，优先于单发路径（与 NATIVE|PI 三态开关正交）
        if (request.getScene() == NativeAgentRequest.Scene.CHAT
                && chatAgentLoop && chatAgentToolbox != null) {
            return runChatAgentGraph(request, listener, chatListener);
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
     * W4/TODO-169：影子经 ShadowSampleGate 采样 + 花费窗——不再强制全量双跑。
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

        // W4/TODO-169：采样门（rate=1.0 且窗未触帽时零漂移全量；否则确定性采样）
        if (!shadowSampleGate().allows(ctx != null ? ctx.getDefectId() : null, request.getSessionId())) {
            log.debug("影子采样跳过（未命中采样或花费窗触帽）scene={} defectId={}",
                    request.getScene(), ctx != null ? ctx.getDefectId() : null);
            return nativeOutcome; // 主路径结果永远是权威
        }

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
            shadowSampleGate().record(piOutcome.getTokensIn(), piOutcome.getTokensOut());
            try {
                ShadowComparison.compare(nativeOutcome, piOutcome, nativeMs, piMs);
            } catch (Exception compareError) {
                log.warn("S9 影子比对失败: {}", compareError.getMessage());
            }
        }
        return nativeOutcome; // 主路径结果永远是权威
    }

    private com.codeaudit.code_audit_backend.audit.ai.agentloop.ShadowSampleGate shadowSampleGate() {
        if (shadowGate == null) {
            synchronized (this) {
                if (shadowGate == null) {
                    shadowGate = new com.codeaudit.code_audit_backend.audit.ai.agentloop.ShadowSampleGate(
                            agentShadowSampleRate, agentShadowMaxTokensPerWindow, 60_000L);
                }
            }
        }
        return shadowGate;
    }

    /** W4/TODO-169：影子采样门（懒建；rate/max 可配）。 */
    private volatile com.codeaudit.code_audit_backend.audit.ai.agentloop.ShadowSampleGate shadowGate;

    /**
     * TODO-224：每调用轮次预算——上下文覆盖（编排器按轮型注入：FULL_ONCE 补码轮
     * supplement-round-turns / SEGMENTED 段轮 segment-round-turns）优先，
     * 0=未覆盖回落全局配置 auditSceneTurns（scene.audit.turns）。
     */
    static int effectiveAuditTurns(int configuredTurns, NativeAgentAuditContext ctx) {
        return ctx != null && ctx.getTurnsOverride() > 0 ? ctx.getTurnsOverride() : configuredTurns;
    }

    /**
     * TODO-225：审计路径 run 墙钟随有效轮次联动——max(配置值, 轮数×单轮帽)：深轮探索
     * 不被 1800s 静态预算先于轮数截停；配置值 0（显式禁用）恒 0。
     */
    static long scaledAuditRunTimeoutMs(int configuredSeconds, int turnTimeoutSeconds, int effectiveTurns) {
        if (configuredSeconds <= 0) {
            return 0L;
        }
        long configuredMs = configuredSeconds * 1000L;
        long byTurnsMs = Math.max(0, effectiveTurns) * Math.max(0, turnTimeoutSeconds) * 1000L;
        return Math.max(configuredMs, byTurnsMs);
    }

    /** 影子路径静默版（不递归影子）。 */
    private NativeAgentOutcome runViaAgentGraphQuiet(NativeAgentRequest request,
                                                     NativeAgentAuditContext ctx,
                                                     StreamDeltaListener listener) {
        // TODO-225：实参修复——影子与主路径同一轮次预算（此前残留旧 maxInnerRounds 推导，影子被钳 3 轮失真）
        PiScenePolicy policy = PiScenePolicy.forScene(request.getScene(),
                effectiveAuditTurns(auditSceneTurns, ctx),
                auditSceneMaxTurns, auditSceneToolOutputMaxChars);
        AgentGraphRunner runner = new AgentGraphRunner(
                new SkillEngineStreamingTurnRunner(skillEngineInvoker, false,
                        request.getSnapshotModel(), request.getSnapshotProvider(),
                        request.getSnapshotBinding()),
                ControlParadigmToolboxFactory.derive(auditAgentToolbox, ctx, controlParadigmToolsEnabled,
                            controlParadigmPatternLibrary(), secretParadigmToolsEnabled, archiveReadToolsEnabled));
        runner.setMaxToolOutputChars(policy.effectiveToolOutputChars(AgentGraphRunner.DEFAULT_MAX_TOOL_OUTPUT_CHARS));
        runner.setContextGovernor(newContextGovernorOrNull(false, request.getSnapshotModel())); // W2/TODO-167
        // TODO-225：末轮收割 + run 墙钟随轮次联动（与主路径镜像）
        runner.setFinalTurnHarvest(agentFinalTurnHarvest);
        runner.setRunTimeoutMs(scaledAuditRunTimeoutMs(
                agentRunTimeoutSeconds, agentTurnTimeoutSeconds, policy.getMaxTurns()));
        wireToolContext(runner, ctx);
        // S9 Phase B 会话桥：与主路径同源的历史种子（影子对照不因跨轮历史缺口失真）；
        // 不做链校验——影子失败不外抛
        List<AuditLlmMessage> historySeed = auditHistorySeed(request);
        boolean hasSeed = !historySeed.isEmpty();
        return runner.run(hasSeed ? null : request.getPrompt(), request.getPrompt(), policy, listener, null,
                hasSeed ? historySeed : null);
    }

    /**
     * 工具上下文注入缝接线（AVUL-SAST-00015174 契约整改）：PI 路径分发前由服务端注入
     * context/parsed，且服务端键强制覆盖模型传入同名键（模型参数不可信，不得伪造审计上下文）。
     */
    private void wireToolContext(AgentGraphRunner runner, NativeAgentAuditContext ctx) {
        if (ctx != null) {
            runner.setMaxToolOutputChars(ctx.getMaxCharsPerRound());
            runner.setInitialSourceEvidence(ctx.sourceEvidence());
            if (ctx.getEvidenceContext() != null) runner.getEvidenceDeliveryLedger().bind(ctx.getEvidenceContext());
        }
        runner.setToolContextEnricher((toolName, modelArgs, latestParsed) -> {
            Map<String, Object> enriched = new java.util.LinkedHashMap<String, Object>(modelArgs);
            // 无条件覆盖：模型传入的同名键一律作废（context/parsed 是服务端专有键）
            enriched.put("context", ctx);
            enriched.put("parsed", latestParsed);
            return enriched;
        });
    }

    /**
     * S9/TODO-077 Phase B：PI 路径——公共循环驱动器替换 AUDIT 内脏。
     * PiScenePolicy 决定轮次/工具门控；SkillEngineStreamingTurnRunner 桥流式；
     * 补码从「need_more 解析→外循环取码」变为模型 function call（进程内工具直出）。
     * 返回值映射到 NativeAgentOutcome 门面——编排器/前端零改动。
     * <p>
     * S9 Phase B 会话桥：编排器每一轮（FULL_ONCE 补码轮 / SEGMENTED 后续批次）新建循环，而后续轮的
     * prompt 是「依赖同一会话记忆」的增量短消息——以会话历史为种子补齐跨轮记忆（首轮为空=零漂移）。
     * W3/TODO-168：失败 run 就地恢复不可用且失败可续时，从本 run 的对话留痕重建种子、同 runId 续写一次。
     */
    private NativeAgentOutcome runViaAgentGraph(NativeAgentRequest request,
                                                NativeAgentAuditContext ctx,
                                                StreamDeltaListener listener) {
        final long roundStartedAt = System.currentTimeMillis();
        AuditExecutionEventRecorder execRecorder = null;
        boolean recorderClosed = false;
        try {
            List<AuditLlmMessage> historySeed = auditHistorySeed(request);
            List<AuditLlmMessage> requestSeeds = request.getSeedMessages();
            // 请求自带种子时优先用它（会话历史不发送，也就无需校验它的链）
            boolean sendHistorySeed = (requestSeeds == null || requestSeeds.isEmpty()) && !historySeed.isEmpty();
            if (sendHistorySeed && request.requireIntactContextChain()) {
                // 与旧单发路径 streamWithEvidence 同口径：破链（版本回退/载体被裁）快速失败，
                // 不允许带残缺调用链继续增量补码
                AuditChatHistoryReplayer.ContextChainReport chain =
                        chatHistoryReplayer.inspectContextChain(request.getSessionId());
                if (chain != null && !chain.isIntact()) {
                    return NativeAgentOutcome.failed(
                            "会话上下文链不完整（" + chain.getReason()
                                    + "），已终止本轮以防基于残缺调用链推理；请重新发起审计以 FULL_ONCE 重建完整上下文",
                            ErrorCode.AUDIT_CONTEXT_INCOMPLETE.getCode());
                }
            }
            PiScenePolicy policy = PiScenePolicy.forScene(request.getScene(),
                    effectiveAuditTurns(auditSceneTurns, ctx),
                    auditSceneMaxTurns, auditSceneToolOutputMaxChars);
            // TODO-225：run 墙钟随有效轮次联动（深轮探索不被静态 1800s 先截停）；续跑段只拿剩余预算
            final long runTimeoutMs = scaledAuditRunTimeoutMs(
                    agentRunTimeoutSeconds, agentTurnTimeoutSeconds, policy.getMaxTurns());
            // 执行事件先行：recorder 生成 runId（执行事件与对话日志共用同一运行分组）
            execRecorder = AuditExecutionEventRecorder.start(
                    executionEventService, executionEventBroadcaster,
                    request.getProjectId(), ctx != null ? ctx.getDefectId() : null);
            final AuditExecutionEventRecorder recorder = execRecorder;
            AgentGraphRunner runner = newAuditGraphRunner(request, ctx, policy, runTimeoutMs);
            runner.setRunId(recorder.getRunId());
            // 对话日志：逐轮逐消息写入（v2 带 runId/耗时，落库成功经 SSE conversation 通知）
            AgentGraphRunner.MessageListener messageListener = auditMessageListener(request, ctx);
            runner.setMessageListener(messageListener);
            List<AuditLlmMessage> seeds = requestSeeds == null || sendHistorySeed ? historySeed : requestSeeds;
            boolean hasSeed = !seeds.isEmpty();
            // 有种子时不另发 system 消息（与聊天循环同一先例——system 不出现在对话中段）
            NativeAgentOutcome outcome = runner.run(hasSeed ? null : request.getPrompt(),
                    request.getPrompt(), // userPrompt 同源——编排器单 prompt 模型
                    policy, listener, auditGraphListener(request, ctx, recorder), hasSeed ? seeds : null);
            // W3/TODO-168：跨 run 断点续跑（同 runId 续写；不满足条件时沿用原 outcome）
            NativeAgentOutcome resumed = resumeFromTraceIfNeeded(request, ctx, policy, runTimeoutMs, roundStartedAt,
                    hasSeed ? seeds : Collections.<AuditLlmMessage>emptyList(), outcome, recorder,
                    messageListener, listener);
            if (resumed != null) {
                outcome = resumed;
            }
            // S3 last-resort 安全网：模型以中间态收束但已点名方法时，服务端兜底补码再审一轮
            // （bounded 1 轮），避免可自动裁决的缺陷因工具链偶发失败被推入人工复核。
            outcome = applyLastResortSupplement(request, ctx, outcome, listener);
            // 失败恢复留痕随 run_end 落库（续跑段与失败段同 runId，只在这里写一次 run_end）
            recorder.runEnd(outcome.getError() == null, outcome.getLlmCalls(),
                    outcome.getTokensIn(), outcome.getTokensOut(),
                    outcome.getRecoveryAttempts(), outcome.isResumed());
            recorderClosed = true;
            log.info("S9 PI 路径完成 scene={} turns={} toolCalls 在 GraphListener 内记账 defectId={} resumed={}",
                    request.getScene(), outcome.getLlmCalls(), ctx != null ? ctx.getDefectId() : null,
                    outcome.isResumed());
            return outcome;
        } catch (com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentCancelledException ace) {
            // W0/TODO-165：取消穿透——不重试、不回退 NATIVE（取消后再跑一遍手卷内循环
            // 等于用户点取消反而多付一次模型调用），直接上抛由编排器转 failed(AUDIT_CANCELLED)
            throw ace;
        } catch (Exception e) {
            log.warn("S9 PI 路径失败（回退 NATIVE 手卷内循环）: {}", e.getMessage(), e);
            return runAuditGraph(request, ctx, listener);
        } finally {
            // 异常/取消路径补写 run_end（FAILED）——此前异常回退不写 run_end，执行事件里该 run 分组未闭合
            if (execRecorder != null && !recorderClosed) {
                execRecorder.runEnd(false, 0, 0L, 0L);
            }
        }
    }

    /**
     * S9 Phase B 会话桥：本轮的会话历史种子（与旧单发路径 streamWithEvidence 同源同截断）。
     * 编排器调用前已把本轮 prompt 落库，{@link AuditHistorySeed#forRound} 剔除这条当轮消息。
     * 开关关闭 / 回放器缺席 / 无会话 / 回放失败 / 历史里只有当前轮 → 空列表（调用方按无种子处理）。
     */
    private List<AuditLlmMessage> auditHistorySeed(NativeAgentRequest request) {
        if (!agentHistorySeedEnabled || chatHistoryReplayer == null || request.getSessionId() == null) {
            return Collections.emptyList();
        }
        try {
            List<AuditLlmMessage> seed = AuditHistorySeed.forRound(
                    chatHistoryReplayer.replayHistory(request.getSessionId()), request.getPrompt());
            if (!seed.isEmpty()) {
                log.info("审计 Agent 历史种子 sessionId={} defectId={} seedMessages={}",
                        request.getSessionId(), request.getAuditContext() != null
                                ? request.getAuditContext().getDefectId() : null, seed.size());
            }
            return seed;
        } catch (Exception e) {
            log.warn("审计 Agent 历史种子回放失败（按无历史继续）sessionId={}: {}",
                    request.getSessionId(), e.getMessage());
            return Collections.emptyList();
        }
    }

    /** 审计 PI 循环实例装配（主路径与续跑段共用）：轮次策略、工具箱、治理、恢复、墙钟、工具上下文。 */
    private AgentGraphRunner newAuditGraphRunner(NativeAgentRequest request, NativeAgentAuditContext ctx,
                                                 PiScenePolicy policy, long runTimeoutMs) {
        AgentGraphRunner runner = new AgentGraphRunner(
                new SkillEngineStreamingTurnRunner(skillEngineInvoker, false,
                        request.getSnapshotModel(), request.getSnapshotProvider(),
                        request.getSnapshotBinding()),
                ControlParadigmToolboxFactory.derive(auditAgentToolbox, ctx, controlParadigmToolsEnabled,
                        controlParadigmPatternLibrary(), secretParadigmToolsEnabled, archiveReadToolsEnabled));
        // W1/TODO-166：单工具输出上限收进场景策略单源
        runner.setMaxToolOutputChars(policy.effectiveToolOutputChars(AgentGraphRunner.DEFAULT_MAX_TOOL_OUTPUT_CHARS));
        // W2/TODO-167：上下文治理（默认关闭）
        runner.setContextGovernor(newContextGovernorOrNull(false, request.getSnapshotModel()));
        // W3/TODO-168：单轮失败就地恢复（默认关闭）
        runner.setErrorRecoveryEnabled(runResumeEnabled);
        // TODO-225：末轮收割（最后一块关键证据可取）
        runner.setFinalTurnHarvest(agentFinalTurnHarvest);
        runner.setRunTimeoutMs(runTimeoutMs);
        wireToolContext(runner, ctx);
        return runner;
    }

    /** 对话日志监听（逐轮逐消息写入 agent_conversation_log；日志服务缺席返回 null）。 */
    private AgentGraphRunner.MessageListener auditMessageListener(NativeAgentRequest request,
                                                                  NativeAgentAuditContext ctx) {
        if (conversationLogService == null) {
            return null;
        }
        final Long projId = request.getProjectId();
        final NativeAgentAuditContext ctxRef = ctx;
        final String convSessionId =
                request.getSessionId() != null ? String.valueOf(request.getSessionId()) : null;
        return new AgentGraphRunner.MessageListener() {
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
        };
    }

    /** 审计图观测：取消桥（逐轮回查）+ 指标 + 执行事件落库/SSE + 批量工具事件旁路。 */
    private AgentGraphRunner.GraphListener auditGraphListener(NativeAgentRequest request,
                                                              NativeAgentAuditContext ctx,
                                                              final AuditExecutionEventRecorder recorder) {
        return new AgentGraphRunner.GraphListener() {
            @Override
            public void onTurnStarted(int turn) {
                // S9 取消桥：逐轮回查——编排器取消经 reporter 传导后此处可感知。
                // W0/TODO-165：改抛专用类型，由 runViaAgentGraph 的 catch 先行放行穿透，
                // 不再落入「回退 NATIVE 重跑」兜底（取消不得触发新的 LLM 调用）
                if (request.getAuditContext() != null
                        && request.getAuditContext().isCancelled()) {
                    throw new com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentCancelledException(
                            "AUDIT_CANCELLED");
                }
                recorder.turnStart(turn);
            }

            @Override
            public void onToolExecuted(int turn, String toolName, long durationMs,
                                       boolean success, String output) {
                if (metrics != null) {
                    metrics.supplementRound();
                    metrics.supplementToolOutcome(toolOutcomeKind(success, output));
                }
                recorder.toolResult(turn, toolName, durationMs, success,
                        toolResultExtras(output));
                // 批量审计动态会话桥：工具帧旁路上报 job reporter（SSE tool 事件）
                if (request.getToolEventListener() != null) {
                    try {
                        request.getToolEventListener().onToolExecuted(
                                ctx != null ? ctx.getDefectId() : null,
                                turn, toolName, durationMs, success,
                                toolResultExtras(output));
                    } catch (Exception ignored) {
                        // 旁路监听失败不影响审计主流程
                    }
                }
            }

            @Override
            public void onTurnCompleted(int turn, int promptTokens, int completionTokens) {
                recorder.turnEnd(turn, promptTokens, completionTokens);
            }
        };
    }

    /**
     * W3/TODO-168 跨 run 断点续跑：就地恢复不可用（末轮才失败 / 空响应 / 首次调用即失败）且失败可续时，
     * 从本 run 的对话留痕重建种子、同 runId 续写一次。整 run 至多恢复一次（就地或续跑）；续跑只拿
     * 剩余墙钟；失败段的调用数与 token 并入最终 outcome（派发层只按最终 outcome 记一次账）。
     * 首次模型调用即失败（留痕无 assistant 消息）时没有可续的上下文，等价于按原 prompt 原样重试。
     * @param baseSeeds 首次 run 用的种子（会话历史；续跑种子 = 它 + 失败 run 留痕）
     * @return 续跑后的 outcome；不满足条件返回 null（调用方沿用原 outcome）
     */
    private NativeAgentOutcome resumeFromTraceIfNeeded(NativeAgentRequest request,
                                                       NativeAgentAuditContext ctx,
                                                       PiScenePolicy policy,
                                                       long runTimeoutMs,
                                                       long roundStartedAt,
                                                       List<AuditLlmMessage> baseSeeds,
                                                       NativeAgentOutcome failed,
                                                       AuditExecutionEventRecorder recorder,
                                                       AgentGraphRunner.MessageListener messageListener,
                                                       StreamDeltaListener listener) {
        if (!runResumeEnabled || conversationLogService == null || ctx == null || ctx.isCancelled()
                || ctx.getDefectId() == null || !StringUtils.hasText(recorder.getRunId())
                || !AuditRunResume.isResumable(failed)) {
            return null;
        }
        long elapsed = System.currentTimeMillis() - roundStartedAt;
        long remainingMs = runTimeoutMs > 0 ? runTimeoutMs - elapsed : 0L;
        if (runTimeoutMs > 0 && (remainingMs <= 0 || remainingMs < resumeMinBudgetMs())) {
            return null; // 剩余墙钟不够一轮——续跑只会再超时
        }
        List<AuditLlmMessage> trace;
        try {
            trace = AuditRunResume.closeDanglingToolGroups(
                    conversationLogService.rebuildSeedMessages(ctx.getDefectId(), recorder.getRunId(),
                            runResumeSeedMaxMessages));
        } catch (Exception e) {
            // 留痕重建失败不升级为「PI 路径异常→回退 NATIVE 整单重走」——沿用原失败 outcome
            log.warn("审计 Agent 跨 run 续跑：留痕重建失败（沿用原失败 outcome）runId={}: {}",
                    recorder.getRunId(), e.getMessage());
            return null;
        }
        if (trace.isEmpty()) {
            return null;
        }
        // 首次模型调用即失败（留痕无 assistant 消息）：没有可「续」的上下文，按原 prompt 原样重试
        // （种子/消息形态与首次一致）；否则以留痕为种子 + 续跑指令
        boolean progressed = AuditRunResume.hasModelOutput(trace);
        List<AuditLlmMessage> resumeSeeds = progressed
                ? AuditRunResume.buildSeeds(baseSeeds, trace) : baseSeeds;
        AgentGraphRunner resumedRunner = newAuditGraphRunner(request, ctx, policy, remainingMs)
                // 恢复额度已由本次续跑占用——续跑段不再就地恢复
                .setErrorRecoveryEnabled(false)
                // 同 runId 续写：轮号接着失败段往下编（对话日志按 turn_number,id 排序）
                .setTurnOffset(failed.getLlmCalls());
        resumedRunner.setRunId(recorder.getRunId());
        resumedRunner.setMessageListener(messageListener);
        String brief = failed.getError().length() > 120
                ? failed.getError().substring(0, 120) + "…" : failed.getError();
        log.warn("审计 Agent 跨 run 续跑 defectId={} runId={} reason={} traceMessages={} progressed={} remainingMs={}",
                ctx.getDefectId(), recorder.getRunId(), brief, trace.size(), progressed, remainingMs);
        NativeAgentOutcome resumed = resumedRunner.run(resumeSeeds.isEmpty() ? request.getPrompt() : null,
                progressed ? String.format(AgentGraphRunner.RESUME_FROM_TRACE_INSTRUCTION, brief)
                        : request.getPrompt(),
                policy, listener, auditGraphListener(request, ctx, recorder),
                resumeSeeds.isEmpty() ? null : resumeSeeds);
        resumed.setLlmCalls(resumed.getLlmCalls() + failed.getLlmCalls());
        resumed.setTokensIn(resumed.getTokensIn() + failed.getTokensIn());
        resumed.setTokensOut(resumed.getTokensOut() + failed.getTokensOut());
        resumed.setContextCompactions(resumed.getContextCompactions() + failed.getContextCompactions());
        resumed.setRecoveryAttempts(1);
        resumed.setResumed(true);
        return resumed;
    }

    /** 续跑所需的最小剩余墙钟：一个单轮帽（帽关闭时为 0）。 */
    private long resumeMinBudgetMs() {
        return Math.max(0, agentTurnTimeoutSeconds) * 1000L;
    }

    /**
     * S3 last-resort 安全网（AVUL-SAST-00015174 契约整改）：PI 收束后模型仍处
     * 「还要代码」中间态且点名了方法时，服务端用同一注入路径补一轮码并再审一轮
     * （bounded：最多 1 轮补码 + 1 次模型调用）。未取到码标记 UNRESOLVED；
     * 取到码并复审标记 EXHAUSTED（无论复审结论如何）——供 review_reason 细分。
     */
    private NativeAgentOutcome applyLastResortSupplement(NativeAgentRequest request,
                                                         NativeAgentAuditContext ctx,
                                                         NativeAgentOutcome outcome,
                                                         StreamDeltaListener listener) {
        if (ctx == null || outcome == null || !outcome.hasAnswer() || ctx.isCancelled()) {
            return outcome;
        }
        AiAuditAnswerParser.ParsedAiAnswer parsed = outcome.getParsed() != null
                ? outcome.getParsed()
                : AiAuditAnswerParser.parse(outcome.getFullAnswer());
        if (outcome.getParsed() == null) {
            outcome.setParsed(parsed);
        }
        if (parsed == null || !parsed.needsMoreCode()) {
            return outcome;
        }
        Map<String, Object> args = new HashMap<String, Object>();
        args.put("context", ctx);
        args.put("parsed", parsed);
        String chunk = supplementMethodsTool.execute(args);
        if (chunk == null || chunk.trim().isEmpty() || isGuidanceOnly(chunk)) {
            outcome.setSupplementOutcome(NativeAgentOutcome.SUPPLEMENT_OUTCOME_UNRESOLVED);
            log.warn("S3 last-resort 补码未取到方法体 defectId={} methods={} guidanceOnly={}",
                    ctx.getDefectId(), parsed.requestedMethods, chunk != null && !chunk.trim().isEmpty());
            if (metrics != null) {
                metrics.supplementToolOutcome("LAST_RESORT_UNRESOLVED");
            }
            return outcome;
        }
        chunk = applyCharCap(chunk, ctx.getMaxCharsPerRound());
        ctx.registerSupplementOutput(chunk);
        String delta = deltaPrompt(1, chunk);
        persistUserDelta(request.getSessionId(), delta);
        if (metrics != null) {
            metrics.supplementRound();
        }
        SkillEngineInvoker.EngineStreamOutcome next = streamOnce(request, delta, listener);
        String nextAnswer = next != null ? next.getFullAnswer() : null;
        if (nextAnswer != null && !nextAnswer.trim().isEmpty()) {
            NativeAgentOutcome revised = NativeAgentOutcome.from(next);
            revised.setParsed(AiAuditAnswerParser.parse(nextAnswer));
            revised.setLlmCalls(outcome.getLlmCalls() + 1);
            revised.setTokensIn(outcome.getTokensIn() + (next.getPromptTokens() != null
                    ? next.getPromptTokens().longValue() : 0L));
            revised.setTokensOut(outcome.getTokensOut() + (next.getCompletionTokens() != null
                    ? next.getCompletionTokens().longValue() : 0L));
            revised.setSupplementOutcome(NativeAgentOutcome.SUPPLEMENT_OUTCOME_EXHAUSTED);
            log.info("S3 last-resort 补码复审完成 defectId={} supplementChars={} revisedConclusion={}",
                    ctx.getDefectId(), chunk.length(),
                    revised.getParsed() != null ? revised.getParsed().isVulnerable : null);
            return revised;
        }
        // 复审调用失败（超时/异常）：保留原答案并标记已取码
        outcome.setSupplementOutcome(NativeAgentOutcome.SUPPLEMENT_OUTCOME_EXHAUSTED);
        outcome.setEvidenceDelivery(next != null ? next.getEvidenceDelivery() : null);
        return outcome;
    }

    /** 工具观测结果分类（指标 tag；修复后 EMPTY 应恒为 0，非零即告警）。 */
    static String toolOutcomeKind(boolean success, String output) {
        if (output == null || output.trim().isEmpty()) {
            return "EMPTY";
        }
        if (output.startsWith("TOOL_ERROR")) {
            return "ERROR";
        }
        if (output.startsWith("UNKNOWN_TOOL")) {
            return "UNKNOWN";
        }
        if (isGuidanceOnly(output) || output.startsWith("【")) {
            return "GUIDANCE";
        }
        return success ? "RESOLVED" : "FAILED";
    }

    /** 工具结果事件附加明细（排障盲区修复：原先 payload 只有 success/turn）。 */
    static Map<String, Object> toolResultExtras(String output) {
        Map<String, Object> extras = new LinkedHashMap<String, Object>();
        if (output == null) {
            extras.put("chars", Integer.valueOf(0));
            extras.put("blank", Boolean.TRUE);
            return extras;
        }
        extras.put("chars", Integer.valueOf(output.length()));
        extras.put("blank", Boolean.valueOf(output.trim().isEmpty()));
        extras.put("toolError", Boolean.valueOf(output.startsWith("TOOL_ERROR")));
        return extras;
    }

    private NativeAgentOutcome runAuditGraph(NativeAgentRequest request,
                                             NativeAgentAuditContext ctx,
                                             StreamDeltaListener listener) {        int llmCalls = 0;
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
            ctx.registerSupplementOutput(chunk);
            inner++;
            if (metrics != null) {
                metrics.supplementRound();
            }
            String delta = deltaPrompt(inner, chunk);
            persistUserDelta(request.getSessionId(), delta);
            last = streamOnce(request, delta, listener);
            llmCalls++;
            NativeAgentOutcome next = NativeAgentOutcome.from(last);
            outcome.setEvidenceDelivery(next.getEvidenceDelivery());
            if (next.hasAnswer()) {
                outcome = next;
                parsed = AiAuditAnswerParser.parse(next.getFullAnswer());
            } else if (next.getError() != null) {
                outcome.setError(next.getError());
                outcome.setErrorCode(next.getErrorCode());
                outcome.setEvidenceDelivery(next.getEvidenceDelivery());
                break;
            }
        }
        outcome.setParsed(parsed);
        outcome.setLlmCalls(llmCalls);
        return outcome;
    }

    /**
     * chat Agent 工具循环（chat-agent-loop）：CHAT 场景经公共 AgentGraphRunner 多轮
     * function calling——模型自主调用 rag_search / get_project_context / list_findings /
     * get_current_model，
     * thinking/answer delta 与工具起止事件实时外抛。与单发路径的消息组装同构
     * （历史 seed + 技能段前置当轮 user，无独立 system 消息）；不预取 RAG
     * （rag_search 已是模型可调工具，预取即重复检索）。
     */
    private NativeAgentOutcome runChatAgentGraph(NativeAgentRequest request, StreamDeltaListener listener,
                                                 ChatAgentEventListener chatListener) {
        ChatAgentEventBridge bridge = new ChatAgentEventBridge(chatListener);
        // chat 模型域（RAG_LLM 绑定整体切换）+ 审计页快照覆盖——与 streamOnce 的 chatModelScope 语义一致
        SkillEngineStreamingTurnRunner turnRunner = new SkillEngineStreamingTurnRunner(
                skillEngineInvoker, true,
                request.getSnapshotModel(), request.getSnapshotProvider(), request.getSnapshotBinding());
        AgentGraphRunner runner = new AgentGraphRunner(turnRunner, chatAgentToolbox.scopedView(bridge));
        runner.setMaxToolOutputChars(chatAgentToolOutputMaxChars);
        runner.setContextGovernor(newContextGovernorOrNull(true, request.getSnapshotModel())); // W2/TODO-167：chat 长会话同样过账本
        // projectId 服务端权威注入：模型传参一律作废（不得允许模型伪造跨项目检索）
        final Long projectId = request.getProjectId();
        // 当前模型信息服务端权威注入（get_current_model 工具事实源）：与 streamOnce 的
        // chatModelScope 同一解析口径（resolveForChat + 本轮快照），模型自述身份不可信
        final Map<String, Object> currentModelInfo = resolveCurrentModelInfo(request);
        runner.setToolContextEnricher((toolName, modelArgs, latestParsed) -> {
            Map<String, Object> enriched = new java.util.LinkedHashMap<String, Object>(modelArgs);
            enriched.put("projectId", projectId);
            enriched.put("currentModelInfo", currentModelInfo);
            return enriched;
        });
        // 中间轮文本采集（落库 thinking 拼接用）：MessageListener 收全部 assistant 正文，末条为最终答案
        final java.util.List<String> assistantTexts = new java.util.ArrayList<String>();
        runner.setMessageListener((turn, message, result) -> {
            if (message != null && AuditLlmMessage.ROLE_ASSISTANT.equals(message.getRole())
                    && message.getContent() != null && !message.getContent().trim().isEmpty()) {
                assistantTexts.add(message.getContent());
            }
        });
        // W0/TODO-165：白名单由注册清单派生（单一事实源）——注册即白名单；
        // W1/TODO-166：输出上限经场景策略透传（chat-agent-tool-output-max-chars 仍为值来源）
        PiScenePolicy policy = PiScenePolicy.forChat(chatAgentMaxTurns,
                chatAgentToolbox.toolNames(), chatAgentToolOutputMaxChars);
        // 历史 seed：与单发路径同源（replayHistory 同截断/同跳过 error 消息），当前轮由 runner 追加
        java.util.List<AuditLlmMessage> seedMessages = new java.util.ArrayList<AuditLlmMessage>();
        if (chatHistoryReplayer != null && request.getSessionId() != null) {
            try {
                seedMessages.addAll(chatHistoryReplayer.replayHistory(request.getSessionId()));
            } catch (Exception e) {
                log.warn("chat 循环历史回放失败，按无历史继续 sessionId={}: {}",
                        request.getSessionId(), e.getMessage());
            }
        }
        String enrichedPrompt = enrichWithChatSkills(request, request.getPrompt());
        NativeAgentOutcome outcome = runner.run(null, enrichedPrompt, policy, listener, bridge, seedMessages);
        if (assistantTexts.size() > 1) {
            outcome.setIntermediateTexts(
                    new java.util.ArrayList<String>(assistantTexts.subList(0, assistantTexts.size() - 1)));
        }
        outcome.setAgentTurns(assistantTexts.isEmpty() ? 1 : assistantTexts.size());
        return outcome;
    }

    /**
     * 解析当前对话轮实际生效的模型信息（get_current_model 工具注入用）。
     * 只输出可展示字段；API Key 永不进入工具面，端点仅保留 scheme+host（路径/查询串
     * 可能携带部署敏感信息）。解析失败不阻断对话——工具如实报告失败原因。
     */
    private Map<String, Object> resolveCurrentModelInfo(NativeAgentRequest request) {
        Map<String, Object> info = new LinkedHashMap<String, Object>();
        info.put("ok", Boolean.FALSE);
        if (modelConfigResolver == null) {
            info.put("message", "模型配置解析器未装配");
            return info;
        }
        try {
            SharedModelConfig resolved = modelConfigResolver.resolveForChat(
                    request.getSnapshotModel(), request.getSnapshotProvider(), request.getSnapshotBinding());
            if (resolved == null || !resolved.isOk()) {
                info.put("message", resolved != null && resolved.getMessage() != null
                        ? resolved.getMessage() : "模型配置解析失败");
                return info;
            }
            info.put("ok", Boolean.TRUE);
            info.put("model", nz(resolved.getModel()));
            info.put("providerId", nz(resolved.getProviderId()));
            info.put("protocol", resolved.getProtocol() != null ? resolved.getProtocol().name() : "");
            info.put("source", nz(resolved.getSource()));
            info.put("modelNameSource", nz(resolved.getModelNameSource()));
            info.put("endpointHost", endpointHost(resolved.getEndpoint()));
        } catch (Exception e) {
            log.warn("get_current_model 配置解析异常: {}", e.getMessage());
            info.put("message", "模型配置解析异常：" + e.getMessage());
        }
        return info;
    }

    private static String nz(String s) {
        return s != null ? s : "";
    }

    /** 端点仅保留 scheme+host（get_current_model 展示用；路径/查询串不外泄）。 */
    private static String endpointHost(String endpoint) {
        if (endpoint == null || endpoint.trim().isEmpty()) {
            return "";
        }
        try {
            java.net.URI uri = new java.net.URI(endpoint.trim());
            String scheme = uri.getScheme();
            String host = uri.getHost();
            if (scheme != null && host != null) {
                return scheme + "://" + host;
            }
        } catch (java.net.URISyntaxException ignored) {
            // 非 URL 形态的端点只回空串，不阻断工具
        }
        return "";
    }

    /**
     * 对话技能段注入：CHAT/REPORT 场景把 controller 解析命中的可插拔技能规则段
     * （request.chatSkillSection）前置到（RAG 增强后的）当轮 prompt。与 RAG 同层——
     * 持久化之后拼接，不污染会话历史；段为空时原样返回。
     */
    private String enrichWithChatSkills(NativeAgentRequest request, String prompt) {
        String section = request.getChatSkillSection();
        if (section == null || section.trim().isEmpty()) {
            return prompt;
        }
        NativeAgentRequest.Scene scene = request.getScene();
        if (scene != NativeAgentRequest.Scene.CHAT && scene != NativeAgentRequest.Scene.REPORT) {
            return prompt;
        }
        return section + "\n\n" + prompt;
    }

    private String enrichWithRag(NativeAgentRequest request) {
        String prompt = request.getPrompt();
        if (prompt == null || request.getProjectId() == null || ragRetriever == null) {
            return prompt;
        }
        NativeAgentRequest.Scene scene = request.getScene();
        boolean chatOrReport = scene == NativeAgentRequest.Scene.CHAT
                || scene == NativeAgentRequest.Scene.REPORT;
        boolean audit = scene == NativeAgentRequest.Scene.AUDIT;
        if (!chatOrReport && !audit) {
            return prompt;
        }
        String query = prompt;
        boolean planned = false;
        Set<String> excludePaths = Collections.<String>emptySet();
        int topK = 3;
        if (audit) {
            // A4：审计查询改用缺陷结构化锚点（类型/slink/链上类与方法）——原「prompt
            // 头尾切片」把待审代码本身当查询词，top 命中大概率是正在审的文件
            NativeAgentAuditContext ctx = request.getAuditContext();
            if (ctx != null && ctx.getCallChain() != null) {
                String plannedQuery = AuditRagQueryPlanner.buildQuery(ctx.getCallChain());
                if (plannedQuery != null && !plannedQuery.trim().isEmpty()) {
                    query = plannedQuery;
                    planned = true;
                    excludePaths = AuditRagQueryPlanner.excludePaths(ctx.getCallChain());
                }
            }
            if (!planned && query.length() > 1200) {
                // W2/TODO-167 回退：无审计上下文时保头尾切片（尾部 Sink/链契约段价值最高）
                query = query.substring(0, 600) + "\n…\n" + query.substring(query.length() - 600);
            }
        }
        try {
            // 预取 2×topK 候选，排除调用链已含文件后截取——正在审的文件不占检索坑位
            List<RagHit> hits = ragRetriever.retrieve(
                    new RagQuery(request.getProjectId(), query, topK * 2, audit ? 0.12d : 0.08d));
            List<RagHit> kept = new ArrayList<RagHit>(Math.min(topK, hits.size()));
            for (RagHit hit : hits) {
                if (kept.size() >= topK) {
                    break;
                }
                if (audit && AuditRagQueryPlanner.isExcluded(hit.getPath(), excludePaths)) {
                    continue;
                }
                kept.add(hit);
            }
            String excerpt = RagSearchTool.format(kept);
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
        NativeAgentAuditContext auditContext = request.getAuditContext();
        com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger ledger = null;
        if (auditContext != null) {
            ledger = auditContext.getEvidenceLedger();
            ledger.registerInitialSources(auditContext.sourceEvidence());
        }
        SkillEngineInvoker.EngineStreamOutcome outcome = ledger != null
                && (!ledger.getTrustedReceipts().isEmpty() || auditContext.getEvidenceContext() != null)
                ? skillEngineInvoker.streamWithEvidence(
                request.getSessionId(), prompt, request.getSnapshotModel(), request.getSnapshotProvider(),
                request.getSnapshotBinding(), listener, request.requireIntactContextChain(), chatModelScope, ledger)
                : skillEngineInvoker.stream(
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
                || trimmed.startsWith("【你请求的方法此前已提供过")
                // 工具侧引导族（空方法点名/引擎缺口候选引导）同属引导文案
                || trimmed.startsWith("【supplement_methods");
    }

    static String applyCharCap(String chunk, int maxChars) {
        if (chunk == null || maxChars <= 0 || chunk.length() <= maxChars) {
            return chunk;
        }
        if (chunk.trim().startsWith("{")) {
            try {
                com.alibaba.fastjson2.JSONObject root = com.alibaba.fastjson2.JSONObject.parseObject(chunk);
                if ("source_evidence".equals(root.getString("kind"))
                        || com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBatch.KIND.equals(root.getString("kind"))) {
                    return com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentToolbox.capOutput(chunk, maxChars);
                }
            } catch (RuntimeException ignored) { }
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
