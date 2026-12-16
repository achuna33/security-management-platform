package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmErrorClassifier;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker.StreamDeltaListener;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest;
import lombok.extern.slf4j.Slf4j;

import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * S9/TODO-077 Phase B：公共循环驱动器——以公共 PiAgentLoop 的架构（系统提示→逐轮
 * 模型调用→工具分发→收束）驱动审计场景，内脏替换 NativeAgentRuntime 的手卷内循环。
 * <p>
 * 与 PiAgentLoop 的关系：同一 SPI（TurnRunner/ExecutionListener/消息累积），
 * 工具经 AgentToolbox 注册（supplement_methods / expand_frontier / run_sast_rules…），
 * 双通道收束经 OutcomeAdapter（final-turn + emit_answer），结果映射到
 * NativeAgentOutcome 门面——调用方（编排器/聊天/报告）零改动。
 * <p>
 * 补码语义：模型用 function call 请求 supplement_methods（替代旧 need_more 解析→
 * 外循环取码→拼 prompt），进程内工具直出代码——补码即工具调用，同一行为不同机制。
 */
@Slf4j
public class AgentGraphRunner {

    /** 工具执行观测（S4 前端时间线/S7 台账成本——与 PiAgentLoop.ExecutionListener 同构）。 */
    public interface GraphListener {
        default void onTurnStarted(int turn) { }

        default void onToolExecuted(int turn, String toolName, long durationMs, boolean success) { }

        /**
         * v2：携带工具原始输出（观测面：空响应/错误码/字符数判定；输出可能超长，仅作观测不落对话）。
         * 默认委托旧签名——存量实现零改动。
         */
        default void onToolExecuted(int turn, String toolName, long durationMs, boolean success, String output) {
            onToolExecuted(turn, toolName, durationMs, success);
        }

        default void onTurnCompleted(int turn, int promptTokens, int completionTokens) { }
    }

    /** 对话日志监听——逐轮逐消息回调（AgentConversationLogService 消费）。 */
    public interface MessageListener {
        void onMessage(int turn, AuditLlmMessage message, AuditLlmResult result);

        /**
         * v2：携带审计运行 id 与逐消息耗时（对话日志按 run 分组）。
         * 默认委托旧签名——存量实现零改动。
         */
        default void onMessage(String runId, int turn, AuditLlmMessage message,
                               AuditLlmResult result, Long durationMs) {
            onMessage(turn, message, result);
        }
    }

    /**
     * 工具上下文注入缝（AVUL-SAST-00015174 契约整改）：分发前由服务端把 per-run
     * 审计上下文与会话最近 ParsedAiAnswer 注入工具参数。模型传入的同名键必须被
     * 服务端值覆盖——模型参数是不可信输入，不得允许其伪造审计上下文。
     */
    public interface ToolContextEnricher {

        /**
         * @param toolName     目标工具名（注入方可按工具选择性注入）
         * @param modelArgs    模型 function-call 参数（不可信，只读）
         * @param latestParsed 会话最近一份可解析的审计答案（可为 null）
         * @return 实际分发的参数（应基于 modelArgs 拷贝并覆盖服务端键）
         */
        Map<String, Object> enrich(String toolName, Map<String, Object> modelArgs,
                                   com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser.ParsedAiAnswer latestParsed);
    }

    private final PiAgentLoop.TurnRunner turnRunner;
    private final AgentToolbox toolbox;
    private MessageListener messageListener;
    /** v2：审计运行 id（与 AuditExecutionEventRecorder 同源）——透传给 MessageListener。 */
    private String runId;
    /** 工具上下文注入缝（可 null——无审计上下文的场景不注入）。 */
    private ToolContextEnricher toolContextEnricher;
    /** 工具输出字符上限（对齐 NATIVE 内循环 maxCharsPerRound，防工具直出撑爆上下文）。 */
    public static final int DEFAULT_MAX_TOOL_OUTPUT_CHARS = 24000;
    private int maxToolOutputChars = DEFAULT_MAX_TOOL_OUTPUT_CHARS;
    private final com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger evidenceDeliveryLedger =
            new com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger();

    public com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger getEvidenceDeliveryLedger() {
        return evidenceDeliveryLedger;
    }

    private java.util.Collection<com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle> initialSourceEvidence;

    public AgentGraphRunner setInitialSourceEvidence(
            java.util.Collection<com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle> sources) {
        initialSourceEvidence = sources; return this;
    }
    /** W2/TODO-167：上下文治理（null=关闭——默认，零行为漂移）。 */
    private ContextGovernor contextGovernor;
    /** W3/TODO-168：单轮失败就地恢复（默认 false=现状：错误即终止整 run，丢弃 N-1 轮）。 */
    private boolean errorRecoveryEnabled;
    /**
     * TODO-225：末轮收割（默认 false=现状：末轮强制空 tools 保证收束）。开启后末轮保留工具
     * + 注入收束指令（最后一块证据可取）；末轮仍调工具时，工具结果入列后追加一次无工具
     * 收割调用让模型基于结果收束（有界 +1）——PiAgentLoop「末轮留工具+收束指令」先例，
     * 补齐其「末轮工具结果无人消费」缺口。
     */
    private boolean finalTurnHarvest;

    /**
     * TODO-228 / W4-1：答案格式校验器（默认 null=不校验，行为不变）。循环自然结束、最后一份回复
     * 无错误、未显式 emit 答案且校验不通过（叙述体 / 截断 JSON / 工具标签）时，追加一次有界
     * 无工具收割调用——与末轮收割共用 +1 预算（整 run 至多一次收割调用）。
     */
    private java.util.function.Predicate<String> answerValidator;

    /** TODO-228 / W4-1：答案格式收束指令（场景中性——只约束输出形态，不含任何漏洞倾向性用语）。 */
    static final String ANSWER_FORMAT_CONVERGENCE_INSTRUCTION =
            "上一条回复不符合约定的输出格式。基于对话中已取得的材料，仅输出一个符合输出纪律的 JSON 对象，"
                    + "不要调用工具，不要再叙述。";
    /**
     * W3/TODO-168 跨 run 续跑指令（同 runId 续写时的首个 user 消息；纯程序性描述——只约束续跑
     * 行为，不含任何漏洞倾向性用语）。格式参数：失败错误摘要（≤120 字符）。
     */
    public static final String RESUME_FROM_TRACE_INSTRUCTION =
            "上一轮模型调用中断（%s）。以上是本轮审计中已经取得的上下文；请基于它继续完成审计："
                    + "已读取过的代码不要重复请求，仍缺的关键证据可以再调用工具获取，然后给出最终 JSON 结论。";

    /** 末轮收束指令（纯程序性描述——只约束收束行为，不含任何漏洞倾向性用语）。 */
    static final String FINAL_TURN_CONVERGENCE_INSTRUCTION =
            "这是本次审计的最后一轮。请基于以上已获取的代码证据直接给出最终 JSON 结论；"
                    + "如仍缺最后一项关键证据可先调用工具获取——工具结果返回后系统会再给一次收束机会，"
                    + "不会开启新的探索轮。请勿再请求非必要代码。";
    /** Provider 判定上下文超长时的强制压缩器（不依赖账本开关——Provider 已权威超窗）。 */
    private final ContextCompactor contextCompactor = new ContextCompactor(ContextCompactor.DEFAULT_KEEP_RECENT);
    /** 压缩后重试已用次数（上限 1——再失败按错误通道终止，不无限烧钱）。 */
    private int contextCompactRetries;
    /**
     * 对外轮号偏移（默认 0=零漂移）。同 runId 续跑时轮号必须接着失败段往下编：对话日志按
     * (turn_number, id) 排序，轮号从 1 重排会把续跑段排到失败段之前。只影响对外发出的轮号
     * （消息日志 / 执行事件），循环内部的轮次预算不变。
     */
    private int turnOffset;

    /**
     * 整 run 墙钟预算（Provider 流挂起防护的循环级兜底）：单轮帽
     * （SkillEngineStreamingTurnRunner）截断单次调用，但「轮轮慢/轮轮超时重试」
     * 仍可拖满 maxTurns × 单轮帽。预算耗尽在轮边界显式终止并给出可读错误。
     * 0=禁用。默认值经 {@link AgentLoopTimeoutDefaults}
     * （ai.audit.agent-run-timeout-seconds）启动时注入静态默认；实例构造后可覆盖。
     */
    private static volatile long defaultRunTimeoutMs = 1_800_000L;
    private long runTimeoutMs = defaultRunTimeoutMs;
    /** run 墙钟超时的错误码/文案锚点（调用方与日志检索共用）。 */
    public static final String RUN_WALL_CLOCK_CODE = "RUN_WALL_CLOCK_TIMEOUT";

    public AgentGraphRunner(PiAgentLoop.TurnRunner turnRunner, AgentToolbox toolbox) {
        this.turnRunner = turnRunner;
        this.toolbox = toolbox;
    }

    /** 运行期注入全局默认（Spring 配置 → 静态默认；AgentLoopTimeoutDefaults 启动时调用）。 */
    public static void setDefaultRunTimeoutMs(long millis) {
        defaultRunTimeoutMs = Math.max(0, millis);
    }

    /** 本实例 run 墙钟预算覆盖（毫秒；0=禁用）。 */
    public AgentGraphRunner setRunTimeoutMs(long millis) {
        this.runTimeoutMs = Math.max(0, millis);
        return this;
    }

    public AgentGraphRunner setMessageListener(MessageListener listener) {
        this.messageListener = listener;
        return this;
    }

    public AgentGraphRunner setRunId(String runId) {
        this.runId = runId;
        return this;
    }

    public AgentGraphRunner setToolContextEnricher(ToolContextEnricher enricher) {
        this.toolContextEnricher = enricher;
        return this;
    }

    public AgentGraphRunner setMaxToolOutputChars(int maxToolOutputChars) {
        this.maxToolOutputChars = maxToolOutputChars;
        return this;
    }

    /** W2/TODO-167：上下文治理接线（null=关闭）。 */
    public AgentGraphRunner setContextGovernor(ContextGovernor contextGovernor) {
        this.contextGovernor = contextGovernor;
        return this;
    }

    /** W3/TODO-168：单轮失败就地恢复开关（默认 false=现状）。 */
    public AgentGraphRunner setErrorRecoveryEnabled(boolean errorRecoveryEnabled) {
        this.errorRecoveryEnabled = errorRecoveryEnabled;
        return this;
    }

    /** TODO-225：末轮收割开关（默认 false=现状：末轮强制空 tools）。 */
    public AgentGraphRunner setFinalTurnHarvest(boolean finalTurnHarvest) {
        this.finalTurnHarvest = finalTurnHarvest;
        return this;
    }

    /** TODO-228 / W4-1：答案格式校验器（null=不校验；审计路径不传，行为不变）。 */
    public AgentGraphRunner setAnswerValidator(java.util.function.Predicate<String> answerValidator) {
        this.answerValidator = answerValidator;
        return this;
    }

    /** 对外轮号偏移（同 runId 续跑时接着失败段往下编；默认 0）。 */
    public AgentGraphRunner setTurnOffset(int turnOffset) {
        this.turnOffset = Math.max(0, turnOffset);
        return this;
    }

    private void emitMessage(int turn, AuditLlmMessage message, AuditLlmResult result) {
        emitMessage(turn, message, result, null);
    }

    private void emitMessage(int turn, AuditLlmMessage message, AuditLlmResult result, Long durationMs) {
        if (messageListener != null) {
            try {
                messageListener.onMessage(runId, turn, message, result, durationMs);
            } catch (Exception e) {
                // 日志失败不阻塞
            }
        }
    }

    /**
     * @param systemPrompt 系统提示（AuditPromptBuilder 产出，prompt 权威不换手）
     * @param userPrompt 用户输入（审计 prompt / 聊天问题）
     * @param policy 场景策略（轮次/工具门控）
     * @param listener 流式监听器（可 null）
     * @param graphListener 工具观测（可 null）
     * @param seedMessages 会话历史/续跑种子（可 null）。种子不是本次 run 的产出：OutcomeAdapter 回看
     *                    不越过种子边界，种子里的工具回执回放进证据台账
     */
    public NativeAgentOutcome run(String systemPrompt, String userPrompt,
                                  PiScenePolicy policy,
                                  StreamDeltaListener listener,
                                  GraphListener graphListener,
                                  List<AuditLlmMessage> seedMessages) {
        evidenceDeliveryLedger.reset();
        evidenceDeliveryLedger.registerInitialSources(initialSourceEvidence);
        List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
        // 种子身份集：本次 run 自己的消息——OutcomeAdapter 回看（末轮仅工具调用时）不得把种子里的
        // 历史答案当成本轮结论。按对象身份而不是下标识别：压缩（ContextCompactor）会原地重建列表，
        // 保留下来的消息对象不变、中段换成一条新的摘要，下标边界在压缩后会失效
        final Set<AuditLlmMessage> seeds = Collections.newSetFromMap(
                new IdentityHashMap<AuditLlmMessage, Boolean>());
        if (seedMessages != null) {
            messages.addAll(seedMessages);
            for (AuditLlmMessage seed : seedMessages) {
                if (seed != null) {
                    seeds.add(seed);
                }
            }
            replaySeedToolReceipts(seedMessages);
        }
        if (systemPrompt != null && !systemPrompt.trim().isEmpty()) {
            messages.add(AuditLlmMessage.system(systemPrompt));
            emitMessage(outTurn(0), messages.get(messages.size() - 1), null);
        }
        messages.add(AuditLlmMessage.user(userPrompt));
        emitMessage(outTurn(0), messages.get(messages.size() - 1), null);

        // 工具声明按场景白名单过滤（null=不过滤）；末轮强制空 tools 保证收束（模型必须给最终答案）
        java.util.function.Supplier<JSONArray> toolDefsSupplier = () -> policy.toolsEnabled() && toolbox != null
                ? toolbox.definitions(policy.getAllowedTools()) : new JSONArray();
        String emitAnswerArgs = null;
        AuditLlmResult lastResult = null;
        int llmCalls = 0;
        long tokensInTotal = 0;
        long tokensOutTotal = 0;
        // W1/TODO-166：轮预算耗尽标记——只有「跑满轮数仍未自然收束」才置 true
        // （emit_answer / 无工具轮 / 错误终止都算自然收束，不置位）
        boolean turnBudgetExhausted = true;
        // W3/TODO-168：就地恢复已用次数（上限 1——再失败按错误通道终止）
        int errorRecoveryAttempts = 0;
        // 会话最近一份含方法点名的审计答案（解析失败保持上一份非空值），随工具分发注入
        com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser.ParsedAiAnswer latestParsed = null;
        // 整 run 墙钟预算（0=禁用）：轮边界检查——单轮帽截单次调用，这里兜住「轮轮慢」
        final long runDeadline = runTimeoutMs > 0 ? System.currentTimeMillis() + runTimeoutMs : 0L;
        // 收割调用预算（末轮收割与格式校验收割共用，整 run 至多 1 次——有界 +1）
        int harvestCalls = 0;

        for (int turn = 1; turn <= policy.getMaxTurns(); turn++) {
            if (runDeadline > 0 && System.currentTimeMillis() > runDeadline) {
                NativeAgentOutcome wallClock = OutcomeAdapter.toOutcome(
                        ownMessages(messages, seeds), lastResult, emitAnswerArgs, llmCalls);
                wallClock.setTokensIn(tokensInTotal);
                wallClock.setTokensOut(tokensOutTotal);
                wallClock.setTurnBudgetExhausted(false); // 预算截停非轮数耗尽
                wallClock.setRecoveryAttempts(errorRecoveryAttempts);
                wallClock.setError("整 run 墙钟预算耗尽（" + (runTimeoutMs / 1000)
                        + "s）——Provider 响应过慢或反复超时，本轮显式终止");
                wallClock.setErrorCode(RUN_WALL_CLOCK_CODE);
                wallClock.setEvidenceDelivery(evidenceDeliveryLedger.report());
                log.warn("[AgentGraph] {} run={} 轮次 {}——已用 {}ms 超预算 {}ms",
                        RUN_WALL_CLOCK_CODE, runId, outTurn(turn),
                        runTimeoutMs - (runDeadline - System.currentTimeMillis()), runTimeoutMs);
                return wallClock;
            }
            if (graphListener != null) {
                graphListener.onTurnStarted(outTurn(turn));
            }
            // W2/TODO-167：发送前上下文治理——估算超窗先做载体保护压缩；
            // 压缩后仍超窗（载体+近窗即超限）显式终止，优于 Provider 报模糊 400
            if (contextGovernor != null) {
                contextGovernor.beforeSend(messages);
                if (contextGovernor.isOverflowAfterCompaction()) {
                    NativeAgentOutcome overflow = OutcomeAdapter.toOutcome(
                            ownMessages(messages, seeds), lastResult, null, llmCalls);
                    overflow.setErrorCode(ContextGovernor.CONTEXT_OVERFLOW_CODE);
                    overflow.setError("上下文压缩后仍超过窗口预算（载体+近窗即超限），显式终止");
                    overflow.setTurnBudgetExhausted(false);
                    overflow.setRecoveryAttempts(errorRecoveryAttempts);
                    overflow.setContextCompactions(contextGovernor.getCompactionCount() + contextCompactRetries);
                    overflow.setEvidenceDelivery(evidenceDeliveryLedger.report());
                    return overflow;
                }
            }
            long turnStart = System.currentTimeMillis();
            boolean finalTurn = turn == policy.getMaxTurns();
            // TODO-225：末轮收割——开启后末轮保留工具 + 注入收束指令（最后一块证据可取）；
            // 关闭时维持现状：末轮强制空 tools 保证收束（模型必须给最终答案）
            boolean finalTurnWithTools = finalTurn && finalTurnHarvest
                    && policy.toolsEnabled() && toolbox != null;
            if (finalTurnWithTools) {
                messages.add(AuditLlmMessage.user(FINAL_TURN_CONVERGENCE_INSTRUCTION));
                emitMessage(outTurn(turn), messages.get(messages.size() - 1), null);
            }
            JSONArray toolDefs = finalTurn && !finalTurnWithTools
                    ? new JSONArray() : toolDefsSupplier.get();
            AuditLlmResult result = executeTurn(messages, toolDefs, listener, finalTurn);
            Long turnElapsed = Long.valueOf(System.currentTimeMillis() - turnStart);
            llmCalls++;
            lastResult = result;
            // W0/TODO-165：null 判定必须先于 token 记账——此前先解引用后判空，
            // null 结果必然 NPE，且该 NPE 会被上层 PI→NATIVE 兜底吞掉降级，错误被双重掩盖
            if (result == null) {
                NativeAgentOutcome nullOutcome = OutcomeAdapter.toOutcome(
                        ownMessages(messages, seeds), null, null, llmCalls);
                nullOutcome.setTokensIn(tokensInTotal);
                nullOutcome.setTokensOut(tokensOutTotal);
                nullOutcome.setTurnBudgetExhausted(false); // 异常终止非预算耗尽
                nullOutcome.setRecoveryAttempts(errorRecoveryAttempts);
                nullOutcome.setEvidenceDelivery(evidenceDeliveryLedger.report());
                if (contextGovernor != null) {
                    nullOutcome.setContextCompactions(contextGovernor.getCompactionCount());
                }
                return nullOutcome;
            }
            // W2/TODO-167：发送后权威回填（Provider promptTokens 校准估算系数）
            if (contextGovernor != null) {
                contextGovernor.afterReceive(result.getPromptTokens());
            }
            tokensInTotal += result.getPromptTokens() != null ? result.getPromptTokens().longValue() : 0;
            tokensOutTotal += result.getCompletionTokens() != null ? result.getCompletionTokens().longValue() : 0;
            if (graphListener != null) {
                graphListener.onTurnCompleted(outTurn(turn),
                        result.getPromptTokens() != null ? result.getPromptTokens().intValue() : 0,
                        result.getCompletionTokens() != null ? result.getCompletionTokens().intValue() : 0);
            }
            // 错误 / 超时：直接终止
            if (result.getError() != null && !result.getError().trim().isEmpty()) {
                turnBudgetExhausted = false;
                // Provider 权威判定上下文超长（CONTEXT_TOO_LONG）——失败矩阵 COMPACT_AND_RETRY
                // 的循环内核接线：载体保护强制压缩（跳过本地估算门）后重试 1 次。账本关闭时
                // 同样生效；无中段可压缩或重试额度用尽则按错误通道终止（带明确错误码）。
                boolean contextTooLong = isContextTooLongResult(result);
                if (contextTooLong && contextCompactRetries < 1
                        && turn < policy.getMaxTurns()
                        && contextCompactor.forceCompact(messages)) {
                    contextCompactRetries++;
                    continue;
                }
                // 超长但无法压缩：不追加恢复指令（只会更长），直接终止——错误码/人读文案已明确
                if (contextTooLong) {
                    break;
                }
                // W3/TODO-168：单次就地恢复（run-resume-enabled）——致命/超时错误不再
                // 整 run 报废：已有工具轮的上下文仍在对话里，追加恢复指令继续用剩余轮次
                // 收束；仅恢复一次，再次失败按既有错误通道终止
                // 门槛按本次 run 自己的消息算：有种子时 messages.size() 恒大于 2，不能把「历史里
                // 已有上下文」当成「本轮已有工具轮」——首次调用即失败交给跨 run 续跑处置
                if (errorRecoveryEnabled && errorRecoveryAttempts < 1
                        && turn < policy.getMaxTurns() && ownMessages(messages, seeds).size() > 2) {
                    errorRecoveryAttempts++;
                    String brief = result.getError().length() > 120
                            ? result.getError().substring(0, 120) + "…" : result.getError();
                    messages.add(AuditLlmMessage.user(
                            "上一轮模型调用失败（" + brief + "）。请基于以上已获取的上下文继续完成审计，"
                                    + "不要重复请求已读过的代码，直接给出最终 JSON 结论。"));
                    continue;
                }
                break;
            }
            // 无工具调用（或单轮模式）：final-turn 收割通道
            boolean hasToolCalls = result.getToolCalls() != null && !result.getToolCalls().isEmpty();
            if (!hasToolCalls || policy.singleTurn()) {
                messages.add(AuditLlmMessage.assistantTools(result.getFullAnswer(), result.getToolCalls()));
                emitMessage(outTurn(turn), messages.get(messages.size() - 1), result, turnElapsed);
                turnBudgetExhausted = false;
                break;
            }
            // assistant 轮（含 toolCalls）入列，然后逐个执行工具
            messages.add(AuditLlmMessage.assistantTools(result.getFullAnswer(), result.getToolCalls()));
            emitMessage(outTurn(turn), messages.get(messages.size() - 1), result, turnElapsed);
            latestParsed = refreshLatestParsed(latestParsed, result.getFullAnswer());
            boolean emitted = false;
            for (AuditLlmToolCall call : result.getToolCalls()) {
                if (call == null || call.getName() == null) {
                    continue;
                }
                // emit_answer 双通道：模型显式声明最终答案
                if (OutcomeAdapter.EMIT_ANSWER_TOOL.equals(call.getName())) {
                    emitAnswerArgs = extractAnswer(call);
                    emitted = true;
                    continue;
                }
                if (!toolbox.has(call.getName()) || !policy.allowsTool(call.getName())) {
                    messages.add(AuditLlmMessage.tool(call.getId(),
                            "UNKNOWN_TOOL: " + call.getName()));
                    emitMessage(outTurn(turn), messages.get(messages.size() - 1), null);
                    continue;
                }
                long toolStart = System.currentTimeMillis();
                Map<String, Object> toolArgs = parseToolArgs(call.getArguments());
                if (toolContextEnricher != null) {
                    // 服务端注入：enricher 负责覆盖模型传入的同名键（context/parsed 不可伪造）
                    toolArgs = toolContextEnricher.enrich(call.getName(), toolArgs, latestParsed);
                }
                String output = toolbox.dispatch(call.getName(), toolArgs);
                String cappedOutput = AgentToolbox.capOutput(output, maxToolOutputChars);
                evidenceDeliveryLedger.record(call.getId(), call.getName(), cappedOutput);
                boolean toolOk = output != null && !output.trim().isEmpty()
                        && !output.startsWith("UNKNOWN_TOOL")
                        && !output.startsWith("TOOL_ERROR");
                if (graphListener != null) {
                    graphListener.onToolExecuted(outTurn(turn), call.getName(),
                            System.currentTimeMillis() - toolStart, toolOk, output);
                }
                messages.add(AuditLlmMessage.tool(call.getId(), cappedOutput));
                // TODO-130：工具名落库（agent_conversation_log.tool_name）——链图审计轨迹
                // 解析依赖此字段；此前 PI 主路径漏设导致全 NULL（PiAgentLoop 旧循环有设）。
                messages.get(messages.size() - 1).setName(call.getName());
                emitMessage(outTurn(turn), messages.get(messages.size() - 1), null);
            }
            if (emitted) {
                turnBudgetExhausted = false; // emit_answer 已收束
                break;
            }
        }

        // TODO-225：末轮收割调用——模型在末轮仍调了工具（结果已入列无人消费）：追加一次
        // 无工具调用让模型基于结果收束（有界 +1，不重入循环）。失败/超时不覆盖既有
        // lastResult（OutcomeAdapter 通道 2 回看最后一条 assistant 文本自然兜底），
        // 轮预算耗尽语义保持；收割成功等价「末轮无工具收束」，不置位 exhausted。
        if (finalTurnHarvest && policy.toolsEnabled() && toolbox != null
                && emitAnswerArgs == null
                && lastResult != null
                && (lastResult.getError() == null || lastResult.getError().trim().isEmpty())
                && lastResult.getToolCalls() != null && !lastResult.getToolCalls().isEmpty()
                && (runDeadline <= 0 || System.currentTimeMillis() <= runDeadline)) {
            if (contextGovernor != null) {
                contextGovernor.beforeSend(messages);
            }
            if (contextGovernor == null || !contextGovernor.isOverflowAfterCompaction()) {
                AuditLlmResult harvest = executeTurn(messages, new JSONArray(), listener, true);
                llmCalls++;
                harvestCalls++;
                if (harvest != null) {
                    tokensInTotal += harvest.getPromptTokens() != null ? harvest.getPromptTokens().longValue() : 0;
                    tokensOutTotal += harvest.getCompletionTokens() != null ? harvest.getCompletionTokens().longValue() : 0;
                }
                boolean harvestOk = harvest != null && !harvest.isTimedOut()
                        && (harvest.getError() == null || harvest.getError().trim().isEmpty());
                if (harvestOk) {
                    lastResult = harvest;
                    turnBudgetExhausted = false;
                    messages.add(AuditLlmMessage.assistantTools(harvest.getFullAnswer(), harvest.getToolCalls()));
                    emitMessage(outTurn(policy.getMaxTurns()), messages.get(messages.size() - 1), harvest, null);
                }
            }
        }

        // TODO-228 / W4-1：答案格式校验收割——循环已自然结束、最后一份回复无错误、未显式 emit 答案，
        // 但未通过调用方的格式校验（叙述体 / 截断 JSON / 工具标签）：追加一次无工具调用让模型按输出
        // 纪律重新作答。与末轮收割共用 +1 预算（上面已收割过则不再追加）；收割失败或仍不符合格式
        // 时保留原答案（不升级为错误），由场景侧按「结论不可解析」处理。
        if (answerValidator != null && harvestCalls == 0
                && emitAnswerArgs == null
                && lastResult != null
                && (lastResult.getError() == null || lastResult.getError().trim().isEmpty())
                && (runDeadline <= 0 || System.currentTimeMillis() <= runDeadline)
                && !passesValidator(answerValidator, lastResult.getFullAnswer())) {
            if (contextGovernor != null) {
                contextGovernor.beforeSend(messages);
            }
            if (contextGovernor == null || !contextGovernor.isOverflowAfterCompaction()) {
                messages.add(AuditLlmMessage.user(ANSWER_FORMAT_CONVERGENCE_INSTRUCTION));
                emitMessage(outTurn(policy.getMaxTurns() + 1), messages.get(messages.size() - 1), null);
                AuditLlmResult harvest = executeTurn(messages, new JSONArray(), listener, true);
                llmCalls++;
                if (harvest != null) {
                    tokensInTotal += harvest.getPromptTokens() != null ? harvest.getPromptTokens().longValue() : 0;
                    tokensOutTotal += harvest.getCompletionTokens() != null ? harvest.getCompletionTokens().longValue() : 0;
                }
                boolean harvestOk = harvest != null && !harvest.isTimedOut()
                        && (harvest.getError() == null || harvest.getError().trim().isEmpty())
                        && passesValidator(answerValidator, harvest.getFullAnswer());
                if (harvestOk) {
                    lastResult = harvest;
                    messages.add(AuditLlmMessage.assistantTools(harvest.getFullAnswer(), harvest.getToolCalls()));
                    emitMessage(outTurn(policy.getMaxTurns() + 1), messages.get(messages.size() - 1), harvest, null);
                }
            }
        }

        NativeAgentOutcome outcome = OutcomeAdapter.toOutcome(
                ownMessages(messages, seeds), lastResult, emitAnswerArgs, llmCalls);
        outcome.setTokensIn(tokensInTotal);
        outcome.setTokensOut(tokensOutTotal);
        outcome.setTurnBudgetExhausted(turnBudgetExhausted);
        outcome.setRecoveryAttempts(errorRecoveryAttempts);
        outcome.setEvidenceDelivery(evidenceDeliveryLedger.report());
        int totalCompactions = contextCompactRetries
                + (contextGovernor != null ? contextGovernor.getCompactionCount() : 0);
        if (totalCompactions > 0) {
            outcome.setContextCompactions(totalCompactions);
        }
        return outcome;
    }

    /** 校验器判定（校验器自身异常按不通过处理，不炸循环）。 */
    private static boolean passesValidator(java.util.function.Predicate<String> validator, String answer) {
        try {
            return validator.test(answer);
        } catch (Exception e) {
            return false;
        }
    }

    /** 对外轮号（循环内轮号 + 偏移）。 */
    private int outTurn(int turn) {
        return turn + turnOffset;
    }

    /** 本次 run 自己的消息视图（剔除种子）——OutcomeAdapter 回看的合法范围；无种子时原样返回。 */
    private static List<AuditLlmMessage> ownMessages(List<AuditLlmMessage> messages,
                                                     Set<AuditLlmMessage> seeds) {
        if (seeds.isEmpty()) {
            return messages;
        }
        List<AuditLlmMessage> own = new ArrayList<AuditLlmMessage>(messages.size());
        for (AuditLlmMessage message : messages) {
            if (!seeds.contains(message)) {
                own.add(message);
            }
        }
        return own;
    }

    /**
     * 种子里的工具回执回放进证据台账：续跑种子携带失败 run 已送达的源码证据（read_source_file /
     * supplement_methods 的 contractVersion=2 输出），不回放则本 run 的证据报告丢失这些收据。
     * 台账侧照常做完整性校验（哈希/快照绑定），校验不过的收据按既有口径拒收并记限制。
     */
    private void replaySeedToolReceipts(List<AuditLlmMessage> seeds) {
        for (AuditLlmMessage seed : seeds) {
            if (seed != null && AuditLlmMessage.ROLE_TOOL.equals(seed.getRole())) {
                evidenceDeliveryLedger.record(seed.getToolCallId(), seed.getName(), seed.getContent());
            }
        }
    }

    /** Provider 是否权威判定上下文超长（wire 码优先，兼容中转站未透传码时的文案识别）。 */
    private static boolean isContextTooLongResult(AuditLlmResult result) {
        if (result == null) {
            return false;
        }
        if (AgentFailureClassifier.WIRE_CONTEXT_TOO_LONG.equalsIgnoreCase(result.getErrorCode())) {
            return true;
        }
        return result.getError() != null
                && LlmErrorClassifier.isContextTooLong(result.getError());
    }

    private AuditLlmResult executeTurn(List<AuditLlmMessage> messages, JSONArray toolDefs,
                                       StreamDeltaListener listener, boolean finalTurn) {
        evidenceDeliveryLedger.beforeSend(messages);
        if (turnRunner instanceof SkillEngineStreamingTurnRunner && listener != null) {
            return ((SkillEngineStreamingTurnRunner) turnRunner)
                    .completeStream(messages, toolDefs, listener);
        }
        return turnRunner.complete(messages, toolDefs);
    }

    /**
     * 刷新会话最近方法点名：本轮 assistant 正文可解析出 requested_methods / method 时更新，
     * 否则保持上一份非空值（解析失败不回退）。供工具分发时注入 parsed。
     */
    static com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser.ParsedAiAnswer refreshLatestParsed(
            com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser.ParsedAiAnswer current,
            String assistantContent) {
        if (assistantContent == null || assistantContent.trim().isEmpty()) {
            return current;
        }
        try {
            com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser.ParsedAiAnswer candidate =
                    com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser.parse(assistantContent);
            boolean hasHints = candidate != null
                    && (!candidate.requestedMethods.isEmpty()
                        || (candidate.method != null && !candidate.method.trim().isEmpty()));
            return hasHints ? candidate : current;
        } catch (Exception ignored) {
            return current;
        }
    }

    /** 工具参数 JSON 字符串 → Map（空/坏 JSON 返回空 Map，不炸循环）。 */
    static Map<String, Object> parseToolArgs(String argumentsJson) {        Map<String, Object> args = new java.util.HashMap<String, Object>();
        if (argumentsJson == null || argumentsJson.trim().isEmpty()) {
            return args;
        }
        try {
            JSONObject parsed = JSONObject.parseObject(argumentsJson);
            if (parsed != null) {
                for (Map.Entry<String, Object> entry : parsed.entrySet()) {
                    args.put(entry.getKey(), entry.getValue());
                }
            }
        } catch (Exception ignored) {
            // 坏参数：空 Map 进工具，工具自行 BAD_REQUEST
        }
        return args;
    }

    /** emit_answer 工具的 answer 参数提取（JSON 字符串形态）。 */
    private static String extractAnswer(AuditLlmToolCall call) {
        if (call.getArguments() == null || call.getArguments().trim().isEmpty()) {
            return null;
        }
        try {
            JSONObject args = JSONObject.parseObject(call.getArguments());
            return args != null ? args.getString("answer") : null;
        } catch (Exception e) {
            return call.getArguments(); // 非 JSON：整个参数即答案
        }
    }
}
