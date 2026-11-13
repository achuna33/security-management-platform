package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest;
import lombok.Value;

import java.util.Set;

/**
 * S9/TODO-077 Phase B：场景策略——按 NativeAgentRequest.Scene 决定轮次预算与工具门控。
 * <ul>
 *   <li>AUDIT：多轮 + 工具（进程内补码/图工具/传感器），maxTurns 直传（ai.audit.scene.audit.turns，
 *       不再由 maxInnerRounds+2 推导——遗留单发内循环仍用 maxInnerRounds，两层预算彻底分离）</li>
 *   <li>CHAT/REPORT：单轮 + 零工具（防 agent 开销泄漏到非审计场景）</li>
 *   <li>CHAT Agent 循环（chat-agent-loop）：多轮 + chat 工具白名单，见 {@link #forChat}</li>
 *   <li>INSPECTION（W1/TODO-166）：AI_MEM 巡检循环（PiAgentLoop）——轮次钳制 2..64 收进本工厂，
 *       与审计/chat 同一策略单源（此前散落在 PiAgentLoop 构造器）</li>
 * </ul>
 * <p>
 * W1/TODO-166：策略扩展为完整场景参数（轮次/工具白名单/单工具输出上限/上下文窗口预算）。
 * 数值搬家不改语义——审计输出上限 24000（AgentGraphRunner 旧默认）、chat 8000
 * （chat-agent-tool-output-max-chars 旧默认）、巡检 12000（PiAgentLoop 旧常量）均保持现状。
 */
@Value
public class PiScenePolicy {

    public enum TurnMode { MULTI_TURN_WITH_TOOLS, SINGLE_TURN_NO_TOOLS }

    /** 单工具输出字符上限（0=调用方默认——AgentGraphRunner 24000）。 */
    public static final int AUDIT_TOOL_OUTPUT_MAX_CHARS = 24000;
    /** chat 循环单工具输出上限旧默认（与 chat-agent-tool-output-max-chars 一致）。 */
    public static final int CHAT_TOOL_OUTPUT_MAX_CHARS = 8000;
    /** 巡检循环工具消息旧默认（PiAgentLoop.MAX_TOOL_OUTPUT_CHARS）。 */
    public static final int INSPECTION_TOOL_OUTPUT_MAX_CHARS = 12000;
    /** 审计 PI 轮次硬上限旧默认（forScene 旧钳制 min(.., 16)）。 */
    public static final int AUDIT_TURN_CEILING = 16;
    /** 巡检轮次硬上限（PiAgentLoop 旧钳制 min(.., 64)）。 */
    public static final int INSPECTION_TURN_CEILING = 64;

    TurnMode turnMode;
    int maxTurns;
    /** 工具白名单（null=不过滤；chat 循环限定 chat 工具，防缺陷上下文类工具空转）。 */
    Set<String> allowedTools;
    /** 单工具输出字符上限（0=调用方默认；W1 收进策略单源）。 */
    int maxToolOutputChars;
    /**
     * 上下文窗口预算（token 估算，0=未配置）。W2/TODO-167 的 ContextBudgetLedger 消费——
     * 发送前估算超窗先压缩。预留 seam，本期仅透传。
     */
    int contextWindowTokens;

    PiScenePolicy(TurnMode turnMode, int maxTurns, Set<String> allowedTools) {
        this(turnMode, maxTurns, allowedTools, 0, 0);
    }

    PiScenePolicy(TurnMode turnMode, int maxTurns) {
        this(turnMode, maxTurns, null, 0, 0);
    }

    PiScenePolicy(TurnMode turnMode, int maxTurns, Set<String> allowedTools,
                  int maxToolOutputChars, int contextWindowTokens) {
        this.turnMode = turnMode;
        this.maxTurns = maxTurns;
        this.allowedTools = allowedTools;
        this.maxToolOutputChars = maxToolOutputChars;
        this.contextWindowTokens = contextWindowTokens;
    }

    public static PiScenePolicy forScene(NativeAgentRequest.Scene scene, int auditTurns) {
        return forScene(scene, auditTurns, AUDIT_TURN_CEILING, AUDIT_TOOL_OUTPUT_MAX_CHARS);
    }

    /**
     * W1/TODO-166：全参工厂——审计 PI 轮次预算与单工具输出上限可配置
     * （ai.audit.scene.audit.turns / ai.audit.scene.audit.tool-output-max-chars）。
     * 轮次预算直传（钳 3..ceiling）：解耦整改后不再由 maxInnerRounds+2 推导——
     * 旧公式下 maxInnerRounds 默认 2 → 实际仅 4 轮，深链探索轮次不足且与
     * 遗留单发内循环补码轮隐性耦合，调 scene.audit.max-turns 无法生效。
     */
    public static PiScenePolicy forScene(NativeAgentRequest.Scene scene, int auditTurns,
                                         int auditTurnCeiling, int maxToolOutputChars) {
        if (scene == NativeAgentRequest.Scene.AUDIT) {
            // 审计轮次 = 配置直传（默认 10），下限 3（首轮+补码+收束最小结构），上限钳 ceiling
            int ceiling = auditTurnCeiling > 0 ? auditTurnCeiling : AUDIT_TURN_CEILING;
            int turns = Math.max(3, Math.min(auditTurns, ceiling));
            return new PiScenePolicy(TurnMode.MULTI_TURN_WITH_TOOLS, turns,
                    null, maxToolOutputChars, 0);
        }
        // CHAT / REPORT：单轮零工具——agent 开销不得泄漏到闲聊/报告场景
        return new PiScenePolicy(TurnMode.SINGLE_TURN_NO_TOOLS, 1);
    }

    /**
     * CHAT Agent 工具循环策略：多轮 + chat 工具白名单。
     * 轮次预算独立于审计（对话以问答收束为目标，轮次过高徒增成本）。
     */
    public static PiScenePolicy forChat(int maxTurns, Set<String> allowedTools) {
        return forChat(maxTurns, allowedTools, CHAT_TOOL_OUTPUT_MAX_CHARS);
    }

    /** W1/TODO-166：chat 全参工厂（输出上限来自 chat-agent-tool-output-max-chars 配置）。 */
    public static PiScenePolicy forChat(int maxTurns, Set<String> allowedTools, int maxToolOutputChars) {
        int turns = Math.max(2, Math.min(maxTurns, 16));
        return new PiScenePolicy(TurnMode.MULTI_TURN_WITH_TOOLS, turns, allowedTools,
                maxToolOutputChars, 0);
    }

    /**
     * W1/TODO-166：巡检（AI_MEM/PiAgentLoop）场景策略——轮次钳制 2..64 自 PiAgentLoop
     * 构造器搬家至此（单一策略工厂；数值来源仍是 analysis.ai-mem.agent.max-turns）。
     */
    public static PiScenePolicy forInspection(int maxTurns) {
        int turns = Math.max(2, Math.min(maxTurns, INSPECTION_TURN_CEILING));
        return new PiScenePolicy(TurnMode.MULTI_TURN_WITH_TOOLS, turns,
                null, INSPECTION_TOOL_OUTPUT_MAX_CHARS, 0);
    }

    public boolean toolsEnabled() {
        return turnMode == TurnMode.MULTI_TURN_WITH_TOOLS;
    }

    public boolean singleTurn() {
        return turnMode == TurnMode.SINGLE_TURN_NO_TOOLS;
    }

    /** 白名单判定：null=不过滤（审计路径语义不变）。 */
    public boolean allowsTool(String toolName) {
        return allowedTools == null || toolName == null || allowedTools.contains(toolName);
    }

    /** 单工具输出上限（0=调用方默认）。 */
    public int effectiveToolOutputChars(int callerDefault) {
        return maxToolOutputChars > 0 ? maxToolOutputChars : callerDefault;
    }
}
