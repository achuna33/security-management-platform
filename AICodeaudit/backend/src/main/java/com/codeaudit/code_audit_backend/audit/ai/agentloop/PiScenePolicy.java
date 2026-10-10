package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest;
import lombok.Value;

import java.util.Set;

/**
 * S9/TODO-077 Phase B：场景策略——按 NativeAgentRequest.Scene 决定轮次预算与工具门控。
 * <ul>
 *   <li>AUDIT：多轮 + 工具（进程内补码/图工具/传感器），maxTurns 可配（对齐 maxIterations 语义 × 补码轮）</li>
 *   <li>CHAT/REPORT：单轮 + 零工具（防 agent 开销泄漏到非审计场景）</li>
 *   <li>CHAT Agent 循环（chat-agent-loop）：多轮 + chat 工具白名单，见 {@link #forChat}</li>
 * </ul>
 */
@Value
public class PiScenePolicy {

    public enum TurnMode { MULTI_TURN_WITH_TOOLS, SINGLE_TURN_NO_TOOLS }

    TurnMode turnMode;
    int maxTurns;
    /** 工具白名单（null=不过滤；chat 循环限定 chat 工具，防缺陷上下文类工具空转）。 */
    Set<String> allowedTools;

    PiScenePolicy(TurnMode turnMode, int maxTurns, Set<String> allowedTools) {
        this.turnMode = turnMode;
        this.maxTurns = maxTurns;
        this.allowedTools = allowedTools;
    }

    PiScenePolicy(TurnMode turnMode, int maxTurns) {
        this(turnMode, maxTurns, null);
    }

    public static PiScenePolicy forScene(NativeAgentRequest.Scene scene, int auditMaxTurns) {
        if (scene == NativeAgentRequest.Scene.AUDIT) {
            // 审计轮次 = 补码轮预算（maxInnerRounds）+ 首轮 + 收束轮，上限对齐 PiAgentLoop 2..64
            int turns = Math.max(3, Math.min(auditMaxTurns + 2, 16));
            return new PiScenePolicy(TurnMode.MULTI_TURN_WITH_TOOLS, turns);
        }
        // CHAT / REPORT：单轮零工具——agent 开销不得泄漏到闲聊/报告场景
        return new PiScenePolicy(TurnMode.SINGLE_TURN_NO_TOOLS, 1);
    }

    /**
     * CHAT Agent 工具循环策略：多轮 + chat 工具白名单。
     * 轮次预算独立于审计（对话以问答收束为目标，轮次过高徒增成本）。
     */
    public static PiScenePolicy forChat(int maxTurns, Set<String> allowedTools) {
        int turns = Math.max(2, Math.min(maxTurns, 16));
        return new PiScenePolicy(TurnMode.MULTI_TURN_WITH_TOOLS, turns, allowedTools);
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
}
