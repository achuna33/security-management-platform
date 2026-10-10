package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import java.util.Map;

/**
 * chat Agent 循环事件桥：把 AgentToolbox.ToolListener（工具起止）与
 * AgentGraphRunner.GraphListener（轮次开始）的观测回调适配为
 * {@link ChatAgentEventListener}，并维护请求内 seq 与当前轮次。
 * <p>
 * 每次对话请求新建（有状态：seq/turn），事件异常一律吞掉不阻塞循环。
 */
public class ChatAgentEventBridge implements AgentToolbox.ToolListener, AgentGraphRunner.GraphListener {

    private final ChatAgentEventListener listener;
    private int seq = 0;
    private int currentTurn = 0;

    public ChatAgentEventBridge(ChatAgentEventListener listener) {
        this.listener = listener;
    }

    /**
     * 轮次开始。注意：本回调异常<b>向上传播</b>——取消检查（cancel registry 置位后
     * 抛出中断循环）依赖此语义，与工具事件的吞异常策略不同。
     */
    @Override
    public void onTurnStarted(int turn) {
        currentTurn = turn;
        if (listener != null) {
            listener.onTurnStarted(turn);
        }
    }

    @Override
    public void onToolStarted(String toolName, Map<String, Object> args) {
        if (listener == null) {
            return;
        }
        try {
            listener.onToolStarted(++seq, currentTurn, toolName, args);
        } catch (Exception ignored) {
        }
    }

    @Override
    public void onToolCompleted(String toolName, long durationMs, boolean success, String error) {
        if (listener == null) {
            return;
        }
        try {
            // 工具串行执行：完成事件对应最近一次 started 的 seq
            listener.onToolCompleted(seq, currentTurn, toolName, durationMs, success, error);
        } catch (Exception ignored) {
        }
    }

    public int getSeq() {
        return seq;
    }
}
