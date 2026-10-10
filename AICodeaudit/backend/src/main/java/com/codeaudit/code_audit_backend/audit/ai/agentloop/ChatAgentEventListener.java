package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import java.util.Map;

/**
 * chat Agent 工具循环的事件监听契约（controller 实现，桥接 SSE）。
 * <p>
 * 每次对话请求一个实例（非共享），由 {@link ChatAgentEventBridge} 适配
 * AgentToolbox.ToolListener / AgentGraphRunner.GraphListener 的观测回调，
 * 维护 seq（本轮请求内工具序号）与当前轮次。事件失败不阻塞循环（桥内捕获）。
 */
public interface ChatAgentEventListener {

    /** 每轮模型调用开始（可用于取消检查与轮次展示）。 */
    void onTurnStarted(int turn);

    /** 工具开始执行（running 帧：前端立即出现工具卡片）。 */
    void onToolStarted(int seq, int turn, String toolName, Map<String, Object> args);

    /** 工具执行结束（done/error 帧：回填耗时与结果摘要）。 */
    void onToolCompleted(int seq, int turn, String toolName, long durationMs, boolean success, String error);
}
