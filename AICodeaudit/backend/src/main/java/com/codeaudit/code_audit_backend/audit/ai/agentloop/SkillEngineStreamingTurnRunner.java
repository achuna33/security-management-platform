package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.alibaba.fastjson2.JSONArray;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker.StreamDeltaListener;
import lombok.RequiredArgsConstructor;

import java.util.List;

/**
 * S9/TODO-077 Phase A：StreamingTurnRunner——TurnRunner 的流式扩展桥。
 * <p>
 * 直通 {@link SkillEngineInvoker#completeTurn(List, JSONArray, StreamDeltaListener)}
 * 的 SSE delta 通道：审计场景（NativeAgentRuntime 门面 / Phase B Pi 内循环）可把
 * StreamDeltaListener 一路传到 LLM 客户端；非流式调用方继续用 {@link #complete}
 * （listener 传 null，行为与既有 TurnRunner 完全一致）。
 */
@RequiredArgsConstructor
public class SkillEngineStreamingTurnRunner implements PiAgentLoop.TurnRunner {

    private final SkillEngineInvoker skillEngineInvoker;

    /** 非流式轮次（listener=null，与既有 TurnRunner 行为一致）。 */
    @Override
    public AuditLlmResult complete(List<AuditLlmMessage> messages, JSONArray toolDefs) {
        return skillEngineInvoker.completeTurn(messages, toolDefs, null);
    }

    /** 流式轮次：thinking/answer delta 直通监听器（前端思考面板/审计 SSE 消费）。 */
    public AuditLlmResult completeStream(List<AuditLlmMessage> messages, JSONArray toolDefs,
                                         StreamDeltaListener listener) {
        return skillEngineInvoker.completeTurn(messages, toolDefs, listener);
    }
}
