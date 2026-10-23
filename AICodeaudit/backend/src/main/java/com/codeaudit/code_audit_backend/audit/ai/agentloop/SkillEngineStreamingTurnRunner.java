package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.alibaba.fastjson2.JSONArray;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker.StreamDeltaListener;

import java.util.List;

/**
 * S9/TODO-077 Phase A：StreamingTurnRunner——TurnRunner 的流式扩展桥。
 * <p>
 * 直通 {@link SkillEngineInvoker#completeTurn(List, JSONArray, StreamDeltaListener)}
 * 的 SSE delta 通道：审计场景（NativeAgentRuntime 门面 / Phase B Pi 内循环）可把
 * StreamDeltaListener 一路传到 LLM 客户端；非流式调用方继续用 {@link #complete}
 * （listener 传 null，行为与既有 TurnRunner 完全一致）。
 * <p>
 * chat Agent 工具循环（chat-agent-loop）经五参构造携带 chat 模型域偏好
 * （RAG_LLM 绑定 + 审计页快照三元组），completeStream/complete 转发到模型域重载；
 * 审计路径（NativeAgentRuntime 审计图）同样经五参构造携带快照三元组
 * （chatModelScope=false，AUDIT_LLM 底座 + 快照反查条目切换），单参构造仅保留给
 * 无快照语义的调用方（如内部测试）。
 */
public class SkillEngineStreamingTurnRunner implements PiAgentLoop.TurnRunner {

    private final SkillEngineInvoker skillEngineInvoker;
    /** chat 模型域开关（true=RAG_LLM 绑定整体切换）。 */
    private final boolean chatModelScope;
    private final String snapshotModel;
    private final String snapshotProvider;
    private final String snapshotBinding;

    /** 审计路径构造（AUDIT_LLM 共享解析，行为与既有完全一致）。 */
    public SkillEngineStreamingTurnRunner(SkillEngineInvoker skillEngineInvoker) {
        this(skillEngineInvoker, false, null, null, null);
    }

    /** chat Agent 循环构造（chat 模型域 + 快照覆盖）。 */
    public SkillEngineStreamingTurnRunner(SkillEngineInvoker skillEngineInvoker, boolean chatModelScope,
                                          String snapshotModel, String snapshotProvider, String snapshotBinding) {
        this.skillEngineInvoker = skillEngineInvoker;
        this.chatModelScope = chatModelScope;
        this.snapshotModel = snapshotModel;
        this.snapshotProvider = snapshotProvider;
        this.snapshotBinding = snapshotBinding;
    }

    /** 非流式轮次（listener=null，与既有 TurnRunner 行为一致）。 */
    @Override
    public AuditLlmResult complete(List<AuditLlmMessage> messages, JSONArray toolDefs) {
        return skillEngineInvoker.completeTurn(messages, toolDefs, null,
                chatModelScope, snapshotModel, snapshotProvider, snapshotBinding);
    }

    /** 流式轮次：thinking/answer delta 直通监听器（前端思考面板/审计 SSE 消费）。 */
    public AuditLlmResult completeStream(List<AuditLlmMessage> messages, JSONArray toolDefs,
                                         StreamDeltaListener listener) {
        return skillEngineInvoker.completeTurn(messages, toolDefs, listener,
                chatModelScope, snapshotModel, snapshotProvider, snapshotBinding);
    }
}
