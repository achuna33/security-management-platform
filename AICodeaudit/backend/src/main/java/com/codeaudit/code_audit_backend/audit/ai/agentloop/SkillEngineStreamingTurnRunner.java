package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.alibaba.fastjson2.JSONArray;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker.StreamDeltaListener;
import com.codeaudit.common.error.ErrorCode;
import lombok.extern.slf4j.Slf4j;

import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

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
 * <p>
 * 轮次墙钟护栏（Provider 流挂起防护）：客户端的 timeoutSeconds 是「流收尾闩锁」，
 * Provider 心跳保活挤流（SSE keep-alive 周期 &lt; 读超时）时单轮可无限拖延——曾实测
 * 单调用挂 12 分钟以上，Agent 整单元最坏 = 轮数 × 超时 ≈ 小时级。本层对每次
 * completeTurn 施加整轮墙钟帽（ai.audit.agent-turn-timeout-seconds，≤0 禁用直通）：
 * 超时即中断等待并返回合成超时结果（isTimedOut/LLM_TIMEOUT——与客户端收尾闩锁
 * 超时同语义），Agent 循环按既有错误通道恢复/终止。
 */
@Slf4j
public class SkillEngineStreamingTurnRunner implements PiAgentLoop.TurnRunner {

    private final SkillEngineInvoker skillEngineInvoker;
    /** chat 模型域开关（true=RAG_LLM 绑定整体切换）。 */
    private final boolean chatModelScope;
    private final String snapshotModel;
    private final String snapshotProvider;
    private final String snapshotBinding;
    private final SkillEngineInvoker.FrozenAuditModel frozenModel;
    private long deadlineMillis;

    public SkillEngineStreamingTurnRunner setDeadlineMillis(long deadlineMillis) {
        this.deadlineMillis = deadlineMillis;
        return this;
    }

    /** 帽下执行线程池（守护线程——等待方持有全部语义，池只承载被帽住的阻塞调用）。 */
    private static final AtomicInteger THREAD_SEQ = new AtomicInteger();

    private static final ExecutorService TURN_GUARD_EXECUTOR = Executors.newCachedThreadPool(runnable -> {
        Thread thread = new Thread(runnable, "agent-turn-guard-" + THREAD_SEQ.incrementAndGet());
        thread.setDaemon(true);
        return thread;
    });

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
        this.frozenModel = null;
    }

    public SkillEngineStreamingTurnRunner(SkillEngineInvoker invoker, SkillEngineInvoker.FrozenAuditModel frozenModel) {
        if (frozenModel == null) {
            throw new IllegalArgumentException("FROZEN_MODEL_REQUIRED");
        }
        this.skillEngineInvoker = invoker;
        this.frozenModel = frozenModel;
        this.chatModelScope = false;
        this.snapshotModel = null;
        this.snapshotProvider = null;
        this.snapshotBinding = null;
    }

    /** 非流式轮次（listener=null，与既有 TurnRunner 行为一致）。 */
    @Override
    public AuditLlmResult complete(List<AuditLlmMessage> messages, JSONArray toolDefs) {
        return completeBounded(messages, toolDefs, null);
    }

    /** 流式轮次：thinking/answer delta 直通监听器（前端思考面板/审计 SSE 消费）。 */
    public AuditLlmResult completeStream(List<AuditLlmMessage> messages, JSONArray toolDefs,
                                         StreamDeltaListener listener) {
        return completeBounded(messages, toolDefs, listener);
    }

    /**
     * 墙钟有界的轮次执行：帽关闭（≤0）直通；开启时提交到守护线程并限时等待。
     * 超时 → future.cancel(true)（中断帽下线程，客户端 latch 等待随即解除并触发
     * handle.cancel；流工作线程由其自身读超时/取消标记收尾）→ 合成超时结果。
     */
    private AuditLlmResult completeBounded(List<AuditLlmMessage> messages, JSONArray toolDefs,
                                           StreamDeltaListener listener) {
        int turnTimeoutSeconds = skillEngineInvoker != null
                ? skillEngineInvoker.getAgentTurnTimeoutSeconds() : 0;
        if (deadlineMillis > 0) {
            long remaining = deadlineMillis - System.currentTimeMillis();
            if (remaining <= 0) {
                return turnTimeoutResult(0);
            }
            int remainingSeconds = (int) Math.max(1, (remaining + 999L) / 1000L);
            turnTimeoutSeconds = turnTimeoutSeconds > 0 ? Math.min(turnTimeoutSeconds, remainingSeconds) : remainingSeconds;
        }
        Callable<AuditLlmResult> call = () -> frozenModel != null
                ? skillEngineInvoker.completeFrozenTurn(frozenModel, messages, toolDefs, listener)
                : skillEngineInvoker.completeTurn(messages, toolDefs, listener, chatModelScope,
                        snapshotModel, snapshotProvider, snapshotBinding);
        if (turnTimeoutSeconds <= 0) {
            try {
                return call.call();
            } catch (RuntimeException e) {
                throw e;
            } catch (Exception e) {
                throw new IllegalStateException("轮次调用失败: " + e.getMessage(), e);
            }
        }
        Future<AuditLlmResult> future = TURN_GUARD_EXECUTOR.submit(call);
        try {
            return future.get(turnTimeoutSeconds, TimeUnit.SECONDS);
        } catch (java.util.concurrent.TimeoutException e) {
            boolean interrupted = future.cancel(true);
            log.warn("Agent 单轮墙钟超时（{}s）——中断本轮等待（cancel={}），返回合成超时结果",
                    turnTimeoutSeconds, interrupted);
            return turnTimeoutResult(turnTimeoutSeconds);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            future.cancel(true);
            AuditLlmResult result = new AuditLlmResult();
            result.setError("轮次等待被中断（调用方取消）");
            result.setErrorCode(ErrorCode.LLM_TIMEOUT.getCode());
            result.setTimedOut(true);
            result.setFinishReason("TURN_INTERRUPTED");
            return result;
        } catch (java.util.concurrent.ExecutionException e) {
            Throwable cause = e.getCause() != null ? e.getCause() : e;
            if (cause instanceof RuntimeException) {
                throw (RuntimeException) cause;
            }
            throw new IllegalStateException("轮次调用失败: " + cause.getMessage(), cause);
        }
    }

    /** 墙钟超时的合成结果（与客户端收尾闩锁超时同语义：isTimedOut + LLM_TIMEOUT）。 */
    static AuditLlmResult turnTimeoutResult(int turnTimeoutSeconds) {
        AuditLlmResult result = new AuditLlmResult();
        result.setError("Agent 单轮墙钟超时（" + turnTimeoutSeconds
                + "s，Provider 流无进展）——本轮强制截断");
        result.setErrorCode(ErrorCode.LLM_TIMEOUT.getCode());
        result.setTimedOut(true);
        result.setFinishReason("TURN_WALL_CLOCK_TIMEOUT");
        return result;
    }
}
