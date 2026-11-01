package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

/**
 * W2/TODO-167：对话级上下文 token 账本——发送前估算 + 发送后权威回填校准。
 * <p>
 * 此前 Agent 循环的 messages 只增不减，除单条 clip 外无对话级预算——64 轮 × 每轮
 * 若干 12k 工具消息可轻松超过任何模型上下文窗口，超窗只能等 Provider 报模糊错。
 * 账本在每轮发送前给出「是否需要压缩」判定（估算），并用上一轮 Provider 返回的
 * promptTokens 权威值校准估算系数（chars/4 启发式的比例修正，夹在 0.5..4 倍）。
 * <p>
 * 默认关闭（{@code ai.audit.context-ledger-enabled=false}）：关闭时零拦截零压缩，
 * 行为与现状逐字节一致。
 */
public final class ContextBudgetLedger {

    /** chars/4 启发式（中英混排的工程近似；经 actual/estimate 比例校准后收敛）。 */
    public static final int CHARS_PER_TOKEN = 4;
    /** 校准系数夹取范围：估算偏差再大也不超 4 倍 / 不低于一半。 */
    private static final double RATIO_MIN = 0.5d;
    private static final double RATIO_MAX = 4.0d;

    private final long windowTokens;
    private final long reserveTokens;
    /** 请求侧输出预留（如 skillMaxTokens）：有效预留 = max(配置预留, 输出预留)，单调不降。 */
    private volatile long completionReserveTokens = 0L;
    /** 最近一次权威 promptTokens（null=尚未回填，仅用启发式）。 */
    private final AtomicReference<Long> lastActualPromptTokens = new AtomicReference<Long>();
    /**
     * 最近一次发送前锚定的未校准估算（raw，chars/4 启发式）。
     * 校准必须用 raw 配对：若用已乘旧系数的估算，ratio = actual/(raw×ratioOld)
     * 会与旧系数复合，相同消息的后续估算收敛到 actual/ratioOld 而非 actual。
     * 发送后由 {@link #recordPromptTokens} 一次性消费，防止跨请求错位配对。
     */
    private final AtomicReference<Long> pendingSendEstimateRaw = new AtomicReference<Long>();
    private volatile double calibrationRatio = 1.0d;
    private int compactionCount = 0;

    public ContextBudgetLedger(long windowTokens, long reserveTokens) {
        this.windowTokens = windowTokens > 0 ? windowTokens : 131072L;
        this.reserveTokens = reserveTokens >= 0 ? reserveTokens : 8192L;
    }

    public long getWindowTokens() {
        return windowTokens;
    }

    public long getReserveTokens() {
        return reserveTokens;
    }

    public int getCompactionCount() {
        return compactionCount;
    }

    public void incrementCompaction() {
        compactionCount++;
    }

    /** 粗估 token：内容字符 / 4（工具调用参数一并计入 content 长度）。 */
    public static long estimateTokens(String text) {
        if (text == null || text.isEmpty()) {
            return 0L;
        }
        return (text.length() + CHARS_PER_TOKEN - 1) / CHARS_PER_TOKEN;
    }

    /** 消息列表估算（校准系数修正后）。 */
    public long estimateMessages(List<AuditLlmMessage> messages) {
        return Math.round(rawEstimate(messages) * calibrationRatio);
    }

    /** 发送前锚定：记录即将发送消息集的未校准估算，供发送后与权威 promptTokens 配对校准。 */
    public void noteSendEstimate(List<AuditLlmMessage> messages) {
        pendingSendEstimateRaw.set(rawEstimate(messages));
    }

    /** 未校准估算：chars/4 启发式 + 每工具调用 16 token 结构开销。 */
    private long rawEstimate(List<AuditLlmMessage> messages) {
        if (messages == null || messages.isEmpty()) {
            return 0L;
        }
        long raw = 0L;
        for (AuditLlmMessage message : messages) {
            raw += estimateTokens(message != null ? message.getContent() : null);
            if (message != null && message.getToolCalls() != null) {
                for (int i = 0; i < message.getToolCalls().size(); i++) {
                    Object call = message.getToolCalls().get(i);
                    raw += 16L; // 每个工具调用的结构开销近似
                }
            }
        }
        return raw;
    }

    /** 请求侧输出预留计入（如 skillMaxTokens）——压缩阈值须给模型输出留足空间。 */
    public void reserveCompletionTokens(long completionTokens) {
        if (completionTokens > completionReserveTokens) {
            completionReserveTokens = completionTokens;
        }
    }

    /** 有效预留：max(配置预留, 输出预留)。 */
    public long getEffectiveReserveTokens() {
        return Math.max(reserveTokens, completionReserveTokens);
    }

    /** 发送前判定：估算超「窗口 − 有效预留」即需要压缩（有效预留含输出预算）。 */
    public boolean needsCompaction(List<AuditLlmMessage> messages) {
        return estimateMessages(messages) > windowTokens - getEffectiveReserveTokens();
    }

    /** 发送后权威回填：与发送前锚定的 raw 估算一次性配对，校准估算系数（无锚定则只回填）。 */
    public void recordPromptTokens(Long actualPromptTokens) {
        if (actualPromptTokens == null || actualPromptTokens <= 0) {
            return;
        }
        lastActualPromptTokens.set(actualPromptTokens);
        Long raw = pendingSendEstimateRaw.getAndSet(null);
        if (raw != null && raw.longValue() > 0) {
            calibrate(raw.longValue(), actualPromptTokens.longValue());
        }
    }

    /** 用已知 actual/estimate 对校准比例（estimate 须为未校准的 raw 估算，防系数复合）。 */
    public void calibrate(long estimated, long actual) {
        if (estimated <= 0 || actual <= 0) {
            return;
        }
        double ratio = (double) actual / (double) estimated;
        if (ratio < RATIO_MIN) {
            ratio = RATIO_MIN;
        }
        if (ratio > RATIO_MAX) {
            ratio = RATIO_MAX;
        }
        this.calibrationRatio = ratio;
    }

    public double getCalibrationRatio() {
        return calibrationRatio;
    }

    public Long getLastActualPromptTokens() {
        return lastActualPromptTokens.get();
    }
}
