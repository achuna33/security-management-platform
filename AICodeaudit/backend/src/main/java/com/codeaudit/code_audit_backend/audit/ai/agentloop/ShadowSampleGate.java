package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import java.util.concurrent.atomic.AtomicLong;

/**
 * W4/TODO-169：PI_SHADOW 影子对照的采样门与花费窗。
 * <p>
 * 影子模式此前每次调用双跑完整 LLM 链路（主路径 + 影子）做对照——双倍成本、
 * 无采样比例、无预算帽。本门以两维控制：
 * <ul>
 *   <li><b>确定性采样</b>：按 defectId（无则按会话 id）哈希取模，比例 rate ∈ [0,1]
 *       ——同一缺陷重试判定稳定（对拍可复现），rate=1.0 等价现状全量；</li>
 *   <li><b>滚动花费窗</b>：窗口期内（默认 60s）影子侧累计 token 超帽后，本窗剩余
 *       调用跳过影子（主路径不受影响），窗口滚动自动恢复。</li>
 * </ul>
 * 复用既有先例：链融合 shadow 采样（chain-fusion.shadow-sample-rate）。
 */
public final class ShadowSampleGate {

    private final double rate;
    private final long windowTokensCap;
    private final long windowMillis;
    private final AtomicLong windowStart = new AtomicLong(System.currentTimeMillis());
    private final AtomicLong tokensInWindow = new AtomicLong(0);

    public ShadowSampleGate(double rate, long windowTokensCap, long windowMillis) {
        this.rate = Math.max(0.0d, Math.min(1.0d, rate));
        this.windowTokensCap = windowTokensCap > 0 ? windowTokensCap : Long.MAX_VALUE;
        this.windowMillis = windowMillis > 0 ? windowMillis : 60_000L;
    }

    /** 采样判定：确定性哈希命中 且 花费窗未触帽。 */
    public boolean allows(Long defectId, Long sessionId) {
        if (rate >= 1.0d && !windowCapped()) {
            return true; // 全量（现状）+ 窗未触帽：零行为漂移快路径
        }
        if (rate <= 0.0d) {
            return false;
        }
        return sampled(defectId, sessionId) && !windowCapped();
    }

    /** 确定性采样：key 哈希取模 1000 < rate×1000（同 key 判定稳定）。 */
    boolean sampled(Long defectId, Long sessionId) {
        long key = defectId != null ? defectId
                : (sessionId != null ? sessionId : 0L);
        int bucket = (int) Math.floorMod(hash(key), 1000L);
        return bucket < rate * 1000.0d;
    }

    private static long hash(long value) {
        long h = value * 0x9E3779B97F4A7C15L;
        h ^= (h >>> 32);
        return h;
    }

    private boolean windowCapped() {
        long now = System.currentTimeMillis();
        long start = windowStart.get();
        if (now - start >= windowMillis) {
            // 窗口滚动：CAS 重置（竞争失败者沿用新窗口，计数近似可接受——费用护栏非配额账本）
            if (windowStart.compareAndSet(start, now)) {
                tokensInWindow.set(0);
            }
            return false;
        }
        return tokensInWindow.get() >= windowTokensCap;
    }

    /** 影子跑完后记账（tokens ≤ 0 忽略）。 */
    public void record(long tokensIn, long tokensOut) {
        long add = Math.max(0, tokensIn) + Math.max(0, tokensOut);
        if (add > 0) {
            tokensInWindow.addAndGet(add);
        }
    }

    long getTokensInWindow() {
        return tokensInWindow.get();
    }

    public double getRate() {
        return rate;
    }
}
