package com.codeaudit.code_audit_backend.audit.cpg.taint;

import java.util.Collections;
import java.util.Locale;
import java.util.Set;

/**
 * Rule-scoped local Sink contract.  A call is never treated as a Sink merely
 * because its argument is tainted; it must first match this rule's pattern.
 */
public final class TaintSinkSpec {

    public static final int RECEIVER_INDEX = -1;

    private final Long ruleId;
    private final String sinkPattern;
    private final String sanitizerPattern;
    private final String sinkLogicalId;

    public TaintSinkSpec(Long ruleId,
                         String sinkPattern,
                         String sanitizerPattern,
                         String sinkLogicalId) {
        this.ruleId = ruleId;
        this.sinkPattern = sinkPattern != null ? sinkPattern : "";
        this.sanitizerPattern = sanitizerPattern != null ? sanitizerPattern : "";
        this.sinkLogicalId = sinkLogicalId != null ? sinkLogicalId : "";
    }

    public Long getRuleId() {
        return ruleId;
    }

    public String getSinkPattern() {
        return sinkPattern;
    }

    public String getSanitizerPattern() {
        return sanitizerPattern;
    }

    public String getSinkLogicalId() {
        return sinkLogicalId;
    }

    public TaintSinkSpec forCandidate(String candidateSinkLogicalId) {
        return new TaintSinkSpec(ruleId, sinkPattern, sanitizerPattern, candidateSinkLogicalId);
    }

    /**
     * 危险参数位判定（M1 修复：委托给可配置的 {@link TaintSinkCatalog}，
     * 未知 Sink 不再返回空集——默认 {0}，消除"清单外 Sink 永远无法 PROVEN"的结构性漏报）。
     */
    public Set<Integer> dangerousArgumentIndices(String sinkId) {
        String normalized = ((sinkId != null ? sinkId : sinkLogicalId) + " " + sinkPattern)
                .toLowerCase(Locale.ROOT)
                .replace("\\", "");
        if (normalized.trim().isEmpty()) {
            return Collections.emptySet();
        }
        return TaintSinkCatalog.getInstance().dangerousArgumentIndices(normalized);
    }

    public boolean hasSinkPattern() {
        return !sinkPattern.trim().isEmpty();
    }

    /**
     * 零参数 Sink 判定（模式型规则短路）：签名为 "x.y.Z()" 形（参数列表为空）时，
     * 不存在可被污染的实参位，污点命中/净化判定结构性不适用
     * （如 java.util.Random.&lt;init&gt;()、java.lang.Math.random() 这类
     * 弱随机/模式型规则的 Sink）。
     */
    public static boolean isZeroArgumentSignature(String logicalId) {
        if (logicalId == null) {
            return false;
        }
        int open = logicalId.lastIndexOf('(');
        int close = logicalId.lastIndexOf(')');
        return open >= 0 && close == logicalId.length() - 1 && close > open
                && logicalId.substring(open + 1, close).trim().isEmpty();
    }
}
