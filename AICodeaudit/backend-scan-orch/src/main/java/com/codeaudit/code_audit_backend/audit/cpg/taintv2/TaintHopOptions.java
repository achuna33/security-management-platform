package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import lombok.Value;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * 单跳污点分析选项。为 null 时 {@link com.codeaudit.code_audit_backend.audit.cpg.CPGFlowService}
 * 走全参数回退策略（引擎内部 mid-chain 回退使用，即诊断中的 V1_ALL_PARAMS）。
 */
@Value
public class TaintHopOptions {

    private static final Logger log = LoggerFactory.getLogger(TaintHopOptions.class);

    boolean v2Mode;
    /**
     * null 表示链上首跳（尚未有上一跳跨跳状态）。
     */
    CrossHopTaintState crossHopState;
    /**
     * 规则 sanitizer 正则（TT-01）：跨跳传播时据此拦截净化调用；null 表示该跳不做净化判定。
     */
    String sanitizerPattern;

    public static TaintHopOptions v2ChainEntry() {
        return v2ChainEntry(null);
    }

    /** 链上第一个被分析的方法（无上一跳跨跳上下文），可携带规则 sanitizer。 */
    public static TaintHopOptions v2ChainEntry(String sanitizerPattern) {
        return new TaintHopOptions(true, null, sanitizerPattern);
    }

    public static TaintHopOptions v2(CrossHopTaintState crossHopState) {
        return v2(crossHopState, null);
    }

    /** 后续跳：携带上一跳 {@link CrossHopTaintState}，可携带规则 sanitizer。 */
    public static TaintHopOptions v2(CrossHopTaintState crossHopState, String sanitizerPattern) {
        if (crossHopState == null || crossHopState.isEmpty()) {
            if (crossHopState != null) {
                log.debug("TaintHopOptions.v2() 收到空 crossHopState，回退为链入口策略");
            }
            return v2ChainEntry(sanitizerPattern);
        }
        return new TaintHopOptions(true, crossHopState, sanitizerPattern);
    }

    /**
     * mid-chain 全参回退跳（V1 口径，等价原 hopOptions=null），但保留 sanitizer 判定
     * （B4：回退跳不再跳过净化拦截）。v2Mode=false 使源初始化仍走方案 1 全参污点。
     */
    public static TaintHopOptions v1Fallback(String sanitizerPattern) {
        return new TaintHopOptions(false, null, sanitizerPattern);
    }

    public boolean isChainEntryHop() {
        return v2Mode && crossHopState == null;
    }

    public CrossHopTaintState safeCrossHopState() {
        return crossHopState != null ? crossHopState : CrossHopTaintState.empty();
    }
}
