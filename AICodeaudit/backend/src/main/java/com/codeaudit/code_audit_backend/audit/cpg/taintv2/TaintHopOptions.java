package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import lombok.Value;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * 单跳污点分析选项。为 null 时 {@link com.codeaudit.code_audit_backend.audit.cpg.CPGFlowService} 保持方案 1 行为。
 */
@Value
public class TaintHopOptions {

    private static final Logger log = LoggerFactory.getLogger(TaintHopOptions.class);

    boolean v2Mode;
    /**
     * null 表示链上首跳（尚未有上一跳跨跳状态）。
     */
    CrossHopTaintState crossHopState;

    public static TaintHopOptions v1() {
        return null;
    }

    /** 链上第一个被分析的方法（无上一跳跨跳上下文）。 */
    public static TaintHopOptions v2ChainEntry() {
        return new TaintHopOptions(true, null);
    }

    /** 后续跳：携带上一跳 {@link CrossHopTaintState}。 */
    public static TaintHopOptions v2(CrossHopTaintState crossHopState) {
        if (crossHopState == null || crossHopState.isEmpty()) {
            if (crossHopState != null) {
                log.debug("TaintHopOptions.v2() 收到空 crossHopState，回退为链入口策略");
            }
            return v2ChainEntry();
        }
        return new TaintHopOptions(true, crossHopState);
    }

    public boolean isChainEntryHop() {
        return v2Mode && crossHopState == null;
    }

    public CrossHopTaintState safeCrossHopState() {
        return crossHopState != null ? crossHopState : CrossHopTaintState.empty();
    }
}
