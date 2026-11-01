package com.codeaudit.code_audit_backend.finding;

public final class FindingResolutionTypes {

    public static final String CODE_FIXED = "code_fixed";
    /** 处置三选（呈现设计 §4.4，巡检行主用但非巡检专属）：人工在入口层补齐控制后关闭。 */
    public static final String CONTROL_ADDED = "control_added";
    /** 处置三选：上游（网关/统一鉴权）已覆盖，提交证据后关闭。 */
    public static final String UPSTREAM_COVERED = "upstream_covered";
    /** 处置三选：风险接受（内部接口/业务豁免），带理由留痕。 */
    public static final String RISK_ACCEPTED = "risk_accepted";
    public static final String MANUAL_CLOSED = "manual_closed";
    public static final String PENDING_CODE_FIXED = "pending_code_fixed";
    public static final String ENGINE_SWITCH = "engine_switch";

    private FindingResolutionTypes() {
    }
}
