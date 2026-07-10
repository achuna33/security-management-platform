package com.codeaudit.code_audit_backend.gate;

import lombok.Data;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

@Data
public class GatePolicyConfig {

    private Integer maxCritical;
    private Integer maxHigh;
    private Integer maxMedium;
    private Integer maxLow;
    private List<String> blockSeverities;
    private List<String> allowedStatuses;
    private List<String> ignoreTypes;
    private Boolean requireHit;
    private String baselineRevision;

    /**
     * 新增代码审计模式：
     * <ul>
     *   <li>{@code full} — 全量（默认）</li>
     *   <li>{@code diff_added} — 仅统计相对基线新增的漏洞</li>
     *   <li>{@code diff_added_regressed} — 统计新增 + 回归漏洞</li>
     * </ul>
     */
    private String baselineMode;

    /**
     * 基线 diff 模式下，是否排除台账中已标记为误报/风险接受/忽略的指纹（回归项除外）。
     */
    private Boolean excludeSuppressedFromBaseline;

    /** 是否将组件漏洞纳入门禁统计 */
    private Boolean includeComponentVulns;
    private Integer maxComponentCritical;
    private Integer maxComponentHigh;
    private Integer maxComponentMedium;
    private Integer maxComponentLow;
    private List<String> componentBlockSeverities;
    private List<String> componentAllowedStatuses;
    /** 默认 high, medium — 对齐设计 §4.4.6 / 验收 11 */
    private List<String> componentMatchConfidences;
    /** 排除 resolution_confidence=low/unresolved 的组件 */
    private Boolean excludeLowResolutionConfidence;
    /** 门禁仅统计 reachable=true 的组件漏洞（需开启可达性分析） */
    private Boolean requireComponentReachable;

    public static GatePolicyConfig defaultPolicy() {
        GatePolicyConfig config = new GatePolicyConfig();
        config.setMaxCritical(0);
        config.setMaxHigh(0);
        config.setBlockSeverities(Arrays.asList("CRITICAL", "HIGH"));
        config.setAllowedStatuses(Arrays.asList("open", "confirmed"));
        config.setIgnoreTypes(new ArrayList<String>());
        config.setRequireHit(Boolean.FALSE);
        config.setIncludeComponentVulns(Boolean.FALSE);
        config.setComponentBlockSeverities(Arrays.asList("CRITICAL", "HIGH"));
        config.setComponentAllowedStatuses(Arrays.asList("open", "confirmed"));
        config.setComponentMatchConfidences(Arrays.asList("high", "medium"));
        config.setExcludeLowResolutionConfidence(Boolean.TRUE);
        return config;
    }
}
