package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * 链融合模式设置（TODO-153/PR-D，DC5）——{@code ai.audit.chain-fusion-mode} 的唯一解析点。
 * <p>
 * 兼容映射：mode 未配置（空/空白）时按旧开关推导（{@code chain-contract-enabled=true} →
 * ENFORCE，否则 OFF）；非法值告警回退 OFF（宁可关闭不可误开）。旧开关保留但已 deprecated。
 * SHADOW 护栏：{@code shadow-max-defects-per-batch}（批内观察上限）、
 * {@code shadow-sample-rate}（0~1 采样，超限/未命中不记事件）。
 * 采用构造器注入 {@code @Value}（String/原始类型形态）——不构成
 * {@code @ConfigurationProperties} 布尔类，不触发 FeatureFlagsRegistryTest 治理
 * （文档登记见 contracts/feature-flags.md，随本 PR 同步）。
 */
@Slf4j
@Component
public class ChainFusionSettings {

    private final String modeRaw;
    private final boolean legacyEnabled;
    private final String enumSource;
    private final int shadowMaxDefects;
    private final double shadowSampleRate;

    public ChainFusionSettings(
            @Value("${ai.audit.chain-fusion-mode:}") String modeRaw,
            // String 承载：环境变量显式置空（AI_AUDIT_CHAIN_CONTRACT_ENABLED=）不得毒化布尔注入
            @Value("${ai.audit.chain-contract-enabled:}") String legacyEnabledRaw,
            @Value("${ai.audit.chain-enum-source:INJECT}") String enumSource,
            @Value("${ai.audit.chain-fusion.shadow-max-defects-per-batch:200}") int shadowMaxDefects,
            @Value("${ai.audit.chain-fusion.shadow-sample-rate:1.0}") double shadowSampleRate) {
        this.modeRaw = modeRaw;
        this.legacyEnabled = StringUtils.hasText(legacyEnabledRaw)
                && Boolean.parseBoolean(legacyEnabledRaw.trim());
        this.enumSource = enumSource;
        this.shadowMaxDefects = shadowMaxDefects;
        this.shadowSampleRate = shadowSampleRate;
    }

    /** 解析模式：显式值优先（大小写容错）；空按旧开关推导；非法值 warn 回退 OFF。 */
    public ChainFusionMode mode() {
        if (StringUtils.hasText(modeRaw)) {
            try {
                return ChainFusionMode.valueOf(modeRaw.trim().toUpperCase(java.util.Locale.ROOT));
            } catch (IllegalArgumentException e) {
                log.warn("ai.audit.chain-fusion-mode 非法值 [{}]，回退 OFF（宁可关闭不可误开）", modeRaw);
                return ChainFusionMode.OFF;
            }
        }
        return legacyEnabled ? ChainFusionMode.ENFORCE : ChainFusionMode.OFF;
    }

    /** ENFORCE 才注入/校验/repair/落 verdict（4 处早退的统一判据）。 */
    public boolean injectionEnabled() {
        return mode() == ChainFusionMode.ENFORCE;
    }

    /** SHADOW 或 ENFORCE 都执行枚举+对拍（SHADOW 只观察，ENFORCE 为期望集来源）。 */
    public boolean observeEnabled() {
        ChainFusionMode mode = mode();
        return mode == ChainFusionMode.SHADOW || mode == ChainFusionMode.ENFORCE;
    }

    public boolean shadow() {
        return mode() == ChainFusionMode.SHADOW;
    }

    public String enumSource() {
        return enumSource;
    }

    public int shadowMaxDefectsPerBatch() {
        return shadowMaxDefects;
    }

    public double shadowSampleRate() {
        return shadowSampleRate;
    }
}
