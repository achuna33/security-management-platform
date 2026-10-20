package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-153/PR-D：链融合模式解析——显式值优先（大小写容错）/空按旧开关推导/非法回退 OFF。
 */
class ChainFusionSettingsTest {

    private static ChainFusionSettings settings(String modeRaw, boolean legacyEnabled) {
        return settings(modeRaw, Boolean.toString(legacyEnabled));
    }

    private static ChainFusionSettings settings(String modeRaw, String legacyEnabledRaw) {
        return new ChainFusionSettings(modeRaw, legacyEnabledRaw, "INJECT", 200, 1.0);
    }

    @Test
    void 部署容错_旧开关环境变量显式置空不炸_按未配置处理() {
        assertEquals(ChainFusionMode.OFF, settings("", "").mode(),
                "空串 legacy（AI_AUDIT_CHAIN_CONTRACT_ENABLED= 显式置空）按未配置→OFF");
        assertEquals(ChainFusionMode.OFF, settings(null, "   ").mode());
        assertEquals(ChainFusionMode.ENFORCE, settings("", "true").mode(), "非空仍正常解析");
    }

    @Test
    void 显式SHADOW_只观测不注入() {
        ChainFusionSettings settings = settings("SHADOW", true);
        assertEquals(ChainFusionMode.SHADOW, settings.mode());
        assertFalse(settings.injectionEnabled(), "SHADOW 不注入/不校验/不 repair");
        assertTrue(settings.observeEnabled(), "SHADOW 观察启用（枚举+对拍）");
        assertTrue(settings.shadow());
        assertEquals(200, settings.shadowMaxDefectsPerBatch());
        assertEquals(1.0, settings.shadowSampleRate(), 0.0001);
    }

    @Test
    void 显式OFF_压过旧开关true() {
        ChainFusionSettings settings = settings("OFF", true);
        assertEquals(ChainFusionMode.OFF, settings.mode(), "显式值优先（kill switch 语义）");
        assertFalse(settings.injectionEnabled());
        assertFalse(settings.observeEnabled());
    }

    @Test
    void 兼容映射_空mode按旧开关推导() {
        assertEquals(ChainFusionMode.ENFORCE, settings("", true).mode(),
                "空 + chain-contract-enabled=true → ENFORCE（旧行为等价）");
        assertEquals(ChainFusionMode.OFF, settings(null, false).mode());
        assertEquals(ChainFusionMode.ENFORCE, settings("   ", true).mode(),
                "空白视同未配置（按旧开关推导）");
    }

    @Test
    void 非法值_告警回退OFF_宁可关闭不可误开() {
        assertEquals(ChainFusionMode.OFF, settings("Yolo", false).mode());
        assertEquals(ChainFusionMode.OFF, settings("ENFORSE", false).mode());
    }

    @Test
    void 大小写与空白容错() {
        assertEquals(ChainFusionMode.SHADOW, settings(" shadow ", false).mode());
        assertEquals(ChainFusionMode.ENFORCE, settings("Enforce", false).mode());
    }
}
