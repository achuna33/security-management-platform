package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.service.ComponentIgnoreRuleService;
import com.codeaudit.code_audit_backend.utils.archive.ComponentIgnoreMatcher;

/**
 * 组件忽略名单豁免闸门：命中组件代码内的存量/重审 SAST 命中不派发 LLM，
 * 直接以豁免码落 skipped 终态；组件版本风险仍由 SCA 组件扫描报告。
 * 与 {@link ThirdPartyAssetGate}（前端产物）并列，覆盖后端依赖 jar 与 node_modules/vendor 代码。
 */
public final class ComponentIgnoreGate {

    public static final String EXEMPT_CODE = "COMPONENT_IGNORE_EXEMPT";
    public static final String EXEMPT_MESSAGE =
            "组件忽略名单：该命中位于忽略组件的代码内，SAST/AI 分析已跳过；组件版本风险见 SCA 组件扫描。";

    private final ComponentIgnoreMatcher matcher;

    private ComponentIgnoreGate(ComponentIgnoreMatcher matcher) {
        this.matcher = matcher;
    }

    public static ComponentIgnoreGate empty() {
        return new ComponentIgnoreGate(ComponentIgnoreMatcher.empty());
    }

    /** 名单由编排批次开始时查询一次（服务缺失/加载失败降级为空名单）。 */
    public static ComponentIgnoreGate load(ComponentIgnoreRuleService service) {
        if (service == null) {
            return empty();
        }
        try {
            return new ComponentIgnoreGate(
                    ComponentIgnoreMatcher.fromRules(service.findEnabledEntries()));
        } catch (Exception ex) {
            return empty();
        }
    }

    public boolean isExempt(String file) {
        return matcher.matches(file);
    }

    public boolean isEmpty() {
        return matcher.isEmpty();
    }
}
