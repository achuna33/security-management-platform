package com.codeaudit.code_audit_backend.audit.ai;

import java.util.Locale;

/**
 * TODO-T5 第三方前端产物豁免闸门：minified 产物与静态资源目录下的前端库不适用污点审计
 * （原型：JeecgBoot 大屏模板 jquery.easyui.min.js 产生 128 条无效候选）。
 * 扫描层（node worker 静态目录排除）是第一道防线，本闸门是编排层纵深防御——
 * 兜住存量命中与其他引擎漏网目标，豁免目标不派发 LLM，直接以豁免码落 skipped。
 */
public final class ThirdPartyAssetGate {

    /** 豁免码：写入 vulnerability_audit_paths.last_error_code，聚合层据此不触发人工复核。 */
    public static final String EXEMPT_CODE = "THIRD_PARTY_LIB_EXEMPT";
    public static final String EXEMPT_MESSAGE =
            "第三方前端库豁免：污点审计不适用于 minified/静态资源产物；组件版本风险见组件扫描。";

    private static final String[] STATIC_DIR_SEGMENTS = {
            "static/", "public/", "webjars/", "node_modules/", "vendor/", "assets/"};

    private ThirdPartyAssetGate() {
    }

    /**
     * 是否豁免：minified 产物后缀无条件豁免；静态资源目录下的 js/css/ts 豁免。
     * SCA 组件漏洞（file 为组件名非路径）不命中任何规则，不受影响。
     */
    public static boolean isExempt(String file) {
        if (file == null || file.trim().isEmpty()) {
            return false;
        }
        String normalized = file.trim().replace('\\', '/').toLowerCase(Locale.ROOT);
        if (normalized.endsWith(".min.js") || normalized.endsWith(".min.css")
                || normalized.endsWith(".min.mjs") || normalized.endsWith(".min.cjs")
                || normalized.endsWith(".min.ts") || normalized.endsWith(".min.map")) {
            return true;
        }
        boolean frontAsset = normalized.endsWith(".js") || normalized.endsWith(".css")
                || normalized.endsWith(".ts") || normalized.endsWith(".mjs");
        if (!frontAsset) {
            return false;
        }
        for (String segment : STATIC_DIR_SEGMENTS) {
            if (normalized.contains("/" + segment) || normalized.startsWith(segment)) {
                return true;
            }
        }
        return false;
    }
}
