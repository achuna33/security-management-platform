package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-T5 第三方前端产物豁免闸门：判定口径（minified 后缀 / 静态资源目录下的前端资源）
 * 与不误伤面（Java/PHP 服务端文件、SCA 组件名、项目自有源码）。
 */
class ThirdPartyAssetGateTest {

    @Test
    void minifiedAssetsAreExempt() {
        assertTrue(ThirdPartyAssetGate.isExempt("jeecg-module-demo/src/main/resources/static/bigscreen/template1/js/jquery.easyui.min.js"));
        assertTrue(ThirdPartyAssetGate.isExempt("static/echarts.min.mjs"));
        assertTrue(ThirdPartyAssetGate.isExempt("public/app.min.css"));
        assertTrue(ThirdPartyAssetGate.isExempt("web/pdf.min.map"));
    }

    @Test
    void staticDirFrontendAssetsAreExempt() {
        assertTrue(ThirdPartyAssetGate.isExempt("src/main/resources/static/bigscreen/template1/js/echarts.js"));
        assertTrue(ThirdPartyAssetGate.isExempt("public/assets/l10n.ts"));
        assertTrue(ThirdPartyAssetGate.isExempt("vendor/dep.js"));
        assertTrue(ThirdPartyAssetGate.isExempt("webjars/jquery/3.6.0/jquery.js"));
    }

    @Test
    void serverSideAndOwnSourcesAreNotExempt() {
        // 服务端源码（JeecgBoot 真实案例文件）
        assertFalse(ThirdPartyAssetGate.isExempt("jeecg-module-system/jeecg-system-biz/src/main/java/org/jeecg/modules/system/controller/SysAnnouncementSendController.java"));
        assertFalse(ThirdPartyAssetGate.isExempt("app/api/controller/Install.php"));
        // 项目自有前端源码（不在静态资源目录）
        assertFalse(ThirdPartyAssetGate.isExempt("src/main/webapp/js/own/module.js"));
        assertFalse(ThirdPartyAssetGate.isExempt("web/src/pageBubble.ts"));
        // SCA 组件名 / 空值
        assertFalse(ThirdPartyAssetGate.isExempt("junit:junit:4.12"));
        assertFalse(ThirdPartyAssetGate.isExempt(null));
        assertFalse(ThirdPartyAssetGate.isExempt(""));
        // static 目录下的非前端文件不豁免（理论上不会出现，保守不豁免）
        assertFalse(ThirdPartyAssetGate.isExempt("static/config.php"));
    }
}
