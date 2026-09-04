package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.analysis.rule.DefaultSastRuleCatalog;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * rule_type 漂移判定回归 —— 对应 tmall 重扫核验发现的跨规则指纹碰撞：
 * 「任意文件写入检测」DB rule_type 被错置为「任意文件上传漏洞」，
 * 与上传规则命中同一条 transferTo 链时指纹完全一致，被运行内去重吞掉。
 */
class SastRuleTypeDriftTest {

    @Test
    void textDriftedComparesTrimmedContent() {
        assertFalse(SastRuleJavaDeepConfigMigration.textDrifted("A", "A"));
        assertFalse(SastRuleJavaDeepConfigMigration.textDrifted("A", " A "));
        assertTrue(SastRuleJavaDeepConfigMigration.textDrifted("ARBITRARY_FILE_WRITE", "任意文件上传漏洞"));
        assertTrue(SastRuleJavaDeepConfigMigration.textDrifted("A", null));
        assertTrue(SastRuleJavaDeepConfigMigration.textDrifted(null, "A"));
        assertFalse(SastRuleJavaDeepConfigMigration.textDrifted(null, null));
    }

    @Test
    void writeRuleDefaultTypeIsArbitraryFileWrite() {
        // 守护默认目录：任意文件写入检测的 ruleType 必须区别于上传规则，
        // 否则同类 type + 同一条链会在 finding 指纹上跨规则碰撞
        boolean found = false;
        for (DefaultSastRuleCatalog.Definition def : DefaultSastRuleCatalog.definitions()) {
            if ("任意文件写入检测".equals(def.getRuleName())) {
                found = true;
                assertEquals("ARBITRARY_FILE_WRITE", def.newRule().getRuleType());
            }
        }
        assertTrue(found, "默认目录必须包含任意文件写入检测");
    }
}
