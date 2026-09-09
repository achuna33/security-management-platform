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

    @Test
    void transferToSinkIsOwnedByUploadRuleOnly() {
        // transferTo 上传链路由「文件上传漏洞检测」独占，写入规则不得再重复覆盖，
        // 否则同一条 transferTo 链产生两条语义相同的告警
        String transferTo = "org.springframework.web.multipart.MultipartFile.transferTo(java.io.File)";
        DefaultSastRuleCatalog.Definition upload = null;
        DefaultSastRuleCatalog.Definition write = null;
        for (DefaultSastRuleCatalog.Definition def : DefaultSastRuleCatalog.definitions()) {
            if ("文件上传漏洞检测".equals(def.getRuleName())) {
                upload = def;
            } else if ("任意文件写入检测".equals(def.getRuleName())) {
                write = def;
            }
        }
        assertTrue(upload != null && write != null);
        assertTrue(java.util.regex.Pattern.compile(upload.getMethodSinkPattern()).matcher(transferTo).matches(),
                "上传规则必须覆盖 transferTo");
        assertFalse(java.util.regex.Pattern.compile(write.getMethodSinkPattern()).matcher(transferTo).matches(),
                "写入规则不得重复覆盖 transferTo");
    }

    @Test
    void legacyWriteSinkRowIsRecognizedAsManagedDefault() {
        // 存量 DB 行若仍是含 transferTo 的宽 sink，必须被识别为托管默认，
        // 以便「初始化默认规则」时升级为收窄后的新版写入规则
        DefaultSastRuleCatalog.Definition write = DefaultSastRuleCatalog.findByName("任意文件写入检测");
        assertTrue(write != null);
        String legacySink = "(?:java\\.io\\.(?:FileOutputStream|FileWriter|PrintWriter|RandomAccessFile)\\.<init>"
                + "|java\\.nio\\.file\\.Files\\.(?:write|writeString|copy|move|newOutputStream|createFile|createDirectory)"
                + "|org\\.springframework\\.web\\.multipart\\.MultipartFile\\.transferTo).*";
        com.codeaudit.code_audit_backend.entity.SastRule legacyRow = write.newRule();
        legacyRow.setPattern(legacySink);
        legacyRow.setMethodSinkPattern(legacySink);
        assertTrue(DefaultSastRuleCatalog.isManagedDefault(legacyRow, write),
                "含 transferTo 的历史宽 sink 必须被识别为托管默认以便升级");
    }
}
