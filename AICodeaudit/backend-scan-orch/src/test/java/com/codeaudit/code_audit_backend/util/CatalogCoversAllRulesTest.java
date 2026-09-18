package com.codeaudit.code_audit_backend.util;

import com.codeaudit.code_audit_backend.analysis.csharp.CsharpSastRuleConfigMigration;
import com.codeaudit.code_audit_backend.analysis.node.NodeSastRuleConfigMigration;
import com.codeaudit.code_audit_backend.analysis.php.PhpSastRuleConfigMigration;
import com.codeaudit.code_audit_backend.analysis.rule.DefaultSastRuleCatalog;
import com.codeaudit.code_audit_backend.analysis.rule.GoDeepRuleCatalog;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

class CatalogCoversAllRulesTest {

    @Test
    void everyManagedRuleTypeIsInCatalog() {
        List<String> missing = new ArrayList<String>();
        for (DefaultSastRuleCatalog.Definition definition : DefaultSastRuleCatalog.definitions()) {
            recordIfMissing(missing, "java:" + definition.getRuleName(), definition.getRuleType());
        }
        for (GoDeepRuleCatalog.Definition definition : GoDeepRuleCatalog.definitions()) {
            recordIfMissing(missing, "go:" + definition.getRuleName(), definition.getRuleType());
        }
        recordSeeds(missing, "php", PhpSastRuleConfigMigration.PHP_RULES);
        recordSeeds(missing, "js", NodeSastRuleConfigMigration.NODE_RULES);
        recordSeeds(missing, "csharp", CsharpSastRuleConfigMigration.CSHARP_RULES);
        assertTrue(missing.isEmpty(), "规则类型未收录进 VulnerabilityTypeCatalog: " + missing);
    }

    private static void recordSeeds(List<String> missing, String language, List<String[]> rules) {
        for (String[] rule : rules) {
            recordIfMissing(missing, language + ":" + rule[0], rule[3]);
        }
    }

    private static void recordIfMissing(List<String> missing, String owner, String ruleType) {
        if (!VulnerabilityTypeCatalog.isKnown(ruleType)) {
            missing.add(owner + "=" + ruleType);
        }
    }
}
