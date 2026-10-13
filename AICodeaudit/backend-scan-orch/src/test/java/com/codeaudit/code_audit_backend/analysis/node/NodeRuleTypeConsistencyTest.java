package com.codeaudit.code_audit_backend.analysis.node;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.util.VulnerabilityTypeCatalog;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * T1/T2 契约：JS 规则类型码与权威目录的一致性（五处硬编码防漂移的前两道闸：
 * 种子目录与 Catalog；pipeline.js ruleType()/前端字典由同口径人工同步，此处校验 Java 侧），
 * 以及落库门槛——minified 产物路径兜底丢弃、DOM_XSS 仅 PROVEN 进台账。
 */
class NodeRuleTypeConsistencyTest {

    @Test
    void nodeRuleTypesAreCanonicalCatalogCodes() {
        Set<String> duplicated = new HashSet<>();
        for (String[] rule : NodeSastRuleConfigMigration.NODE_RULES) {
            String ruleName = rule[0];
            String type = rule[3];
            assertTrue(VulnerabilityTypeCatalog.displayNames().containsKey(type),
                    "规则 " + ruleName + " 的类型码 " + type + " 必须在权威目录 VulnerabilityTypeCatalog 注册");
            assertFalse(duplicated.add(ruleName) == false, "规则名重复: " + ruleName);
        }
    }

    @Test
    void codeExecutionRuleNowMapsToDomXss() {
        // T2 归类修正：客户端 eval/Function 主场景是 DOM XSS（vm.* 直击在 worker finding 层单独标 CODE_EXECUTION）
        for (String[] rule : NodeSastRuleConfigMigration.NODE_RULES) {
            if ("js-code-execution".equals(rule[0])) {
                assertTrue("DOM_XSS".equals(rule[3]), "js-code-execution 应映射 DOM_XSS，实际 " + rule[3]);
                assertTrue("medium".equals(rule[1]), "客户端脚本注入降为 medium，实际 " + rule[1]);
                return;
            }
        }
        throw new AssertionError("NODE_RULES 缺少 js-code-execution 规则");
    }

    @Test
    void minifiedJsFindingsAreDroppedAtPersistence() {
        assertFalse(NodeFindingPersistenceService.persistVulnerabilityRow(finding("x.min.js", "NOSQL_INJECTION", FindingVerdict.PROVEN)),
                "min.js 路径无条件丢弃（T1 兜底）");
        assertFalse(NodeFindingPersistenceService.persistVulnerabilityRow(finding("static/bigscreen/echarts.min.mjs", "COMMAND_INJECTION", FindingVerdict.PROVEN)),
                ".min.mjs 同样丢弃");
    }

    @Test
    void domXssRequiresProvenVerdict() {
        assertFalse(NodeFindingPersistenceService.persistVulnerabilityRow(finding("src/page.js", "DOM_XSS", FindingVerdict.CANDIDATE)),
                "DOM_XSS 候选级证据不进台账（T2 门槛）");
        assertTrue(NodeFindingPersistenceService.persistVulnerabilityRow(finding("src/page.js", "DOM_XSS", FindingVerdict.PROVEN)),
                "DOM_XSS PROVEN 进台账");
        // 其他类型不受新门槛影响
        assertTrue(NodeFindingPersistenceService.persistVulnerabilityRow(finding("src/cmd.js", "COMMAND_INJECTION", FindingVerdict.CANDIDATE)),
                "命令注入 CANDIDATE 维持原口径（PROVEN/CANDIDATE 均落）");
    }

    private static UnifiedFinding finding(String file, String type, FindingVerdict verdict) {
        UnifiedFinding f = new UnifiedFinding();
        f.setFile(file);
        f.setType(type);
        f.setProofStatus(verdict);
        return f;
    }
}
