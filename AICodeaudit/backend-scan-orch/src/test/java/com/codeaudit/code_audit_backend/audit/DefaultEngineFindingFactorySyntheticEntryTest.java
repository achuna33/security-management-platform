package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.analysis.EvidenceStep;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintFindingKeys;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 框架模型合成入口节点混进行数据时的落库口径（2026-11-27 靶场项目 239 漏报复盘）。
 *
 * <p>合成节点不是可分析的方法：查表键与证据路径都以真实入口为链首，与污点引擎剥离合成链首后
 * 记录的 vulnKey 对得上。此前查表键取自行首合成节点（类名/行号为空，方法名是节点 Map 的兜底名
 * {@code Method 21167}），证据步骤里还多出一个假 SOURCE。</p>
 */
class DefaultEngineFindingFactorySyntheticEntryTest {

    private static final String SYNTHETIC_ENTRY = "framework:java-framework-models:jfinal-controller";
    private static final String PING = "com.example.opstoolkit.web.ToolsController.ping(Ljava/lang/String;)";
    private static final String EXEC = "java.lang.Runtime.exec(Ljava/lang/Object;)";
    private static final String CONTROLLER_CLASS = "com.example.opstoolkit.web.ToolsController";
    private static final String CONTROLLER_FILE = "src/main/java/com/example/opstoolkit/web/ToolsController.java";

    @Test
    void syntheticEntryHeadIsDroppedFromLookupKeysAndEvidence() {
        Map<String, Object> row = chainRow(syntheticEntryNode(), pingNode(), execNode(24));

        // 落库侧的候选键：首键按文件、次键按类名；次键正是污点引擎按链首 className/name/line 记录结论用的那把
        assertEquals(Arrays.asList(
                        TaintFindingKeys.vulnKey(CONTROLLER_FILE, "ping", "22"),
                        TaintFindingKeys.vulnKey(CONTROLLER_CLASS, "ping", "22")),
                DefaultEngineFindingFactory.legacyTaintLookupKeys(row));

        UnifiedFinding finding = DefaultEngineFindingFactory.createWithVerdict(
                239L, 704L, "INTERNAL_FAST", null, null, "java.lang.Runtime.exec.*", row,
                FindingVerdict.PROVEN, null, false, 0.95d);

        assertEquals(2, finding.getEvidence().size(), "证据只有真实入口与 sink 两步");
        EvidenceStep source = finding.getEvidence().get(0);
        assertEquals("SOURCE", source.getRole());
        assertEquals(PING, source.getLogicalId());
        for (EvidenceStep step : finding.getEvidence()) {
            assertFalse(String.valueOf(step.getLogicalId()).startsWith("framework:"),
                    "证据步骤不得出现合成节点: " + step.getLogicalId());
        }
        // 主位置：sink 无自有文件行号 → 合成到调用方文件 + CALLS 边行号
        //（与事故中证据记录的 ToolsController:24 / ping 一致）
        assertEquals(CONTROLLER_FILE, finding.getFile());
        assertEquals(Integer.valueOf(24), finding.getLine());
        assertEquals("ping", finding.getMethodName());
    }

    @Test
    void withoutCallSiteLineThePrimaryLocationFallsBackToTheRealEntry() {
        Map<String, Object> row = chainRow(syntheticEntryNode(), pingNode(), execNode(null));

        UnifiedFinding finding = DefaultEngineFindingFactory.createWithVerdict(
                239L, 704L, "INTERNAL_FAST", null, null, "java.lang.Runtime.exec.*", row,
                FindingVerdict.CANDIDATE, null, false, null);

        // 修复前回退到行首合成节点（文件/行号皆空）
        assertEquals(CONTROLLER_FILE, finding.getFile());
        assertEquals(Integer.valueOf(22), finding.getLine());
        assertEquals("ping", finding.getMethodName());
    }

    /** 整行只有合成节点：没有可落的位置，沿用"调用链未包含可解析的方法节点"的既有契约。 */
    @Test
    void rowMadeOnlyOfSyntheticEntryIsNotPersistable() {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", "a");
        row.put("a", syntheticEntryNode());

        assertTrue(DefaultEngineFindingFactory.legacyTaintLookupKeys(row).isEmpty());
        assertThrows(IllegalArgumentException.class, () -> DefaultEngineFindingFactory.createWithVerdict(
                239L, 704L, "INTERNAL_FAST", null, null, ".*", row,
                FindingVerdict.CANDIDATE, null, false, null));
    }

    private static Map<String, Object> chainRow(Map<String, Object> a,
                                                Map<String, Object> b,
                                                Map<String, Object> c) {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("a", a);
        row.put("b", b);
        row.put("c", c);
        row.put("relationship", "a->b->c");
        return row;
    }

    /** 按 {@code Neo4jRowMapper.toMethodNodeMap} 的产物形态构造：合成节点缺 name 时兜底为 "Method <id>"。 */
    private static Map<String, Object> syntheticEntryNode() {
        Map<String, Object> properties = new HashMap<String, Object>();
        properties.put("id", SYNTHETIC_ENTRY);
        properties.put("logicalId", SYNTHETIC_ENTRY);
        properties.put("projectId", 239);
        properties.put("synthetic", Boolean.TRUE);
        properties.put("name", "Method 21167");

        Map<String, Object> node = new HashMap<String, Object>();
        node.put("id", "21167");
        node.put("name", "Method 21167");
        node.put("properties", properties);
        return node;
    }

    private static Map<String, Object> pingNode() {
        Map<String, Object> properties = new HashMap<String, Object>();
        properties.put("name", "ping");
        properties.put("className", CONTROLLER_CLASS);
        properties.put("file", CONTROLLER_FILE);
        properties.put("line", "22");
        properties.put("logicalId", PING);
        return nodeMap("239", properties);
    }

    private static Map<String, Object> execNode(Integer callSiteLine) {
        Map<String, Object> properties = new HashMap<String, Object>();
        properties.put("name", "exec");
        properties.put("className", "java.lang.Runtime");
        properties.put("logicalId", EXEC);
        if (callSiteLine != null) {
            properties.put("callSiteLine", callSiteLine);
        }
        return nodeMap("239", properties);
    }

    private static Map<String, Object> nodeMap(String nodeId, Map<String, Object> properties) {
        Map<String, Object> node = new HashMap<String, Object>();
        node.put("id", nodeId);
        node.put("name", properties.get("name"));
        node.put("properties", properties);
        return node;
    }
}
