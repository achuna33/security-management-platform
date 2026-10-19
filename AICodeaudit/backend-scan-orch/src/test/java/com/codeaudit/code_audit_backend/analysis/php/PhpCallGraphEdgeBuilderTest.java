package com.codeaudit.code_audit_backend.analysis.php;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * M-R2a：三类 CALLS 边与扇出溢出合成节点。
 */
class PhpCallGraphEdgeBuilderTest {

    @Test
    void singleTarget_writesPrimaryEdgeOnly() {
        PhpFactsIndex index = indexWithCall(
                "php:app/A.php#caller",
                "php:app/B.php#callee",
                null,
                "app/A.php");

        PhpCallGraphEdgeBuilder.Result result = PhpCallGraphEdgeBuilder.build(index);

        assertEquals(0, result.extraNodes.size());
        assertEquals(1, result.edges.size());
        Map<String, Object> edge = result.edges.get(0);
        assertEquals(Boolean.TRUE, edge.get("primary"));
        assertEquals(1, edge.get("targetsCount"));
        assertFalse(edge.containsKey("polymorphic"));
        assertFalse(edge.containsKey("aggregated"));
        assertFalse(edge.containsKey("argumentMap"));
    }

    @Test
    void twoToTwentyTargets_writesPrimaryPlusAlternates() {
        List<String> alts = new ArrayList<String>();
        for (int i = 1; i <= 4; i++) {
            alts.add("php:app/I.php#impl" + i);
        }
        PhpFactsIndex index = indexWithCall(
                "php:app/A.php#caller",
                "php:app/I.php#impl0",
                alts,
                "app/A.php");

        PhpCallGraphEdgeBuilder.Result result = PhpCallGraphEdgeBuilder.build(index);

        assertEquals(0, result.extraNodes.size());
        assertEquals(5, result.edges.size());
        Map<String, Object> primary = result.edges.get(0);
        assertEquals(Boolean.TRUE, primary.get("primary"));
        assertEquals(5, primary.get("targetsCount"));
        assertFalse(primary.containsKey("polymorphic"));

        for (int i = 1; i < 5; i++) {
            Map<String, Object> alt = result.edges.get(i);
            assertEquals(Boolean.FALSE, alt.get("primary"));
            assertEquals(Boolean.TRUE, alt.get("polymorphic"));
            assertEquals(5, alt.get("targetsCount"));
            assertFalse(alt.containsKey("aggregated"));
        }
    }

    @Test
    void moreThanTwentyTargets_expandsTwentyPlusOverflowEdge() {
        List<String> alts = new ArrayList<String>();
        for (int i = 1; i <= 25; i++) {
            alts.add(String.format("php:app/I.php#impl%02d", i));
        }
        String caller = "php:app/Ctrl.php#handle";
        PhpFactsIndex index = indexWithCall(caller, "php:app/I.php#impl00", alts, "app/Ctrl.php");

        PhpCallGraphEdgeBuilder.Result result = PhpCallGraphEdgeBuilder.build(index);

        assertEquals(1, result.extraNodes.size());
        assertEquals(21, result.edges.size()); // 20 real + 1 aggregated

        Map<String, Object> overflowNode = result.extraNodes.get(0);
        String expectedOverflowId = PhpCallGraphEdgeBuilder.overflowLogicalId(caller, 20);
        assertEquals(expectedOverflowId, overflowNode.get("logicalId"));
        assertEquals("app/Ctrl.php", overflowNode.get("file"));
        assertEquals(Boolean.TRUE, overflowNode.get("synthetic"));
        assertEquals("多态溢出 (6)", overflowNode.get("name")); // 26 - 20

        int realEdges = 0;
        Map<String, Object> aggregated = null;
        for (Map<String, Object> edge : result.edges) {
            if (Boolean.TRUE.equals(edge.get("aggregated"))) {
                aggregated = edge;
            } else {
                realEdges++;
            }
            assertEquals(26, edge.get("targetsCount"));
            assertFalse(edge.containsKey("argumentMap"));
        }
        assertEquals(20, realEdges);
        assertNotNull(aggregated);
        assertEquals(Boolean.TRUE, aggregated.get("aggregated"));
        assertEquals(Boolean.FALSE, aggregated.get("primary"));
        assertEquals(Boolean.TRUE, aggregated.get("polymorphic"));
        assertEquals(expectedOverflowId, aggregated.get("calleeId"));

        @SuppressWarnings("unchecked")
        List<String> sample = (List<String>) aggregated.get("targetsSample");
        assertEquals(6, sample.size());
        for (int i = 0; i < 20; i++) {
            String expanded = (String) result.edges.get(i).get("calleeId");
            assertFalse(sample.contains(expanded), "targetsSample must not include expanded ids");
        }
    }

    @Test
    void duplicateAlternateOfPrimary_isDeduped() {
        List<String> alts = new ArrayList<String>();
        alts.add("php:app/B.php#same");
        alts.add("php:app/B.php#other");
        PhpFactsIndex index = indexWithCall(
                "php:app/A.php#c",
                "php:app/B.php#same",
                alts,
                "app/A.php");

        PhpCallGraphEdgeBuilder.Result result = PhpCallGraphEdgeBuilder.build(index);
        assertEquals(2, result.edges.size());
        assertEquals(2, result.edges.get(0).get("targetsCount"));
    }

    @Test
    void fileFromLogicalId_parsesPhpPrefix() {
        assertEquals("app/A.php", PhpCallGraphEdgeBuilder.fileFromLogicalId("php:app/A.php#foo"));
        assertEquals("", PhpCallGraphEdgeBuilder.fileFromLogicalId("not-php"));
        assertEquals("", PhpCallGraphEdgeBuilder.fileFromLogicalId(null));
        assertEquals("", PhpCallGraphEdgeBuilder.fileFromLogicalId("php:"));
    }


    @Test
    void unresolvedCallee_becomesSyntheticNodeEdgeInsteadOfDrop() {
        // TODO-143：caller 已知、callee 未解析的调用此前静默丢弃——现保留为合成节点边
        Map<String, Object> call = new HashMap<String, Object>();
        call.put("callerLogicalId", "php:app/A.php#caller");
        call.put("kind", "dynamic");
        call.put("line", 33);
        Map<String, Object> symbol = new HashMap<String, Object>();
        symbol.put("logicalId", "php:app/A.php#caller");
        symbol.put("file", "app/A.php");
        symbol.put("name", "caller");
        symbol.put("kind", "method");
        PhpFactsIndex index = PhpFactsIndex.builder()
                .framework("LARAVEL")
                .callableSymbols(java.util.Collections.singletonList(symbol))
                .resolvedCalls(new ArrayList<Map<String, Object>>())
                .allCalls(java.util.Collections.singletonList(call))
                .build();

        PhpCallGraphEdgeBuilder.Result result = PhpCallGraphEdgeBuilder.build(index);

        assertEquals(1, result.extraNodes.size(), "未解析调用应产合成节点");
        assertEquals(1, result.edges.size(), "未解析调用应保留为边");
        Map<String, Object> node = result.extraNodes.get(0);
        assertEquals(Boolean.TRUE, node.get("synthetic"));
        assertTrue(String.valueOf(node.get("logicalId")).startsWith("php:unresolved:php:app/A.php#caller#33"),
                "合成节点逻辑键应带调用点定位: " + node.get("logicalId"));
        Map<String, Object> edge = result.edges.get(0);
        assertEquals("php:app/A.php#caller", edge.get("callerId"));
        assertEquals("LOW", edge.get("confidence"));
    }

    private static PhpFactsIndex indexWithCall(String caller, String callee,
                                               List<String> alternates, String callerFile) {
        Map<String, Object> call = new HashMap<String, Object>();
        call.put("callerLogicalId", caller);
        call.put("calleeLogicalId", callee);
        call.put("kind", "instance");
        call.put("line", 20);
        call.put("confidence", "HIGH");
        if (alternates != null) {
            call.put("alternateCallees", alternates);
            call.put("polymorphic", true);
        }

        Map<String, Object> symbol = new HashMap<String, Object>();
        symbol.put("logicalId", caller);
        symbol.put("file", callerFile);
        symbol.put("name", "caller");
        symbol.put("kind", "method");

        return PhpFactsIndex.builder()
                .framework("LARAVEL")
                .callableSymbols(java.util.Collections.singletonList(symbol))
                .resolvedCalls(java.util.Collections.singletonList(call))
                .build();
    }
}
