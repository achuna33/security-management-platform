package com.codeaudit.code_audit_backend.neo4j.service;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CallGraphProjectAccumulatorTest {

    @Test
    void merge_deduplicatesNodesAndRelationships() {
        CallGraphProjectAccumulator acc = new CallGraphProjectAccumulator();

        Map<String, Object> node = new HashMap<String, Object>();
        node.put("id", "1\u001fcom.foo.Bar.baz()V");
        Map<String, Object> rel = new HashMap<String, Object>();
        rel.put("callerId", "1\u001fcom.foo.Bar.baz()V");
        rel.put("calleeId", "1\u001fjava.lang.String.length()I");
        rel.put("sources", Collections.singletonList("SOURCE"));

        CallGraphFilePayload p1 = new CallGraphFilePayload(
                "a.java", "com.foo.Bar", Collections.singletonList(node), Collections.singletonList(rel));
        CallGraphFilePayload p2 = new CallGraphFilePayload(
                "b.java", "com.foo.Bar", Collections.singletonList(node), Collections.singletonList(rel));

        acc.merge(p1);
        acc.merge(p2);

        assertEquals(1, acc.getNodeCount());
        assertEquals(1, acc.getRelationshipCount());
    }

    @Test
    void merge_keepsRelationshipSourcesWhenDuplicateEdgeComesFromSourceAndBytecode() {
        CallGraphProjectAccumulator acc = new CallGraphProjectAccumulator();

        Map<String, Object> sourceRel = relationship("caller", "callee", "SOURCE");
        Map<String, Object> bytecodeRel = relationship("caller", "callee", "BYTECODE");

        acc.merge(new CallGraphFilePayload("Foo.java", "Foo",
                Collections.<Map<String, Object>>emptyList(), Collections.singletonList(sourceRel)));
        acc.merge(new CallGraphFilePayload("Foo.class", "Foo",
                Collections.<Map<String, Object>>emptyList(), Collections.singletonList(bytecodeRel)));

        List<Map<String, Object>> relationships = acc.getRelationshipsList();
        assertEquals(1, relationships.size());
        assertEquals(Arrays.asList("SOURCE", "BYTECODE"), relationships.get(0).get("sources"));
    }

    @Test
    void merge_canonicalizesRelationshipSourcesWhenMergeOrderDiffers() {
        CallGraphProjectAccumulator acc = new CallGraphProjectAccumulator();

        acc.merge(new CallGraphFilePayload("Foo.class", "Foo",
                Collections.<Map<String, Object>>emptyList(),
                Collections.singletonList(relationship("caller", "callee", "BYTECODE"))));
        acc.merge(new CallGraphFilePayload("Foo.java", "Foo",
                Collections.<Map<String, Object>>emptyList(),
                Collections.singletonList(relationship("caller", "callee", "SOURCE"))));

        List<Map<String, Object>> relationships = acc.getRelationshipsList();
        assertEquals(Arrays.asList("SOURCE", "BYTECODE"), relationships.get(0).get("sources"));
    }

    @Test
    void gettersReturnStableNeo4jWriteOrder() {
        CallGraphProjectAccumulator acc = new CallGraphProjectAccumulator();

        acc.merge(new CallGraphFilePayload("Foo.java", "Foo",
                Arrays.asList(node("node-c"), node("node-a"), node("node-b")),
                Arrays.asList(
                        relationship("caller-b", "callee-a", "SOURCE"),
                        relationship("caller-a", "callee-z", "SOURCE"),
                        relationship("caller-a", "callee-a", "SOURCE"))));

        List<Map<String, Object>> nodes = acc.getMethodNodesList();
        assertEquals("node-a", nodes.get(0).get("id"));
        assertEquals("node-b", nodes.get(1).get("id"));
        assertEquals("node-c", nodes.get(2).get("id"));

        List<Map<String, Object>> relationships = acc.getRelationshipsList();
        assertEquals("caller-a->callee-a", edgeKey(relationships.get(0)));
        assertEquals("caller-a->callee-z", edgeKey(relationships.get(1)));
        assertEquals("caller-b->callee-a", edgeKey(relationships.get(2)));
    }

    @Test
    void getMethodIdsForClassPrefixIncludesInnerClasses() {
        CallGraphProjectAccumulator acc = new CallGraphProjectAccumulator();

        Map<String, Object> outer = new HashMap<String, Object>();
        outer.put("id", "1\u001fcom.foo.Bar.run()V");
        outer.put("className", "com.foo.Bar");
        Map<String, Object> inner = new HashMap<String, Object>();
        inner.put("id", "1\u001fcom.foo.Bar$Inner.work()V");
        inner.put("className", "com.foo.Bar$Inner");

        acc.merge(new CallGraphFilePayload("Bar.java", "com.foo.Bar",
                java.util.Arrays.asList(outer, inner), Collections.<Map<String, Object>>emptyList()));

        java.util.Set<String> ids = acc.getMethodIdsForClassPrefix("com.foo.Bar");
        assertEquals(2, ids.size());
        assertTrue(ids.contains("1\u001fcom.foo.Bar.run()V"));
        assertTrue(ids.contains("1\u001fcom.foo.Bar$Inner.work()V"));
    }

    @Test
    void mergeSharesOneStringInstanceAcrossNodeIdAndEdgeEndpoints() {
        CallGraphProjectAccumulator acc = new CallGraphProjectAccumulator();

        // 上游各自独立构造：内容相同、引用不同（真实解析中就是这样产生的）
        String nodeId = new String("1\u001fcom.foo.Bar.baz()V");
        String callerId = new String("1\u001fcom.foo.Bar.baz()V");
        String calleeId = new String("1\u001fcom.foo.Bar.baz()V");

        Map<String, Object> node = new HashMap<String, Object>();
        node.put("id", nodeId);
        node.put("className", new String("com.foo.Bar"));

        Map<String, Object> rel = new HashMap<String, Object>();
        rel.put("callerId", callerId);
        rel.put("calleeId", calleeId);

        acc.merge(new CallGraphFilePayload("Bar.java", "com.foo.Bar",
                Collections.singletonList(node), Collections.singletonList(rel)));

        Object storedNodeId = acc.getMethodNodesList().get(0).get("id");
        Map<String, Object> storedRel = acc.getRelationshipsList().get(0);

        assertSame(storedNodeId, storedRel.get("callerId"), "节点 id 与 callerId 应共享同一实例");
        assertSame(storedNodeId, storedRel.get("calleeId"), "节点 id 与 calleeId 应共享同一实例");

        // 关键：内容必须一字不差
        assertEquals("1\u001fcom.foo.Bar.baz()V", storedNodeId);
        assertEquals("1\u001fcom.foo.Bar.baz()V", storedRel.get("callerId"));
        assertEquals("com.foo.Bar", acc.getMethodNodesList().get(0).get("className"));
    }

    @Test
    void mergeDeduplicatesEdgesRegardlessOfStringIdentity() {
        CallGraphProjectAccumulator acc = new CallGraphProjectAccumulator();

        acc.merge(new CallGraphFilePayload("Foo.java", "Foo",
                Collections.<Map<String, Object>>emptyList(),
                Collections.singletonList(relationship(new String("caller"), new String("callee"), "SOURCE"))));
        acc.merge(new CallGraphFilePayload("Foo.class", "Foo",
                Collections.<Map<String, Object>>emptyList(),
                Collections.singletonList(relationship(new String("caller"), new String("callee"), "SOURCE"))));

        assertEquals(1, acc.getRelationshipCount(), "内容相同的边仍应去重为一条");
    }

    /**
     * 端点自身含分隔符时，旧的「callerId + '\u0000' + calleeId」拼接键会把
     * ("a\u0000b", "c") 与 ("a", "b\u0000c") 误判为同一条边。复合键不存在该歧义。
     */
    @Test
    void mergeDoesNotConflateEdgesWhenEndpointContainsKeySeparator() {
        CallGraphProjectAccumulator acc = new CallGraphProjectAccumulator();

        acc.merge(new CallGraphFilePayload("Foo.java", "Foo",
                Collections.<Map<String, Object>>emptyList(),
                Arrays.asList(
                        relationship("a\u0000b", "c", "SOURCE"),
                        relationship("a", "b\u0000c", "SOURCE"))));

        assertEquals(2, acc.getRelationshipCount(), "两条不同的边不得被合并");
    }

    private static Map<String, Object> node(String id) {
        Map<String, Object> node = new HashMap<String, Object>();
        node.put("id", id);
        return node;
    }

    private static Map<String, Object> relationship(String callerId, String calleeId, String source) {
        Map<String, Object> rel = new HashMap<String, Object>();
        rel.put("callerId", callerId);
        rel.put("calleeId", calleeId);
        rel.put("sources", Collections.singletonList(source));
        return rel;
    }

    private static String edgeKey(Map<String, Object> rel) {
        return rel.get("callerId") + "->" + rel.get("calleeId");
    }
}
