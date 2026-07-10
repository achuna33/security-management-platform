package com.codeaudit.code_audit_backend.neo4j.service;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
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

    private static Map<String, Object> relationship(String callerId, String calleeId, String source) {
        Map<String, Object> rel = new HashMap<String, Object>();
        rel.put("callerId", callerId);
        rel.put("calleeId", calleeId);
        rel.put("sources", Collections.singletonList(source));
        return rel;
    }
}
