package com.codeaudit.code_audit_backend.utils.callgraph;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AstInnerClassCallGraphTest {

    @Test
    void resolvesCallsInsideInnerClass() {
        String src = "package com.demo;\n"
                + "class Outer {\n"
                + "  class Inner {\n"
                + "    void work() { helper(); }\n"
                + "    void helper() {}\n"
                + "  }\n"
                + "}\n";

        AstInstructionMethodCallGraphGenerator generator =
                new AstInstructionMethodCallGraphGenerator(Collections.<String, String>emptyMap());
        Map<String, Set<String>> graph = generator.analyzeFile(
                src.getBytes(StandardCharsets.UTF_8), "com.demo.Outer");

        assertFalse(graph.isEmpty());
        boolean foundInnerCaller = false;
        for (Map.Entry<String, Set<String>> entry : graph.entrySet()) {
            if (entry.getKey().contains("Outer$Inner") && entry.getKey().contains("work")) {
                foundInnerCaller = true;
                assertTrue(entry.getValue().stream().anyMatch(c -> c.contains("Outer$Inner.helper")),
                        "callees=" + entry.getValue());
            }
        }
        assertTrue(foundInnerCaller, "graph keys=" + graph.keySet());
    }
}
