package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 调用点行号收集（snapshotEdgeCallSites）的源码路径回归：
 * 共享逻辑 sink 的调用点定位依赖 CALLS 边携带 line，本测试锚定 JavaParser 路径的采集行为。
 */
class MethodCallGraphGeneratorCallSiteTest {

    private static final String SOURCE = String.join("\n",
            "package com.example.svc;",
            "import org.slf4j.Logger;",
            "import org.slf4j.LoggerFactory;",
            "public class Svc {",
            "    private static final Logger log = LoggerFactory.getLogger(Svc.class);",
            "    public void bar(String msg) {",
            "        try {",
            "            System.out.println(msg);",
            "        } catch (Exception e) {",
            "            log.error(\"bar failed\", e);",
            "        }",
            "    }",
            "    public void foo(String input) {",
            "        bar(input);",
            "    }",
            "}",
            "");

    @Test
    void analyzeJavaSourceCollectsCallSiteLines() {
        MethodCallGraphGenerator generator = new MethodCallGraphGenerator();
        generator.analyzeJavaSource(SOURCE, "com.example.svc.Svc");

        Map<String, Integer> callSites = generator.snapshotEdgeCallSites();
        assertFalse(callSites.isEmpty(), "调用点行号应被收集");

        // log.error 位于第 10 行（相对 SOURCE 起始 1 计数）
        assertTrue(callSites.containsValue(10),
                "应记录 log.error 调用行（第 10 行），实际: " + callSites);
        // bar(input) 位于第 14 行
        assertTrue(callSites.containsValue(14),
                "应记录 bar 调用行（第 14 行），实际: " + callSites);

        // 边 key 形态：caller + NUL + callee，callee 应指向 Logger.error / Svc.bar
        boolean hasErrorEdge = false;
        boolean hasBarEdge = false;
        for (String key : callSites.keySet()) {
            String callee = key.substring(key.indexOf('\u0000') + 1);
            if (callee.contains("Logger.error")) {
                hasErrorEdge = true;
            }
            if (callee.contains("Svc.bar")) {
                hasBarEdge = true;
            }
        }
        assertTrue(hasErrorEdge, "应存在指向 Logger.error 的调用边");
        assertTrue(hasBarEdge, "应存在指向 Svc.bar 的调用边");
    }

    @Test
    void analyzeJavaSourceResetsCallSitesAcrossFiles() {
        MethodCallGraphGenerator generator = new MethodCallGraphGenerator();
        generator.analyzeJavaSource(SOURCE, "com.example.svc.Svc");
        assertFalse(generator.snapshotEdgeCallSites().isEmpty());

        generator.analyzeJavaSource("package com.example.other;\nclass Empty {}\n",
                "com.example.other.Empty");
        assertTrue(generator.snapshotEdgeCallSites().isEmpty(),
                "切换文件后调用点行号应清空，不得跨文件泄漏");
    }
}
