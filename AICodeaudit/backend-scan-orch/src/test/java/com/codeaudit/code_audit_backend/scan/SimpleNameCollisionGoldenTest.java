package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.neo4j.service.CallGraphFilePayload;
import com.codeaudit.code_audit_backend.neo4j.service.CallGraphProjectAccumulator;
import com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService;
import com.codeaudit.code_audit_backend.utils.callgraph.AstInstructionMethodCallGraphGenerator;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-195：单字母混淆类名碰撞金测（AVUL-SAST-00017416 形态）——
 * common.util.l 与 desreport.util.l 两个同名类并存，调用方 import 其中一个：
 * <ul>
 *   <li>全量索引：调用边必须指向 import 的那个 FQN（既有正确性回归）；</li>
 *   <li>部分索引（增量子集只登记了另一个同名类）：简名候选"伪唯一"——
 *       上下文守卫（B3）必须拒绝盲绑，宁弃勿错不出错误边；</li>
 *   <li>同名碰撞补扫（B4）：withSameSimpleNameCollisions 把未变更的同名条目补进预扫描。</li>
 * </ul>
 */
class SimpleNameCollisionGoldenTest {

    private static final String COMMON_L = "org/foo/common/util/l.java";
    private static final String DESREPORT_L = "org/foo/desreport/util/l.java";
    private static final String CALLER = "org/foo/svc/Caller.java";

    private static final String COMMON_L_SOURCE = "package org.foo.common.util;\n"
            + "public class l {\n"
            + "    public static String c(String cmd) {\n"
            + "        return cmd == null ? \"\" : cmd.trim();\n"
            + "    }\n"
            + "}\n";

    private static final String DESREPORT_L_SOURCE = "package org.foo.desreport.util;\n"
            + "public class l {\n"
            + "    private static String c(String cmd) {\n"
            + "        return String.valueOf(cmd.length());\n"
            + "    }\n"
            + "    public static String b() {\n"
            + "        return \"b\";\n"
            + "    }\n"
            + "}\n";

    /** 调用方显式 import common.util.l 并静态调用 l.c(input)——正确目标只有 common 一个。 */
    private static final String CALLER_SOURCE = "package org.foo.svc;\n"
            + "import org.foo.common.util.l;\n"
            + "public class Caller {\n"
            + "    public String run(String input) {\n"
            + "        return l.c(input);\n"
            + "    }\n"
            + "}\n";

    private static Map<String, byte[]> sources() {
        Map<String, byte[]> files = new LinkedHashMap<String, byte[]>();
        files.put(COMMON_L, COMMON_L_SOURCE.getBytes(StandardCharsets.UTF_8));
        files.put(DESREPORT_L, DESREPORT_L_SOURCE.getBytes(StandardCharsets.UTF_8));
        files.put(CALLER, CALLER_SOURCE.getBytes(StandardCharsets.UTF_8));
        return files;
    }

    private static CallGraphProjectAccumulator parseCallerWithIndex(Map<String, byte[]> prescanFiles) {
        MethodCallGraphService parser = new MethodCallGraphService(null, null);
        Map<String, String> sharedIndex = parser.preScanAllDeclarations(prescanFiles);
        CallGraphProjectAccumulator accumulator = new CallGraphProjectAccumulator();
        String className = CallGraphClassNameResolver.entryToClassName(CALLER);
        CallGraphFilePayload payload = parser.parseCallGraphFile(CALLER,
                new AstInstructionMethodCallGraphGenerator(sharedIndex),
                sources().get(CALLER), className, 7L, false);
        accumulator.merge(payload);
        return accumulator;
    }

    private static boolean hasEdgeTo(CallGraphProjectAccumulator accumulator, String calleeFragment) {
        for (Map<String, Object> rel : accumulator.getRelationshipsList()) {
            String callee = String.valueOf(rel.get("calleeId"));
            if (callee.contains(calleeFragment)) {
                return true;
            }
        }
        return false;
    }

    /** 全量索引：l.c(...) 边必须锚定 import 的 org.foo.common.util.l，不得串包。 */
    @Test
    void fullIndexBindsEdgeToImportedFqn() {
        CallGraphProjectAccumulator accumulator = parseCallerWithIndex(sources());
        assertTrue(hasEdgeTo(accumulator, "org.foo.common.util.l.c"),
                "调用边应指向 import 的 org.foo.common.util.l.c");
        assertFalse(hasEdgeTo(accumulator, "org.foo.desreport.util.l.c"),
                "调用边不得错误拼到 desreport.util.l.c（同名异包类）");
    }

    /**
     * 部分索引（增量子集模拟：common/util/l.java 未变更不在子集，索引只登记了
     * desreport 的 l）——简名 l 的"唯一候选"是伪唯一，守卫必须拒绝盲绑：
     * 不得出现指向 desreport.util.l.c 的错误边（宁弃勿错）。
     */
    @Test
    void partialIndexRefusesPseudoUniqueSimpleNameBinding() {
        Map<String, byte[]> partial = new LinkedHashMap<String, byte[]>();
        partial.put(DESREPORT_L, sources().get(DESREPORT_L));
        partial.put(CALLER, sources().get(CALLER));
        CallGraphProjectAccumulator accumulator = parseCallerWithIndex(partial);
        assertFalse(hasEdgeTo(accumulator, "org.foo.desreport.util.l.c"),
                "增量子集伪唯一候选不得盲绑到 desreport.util.l.c（应弃边）");
    }

    /** B4：同名碰撞补扫——未变更的同名条目应被补进预扫描输入，使索引看到两个候选。 */
    @Test
    void sameSimpleNameCollisionSupplementsUnchangedEntries() {
        Map<String, byte[]> full = sources();
        Map<String, byte[]> subset = new LinkedHashMap<String, byte[]>();
        subset.put(DESREPORT_L, full.get(DESREPORT_L));
        subset.put(CALLER, full.get(CALLER));

        Map<String, byte[]> prescan = CallGraphParseService.withSameSimpleNameCollisions(full, subset);
        assertEquals(3, prescan.size(), "未变更的 common/util/l.java 应被补扫进预扫描");
        assertTrue(prescan.containsKey(COMMON_L));

        // 补扫后索引下解析：仍不得出 desreport 错边（索引看到双候选 → 简名分支不触发）
        CallGraphProjectAccumulator accumulator = parseCallerWithIndex(prescan);
        assertFalse(hasEdgeTo(accumulator, "org.foo.desreport.util.l.c"));
    }

    /** B4：无碰撞时补扫零成本——预扫描输入就是子集自身。 */
    @Test
    void noCollisionKeepsSubsetUnchanged() {
        Map<String, byte[]> full = new LinkedHashMap<String, byte[]>();
        full.put("org/foo/a/Alpha.java", new byte[]{'a'});
        full.put("org/foo/b/Beta.java", new byte[]{'b'});
        Map<String, byte[]> subset = new LinkedHashMap<String, byte[]>();
        subset.put("org/foo/a/Alpha.java", full.get("org/foo/a/Alpha.java"));

        Map<String, byte[]> prescan = CallGraphParseService.withSameSimpleNameCollisions(full, subset);
        assertEquals(1, prescan.size(), "不同名条目不补扫");
    }
}
