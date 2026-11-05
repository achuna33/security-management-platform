package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-194：私有方法可达性证明器单测。夹具形态复刻 AVUL-SAST-00017416——
 * 单字母混淆类 org.foo.util.l 的 private static c(String) 含 Runtime.exec Sink、
 * 全项目零调用者的许可证指纹采集死代码。
 */
class PrivateMethodReachabilityProverTest {

    @TempDir
    Path tempDir;

    /** 复刻 17416 的 l.java：private static c(String) 死代码，类内其余方法互不调用它。 */
    private static final String DEAD_PRIVATE_CLASS = "package org.foo.util;\n"
            + "public class l {\n"
            + "    private static String c(String cmd) {\n"
            + "        return String.valueOf(cmd.length());\n"
            + "    }\n"
            + "    public static String a() {\n"
            + "        return \"a\";\n"
            + "    }\n"
            + "    private static String d(String s) {\n"
            + "        return s.trim();\n"
            + "    }\n"
            + "}\n";

    /** 类内调用点：b() 调用 c(\"x\")——c 不是死代码。 */
    private static final String IN_CLASS_CALLER_CLASS = "package org.foo.util;\n"
            + "public class l {\n"
            + "    private static String c(String cmd) {\n"
            + "        return String.valueOf(cmd.length());\n"
            + "    }\n"
            + "    public static String b() {\n"
            + "        return c(\"x\");\n"
            + "    }\n"
            + "}\n";

    /** 非 private：访问控制事实不成立。 */
    private static final String PUBLIC_METHOD_CLASS = "package org.foo.util;\n"
            + "public class l {\n"
            + "    public static String c(String cmd) {\n"
            + "        return String.valueOf(cmd.length());\n"
            + "    }\n"
            + "}\n";

    /** 重载消歧：c(String) 死代码，c(int,int) 被调用（参数个数不同不算 c(String) 的调用点）。 */
    private static final String OVERLOAD_CLASS = "package org.foo.util;\n"
            + "public class l {\n"
            + "    private static String c(String cmd) {\n"
            + "        return String.valueOf(cmd.length());\n"
            + "    }\n"
            + "    public static String c(int a, int b) {\n"
            + "        return String.valueOf(a + b);\n"
            + "    }\n"
            + "    public static String run() {\n"
            + "        return c(1, 2);\n"
            + "    }\n"
            + "}\n";

    /** 嵌套类：Outer$Inner 的 private 方法，声明在外层文件里。 */
    private static final String NESTED_CLASS = "package org.foo.util;\n"
            + "public class Outer {\n"
            + "    public static class Inner {\n"
            + "        private static String c(String cmd) {\n"
            + "            return String.valueOf(cmd.length());\n"
            + "        }\n"
            + "    }\n"
            + "}\n";

    /** 字符串字面量反射：getDeclaredMethod(\"c\", ...) 触达。 */
    private static final String REFLECTION_CLASS = "package org.foo.util;\n"
            + "public class l {\n"
            + "    private static String c(String cmd) {\n"
            + "        return String.valueOf(cmd.length());\n"
            + "    }\n"
            + "    public static String r() throws Exception {\n"
            + "        return (String) l.class.getDeclaredMethod(\"c\", String.class).invoke(null, \"x\");\n"
            + "    }\n"
            + "}\n";

    private Path artifactWith(String entryName, String source) throws Exception {
        Path artifact = tempDir.resolve("artifact-" + System.nanoTime() + ".zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(artifact))) {
            zos.putNextEntry(new ZipEntry(entryName));
            zos.write(source.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        return artifact;
    }

    private TaintArtifactSession openSession(String entryName, String source) throws Exception {
        Path artifact = artifactWith(entryName, source);
        return TaintArtifactSession.open(
                tempDir.toString(), artifact.getFileName().toString(), new ClassDecompileCacheService(256));
    }

    /** 内存邻接：键 → 边列表（可达性证明只读 callersOf）。 */
    private static final class FakeAdjacency implements CallGraphAdjacency {
        final Map<String, List<CallerEdge>> edgesByKey = new HashMap<String, List<CallerEdge>>();

        void addEdge(String toKey, String fromKey, String sources, String syntheticReason) {
            List<CallerEdge> edges = edgesByKey.get(toKey);
            if (edges == null) {
                edges = new ArrayList<CallerEdge>();
                edgesByKey.put(toKey, edges);
            }
            edges.add(CallerEdge.builder()
                    .fromKey(fromKey)
                    .kind("STATIC_CALL")
                    .origin("SAST_SEEDED")
                    .heuristic(false)
                    .sources(sources)
                    .syntheticReason(syntheticReason)
                    .build());
        }

        @Override
        public List<CallerEdge> callersOf(String nodeKey) {
            List<CallerEdge> edges = edgesByKey.get(nodeKey);
            return edges == null
                    ? Collections.<CallerEdge>emptyList()
                    : new ArrayList<CallerEdge>(edges);
        }

        @Override
        public EntryInfo entryInfoOf(String nodeKey) {
            return EntryInfo.builder().entry(false).type("INTERNAL").build();
        }
    }

    private static final String ROOT_C = "org.foo.util.l.c(Ljava/lang/String;)";

    @Test
    void provesDeadPrivateMethodWithZeroEdges() throws Exception {
        try (TaintArtifactSession session = openSession("org/foo/util/l.java", DEAD_PRIVATE_CLASS)) {
            FakeAdjacency adjacency = new FakeAdjacency();
            ReachabilityProof proof = new PrivateMethodReachabilityProver(adjacency)
                    .prove(ROOT_C, session);
            assertNotNull(proof, "private + 类内零调用点 + 零入边 → 应产出证明");
            assertEquals(ReachabilityProof.KIND_PRIVATE_METHOD_NO_CALLERS, proof.getKind());
            assertEquals(ROOT_C, proof.getMethod());
            assertEquals("org.foo.util.l", proof.getDeclaredIn());
            assertTrue(proof.getModifiers().contains("private"), "修饰符应含 private: " + proof.getModifiers());
            Map<String, Object> map = proof.toMap();
            assertEquals(Integer.valueOf(0), map.get("inClassCallSites"));
            assertEquals(Integer.valueOf(0), map.get("crossClassInEdges"));
            assertEquals(Integer.valueOf(0), map.get("reflectionInEdges"));
        }
    }

    @Test
    void skipsWhenInClassCallSiteExists() throws Exception {
        try (TaintArtifactSession session = openSession("org/foo/util/l.java", IN_CLASS_CALLER_CLASS)) {
            assertNull(new PrivateMethodReachabilityProver(new FakeAdjacency()).prove(ROOT_C, session),
                    "类内有 c(\"x\") 调用点 → 不可证明");
        }
    }

    @Test
    void skipsWhenMethodNotPrivate() throws Exception {
        try (TaintArtifactSession session = openSession("org/foo/util/l.java", PUBLIC_METHOD_CLASS)) {
            assertNull(new PrivateMethodReachabilityProver(new FakeAdjacency()).prove(ROOT_C, session),
                    "public 方法 → 访问控制事实不成立");
        }
    }

    @Test
    void skipsWhenCrossClassEdgeExists() throws Exception {
        try (TaintArtifactSession session = openSession("org/foo/util/l.java", DEAD_PRIVATE_CLASS)) {
            FakeAdjacency adjacency = new FakeAdjacency();
            adjacency.addEdge(ROOT_C, "117\u001forg.foo.other.Caller.run()V", "SOURCE", null);
            assertNull(new PrivateMethodReachabilityProver(adjacency).prove(ROOT_C, session),
                    "跨类入边（可能是图误拼或分析盲区）→ 保守不证明");
        }
    }

    @Test
    void skipsWhenReflectionSyntheticEdgeExists() throws Exception {
        try (TaintArtifactSession session = openSession("org/foo/util/l.java", DEAD_PRIVATE_CLASS)) {
            FakeAdjacency adjacency = new FakeAdjacency();
            adjacency.addEdge(ROOT_C, "117\u001forg.foo.util.l.r()V", "SYNTHETIC",
                    "reflection-dynamic-fallback");
            assertNull(new PrivateMethodReachabilityProver(adjacency).prove(ROOT_C, session),
                    "反射/合成边 → 不可证明");
        }
    }

    @Test
    void skipsWhenGraphInClassEdgeContradictsAst() throws Exception {
        try (TaintArtifactSession session = openSession("org/foo/util/l.java", DEAD_PRIVATE_CLASS)) {
            FakeAdjacency adjacency = new FakeAdjacency();
            // 图说 l.d() 调用 c（AST 里没有）——图/AST 矛盾按保守处理
            adjacency.addEdge(ROOT_C, "117\u001forg.foo.util.l.d(Ljava/lang/String;)V", "SOURCE", null);
            assertNull(new PrivateMethodReachabilityProver(adjacency).prove(ROOT_C, session),
                    "类内入边与 AST 矛盾 → 保守不证明");
        }
    }

    @Test
    void skipsWhenSourceMissing() throws Exception {
        try (TaintArtifactSession session = openSession("org/foo/util/l.java", DEAD_PRIVATE_CLASS)) {
            assertNull(new PrivateMethodReachabilityProver(new FakeAdjacency())
                            .prove("org.bar.missing.M.x(Ljava/lang/String;)V", session),
                    "声明源码不可得 → 不可证明");
        }
    }

    @Test
    void overloadCallWithDifferentArityIsNotACallSite() throws Exception {
        try (TaintArtifactSession session = openSession("org/foo/util/l.java", OVERLOAD_CLASS)) {
            assertNotNull(new PrivateMethodReachabilityProver(new FakeAdjacency()).prove(ROOT_C, session),
                    "c(1,2) 是双参重载的调用点，不算 c(String)（单参）的 → 应证明");
        }
    }

    @Test
    void provesNestedClassPrivateMethodFromOuterFile() throws Exception {
        try (TaintArtifactSession session = openSession("org/foo/util/Outer.java", NESTED_CLASS)) {
            ReachabilityProof proof = new PrivateMethodReachabilityProver(new FakeAdjacency())
                    .prove("org.foo.util.Outer$Inner.c(Ljava/lang/String;)", session);
            assertNotNull(proof, "嵌套类 private 方法在外层文件中声明且零调用 → 应证明");
            assertEquals("org.foo.util.Outer$Inner", proof.getDeclaredIn());
        }
    }

    @Test
    void skipsWhenStringLiteralReflectionReachable() throws Exception {
        try (TaintArtifactSession session = openSession("org/foo/util/l.java", REFLECTION_CLASS)) {
            assertNull(new PrivateMethodReachabilityProver(new FakeAdjacency()).prove(ROOT_C, session),
                    "getDeclaredMethod(\"c\", ...) 字符串字面量反射 → 不可证明");
        }
    }

    @Test
    void descriptorParamCountMatchesJvmSemantics() {
        assertEquals(Integer.valueOf(0), PrivateMethodReachabilityProver.descriptorParamCount("()V"));
        assertEquals(Integer.valueOf(1),
                PrivateMethodReachabilityProver.descriptorParamCount("(Ljava/lang/String;)V"));
        assertEquals(Integer.valueOf(3),
                PrivateMethodReachabilityProver.descriptorParamCount("(ILjava/lang/String;[Ljava/lang/Object;)V"));
        assertEquals(Integer.valueOf(2),
                PrivateMethodReachabilityProver.descriptorParamCount("([I[[J)V"));
        assertNull(PrivateMethodReachabilityProver.descriptorParamCount(""));
        assertNull(PrivateMethodReachabilityProver.descriptorParamCount(null));
    }

    @Test
    void shouldAttemptOnlyForOpenVerdictWithAssumedSourceMarker() {
        assertTrue(PrivateMethodReachabilityProver.shouldAttempt(
                FindingVerdict.CANDIDATE, "ASSUMED_SOURCE_ALL_PARAMS,CROSS_HOP_ARGUMENT_BINDING_INCOMPLETE"));
        assertTrue(PrivateMethodReachabilityProver.shouldAttempt(
                FindingVerdict.INCONCLUSIVE, "ASSUMED_SOURCE_ALL_PARAMS"));
        assertFalse(PrivateMethodReachabilityProver.shouldAttempt(FindingVerdict.PROVEN, "ASSUMED_SOURCE_ALL_PARAMS"));
        assertFalse(PrivateMethodReachabilityProver.shouldAttempt(FindingVerdict.CANDIDATE, null));
        assertFalse(PrivateMethodReachabilityProver.shouldAttempt(FindingVerdict.CANDIDATE, "其他降级"));
        assertFalse(PrivateMethodReachabilityProver.shouldAttempt(FindingVerdict.NOT_REACHABLE, null));
    }

    @Test
    void applyFindingOverrideFinalizesOpenVerdictsOnly() {
        Map<String, Object> proof = new ReachabilityProof(
                ReachabilityProof.KIND_PRIVATE_METHOD_NO_CALLERS, ROOT_C,
                "org.foo.util.l", "private static", 0, 0, 0, 0).toMap();

        UnifiedFinding candidate = UnifiedFinding.builder()
                .proofStatus(FindingVerdict.CANDIDATE)
                .degradationReason("ASSUMED_SOURCE_ALL_PARAMS")
                .confidenceScore(0.45)
                .build();
        assertTrue(PrivateMethodReachabilityProver.applyFindingOverride(candidate, proof));
        assertEquals(FindingVerdict.NOT_REACHABLE, candidate.getProofStatus());
        assertNull(candidate.getDegradationReason(), "证明成立后降级原因应清空");
        assertEquals(proof, candidate.getReachabilityProof());
        assertEquals(TaintConfidencePolicy.staticVerdictConfidence(FindingVerdict.NOT_REACHABLE),
                candidate.getConfidenceScore(), 1e-9);

        UnifiedFinding proven = UnifiedFinding.builder()
                .proofStatus(FindingVerdict.PROVEN).build();
        assertFalse(PrivateMethodReachabilityProver.applyFindingOverride(proven, proof),
                "PROVEN 是更强判定，证明不可凌驾");
        assertEquals(FindingVerdict.PROVEN, proven.getProofStatus());

        UnifiedFinding noProof = UnifiedFinding.builder()
                .proofStatus(FindingVerdict.CANDIDATE).build();
        assertFalse(PrivateMethodReachabilityProver.applyFindingOverride(noProof, null));
        assertFalse(PrivateMethodReachabilityProver.applyFindingOverride(noProof,
                new HashMap<String, Object>()));
        assertEquals(FindingVerdict.CANDIDATE, noProof.getProofStatus());
    }

    @Test
    void reportCarriesReachabilityProofsForLookup() {
        TaintTrackingReport report = new TaintTrackingReport(
                new HashMap<String, Boolean>(), new HashMap<String, FindingVerdict>(),
                new HashMap<String, String>(), null);
        Map<String, Object> proof = new ReachabilityProof(
                ReachabilityProof.KIND_PRIVATE_METHOD_NO_CALLERS, ROOT_C,
                "org.foo.util.l", "private static", 0, 0, 0, 0).toMap();
        String findingKey = "org/foo/util/l.java:c:4";
        report = report.withReachabilityProofs(java.util.Collections.singletonMap(
                TaintFindingKeys.qualified(7L, findingKey), proof));
        assertEquals(1, report.getReachabilityProofCount());
        assertEquals(proof, report.lookupReachabilityProof(7L, Arrays.asList("miss-key", findingKey)));
        assertNull(report.lookupReachabilityProof(8L, Arrays.asList(findingKey)));
    }
}
