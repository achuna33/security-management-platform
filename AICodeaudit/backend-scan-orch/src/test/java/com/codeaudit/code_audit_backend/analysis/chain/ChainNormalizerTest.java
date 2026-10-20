package com.codeaudit.code_audit_backend.analysis.chain;

import com.codeaudit.code_audit_backend.analysis.chain.model.BackEdgeRecord;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPoint;
import com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType;
import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S1 归一化矩阵（方案 §6 验收：同链异构表示 → 同 chainId；异链 → 异 chainId；
 * 行号漂移 → 同 chainId；同输入重放 id 稳定）。
 */
class ChainNormalizerTest {

    private static MethodRef ref(String file, String method, String... params) {
        return MethodRef.builder()
                .file(file)
                .method(method)
                .paramTypes(params.length == 0 ? null : Arrays.asList(params))
                .build();
    }

    private static MethodRef logical(String logicalId) {
        return MethodRef.builder().method(logicalId).build();
    }

    // ------------------------------------------------------------------
    // 同链异构 → 同 chainId（INV-7 主轴）
    // ------------------------------------------------------------------

    @Test
    void 全限定参数与短名参数_同链同id() {
        List<MethodRef> qualified = Arrays.asList(
                ref("src/A.java", "entry"),
                ref("src/A.java", "handle", "java.lang.String", "com.foo.User"));
        List<MethodRef> shortNames = Arrays.asList(
                ref("src/a.java", "entry"),
                ref("src/a.java", "handle", "String", "User"));
        assertEquals(ChainNormalizer.chainId(qualified.get(1), qualified),
                ChainNormalizer.chainId(shortNames.get(1), shortNames));
    }

    @Test
    void 泛型擦除_同链同id() {
        List<MethodRef> generic = Arrays.asList(
                ref("src/A.java", "entry"),
                ref("src/A.java", "handle", "java.util.List<java.lang.String>"));
        List<MethodRef> erased = Arrays.asList(
                ref("src/A.java", "entry"),
                ref("src/A.java", "handle", "List"));
        assertEquals(ChainNormalizer.chainId(generic.get(1), generic),
                ChainNormalizer.chainId(erased.get(1), erased));
    }

    @Test
    void 可变参数折叠为数组_同链同id() {
        List<MethodRef> varargs = Arrays.asList(
                ref("src/A.java", "entry"),
                ref("src/A.java", "handle", "java.lang.String..."));
        List<MethodRef> array = Arrays.asList(
                ref("src/A.java", "entry"),
                ref("src/A.java", "handle", "String[]"));
        assertEquals(ChainNormalizer.chainId(varargs.get(1), varargs),
                ChainNormalizer.chainId(array.get(1), array));
    }

    @Test
    void 文件分隔符与大小写归一_同链同id() {
        List<MethodRef> windows = Arrays.asList(
                MethodRef.builder().file("Src\\Controller\\A.java").method("entry").build(),
                MethodRef.builder().file("Src\\Controller\\B.java").method("sink").build());
        List<MethodRef> unix = Arrays.asList(
                MethodRef.builder().file("src/controller/a.java").method("entry").build(),
                MethodRef.builder().file("./src/controller/b.java").method("sink").build());
        assertEquals(ChainNormalizer.chainId(windows.get(1), windows),
                ChainNormalizer.chainId(unix.get(1), unix));
    }

    @Test
    void 行号漂移_同链同id() {
        MethodRef sinkOld = MethodRef.builder()
                .file("src/A.java").method("exec").line(42).build();
        MethodRef sinkNew = MethodRef.builder()
                .file("src/A.java").method("exec").line(57).build();
        MethodRef caller = MethodRef.builder()
                .file("src/A.java").method("handle").line(10).build();
        assertEquals(ChainNormalizer.chainId(sinkOld, Arrays.asList(caller, sinkOld)),
                ChainNormalizer.chainId(sinkNew, Arrays.asList(caller, sinkNew)));
    }

    @Test
    void 环折叠_重复节点不改变身份() {
        MethodRef a = ref("src/A.java", "a");
        MethodRef b = ref("src/B.java", "b");
        MethodRef c = ref("src/C.java", "c");
        MethodRef d = ref("src/D.java", "d");
        List<MethodRef> cyclic = Arrays.asList(a, b, c, b, d);
        List<MethodRef> folded = Arrays.asList(a, b, c, d);
        assertEquals(ChainNormalizer.chainId(d, folded),
                ChainNormalizer.chainId(d, cyclic));

        ChainNormalizer.NormalizedPath path = ChainNormalizer.normalizePath(cyclic);
        assertEquals(Arrays.asList(
                ChainNormalizer.canonicalMethodKey(a),
                ChainNormalizer.canonicalMethodKey(b),
                ChainNormalizer.canonicalMethodKey(c),
                ChainNormalizer.canonicalMethodKey(d)), path.getNodeKeys());
        assertEquals(1, path.getBackEdges().size());
        BackEdgeRecord back = path.getBackEdges().get(0);
        assertEquals(ChainNormalizer.canonicalMethodKey(c), back.getFromKey());
        assertEquals(ChainNormalizer.canonicalMethodKey(b), back.getToKey());
    }

    @Test
    void 自环剔除_同链同id() {
        MethodRef a = ref("src/A.java", "a");
        MethodRef b = ref("src/B.java", "b");
        assertEquals(ChainNormalizer.chainId(b, Arrays.asList(a, b)),
                ChainNormalizer.chainId(b, Arrays.asList(a, a, b)));
    }

    @Test
    void logicalId直通_引擎链身份稳定() {
        List<MethodRef> nodes = Arrays.asList(
                logical("com.foo.Controller.handle()V"),
                logical(" com.foo.Service.exec(Ljava/lang/String;)V "));
        assertEquals("com.foo.Controller.handle()V",
                ChainNormalizer.canonicalMethodKey(nodes.get(0)));
        assertEquals("com.foo.Service.exec(Ljava/lang/String;)V",
                ChainNormalizer.canonicalMethodKey(nodes.get(1)));
        assertEquals(ChainNormalizer.chainId(nodes.get(1), nodes),
                ChainNormalizer.chainId(nodes.get(1), nodes));
    }

    @Test
    void 短名冲突回退全限定_歧义形态不误合并() {
        // 两个不同包的 Type：短名冲突 → 键保留全限定
        MethodRef qualified = ref("src/A.java", "handle", "com.a.Type", "com.b.Type");
        MethodRef qualifiedAgain = ref("src/a.java", "handle", "com.a.Type", "com.b.Type");
        MethodRef ambiguousShort = ref("src/A.java", "handle", "Type", "Type");
        assertEquals(ChainNormalizer.canonicalMethodKey(qualified),
                ChainNormalizer.canonicalMethodKey(qualifiedAgain));
        assertNotEquals(ChainNormalizer.canonicalMethodKey(qualified),
                ChainNormalizer.canonicalMethodKey(ambiguousShort));
    }

    @Test
    void chainId不含规则键_跨规则去重前提() {
        MethodRef sink = ref("src/A.java", "exec", "String");
        List<MethodRef> nodes = Arrays.asList(ref("src/A.java", "entry"), sink);
        // chainId 签名本身不接收规则参数：同一 sink+路径恒同一 id（规则差异留在 finding 层）
        assertEquals(ChainNormalizer.chainId(sink, nodes), ChainNormalizer.chainId(sink, nodes));
    }

    // ------------------------------------------------------------------
    // 异链 → 异 chainId
    // ------------------------------------------------------------------

    @Test
    void 边序不同_异链异id() {
        MethodRef a = ref("src/A.java", "a");
        MethodRef b = ref("src/B.java", "b");
        MethodRef c = ref("src/C.java", "c");
        assertNotEquals(ChainNormalizer.chainId(c, Arrays.asList(a, b, c)),
                ChainNormalizer.chainId(c, Arrays.asList(b, a, c)));
    }

    @Test
    void sink不同_异链异id() {
        MethodRef a = ref("src/A.java", "a");
        MethodRef sink1 = ref("src/S1.java", "exec");
        MethodRef sink2 = ref("src/S2.java", "exec");
        assertNotEquals(ChainNormalizer.chainId(sink1, Arrays.asList(a, sink1)),
                ChainNormalizer.chainId(sink2, Arrays.asList(a, sink2)));
    }

    @Test
    void 多一条边_异链异id() {
        MethodRef a = ref("src/A.java", "a");
        MethodRef b = ref("src/B.java", "b");
        MethodRef c = ref("src/C.java", "c");
        assertNotEquals(ChainNormalizer.chainId(c, Arrays.asList(a, c)),
                ChainNormalizer.chainId(c, Arrays.asList(a, b, c)));
    }

    // ------------------------------------------------------------------
    // 等价类键（S5 折叠判定前提）
    // ------------------------------------------------------------------

    @Test
    void 等价类键_入口族与sanitizer排序大小写无关() {
        MethodRef sink = ref("src/A.java", "exec");
        EntryPoint routeA = EntryPoint.builder().type(EntryPointType.HTTP_ROUTE).ref("/api/user/1").build();
        EntryPoint routeB = EntryPoint.builder().type(EntryPointType.HTTP_ROUTE).ref("/API/user/2").build();
        assertEquals(ChainNormalizer.equivalenceClassKey(routeA, Arrays.asList("escapeHtml", "param"), sink),
                ChainNormalizer.equivalenceClassKey(routeB, Arrays.asList("PARAM", "escapehtml"), sink));
    }

    @Test
    void 等价类键_不同入口族或不同sink_异键() {
        MethodRef sink = ref("src/A.java", "exec");
        EntryPoint http = EntryPoint.builder().type(EntryPointType.HTTP_ROUTE).ref("/api/user").build();
        EntryPoint cron = EntryPoint.builder().type(EntryPointType.CRON).ref("0 0 * * *").build();
        assertNotEquals(ChainNormalizer.equivalenceClassKey(http, null, sink),
                ChainNormalizer.equivalenceClassKey(cron, null, sink));

        MethodRef otherSink = ref("src/A2.java", "exec");
        assertNotEquals(ChainNormalizer.equivalenceClassKey(http, null, sink),
                ChainNormalizer.equivalenceClassKey(http, null, otherSink));
    }

    @Test
    void 等价类键_sanitizer缺失置UNKNOWN_同桶合并() {
        MethodRef sink = ref("src/A.java", "exec");
        EntryPoint entry = EntryPoint.builder().type(EntryPointType.HTTP_ROUTE).ref("/api/x").build();
        assertEquals(ChainNormalizer.equivalenceClassKey(entry, null, sink),
                ChainNormalizer.equivalenceClassKey(entry, Collections.<String>emptyList(), sink));
        // 有 sanitizer 与无 sanitizer 不可同桶（宁多类不漏类）
        assertNotEquals(ChainNormalizer.equivalenceClassKey(entry, null, sink),
                ChainNormalizer.equivalenceClassKey(entry, Arrays.asList("escape"), sink));
    }

    // ------------------------------------------------------------------
    // 确定性与重放稳定
    // ------------------------------------------------------------------

    @Test
    void 同输入重放_id逐字节稳定() {
        MethodRef sink = ref("src/A.java", "exec", "String");
        List<MethodRef> nodes = Arrays.asList(ref("src/E.java", "entry"), sink);
        String first = ChainNormalizer.chainId(sink, nodes);
        for (int i = 0; i < 100; i++) {
            assertEquals(first, ChainNormalizer.chainId(sink, nodes));
        }
        assertEquals(64, first.length());
        assertTrue(first.matches("[0-9a-f]{64}"));
    }

    @Test
    void 归一化幂等_重复归一无副作用() {
        MethodRef a = ref("src/A.java", "a");
        MethodRef b = ref("src/B.java", "b");
        List<MethodRef> nodes = Arrays.asList(a, b, a, a, b, a);
        ChainNormalizer.NormalizedPath once = ChainNormalizer.normalizePath(nodes);
        assertEquals(once.getNodeKeys(), ChainNormalizer.normalizePath(
                toRefs(once.getNodeKeys(), "REPLAY")).getNodeKeys());
    }

    // ------------------------------------------------------------------
    // TODO-153/PR-A：identityKey 优先级（引擎原生稳定键直通）
    // ------------------------------------------------------------------

    @Test
    void identityKey非空优先_原样直通不做归一() {
        MethodRef withId = MethodRef.builder()
                .file("src/A.java").method("exec").identityKey("engine:native/Stable#Key ").build();
        assertEquals("engine:native/Stable#Key", ChainNormalizer.canonicalMethodKey(withId),
                "identityKey 仅 trim，不做大小写/分隔符归一（保持引擎原样）");
    }

    @Test
    void identityKey空白回退_fileMethod口径不变() {
        assertEquals(ChainNormalizer.canonicalMethodKey(ref("src/A.java", "exec", "String")),
                ChainNormalizer.canonicalMethodKey(MethodRef.builder()
                        .file("src/A.java").method("exec").paramTypes(Arrays.asList("String"))
                        .identityKey("  ").build()),
                "空白 identityKey 视同未携带，file#method(params) 口径不变");
    }

    @Test
    void identityKey参与链身份_引擎键与file键同节点同id() {
        MethodRef fileForm = ref("src/Sink.java", "exec");
        MethodRef engineForm = MethodRef.builder()
                .method("com.foo.Sink.exec()V").identityKey(fileFormIdentityKey()).build();
        List<MethodRef> fileNodes = Arrays.asList(ref("src/Entry.java", "handle"), fileForm);
        List<MethodRef> engineNodes = Arrays.asList(
                MethodRef.builder().method("com.foo.Entry.handle()V")
                        .identityKey("src/entry.java#handle").build(),
                engineForm);
        assertEquals(ChainNormalizer.chainId(fileForm, fileNodes),
                ChainNormalizer.chainId(fileForm, engineNodes),
                "identityKey 指向同一 canonical 键时，引擎形态与 file 形态节点同 id");
    }

    private static String fileFormIdentityKey() {
        return "src/sink.java#exec";
    }

    private static List<MethodRef> toRefs(List<String> keys, String tag) {
        java.util.List<MethodRef> refs = new java.util.ArrayList<MethodRef>(keys.size());
        for (String key : keys) {
            int hashAt = key.indexOf('#');
            refs.add(MethodRef.builder()
                    .file(hashAt > 0 ? key.substring(0, hashAt) : null)
                    .method(hashAt > 0 ? key.substring(hashAt + 1) : key)
                    .build());
        }
        return refs;
    }
}
