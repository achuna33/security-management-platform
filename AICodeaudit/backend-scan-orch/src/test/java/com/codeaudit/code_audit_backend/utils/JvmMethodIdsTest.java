package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * JvmMethodIds（单一 id 构造路径目标形态）的规范语义单测。
 *
 * <p>本测试钉住的是<b>目标语义</b>；现状分歧台账见
 * {@code com.codeaudit.code_audit_backend.utils.callgraph.DescriptorDivergenceLedgerTest}——
 * 迁移第 3 步（legacy 编码器委托本模块）完成后两者必须逐条对齐。</p>
 */
class JvmMethodIdsTest {

    private static final UnaryOperator<String> IDENTITY = type -> type;

    // ── normalizeIndexId：语义与现状 toAstMethodId 逐字节一致 ──────────────

    @Test
    void normalizeIndexIdTruncatesReturnTypeAndFixesByteArray() {
        assertNull(JvmMethodIds.normalizeIndexId(null));
        assertEquals("noParens", JvmMethodIds.normalizeIndexId("noParens"));
        assertEquals("Foo.bar(I", JvmMethodIds.normalizeIndexId("Foo.bar(I"));
        // 字节码索引 id 含返回类型尾巴 → 截断
        assertEquals("com.x.Foo.save(J)",
                JvmMethodIds.normalizeIndexId("com.x.Foo.save(J)V"));
        assertEquals("com.x.Foo.<init>(Ljava/lang/String;)",
                JvmMethodIds.normalizeIndexId("com.x.Foo.<init>(Ljava/lang/String;)V"));
        // 源码索引对 byte[] 记 Lbyte[]; → 归一为 [B
        assertEquals("com.x.Foo.save([B)",
                JvmMethodIds.normalizeIndexId("com.x.Foo.save(Lbyte[];)"));
        // 已是规范形态 → 恒等
        assertEquals("com.x.Foo.save([B)",
                JvmMethodIds.normalizeIndexId("com.x.Foo.save([B)V"));
        // 嵌套数组组合安全：[Lbyte[]; → [[B
        assertEquals("com.x.Foo.save([[B)",
                JvmMethodIds.normalizeIndexId("com.x.Foo.save([Lbyte[];)"));
    }

    // ── parameterDescriptor：规范类型编码器 ───────────────────────────────

    @Test
    void parameterDescriptorEncodesPrimitivesAndNull() {
        assertEquals("V", JvmMethodIds.parameterDescriptor("void", null, null));
        assertEquals("Z", JvmMethodIds.parameterDescriptor("boolean", null, null));
        assertEquals("B", JvmMethodIds.parameterDescriptor("byte", null, null));
        assertEquals("C", JvmMethodIds.parameterDescriptor("char", null, null));
        assertEquals("S", JvmMethodIds.parameterDescriptor("short", null, null));
        assertEquals("I", JvmMethodIds.parameterDescriptor("int", null, null));
        assertEquals("J", JvmMethodIds.parameterDescriptor("long", null, null));
        assertEquals("F", JvmMethodIds.parameterDescriptor("float", null, null));
        assertEquals("D", JvmMethodIds.parameterDescriptor("double", null, null));
        // 刻意与 toJvmType 的 null→V 分歧：参数位置 null/空串回退 Object 占位
        assertEquals("Ljava/lang/Object;", JvmMethodIds.parameterDescriptor(null, null, null));
        assertEquals("Ljava/lang/Object;", JvmMethodIds.parameterDescriptor("  ", null, null));
    }

    @Test
    void parameterDescriptorEncodesArraysAndVarargs() {
        assertEquals("[B", JvmMethodIds.parameterDescriptor("byte[]", null, null));
        assertEquals("[[B", JvmMethodIds.parameterDescriptor("byte[][]", null, null));
        assertEquals("[B", JvmMethodIds.parameterDescriptor("byte...", null, null));
        assertEquals("[Ljava/lang/String;", JvmMethodIds.parameterDescriptor("String...", null, null));
        assertEquals("[Ljava/lang/String;", JvmMethodIds.parameterDescriptor("String[]", null, null));
        // 刻意修复 legacy toJvmDesc 的顺序缺陷：泛型 varargs 不丢维度
        // （toJvmDesc 先剥泛型后查省略号，"List<String>..." 只得 Ljava/util/List;）
        assertEquals("[Ljava/util/List;",
                JvmMethodIds.parameterDescriptor("List<String>...", null, null));
        assertEquals("[Ljava/util/List;",
                JvmMethodIds.parameterDescriptor("List<String>[]", null, null));
    }

    @Test
    void parameterDescriptorStripsGenerics() {
        assertEquals("Ljava/util/List;",
                JvmMethodIds.parameterDescriptor("List<String>", null, null));
        assertEquals("Ljava/util/Map;",
                JvmMethodIds.parameterDescriptor("Map<String, java.util.List<byte[]>>", null, null));
    }

    @Test
    void parameterDescriptorResolvesViaImportMapThenImplicitTableThenResolver() {
        Map<String, String> importMap = new HashMap<String, String>();
        importMap.put("MultipartFile", "org.springframework.web.multipart.MultipartFile");
        // importMap 命中优先
        assertEquals("Lorg/springframework/web/multipart/MultipartFile;",
                JvmMethodIds.parameterDescriptor("MultipartFile", importMap, null));
        // 点分 FQN 直通（交索引解析回调归一）
        assertEquals("Lcom/acme/Foo;",
                JvmMethodIds.parameterDescriptor("com.acme.Foo", null, null));
        // 隐式类型表：legacy toJvmType 表不认识、AST 表认识的简名（两表现状分歧点）
        assertEquals("Ljava/net/URL;", JvmMethodIds.parameterDescriptor("URL", null, null));
        assertEquals("Ljava/time/LocalDateTime;",
                JvmMethodIds.parameterDescriptor("LocalDateTime", null, null));
        assertEquals("Lorg/springframework/http/ResponseEntity;",
                JvmMethodIds.parameterDescriptor("ResponseEntity", null, null));
        // 未知简名：回落索引解析回调，仍未知则原样透传（宁弃勿猜口径与 legacy 一致）
        assertEquals("LUnknown;", JvmMethodIds.parameterDescriptor("Unknown", null, IDENTITY));
    }

    @Test
    void parameterDescriptorNormalizesNestedTypeThroughIndexResolver() {
        // 索引解析回调语义同 resolveIndexedTypeName：Outer.Inner → Outer$Inner（已索引时）
        UnaryOperator<String> resolver = type -> "com.acme.Outer.Inner".equals(type)
                ? "com.acme.Outer$Inner" : type;
        assertEquals("Lcom/acme/Outer$Inner;",
                JvmMethodIds.parameterDescriptor("com.acme.Outer.Inner", null, resolver));
        // importMap 命中值同样过回调归一
        Map<String, String> importMap = new HashMap<String, String>();
        importMap.put("Inner", "com.acme.Outer.Inner");
        assertEquals("Lcom/acme/Outer$Inner;",
                JvmMethodIds.parameterDescriptor("Inner", importMap, resolver));
    }

    // ── methodNodeId：规范 key 形状（不含返回类型）────────────────────────

    @Test
    void methodNodeIdBuildsCanonicalShapeWithoutReturnType() {
        assertEquals("com.acme.Ledger.save([B)",
                JvmMethodIds.methodNodeId("com.acme.Ledger", "save",
                        Collections.singletonList("byte[]"), null, null));
        assertEquals("com.acme.Ledger.append([Ljava/lang/String;)",
                JvmMethodIds.methodNodeId("com.acme.Ledger", "append",
                        Collections.singletonList("String..."), null, null));
        assertEquals("com.acme.Ledger.m()",
                JvmMethodIds.methodNodeId("com.acme.Ledger", "m", null, null, null));
        assertEquals("com.acme.Ledger.m()",
                JvmMethodIds.methodNodeId("com.acme.Ledger", "m",
                        Collections.<String>emptyList(), null, null));
        assertEquals("com.acme.Ledger.m(Ljava/lang/Long;Ljava/lang/String;)",
                JvmMethodIds.methodNodeId("com.acme.Ledger", "m",
                        Arrays.asList("Long", "String"), null, null));
    }

    // ── implicitTypeFqn：统一隐式表（AST 表超集）──────────────────────────

    /**
     * 统一表必须覆盖 legacy toJvmType 兜底表的全部条目（超集核对；
     * 取 toJvmType 有而直观易漏的代表性条目——java.lang / java.util / java.io 三段）。
     */
    @Test
    void implicitTableCoversLegacyEntries() {
        // java.lang 段
        for (String simple : Arrays.asList("Object", "String", "Character", "Iterable",
                "Comparable", "Enum", "Void", "StringBuilder", "StringBuffer",
                "RuntimeException", "Throwable", "Error")) {
            assertEquals("java.lang." + simple, JvmMethodIds.implicitTypeFqn(simple),
                    "legacy java.lang 条目缺失: " + simple);
        }
        // java.util 段（Callable 在 java.util.concurrent）
        for (String simple : Arrays.asList("List", "ArrayList", "LinkedHashMap", "Optional",
                "Properties", "Date", "UUID", "Deque", "Stack")) {
            assertEquals("java.util." + simple, JvmMethodIds.implicitTypeFqn(simple),
                    "legacy java.util 条目缺失: " + simple);
        }
        assertEquals("java.util.concurrent.Callable", JvmMethodIds.implicitTypeFqn("Callable"));
        // java.io 段
        for (String simple : Arrays.asList("InputStream", "File", "IOException",
                "Serializable", "PrintWriter", "FileOutputStream")) {
            assertEquals("java.io." + simple, JvmMethodIds.implicitTypeFqn(simple),
                    "legacy java.io 条目缺失: " + simple);
        }
        // AST 表独有的广度抽查（net/nio/time/stream/concurrent/javax/Spring）
        for (String simple : Arrays.asList("URL", "Path", "LocalDateTime", "Stream",
                "AtomicInteger", "HttpServletRequest", "ResponseEntity", "ObjectMapper")) {
            assertNotNull(JvmMethodIds.implicitTypeFqn(simple),
                    "AST 表广度条目缺失: " + simple);
        }
        // 未知/null 哨兵
        assertNull(JvmMethodIds.implicitTypeFqn("NotAKnownType"));
        assertNull(JvmMethodIds.implicitTypeFqn(null));
        assertNull(JvmMethodIds.implicitTypeFqn(""));
    }
}
