package com.codeaudit.code_audit_backend.callgraph.signature;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 覆盖三条被收敛进 {@link DescriptorMatcher} 的模糊匹配规则，用例取自本次会话
 * 实际修复过的三个断链 bug：
 * <ul>
 *     <li>{@code MethodCallGraphGenerator.matchingDeclaredMethods} 的唯一候选误过滤；</li>
 *     <li>{@code CallChainSignatureUtils.unboxJniDescriptors} 的装箱/原始类型断链
 *     （{@code OrderUtil.<init>(Ljava/lang/String;Ljava/lang/Boolean;)V}）；</li>
 *     <li>{@code CallChainAuditContext.resolveFrameByMethodHint} 的无包名简单类名匹配。</li>
 * </ul>
 */
class DescriptorMatcherTest {

    private static final String CHAIN_SIG =
            "com.example.vuln.controller.FileUploadController.uploadFileWithSizeCheck"
                    + "(Lorg/springframework/web/multipart/MultipartFile;)Ljava/lang/String;";

    // ---- 规则 1：候选唯一时跳过描述符过滤 ----

    @Test
    void disambiguateByDescriptor_singleCandidate_bypassesDescriptorFilterEvenOnMismatch() {
        // 对应 OrderController -> OrderService 接口桥接：唯一实现候选不应被不精确的
        // AST 实参类型推断误过滤掉。
        List<String> candidates = Collections_singletonList("OrderServiceImpl.getList(Ljava/lang/String;)V");
        List<String> resolved = DescriptorMatcher.disambiguateByDescriptor(
                candidates,
                "(Ljava/lang/Integer;)V",
                "(Ljava/lang/Integer;)V",
                c -> c.substring(c.indexOf('(')),
                c -> c.substring(c.indexOf('(')),
                (candidateParams, callParams) -> false);
        assertEquals(candidates, resolved);
    }

    @Test
    void disambiguateByDescriptor_multipleCandidates_narrowsByExactThenParamThenCompatible() {
        List<String> candidates = Arrays.asList(
                "Impl.m(Ljava/lang/String;)V",
                "Impl.m(Ljava/lang/Integer;)V");
        List<String> resolved = DescriptorMatcher.disambiguateByDescriptor(
                candidates,
                "(Ljava/lang/String;)V",
                "(Ljava/lang/String;)V",
                c -> c.substring(c.indexOf('(')),
                c -> c.substring(c.indexOf('(')),
                (candidateParams, callParams) -> false);
        assertEquals(1, resolved.size());
        assertEquals("Impl.m(Ljava/lang/String;)V", resolved.get(0));
    }

    @Test
    void disambiguateByDescriptor_noDescriptor_returnsAllCandidatesUnfiltered() {
        List<String> candidates = Arrays.asList("A.m()V", "B.m()V");
        List<String> resolved = DescriptorMatcher.disambiguateByDescriptor(
                candidates, null, null, c -> c, c -> c, (a, b) -> false);
        assertEquals(candidates, resolved);
    }

    // ---- 规则 2：装箱/原始类型等价 ----

    @Test
    void unboxJniDescriptors_replacesBoxedBooleanWithPrimitive() {
        // 对应 OrderUtil.<init>(Ljava/lang/String;Ljava/lang/Boolean;)V 断链场景：
        // AI 请求装箱 Boolean，真实构造函数是原始类型 boolean。
        String requested = "com.xq.tmall.util.OrderUtil.<init>(Ljava/lang/String;Ljava/lang/Boolean;)V";
        String unboxed = DescriptorMatcher.unboxJniDescriptors(requested);
        assertEquals("com.xq.tmall.util.OrderUtil.<init>(Ljava/lang/String;Z)V", unboxed);
    }

    @Test
    void unboxJniDescriptors_noBoxedTypes_returnsSameInstance() {
        String sig = "com.example.Foo.bar(Ljava/lang/String;)V";
        assertEquals(sig, DescriptorMatcher.unboxJniDescriptors(sig));
    }

    @Test
    void allLookupKeys_containsChainSignatureAndStripped() {
        List<String> keys = DescriptorMatcher.allLookupKeys(CHAIN_SIG);
        assertTrue(keys.contains(CHAIN_SIG));
        assertTrue(keys.contains(JvmTypeConverter.stripReturnDescriptor(CHAIN_SIG)));
    }

    @Test
    void allLookupKeys_includesUnboxedVariantForBoxedConstructor() {
        String requested = "com.xq.tmall.util.OrderUtil.<init>(Ljava/lang/String;Ljava/lang/Boolean;)V";
        List<String> keys = DescriptorMatcher.allLookupKeys(requested);
        assertTrue(keys.contains("com.xq.tmall.util.OrderUtil.<init>(Ljava/lang/String;Z)V"),
                "expected unboxed constructor variant in: " + keys);
        // 构造函数类名别名（<init> <-> 简单类名）也应在装箱展开后的变体上生成
        assertTrue(keys.contains("com.xq.tmall.util.OrderUtil.OrderUtil(Ljava/lang/String;Z)V"),
                "expected constructor alias for unboxed variant in: " + keys);
    }

    @Test
    void normalizeConstructorSignature_emptyMethodNameBecomesInit() {
        assertEquals("com.example.Foo.<init>(Ljava/lang/String;)V",
                DescriptorMatcher.normalizeConstructorSignature("com.example.Foo.(Ljava/lang/String;)V"));
        // 已经是 <init> 形式或普通方法名时原样返回
        assertEquals(CHAIN_SIG, DescriptorMatcher.normalizeConstructorSignature(CHAIN_SIG));
    }

    // ---- 规则 3：无包名简单类名匹配 ----

    @Test
    void simpleNameMatches_unqualifiedRequestMatchesFqnSimpleName() {
        // 对应 AI 返回 "OrderService.getList" 而链帧的真实类是 com.xq.tmall.service.OrderService。
        assertTrue(DescriptorMatcher.simpleNameMatches("OrderService", "com.xq.tmall.service.OrderService"));
        // 对于内部类，simple name 是外部类名
        assertTrue(DescriptorMatcher.simpleNameMatches("OrderService", "com.xq.tmall.service.OrderService$Inner"));
    }

    @Test
    void simpleNameMatches_qualifiedRequestNeverMatches() {
        // 请求本身带包名时不走这条兜底规则（避免和精确匹配规则冲突）。
        assertFalse(DescriptorMatcher.simpleNameMatches("com.xq.tmall.service.OrderService",
                "com.xq.tmall.service.OrderService"));
    }

    @Test
    void isSameOrEnclosingClassName_handlesNestedClassNaming() {
        // 源码归档只有 Outer.java，字节码/JNI 请求可能指向 Outer$Inner。
        assertTrue(DescriptorMatcher.isSameOrEnclosingClassName("Outer", "Outer$Inner"));
        assertTrue(DescriptorMatcher.isSameOrEnclosingClassName("Outer$Inner", "Outer"));
        assertTrue(DescriptorMatcher.isSameOrEnclosingClassName("Outer", "Outer"));
        assertFalse(DescriptorMatcher.isSameOrEnclosingClassName("Outer", "Other"));
    }

    @Test
    void unboxSimpleTypeName_eightBoxedPrimitives() {
        // Phase 1：简单类名形态的装箱等价（与 unboxJniDescriptors 同则），
        // 供污点引擎严格档零命中时的三档兜底使用。
        assertEquals("boolean", DescriptorMatcher.unboxSimpleTypeName("Boolean"));
        assertEquals("int", DescriptorMatcher.unboxSimpleTypeName("Integer"));
        assertEquals("long", DescriptorMatcher.unboxSimpleTypeName("Long"));
        assertEquals("double", DescriptorMatcher.unboxSimpleTypeName("Double"));
        assertEquals("byte", DescriptorMatcher.unboxSimpleTypeName("Byte"));
        assertEquals("char", DescriptorMatcher.unboxSimpleTypeName("Character"));
        assertEquals("short", DescriptorMatcher.unboxSimpleTypeName("Short"));
        assertEquals("float", DescriptorMatcher.unboxSimpleTypeName("Float"));
        // 非装箱名与原始名原样返回；装箱等价不得跨原始类型成立
        assertEquals("String", DescriptorMatcher.unboxSimpleTypeName("String"));
        assertEquals("int", DescriptorMatcher.unboxSimpleTypeName("int"));
        assertEquals("boolean", DescriptorMatcher.unboxSimpleTypeName("boolean"));
    }

    private static List<String> Collections_singletonList(String value) {
        return java.util.Collections.singletonList(value);
    }
}
