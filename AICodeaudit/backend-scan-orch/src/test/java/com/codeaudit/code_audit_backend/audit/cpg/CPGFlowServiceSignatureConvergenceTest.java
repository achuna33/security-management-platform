package com.codeaudit.code_audit_backend.audit.cpg;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 断链架构重构 Phase 1 golden：污点引擎签名解析迁移统一模型（callgraph.signature）后，
 * 此前两处已证实的潜伏断链只允许「从错误变正确」——
 * <ol>
 *     <li>泛型切参错：旧私有 parseParameterTypesFromSignature 朴素 split(",")，
 *         {@code Map<String, Integer>} 形参被切成两段 → JNI 前缀错 → 整跳被 skip（断链）。</li>
 *     <li>装箱/原始类型断链：图节点原始描述符（Z/I）vs 源码/反编译侧装箱名（Boolean/Integer），
 *         严格档零命中时按 DescriptorMatcher 装箱等价三档兜底；有严格命中时保持严格防重载涂抹。</li>
 * </ol>
 */
class CPGFlowServiceSignatureConvergenceTest {

    private static CodeParser.MethodInfo method(String name, String signature) {
        CodeParser.MethodInfo info = new CodeParser.MethodInfo();
        info.setName(name);
        info.setSignature(signature);
        return info;
    }

    /** 泛型参数：键生成 FQ 化 + 泛型感知切参——旧实现切错参个导致整跳 skip。 */
    @Test
    void genericParamMethodNoLongerSkipped() {
        List<CodeParser.MethodInfo> methods = new ArrayList<>();
        methods.add(method("g", "void g(Map<String, Integer> m)"));
        methods.add(method("other", "void other(int x)"));

        String nodeKey = "x.y.Z.g(Ljava/util/Map;)V";
        // 严格档即有命中（JNI 前缀 FQ 对齐），不再依赖唯一名兜底
        assertEquals(1, CPGFlowService.countStrictFilterMatches(methods, nodeKey, "x.y.Z"));

        List<String> paramTypes = Arrays.asList("Map<String, Integer>");
        String jniSignature = CPGFlowService.hopMethodKey("x.y.Z", "g", paramTypes);
        assertEquals("x.y.Z.g(Ljava/util/Map;)", jniSignature);
        assertTrue(CPGFlowService.matchesMethodFilter(nodeKey, jniSignature, "x.y.Z", "g",
                        paramTypes, false),
                "泛型形参方法经统一解析后应以前缀精确命中，而非整跳 skip");
    }

    /** 装箱断链：严格档零命中 → 装箱等价兜底命中（Z vs Boolean）。 */
    @Test
    void boxedParamRescuedWhenNoStrictMatch() {
        List<CodeParser.MethodInfo> methods = new ArrayList<>();
        methods.add(method("f", "void f(Boolean flag)"));

        String nodeKey = "x.y.Z.f(Z)V";
        assertEquals(0, CPGFlowService.countStrictFilterMatches(methods, nodeKey, "x.y.Z"),
                "Z 描述符 vs Boolean 源码形参：严格档应零命中");

        List<String> paramTypes = Arrays.asList("Boolean");
        String jniSignature = CPGFlowService.hopMethodKey("x.y.Z", "f", paramTypes);
        assertFalse(CPGFlowService.matchesMethodFilter(nodeKey, jniSignature, "x.y.Z", "f",
                        paramTypes, false),
                "严格档（boxingLenient=false）保持 TODO-141 口径：不视为同一重载");
        assertTrue(CPGFlowService.matchesMethodFilter(nodeKey, jniSignature, "x.y.Z", "f",
                        paramTypes, false, true),
                "严格档零命中时装箱兜底应命中（Z↔Boolean），消除整跳 skip");
    }

    /** 防涂抹：f(Integer)/f(int) 双重载并存且图节点为 I 时，严格档命中 f(int)、装箱兜底不启用。 */
    @Test
    void dualBoxedOverloadsStayDisambiguated() {
        List<CodeParser.MethodInfo> methods = new ArrayList<>();
        methods.add(method("f", "void f(Integer count)"));
        methods.add(method("f", "void f(int count)"));

        String intNodeKey = "x.y.Z.f(I)V";
        assertTrue(CPGFlowService.countStrictFilterMatches(methods, intNodeKey, "x.y.Z") >= 1,
                "f(int) 严格档应命中 I 描述符节点");
        assertFalse(CPGFlowService.matchesMethodFilter(intNodeKey,
                        CPGFlowService.hopMethodKey("x.y.Z", "f", Arrays.asList("Integer")),
                        "x.y.Z", "f", Arrays.asList("Integer"), false),
                "严格档已有命中时 f(Integer) 不得涂抹到 f(I) 节点");

        // 图节点 Z、源码双重载 f(Boolean)/f(int)：装箱兜底只应命中 f(Boolean)
        String boolNodeKey = "x.y.Z.f(Z)V";
        assertTrue(CPGFlowService.matchesMethodFilter(boolNodeKey,
                        CPGFlowService.hopMethodKey("x.y.Z", "f", Arrays.asList("Boolean")),
                        "x.y.Z", "f", Arrays.asList("Boolean"), false, true));
        assertFalse(CPGFlowService.matchesMethodFilter(boolNodeKey,
                        CPGFlowService.hopMethodKey("x.y.Z", "f", Arrays.asList("int")),
                        "x.y.Z", "f", Arrays.asList("int"), false, true),
                "装箱等价只在八大装箱对之间成立，int ≠ boolean");
    }

    /** 字节码形签名（name+descriptor）此前解析得空参键（前缀恒过、全重载涂抹），现按描述符精确分派。 */
    @Test
    void bytecodeFormSignatureNowProducesPreciseKey() {
        String nodeKeyStringOverload = "x.y.Z.h(Ljava/lang/String;)V";
        String jniString = CPGFlowService.hopMethodKey("x.y.Z", "h",
                com.codeaudit.code_audit_backend.callgraph.signature.JvmTypeConverter
                        .parseParameterTypesFromSignature("h(Ljava/lang/String;)V"));
        assertEquals("x.y.Z.h(Ljava/lang/String;)", jniString);

        List<CodeParser.MethodInfo> methods = new ArrayList<>();
        methods.add(method("h", "h(Ljava/lang/String;)V"));
        methods.add(method("h", "h(I)V"));
        assertEquals(1, CPGFlowService.countStrictFilterMatches(methods, nodeKeyStringOverload, "x.y.Z"),
                "字节码形签名应精确分派到对应重载，而非空参前缀全涂抹");
    }

    /** descriptorParamSimpleNames / descriptorArity 委托统一解析后的口径回归。 */
    @Test
    void descriptorHelpersKeepSimpleAndAritySemantics() {
        List<String> names = CPGFlowService.descriptorParamSimpleNames(
                "x.y.Z.b([Ljava/lang/String;ILcom/foo/Bar$Baz;)V");
        assertEquals(Arrays.asList("String[]", "int", "Bar$Baz"), names);
        assertEquals(Integer.valueOf(3), CPGFlowService.descriptorArity(
                "x.y.Z.b([Ljava/lang/String;ILcom/foo/Bar$Baz;)V"));
        assertEquals(Integer.valueOf(2), CPGFlowService.descriptorArity("x.y.Z.b(II)V"));
    }
}
