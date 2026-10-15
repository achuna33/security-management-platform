package com.codeaudit.code_audit_backend.audit.cpg;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-141：节点方法过滤的同名重载消歧（AVUL-SAST-00016749 根因之一）。
 *
 * <p>混淆类（desreport.b.a 全 a 重载）此前「类.方法(」前缀兜底命中全部同名方法，
 * 无 Web 入口的兄弟重载各自触发 ASSUMED 全参降级，涂抹节点级 entryAssumed。
 * 前缀兜底现要求：参数个数一致 + 逐位简单类型名一致（内部类构造器差一保护）。</p>
 */
class CPGFlowServiceMatchesMethodFilterTest {

    private static final String CLASS = "org.jeecg.modules.jmreport.desreport.b.a";

    private static boolean matches(String nodeKey, String jniSignature, String method,
            List<String> paramTypes) {
        return matches(nodeKey, jniSignature, CLASS, method, paramTypes);
    }

    private static boolean matches(String nodeKey, String jniSignature, String className,
            String method, List<String> paramTypes) {
        return CPGFlowService.matchesMethodFilter(nodeKey, jniSignature, className, method,
                paramTypes, false);
    }

    /** 目标重载 a(VO, HttpServletRequest)：描述符逐位对上即命中。 */
    @Test
    void exactOverloadMatchedByDescriptorSimpleNames() {
        String nodeKey = CLASS + ".a(Lorg/jeecg/modules/jmreport/dyndb/vo/JmreportDynamicDataSourceVo;"
                + "Ljakarta/servlet/http/HttpServletRequest;)Lorg/jeecg/modules/jmreport/common/vo/Result;";
        assertTrue(matches(nodeKey, CLASS + ".a(LLost;", "a",
                Arrays.asList("JmreportDynamicDataSourceVo", "HttpServletRequest")),
                "反编译简单类型名与图描述符简单名逐位一致应命中");
        assertFalse(matches(nodeKey, CLASS + ".a(LOther;", "a",
                Arrays.asList("com.alibaba.fastjson.JSONObject", "HttpServletRequest")),
                "同名不同参类型（兄弟重载）不得命中");
        assertFalse(matches(nodeKey, CLASS + ".a(LOther;", "a",
                Arrays.asList("HttpServletRequest", "JmreportDynamicDataSourceVo")),
                "参数顺序颠倒不得命中");
    }

    /** 同名不同元数的兄弟重载全部排除（旧口径会全部并入）。 */
    @Test
    void siblingOverloadsOfDifferentArityExcluded() {
        String nodeKey = CLASS + ".a(Ljakarta/servlet/http/HttpServletRequest;)Lorg/jeecg/modules/jmreport/common/vo/Result;";
        assertFalse(matches(nodeKey, CLASS + ".a(LOther;", "a", Collections.<String>emptyList()));
        assertFalse(matches(nodeKey, CLASS + ".a(LOther;", "a",
                Arrays.asList("HttpServletRequest", "HttpServletResponse", "JSONObject")));
        assertTrue(matches(nodeKey, CLASS + ".a(LOther;", "a",
                Arrays.asList("HttpServletRequest")));
    }

    /** 数组/泛型/包前缀/基本类型的宽松对齐。 */
    @Test
    void looseTypeAlignment() {
        String nodeKey = "x.y.Z.b([Ljava/lang/String;ILjava/util/List;)V";
        assertTrue(matches(nodeKey, "x.y.Z.b(LOther;", "x.y.Z", "b",
                Arrays.asList("String[]", "int", "java.util.List<String>")));
        String boxed = "x.y.Z.c(Ljava/lang/Integer;)V";
        assertFalse(matches(boxed, "x.y.Z.c(LOther;", "c",
                Arrays.asList("int")), "装箱类与基本类型不视为同一重载");
    }

    /** 无参数描述符的节点键：维持旧前缀口径（全命中）。 */
    @Test
    void nodeKeyWithoutDescriptorKeepsLegacyPrefixBehavior() {
        String nodeKey = CLASS + ".a(";
        assertTrue(matches(nodeKey, CLASS + ".a(LOther;", "a", Arrays.asList("Whatever")));
    }

    /** 内部类构造器：字节码描述符首参为合成 this$0，源码侧少一参仍可命中。 */
    @Test
    void innerClassConstructorToleratesSyntheticLeadingParam() {
        String nodeKey = "x.y.Outer$Inner.<init>(Lx/y/Outer;Ljava/lang/String;)V";
        assertTrue(matches(nodeKey, "x.y.Outer$Inner.<init>(LOther;", "x.y.Outer$Inner",
                "<init>", Arrays.asList("String")), "差一（合成外类引用）应命中");
        assertFalse(matches(nodeKey, "x.y.Outer$Inner.<init>(LOther;", "x.y.Outer$Inner",
                "<init>", Arrays.asList("String", "int")), "差二不得命中");
    }

    /** 完整 JNI 前缀命中（FQ 对齐场景）不受影响；B1 唯一名字兜底不受影响。 */
    @Test
    void jniPrefixAndUniqueNameFallbackUnchanged() {
        String nodeKey = "x.y.Z.b(Ljava/lang/String;)V";
        assertTrue(CPGFlowService.matchesMethodFilter(nodeKey, "x.y.Z.b(Ljava/lang/String;",
                "x.y.Z", "b", Arrays.asList("String"), false), "JNI 前缀直接命中");
        String keyOtherClass = "com.other.Z.b(Ljava/lang/String;)V";
        assertTrue(CPGFlowService.matchesMethodFilter(keyOtherClass, "x.y.Z.b(LOther;",
                "x.y.Z", "b", Arrays.asList("String"), true), "唯一名字 + 元数兜底命中");
        assertFalse(CPGFlowService.matchesMethodFilter(keyOtherClass, "x.y.Z.b(LOther;",
                "x.y.Z", "b", Arrays.asList("String", "int"), true), "元数不符兜底不命中");
    }
}
