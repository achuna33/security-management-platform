package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * 同名重载消歧回归（2026-10 · 审计第一类"SingleMethodTaintAnalyzer 同名重载取错方法"）：
 * 原实现按方法名首匹配，query(String)/query(int,String) 永远命中 methods 列表第一个；
 * 修复后 entry 携带参数签名（源码型/JVM 描述符型）时按参数个数+类型简单名消歧，
 * 不可分辨时回退首匹配（不恶化）。
 */
class SingleMethodTaintAnalyzerOverloadTest {

    private static CodeParser.ParseResult parse(String source) {
        return new DefaultCodeParser().parseSourceCode(source);
    }

    private static final String OVERLOADS =
            "package com.foo;\n"
            + "public class Svc {\n"
            + "    public String query(String keyword) { return keyword; }\n"
            + "    public String query(int page, String keyword) { return page + keyword; }\n"
            + "    public String query(java.util.List<String> ids) { return ids.toString(); }\n"
            + "}\n";

    @Test
    void sourceStyleSignatureDisambiguatesOverloads() {
        CodeParser.ParseResult result = parse(OVERLOADS);
        CodeParser.MethodInfo one = SingleMethodTaintAnalyzer.findMethod(
                result, "com.foo.Svc.query(String)");
        CodeParser.MethodInfo two = SingleMethodTaintAnalyzer.findMethod(
                result, "com.foo.Svc.query(int, String)");
        assertNotNull(one);
        assertNotNull(two);
        assertEquals(1, one.getParameters().size(), "query(String) 应命中单参重载");
        assertEquals(2, two.getParameters().size(), "query(int,String) 应命中双参重载");
    }

    @Test
    void jvmDescriptorStyleSignatureDisambiguatesOverloads() {
        CodeParser.ParseResult result = parse(OVERLOADS);
        CodeParser.MethodInfo two = SingleMethodTaintAnalyzer.findMethod(
                result, "com.foo.Svc.query2(ILjava/lang/String;)V".replace("query2", "query"));
        assertEquals(2, two.getParameters().size(), "JVM 描述符形态应命中双参重载");

        CodeParser.MethodInfo list = SingleMethodTaintAnalyzer.findMethod(
                result, "com.foo.Svc.query(Ljava/util/List;)V".replace("query", "query"));
        assertEquals(1, list.getParameters().size());
        assertTrue(list.getParameters().get(0).getType().startsWith("java.util.List"),
                "描述符 List 应命中 List 重载而非首个 String 重载，实际 type="
                        + list.getParameters().get(0).getType());
    }

    @Test
    void noSignatureFallsBackToFirstNameMatch() {
        CodeParser.ParseResult result = parse(OVERLOADS);
        CodeParser.MethodInfo fallback = SingleMethodTaintAnalyzer.findMethod(
                result, "com.foo.Svc.query");
        assertNotNull(fallback, "entry 无签名时回退名字首匹配（旧行为不恶化）");
    }

    @Test
    void unknownMethodAndNullEntryAreSafe() {
        CodeParser.ParseResult result = parse(OVERLOADS);
        assertNull(SingleMethodTaintAnalyzer.findMethod(result, "com.foo.Svc.missing"));
        assertNull(SingleMethodTaintAnalyzer.findMethod(null, "com.foo.Svc.query"));
        // null entry：base="" → name=""，类内无空名方法 → null（不抛异常）
        assertNull(SingleMethodTaintAnalyzer.findMethod(result, null));
    }
}
