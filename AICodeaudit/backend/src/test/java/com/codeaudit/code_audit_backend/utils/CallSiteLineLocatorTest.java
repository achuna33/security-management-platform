package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CallSiteLineLocatorTest {

    private static final String SERVICE_SOURCE =
            "package com.example.service;\n"
                    + "import java.sql.PreparedStatement;\n"
                    + "public class UserService {\n"
                    + "    public void handle(String sql) throws Exception {\n"
                    + "        PreparedStatement stmt = null;\n"
                    + "        stmt.execute(sql);\n"
                    + "    }\n"
                    + "    public void other() {\n"
                    + "        System.out.println(\"x\");\n"
                    + "    }\n"
                    + "}\n";

    @Test
    void locate_methodCallInCallerMethod() {
        String logicalId = "java.sql.PreparedStatement.execute(Ljava/lang/String;)Z";
        int line = CallSiteLineLocator.locate(SERVICE_SOURCE, "handle", logicalId, 3);
        assertEquals(6, line);
    }

    @Test
    void locate_scopedToCallerMethodName() {
        String logicalId = "java.io.PrintStream.println(Ljava/lang/String;)V";
        int line = CallSiteLineLocator.locate(SERVICE_SOURCE, "handle", logicalId, 0);
        assertEquals(0, line);
    }

    @Test
    void locate_disambiguatesWithPrimaryLine() {
        String source =
                "package com.example;\n"
                        + "public class Foo {\n"
                        + "    public void run() {\n"
                        + "        bar(\"a\");\n"
                        + "        bar(\"b\");\n"
                        + "    }\n"
                        + "    private void bar(String s) {}\n"
                        + "}\n";
        String logicalId = "com.example.Foo.bar(Ljava/lang/String;)V";
        int line = CallSiteLineLocator.locate(source, "run", logicalId, 4);
        assertEquals(5, line);
    }

    @Test
    void locate_constructorCall() {
        String source =
                "package com.example;\n"
                        + "import java.io.FileReader;\n"
                        + "public class ReaderService {\n"
                        + "    public void read(String path) throws Exception {\n"
                        + "        FileReader reader = new FileReader(path);\n"
                        + "        reader.close();\n"
                        + "    }\n"
                        + "}\n";
        String logicalId = "java.io.FileReader.(Ljava/lang/String;)V";
        int line = CallSiteLineLocator.locate(source, "read", logicalId, 3);
        assertEquals(5, line);
    }

    @Test
    void locate_returnsZeroWhenCalleeLogicalIdInvalid() {
        assertEquals(0, CallSiteLineLocator.locate(SERVICE_SOURCE, "handle", "invalid", 0));
    }

    // ---- 调用链定位功能测试（CL-02/05）暴露的形态：链式调用接收者、接口/子类型接收者、同名重载的调用方 ----

    @Test
    void locateDetail_chainedStaticReceiver_matchesByNameOnly() {
        String source =
                "package org.x;\n"
                        + "public class l {\n"
                        + "    public static String c(String execStr) {\n"
                        + "        try {\n"
                        + "            Process p = Runtime.getRuntime().exec(execStr);\n"
                        + "        } catch (Exception e) {\n"
                        + "        }\n"
                        + "        return null;\n"
                        + "    }\n"
                        + "}\n";
        // 旧实现：exec 的接收者是另一个方法调用，解析不出类型 → 直接放弃 → 0
        CallSiteLineLocator.Location location = CallSiteLineLocator.locateDetailed(
                source, "c", "org.x.l.c(Ljava/lang/String;)Ljava/lang/String;",
                "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;", 0);
        assertEquals(5, location.getLine());
        assertEquals(CallSiteLineLocator.MatchLevel.NAME_ONLY, location.getMatchLevel());
    }

    @Test
    void locateDetail_chainedConstructorReceiver_matchesByNameOnly() {
        String source =
                "package org.x;\n"
                        + "public class t {\n"
                        + "    private static boolean probe(String pythonBin) {\n"
                        + "        Process p = new ProcessBuilder(pythonBin, \"--version\").redirectErrorStream(true).start();\n"
                        + "        return p != null;\n"
                        + "    }\n"
                        + "}\n";
        CallSiteLineLocator.Location location = CallSiteLineLocator.locateDetailed(
                source, "probe", "org.x.t.probe(Ljava/lang/String;)Z", "java.lang.ProcessBuilder.start()Ljava/lang/Process;", 0);
        assertEquals(4, location.getLine());
        assertEquals(CallSiteLineLocator.MatchLevel.NAME_ONLY, location.getMatchLevel());
    }

    @Test
    void locateDetail_jdkSubtypeReceiver_isExact() {
        String source =
                "package org.x;\n"
                        + "import java.io.OutputStreamWriter;\n"
                        + "import java.io.Writer;\n"
                        + "public class w {\n"
                        + "    public static void a(Writer out, String jsonStr) throws Exception {\n"
                        + "        OutputStreamWriter write = new OutputStreamWriter(out);\n"
                        + "        write.write(jsonStr);\n"
                        + "    }\n"
                        + "}\n";
        // 变量声明类型 OutputStreamWriter，调用图记录的被调方是父类 Writer.write
        CallSiteLineLocator.Location location = CallSiteLineLocator.locateDetailed(
                source, "a", "org.x.w.a(Ljava/io/Writer;Ljava/lang/String;)V",
                "java.io.Writer.write(Ljava/lang/String;)V", 0);
        assertEquals(7, location.getLine());
        assertEquals(CallSiteLineLocator.MatchLevel.EXACT, location.getMatchLevel());
    }

    @Test
    void locateDetail_interfaceTypedFieldCallingImpl_isNameOnly() {
        String source =
                "package org.x.svc;\n"
                        + "public class Ctrl {\n"
                        + "    private IExportService exporter;\n"
                        + "    public void handle(String a, String b, String c, String d) {\n"
                        + "        this.exporter.exportMore(a, b, c, d);\n"
                        + "    }\n"
                        + "}\n";
        // 字段声明为接口，调用图记录的被调方是实现类
        CallSiteLineLocator.Location location = CallSiteLineLocator.locateDetailed(
                source, "handle", "org.x.svc.Ctrl.handle(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
                "org.x.svc.impl.ExportServiceImpl.exportMore(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V", 0);
        assertEquals(5, location.getLine());
        assertEquals(CallSiteLineLocator.MatchLevel.NAME_ONLY, location.getMatchLevel());
    }

    @Test
    void locateDetail_unrelatedJdkReceiver_isNotACandidate() {
        String source =
                "package org.x;\n"
                        + "import java.io.File;\n"
                        + "public class f {\n"
                        + "    private File other;\n"
                        + "    public void run(String cmd) {\n"
                        + "        other.exec(cmd);\n"
                        + "    }\n"
                        + "}\n";
        // JDK 类之间不相容说明确实是别的方法：不放行成 NAME_ONLY
        CallSiteLineLocator.Location location = CallSiteLineLocator.locateDetailed(
                source, "run", "org.x.f.run(Ljava/lang/String;)V",
                "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;", 0);
        assertEquals(0, location.getLine());
        assertTrue(location.getNearMisses().isEmpty());
    }

    @Test
    void locateDetail_callOnFreshObjectOrCast_hasKnownReceiverType() {
        String source =
                "package org.x;\n"
                        + "import org.x.util.i;\n"
                        + "public class r {\n"
                        + "    public String q(String path, String name) {\n"
                        + "        String jsonStr = new i().a(path, name + \".json\");\n"
                        + "        return jsonStr;\n"
                        + "    }\n"
                        + "    public String r(Object raw, String path, String name) {\n"
                        + "        return ((i)raw).a(path, name);\n"
                        + "    }\n"
                        + "    public String q(String path, String name, Object other) {\n"
                        + "        return q.a(path, String.class);\n"
                        + "    }\n"
                        + "}\n";
        String callee = "org.x.util.i.a(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";
        // new i().a(…) 的接收者类型就是 i（确定可知）
        CallSiteLineLocator.Location fresh = CallSiteLineLocator.locateDetailed(
                source, "q", "org.x.r.q(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", callee, 0);
        assertEquals(5, fresh.getLine());
        assertEquals(CallSiteLineLocator.MatchLevel.EXACT, fresh.getMatchLevel());
        // ((i) raw).a(…) 强转同理
        CallSiteLineLocator.Location cast = CallSiteLineLocator.locateDetailed(
                source, "r", "org.x.r.r(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", callee, 0);
        assertEquals(9, cast.getLine());
        assertEquals(CallSiteLineLocator.MatchLevel.EXACT, cast.getMatchLevel());
    }

    @Test
    void locateDetail_callerLogicalIdRestrictsToSameArityOverload() {
        String source =
                "package org.x;\n"
                        + "public class C {\n"
                        + "    void a(String s) { b(\"x\"); }\n"
                        + "    void a(int n) { b(\"y\"); }\n"
                        + "    void b(String s) { }\n"
                        + "}\n";
        String callee = "org.x.C.b(Ljava/lang/String;)V";
        // 不带调用方描述符：两个同名重载（形参个数相同）里各有一处 → 歧义
        CallSiteLineLocator.Location ambiguous = CallSiteLineLocator.locateDetailed(source, "a", null, callee, 0);
        assertEquals(0, ambiguous.getLine());
        assertTrue(ambiguous.isAmbiguous());
        // 带调用方描述符：形参个数相同，按形参类型（int）限定到 a(int)
        CallSiteLineLocator.Location located = CallSiteLineLocator.locateDetailed(source, "a", "org.x.C.a(I)V", callee, 0);
        assertEquals(4, located.getLine());
        assertEquals(CallSiteLineLocator.MatchLevel.EXACT, located.getMatchLevel());
        CallSiteLineLocator.Location other = CallSiteLineLocator.locateDetailed(source, "a", "org.x.C.a(Ljava/lang/String;)V", callee, 0);
        assertEquals(3, other.getLine());
    }

    @Test
    void locateDetail_callerTypeNamesDoNotMatch_fallsBackToArity() {
        String source =
                "package org.x;\n"
                        + "public class D {\n"
                        + "    void a(String s) { b(1); }\n"
                        + "    void a(int n) { b(2); }\n"
                        + "    void b(int n) { }\n"
                        + "}\n";
        // 描述符里的类型在源码里对不上（类型名写法差异）：退回按形参个数，两个重载仍歧义而不是误选
        CallSiteLineLocator.Location location = CallSiteLineLocator.locateDetailed(
                source, "a", "org.x.D.a(Lother/Unknown;)V", "org.x.D.b(I)V", 0);
        assertEquals(0, location.getLine());
        assertTrue(location.isAmbiguous());
    }

    @Test
    void locateDetail_argCountMismatch_reportsNearMiss() {
        String source =
                "package org.x;\n"
                        + "public class r {\n"
                        + "    public void q(String reportMap, String path, String name) {\n"
                        + "        i.a(reportMap, path, name);\n"
                        + "    }\n"
                        + "}\n";
        // 调用图记录的被调方是 2 参重载，源码里的调用是 3 个实参：不猜，给出近似命中
        CallSiteLineLocator.Location location = CallSiteLineLocator.locateDetailed(
                source, "q", "org.x.r.q(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
                "org.x.i.a(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", 0);
        assertEquals(0, location.getLine());
        assertEquals(1, location.getNearMisses().size());
        assertEquals(4, location.getNearMisses().get(0).getLine());
        assertEquals(3, location.getNearMisses().get(0).getArgCount());
    }

    // ---- 反编译产物不是合法 Java 时（16736 的 10 个节点整类解析失败、AST 里一个方法都不剩）----

    @Test
    void locateDetail_normalizesCfrAnonymousClassPlaceholder() {
        String source =
                "package org.x;\n"
                        + "import java.util.Map;\n"
                        + "public class Svc {\n"
                        + "    private Handler delegate;\n"
                        + "    private static final Map<String, String> l = new /* Unavailable Anonymous Inner Class!! */;\n"
                        + "    public void route(String bizType) {\n"
                        + "        this.delegate.handle(bizType);\n"
                        + "    }\n"
                        + "}\n";
        CallSiteLineLocator.Location location = CallSiteLineLocator.locateDetailed(
                source, "route", "org.x.Svc.route(Ljava/lang/String;)V",
                "org.x.impl.Impl.handle(Ljava/lang/String;)V", 0);
        assertEquals(7, location.getLine());
        assertEquals(CallSiteLineLocator.MatchLevel.NAME_ONLY, location.getMatchLevel());
    }

    @Test
    void locateDetail_brokenSiblingMethod_doesNotHideTargetMethod() {
        String source =
                "package org.x;\n"
                        + "public class Tool {\n"
                        + "    private void broken() {\n"
                        + "        try {\n"
                        + "            return;\n"
                        + "        }\n"
                        + "        return;\n"
                        + "        catch (IOException e2) {\n"
                        + "            log.error(\"x\", e2);\n"
                        + "        }\n"
                        + "    }\n"
                        + "    private String resolve() {\n"
                        + "        if (Tool.probe(\"/usr/bin/python3\")) {\n"
                        + "            return \"/usr/bin/python3\";\n"
                        + "        }\n"
                        + "        return null;\n"
                        + "    }\n"
                        + "    private static boolean probe(String cmd) {\n"
                        + "        return true;\n"
                        + "    }\n"
                        + "}\n";
        // CFR 对复杂 try/catch 的畸形还原（return 之后的游离 catch）让整类无法解析：
        // 坏方法只影响它自己，resolve() 仍按行号正确定位
        CallSiteLineLocator.Location location = CallSiteLineLocator.locateDetailed(
                source, "resolve", "org.x.Tool.resolve()Ljava/lang/String;",
                "org.x.Tool.probe(Ljava/lang/String;)Z", 0);
        assertEquals(13, location.getLine());
        assertEquals(CallSiteLineLocator.MatchLevel.EXACT, location.getMatchLevel());
        assertFalse(location.isCallerMethodUnparsed());
    }

    @Test
    void locateDetail_callerMethodItselfUnparsable_reportsReason() {
        String source =
                "package org.x;\n"
                        + "public class Tool {\n"
                        + "    private void broken() {\n"
                        + "        return;\n"
                        + "        catch (IOException e2) {\n"
                        + "            log.error(\"x\", e2);\n"
                        + "        }\n"
                        + "    }\n"
                        + "    private static boolean probe(String cmd) {\n"
                        + "        return true;\n"
                        + "    }\n"
                        + "}\n";
        CallSiteLineLocator.Location location = CallSiteLineLocator.locateDetailed(
                source, "broken", "org.x.Tool.broken()V", "org.x.Tool.probe(Ljava/lang/String;)Z", 0);
        assertEquals(0, location.getLine());
        assertTrue(location.isCallerMethodUnparsed());
    }

    @Test
    void locateDetail_sameNameSameArityTwice_withoutPrimaryLine_isAmbiguous() {
        String source =
                "package org.x;\n"
                        + "public class amb {\n"
                        + "    public void run(String cmd) {\n"
                        + "        Runtime.getRuntime().exec(cmd);\n"
                        + "        Runtime.getRuntime().exec(cmd);\n"
                        + "    }\n"
                        + "}\n";
        CallSiteLineLocator.Location location = CallSiteLineLocator.locateDetailed(
                source, "run", "org.x.amb.run(Ljava/lang/String;)V",
                "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;", 0);
        assertEquals(0, location.getLine());
        assertTrue(location.isAmbiguous());
        assertEquals(java.util.Arrays.asList(4, 5), location.getCandidateLines());
    }

    @Test
    void locateDetail_thisAndUnqualifiedCallsAreSameClassCalls_notNameOnlyCandidates() {
        String source =
                "package org.x;\n"
                        + "public class Q {\n"
                        + "    private Runner helper;\n"
                        + "    private void run(String s) {\n"
                        + "        this.helper.exec(s);\n"
                        + "        this.exec(s);\n"
                        + "        exec(s);\n"
                        + "    }\n"
                        + "}\n";
        // this.exec(…) / exec(…) 调的是本类方法：被调方是别的类时不匹配，不能当成「接收者类型未证实」
        assertEquals(0, CallSiteLineLocator.locateDetailed(
                source, "run", "org.x.Q.run(Ljava/lang/String;)V",
                "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;", 0).getLine());
        CallSiteLineLocator.Location helper = CallSiteLineLocator.locateDetailed(
                source, "run", "org.x.Q.run(Ljava/lang/String;)V", "org.x.Runner.exec(Ljava/lang/String;)V", 0);
        assertEquals(5, helper.getLine());
        assertEquals(CallSiteLineLocator.MatchLevel.EXACT, helper.getMatchLevel());
    }

    @Test
    void locateDetail_inferableArgumentTypesDisambiguateSameClassOverloads() {
        String source =
                "package org.x;\n"
                        + "public class P {\n"
                        + "    private void c(Doc doc) {\n"
                        + "        a(doc, new Row(), 10);\n"
                        + "        a(doc, new Cell(), 10);\n"
                        + "    }\n"
                        + "}\n";
        // 同类两个重载、形参个数相同：按能推断的实参类型（Doc / Row / int）落到第一处
        CallSiteLineLocator.Location location = CallSiteLineLocator.locateDetailed(
                source, "c", "org.x.P.c(LDoc;)V", "org.x.P.a(LDoc;LRow;I)V", 0);
        assertEquals(4, location.getLine());
        assertEquals(CallSiteLineLocator.MatchLevel.EXACT, location.getMatchLevel());
    }
}
