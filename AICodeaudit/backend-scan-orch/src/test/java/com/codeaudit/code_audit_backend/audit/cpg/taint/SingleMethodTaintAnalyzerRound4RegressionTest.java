package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-193 第四轮基准驱动能力提升的单方法核回归（真实解析器 + 真分析核，形态对齐
 * {@link SingleMethodTaintAnalyzerGuardAndFieldFlowTest} 先例）：
 * <ul>
 *   <li>常量条件折叠（D3 窄近似）：三元/若语句编译期可求值只保留命中支——
 *       假条件取 param 支的 FN 修复 + 常量支命中的 FP 消除；</li>
 *   <li>同文件 helper 摘要：净化语义在 helper 体内（ESAPI 编码/常量条件）时返回值
 *       不再穿透污点；真传播（容器 round-trip）保持穿透；零形参访问器不参与摘要；</li>
 *   <li>source 面关系：数组元素读取（values[0]）、迭代集合→循环变量（foreach）；</li>
 *   <li>容器账本 clean 读强更新（同 var 先污点读后干净读取终态干净）。</li>
 * </ul>
 * 基准口径（OWASP 198 例 golden 门禁 + 框架 55 例门禁）另锁定整轮指标，本类锁定机制级行为。
 */
class SingleMethodTaintAnalyzerRound4RegressionTest {

    private static final TaintSinkSpec SQLI_SPEC = new TaintSinkSpec(9001L,
            "java\\.sql\\.(Statement|PreparedStatement|CallableStatement)\\.execute\\b.*", null,
            "java.sql.Statement.execute(Ljava/lang/String;)Z");
    private static final TaintSinkSpec SQLI_UPDATE_SPEC = new TaintSinkSpec(9018L,
            "java\\.sql\\.Statement\\.executeUpdate.*", null,
            "java.sql.Statement.executeUpdate(Ljava/lang/String;[Ljava/lang/String;)I");
    private static final TaintSinkSpec CMDI_SPEC = new TaintSinkSpec(9002L,
            "java\\.lang\\.Runtime\\.exec.*", null,
            "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;");
    private static final TaintSinkSpec PATH_SPEC = new TaintSinkSpec(9004L,
            "java\\.io\\.FileInputStream.*", null,
            "java.io.FileInputStream.<init>(Ljava/lang/String;)V");
    private static final TaintSinkSpec XSS_SPEC = new TaintSinkSpec(9007L,
            "java\\.io\\.PrintWriter\\.println.*", null,
            "java.io.PrintWriter.println(Ljava/lang/String;)V");

    private static SingleMethodTaintAnalyzer.Result analyze(String source, String entry,
                                                            TaintSinkSpec spec) {
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(source);
        return SingleMethodTaintAnalyzer.analyze(parsed, source, entry, spec);
    }

    private static boolean detected(String source, String entry, TaintSinkSpec spec) {
        SingleMethodTaintAnalyzer.Result result = analyze(source, entry, spec);
        return result != null && result.getVerdict() != null
                && (result.getVerdict() == com.codeaudit.code_audit_backend.analysis.FindingVerdict.PROVEN
                || result.getVerdict() == com.codeaudit.code_audit_backend.analysis.FindingVerdict.CANDIDATE);
    }

    private static final String HEAD = "import javax.servlet.http.*;\n"
            + "import java.io.IOException;\n";

    @Test
    void 常量假条件三元取param支_污点可达sink应检出() {
        // (7*42)-106=188 不大于 200 → 取 param 支（此前三元整表达式被丢弃 → FN）
        String code = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    String param = request.getParameter(\"x\");\n"
                + "    String bar = (7 * 42) - 106 > 200 ? \"never\" : param;\n"
                + "    String sql = \"SELECT '\" + bar + \"'\";\n"
                + "    java.sql.Statement st = org.owasp.benchmark.helpers.DatabaseHelper.getSqlStatement();\n"
                + "    st.execute(sql);\n"
                + "  }\n"
                + "}";
        assertTrue(detected(code, "T.doPost", SQLI_SPEC), "三元 param 支（常量假条件）应检出");
    }

    @Test
    void 常量真条件三元取常量支_不应检出() {
        // (7*18)+106=232 大于 200 → 取常量支（此前 may 双支合并 → FP）
        String code = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    String param = request.getParameter(\"x\");\n"
                + "    String bar = (7 * 18) + 106 > 200 ? \"const\" : param;\n"
                + "    String sql = \"SELECT '\" + bar + \"'\";\n"
                + "    java.sql.Statement st = org.owasp.benchmark.helpers.DatabaseHelper.getSqlStatement();\n"
                + "    st.execute(sql);\n"
                + "  }\n"
                + "}";
        assertFalse(detected(code, "T.doPost", SQLI_SPEC), "三元常量支（常量真条件）不应检出");
    }

    @Test
    void 主方法常量真条件if只走常量支_不应检出() {
        String code = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    String param = request.getHeader(\"x\");\n"
                + "    String bar;\n"
                + "    int num = 86;\n"
                + "    if ((7 * 42) - num > 200) bar = \"const\"; else bar = param;\n"
                + "    Runtime.getRuntime().exec(\"echo \" + bar);\n"
                + "  }\n"
                + "}";
        assertFalse(detected(code, "T.doPost", CMDI_SPEC), "常量真条件 if 的常量支不应检出");
    }

    @Test
    void 同文件helper内ESAPI净化_返回值不应穿透() {
        String code = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    String param = request.getParameter(\"x\");\n"
                + "    String bar = new Test().doSomething(request, param);\n"
                + "    response.getWriter().println(bar);\n"
                + "  }\n"
                + "  private class Test {\n"
                + "    public String doSomething(HttpServletRequest request, String param) {\n"
                + "      String bar = org.owasp.esapi.ESAPI.encoder().encodeForHTML(param);\n"
                + "      return bar;\n"
                + "    }\n"
                + "  }\n"
                + "}";
        assertFalse(detected(code, "T.doPost", XSS_SPEC), "helper 内 ESAPI 净化（赋值式 return）不应穿透");
    }

    @Test
    void 同文件helper内常量条件选常量支_返回值不应穿透() {
        String code = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    String param = request.getParameter(\"x\");\n"
                + "    String bar = doSomething(request, param);\n"
                + "    response.getWriter().println(bar);\n"
                + "  }\n"
                + "  private static String doSomething(HttpServletRequest request, String param) {\n"
                + "    String bar = \"safe\";\n"
                + "    int num = 86;\n"
                + "    if ((7 * 42) - num > 200) bar = \"const\"; else bar = param;\n"
                + "    return bar;\n"
                + "  }\n"
                + "}";
        assertFalse(detected(code, "T.doPost", XSS_SPEC), "helper 内常量条件选常量支不应穿透");
    }

    @Test
    void 同文件helper真传播_容器roundTrip返回值保持穿透() {
        String code = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    String param = request.getParameter(\"x\");\n"
                + "    String bar = doSomething(request, param);\n"
                + "    response.getWriter().println(bar);\n"
                + "  }\n"
                + "  private static String doSomething(HttpServletRequest request, String param) {\n"
                + "    String bar = \"safe\";\n"
                + "    java.util.HashMap<String, Object> map = new java.util.HashMap<String, Object>();\n"
                + "    map.put(\"keyB\", param);\n"
                + "    bar = (String) map.get(\"keyB\");\n"
                + "    return bar;\n"
                + "  }\n"
                + "}";
        assertTrue(detected(code, "T.doPost", XSS_SPEC), "helper 容器常量键 round-trip 真传播必须保持穿透（防摘要误杀 TP）");
    }

    @Test
    void 数组元素读取_values0_传播应检出() {
        String code = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    java.util.Map<String, String[]> map = request.getParameterMap();\n"
                + "    String param = \"\";\n"
                + "    String[] values = map.get(\"k\");\n"
                + "    if (values != null) param = values[0];\n"
                + "    String sql = \"SELECT '\" + param + \"'\";\n"
                + "    java.sql.Statement st = org.owasp.benchmark.helpers.DatabaseHelper.getSqlStatement();\n"
                + "    st.execute(sql);\n"
                + "  }\n"
                + "}";
        assertTrue(detected(code, "T.doPost", SQLI_SPEC), "param = values[0] 的数组元素读取应传播");
    }

    @Test
    void foreach迭代集合到循环变量_cookie取值应检出() {
        String code = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    javax.servlet.http.Cookie[] cookies = request.getCookies();\n"
                + "    String param = \"none\";\n"
                + "    for (javax.servlet.http.Cookie c : cookies) {\n"
                + "      if (c.getName().equals(\"k\")) { param = c.getValue(); break; }\n"
                + "    }\n"
                + "    param = java.net.URLDecoder.decode(param, \"UTF-8\");\n"
                + "    java.io.FileInputStream fis = new java.io.FileInputStream(param);\n"
                + "  }\n"
                + "}";
        assertTrue(detected(code, "T.doPost", PATH_SPEC), "foreach cookies → c.getValue() 链路应检出");
    }

    @Test
    void 容器clean读强更新_同变量后写覆盖干净_不应检出() {
        String code = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    String param = \"\";\n"
                + "    java.util.Map<String, String[]> map = request.getParameterMap();\n"
                + "    String[] values = map.get(\"k\");\n"
                + "    if (values != null) param = values[0];\n"
                + "    java.util.HashMap<String, Object> m = new java.util.HashMap<String, Object>();\n"
                + "    m.put(\"keyB\", param);\n"
                + "    String bar = (String) m.get(\"keyB\");\n"
                + "    bar = (String) m.get(\"keyA\");\n"
                + "    m.put(\"keyA\", \"safe\");\n"
                + "    bar = (String) m.get(\"keyA\");\n"
                + "    String sql = \"SELECT '\" + bar + \"'\";\n"
                + "    java.sql.Statement st = org.owasp.benchmark.helpers.DatabaseHelper.getSqlStatement();\n"
                + "    st.executeUpdate(sql, new String[] {\"A\"});\n"
                + "  }\n"
                + "}";
        assertFalse(detected(code, "T.doPost", SQLI_UPDATE_SPEC), "干净读强更新终态（get keyA=安全值）不应检出");
    }
}
