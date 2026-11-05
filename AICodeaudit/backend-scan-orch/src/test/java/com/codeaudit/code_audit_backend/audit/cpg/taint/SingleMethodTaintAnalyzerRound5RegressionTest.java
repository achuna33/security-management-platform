package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-193 第五轮（残余 FP 收敛）的单方法核回归：
 * <ul>
 *   <li>常量 switch 折叠：String/char 常量表 + {@code strConst.charAt(i)} 求值 + switch
 *       选择器常量时只保留命中 case（fall-through 穿透与 break 终止、default 兜底）
 *       ——OWASP BenchmarkTest00934/01967/02495 三例误报的共因；</li>
 *   <li>载体吞入调用的 call→result 污点豁免：{@code new X(request)} 全载体实参调用的
 *       返回值不继承污点（泛名取值经接收者穿透的结构残留，
 *       BenchmarkTest00894）；混合实参（request+param）保持穿透。</li>
 * </ul>
 */
class SingleMethodTaintAnalyzerRound5RegressionTest {

    private static final TaintSinkSpec SQLI_SPEC = new TaintSinkSpec(9001L,
            "java\\.sql\\.(Statement|PreparedStatement|CallableStatement)\\.execute\\b.*", null,
            "java.sql.Statement.execute(Ljava/lang/String;)Z");
    private static final TaintSinkSpec XSS_SPEC = new TaintSinkSpec(9007L,
            "java\\.io\\.PrintWriter\\.write.*", null,
            "java.io.PrintWriter.write(Ljava/lang/String;)V");

    private static boolean detected(String source, String entry, TaintSinkSpec spec) {
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(source);
        SingleMethodTaintAnalyzer.Result result =
                SingleMethodTaintAnalyzer.analyze(parsed, source, entry, spec);
        return result != null && result.getVerdict() != null
                && (result.getVerdict() == com.codeaudit.code_audit_backend.analysis.FindingVerdict.PROVEN
                || result.getVerdict() == com.codeaudit.code_audit_backend.analysis.FindingVerdict.CANDIDATE);
    }

    private static final String HEAD = "import javax.servlet.http.*;\n"
            + "import java.io.IOException;\n";

    /** OWASP BenchmarkTest01967/02495 helper 原型：guess.charAt(1)='B' 选常量分支。 */
    private static final String CONST_SWITCH_TAIL =
            "  private static String doSomething(HttpServletRequest request, String param) {\n"
            + "    String bar;\n"
            + "    String guess = \"ABC\";\n"
            + "    char switchTarget = guess.charAt(1);\n"
            + "    switch (switchTarget) {\n"
            + "      case 'A': bar = param; break;\n"
            + "      case 'B': bar = \"bob\"; break;\n"
            + "      case 'C':\n"
            + "      case 'D': bar = param; break;\n"
            + "      default: bar = \"bob's your uncle\"; break;\n"
            + "    }\n"
            + "    return bar;\n"
            + "  }\n";

    @Test
    void 常量switch选安全分支_charAt求值命中B_不应检出() {
        String code = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    String param = request.getParameter(\"x\");\n"
                + "    String bar = doSomething(request, param);\n"
                + "    response.getWriter().write(bar);\n"
                + "  }\n"
                + CONST_SWITCH_TAIL
                + "}";
        assertFalse(detected(code, "T.doPost", XSS_SPEC), "guess.charAt(1)='B' 命中常量分支，不应检出");
    }

    @Test
    void 常量switch选污点分支_charAt求值命中C_穿透fallthrough应检出() {
        String code = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    String param = request.getParameter(\"x\");\n"
                + "    String bar = doSomething(request, param);\n"
                + "    String sql = \"SELECT '\" + bar + \"'\";\n"
                + "    java.sql.Statement st = org.owasp.benchmark.helpers.DatabaseHelper.getSqlStatement();\n"
                + "    st.execute(sql);\n"
                + "  }\n"
                + "  private static String doSomething(HttpServletRequest request, String param) {\n"
                + "    String bar;\n"
                + "    String guess = \"ABC\";\n"
                + "    char switchTarget = guess.charAt(2);\n"
                + "    switch (switchTarget) {\n"
                + "      case 'A': bar = param; break;\n"
                + "      case 'B': bar = \"bob\"; break;\n"
                + "      case 'C':\n"
                + "      case 'D': bar = param; break;\n"
                + "      default: bar = \"bob's your uncle\"; break;\n"
                + "    }\n"
                + "    return bar;\n"
                + "  }\n"
                + "}";
        assertTrue(detected(code, "T.doPost", SQLI_SPEC), "guess.charAt(2)='C' 命中污点分支（空体 fall-through 到 'D' 体），应检出");
    }

    @Test
    void 载体吞入调用返回值不继承污点_泛名取值不穿透() {
        // OWASP BenchmarkTest00894 原型：scr = new SeparateClassRequest(request) 后
        // getTheValue（泛名取值，返回硬编码常量）不应经接收者污点穿透
        String code = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    org.owasp.benchmark.helpers.SeparateClassRequest scr =\n"
                + "        new org.owasp.benchmark.helpers.SeparateClassRequest(request);\n"
                + "    String param = scr.getTheValue(\"x\");\n"
                + "    String bar = param;\n"
                + "    response.getWriter().write(bar);\n"
                + "  }\n"
                + "}";
        assertFalse(detected(code, "T.doPost", XSS_SPEC), "全载体实参构造的包装器实例，泛名取值不应穿透污点");
    }

    @Test
    void 混合实参调用保持穿透_防载体豁免误杀() {
        // 实参含 request + param（非全载体）——返回值继承污点的既有语义必须保持
        String code = HEAD
                + "  public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    String param = request.getParameter(\"x\");\n"
                + "    String bar = new Test().doSomething(request, param);\n"
                + "    response.getWriter().write(bar);\n"
                + "  }\n"
                + "  private class Test {\n"
                + "    public String doSomething(HttpServletRequest request, String param) {\n"
                + "      return param;\n"
                + "    }\n"
                + "  }\n"
                + "}";
        assertTrue(detected(code, "T.doPost", XSS_SPEC), "混合实参（request+param）调用的穿透语义必须保持（防载体豁免误杀）");
    }
}
