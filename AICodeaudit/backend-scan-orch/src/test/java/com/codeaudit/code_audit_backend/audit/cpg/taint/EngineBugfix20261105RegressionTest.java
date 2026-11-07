package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 2026-11-05 系统排查回归（引擎侧）——均为真实漏报/误杀形态：
 * <ul>
 *   <li>D：常量折叠脏表——初始化字面量被重新赋值后仍按旧值折叠，真实分支被剪（FN）。
 *       断言取<b>关系层缝</b>（analyzeDataFlow 内部执行剪枝）：分支内的调用关系存在与否
 *       对折叠行为精确敏感，不受分析器源播种策略干扰；</li>
 *   <li>E：同文件 CLEAN helper 摘要的链式调用键取错方法名（取到中间环节），传播被误杀（FN）；</li>
 *   <li>F：同名零参重载（访问器形态）被带参净化重载的 CLEAN 结论覆盖（FN 回归窗口）；</li>
 *   <li>G：常量 switch 中置 default 的 fall-through 语句被丢弃（FN），同取关系层缝。</li>
 * </ul>
 * 常量折叠的「正向能力保持」由 {@link SingleMethodTaintAnalyzerRound4RegressionTest}
 * 常量真条件三例端到端守护，此处不重复。
 */
class EngineBugfix20261105RegressionTest {

    private static final TaintSinkSpec CMDI_SPEC = new TaintSinkSpec(9002L,
            "java\\.lang\\.Runtime\\.exec.*", null,
            "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;");

    private static final String HEAD = "import javax.servlet.http.*;\n"
            + "import java.io.IOException;\n";

    private static List<CodeParser.DataFlowRelation> relationsOf(String code) {
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(code);
        for (CodeParser.MethodInfo m : parsed.getMethods()) {
            if ("doPost".equals(m.getName())) {
                return new DefaultCodeParser().analyzeDataFlow(m, code);
            }
        }
        throw new IllegalStateException("doPost 未解析");
    }

    private static boolean hasTargetContaining(List<CodeParser.DataFlowRelation> rels, String needle) {
        for (CodeParser.DataFlowRelation r : rels) {
            if (r.getTargetVariable() != null && r.getTargetVariable().contains(needle)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasSourceContaining(List<CodeParser.DataFlowRelation> rels, String needle) {
        for (CodeParser.DataFlowRelation r : rels) {
            if (r.getSourceVariable() != null && r.getSourceVariable().contains(needle)) {
                return true;
            }
        }
        return false;
    }

    // ---- D：常量折叠脏表（重赋值不失效 → 真实分支被剪 → 漏报） ----

    @Test
    void 重赋值变量不得按初始化字面量折叠_分支关系应保留() {
        // num 初值 86，随后被请求参数重赋值——脏表实现按 86 折叠 num>86 为 false，
        // 分支整体被剪掉，exec 调用关系从数据流中消失（FN 方向）
        String code = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    int num = 86;\n"
                + "    num = Integer.parseInt(request.getParameter(\"n\"));\n"
                + "    if (num > 86) {\n"
                + "      Runtime.getRuntime().exec(request.getParameter(\"cmd\"));\n"
                + "    }\n"
                + "  }\n"
                + "}";
        assertTrue(hasTargetContaining(relationsOf(code), "exec"),
                "重赋值后的变量不是常量：if 分支内的 exec 调用关系不得被折叠剪除");
    }

    @Test
    void 自增变量不得按初值折叠_循环分支关系应保留() {
        // attempt 初值 0，循环内自增——脏表实现按 0 折叠 attempt>3 为 false，分支被剪
        String code = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    int attempt = 0;\n"
                + "    for (int i = 0; i < 5; i++) {\n"
                + "      attempt++;\n"
                + "      if (attempt > 3) {\n"
                + "        Runtime.getRuntime().exec(request.getParameter(\"cmd\"));\n"
                + "      }\n"
                + "    }\n"
                + "  }\n"
                + "}";
        assertTrue(hasTargetContaining(relationsOf(code), "exec"),
                "自增过的变量不是常量：循环内 exec 分支关系不得被折叠剪除");
    }

    // ---- E：链式调用键的 CLEAN helper 方法名误取 ----

    @Test
    void 链式调用键不得按中间环节名匹配CLEAN摘要() {
        // helper(param) 为净化 helper（ESAPI），但链式末跳 concat(param) 是传播调用——
        // methodSimpleName 取第一个 '(' 前头段的实现会把链键判成 "helper" 而 CLEAN 误杀，
        // param 经 concat 的传播（arg→method→call→result）被整体关闭（FN）。
        // 端到端断言：concat 末跳必须维持污点传播，exec 检出。
        String code = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    String param = request.getParameter(\"x\");\n"
                + "    String bar = helper(param).concat(param);\n"
                + "    Runtime.getRuntime().exec(\"echo \" + bar);\n"
                + "  }\n"
                + "  private String helper(String s) {\n"
                + "    return org.owasp.esapi.ESAPI.encoder().encodeForHTML(s);\n"
                + "  }\n"
                + "}";
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(code);
        SingleMethodTaintAnalyzer.Result result =
                SingleMethodTaintAnalyzer.analyze(parsed, code, "T.doPost", CMDI_SPEC);
        assertTrue(result != null && result.getVerdict() != null
                        && (result.getVerdict() == com.codeaudit.code_audit_backend.analysis.FindingVerdict.PROVEN
                        || result.getVerdict() == com.codeaudit.code_audit_backend.analysis.FindingVerdict.CANDIDATE),
                "链式末跳方法名（concat）不得被中间环节（helper）的 CLEAN 摘要误杀");
    }

    // ---- F：同名零参重载（访问器）不得被带参净化重载覆盖 ----

    @Test
    void 同名零参重载在场_该名不得登记CLEAN() {
        // f(String) 净化型可摘要 CLEAN，但同文件 f() 是访问器（返回字段）——
        // 零参载不投票的实现下，名字 f 仍登记 CLEAN，入口侧 f() 调用被误杀。
        // 直接对摘要器断言（口径缝）：f() 在场 → cleanHelpers 不得含 "f"。
        String source = HEAD
                + "public class T extends HttpServlet {\n"
                + "  private String data;\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    data = request.getParameter(\"x\");\n"
                + "    String bar = f();\n"
                + "    Runtime.getRuntime().exec(\"echo \" + bar);\n"
                + "  }\n"
                + "  private String f() {\n"
                + "    return data;\n"
                + "  }\n"
                + "  private String f(String s) {\n"
                + "    return org.owasp.esapi.ESAPI.encoder().encodeForHTML(s);\n"
                + "  }\n"
                + "}";
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(source);
        Map<String, Boolean> cleanHelpers =
                SameFileMethodSummarizer.summarizeCleanHelpers(parsed, source, "doPost");
        assertFalse(Boolean.TRUE.equals(cleanHelpers.get("f")),
                "零参访问器重载在场时，名字 f 不得登记 CLEAN（会误杀 obj.f() 的字段污点传播）");
    }

    @Test
    void 无零参重载时_净化helper仍登记CLEAN() {
        // 守护摘要能力本身：无零参同名载时 f(String) 净化型仍应登记（防修复过度）
        String source = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    String bar = f(request.getParameter(\"x\"));\n"
                + "    Runtime.getRuntime().exec(\"echo \" + bar);\n"
                + "  }\n"
                + "  private String f(String s) {\n"
                + "    return org.owasp.esapi.ESAPI.encoder().encodeForHTML(s);\n"
                + "  }\n"
                + "}";
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(source);
        Map<String, Boolean> cleanHelpers =
                SameFileMethodSummarizer.summarizeCleanHelpers(parsed, source, "doPost");
        assertTrue(Boolean.TRUE.equals(cleanHelpers.get("f")),
                "纯净化 helper（无同名零参载）仍应登记 CLEAN");
    }

    // ---- G：常量 switch 中置 default 的 fall-through 语句丢弃 ----

    @Test
    void 命中case无break_中置default语句应穿透保留() {
        // guess='B' 命中 case 'B'（无 break）→ Java fall-through 会执行 default 的
        // request.getParameter 读取；无条件 continue 跳过 default 体的实现会把这些
        // 语句从数据流中丢弃（FN）。关系层断言：default 内源调用关系必须存在。
        String code = HEAD
                + "public class T extends HttpServlet {\n"
                + "  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {\n"
                + "    String bar = \"safe\";\n"
                + "    char guess = 'B';\n"
                + "    switch (guess) {\n"
                + "      case 'B':\n"
                + "        bar = \"hit\";\n"
                + "      default:\n"
                + "        bar = request.getParameter(\"x\");\n"
                + "    }\n"
                + "    Runtime.getRuntime().exec(\"echo \" + bar);\n"
                + "  }\n"
                + "}";
        assertTrue(hasSourceContaining(relationsOf(code), "getParameter"),
                "命中 case 无 break 时 default 语句按 fall-through 执行：其源调用关系不得丢弃");
    }
}
