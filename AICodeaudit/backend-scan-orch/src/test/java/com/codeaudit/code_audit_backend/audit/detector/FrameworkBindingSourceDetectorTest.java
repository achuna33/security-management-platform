package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 框架入口源补位回归（多语言框架基准浏览器战役实证的行级 FN/FP 修复）：
 * <ul>
 *   <li>SQL：Solon @Param、JFinal getPara、Struts/SpringXML 表单 getter 源；</li>
 *   <li>命令注入：Spring XML onSubmit(form).getHost() 源；</li>
 *   <li>XSS：Vert.x response().end 拼接输出面（新增检测器）；</li>
 *   <li>FP：Netty 拒绝式守卫（contains 校验 + return）后不再误报路径穿越。</li>
 * </ul>
 */
class FrameworkBindingSourceDetectorTest {

    private static boolean hasType(List<VulnerabilityDTO> findings, String type) {
        for (VulnerabilityDTO finding : findings) {
            if (type.equals(finding.getType())) {
                return true;
            }
        }
        return false;
    }

    @Test
    void solonParamBindingTaintsSqlSink() {
        String code = "import org.noear.solon.annotation.Controller;\n"
                + "import org.noear.solon.annotation.Mapping;\n"
                + "import org.noear.solon.annotation.Param;\n"
                + "public class T {\n"
                + "  @Mapping(\"/users\")\n"
                + "  public String find(@Param(\"name\") String name) throws Exception {\n"
                + "    Statement statement = connection.createStatement();\n"
                + "    statement.executeQuery(\"select * from users where name = '\" + name + \"'\");\n"
                + "    return \"done\";\n  }\n}";
        assertTrue(hasType(new SqlInjectionDetector().detect(code, "java", "T.java"), "SQL_INJECTION"),
                "@Param 绑定参数拼接进 executeQuery 应报 SQL 注入");
    }

    @Test
    void jfinalGetParaTaintsSqlSink() {
        String code = "public class T extends Controller {\n"
                + "  public void index() throws Exception {\n"
                + "    String userId = getPara(\"userId\");\n"
                + "    Statement statement = connection.createStatement();\n"
                + "    statement.executeQuery(\"select * from users where id = \" + userId);\n"
                + "    renderText(\"done\");\n  }\n}";
        assertTrue(hasType(new SqlInjectionDetector().detect(code, "java", "T.java"), "SQL_INJECTION"),
                "getPara 取参拼接进 executeQuery 应报 SQL 注入");
    }

    @Test
    void strutsFormGetterTaintsSqlSink() {
        String code = "public class T extends ActionSupport {\n"
                + "  private String keyword;\n"
                + "  public void setKeyword(String k) { this.keyword = k; }\n"
                + "  public String getKeyword() { return keyword; }\n"
                + "  public String execute() throws Exception {\n"
                + "    Statement statement = connection.createStatement();\n"
                + "    statement.executeQuery(\"select * from users where name like '%\" + getKeyword() + \"%'\");\n"
                + "    return \"ok\";\n  }\n}";
        assertTrue(hasType(new SqlInjectionDetector().detect(code, "java", "T.java"), "SQL_INJECTION"),
                "Struts 表单 getter 拼接进 executeQuery 应报 SQL 注入");
    }

    @Test
    void springXmlFormGetterTaintsSqlSink() {
        String code = "public class T extends SimpleFormController {\n"
                + "  protected void onSubmit(SearchForm form) throws Exception {\n"
                + "    String keyword = form.getKeyword();\n"
                + "    Statement statement = connection.createStatement();\n"
                + "    statement.executeQuery(\"select * from users where name like '%\" + keyword + \"%'\");\n"
                + "  }\n}\n"
                + "class SearchForm { public String getKeyword() { return null; } }";
        assertTrue(hasType(new SqlInjectionDetector().detect(code, "java", "T.java"), "SQL_INJECTION"),
                "Spring XML 表单 getter 拼接进 executeQuery 应报 SQL 注入");
    }

    @Test
    void springXmlFormGetterTaintsCommandSink() {
        String code = "public class T extends SimpleFormController {\n"
                + "  protected void onSubmit(DiagForm form) throws Exception {\n"
                + "    String host = form.getHost();\n"
                + "    Runtime.getRuntime().exec(\"ping -c 1 \" + host);\n"
                + "  }\n}\n"
                + "class DiagForm { public String getHost() { return null; } }";
        assertTrue(hasType(new JavaDangerousApiDetector().detect(code, "java", "T.java"), "COMMAND_INJECTION"),
                "Spring XML 表单 getter 拼接进 exec 应报命令注入");
    }

    @Test
    void vertxResponseEndXssDetected() {
        String code = "import io.vertx.ext.web.RoutingContext;\n"
                + "public class T implements io.vertx.ext.web.Handler<RoutingContext> {\n"
                + "  public void handle(RoutingContext ctx) {\n"
                + "    String comment = ctx.request().getParam(\"comment\");\n"
                + "    ctx.response().end(\"<div>\" + comment + \"</div>\");\n"
                + "  }\n}";
        assertTrue(hasType(new JavaXssOutputSinkDetector().detect(code, "java", "T.java"), "XSS"),
                "Vert.x response().end 拼接污点应报 XSS");
    }

    @Test
    void vertxResponseEndEscapedNotFlagged() {
        String code = "import io.vertx.ext.web.RoutingContext;\n"
                + "public class T implements io.vertx.ext.web.Handler<RoutingContext> {\n"
                + "  public void handle(RoutingContext ctx) {\n"
                + "    String comment = ctx.request().getParam(\"comment\");\n"
                + "    ctx.response().end(\"<div>\" + HtmlUtils.htmlEscape(comment) + \"</div>\");\n"
                + "  }\n}";
        assertFalse(hasType(new JavaXssOutputSinkDetector().detect(code, "java", "T.java"), "XSS"),
                "htmlEscape 转义后不应报 XSS");
    }

    @Test
    void springXmlFormGetterXssThroughPrintWriter() {
        // 黑名单曾误拦 getName（表单主流字段名）——writer.println 拼接须检出
        String code = "import javax.servlet.http.HttpServletResponse;\n"
                + "import java.io.PrintWriter;\n"
                + "public class T extends SimpleFormController {\n"
                + "  protected void onSubmit(GreetForm form, HttpServletResponse response) throws Exception {\n"
                + "    String name = form.getName();\n"
                + "    PrintWriter writer = response.getWriter();\n"
                + "    writer.println(\"<h1>Welcome \" + name + \"</h1>\");\n"
                + "  }\n}\n"
                + "class GreetForm { public String getName() { return null; } }";
        assertTrue(hasType(new JavaXssOutputSinkDetector().detect(code, "java", "T.java"), "XSS"),
                "Spring XML 表单 getter 经 PrintWriter 输出应报 XSS");
    }

    @Test
    void nettyRejectionGuardSuppressesPathTraversal() {
        String code = "import io.netty.channel.*;\n"
                + "public class T extends SimpleChannelInboundHandler<String> {\n"
                + "  protected void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {\n"
                + "    String fileName = String.valueOf(msg);\n"
                + "    if (fileName.contains(\"..\") || fileName.contains(\"/\")) {\n"
                + "      ctx.write(\"rejected\");\n"
                + "      return;\n"
                + "    }\n"
                + "    FileInputStream input = new FileInputStream(\"/data/share/\" + fileName);\n"
                + "    input.close();\n"
                + "    ctx.write(\"done\");\n"
                + "  }\n}";
        assertFalse(hasType(new JavaDangerousApiDetector().detect(code, "java", "T.java"), "PATH_TRAVERSAL"),
                "拒绝式守卫（contains 校验 + return）后的文件读取不应报路径穿越");
    }
}
