package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-186 基准驱动能力提升的单方法核回归：①Struts 字段流（访问器伪源 +
 * 提取器访问器叶子闭包 → dvja setter→execute 跨方法形态在单方法核内闭环）；
 * ③拒绝式守卫净化（路径分隔符常量 + 早退语义的 contains 守卫清污，
 * 非路径常量守卫不过近似）。
 */
class SingleMethodTaintAnalyzerGuardAndFieldFlowTest {

    private static final TaintSinkSpec CMDI_SPEC = new TaintSinkSpec(9102L,
            "java\\.lang\\.Runtime\\.exec.*", null,
            "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;");

    private static final TaintSinkSpec PATH_SPEC = new TaintSinkSpec(9104L,
            "java\\.io\\.FileInputStream.*", null,
            "java.io.FileInputStream.<init>(Ljava/lang/String;)V");

    private static CodeParser.MethodInfo methodOf(CodeParser.ParseResult parsed, String name) {
        for (CodeParser.MethodInfo m : parsed.getMethods()) {
            if (name.equals(m.getName())) {
                return m;
            }
        }
        throw new IllegalStateException("方法不存在: " + name);
    }

    private static SingleMethodTaintAnalyzer.Result analyze(String source, String entry,
                                                            TaintSinkSpec spec) {
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(source);
        return SingleMethodTaintAnalyzer.analyze(parsed, source, entry, spec);
    }

    private static boolean proven(SingleMethodTaintAnalyzer.Result result) {
        return result != null && result.getVerdict() != null
                && (result.getVerdict() == com.codeaudit.code_audit_backend.analysis.FindingVerdict.PROVEN
                || result.getVerdict() == com.codeaudit.code_audit_backend.analysis.FindingVerdict.CANDIDATE);
    }

    @Test
    void struts字段流_setter到execute跨方法形态单方法核内闭环() {
        String dvja = "import com.opensymphony.xwork2.ActionSupport;\n"
                + "public class PingAction extends ActionSupport {\n"
                + "  private String ip;\n"
                + "  public void setIp(String ip) { this.ip = ip; }\n"
                + "  public String getIp() { return ip; }\n"
                + "  public String execute() throws Exception {\n"
                + "    Runtime.getRuntime().exec(\"ping -c 1 \" + getIp());\n"
                + "    return SUCCESS;\n"
                + "  }\n"
                + "}";
        assertTrue(proven(analyze(dvja, "PingAction.execute", CMDI_SPEC)),
                "访问器伪源（getIp）+ 提取器访问器叶子闭包应使命中成立（dvja 跨方法形态）");
    }

    @Test
    void struts字段流_常量sink不受访问器伪源影响() {
        String safe = "import com.opensymphony.xwork2.ActionSupport;\n"
                + "public class HealthAction extends ActionSupport {\n"
                + "  private String ip;\n"
                + "  public void setIp(String ip) { this.ip = ip; }\n"
                + "  public String execute() throws Exception {\n"
                + "    Runtime.getRuntime().exec(\"ping -c 1 127.0.0.1\");\n"
                + "    return SUCCESS;\n"
                + "  }\n"
                + "}";
        assertFalse(proven(analyze(safe, "HealthAction.execute", CMDI_SPEC)),
                "常量 sink 不含访问器叶子，伪源不产生命中");
    }

    @Test
    void 拒绝式路径守卫清污() {
        String guarded = "import io.netty.channel.ChannelHandlerContext;\n"
                + "import io.netty.channel.SimpleChannelInboundHandler;\n"
                + "import java.io.FileInputStream;\n"
                + "public class MetricsHandler extends SimpleChannelInboundHandler<String> {\n"
                + "  protected void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {\n"
                + "    String fileName = String.valueOf(msg);\n"
                + "    if (fileName.contains(\"..\") || fileName.contains(\"/\")) {\n"
                + "      ctx.write(\"rejected\");\n"
                + "      return;\n"
                + "    }\n"
                + "    FileInputStream input = new FileInputStream(\"/data/share/\" + fileName);\n"
                + "    input.close();\n"
                + "  }\n"
                + "}";
        assertFalse(proven(analyze(guarded, "MetricsHandler.channelRead", PATH_SPEC)),
                "穿越片段拒绝守卫（含早退）后的 sink 不再计污点");
    }

    @Test
    void 非路径常量守卫不过近似() {
        String branch = "import java.io.FileInputStream;\n"
                + "public class ReportReader {\n"
                + "  public void read(String fileName) throws Exception {\n"
                + "    if (fileName.contains(\"draft\")) {\n"
                + "      return;\n"
                + "    }\n"
                + "    FileInputStream input = new FileInputStream(\"/data/\" + fileName);\n"
                + "    input.close();\n"
                + "  }\n"
                + "}";
        assertTrue(proven(analyze(branch, "ReportReader.read", PATH_SPEC)),
                "contains(\"draft\") 是分支过滤而非穿越拒绝，不得按净化面建模");
    }

    @Test
    void 无早退的检查不过近似() {
        String noExit = "import java.io.FileInputStream;\n"
                + "public class LogReader {\n"
                + "  public void read(String fileName) throws Exception {\n"
                + "    if (fileName.contains(\"..\")) {\n"
                + "      System.out.println(\"warn\");\n"
                + "    }\n"
                + "    FileInputStream input = new FileInputStream(\"/data/\" + fileName);\n"
                + "    input.close();\n"
                + "  }\n"
                + "}";
        assertTrue(proven(analyze(noExit, "LogReader.read", PATH_SPEC)),
                "无 return/throw 早退的检查是观察而非拒绝，不得按净化面建模");
    }
}
