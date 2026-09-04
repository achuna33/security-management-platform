package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import org.junit.jupiter.api.Test;

/**
 * tmall uploadAdminHeadImage 真实数据流复现（AVUL-SAST-00011056 族）：
 * getOriginalFilename() → substring → UUID 拼接 → new File(filePath) → transferTo。
 * 验证写侧规则（transferTo sink）在该方法形态下的判定，以及 File 构造器包装后的污点传播。
 */
class TmallUploadFlowReproTest {

    private static final String TMALL_FLOW =
            "String originalFileName = file.getOriginalFilename();\n"
                    + "String extension = originalFileName.substring(originalFileName.lastIndexOf('.'));\n"
                    + "String fileName = java.util.UUID.randomUUID() + extension;\n"
                    + "String filePath = session.getServletContext().getRealPath(\"/\")"
                    + " + \"res/images/\" + fileName;\n"
                    + "file.transferTo(new java.io.File(filePath));\n";

    /** 文件上传规则（DEFAULT-1 形态）：sink = MultipartFile.transferTo。 */
    private static final String TRANSFER_TO_SINK =
            "(?:org\\.springframework\\.web\\.multipart\\.MultipartFile\\.transferTo).*";

    /** 任意文件写入规则（catalog 新版）：sink 含 transferTo 与写族构造器。 */
    private static final String WRITE_RULE_SINK =
            "(?:java\\.io\\.(?:FileOutputStream|FileWriter|PrintWriter|RandomAccessFile)\\.<init>"
                    + "|org\\.springframework\\.web\\.multipart\\.MultipartFile\\.transferTo).*";

    @Test
    void transferToSinkProvesTmallUploadFlow() {
        SingleMethodTaintAnalyzer.Result result = analyze(TMALL_FLOW, TRANSFER_TO_SINK,
                "org.springframework.web.multipart.MultipartFile.transferTo(Ljava/io/File;)V");
        org.junit.jupiter.api.Assertions.assertEquals(FindingVerdict.PROVEN, result.getVerdict(),
                "tmall 上传流程在 transferTo sink 下应判 PROVEN");
    }

    @Test
    void writeRuleSinkOnTmallUploadFlow() {
        SingleMethodTaintAnalyzer.Result result = analyze(TMALL_FLOW, WRITE_RULE_SINK,
                "org.springframework.web.multipart.MultipartFile.transferTo(Ljava/io/File;)V");
        org.junit.jupiter.api.Assertions.assertEquals(FindingVerdict.PROVEN, result.getVerdict(),
                "任意文件写入规则应覆盖 tmall 上传流程");
    }

    @Test
    void fileConstructorWrapsTaintedString() {
        // 回归（构造器参数索引修复）：new File(tainted) 必须使 File 变量带污点，
        // 否则 new FileInputStream(new File(request.getParameter(...))) 惯用法漏报。
        String code = "String name = request.getParameter(\"name\");\n"
                + "java.io.File f = new java.io.File(name);\n"
                + "java.io.FileInputStream in = new java.io.FileInputStream(f);\n";
        SingleMethodTaintAnalyzer.Result result = analyzeWithRequest(code,
                "(?:java\\.io\\.FileInputStream\\.<init>).*",
                "java.io.FileInputStream.<init>(Ljava/io/File;)V");
        org.junit.jupiter.api.Assertions.assertEquals(FindingVerdict.PROVEN, result.getVerdict(),
                "构造器包装传播：File 变量应继承 String 参数的污点");
    }

    private SingleMethodTaintAnalyzer.Result analyze(String statements, String sinkPattern, String sinkLogicalId) {
        String code = "import org.springframework.web.multipart.MultipartFile;\n"
                + "import javax.servlet.http.HttpSession;\n"
                + "class Demo {\n"
                + "  void run(MultipartFile file, HttpSession session) throws Exception {\n"
                + statements + "\n"
                + "  }\n"
                + "}";
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(code);
        TaintSinkSpec spec = new TaintSinkSpec(1L, sinkPattern, null, sinkLogicalId);
        return SingleMethodTaintAnalyzer.analyze(parsed, code, "Demo.run", spec);
    }

    private SingleMethodTaintAnalyzer.Result analyzeWithRequest(String statements, String sinkPattern,
                                                                String sinkLogicalId) {
        String code = "import javax.servlet.http.HttpServletRequest;\n"
                + "class Demo {\n"
                + "  void run(HttpServletRequest request) throws Exception {\n"
                + statements + "\n"
                + "  }\n"
                + "}";
        CodeParser.ParseResult parsed = new DefaultCodeParser().parseSourceCode(code);
        TaintSinkSpec spec = new TaintSinkSpec(1L, sinkPattern, null, sinkLogicalId);
        return SingleMethodTaintAnalyzer.analyze(parsed, code, "Demo.run", spec);
    }
}
