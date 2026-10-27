package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JavaDangerousApiDetectorTest {

    private final JavaDangerousApiDetector detector = new JavaDangerousApiDetector();

    @Test
    void detectsRequestParameterInRuntimeExec() {
        String code = "class Demo {\n"
                + "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {\n"
                + "    String command = request.getParameter(\"command\");\n"
                + "    Runtime.getRuntime().exec(command);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Demo.java");

        assertFalse(findings.isEmpty());
        assertEquals("COMMAND_INJECTION", findings.get(0).getType());
        assertEquals("4", findings.get(0).getLine());
    }

    @Test
    void detectsCollectionPropagationIntoRuntimeExec() {
        String code = "class Demo {\n"
                + "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {\n"
                + "    java.util.List<String> commands = new java.util.ArrayList<String>();\n"
                + "    commands.add(request.getParameter(\"command\"));\n"
                + "    Runtime.getRuntime().exec(commands.get(0));\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Demo.java");

        assertFalse(findings.isEmpty());
        assertEquals("COMMAND_INJECTION", findings.get(0).getType());
    }

    @Test
    void ignoresConstantRuntimeExec() {
        String code = "class Demo {\n"
                + "  void run() throws Exception {\n"
                + "    Runtime.getRuntime().exec(\"/usr/bin/id\");\n"
                + "  }\n"
                + "}\n";

        assertTrue(detector.detect(code, "java", "Demo.java").isEmpty());
    }

    // ---- TODO-178：JSP 脚本段按 Java 行级语义检测 ----

    @Test
    void jspScriptletCommandInjectionDetected() {
        String jsp = "<%@ page import=\"java.util.*\" %>\n"
                + "<%\n"
                + "    String cmd = request.getParameter(\"cmd\");\n"
                + "    Runtime.getRuntime().exec(cmd);\n"
                + "%>\n"
                + "<html><body>done</body></html>";

        List<VulnerabilityDTO> findings = detector.detect(jsp, null, "shell.jsp");

        assertFalse(findings.isEmpty(), "JSP 脚本段 request.getParameter→exec 应命中命令注入");
        assertTrue(findings.stream().anyMatch(v -> "COMMAND_INJECTION".equals(v.getType())),
                "types=" + findings);
    }

    @Test
    void jspScriptletConstantSinkNotFlagged() {
        String jsp = "<%\n"
                + "    Runtime.getRuntime().exec(\"ping 127.0.0.1\");\n"
                + "%>";

        assertTrue(detector.detect(jsp, null, "safe.jsp").isEmpty());
    }

    // ---- J04-1：Netty / Vert.x / Solon / JFinal 行级入口 ----

    @Test
    void detectsNettyChannelReadMessageIntoRuntimeExec() {
        String code = "import io.netty.channel.ChannelHandlerContext;\n"
                + "public class TelnetHandler {\n"
                + "  public void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {\n"
                + "    String cmd = String.valueOf(msg);\n"
                + "    Runtime.getRuntime().exec(cmd);\n"
                + "  }\n"
                + "}";
        List<VulnerabilityDTO> findings = detector.detect(code, "java", "TelnetHandler.java");
        assertTrue(findings.stream().anyMatch(v -> "COMMAND_INJECTION".equals(v.getType())),
                "Netty channelRead 消息流入 exec 应命中: " + findings);
    }

    @Test
    void detectsVertxGetParamIntoRuntimeExec() {
        String code = "import io.vertx.ext.web.RoutingContext;\n"
                + "public class PingHandler {\n"
                + "  public void handle(RoutingContext ctx) throws Exception {\n"
                + "    String cmd = ctx.request().getParam(\"cmd\");\n"
                + "    Runtime.getRuntime().exec(cmd);\n"
                + "  }\n"
                + "}";
        List<VulnerabilityDTO> findings = detector.detect(code, "java", "PingHandler.java");
        assertTrue(findings.stream().anyMatch(v -> "COMMAND_INJECTION".equals(v.getType())),
                "Vert.x getParam 流入 exec 应命中: " + findings);
    }

    @Test
    void detectsSolonParamIntoRuntimeExec() {
        String code = "import org.noear.solon.annotation.Controller;\n"
                + "import org.noear.solon.annotation.Mapping;\n"
                + "import org.noear.solon.annotation.Param;\n"
                + "@Controller\n"
                + "public class ToolController {\n"
                + "  @Mapping(\"/ping\")\n"
                + "  public String ping(@Param(\"host\") String host) throws Exception {\n"
                + "    Runtime.getRuntime().exec(\"ping -c 1 \" + host);\n"
                + "    return \"ok\";\n"
                + "  }\n"
                + "}";
        List<VulnerabilityDTO> findings = detector.detect(code, "java", "ToolController.java");
        assertTrue(findings.stream().anyMatch(v -> "COMMAND_INJECTION".equals(v.getType())),
                "Solon @Param 流入 exec 应命中: " + findings);
    }

    @Test
    void detectsJfinalGetParaIntoRuntimeExec() {
        String code = "import com.jfinal.core.Controller;\n"
                + "public class HostController extends Controller {\n"
                + "  public void ping() throws Exception {\n"
                + "    String ip = getPara(\"ip\");\n"
                + "    Runtime.getRuntime().exec(\"ping -c 1 \" + ip);\n"
                + "  }\n"
                + "}";
        List<VulnerabilityDTO> findings = detector.detect(code, "java", "HostController.java");
        assertTrue(findings.stream().anyMatch(v -> "COMMAND_INJECTION".equals(v.getType())),
                "JFinal getPara 流入 exec 应命中: " + findings);
    }

    @Test
    void mybatisParamNotTreatedAsWebSource() {
        // MyBatis @Param（非 Solon 文件）不得按 Web 入口标污
        String code = "import org.apache.ibatis.annotations.Param;\n"
                + "public class UserDao {\n"
                + "  public void run(@Param(\"cmd\") String cmd) throws Exception {\n"
                + "    Runtime.getRuntime().exec(cmd);\n"
                + "  }\n"
                + "}";
        List<VulnerabilityDTO> findings = detector.detect(code, "java", "UserDao.java");
        assertTrue(findings.stream().noneMatch(v -> "COMMAND_INJECTION".equals(v.getType())),
                "MyBatis @Param 不应触发命令注入（FQN 防护）: " + findings);
    }

    @Test
    void detectsTaintedPathReadAndWrite() {
        String code = "class Demo {\n"
                + "  byte[] read(javax.servlet.http.HttpServletRequest request) throws Exception {\n"
                + "    String name = request.getParameter(\"file\");\n"
                + "    return java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(\"/srv/files\", name));\n"
                + "  }\n"
                + "  void write(javax.servlet.http.HttpServletRequest request, byte[] content) throws Exception {\n"
                + "    String name = request.getParameter(\"file\");\n"
                + "    java.nio.file.Files.write(java.nio.file.Paths.get(name), content);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Demo.java");

        assertEquals(2, findings.size());
        assertEquals("PATH_TRAVERSAL", findings.get(0).getType());
        assertEquals("ARBITRARY_FILE_WRITE", findings.get(1).getType());
    }

    @Test
    void ignoresGetFileNameSanitizedPathRead() {
        String code = "class Demo {\n"
                + "  byte[] read(javax.servlet.http.HttpServletRequest request) throws Exception {\n"
                + "    String name = java.nio.file.Paths.get(request.getParameter(\"file\")).getFileName().toString();\n"
                + "    return java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(\"/srv/files\", name));\n"
                + "  }\n"
                + "}\n";

        assertTrue(detector.detect(code, "java", "Demo.java").isEmpty());
    }

    @Test
    void detectsObjectInputStreamFromRequestBody() {
        String code = "class Demo {\n"
                + "  Object read(javax.servlet.http.HttpServletRequest request) throws Exception {\n"
                + "    java.io.ObjectInputStream input = new java.io.ObjectInputStream(request.getInputStream());\n"
                + "    return input.readObject();\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Demo.java");

        assertFalse(findings.isEmpty());
        assertEquals("UNSAFE_DESERIALIZATION", findings.get(0).getType());
        assertEquals("4", findings.get(0).getLine());
    }

    @Test
    void detectsSpringRequestParamThroughMultilineHelperIntoProcessBuilder() {
        String code = "class Demo {\n"
                + "  Object run(\n"
                + "      @org.springframework.web.bind.annotation.RequestParam(\"ipaddress\") String ipAddress)\n"
                + "      throws Exception {\n"
                + "    return executeCommand(ipAddress);\n"
                + "  }\n"
                + "  private Object executeCommand(String value) throws Exception {\n"
                + "    return new ProcessBuilder(new String[] {\"sh\", \"-c\", \"ping \" + value}).start();\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Demo.java");

        assertEquals(1, findings.size());
        assertEquals("COMMAND_INJECTION", findings.get(0).getType());
        assertEquals("8", findings.get(0).getLine());
    }

    @Test
    void detectsSpringPathVariableIntoFileInputStream() {
        String code = "class Demo {\n"
                + "  byte[] fetch(@org.springframework.web.bind.annotation.PathVariable(\"fileName\") String fileName)\n"
                + "      throws Exception {\n"
                + "    return readFile(fileName);\n"
                + "  }\n"
                + "  private byte[] readFile(String name) throws Exception {\n"
                + "    return new java.io.FileInputStream(name).readAllBytes();\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Demo.java");

        assertEquals(1, findings.size());
        assertEquals("PATH_TRAVERSAL", findings.get(0).getType());
        assertEquals("7", findings.get(0).getLine());
    }

    @Test
    void detectsStrutsActionSetterFieldThroughGetterIntoRuntimeExec() {
        String code = "class PingAction extends BaseController {\n"
                + "  private String address;\n"
                + "  public String getAddress() {\n"
                + "    return address;\n"
                + "  }\n"
                + "  public void setAddress(String address) {\n"
                + "    this.address = address;\n"
                + "  }\n"
                + "  private void doExecCommand() throws Exception {\n"
                + "    Runtime runtime = Runtime.getRuntime();\n"
                + "    String[] command = {\"/bin/bash\", \"-c\", \"ping \" + getAddress()};\n"
                + "    runtime.exec(command);\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "PingAction.java");

        assertEquals(1, findings.size());
        assertEquals("COMMAND_INJECTION", findings.get(0).getType());
        assertEquals("12", findings.get(0).getLine());
    }

    @Test
    void detectsSpringRequestParamThroughMultilineObjectInputStream() {
        String code = "class Demo {\n"
                + "  Object completed(@org.springframework.web.bind.annotation.RequestParam String token) throws Exception {\n"
                + "    String b64token = token.replace('-', '+').replace('_', '/');\n"
                + "    try (java.io.ObjectInputStream ois =\n"
                + "        new java.io.ObjectInputStream(new java.io.ByteArrayInputStream(java.util.Base64.getDecoder().decode(b64token)))) {\n"
                + "      return ois.readObject();\n"
                + "    }\n"
                + "  }\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Demo.java");

        assertEquals(1, findings.size());
        assertEquals("UNSAFE_DESERIALIZATION", findings.get(0).getType());
        assertEquals("6", findings.get(0).getLine());
    }
}
