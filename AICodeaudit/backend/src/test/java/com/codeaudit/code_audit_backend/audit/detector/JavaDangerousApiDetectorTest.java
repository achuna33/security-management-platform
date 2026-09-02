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
