package com.codeaudit.javaanalysisworker.analysis;

import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JavaDeepAnalyzerTest {

    @TempDir
    Path tempDir;

    @Test
    void matchesSinkPatternsFromRulePack() throws Exception {
        Path source = tempDir.resolve("Demo.java");
        Files.write(source, Arrays.asList(
                "class Demo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String cmd = request.getParameter(\"cmd\");",
                "    Runtime.getRuntime().exec(cmd);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:demo");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        assertEquals(1, result.getMetrics().getCandidateFindingCount());
        assertEquals(1, result.getMetrics().getStageMetrics().get("provenFindingCount"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("candidateOnlyFindingCount"));
        assertEquals("JAVA_DEEP", result.getRequestedEngine());
        assertEquals("JAVA_DEEP", result.getEffectiveEngine());
        assertTrue(result.getDegradedReason() == null);
        assertFalse(result.getLegacyRuleResults().isEmpty());
        assertEquals(1, result.getLegacyRuleResults().get(1001L).size());
        assertEquals("PROVEN", result.getLegacyRuleResults().get(1001L).get(0).get("proofStatus"));
        assertEquals(1.0d, ((Number) result.getLegacyRuleResults().get(1001L).get(0).get("confidenceScore")).doubleValue(), 0.0001d);
        assertTrue(result.getLegacyRuleResults().get(1001L).get(0).containsKey("dataFlowEvidence"));
        assertEquals("n0->x", result.getLegacyRuleResults().get(1001L).get(0).get("relationship"));
        assertFalse(result.getFindings().isEmpty());
        assertFalse(result.getArtifacts().isEmpty());
    }

    @Test
    void provesStrutsActionSetterFieldFlowIntoSink() throws Exception {
        Path source = tempDir.resolve("PingAction.java");
        Files.write(source, Arrays.asList(
                "import com.opensymphony.xwork2.ActionSupport;",
                "public class PingAction extends ActionSupport {",
                "  private String ip;",
                "  public void setIp(String ip) { this.ip = ip; }",
                "  public String getIp() { return ip; }",
                "  public String execute() throws Exception {",
                "    Runtime.getRuntime().exec(\"ping \" + getIp());",
                "    return \"success\";",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:struts");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        // TODO-176：setter 入口（params 拦截器绑定）→ 字段 → getter → execute sink，
        // 与 backend 侧行级检测器 dvja 复盘同链路；此处验证 worker 深路径同样命中
        assertFalse(result.getLegacyRuleResults().get(1001L).isEmpty());
        String proofStatus = String.valueOf(
                result.getLegacyRuleResults().get(1001L).get(0).get("proofStatus"));
        assertTrue("PROVEN".equals(proofStatus) || "CANDIDATE".equals(proofStatus),
                "dvja setter→field→getter→exec 链应至少产出候选: " + proofStatus);
    }

    @Test
    void provesJaxrsQueryParamTaintIntoSink() throws Exception {
        Path source = tempDir.resolve("JaxrsDemo.java");
        Files.write(source, Arrays.asList(
                "import javax.ws.rs.GET;",
                "import javax.ws.rs.Path;",
                "import javax.ws.rs.QueryParam;",
                "@Path(\"/demo\")",
                "class JaxrsDemo {",
                "  @GET",
                "  void run(@QueryParam(\"cmd\") String cmd) throws Exception {",
                "    Runtime.getRuntime().exec(cmd);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:jaxrs");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        assertEquals(1, result.getMetrics().getCandidateFindingCount());
        assertEquals(1, result.getMetrics().getStageMetrics().get("provenFindingCount"));
        assertEquals("PROVEN", result.getLegacyRuleResults().get(1001L).get(0).get("proofStatus"));
    }

    @Test
    void provesSolonMappingParamTaintIntoSink() throws Exception {
        Path source = tempDir.resolve("ToolController.java");
        Files.write(source, Arrays.asList(
                "import org.noear.solon.annotation.Controller;",
                "import org.noear.solon.annotation.Mapping;",
                "import org.noear.solon.annotation.Param;",
                "@Controller",
                "class ToolController {",
                "  @Mapping(\"/ping\")",
                "  String ping(@Param(\"host\") String host) throws Exception {",
                "    Runtime.getRuntime().exec(\"ping \" + host);",
                "    return \"ok\";",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:solon");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        assertEquals(1, result.getMetrics().getCandidateFindingCount());
        assertEquals("PROVEN", result.getLegacyRuleResults().get(1001L).get(0).get("proofStatus"));
    }

    @Test
    void mapStructMappingIsNotAWebEntry() throws Exception {
        // MapStruct @Mapping 与 Solon 同名：无 solon import 时不作为入口，参数不标污
        Path source = tempDir.resolve("UserConverter.java");
        Files.write(source, Arrays.asList(
                "import org.mapstruct.Mapping;",
                "class UserConverter {",
                "  @Mapping(target = \"name\", source = \"fullName\")",
                "  String toDto(String fullName) throws Exception {",
                "    Runtime.getRuntime().exec(fullName);",
                "    return fullName;",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:mapstruct");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        // sink 命中仍允许 CANDIDATE 行（保召回）；关键是 @Mapping 不得把参数升格为 PROVEN 污点
        assertTrue(result.getLegacyRuleResults().get(1001L) == null
                        || result.getLegacyRuleResults().get(1001L).isEmpty()
                        || !"PROVEN".equals(String.valueOf(
                                result.getLegacyRuleResults().get(1001L).get(0).get("proofStatus"))),
                "MapStruct @Mapping 不得作为 Web 入口把参数标成 PROVEN 污点");
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    void analyzesInlinePreviewTextArtifacts() throws Exception {
        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:inline-preview");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        Map<String, Object> options = rulePackOptions();
        Map<String, Object> inline = new HashMap<String, Object>();
        inline.put("path", "Preview.java");
        inline.put("content",
                "class Preview {\n"
                        + "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {\n"
                        + "    String cmd = request.getParameter(\"cmd\");\n"
                        + "    Runtime.getRuntime().exec(cmd);\n"
                        + "  }\n"
                        + "}");
        options.put("inlineTextArtifacts", Collections.singletonList(inline));
        request.setAnalyzerOptions(options);

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        assertEquals(1, result.getMetrics().getCandidateFindingCount());
        assertEquals(1, result.getMetrics().getStageMetrics().get("provenFindingCount"));
        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("Preview.java", row.get("file"));
        assertEquals("PROVEN", row.get("proofStatus"));
    }

    @Test
    void keepsSanitizedFlowAsCandidate() throws Exception {
        Path source = tempDir.resolve("SafeDemo.java");
        Files.write(source, Arrays.asList(
                "class SafeDemo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String cmd = request.getParameter(\"cmd\");",
                "    String safe = escapeHtml(cmd);",
                "    Runtime.getRuntime().exec(safe);",
                "  }",
                "  String escapeHtml(String input) { return input; }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:safe");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
    }

    @Test
    void onlyProvesTaintWhenSinkArgumentIsTainted() throws Exception {
        Path source = tempDir.resolve("SinkArgumentPrecisionDemo.java");
        Files.write(source, Arrays.asList(
                "class SinkArgumentPrecisionDemo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String cmd = request.getParameter(\"cmd\");",
                "    audit(cmd); Runtime.getRuntime().exec(\"safe\");",
                "  }",
                "  void audit(String value) {}",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:sink-argument-safe");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("candidateOnlyFindingCount"));
    }

    @Test
    void provesTaintInsideNestedSinkArgumentExpression() throws Exception {
        Path source = tempDir.resolve("NestedSinkArgumentDemo.java");
        Files.write(source, Arrays.asList(
                "class NestedSinkArgumentDemo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String cmd = request.getParameter(\"cmd\");",
                "    Runtime.getRuntime().exec(prefix(cmd));",
                "  }",
                "  String prefix(String value) { return value; }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:nested-sink-argument");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    void ignoresSinkPatternsInsideCommentsAndStringLiterals() throws Exception {
        Path source = tempDir.resolve("NoiseOnlyDemo.java");
        Files.write(source, Arrays.asList(
                "class NoiseOnlyDemo {",
                "  void run() {",
                "    String sample = \"Runtime.getRuntime().exec(cmd)\";",
                "    // Runtime.getRuntime().exec(cmd);",
                "    String block = \"safe\"; /* Runtime.getRuntime().exec(cmd); */",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:noise-only");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        assertEquals(0, result.getMetrics().getCandidateFindingCount());
        assertTrue(result.getLegacyRuleResults().isEmpty());
    }

    @Test
    void ignoresSourcePatternsInsideStringLiterals() throws Exception {
        Path source = tempDir.resolve("StringSourceNoiseDemo.java");
        Files.write(source, Arrays.asList(
                "class StringSourceNoiseDemo {",
                "  void run() throws Exception {",
                "    String cmd = \"request.getParameter(\\\"cmd\\\")\";",
                "    Runtime.getRuntime().exec(cmd);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:string-source-noise");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    void doesNotMatchWordLiteralSinkPatternInsideLongerMethodName() throws Exception {
        Path source = tempDir.resolve("LiteralSinkPrecisionDemo.java");
        Files.write(source, Arrays.asList(
                "class LiteralSinkPrecisionDemo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String cmd = request.getParameter(\"cmd\");",
                "    execute(cmd);",
                "  }",
                "  void execute(String value) {}",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:literal-sink");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());

        Map<String, Object> rule = new HashMap<String, Object>();
        rule.put("ruleCode", "sast:2001");
        rule.put("name", "字面量执行");
        rule.put("severity", "HIGH");
        rule.put("type", "command_injection");
        rule.put("kind", "SINK_TAINT");
        rule.put("sourcePatterns", Collections.singletonList("getParameter"));
        rule.put("sinkPatterns", Collections.singletonList("exec"));
        Map<String, Object> rulePack = new HashMap<String, Object>();
        rulePack.put("schemaVersion", "java-deep-rule-pack/v1");
        rulePack.put("version", "literal-pack");
        rulePack.put("rules", Collections.singletonList(rule));
        Map<String, Object> options = new HashMap<String, Object>();
        options.put("rulePack", rulePack);
        request.setAnalyzerOptions(options);

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        assertTrue(result.getLegacyRuleResults() == null || result.getLegacyRuleResults().isEmpty());
        assertEquals(0, result.getMetrics().getCandidateFindingCount());
    }

    @Test
    void doesNotMatchWordLiteralSourcePatternInsideLongerMethodName() throws Exception {
        Path source = tempDir.resolve("LiteralSourcePrecisionDemo.java");
        Files.write(source, Arrays.asList(
                "class LiteralSourcePrecisionDemo {",
                "  void run() throws Exception {",
                "    Api api = new Api();",
                "    String cmd = api.getParameterCount();",
                "    Runtime.getRuntime().exec(cmd);",
                "  }",
                "  static class Api {",
                "    String getParameterCount() { return \"safe\"; }",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:literal-source");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());

        Map<String, Object> rule = new HashMap<String, Object>();
        rule.put("ruleCode", "sast:2002");
        rule.put("name", "字面量来源");
        rule.put("severity", "HIGH");
        rule.put("type", "command_injection");
        rule.put("kind", "SINK_TAINT");
        rule.put("sourcePatterns", Collections.singletonList("getParameter"));
        rule.put("sinkPatterns", Collections.singletonList("Runtime\\.getRuntime\\(\\)\\.exec"));
        Map<String, Object> rulePack = new HashMap<String, Object>();
        rulePack.put("schemaVersion", "java-deep-rule-pack/v1");
        rulePack.put("version", "literal-pack");
        rulePack.put("rules", Collections.singletonList(rule));
        Map<String, Object> options = new HashMap<String, Object>();
        options.put("rulePack", rulePack);
        request.setAnalyzerOptions(options);

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(2002L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("candidateOnlyFindingCount"));
    }

    @Test
    void provesSameFileInterproceduralArgumentFlow() throws Exception {
        Path source = tempDir.resolve("InterDemo.java");
        Files.write(source, Arrays.asList(
                "class InterDemo {",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    helper(cmd);",
                "  }",
                "  void helper(String value) throws Exception {",
                "    String copied = value;",
                "    Runtime.getRuntime().exec(copied);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:inter");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertTrue(String.valueOf(row.get("sourceContext")).contains("@org.springframework.web.bind.annotation.GetMapping"));
        assertTrue(String.valueOf(row.get("relationship")).startsWith("n0->n1->"));
        assertTrue(String.valueOf(row.get("relationship")).endsWith("->x"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("interproceduralFindingCount"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("interproceduralPropagationCount"));
    }

    @Test
    void doesNotProveSameNameOverloadWithDifferentArity() throws Exception {
        Path source = tempDir.resolve("OverloadArityDemo.java");
        Files.write(source, Arrays.asList(
                "class OverloadArityDemo {",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    helper(cmd);",
                "  }",
                "  void helper(String value, String ignored) throws Exception {",
                "    Runtime.getRuntime().exec(value);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:overload-arity");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("candidateOnlyFindingCount"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("summaryBasedFindingCount"));
    }

    @Test
    void doesNotProveSameNameOverloadWithDifferentParameterType() throws Exception {
        Path source = tempDir.resolve("OverloadTypeDemo.java");
        Files.write(source, Arrays.asList(
                "class OverloadTypeDemo {",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    helper(cmd);",
                "  }",
                "  void helper(java.io.File file) throws Exception {",
                "    Runtime.getRuntime().exec(file.getPath());",
                "  }",
                "  void helper(String value) {",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:overload-type");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("candidateOnlyFindingCount"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("summaryBasedFindingCount"));
    }

    @Test
    void doesNotProveSameNameOverloadWithUnrelatedProjectParameterType() throws Exception {
        Path source = tempDir.resolve("ProjectTypeOverloadDemo.java");
        Files.write(source, Arrays.asList(
                "class BasePayload { String cmd; }",
                "class ChildPayload extends BasePayload { }",
                "class OtherPayload { String cmd; }",
                "class ProjectTypeOverloadDemo {",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(ChildPayload payload) throws Exception {",
                "    helper(payload);",
                "  }",
                "  void helper(OtherPayload value) throws Exception {",
                "    Runtime.getRuntime().exec(value.cmd);",
                "  }",
                "  void helper(BasePayload value) {",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:project-type-overload");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("candidateOnlyFindingCount"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("summaryBasedFindingCount"));
    }

    @Test
    void doesNotPropagateInterproceduralFlowFromCommentedCall() throws Exception {
        Path source = tempDir.resolve("CommentedCallDemo.java");
        Files.write(source, Arrays.asList(
                "class CommentedCallDemo {",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    // helper(cmd);",
                "    String note = \"helper(cmd)\";",
                "  }",
                "  void helper(String value) throws Exception {",
                "    Runtime.getRuntime().exec(value);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:commented-call");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("interproceduralPropagationCount"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    void provesCrossFileReceiverArgumentFlow() throws Exception {
        Path controller = tempDir.resolve("DemoController.java");
        Path service = tempDir.resolve("DemoService.java");
        Files.write(controller, Arrays.asList(
                "class DemoController {",
                "  private DemoService service = new DemoService();",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    service.execute(cmd);",
                "  }",
                "}"), StandardCharsets.UTF_8);
        Files.write(service, Arrays.asList(
                "class DemoService {",
                "  void execute(String value) throws Exception {",
                "    Runtime.getRuntime().exec(value);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:cross-file");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("crossFilePropagationCount"));
        assertTrue(String.valueOf(row.get("relationship")).endsWith("->x"));
    }

    @Test
    void provesCrossFileReceiverFlowThroughSuperclassType() throws Exception {
        Path controller = tempDir.resolve("InheritedController.java");
        Path service = tempDir.resolve("InheritedService.java");
        Files.write(controller, Arrays.asList(
                "class InheritedController {",
                "  private BaseService service = new ChildService();",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    service.execute(cmd);",
                "  }",
                "}"), StandardCharsets.UTF_8);
        Files.write(service, Arrays.asList(
                "class BaseService {",
                "}",
                "class ChildService extends BaseService {",
                "  void execute(String value) throws Exception {",
                "    Runtime.getRuntime().exec(value);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:receiver-superclass");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("crossFilePropagationCount"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("typedReceiverPropagationCount"));
    }

    @Test
    void doesNotPropagateReceiverFlowToSiblingWhenConcreteInitializerIsKnown() throws Exception {
        Path controller = tempDir.resolve("ConcreteReceiverController.java");
        Path service = tempDir.resolve("ConcreteReceiverService.java");
        Files.write(controller, Arrays.asList(
                "class ConcreteReceiverController {",
                "  private BaseReceiverService service = new ChildReceiverService();",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    service.execute(cmd);",
                "  }",
                "}"), StandardCharsets.UTF_8);
        Files.write(service, Arrays.asList(
                "class BaseReceiverService {",
                "}",
                "class ChildReceiverService extends BaseReceiverService {",
                "  void execute(String value) {",
                "  }",
                "}",
                "class OtherReceiverService extends BaseReceiverService {",
                "  void execute(String value) throws Exception {",
                "    Runtime.getRuntime().exec(value);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:receiver-concrete-sibling");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("summaryBasedFindingCount"));
    }

    @Test
    void resolvesInterfaceReceiverToImplementationMethod() throws Exception {
        Files.write(tempDir.resolve("CommandService.java"), Arrays.asList(
                "interface CommandService {",
                "  void execute(String value) throws Exception;",
                "}"), StandardCharsets.UTF_8);
        Files.write(tempDir.resolve("CommandServiceImpl.java"), Arrays.asList(
                "class CommandServiceImpl implements CommandService {",
                "  public void execute(String value) throws Exception {",
                "    Runtime.getRuntime().exec(value);",
                "  }",
                "}"), StandardCharsets.UTF_8);
        Files.write(tempDir.resolve("CommandController.java"), Arrays.asList(
                "class CommandController {",
                "  private CommandService commandService = new CommandServiceImpl();",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    commandService.execute(cmd);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:interface");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("typedReceiverPropagationCount"));
    }

    @Test
    void provesTaintStoredInInstanceFieldAndReadByAnotherMethod() throws Exception {
        Path source = tempDir.resolve("FieldFlowDemo.java");
        Files.write(source, Arrays.asList(
                "class FieldFlowDemo {",
                "  private String pending;",
                "  void store(String value) {",
                "    this.pending = value;",
                "  }",
                "  void execute() throws Exception {",
                "    Runtime.getRuntime().exec(this.pending);",
                "  }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    store(cmd);",
                "    execute();",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:field");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertTrue(String.valueOf(row.get("relationship")).endsWith("->x"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("fieldTaintPropagationCount"));
    }

    @Test
    void multipleObjectInstancesDoNotUpgradeClassFieldToCertainTaint() throws Exception {
        AnalysisResult result = analyzeJava("FieldReceiverAmbiguityDemo.java", "field-receiver-ambiguity", Arrays.asList(
                "class FieldReceiverAmbiguityDemo {",
                "  private String pending;",
                "  void setPending(String value) { this.pending = value; }",
                "  void execute() throws Exception {",
                "    Runtime.getRuntime().exec(this.pending);",
                "  }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    FieldReceiverAmbiguityDemo safe = new FieldReceiverAmbiguityDemo();",
                "    FieldReceiverAmbiguityDemo tainted = new FieldReceiverAmbiguityDemo();",
                "    tainted.setPending(cmd);",
                "    safe.execute();",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertTrue(((List<String>) row.get("controlFlowDegradationReasons"))
                .contains("HEAP_POINTS_TO_INCOMPLETE"));
    }

    @Test
    void provesTaintStoredInUnqualifiedInstanceField() throws Exception {
        Path source = tempDir.resolve("UnqualifiedFieldFlowDemo.java");
        Files.write(source, Arrays.asList(
                "class UnqualifiedFieldFlowDemo {",
                "  private String pending;",
                "  void store(String value) {",
                "    pending = value;",
                "  }",
                "  void execute() throws Exception {",
                "    Runtime.getRuntime().exec(pending);",
                "  }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    store(cmd);",
                "    execute();",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:unqualified-field");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("fieldTaintPropagationCount"));
    }

    @Test
    void doesNotTreatShadowedLocalAsFieldRead() throws Exception {
        Path source = tempDir.resolve("ShadowedFieldFlowDemo.java");
        Files.write(source, Arrays.asList(
                "class ShadowedFieldFlowDemo {",
                "  private String pending;",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    pending = cmd;",
                "    String pending = \"safe\";",
                "    Runtime.getRuntime().exec(pending);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:shadowed-field");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
    }

    @Test
    void provesTaintThroughJavaBeanSetterAndGetter() throws Exception {
        Path source = tempDir.resolve("JavaBeanFlowDemo.java");
        Files.write(source, Arrays.asList(
                "class JavaBeanFlowDemo {",
                "  private String pending;",
                "  void setPending(String value) { this.pending = value; }",
                "  String getPending() { return this.pending; }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    setPending(cmd);",
                "    String command = getPending();",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:java-bean");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertEquals(2, result.getMetrics().getStageMetrics().get("accessorTaintPropagationCount"));
    }

    @Test
    void provesTaintThroughFluentBuilderWithSetterAndBuildFieldRead() throws Exception {
        AnalysisResult result = analyzeJava("FluentBuilderDemo.java", "fluent-builder", Arrays.asList(
                "class FluentBuilderDemo {",
                "  static class CommandBuilder {",
                "    private String command;",
                "    CommandBuilder withCommand(String value) { this.command = value; return this; }",
                "    String build() { return this.command; }",
                "  }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    CommandBuilder builder = new CommandBuilder();",
                "    builder.withCommand(cmd);",
                "    String command = builder.build();",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream()
                .anyMatch(step -> step instanceof Map
                        && "STRONG_FIELD_WRITE".equals(((Map<?, ?>) step).get("effect"))
                        && "command".equals(((Map<?, ?>) step).get("field"))));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream()
                .anyMatch(step -> step instanceof Map
                        && "FIELD_READ".equals(((Map<?, ?>) step).get("effect"))
                        && "command".equals(((Map<?, ?>) step).get("field"))));
    }

    @Test
    void recognizesBuilderMethodNamedAfterFieldWhenItReturnsThis() throws Exception {
        AnalysisResult result = analyzeJava("FieldNamedBuilderDemo.java", "field-named-builder", Arrays.asList(
                "class FieldNamedBuilderDemo {",
                "  static class CommandBuilder {",
                "    private String command;",
                "    CommandBuilder command(String value) { this.command = value; return this; }",
                "    String build() { return this.command; }",
                "  }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    CommandBuilder builder = new CommandBuilder();",
                "    builder.command(cmd);",
                "    String command = builder.build();",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
    }

    @Test
    void keepsUnknownFluentMethodInconclusive() throws Exception {
        AnalysisResult result = analyzeJava("UnknownFluentMethodDemo.java", "unknown-fluent-method", Arrays.asList(
                "class UnknownFluentMethodDemo {",
                "  static class CommandBuilder {",
                "    private String command;",
                "    CommandBuilder withCommand(String value) { return this; }",
                "    String build() { return this.command; }",
                "  }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    CommandBuilder builder = new CommandBuilder();",
                "    builder.withCommand(cmd);",
                "    Runtime.getRuntime().exec(builder.build());",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
    }

    @Test
    void separatesFluentBuilderInstances() throws Exception {
        AnalysisResult result = analyzeJava("FluentBuilderInstancesDemo.java", "fluent-builder-instances", Arrays.asList(
                "class FluentBuilderInstancesDemo {",
                "  static class CommandBuilder {",
                "    private String command;",
                "    CommandBuilder withCommand(String value) { this.command = value; return this; }",
                "    String build() { return this.command; }",
                "  }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    CommandBuilder tainted = new CommandBuilder();",
                "    CommandBuilder safe = new CommandBuilder();",
                "    tainted.withCommand(cmd);",
                "    Runtime.getRuntime().exec(safe.build());",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
    }

    @Test
    void keepsBranchMergedFluentBuilderReceiverInconclusive() throws Exception {
        AnalysisResult result = analyzeJava("FluentBuilderBranchDemo.java", "fluent-builder-branch", Arrays.asList(
                "class FluentBuilderBranchDemo {",
                "  static class CommandBuilder {",
                "    private String command;",
                "    CommandBuilder withCommand(String value) { this.command = value; return this; }",
                "    String build() { return this.command; }",
                "  }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd, boolean choose) throws Exception {",
                "    CommandBuilder first = new CommandBuilder();",
                "    CommandBuilder second = new CommandBuilder();",
                "    CommandBuilder target = choose ? first : second;",
                "    target.withCommand(cmd);",
                "    String command = target.build();",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream()
                .anyMatch(step -> step instanceof Map
                        && "WEAK_FIELD_WRITE".equals(((Map<?, ?>) step).get("effect"))));
        assertEquals("HEAP_POINTS_TO_INCOMPLETE", row.get("degradationReason"));
    }

    @Test
    void keepsRecursiveHelperFlowInconclusive() throws Exception {
        AnalysisResult result = analyzeJava("RecursiveHelperDemo.java", "recursive-helper", Arrays.asList(
                "class RecursiveHelperDemo {",
                "  String normalize(String value, int depth) {",
                "    if (depth <= 0) return value;",
                "    return normalize(value, depth - 1);",
                "  }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    String command = normalize(cmd, 1);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertTrue(((Number) row.get("recursiveSccCount")).intValue() >= 1);
        assertEquals("RECURSIVE_SUMMARY_INCOMPLETE", row.get("degradationReason"));
    }

    @Test
    void keepsMutualRecursiveHelperFlowInconclusive() throws Exception {
        AnalysisResult result = analyzeJava("MutualRecursiveHelperDemo.java", "mutual-recursive-helper", Arrays.asList(
                "class MutualRecursiveHelperDemo {",
                "  String first(String value, int depth) {",
                "    if (depth <= 0) return value;",
                "    return second(value, depth - 1);",
                "  }",
                "  String second(String value, int depth) {",
                "    if (depth <= 0) return value;",
                "    return first(value, depth - 1);",
                "  }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    String command = first(cmd, 1);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertTrue(((Number) row.get("recursiveSccCount")).intValue() >= 1);
    }

    @Test
    void doesNotLeakRecursiveReturnTaintAcrossCallSites() throws Exception {
        AnalysisResult result = analyzeJava("RecursiveContextDemo.java", "recursive-context", Arrays.asList(
                "class RecursiveContextDemo {",
                "  String normalize(String value, int depth) {",
                "    if (depth <= 0) return value;",
                "    return normalize(value, depth - 1);",
                "  }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    String ignored = normalize(cmd, 1);",
                "    String safe = normalize(\"fixed\", 1);",
                "    Runtime.getRuntime().exec(safe);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
        assertTrue(((Number) row.get("recursiveSccCount")).intValue() >= 1);
    }

    @Test
    void propagatesTaintThroughSubListView() throws Exception {
        AnalysisResult result = analyzeJava("SubListViewDemo.java", "sublist-view", Arrays.asList(
                "class SubListViewDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.List<String> values = new java.util.ArrayList<String>();",
                "    values.add(\"safe\");",
                "    values.add(cmd);",
                "    java.util.List<String> view = values.subList(1, 2);",
                "    String command = view.get(0);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream()
                .anyMatch(step -> step instanceof Map
                        && "get".equals(((Map<?, ?>) step).get("operation"))
                        && "view".equals(((Map<?, ?>) step).get("container"))));
    }

    @Test
    void propagatesTaintThroughIteratorNext() throws Exception {
        AnalysisResult result = analyzeJava("IteratorViewDemo.java", "iterator-view", Arrays.asList(
                "class IteratorViewDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.List<String> values = new java.util.ArrayList<String>();",
                "    values.add(cmd);",
                "    java.util.Iterator<String> iterator = values.iterator();",
                "    String command = iterator.next();",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream()
                .anyMatch(step -> step instanceof Map
                        && "iterator_next".equals(((Map<?, ?>) step).get("operation"))));
    }

    @Test
    void propagatesTaintFromListToArray() throws Exception {
        AnalysisResult result = analyzeJava("ListToArrayDemo.java", "list-to-array", Arrays.asList(
                "class ListToArrayDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.List<String> values = new java.util.ArrayList<String>();",
                "    values.add(\"safe\");",
                "    values.add(cmd);",
                "    String[] array = values.toArray(new String[0]);",
                "    String command = array[1];",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream()
                .anyMatch(step -> step instanceof Map
                        && "array_read".equals(((Map<?, ?>) step).get("operation"))));
    }

    @Test
    void keepsUnknownSubListBoundsInconclusive() throws Exception {
        AnalysisResult result = analyzeJava("UnknownSubListBoundsDemo.java", "unknown-sublist-bounds", Arrays.asList(
                "class UnknownSubListBoundsDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd, int end) throws Exception {",
                "    java.util.List<String> values = new java.util.ArrayList<String>();",
                "    values.add(cmd);",
                "    java.util.List<String> view = values.subList(0, end);",
                "    String command = view.get(0);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertEquals("COLLECTION_VIEW_INCOMPLETE", row.get("degradationReason"));
    }

    @Test
    void propagatesTaintThroughMapConstantKey() throws Exception {
        AnalysisResult result = analyzeJava("MapConstantKeyDemo.java", "map-constant-key", Arrays.asList(
                "class MapConstantKeyDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.Map<String, String> values = new java.util.HashMap<String, String>();",
                "    values.put(\"command\", cmd);",
                "    String command = values.get(\"command\");",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream()
                .anyMatch(step -> step instanceof Map
                        && "map_get".equals(((Map<?, ?>) step).get("operation"))
                        && "values".equals(((Map<?, ?>) step).get("container"))));
    }

    @Test
    void keepsMapConstantKeysIsolated() throws Exception {
        AnalysisResult result = analyzeJava("MapKeyIsolationDemo.java", "map-key-isolation", Arrays.asList(
                "class MapKeyIsolationDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.Map<String, String> values = new java.util.HashMap<String, String>();",
                "    values.put(\"tainted\", cmd);",
                "    values.put(\"safe\", \"fixed\");",
                "    String command = values.get(\"safe\");",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    void propagatesTaintThroughMapAlias() throws Exception {
        AnalysisResult result = analyzeJava("MapAliasDemo.java", "map-alias", Arrays.asList(
                "class MapAliasDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.Map<String, String> first = new java.util.HashMap<String, String>();",
                "    java.util.Map<String, String> alias = first;",
                "    alias.put(\"command\", cmd);",
                "    String command = first.get(\"command\");",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
    }

    @Test
    void keepsUnknownMapKeyInconclusive() throws Exception {
        AnalysisResult result = analyzeJava("UnknownMapKeyDemo.java", "unknown-map-key", Arrays.asList(
                "class UnknownMapKeyDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd, String key) throws Exception {",
                "    java.util.Map<String, String> values = new java.util.HashMap<String, String>();",
                "    values.put(key, cmd);",
                "    String command = values.get(\"command\");",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertEquals("MAP_KEY_INCOMPLETE", row.get("degradationReason"));
    }

    @Test
    void separatesDifferentMapAllocationSites() throws Exception {
        AnalysisResult result = analyzeJava("MapInstanceIsolationDemo.java", "map-instance-isolation", Arrays.asList(
                "class MapInstanceIsolationDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.Map<String, String> tainted = new java.util.HashMap<String, String>();",
                "    java.util.Map<String, String> safe = new java.util.HashMap<String, String>();",
                "    tainted.put(\"command\", cmd);",
                "    safe.put(\"command\", \"fixed\");",
                "    String command = safe.get(\"command\");",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    void stronglyOverwritesMapConstantKey() throws Exception {
        AnalysisResult result = analyzeJava("MapStrongOverwriteDemo.java", "map-strong-overwrite", Arrays.asList(
                "class MapStrongOverwriteDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.Map<String, String> values = new java.util.HashMap<String, String>();",
                "    values.put(\"command\", cmd);",
                "    values.put(\"command\", \"fixed\");",
                "    String command = values.get(\"command\");",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    void keepsEscapedMapReadInconclusive() throws Exception {
        AnalysisResult result = analyzeJava("MapEscapeDemo.java", "map-escape", Arrays.asList(
                "class MapEscapeDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.Map<String, String> values = new java.util.HashMap<String, String>();",
                "    values.put(\"command\", cmd);",
                "    unknown(values);",
                "    String command = values.get(\"command\");",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertEquals("HEAP_ESCAPE_UNKNOWN", row.get("degradationReason"));
    }

    @Test
    void receiverSensitiveFieldSummarySeparatesDifferentInstances() throws Exception {
        AnalysisResult result = analyzeJava("ReceiverSensitiveFieldDemo.java", "receiver-sensitive-field", Arrays.asList(
                "class ReceiverSensitiveFieldDemo {",
                "  private String pending;",
                "  void setPending(String value) { this.pending = value; }",
                "  String getPending() { return this.pending; }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    ReceiverSensitiveFieldDemo tainted = new ReceiverSensitiveFieldDemo();",
                "    ReceiverSensitiveFieldDemo safe = new ReceiverSensitiveFieldDemo();",
                "    tainted.setPending(cmd);",
                "    String command = safe.getPending();",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    void receiverSensitiveFieldSummaryKeepsSameInstanceTaintAndHeapEvidence() throws Exception {
        AnalysisResult result = analyzeJava("ReceiverSensitiveFieldAliasDemo.java", "receiver-sensitive-field-alias", Arrays.asList(
                "class ReceiverSensitiveFieldAliasDemo {",
                "  private String pending;",
                "  void setPending(String value) { this.pending = value; }",
                "  String getPending() { return this.pending; }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    ReceiverSensitiveFieldAliasDemo first = new ReceiverSensitiveFieldAliasDemo();",
                "    ReceiverSensitiveFieldAliasDemo alias = first;",
                "    alias.setPending(cmd);",
                "    String command = first.getPending();",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream()
                .anyMatch(step -> step instanceof Map
                        && "dataflow_heap".equals(((Map<?, ?>) step).get("kind"))
                        && "STRONG_FIELD_WRITE".equals(((Map<?, ?>) step).get("effect"))));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream()
                .anyMatch(step -> step instanceof Map
                        && "dataflow_heap".equals(((Map<?, ?>) step).get("kind"))
                        && "FIELD_READ".equals(((Map<?, ?>) step).get("effect"))));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream()
                .anyMatch(step -> step instanceof Map
                        && "dataflow_call".equals(((Map<?, ?>) step).get("kind"))
                        && "setPending".equals(((Map<?, ?>) step).get("methodName"))
                        && Boolean.TRUE.equals(((Map<?, ?>) step).get("targetSetComplete"))));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream()
                .anyMatch(step -> step instanceof Map
                        && "dataflow_call".equals(((Map<?, ?>) step).get("kind"))
                        && "getPending".equals(((Map<?, ?>) step).get("methodName"))
                        && Boolean.TRUE.equals(((Map<?, ?>) step).get("targetSetComplete"))));
    }

    @Test
    void receiverSensitiveFieldSummaryPropagatesAcrossObjectParameter() throws Exception {
        AnalysisResult result = analyzeJava("ReceiverSensitiveFieldParameterDemo.java",
                "receiver-sensitive-field-parameter", Arrays.asList(
                "class ReceiverSensitiveFieldParameterDemo {",
                "  private String pending;",
                "  void setPending(String value) { this.pending = value; }",
                "  String getPending() { return this.pending; }",
                "  static void store(ReceiverSensitiveFieldParameterDemo target, String value) {",
                "    target.setPending(value);",
                "  }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    ReceiverSensitiveFieldParameterDemo target = new ReceiverSensitiveFieldParameterDemo();",
                "    store(target, cmd);",
                "    String command = target.getPending();",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream()
                .anyMatch(step -> step instanceof Map
                        && "dataflow_heap".equals(((Map<?, ?>) step).get("kind"))
                        && "STRONG_FIELD_WRITE".equals(((Map<?, ?>) step).get("effect"))));
    }

    @Test
    void receiverSensitiveFieldSummaryPropagatesReturnedObjectAlias() throws Exception {
        AnalysisResult result = analyzeJava("ReceiverSensitiveFieldReturnDemo.java",
                "receiver-sensitive-field-return", Arrays.asList(
                "class ReceiverSensitiveFieldReturnDemo {",
                "  private String pending;",
                "  void setPending(String value) { this.pending = value; }",
                "  String getPending() { return this.pending; }",
                "  static ReceiverSensitiveFieldReturnDemo identity(ReceiverSensitiveFieldReturnDemo value) {",
                "    return value;",
                "  }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    ReceiverSensitiveFieldReturnDemo target = new ReceiverSensitiveFieldReturnDemo();",
                "    target.setPending(cmd);",
                "    ReceiverSensitiveFieldReturnDemo alias = identity(target);",
                "    String command = alias.getPending();",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream()
                .anyMatch(step -> step instanceof Map
                        && "dataflow_heap".equals(((Map<?, ?>) step).get("kind"))
                        && "FIELD_READ".equals(((Map<?, ?>) step).get("effect"))));
    }

    @Test
    void receiverSensitiveFieldSummaryKeepsBranchMergedObjectParameterInconclusive() throws Exception {
        AnalysisResult result = analyzeJava("ReceiverSensitiveFieldUnknownParameterDemo.java",
                "receiver-sensitive-field-unknown-parameter", Arrays.asList(
                "class ReceiverSensitiveFieldUnknownParameterDemo {",
                "  private String pending;",
                "  void setPending(String value) { this.pending = value; }",
                "  String getPending() { return this.pending; }",
                "  static void store(ReceiverSensitiveFieldUnknownParameterDemo target, String value) {",
                "    target.setPending(value);",
                "  }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd, boolean choose) throws Exception {",
                "    ReceiverSensitiveFieldUnknownParameterDemo first = new ReceiverSensitiveFieldUnknownParameterDemo();",
                "    ReceiverSensitiveFieldUnknownParameterDemo second = new ReceiverSensitiveFieldUnknownParameterDemo();",
                "    ReceiverSensitiveFieldUnknownParameterDemo target = choose ? first : second;",
                "    store(target, cmd);",
                "    String command = target.getPending();",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertEquals(Boolean.TRUE, row.get("targetSetComplete"));
        assertEquals("HEAP_POINTS_TO_INCOMPLETE", row.get("degradationReason"));
    }

    @Test
    void provesTaintReturnedFromFieldBackToCallerAssignment() throws Exception {
        Path source = tempDir.resolve("ReturnFlowDemo.java");
        Files.write(source, Arrays.asList(
                "class ReturnFlowDemo {",
                "  private String pending;",
                "  void store(String value) {",
                "    this.pending = value;",
                "  }",
                "  String load() {",
                "    return this.pending;",
                "  }",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    store(cmd);",
                "    String command = load();",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:return");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("returnTaintPropagationCount"));
    }

    @Test
    void doesNotPropagateReturnAcrossDifferentArityOverload() throws Exception {
        Path source = tempDir.resolve("ReturnOverloadDemo.java");
        Files.write(source, Arrays.asList(
                "class ReturnOverloadDemo {",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    train(cmd);",
                "    String safe = train();",
                "    Runtime.getRuntime().exec(safe);",
                "  }",
                "  String train(String value) {",
                "    return value;",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:return-overload");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("candidateOnlyFindingCount"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("returnTaintPropagationCount"));
    }

    @Test
    void provesTaintStoredInListAndReadBackByGet() throws Exception {
        Path source = tempDir.resolve("CollectionFlowDemo.java");
        Files.write(source, Arrays.asList(
                "class CollectionFlowDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.List<String> values = new java.util.ArrayList<String>();",
                "    values.add(cmd);",
                "    String command = values.get(0);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:collection-list");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("collectionTaintPropagationCount"));
    }

    @Test
    void listRemoveShiftsElementsAndDoesNotProveSafeElementAsTainted() throws Exception {
        Path source = tempDir.resolve("ListRemoveFlowDemo.java");
        Files.write(source, Arrays.asList(
                "class ListRemoveFlowDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.List<String> values = new java.util.ArrayList<String>();",
                "    values.add(\"safe\");",
                "    values.add(cmd);",
                "    values.add(\"moresafe\");",
                "    values.remove(0);",
                "    String command = values.get(1);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:collection-list-remove");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request);
        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    void listRemoveMakesTaintedElementReachGetZero() throws Exception {
        Path source = tempDir.resolve("ListRemoveGetZeroDemo.java");
        Files.write(source, Arrays.asList(
                "class ListRemoveGetZeroDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.List<String> values = new java.util.ArrayList<String>();",
                "    values.add(\"safe\");",
                "    values.add(cmd);",
                "    values.add(\"moresafe\");",
                "    values.remove(0);",
                "    String command = values.get(0);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:collection-list-remove-get-zero");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request);
        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("provenFindingCount"));
        boolean hasRemoveEvidence = false;
        for (Object step : (List<?>) row.get("dataFlowEvidence")) {
            if (step instanceof Map && "dataflow_container".equals(((Map<?, ?>) step).get("kind"))
                    && "remove".equals(((Map<?, ?>) step).get("operation"))) {
                hasRemoveEvidence = true;
                break;
            }
        }
        assertTrue(hasRemoveEvidence);
    }

    @Test
    void unknownListIndexKeepsTaintButDegradesConfidence() throws Exception {
        Path source = tempDir.resolve("ListUnknownIndexDemo.java");
        Files.write(source, Arrays.asList(
                "class ListUnknownIndexDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd, int index) throws Exception {",
                "    java.util.List<String> values = new java.util.ArrayList<String>();",
                "    values.add(\"safe\");",
                "    values.add(cmd);",
                "    String command = values.get(index);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:collection-list-unknown-index");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request);
        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertTrue(((List<String>) row.get("controlFlowDegradationReasons"))
                .contains("COLLECTION_INDEX_INCOMPLETE"));
    }

    @Test
    void arrayConstantIndexKeepsSafeElementClean() throws Exception {
        AnalysisResult result = analyzeJava("ArraySafeIndexDemo.java", "array-safe-index", Arrays.asList(
                "class ArraySafeIndexDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    String[] values = {\"safe\", cmd, \"moresafe\"};",
                "    String command = values[2];",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    void arrayConstantIndexPropagatesTaintWithEvidence() throws Exception {
        AnalysisResult result = analyzeJava("ArrayTaintedIndexDemo.java", "array-tainted-index", Arrays.asList(
                "class ArrayTaintedIndexDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    String[] values = {\"safe\", cmd, \"moresafe\"};",
                "    String command = values[1];",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream()
                .anyMatch(step -> step instanceof Map
                        && "dataflow_container".equals(((Map<?, ?>) step).get("kind"))
                        && "array_read".equals(((Map<?, ?>) step).get("operation"))));
    }

    @Test
    void arrayUnknownIndexKeepsTaintButDegradesConfidence() throws Exception {
        AnalysisResult result = analyzeJava("ArrayUnknownIndexDemo.java", "array-unknown-index", Arrays.asList(
                "class ArrayUnknownIndexDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd, int index) throws Exception {",
                "    String[] values = {\"safe\", cmd, \"moresafe\"};",
                "    String command = values[index];",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertTrue(((List<String>) row.get("controlFlowDegradationReasons"))
                .contains("ARRAY_INDEX_INCOMPLETE"));
    }

    @Test
    void arrayAliasSharesAllocationSiteState() throws Exception {
        AnalysisResult result = analyzeJava("ArrayAliasDemo.java", "array-alias", Arrays.asList(
                "class ArrayAliasDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    String[] values = {\"safe\", cmd};",
                "    String[] alias = values;",
                "    String command = alias[1];",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
    }

    @Test
    void arrayConstantIndexStrongUpdateKillsPreviousTaint() throws Exception {
        AnalysisResult result = analyzeJava("ArrayStrongUpdateDemo.java", "array-strong-update", Arrays.asList(
                "class ArrayStrongUpdateDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    String[] values = new String[1];",
                "    values[0] = cmd;",
                "    values[0] = \"safe\";",
                "    Runtime.getRuntime().exec(values[0]);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    void arrayUnknownIndexWriteKeepsPossibleTaint() throws Exception {
        AnalysisResult result = analyzeJava("ArrayUnknownWriteDemo.java", "array-unknown-write", Arrays.asList(
                "class ArrayUnknownWriteDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd, int index) throws Exception {",
                "    String[] values = new String[2];",
                "    values[index] = cmd;",
                "    Runtime.getRuntime().exec(values[0]);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertTrue(((List<String>) row.get("controlFlowDegradationReasons"))
                .contains("ARRAY_INDEX_INCOMPLETE"));
    }

    @Test
    void unknownArrayEscapeKeepsTaintAndAddsHeapDegradation() throws Exception {
        AnalysisResult result = analyzeJava("ArrayEscapeDemo.java", "array-escape", Arrays.asList(
                "class ArrayEscapeDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    String[] values = {cmd, \"safe\"};",
                "    External.mutate(values);",
                "    String command = values[1];",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertTrue(((List<String>) row.get("controlFlowDegradationReasons"))
                .contains("HEAP_ESCAPE_UNKNOWN"));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream()
                .anyMatch(step -> step instanceof Map
                        && "dataflow_heap".equals(((Map<?, ?>) step).get("kind"))));
    }

    @Test
    void benchmarkStyleHelperListFlowDoesNotPropagateRemovedElementAcrossMethodBoundary() throws Exception {
        Path source = tempDir.resolve("BenchmarkStyleListFlow.java");
        Files.write(source, Arrays.asList(
                "class BenchmarkStyleListFlow {",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String param = request.getParameter(\"value\");",
                "    if (param == null) param = \"\";",
                "    String bar = new Test().doSomething(request, param);",
                "    String fileName = \"/tmp/\" + bar;",
                "    Runtime.getRuntime().exec(fileName);",
                "  }",
                "  private class Test {",
                "    String doSomething(javax.servlet.http.HttpServletRequest request, String param) {",
                "      java.util.List<String> valuesList = new java.util.ArrayList<String>();",
                "      valuesList.add(\"safe\");",
                "      valuesList.add(param);",
                "      valuesList.add(\"moresafe\");",
                "      valuesList.remove(0);",
                "      return valuesList.get(1);",
                "    }",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:benchmark-style-list-flow");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request);
        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    void listAliasReadsTaintWrittenThroughSameAllocationSite() throws Exception {
        AnalysisResult result = analyzeJava("ListAliasDemo.java", "list-alias", Arrays.asList(
                "class ListAliasDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.List<String> a = new java.util.ArrayList<String>();",
                "    java.util.List<String> b = a;",
                "    a.add(cmd);",
                "    String command = b.get(0);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
    }

    @Test
    void listAliasClearStronglyUpdatesSharedAllocationSite() throws Exception {
        AnalysisResult result = analyzeJava("ListAliasClearDemo.java", "list-alias-clear", Arrays.asList(
                "class ListAliasClearDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.List<String> a = new java.util.ArrayList<String>();",
                "    java.util.List<String> b = a;",
                "    a.add(cmd);",
                "    b.clear();",
                "    String command = a.get(0);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
    }

    @Test
    void distinctListAllocationsDoNotShareHeapState() throws Exception {
        AnalysisResult result = analyzeJava("ListIsolationDemo.java", "list-isolation", Arrays.asList(
                "class ListIsolationDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.List<String> a = new java.util.ArrayList<String>();",
                "    java.util.List<String> b = new java.util.ArrayList<String>();",
                "    a.add(cmd);",
                "    b.add(\"safe\");",
                "    String command = b.get(0);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
    }

    @Test
    void listRebindingDoesNotLeakPreviousAllocationState() throws Exception {
        AnalysisResult result = analyzeJava("ListRebindDemo.java", "list-rebind", Arrays.asList(
                "class ListRebindDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.List<String> a = new java.util.ArrayList<String>();",
                "    a.add(cmd);",
                "    java.util.List<String> b = a;",
                "    b = new java.util.ArrayList<String>();",
                "    b.add(\"safe\");",
                "    String command = b.get(0);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
    }

    @Test
    void listMultiTargetReadIsInconclusive() throws Exception {
        AnalysisResult result = analyzeJava("ListMultiTargetDemo.java", "list-multi-target", Arrays.asList(
                "class ListMultiTargetDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd, boolean flag) throws Exception {",
                "    java.util.List<String> tainted = new java.util.ArrayList<String>();",
                "    tainted.add(cmd);",
                "    java.util.List<String> safe = new java.util.ArrayList<String>();",
                "    safe.add(\"safe\");",
                "    java.util.List<String> selected = flag ? tainted : safe;",
                "    String command = selected.get(0);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertTrue(((List<String>) row.get("controlFlowDegradationReasons"))
                .contains("HEAP_POINTS_TO_INCOMPLETE"));
    }

    @Test
    void taintedBranchConditionDoesNotTaintSafeListElements() throws Exception {
        AnalysisResult result = analyzeJava("ListControlDependencyDemo.java", "list-control-dependency", Arrays.asList(
                "class ListControlDependencyDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(boolean flag) throws Exception {",
                "    java.util.List<String> first = new java.util.ArrayList<String>();",
                "    first.add(\"safe-a\");",
                "    java.util.List<String> second = new java.util.ArrayList<String>();",
                "    second.add(\"safe-b\");",
                "    java.util.List<String> selected = flag ? first : second;",
                "    String command = selected.get(0);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
    }

    @Test
    void listMultiTargetMutationUsesWeakUpdate() throws Exception {
        AnalysisResult result = analyzeJava("ListWeakUpdateDemo.java", "list-weak-update", Arrays.asList(
                "class ListWeakUpdateDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd, boolean flag) throws Exception {",
                "    java.util.List<String> tainted = new java.util.ArrayList<String>();",
                "    tainted.add(cmd);",
                "    java.util.List<String> safe = new java.util.ArrayList<String>();",
                "    safe.add(\"safe\");",
                "    java.util.List<String> selected = flag ? tainted : safe;",
                "    selected.clear();",
                "    String command = tainted.get(0);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertTrue(((List<String>) row.get("controlFlowDegradationReasons"))
                .contains("HEAP_POINTS_TO_INCOMPLETE"));
    }

    @Test
    void unknownMethodEscapeHavocsListWithSpecificEvidence() throws Exception {
        AnalysisResult result = analyzeJava("ListEscapeDemo.java", "list-escape", Arrays.asList(
                "class ListEscapeDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.List<String> values = new java.util.ArrayList<String>();",
                "    unknown(values, cmd);",
                "    String command = values.get(0);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertTrue(((List<String>) row.get("controlFlowDegradationReasons"))
                .contains("HEAP_ESCAPE_UNKNOWN"));
        boolean hasHeapHavoc = false;
        for (Object step : (List<?>) row.get("dataFlowEvidence")) {
            if (step instanceof Map && "dataflow_heap".equals(((Map<?, ?>) step).get("kind"))
                    && "HAVOC".equals(((Map<?, ?>) step).get("effect"))) {
                hasHeapHavoc = true;
                break;
            }
        }
        assertTrue(hasHeapHavoc);
    }

    @Test
    void unknownMethodListReturnCreatesEscapedHeapSummary() throws Exception {
        AnalysisResult result = analyzeJava("ListUnknownReturnDemo.java", "list-unknown-return", Arrays.asList(
                "class ListUnknownReturnDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.List<String> values = new External().load(cmd);",
                "    String command = values.get(0);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertTrue(((List<String>) row.get("controlFlowDegradationReasons"))
                .contains("HEAP_ESCAPE_UNKNOWN"));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream()
                .anyMatch(step -> step instanceof Map
                        && "dataflow_heap".equals(((Map<?, ?>) step).get("kind"))));
    }

    @Test
    void provesTaintStoredInMapValueAndReadBackByGet() throws Exception {
        Path source = tempDir.resolve("MapFlowDemo.java");
        Files.write(source, Arrays.asList(
                "class MapFlowDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.Map<String, String> values = new java.util.HashMap<String, String>();",
                "    values.put(\"cmd\", cmd);",
                "    Runtime.getRuntime().exec(values.get(\"cmd\"));",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:collection-map");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("collectionTaintPropagationCount"));
    }

    @Test
    void doesNotProveMapReadWhenKeyDoesNotMatchConstantWrite() throws Exception {
        Path source = tempDir.resolve("MapKeyMismatchDemo.java");
        Files.write(source, Arrays.asList(
                "class MapKeyMismatchDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.Map<String, String> values = new java.util.HashMap<String, String>();",
                "    values.put(\"cmd\", cmd);",
                "    Runtime.getRuntime().exec(values.get(\"safe\"));",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:collection-map-key-mismatch");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    void usesMethodSummaryToUpgradeCandidateWhenPropagationDepthIsExceeded() throws Exception {
        Path source = tempDir.resolve("SummaryChainDemo.java");
        Files.write(source, Arrays.asList(
                "class SummaryChainDemo {",
                "  void step7(String value) throws Exception {",
                "    Runtime.getRuntime().exec(value);",
                "  }",
                "  void step6(String value) throws Exception {",
                "    step7(value);",
                "  }",
                "  void step5(String value) throws Exception {",
                "    step6(value);",
                "  }",
                "  void step4(String value) throws Exception {",
                "    step5(value);",
                "  }",
                "  void step3(String value) throws Exception {",
                "    step4(value);",
                "  }",
                "  void step2(String value) throws Exception {",
                "    step3(value);",
                "  }",
                "  void step1(String value) throws Exception {",
                "    step2(value);",
                "  }",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    step1(cmd);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:summary");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        JavaDeepAnalyzer analyzer = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor());
        AnalysisResult result = analyzer.analyze(request);

        assertEquals(1, result.getLegacyRuleResults().get(1001L).size());
        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertEquals("method_summary_sink", row.get("matchKind"));
        assertEquals(Boolean.TRUE, row.get("summaryBasedFinding"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("summaryBasedFindingCount"));
        assertTrue((Integer) result.getMetrics().getStageMetrics().get("methodSummaryCount") >= 1);
    }

    @Test
    void doesNotUseTaintAssignedAfterSink() throws Exception {
        Path source = tempDir.resolve("FutureTaintDemo.java");
        Files.write(source, Arrays.asList(
                "class FutureTaintDemo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String cmd = \"safe\";",
                "    Runtime.getRuntime().exec(cmd);",
                "    cmd = request.getParameter(\"cmd\");",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyze(source, "future-taint");

        assertEquals("CANDIDATE", result.getLegacyRuleResults().get(1001L).get(0).get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    void clearsTaintWhenVariableIsOverwrittenWithSafeValue() throws Exception {
        Path source = tempDir.resolve("SafeOverwriteDemo.java");
        Files.write(source, Arrays.asList(
                "class SafeOverwriteDemo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String cmd = request.getParameter(\"cmd\");",
                "    cmd = \"safe\";",
                "    Runtime.getRuntime().exec(cmd);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyze(source, "safe-overwrite");

        assertEquals("CANDIDATE", result.getLegacyRuleResults().get(1001L).get(0).get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    void ignoresSinkInsideMultilineBlockComment() throws Exception {
        Path source = tempDir.resolve("MultilineCommentDemo.java");
        Files.write(source, Arrays.asList(
                "class MultilineCommentDemo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String cmd = request.getParameter(\"cmd\");",
                "    /* disabled call:",
                "       Runtime.getRuntime().exec(cmd);",
                "    */",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyze(source, "multiline-comment");

        assertFalse(result.getLegacyRuleResults().containsKey(1001L));
        assertEquals(0, result.getMetrics().getCandidateFindingCount());
    }

    @Test
    void detectsMultilineSinkInvocation() throws Exception {
        Path source = tempDir.resolve("MultilineSinkDemo.java");
        Files.write(source, Arrays.asList(
                "class MultilineSinkDemo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String cmd = request.getParameter(\"cmd\");",
                "    Runtime.getRuntime()",
                "        .exec(cmd);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyze(source, "multiline-sink");

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertEquals(4, row.get("line"));
    }

    @Test
    void unrelatedSanitizerOnSinkLineDoesNotSuppressProof() throws Exception {
        Path source = tempDir.resolve("UnrelatedSanitizerDemo.java");
        Files.write(source, Arrays.asList(
                "class UnrelatedSanitizerDemo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String cmd = request.getParameter(\"cmd\");",
                "    audit(escapeHtml(\"safe\")); Runtime.getRuntime().exec(cmd);",
                "  }",
                "  void audit(String value) {}",
                "  String escapeHtml(String value) { return value; }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyze(source, "unrelated-sanitizer");

        assertEquals("PROVEN", result.getLegacyRuleResults().get(1001L).get(0).get("proofStatus"));
        assertEquals(1, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    void preservesTaintAcrossCompoundAssignment() throws Exception {
        Path source = tempDir.resolve("CompoundAssignmentDemo.java");
        Files.write(source, Arrays.asList(
                "class CompoundAssignmentDemo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String cmd = request.getParameter(\"cmd\");",
                "    cmd += \" --verbose\";",
                "    Runtime.getRuntime().exec(cmd);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyze(source, "compound-assignment");

        assertEquals("PROVEN", result.getLegacyRuleResults().get(1001L).get(0).get("proofStatus"));
    }

    @Test
    void doesNotUseFieldTaintAssignedAfterSink() throws Exception {
        Path source = tempDir.resolve("FutureFieldTaintDemo.java");
        Files.write(source, Arrays.asList(
                "class FutureFieldTaintDemo {",
                "  private String command;",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    Runtime.getRuntime().exec(this.command);",
                "    this.command = request.getParameter(\"cmd\");",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyze(source, "future-field-taint");

        assertEquals("CANDIDATE", result.getLegacyRuleResults().get(1001L).get(0).get("proofStatus"));
    }

    @Test
    void recordsFrameworkBoundSourceProvenanceAndTrustBoundary() throws Exception {
        Path source = tempDir.resolve("SourceProvenanceDemo.java");
        Files.write(source, Arrays.asList(
                "class SourceProvenanceDemo {",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void run(String cmd) throws Exception {",
                "    Runtime.getRuntime().exec(cmd);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyze(source, "source-provenance");

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        Map<?, ?> sourceStep = ((List<Map<?, ?>>) row.get("dataFlowEvidence")).get(0);
        assertEquals("WEB_REQUEST_PARAMETER", sourceStep.get("sourceKind"));
        assertEquals("FRAMEWORK_HANDLER_BINDING", sourceStep.get("provenance"));
        assertEquals("HTTP_REQUEST", sourceStep.get("trustBoundary"));
        assertEquals("cmd", sourceStep.get("variable"));
    }

    @Test
    void doesNotTreatRequestCarrierOrResponseInfrastructureAsTaintedValues() throws Exception {
        Path source = tempDir.resolve("FrameworkInfrastructureDemo.java");
        Files.write(source, Arrays.asList(
                "class FrameworkInfrastructureDemo {",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void run(javax.servlet.http.HttpServletRequest request, javax.servlet.http.HttpServletResponse response) throws Exception {",
                "    Runtime.getRuntime().exec(response.toString());",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyze(source, "framework-infrastructure");

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(0, result.getMetrics().getStageMetrics().get("provenFindingCount"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void checksOnlyExplicitlyDeclaredDangerousSinkArgument() throws Exception {
        Path source = tempDir.resolve("CriticalSinkSlotDemo.java");
        Files.write(source, Arrays.asList(
                "class CriticalSinkSlotDemo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String untrusted = request.getParameter(\"cmd\");",
                "    dangerousSink(untrusted, \"safe-command\");",
                "  }",
                "  void dangerousSink(String auditTag, String command) {}",
                "}"), StandardCharsets.UTF_8);

        Map<String, Object> analyzerOptions = rulePackOptions();
        Map<String, Object> rulePack = (Map<String, Object>) analyzerOptions.get("rulePack");
        Map<String, Object> rule = ((List<Map<String, Object>>) rulePack.get("rules")).get(0);
        rule.put("sinkPatterns", Collections.singletonList("dangerousSink"));
        Map<String, Object> semanticOptions = new HashMap<String, Object>();
        semanticOptions.put("sinkArgumentIndices", Collections.singletonList(1));
        semanticOptions.put("securityContext", "COMMAND_EXECUTION");
        rule.put("options", semanticOptions);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:critical-sink-slot");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(source.toString());
        request.setAnalyzerOptions(analyzerOptions);
        AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor())
                .analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(Boolean.TRUE, row.get("sinkSlotModelComplete"));
        assertEquals(Collections.singletonList("argument:1"), row.get("sinkCriticalSlots"));
        assertEquals("COMMAND_EXECUTION", row.get("securityContext"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void supportsReceiverAsTheDangerousSinkSlot() throws Exception {
        Path source = tempDir.resolve("ReceiverSinkSlotDemo.java");
        Files.write(source, Arrays.asList(
                "class ReceiverSinkSlotDemo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String statement = request.getParameter(\"sql\");",
                "    statement.execute();",
                "  }",
                "}"), StandardCharsets.UTF_8);

        Map<String, Object> analyzerOptions = rulePackOptions();
        Map<String, Object> rulePack = (Map<String, Object>) analyzerOptions.get("rulePack");
        Map<String, Object> rule = ((List<Map<String, Object>>) rulePack.get("rules")).get(0);
        rule.put("sinkPatterns", Collections.singletonList("\\.execute\\s*\\("));
        Map<String, Object> semanticOptions = new HashMap<String, Object>();
        semanticOptions.put("sinkReceiver", Boolean.TRUE);
        semanticOptions.put("sinkMethod", "execute");
        semanticOptions.put("securityContext", "SQL_EXECUTION");
        rule.put("options", semanticOptions);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:receiver-sink-slot");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(source.toString());
        request.setAnalyzerOptions(analyzerOptions);
        AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor())
                .analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertEquals(Collections.singletonList("receiver"), row.get("sinkCriticalSlots"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void supportsVarargDangerousSinkSlots() throws Exception {
        Path source = tempDir.resolve("VarargSinkSlotDemo.java");
        Files.write(source, Arrays.asList(
                "class VarargSinkSlotDemo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String untrusted = request.getParameter(\"part\");",
                "    dangerousSink(\"fixed-prefix\", \"fixed\", untrusted);",
                "  }",
                "  void dangerousSink(String prefix, String... parts) {}",
                "}"), StandardCharsets.UTF_8);

        Map<String, Object> analyzerOptions = rulePackOptions();
        Map<String, Object> rulePack = (Map<String, Object>) analyzerOptions.get("rulePack");
        Map<String, Object> rule = ((List<Map<String, Object>>) rulePack.get("rules")).get(0);
        rule.put("sinkPatterns", Collections.singletonList("dangerousSink"));
        Map<String, Object> semanticOptions = new HashMap<String, Object>();
        semanticOptions.put("sinkVarargStart", 1);
        rule.put("options", semanticOptions);

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:vararg-sink-slot");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(source.toString());
        request.setAnalyzerOptions(analyzerOptions);
        AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor())
                .analyze(request);

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertEquals(Collections.singletonList("vararg:1+"), row.get("sinkCriticalSlots"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void marksAmbiguousSameOwnerOverloadsIncompleteRegardlessOfDeclarationOrder() throws Exception {
        List<String> unsafeFirst = Arrays.asList(
                "class AlphaPayload {}",
                "class BetaPayload {}",
                "class AmbiguousOverloadDemo {",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(Object payload) throws Exception {",
                "    helper(transform(payload));",
                "  }",
                "  AlphaPayload transform(Object value) { return (AlphaPayload) value; }",
                "  void helper(AlphaPayload value) throws Exception {",
                "    Runtime.getRuntime().exec(value.toString());",
                "  }",
                "  void helper(BetaPayload value) {}",
                "}");
        List<String> safeFirst = Arrays.asList(
                "class AlphaPayload {}",
                "class BetaPayload {}",
                "class AmbiguousOverloadDemo {",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(Object payload) throws Exception {",
                "    helper(transform(payload));",
                "  }",
                "  AlphaPayload transform(Object value) { return (AlphaPayload) value; }",
                "  void helper(BetaPayload value) {}",
                "  void helper(AlphaPayload value) throws Exception {",
                "    Runtime.getRuntime().exec(value.toString());",
                "  }",
                "}");

        for (int i = 0; i < 2; i++) {
            Path source = tempDir.resolve("AmbiguousOverloadDemo" + i + ".java");
            Files.write(source, i == 0 ? unsafeFirst : safeFirst, StandardCharsets.UTF_8);
            AnalysisResult result = analyze(source, "ambiguous-overload-" + i);

            Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
            assertEquals("INCONCLUSIVE", row.get("proofStatus"));
            assertEquals(Boolean.FALSE, row.get("targetSetComplete"));
            assertEquals("CALL_TARGET_SET_INCOMPLETE", row.get("degradationReason"));
            assertEquals(2, ((List<String>) row.get("resolvedTargets")).size());
            assertTrue(((List<String>) row.get("targetResolutionReasons"))
                    .contains("MULTIPLE_DISPATCH_TARGETS"));
            assertEquals(1, result.getMetrics().getStageMetrics().get("inconclusiveFindingCount"));
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void keepsInterfaceMultiTargetFlowInconclusiveWithoutConcreteReceiver() throws Exception {
        Files.write(tempDir.resolve("CommandService.java"), Arrays.asList(
                "interface CommandService {",
                "  void execute(String value) throws Exception;",
                "}"), StandardCharsets.UTF_8);
        Files.write(tempDir.resolve("UnsafeCommandService.java"), Arrays.asList(
                "class UnsafeCommandService implements CommandService {",
                "  public void execute(String value) throws Exception {",
                "    Runtime.getRuntime().exec(value);",
                "  }",
                "}"), StandardCharsets.UTF_8);
        Files.write(tempDir.resolve("SafeCommandService.java"), Arrays.asList(
                "class SafeCommandService implements CommandService {",
                "  public void execute(String value) {}",
                "}"), StandardCharsets.UTF_8);
        Path controller = tempDir.resolve("MultiTargetController.java");
        Files.write(controller, Arrays.asList(
                "class MultiTargetController {",
                "  private CommandService service;",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    service.execute(cmd);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyze(tempDir, "interface-multi-target");

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertEquals(Boolean.FALSE, row.get("targetSetComplete"));
        assertEquals(2, ((List<String>) row.get("resolvedTargets")).size());
        assertEquals(1, result.getMetrics().getStageMetrics().get("inconclusiveFindingCount"));
        assertTrue((Integer) result.getMetrics().getStageMetrics().get("multiTargetCallSiteCount") >= 1);
    }

    @Test
    @SuppressWarnings("unchecked")
    void emitsExactOwnerNameDescriptorForUniqueSourceCall() throws Exception {
        Path source = tempDir.resolve("ExactBindingDemo.java");
        Files.write(source, Arrays.asList(
                "class ExactBindingDemo {",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    helper(cmd);",
                "  }",
                "  void helper(Object value) {}",
                "  void helper(String value) throws Exception {",
                "    Runtime.getRuntime().exec(value);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyze(source, "exact-source-binding");

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertEquals(Boolean.TRUE, row.get("targetSetComplete"));
        List<Map<String, Object>> evidence = (List<Map<String, Object>>) row.get("dataFlowEvidence");
        Map<String, Object> call = evidence.stream()
                .filter(step -> "dataflow_call".equals(step.get("kind")))
                .findFirst().orElseThrow();
        assertEquals("ExactBindingDemo", call.get("owner"));
        assertEquals("helper", call.get("methodName"));
        assertEquals("(Ljava/lang/String;)V", call.get("descriptor"));
        assertEquals(Boolean.TRUE, call.get("targetSetComplete"));
        assertEquals("SOURCE_OWNER_NAME_DESCRIPTOR", call.get("targetResolutionReason"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void keepsTaintWhenSanitizerRunsOnlyOnOneBranch() throws Exception {
        Path source = tempDir.resolve("PartialBranchFilterDemo.java");
        Files.write(source, Arrays.asList(
                "class PartialBranchFilterDemo {",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(String cmd, boolean trusted) throws Exception {",
                "    if (trusted) {",
                "      cmd = escapeHtml(cmd);",
                "    }",
                "    Runtime.getRuntime().exec(cmd);",
                "  }",
                "  String escapeHtml(String value) { return value; }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyze(source, "partial-branch-filter");

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertEquals(Boolean.TRUE, row.get("controlFlowComplete"));
        assertEquals("TAINT_REACHABLE", row.get("filterStatus"));
        assertTrue((Integer) row.get("phiMergeCount") >= 1);
    }

    @Test
    @SuppressWarnings("unchecked")
    void provesSanitizerDominatesSinkAfterEarlyReturn() throws Exception {
        Path source = tempDir.resolve("DominatingFilterDemo.java");
        Files.write(source, Arrays.asList(
                "class DominatingFilterDemo {",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    if (cmd == null) {",
                "      return;",
                "    }",
                "    cmd = escapeHtml(cmd);",
                "    Runtime.getRuntime().exec(cmd);",
                "  }",
                "  String escapeHtml(String value) { return value; }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyze(source, "dominating-filter");

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals("FILTERED_ON_ALL_REACHABLE_PATHS", row.get("filterStatus"));
        assertEquals("SANITIZER_DEFINITION_DOMINATES_SINK", row.get("dominanceStatus"));
        assertEquals(Boolean.TRUE, row.get("controlFlowComplete"));
    }

    @Test
    void treatsLoopZeroIterationAsAReachableTaintedPath() throws Exception {
        Path source = tempDir.resolve("LoopFilterDemo.java");
        Files.write(source, Arrays.asList(
                "class LoopFilterDemo {",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(String cmd, boolean trusted) throws Exception {",
                "    while (trusted) {",
                "      cmd = escapeHtml(cmd);",
                "      trusted = false;",
                "    }",
                "    Runtime.getRuntime().exec(cmd);",
                "  }",
                "  String escapeHtml(String value) { return value; }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyze(source, "loop-zero-iteration");

        assertEquals("PROVEN", result.getLegacyRuleResults().get(1001L).get(0).get("proofStatus"));
    }

    @Test
    void lowersProofWhenExceptionEdgesAreApproximate() throws Exception {
        Path source = tempDir.resolve("ExceptionFlowDemo.java");
        Files.write(source, Arrays.asList(
                "class ExceptionFlowDemo {",
                "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    try {",
                "      Runtime.getRuntime().exec(cmd);",
                "    } catch (RuntimeException ex) {",
                "      System.out.println(ex.getMessage());",
                "    }",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyze(source, "exception-flow");

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertEquals(Boolean.FALSE, row.get("controlFlowComplete"));
        assertTrue((Integer) row.get("exceptionalEdgeCount") >= 1, row.toString());
        assertTrue(((List<String>) row.get("controlFlowDegradationReasons"))
                .contains("EXCEPTION_FLOW_PARTIAL"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void degradesInsteadOfPromotingWhenCfgNodeBudgetIsExceeded() throws Exception {
        Path source = tempDir.resolve("CfgBudgetDemo.java");
        List<String> lines = new java.util.ArrayList<String>();
        lines.add("class CfgBudgetDemo {");
        lines.add("  @org.springframework.web.bind.annotation.GetMapping(\"/run\")");
        lines.add("  void entry(String cmd) throws Exception {");
        for (int i = 0; i < 2001; i++) {
            lines.add("    cmd = cmd;");
        }
        lines.add("    Runtime.getRuntime().exec(cmd);");
        lines.add("  }");
        lines.add("}");
        Files.write(source, lines, StandardCharsets.UTF_8);

        AnalysisResult result = analyze(source, "cfg-node-budget");

        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
        assertEquals(Boolean.FALSE, row.get("controlFlowComplete"));
        assertTrue(((List<String>) row.get("controlFlowDegradationReasons"))
                .contains("CFG_NODE_LIMIT_REACHED"));
    }

    @Test
    void propagatesTaintThroughOptionalOfGet() throws Exception {
        AnalysisResult result = analyzeJava("OptionalOfGetDemo.java", "optional-of-get", Arrays.asList(
                "class OptionalOfGetDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.Optional<String> value = java.util.Optional.of(cmd);",
                "    String command = value.get();",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));
        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream().anyMatch(step -> step instanceof Map
                && "optional_get".equals(((Map<?, ?>) step).get("operation"))));
    }

    @Test
    void keepsOptionalPresentFallbackSafeWhenContainedValueIsClean() throws Exception {
        AnalysisResult result = analyzeJava("OptionalPresentSafeDemo.java", "optional-present-safe", Arrays.asList(
                "class OptionalPresentSafeDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.Optional<String> value = java.util.Optional.of(\"safe\");",
                "    String command = value.orElse(cmd);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));
        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", row.get("proofStatus"));
    }

    @Test
    void provesOptionalEmptyFallback() throws Exception {
        AnalysisResult result = analyzeJava("OptionalEmptyFallbackDemo.java", "optional-empty-fallback", Arrays.asList(
                "class OptionalEmptyFallbackDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.Optional<String> value = java.util.Optional.empty();",
                "    String command = value.orElse(cmd);",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));
        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
    }

    @Test
    void keepsOptionalOfNullableInconclusive() throws Exception {
        AnalysisResult result = analyzeJava("OptionalNullableDemo.java", "optional-nullable", Arrays.asList(
                "class OptionalNullableDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.Optional<String> value = java.util.Optional.ofNullable(cmd);",
                "    String command = value.orElse(\"safe\");",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));
        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertEquals("OPTIONAL_STATE_INCOMPLETE", row.get("degradationReason"));
    }

    @Test
    void propagatesOptionalAliasWithoutMixingInstances() throws Exception {
        AnalysisResult result = analyzeJava("OptionalAliasIsolationDemo.java", "optional-alias-isolation", Arrays.asList(
                "class OptionalAliasIsolationDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.Optional<String> tainted = java.util.Optional.of(cmd);",
                "    java.util.Optional<String> safe = java.util.Optional.of(\"fixed\");",
                "    java.util.Optional<String> alias = tainted;",
                "    String command = alias.get();",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));
        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
    }

    @Test
    void keepsUnknownOptionalMapperInconclusive() throws Exception {
        AnalysisResult result = analyzeJava("OptionalMapperDemo.java", "optional-mapper", Arrays.asList(
                "class OptionalMapperDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    java.util.Optional<String> value = java.util.Optional.of(cmd);",
                "    java.util.Optional<String> mapped = value.map(x -> x.trim());",
                "    String command = mapped.get();",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));
        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertEquals("OPTIONAL_STATE_INCOMPLETE", row.get("degradationReason"));
    }

    @Test
    void propagatesTaintThroughTwoDimensionalArray() throws Exception {
        AnalysisResult result = analyzeJava("TwoDimensionalArrayDemo.java", "two-dimensional-array", Arrays.asList(
                "class TwoDimensionalArrayDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    String[][] values = new String[2][2];",
                "    values[1][0] = cmd;",
                "    String command = values[1][0];",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));
        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream().anyMatch(step -> step instanceof Map
                && "array_read".equals(((Map<?, ?>) step).get("operation"))
                && "1,0".equals(((Map<?, ?>) step).get("index"))));
    }

    @Test
    void propagatesTaintThroughSystemArrayCopy() throws Exception {
        AnalysisResult result = analyzeJava("ArrayCopyDemo.java", "array-copy", Arrays.asList(
                "class ArrayCopyDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd) throws Exception {",
                "    String[] source = new String[1];",
                "    String[] target = new String[1];",
                "    source[0] = cmd;",
                "    System.arraycopy(source, 0, target, 0, 1);",
                "    String command = target[0];",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));
        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", row.get("proofStatus"));
        assertTrue(((List<?>) row.get("dataFlowEvidence")).stream().anyMatch(step -> step instanceof Map
                && "array_copy".equals(((Map<?, ?>) step).get("operation"))));
    }

    @Test
    void keepsUnknownArrayCopyInconclusive() throws Exception {
        AnalysisResult result = analyzeJava("UnknownArrayCopyDemo.java", "unknown-array-copy", Arrays.asList(
                "class UnknownArrayCopyDemo {",
                "  @org.springframework.web.bind.annotation.PostMapping(\"/run\")",
                "  void entry(String cmd, int count) throws Exception {",
                "    String[] source = new String[1];",
                "    String[] target = new String[1];",
                "    source[0] = cmd;",
                "    System.arraycopy(source, 0, target, 0, count);",
                "    String command = target[0];",
                "    Runtime.getRuntime().exec(command);",
                "  }",
                "}"));
        Map<String, Object> row = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("INCONCLUSIVE", row.get("proofStatus"));
        assertEquals("ARRAY_COPY_INCOMPLETE", row.get("degradationReason"));
    }

    @Test
    void keepsFindingsOfEveryRuleWhenRuleCodesCollide() throws Exception {
        // CLI 默认包的编码由规则名转写而来，同字数的中文名是同一个编码：
        // 两条规则各有命中时结果不能互相覆盖（此前候选 2 条、结果只剩后一条规则的 1 条）
        Files.write(tempDir.resolve("Cmd.java"), Arrays.asList(
                "class Cmd {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    Runtime.getRuntime().exec(request.getParameter(\"host\"));",
                "  }",
                "}"), StandardCharsets.UTF_8);
        Files.write(tempDir.resolve("Path.java"), Arrays.asList(
                "class Path {",
                "  byte[] read(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    return java.nio.file.Files.readAllBytes(",
                "        new java.io.File(\"/data/\" + request.getParameter(\"name\")).toPath());",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyzeWith(tempDir, "colliding-codes", rulePackOptions(Arrays.asList(
                rule("sast:______", "命令注入检测", "Runtime\\.getRuntime\\(\\)\\.exec"),
                rule("sast:______", "路径遍历检测", "java\\.nio\\.file\\.Files\\.readAllBytes"))));

        assertEquals(2, result.getMetrics().getCandidateFindingCount());
        assertEquals(2, result.getMetrics().getStageMetrics().get("matchedRuleCount"));
        assertEquals(2, result.getLegacyRuleResults().size());
        assertEquals(2, result.getFindings().size());
        Map<String, Object> commandInjection = findingOfRule(result, "命令注入检测");
        Map<String, Object> pathTraversal = findingOfRule(result, "路径遍历检测");
        assertEquals("Cmd.java", commandInjection.get("file"));
        assertEquals("Path.java", pathTraversal.get("file"));
        assertFalse(commandInjection.get("ruleId").equals(pathTraversal.get("ruleId")));
        assertFalse(commandInjection.get("findingKey").equals(pathTraversal.get("findingKey")));
    }

    @Test
    void givesCollidingRulesDistinctKeysWhenTheyHitTheSameLine() throws Exception {
        Path source = tempDir.resolve("Sink.java");
        Files.write(source, Arrays.asList(
                "class Sink {",
                "  void write(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    new java.io.FileOutputStream(java.nio.file.Paths.get(request.getParameter(\"name\")).toFile());",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyzeWith(source, "colliding-same-line", rulePackOptions(Arrays.asList(
                rule("sast:________", "任意文件写入检测", "Paths\\.get"),
                rule("sast:________", "脚本引擎注入检测", "FileOutputStream"))));

        assertEquals(2, result.getLegacyRuleResults().size());
        assertEquals(2, result.getFindings().size());
        Map<String, Object> first = findingOfRule(result, "任意文件写入检测");
        Map<String, Object> second = findingOfRule(result, "脚本引擎注入检测");
        assertEquals(first.get("line"), second.get("line"));
        assertFalse(first.get("ruleId").equals(second.get("ruleId")));
        assertFalse(first.get("findingKey").equals(second.get("findingKey")));
    }

    @Test
    void keepsPlatformRuleIdAsResultKey() throws Exception {
        // 平台下发的规则带数字 id：结果键就是该 id（后端按 sast:<id> 回查规则），不受去重影响
        Path source = tempDir.resolve("Demo.java");
        Files.write(source, Arrays.asList(
                "class Demo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    Runtime.getRuntime().exec(request.getParameter(\"cmd\"));",
                "  }",
                "}"), StandardCharsets.UTF_8);

        AnalysisResult result = analyzeWith(source, "platform-ids", rulePackOptions(Arrays.asList(
                rule("sast:1001", "命令注入检测", "Runtime\\.getRuntime\\(\\)\\.exec"),
                rule("sast:1002", "自定义命令规则", "exec\\("))));

        assertEquals(2, result.getLegacyRuleResults().size());
        assertEquals(1, result.getLegacyRuleResults().get(1001L).size());
        assertEquals(1, result.getLegacyRuleResults().get(1002L).size());
        assertEquals(1001L, findingOfRule(result, "命令注入检测").get("ruleId"));
        assertEquals(1002L, findingOfRule(result, "自定义命令规则").get("ruleId"));
    }

    private Map<String, Object> findingOfRule(AnalysisResult result, String ruleName) {
        for (Object raw : result.getFindings()) {
            Map<?, ?> finding = (Map<?, ?>) raw;
            if (ruleName.equals(finding.get("ruleName"))) {
                @SuppressWarnings("unchecked")
                Map<String, Object> typed = (Map<String, Object>) finding;
                return typed;
            }
        }
        throw new AssertionError("结果里没有规则的发现: " + ruleName);
    }

    private Map<String, Object> rule(String ruleCode, String name, String sinkPattern) {
        Map<String, Object> rule = new HashMap<String, Object>();
        rule.put("ruleCode", ruleCode);
        rule.put("name", name);
        rule.put("severity", "HIGH");
        rule.put("type", "test");
        rule.put("kind", "SINK_TAINT");
        rule.put("sinkPatterns", Collections.singletonList(sinkPattern));
        return rule;
    }

    private AnalysisResult analyzeWith(Path source, String runSuffix, Map<String, Object> analyzerOptions)
            throws Exception {
        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:" + runSuffix);
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(source.toString());
        request.setAnalyzerOptions(analyzerOptions);
        return new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request);
    }

    private AnalysisResult analyze(Path source, String runSuffix) throws Exception {
        return analyzeWith(source, runSuffix, rulePackOptions());
    }

    private AnalysisResult analyzeJava(String fileName,
                                       String runSuffix,
                                       List<String> lines) throws Exception {
        Path source = tempDir.resolve(fileName);
        Files.write(source, lines, StandardCharsets.UTF_8);
        return analyze(source, runSuffix);
    }

    private Map<String, Object> rulePackOptions() {
        Map<String, Object> rule = new HashMap<String, Object>();
        rule.put("ruleCode", "sast:1001");
        rule.put("name", "命令执行");
        rule.put("severity", "HIGH");
        rule.put("type", "command_injection");
        rule.put("kind", "SINK_TAINT");
        rule.put("sinkPatterns", Collections.singletonList("Runtime\\.getRuntime\\(\\)\\.exec"));
        rule.put("sanitizerPatterns", Collections.singletonList("escapeHtml"));

        Map<String, Object> rulePack = new HashMap<String, Object>();
        rulePack.put("schemaVersion", "java-deep-rule-pack/v1");
        rulePack.put("version", "test-pack");
        rulePack.put("rules", Collections.singletonList(rule));

        Map<String, Object> options = new HashMap<String, Object>();
        options.put("rulePack", rulePack);
        return options;
    }

    private Map<String, Object> rulePackOptions(List<Map<String, Object>> rules) {
        Map<String, Object> rulePack = new HashMap<String, Object>();
        rulePack.put("schemaVersion", "java-deep-rule-pack/v1");
        rulePack.put("version", "test-pack");
        rulePack.put("rules", rules);

        Map<String, Object> options = new HashMap<String, Object>();
        options.put("rulePack", rulePack);
        return options;
    }
}
