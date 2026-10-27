package com.codeaudit.code_audit_backend.analysis.benchmark;

import com.codeaudit.code_audit_backend.audit.SimpleAuditEngine;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-179：Java 多框架兼容门禁（JAX-RS / Struts2 / web.xml Servlet / JSP）。
 *
 * <p>对 {@code benchmark/java-frameworks} 正反例单文件用例跑 SimpleAuditEngine
 * 行级检测：正例须命中声明的规则类型，反例不得误报——与 OWASP 198 例门禁
 * （引擎口径）、default-engine-quality 夹具（轻检口径）互补，锚定非 Spring
 * 框架入口的识别不回退。</p>
 */
class JavaFrameworkCompatGateTest {

    private static final String MANIFEST = "benchmark/java-frameworks/manifest.json";

    @Test
    void frameworkCorpusPositivesHitAndNegativesStayClean() throws Exception {
        JsonNode manifest = readJson(MANIFEST);
        JsonNode cases = manifest.get("cases");
        assertNotNull(cases, "manifest.json 缺 cases");
        assertTrue(cases.size() >= 6, "用例数异常: " + cases.size());

        SimpleAuditEngine engine = new SimpleAuditEngine();
        int positives = 0;
        int negatives = 0;
        for (JsonNode testCase : cases) {
            String name = testCase.path("name").asText("");
            String ruleCode = testCase.path("ruleCode").asText("");
            String file = testCase.path("file").asText("");
            boolean vulnerable = testCase.path("realVulnerability").asBoolean(false);
            assertFalse(name.isEmpty() || ruleCode.isEmpty() || file.isEmpty(),
                    "manifest 条目字段不全: " + testCase);

            String source = readText("benchmark/java-frameworks/" + file);
            List<VulnerabilityDTO> findings = engine.auditArtifactSecurityRules(source, "java", file);

            boolean hit = hasType(findings, ruleCode);
            if (vulnerable) {
                assertTrue(hit, "正例未命中 " + ruleCode + ": " + name + " findings=" + summarize(findings));
                positives++;
            } else {
                assertFalse(hit, "反例误报 " + ruleCode + ": " + name + " findings=" + summarize(findings));
                negatives++;
            }
        }
        assertTrue(positives >= 3 && negatives >= 2,
                "正反例覆盖不足 positives=" + positives + " negatives=" + negatives);
    }

    /** 框架覆盖声明：八类框架至少各有一个用例，防止后续删用例造成静默缺口。 */
    @Test
    void manifestCoversAllTargetFrameworks() throws Exception {
        JsonNode cases = readJson(MANIFEST).get("cases");
        boolean jaxrs = false;
        boolean struts = false;
        boolean webxml = false;
        boolean jsp = false;
        boolean netty = false;
        boolean vertx = false;
        boolean solon = false;
        boolean jfinal = false;
        for (JsonNode testCase : cases) {
            String framework = testCase.path("framework").asText("");
            jaxrs |= "jaxrs".equals(framework);
            struts |= "struts2".equals(framework);
            webxml |= "servlet-webxml".equals(framework);
            jsp |= "jsp".equals(framework);
            netty |= "netty".equals(framework);
            vertx |= "vertx".equals(framework);
            solon |= "solon".equals(framework);
            jfinal |= "jfinal".equals(framework);
        }
        assertTrue(jaxrs && struts && webxml && jsp && netty && vertx && solon && jfinal,
                "框架覆盖不全 jaxrs=" + jaxrs + " struts2=" + struts
                        + " servlet-webxml=" + webxml + " jsp=" + jsp
                        + " netty=" + netty + " vertx=" + vertx
                        + " solon=" + solon + " jfinal=" + jfinal);
    }

    private static boolean hasType(List<VulnerabilityDTO> findings, String expectedType) {
        if (findings == null) {
            return false;
        }
        for (VulnerabilityDTO finding : findings) {
            if (finding != null && expectedType.equals(finding.getType())) {
                return true;
            }
        }
        return false;
    }

    private static String summarize(List<VulnerabilityDTO> findings) {
        if (findings == null || findings.isEmpty()) {
            return "[]";
        }
        StringBuilder builder = new StringBuilder("[");
        for (VulnerabilityDTO finding : findings) {
            if (builder.length() > 1) {
                builder.append(", ");
            }
            builder.append(finding.getType()).append('@').append(finding.getLine());
        }
        return builder.append(']').toString();
    }

    private static JsonNode readJson(String path) throws Exception {
        try (InputStream input = resource(path)) {
            return new ObjectMapper().readTree(input);
        }
    }

    private static String readText(String path) throws Exception {
        try (InputStream input = resource(path)) {
            java.io.ByteArrayOutputStream output = new java.io.ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int read;
            while ((read = input.read(buffer)) >= 0) {
                output.write(buffer, 0, read);
            }
            return new String(output.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
        }
    }

    private static InputStream resource(String path) {
        InputStream input = Thread.currentThread().getContextClassLoader().getResourceAsStream(path);
        if (input == null) {
            input = JavaFrameworkCompatGateTest.class.getClassLoader().getResourceAsStream(path);
        }
        assertNotNull(input, "missing classpath resource: " + path);
        return input;
    }
}
