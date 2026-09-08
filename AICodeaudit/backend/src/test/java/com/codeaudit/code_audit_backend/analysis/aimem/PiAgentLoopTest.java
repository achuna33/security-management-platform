package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PiAgentLoopTest {

    @TempDir
    Path tempDir;

    @Test
    void catalogExposesSkillXmlWithoutFullPlaybook() {
        PiSkillCatalog catalog = PiSkillCatalog.load(null);
        String xml = catalog.toXml();
        assertTrue(xml.contains("<name>security-audit</name>"));
        assertTrue(xml.contains("/skills/security-audit/SKILL.md"));
        assertTrue(!xml.contains("ctf-audit-memory"));
        assertTrue(xml.contains("<name>audit-playbook</name>"));
        String skill = catalog.readVirtual("/skills/security-audit/SKILL.md");
        assertTrue(skill.contains("submit_findings"));
        String playbook = catalog.readVirtual("/skills/audit-playbook/references/playbook.md");
        assertTrue(playbook.length() > 1000);
        assertTrue(playbook.length() > skill.length());
        String javaProfile = catalog.readVirtual(
                "/skills/language-profiles/references/language-profiles/java.md");
        assertTrue(javaProfile.contains("Java"), javaProfile);
        String reach = catalog.readVirtual("/skills/audit-playbook/references/deployment-reachability.md");
        assertTrue(reach.contains("Nginx") || reach.contains("proxy"), reach);
        assertTrue(catalog.skills().stream().anyMatch(item -> "security-audit".equals(item.name())));
        assertTrue(catalog.skills().get(0).description().length() > 10);
    }

    @Test
    void toolsReadTargetAndSubmitFindings() throws Exception {
        Path war = tempDir.resolve("app.war");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(war))) {
            zip.putNextEntry(new ZipEntry("WEB-INF/web.xml"));
            zip.write("<web-app/>".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        PiSkillCatalog catalog = PiSkillCatalog.load(null);
        PiAgentTools tools = new PiAgentTools(war, catalog, 2000, 10);
        String listed = tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        assertTrue(listed.contains("/target/WEB-INF/web.xml"), listed);
        String xml = tools.execute(PiAgentTools.READ, "{\"path\":\"/target/WEB-INF/web.xml\"}");
        assertTrue(xml.contains("web-app"));
        tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[{\"title\":\"missing auth\",\"type\":\"ACCESS_CONTROL\",\"file\":\"WEB-INF/web.xml\"}]}");
        assertTrue(tools.submitted());
        assertEquals(1, tools.findings().size());
        assertEquals("ACCESS_CONTROL", tools.findings().get(0).getType());
    }

    @Test
    void loopLoadsSkillThenSubmits() throws Exception {
        Path war = tempDir.resolve("app.war");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(war))) {
            zip.putNextEntry(new ZipEntry("WEB-INF/web.xml"));
            zip.write("<web-app/>".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        PiSkillCatalog catalog = PiSkillCatalog.load(null);
        PiAgentTools tools = new PiAgentTools(war, catalog, 2000, 10);
        PiAgentLoop loop = new PiAgentLoop(new PiAgentLoop.TurnRunner() {
            private int turn;

            @Override
            public AuditLlmResult complete(List<AuditLlmMessage> messages, com.alibaba.fastjson2.JSONArray toolDefs) {
                turn++;
                AuditLlmResult result = new AuditLlmResult();
                if (turn == 1) {
                    result.setToolCalls(Collections.singletonList(
                            new AuditLlmToolCall("c1", "read", "{\"path\":\"/skills/security-audit/SKILL.md\"}")));
                    return result;
                }
                result.setToolCalls(Collections.singletonList(
                        new AuditLlmToolCall("c2", "submit_findings",
                                "{\"findings\":[{\"title\":\"idor\",\"type\":\"IDOR\",\"file\":\"ActController.class\"}]}")));
                return result;
            }
        }, 6);
        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("t1")
                .projectId(1L)
                .language("java")
                .artifactPath(war.toString())
                .build();
        final List<ScanStage> stages = new java.util.ArrayList<ScanStage>();
        ScanProgressReporter reporter = new ScanProgressReporter() {
            @Override
            public void update(int progressPercent, ScanStage stage, String detailMessage) {
                stages.add(stage);
            }

            @Override
            public void checkCancelled() {
            }
        };
        List<UnifiedFinding> findings = loop.run(request, catalog, tools, reporter);
        assertEquals(1, findings.size());
        assertEquals("IDOR", findings.get(0).getType());
        assertTrue(tools.submitted());
        assertTrue(stages.contains(ScanStage.AI_AUDIT));
        assertTrue(!stages.contains(ScanStage.SAST_SCAN));
    }

    @Test
    void glmQuotaErrorIsThrownAsReadableMessage() throws Exception {
        Path war = tempDir.resolve("app.war");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(war))) {
            zip.putNextEntry(new ZipEntry("WEB-INF/web.xml"));
            zip.write("<web-app/>".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        PiSkillCatalog catalog = PiSkillCatalog.load(null);
        PiAgentTools tools = new PiAgentTools(war, catalog, 2000, 10);
        PiAgentLoop loop = new PiAgentLoop(new PiAgentLoop.TurnRunner() {
            @Override
            public AuditLlmResult complete(List<AuditLlmMessage> messages, com.alibaba.fastjson2.JSONArray toolDefs) {
                AuditLlmResult result = new AuditLlmResult();
                result.setError("余额不足或无可用资源包,请充值。");
                result.setErrorCode("QUOTA_EXHAUSTED");
                return result;
            }
        }, 4);
        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("t-err")
                .projectId(1L)
                .artifactPath(war.toString())
                .build();
        try {
            loop.run(request, catalog, tools, null);
            throw new AssertionError("expected model failure");
        } catch (IllegalStateException ex) {
            assertTrue(ex.getMessage().contains("技能引擎模型调用失败")
                    || ex.getMessage().contains("模型供应商"), ex.getMessage());
            assertTrue(ex.getMessage().contains("余额不足") || ex.getMessage().contains("1113"),
                    ex.getMessage());
        }
    }
}
