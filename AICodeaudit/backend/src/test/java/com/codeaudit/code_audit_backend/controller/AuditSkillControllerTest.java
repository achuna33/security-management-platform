package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.ai.skill.AuditSkillRegistry;
import com.codeaudit.code_audit_backend.audit.ai.skill.BuiltinSkillLoader;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillGlobalConfigService;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillManifest;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillPackageService;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillPromptComposer;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillScriptDecl;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillScriptOutcome;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillScriptRunner;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillTier;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillTriggers;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.controller.AuditSkillController.SkillConfigBatchRequest;
import com.codeaudit.code_audit_backend.controller.AuditSkillController.SkillConfigRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockMultipartFile;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuditSkillControllerTest {

    @Mock
    private SkillGlobalConfigService configService;

    @Mock
    private SkillPackageService skillPackageService;

    @Mock
    private SkillScriptRunner skillScriptRunner;

    @Mock
    private AiAuditLogService aiAuditLogService;

    private AuditSkillController controller;

    private static SkillManifest manifest(String id, String tier,
                                          List<String> languages, List<String> defectTypes) {
        SkillManifest manifest = new SkillManifest();
        manifest.setId(id);
        manifest.setName("技能-" + id);
        manifest.setTier(SkillTier.parse(tier, SkillTier.PROMPT));
        manifest.setPromptSection("规则-" + id);
        SkillTriggers triggers = new SkillTriggers();
        triggers.setLanguages(languages);
        triggers.setDefectTypes(defectTypes);
        manifest.setTriggers(triggers);
        return manifest;
    }

    @BeforeEach
    void setUp() {
        AuditSkillRegistry registry = new AuditSkillRegistry(
                new BuiltinSkillLoader(Arrays.asList(
                        manifest("lang-java-rules", "PROMPT",
                                Collections.singletonList("java"), null),
                        manifest("sca-component-rules", "PROMPT",
                                null, Collections.singletonList("SCA")))),
                configService);
        controller = new AuditSkillController(registry, configService, new SkillPromptComposer(),
                skillPackageService, skillScriptRunner, aiAuditLogService);
    }

    @Test
    @SuppressWarnings("unchecked")
    void listSkillsIncludesPromptSectionResolvedFlagAndReviewFields() {
        // 含一个未声明任何触发条件的提示词技能（通配警示用例）
        AuditSkillRegistry registry = new AuditSkillRegistry(
                new BuiltinSkillLoader(Arrays.asList(
                        manifest("lang-java-rules", "PROMPT",
                                Collections.singletonList("java"), null),
                        manifest("sca-component-rules", "PROMPT",
                                null, Collections.singletonList("SCA")),
                        manifest("wild-prompt", "PROMPT", null, null))),
                configService);
        AuditSkillController listed = new AuditSkillController(registry, configService,
                new SkillPromptComposer(), skillPackageService, skillScriptRunner, aiAuditLogService);

        when(configService.resolveOverrides()).thenReturn(Collections.emptyMap());
        ResponseEntity<Map<String, Object>> entity = listed.listSkills("java", "SQL注入", null);
        Map<String, Object> resp = entity.getBody();
        assertNotNull(resp);
        assertEquals(Boolean.TRUE, resp.get("success"));
        List<Map<String, Object>> skills = (List<Map<String, Object>>) resp.get("skills");
        assertEquals(3, skills.size());
        Map<String, Object> javaSkill = skills.get(0);
        assertEquals("lang-java-rules", javaSkill.get("id"));
        assertEquals("规则-lang-java-rules", javaSkill.get("promptSection"));
        assertEquals(Boolean.TRUE, javaSkill.get("resolved"));
        assertEquals("BUILTIN", javaSkill.get("reviewStatus"));
        assertEquals(Boolean.FALSE, javaSkill.get("wildcardWarn"));
        // SCA 技能语言通配但缺陷类型不命中 → 未命中
        Map<String, Object> scaSkill = skills.get(1);
        assertEquals(Boolean.FALSE, scaSkill.get("resolved"));
        // 未声明任何触发条件的提示词技能 → 通配警示
        Map<String, Object> wildSkill = skills.get(2);
        assertEquals(Boolean.TRUE, wildSkill.get("wildcardWarn"));
        assertEquals(Boolean.TRUE, wildSkill.get("resolved"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void listSkillsMarksGlobalOverrideAndEffectiveEnabled() {
        when(configService.resolveOverrides())
                .thenReturn(Collections.singletonMap("lang-java-rules", Boolean.FALSE));
        ResponseEntity<Map<String, Object>> entity = controller.listSkills(null, null, null);
        Map<String, Object> resp = entity.getBody();
        assertNotNull(resp);
        List<Map<String, Object>> skills = (List<Map<String, Object>>) resp.get("skills");
        Map<String, Object> javaSkill = skills.get(0);
        assertEquals(Boolean.TRUE, javaSkill.get("globalOverride"));
        assertEquals(Boolean.FALSE, javaSkill.get("effectiveEnabled"));
        Map<String, Object> scaSkill = skills.get(1);
        assertEquals(Boolean.FALSE, scaSkill.get("globalOverride"));
        assertEquals(Boolean.TRUE, scaSkill.get("effectiveEnabled"));
    }

    @Test
    void getSkillRejectsUnknownId() {
        ResponseEntity<Map<String, Object>> entity = controller.getSkill("no-such-skill");
        assertFalse((Boolean) entity.getBody().get("success"));
    }

    @Test
    void updateConfigRejectsUnknownSkill() {
        SkillConfigRequest body = new SkillConfigRequest();
        body.setEnabled(true);
        ResponseEntity<Map<String, Object>> entity = controller.updateConfig("no-such-skill", body);
        assertFalse((Boolean) entity.getBody().get("success"));
        verify(configService, never()).setEnabled(anyString(), any());
    }

    @Test
    void updateConfigDelegatesToConfigService() {
        SkillConfigRequest body = new SkillConfigRequest();
        body.setEnabled(false);
        ResponseEntity<Map<String, Object>> entity = controller.updateConfig("lang-java-rules", body);
        assertEquals(Boolean.TRUE, entity.getBody().get("success"));
        verify(configService).setEnabled("lang-java-rules", Boolean.FALSE);
    }

    @Test
    void updateConfigNullEnabledRestoresDefault() {
        SkillConfigRequest body = new SkillConfigRequest();
        ResponseEntity<Map<String, Object>> entity = controller.updateConfig("lang-java-rules", body);
        assertEquals(Boolean.TRUE, entity.getBody().get("success"));
        verify(configService).setEnabled("lang-java-rules", null);
    }

    @Test
    void previewInjectionReturnsComposedSection() {
        when(configService.resolveOverrides()).thenReturn(Collections.emptyMap());
        ResponseEntity<Map<String, Object>> entity = controller.previewInjection("java源码", null, null);
        Map<String, Object> resp = entity.getBody();
        assertNotNull(resp);
        assertEquals(Boolean.TRUE, resp.get("success"));
        assertEquals(Collections.singletonList("lang-java-rules"), resp.get("skillIds"));
        assertTrue(String.valueOf(resp.get("section")).contains("<audit_skill id=\"lang-java-rules\""));
        assertTrue(String.valueOf(resp.get("manifestJson")).contains("lang-java-rules"));
    }

    @Test
    void previewInjectionWithNoMatchReturnsEmptySection() {
        when(configService.resolveOverrides()).thenReturn(Collections.emptyMap());
        ResponseEntity<Map<String, Object>> entity = controller.previewInjection("php", "XSS", null);
        Map<String, Object> resp = entity.getBody();
        assertNotNull(resp);
        assertEquals(0, resp.get("resolvedCount"));
        assertEquals("", resp.get("section"));
        assertEquals(null, resp.get("manifestJson"));
    }

    @Test
    void batchConfigRejectsEmptyAndUnknownSkills() {
        SkillConfigBatchRequest body = new SkillConfigBatchRequest();
        body.setSkillIds(Collections.<String>emptyList());
        assertFalse((Boolean) controller.updateConfigsBatch(body).getBody().get("success"));

        body.setSkillIds(Arrays.asList("lang-java-rules", "ghost"));
        assertFalse((Boolean) controller.updateConfigsBatch(body).getBody().get("success"));
        verify(configService, never()).setEnabled(anyString(), any());
    }

    @Test
    void batchConfigUpdatesAllKnownSkills() {
        SkillConfigBatchRequest body = new SkillConfigBatchRequest();
        body.setSkillIds(Arrays.asList("lang-java-rules", "sca-component-rules"));
        body.setEnabled(true);
        ResponseEntity<Map<String, Object>> entity = controller.updateConfigsBatch(body);
        Map<String, Object> resp = entity.getBody();
        assertEquals(Boolean.TRUE, resp.get("success"));
        assertEquals(2, resp.get("updated"));
        verify(configService).setEnabled("lang-java-rules", Boolean.TRUE);
        verify(configService).setEnabled("sca-component-rules", Boolean.TRUE);
    }

    @Test
    @SuppressWarnings("unchecked")
    void importSkillPackageDelegatesAndReloads() throws Exception {
        SkillManifest imported = manifest("demo-imported", "TOOL", null, null);
        imported.setAuthor("安全团队");
        when(skillPackageService.importZip(any(), eq(true))).thenReturn(imported);
        MockMultipartFile file = new MockMultipartFile("file", "demo.zip",
                "application/zip", new byte[]{1, 2, 3});
        ResponseEntity<Map<String, Object>> entity = controller.importSkillPackage(file, true);
        Map<String, Object> resp = entity.getBody();
        assertEquals(Boolean.TRUE, resp.get("success"));
        Map<String, Object> skillView = (Map<String, Object>) resp.get("skill");
        assertEquals("demo-imported", skillView.get("id"));
        assertEquals("安全团队", skillView.get("author"));
        assertEquals("BUILTIN", skillView.get("source"));
        assertNotNull(skillView.get("scripts"));
    }

    @Test
    void importSkillPackageRejectsInvalidZip() throws Exception {
        when(skillPackageService.importZip(any(), eq(false)))
                .thenThrow(new IllegalArgumentException("ZIP 中未找到 skill.yml"));
        MockMultipartFile file = new MockMultipartFile("file", "bad.zip",
                "application/zip", new byte[]{1});
        ResponseEntity<Map<String, Object>> entity = controller.importSkillPackage(file, false);
        assertFalse((Boolean) entity.getBody().get("success"));
        assertTrue(entity.getStatusCode().is4xxClientError());
    }

    @Test
    void uninstallRejectsUnknownOrBuiltinSkill() throws Exception {
        when(skillPackageService.uninstall("lang-java-rules")).thenReturn(false);
        ResponseEntity<Map<String, Object>> entity = controller.uninstallSkillPackage("lang-java-rules");
        assertFalse((Boolean) entity.getBody().get("success"));
        assertTrue(entity.getStatusCode().is4xxClientError());
    }

    @Test
    void uninstallDelegatesReloadsAndCleansUpSwitch() throws Exception {
        when(skillPackageService.uninstall("demo-imported")).thenReturn(true);
        ResponseEntity<Map<String, Object>> entity = controller.uninstallSkillPackage("demo-imported");
        assertEquals(Boolean.TRUE, entity.getBody().get("success"));
        verify(configService).deleteForSkill("demo-imported");
    }

    @Test
    void reviewRejectsUnknownSkill() {
        ResponseEntity<Map<String, Object>> entity = controller.reviewSkill("no-such-skill");
        assertFalse((Boolean) entity.getBody().get("success"));
        assertTrue(entity.getStatusCode().is4xxClientError());
    }

    @Test
    void reviewRejectsBuiltinSkill() {
        ResponseEntity<Map<String, Object>> entity = controller.reviewSkill("lang-java-rules");
        assertFalse((Boolean) entity.getBody().get("success"));
        assertTrue(entity.getStatusCode().is4xxClientError());
        verify(configService, never()).setEnabled(anyString(), any());
    }

    @Test
    void reviewConfirmsPendingImportedSkillAndEnablesIt() throws Exception {
        SkillManifest imported = manifest("demo-imported", "PROMPT", null, null);
        when(skillPackageService.loadImported()).thenReturn(Collections.singletonList(imported));
        when(skillPackageService.loadPendingReviewIds()).thenReturn(Collections.singleton("demo-imported"));
        SkillPackageService.ImportMeta meta = new SkillPackageService.ImportMeta();
        meta.setSkillId("demo-imported");
        meta.setVersion("1.0.0");
        meta.setZipSha256("abc123");
        when(skillPackageService.markReviewed(eq("demo-imported"), anyString())).thenReturn(meta);
        AuditSkillRegistry registry = new AuditSkillRegistry(
                new BuiltinSkillLoader(Collections.<SkillManifest>emptyList()), configService,
                skillPackageService);
        AuditSkillController reviewed = new AuditSkillController(registry, configService,
                new SkillPromptComposer(), skillPackageService, skillScriptRunner, aiAuditLogService);

        ResponseEntity<Map<String, Object>> entity = reviewed.reviewSkill("demo-imported");
        Map<String, Object> resp = entity.getBody();
        assertEquals(Boolean.TRUE, resp.get("success"));
        assertEquals("CONFIRMED", resp.get("reviewStatus"));
        assertEquals(Boolean.TRUE, resp.get("enabled"));
        // 确认即启用：平台级开关同时打开
        verify(configService).setEnabled("demo-imported", Boolean.TRUE);
        verify(aiAuditLogService).record(any(AiAuditLogRecord.class));
    }

    @Test
    void reviewIsIdempotentForConfirmedSkill() throws Exception {
        SkillManifest imported = manifest("demo-imported", "PROMPT", null, null);
        when(skillPackageService.loadImported()).thenReturn(Collections.singletonList(imported));
        when(skillPackageService.loadPendingReviewIds()).thenReturn(Collections.<String>emptySet());
        AuditSkillRegistry registry = new AuditSkillRegistry(
                new BuiltinSkillLoader(Collections.<SkillManifest>emptyList()), configService,
                skillPackageService);
        AuditSkillController reviewed = new AuditSkillController(registry, configService,
                new SkillPromptComposer(), skillPackageService, skillScriptRunner, aiAuditLogService);

        ResponseEntity<Map<String, Object>> entity = reviewed.reviewSkill("demo-imported");
        Map<String, Object> resp = entity.getBody();
        assertEquals(Boolean.TRUE, resp.get("success"));
        assertEquals("CONFIRMED", resp.get("reviewStatus"));
        // 已确认不重复盖章：不动开关、不重写审核人与时间
        verify(configService, never()).setEnabled(anyString(), any());
        verify(skillPackageService, never()).markReviewed(anyString(), anyString());
    }

    @Test
    void runSkillScriptRejectsUnknownSkillOrScript() {
        assertFalse((Boolean) controller.runSkillScript("ghost", "x", Collections.emptyMap())
                .getBody().get("success"));
        // 技能存在但未声明脚本
        assertFalse((Boolean) controller.runSkillScript("lang-java-rules", "nope", Collections.emptyMap())
                .getBody().get("success"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void runSkillScriptReturnsOutcome() {
        SkillManifest withScript = manifest("scripted-skill", "TOOL", null, null);
        SkillScriptDecl decl = new SkillScriptDecl();
        decl.setName("analyze");
        decl.setEntry("scripts/analyze.py");
        decl.setHook(SkillScriptDecl.HOOK_PRE_AUDIT);
        withScript.setScripts(Collections.singletonList(decl));
        AuditSkillRegistry registry = new AuditSkillRegistry(
                new BuiltinSkillLoader(Collections.singletonList(withScript)), configService);
        AuditSkillController scripted = new AuditSkillController(registry, configService,
                new SkillPromptComposer(), skillPackageService, skillScriptRunner, aiAuditLogService);
        SkillScriptOutcome outcome = new SkillScriptOutcome();
        outcome.setStatus(SkillScriptOutcome.STATUS_SUCCESS);
        outcome.getHints().add("发现拼接式 SQL");
        when(skillScriptRunner.run(any(), any(), any())).thenReturn(outcome);

        ResponseEntity<Map<String, Object>> entity =
                scripted.runSkillScript("scripted-skill", "analyze",
                        Collections.singletonMap("defectType", "SQL注入"));
        Map<String, Object> resp = entity.getBody();
        assertEquals(Boolean.TRUE, resp.get("success"));
        Map<String, Object> outcomeView = (Map<String, Object>) resp.get("outcome");
        assertEquals("success", outcomeView.get("status"));
        assertEquals(Collections.singletonList("发现拼接式 SQL"), outcomeView.get("hints"));
    }
}
