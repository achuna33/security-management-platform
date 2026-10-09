package com.codeaudit.code_audit_backend.audit.ai.skill;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class ChatSkillPromptEnricherTest {

    private ProjectConfigService projectConfigService;
    private AiAuditLogService aiAuditLogService;
    private SkillScriptRunner skillScriptRunner;
    private ChatSkillPromptEnricher enricher;

    private static SkillManifest manifest(String id, List<String> languages, List<String> defectTypes) {
        SkillManifest manifest = new SkillManifest();
        manifest.setId(id);
        manifest.setName(id);
        manifest.setPromptSection("规则-" + id);
        SkillTriggers triggers = new SkillTriggers();
        triggers.setLanguages(languages);
        triggers.setDefectTypes(defectTypes);
        manifest.setTriggers(triggers);
        return manifest;
    }

    private static SkillScriptDecl script(String name, String hook) {
        SkillScriptDecl decl = new SkillScriptDecl();
        decl.setName(name);
        decl.setEntry("scripts/" + name + ".py");
        decl.setHook(hook);
        return decl;
    }

    private static SkillScriptOutcome successOutcome(String... hints) {
        SkillScriptOutcome outcome = new SkillScriptOutcome();
        outcome.setStatus(SkillScriptOutcome.STATUS_SUCCESS);
        outcome.getHints().addAll(Arrays.asList(hints));
        return outcome;
    }

    @BeforeEach
    void setUp() {
        projectConfigService = mock(ProjectConfigService.class);
        aiAuditLogService = mock(AiAuditLogService.class);
        skillScriptRunner = Mockito.mock(SkillScriptRunner.class);
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setLanguage("java");
        when(projectConfigService.getProjectConfigByProjectId(anyLong())).thenReturn(config);
        enricher = new ChatSkillPromptEnricher(projectConfigService,
                new AuditSkillRegistry(new BuiltinSkillLoader(Arrays.asList(
                        manifest("dep-scan", null, Arrays.asList("依赖", "SCA")),
                        manifest("wildcard-playbook", null, null))),
                        Mockito.mock(SkillGlobalConfigService.class)),
                new SkillPromptComposer(), aiAuditLogService);
        ReflectionTestUtils.setField(enricher, "skillScriptRunner", skillScriptRunner);
    }

    @Test
    void keywordHitPrependsSkillSection() {
        String result = enricher.enrich(1L, 5L, "审计项目依赖", "【用户问题】\n审计项目依赖");
        assertTrue(result.trim().startsWith("## 审计技能（可插拔能力包）"), "应前置技能段: " + result.substring(0, 40));
        assertTrue(result.contains("<audit_skill id=\"dep-scan\""));
        assertTrue(result.endsWith("【用户问题】\n审计项目依赖"), "原 prompt 应保留在尾部");
    }

    @Test
    void skillResolvedLoggedWithChatScene() {
        enricher.enrich(1L, 5L, "审计项目依赖", "prompt");
        ArgumentCaptor<AiAuditLogRecord> captor = ArgumentCaptor.forClass(AiAuditLogRecord.class);
        verify(aiAuditLogService).record(captor.capture());
        AiAuditLogRecord record = captor.getValue();
        assertEquals("SKILL_RESOLVED", record.getEventType());
        assertEquals("audit_chat", record.getScene());
        assertEquals("5", record.getSessionId());
        assertEquals(Collections.singletonList("dep-scan"), record.getDetails().get("skillIds"));
        assertEquals(Collections.singletonList("依赖"), record.getDetails().get("matchedKeywords"));
    }

    @Test
    void noKeywordHitReturnsPromptUnchanged() {
        String prompt = "【用户问题】\n你好";
        assertSame(prompt, enricher.enrich(1L, 5L, "你好", prompt));
        verifyNoInteractions(aiAuditLogService);
    }

    @Test
    void nullProjectOrBlankMessageSkipsEnrichment() {
        String prompt = "prompt";
        assertSame(prompt, enricher.enrich(null, 5L, "审计项目依赖", prompt));
        assertSame(prompt, enricher.enrich(1L, 5L, "  ", prompt));
        verify(projectConfigService, never()).getProjectConfigByProjectId(anyLong());
    }

    @Test
    void nullPromptPassedThrough() {
        assertNull(enricher.enrich(1L, 5L, "审计项目依赖", null));
    }

    @Test
    void registryFailureFailsOpen() {
        AuditSkillRegistry throwing = mock(AuditSkillRegistry.class);
        when(throwing.resolveForChat(anyLong(), anyString(), anyString()))
                .thenThrow(new IllegalStateException("boom"));
        ChatSkillPromptEnricher failing = new ChatSkillPromptEnricher(
                projectConfigService, throwing, new SkillPromptComposer(), aiAuditLogService);
        String prompt = "【用户问题】\n审计项目依赖";
        assertEquals(prompt, failing.enrich(1L, 5L, "审计项目依赖", prompt));
        verifyNoInteractions(aiAuditLogService);
    }

    @Test
    void promptSectionOnlySkillComposesToEmptyAndSkips() {
        // 无 promptSection 且无脚本结果的技能 compose 为空 → 不注入、不记日志
        SkillManifest empty = manifest("empty-skill", null, Collections.singletonList("依赖"));
        empty.setPromptSection("");
        ChatSkillPromptEnricher withEmpty = new ChatSkillPromptEnricher(
                projectConfigService,
                new AuditSkillRegistry(new BuiltinSkillLoader(Collections.singletonList(empty)),
                        Mockito.mock(SkillGlobalConfigService.class)),
                new SkillPromptComposer(), aiAuditLogService);
        String prompt = "prompt";
        assertSame(prompt, withEmpty.enrich(1L, 5L, "审计项目依赖", prompt));
        verifyNoInteractions(aiAuditLogService);
    }

    @Test
    void detailsMapReflectsSkillViews() {
        enricher.enrich(1L, 7L, "做一次 SCA 扫描", "prompt");
        ArgumentCaptor<AiAuditLogRecord> captor = ArgumentCaptor.forClass(AiAuditLogRecord.class);
        verify(aiAuditLogService).record(captor.capture());
        Object views = captor.getValue().getDetails().get("skills");
        assertTrue(views instanceof List, "skills 明细应为列表");
        Object first = ((List<?>) views).get(0);
        assertTrue(first instanceof Map, "技能明细应为 map");
        assertEquals("dep-scan", ((Map<?, ?>) first).get("id"));
    }

    @Test
    void resolveReturnsHitSummaryForSse() {
        ChatSkillPromptEnricher.ChatSkillHit hit = enricher.resolve(1L, 5L, "审计项目依赖");
        assertTrue(hit != null, "应返回命中结果");
        assertEquals(Collections.singletonList("dep-scan"), hit.getSkillIds());
        assertEquals(Collections.singletonList("dep-scan"), hit.getSkillNames());
        assertEquals(Collections.singletonList("依赖"), hit.getMatchedKeywords());
        assertEquals("java", hit.getLanguage());
        assertTrue(hit.getSection().contains("<audit_skill id=\"dep-scan\""));
        assertFalse(hit.isScriptEnhanced(), "无 chat 钩子脚本时不应标记脚本增强");
    }

    @Test
    void resolveWithoutHitReturnsNull() {
        assertNull(enricher.resolve(1L, 5L, "你好"));
        assertNull(enricher.resolve(null, 5L, "审计项目依赖"));
        assertNull(enricher.resolve(1L, 5L, "  "));
    }

    @Test
    void chatHookScriptSuccessInjectsHintsIntoSection() {
        SkillManifest withScript = manifest("dep-scan-scripted", null, Collections.singletonList("依赖"));
        withScript.setScripts(Collections.singletonList(script("chat_enrich", SkillScriptDecl.HOOK_CHAT)));
        when(skillScriptRunner.run(Mockito.any(SkillManifest.class), Mockito.any(SkillScriptDecl.class),
                Mockito.anyMap())).thenReturn(successOutcome("发现 package-lock.json 含 2 个高危依赖"));

        ChatSkillPromptEnricher.ChatSkillHit hit = enricher2(withScript).resolve(1L, 5L, "审计项目依赖");

        assertTrue(hit != null && hit.isScriptEnhanced(), "chat 钩子成功应标记脚本增强");
        assertTrue(hit.getSection().contains("发现 package-lock.json 含 2 个高危依赖"), "脚本 hints 应注入技能段");
        // 对话上下文契约：scene/message 字段而非缺陷字段
        ArgumentCaptor<Map<String, Object>> inputCaptor = ArgumentCaptor.forClass(Map.class);
        verify(skillScriptRunner).run(Mockito.any(), Mockito.any(), inputCaptor.capture());
        assertEquals("audit_chat", inputCaptor.getValue().get("scene"));
        assertEquals("审计项目依赖", inputCaptor.getValue().get("message"));
        // 脚本执行记 SKILL_HOOK_EXECUTED（hook=chat）
        ArgumentCaptor<AiAuditLogRecord> captor = ArgumentCaptor.forClass(AiAuditLogRecord.class);
        verify(aiAuditLogService, Mockito.atLeastOnce()).record(captor.capture());
        boolean hookLogged = false;
        for (AiAuditLogRecord record : captor.getAllValues()) {
            if ("SKILL_HOOK_EXECUTED".equals(record.getEventType())
                    && SkillScriptDecl.HOOK_CHAT.equals(record.getDetails().get("hook"))) {
                hookLogged = true;
            }
        }
        assertTrue(hookLogged, "应记录 chat 钩子执行日志");
    }

    @Test
    void chatHookScriptFailureFailsOpen() {
        SkillManifest withScript = manifest("dep-scan-scripted", null, Collections.singletonList("依赖"));
        withScript.setScripts(Collections.singletonList(script("chat_enrich", SkillScriptDecl.HOOK_CHAT)));
        SkillScriptOutcome failed = new SkillScriptOutcome();
        failed.setMessage("脚本无 stdout 输出");
        when(skillScriptRunner.run(Mockito.any(SkillManifest.class), Mockito.any(SkillScriptDecl.class),
                Mockito.anyMap())).thenReturn(failed);

        ChatSkillPromptEnricher.ChatSkillHit hit = enricher2(withScript).resolve(1L, 5L, "审计项目依赖");

        assertTrue(hit != null, "脚本失败不影响技能规则段注入");
        assertFalse(hit.isScriptEnhanced());
        assertTrue(hit.getSection().contains("规则-dep-scan-scripted"));
    }

    @Test
    void preAuditHookScriptNotRunInChat() {
        SkillManifest withScript = manifest("dep-scan-preaudit", null, Collections.singletonList("依赖"));
        withScript.setScripts(Collections.singletonList(script("enrich", SkillScriptDecl.HOOK_PRE_AUDIT)));

        ChatSkillPromptEnricher.ChatSkillHit hit = enricher2(withScript).resolve(1L, 5L, "审计项目依赖");

        assertTrue(hit != null);
        verifyNoInteractions(skillScriptRunner);
    }

    private ChatSkillPromptEnricher enricher2(SkillManifest single) {
        ChatSkillPromptEnricher custom = new ChatSkillPromptEnricher(projectConfigService,
                new AuditSkillRegistry(new BuiltinSkillLoader(Collections.singletonList(single)),
                        Mockito.mock(SkillGlobalConfigService.class)),
                new SkillPromptComposer(), aiAuditLogService);
        ReflectionTestUtils.setField(custom, "skillScriptRunner", skillScriptRunner);
        return custom;
    }
}
