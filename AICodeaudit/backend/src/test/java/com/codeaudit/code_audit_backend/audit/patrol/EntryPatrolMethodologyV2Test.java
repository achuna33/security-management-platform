package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelQueryService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * TODO-230 / W7：方法论维度——约束完备性、声明式控制的实际执行路径
 * （开关 {@code ai.audit.entry-patrol.methodology-v2-enabled}，默认关=现状）。
 *
 * <p>基线 9 例未识别根因的共同形态：Agent 会核对已有控制是否正确，但不反问「这里应当有而没有的
 * 约束是什么」（状态前置条件、数值边界、时间窗、频次、往返净效应、关系绑定），也不核对注解型控制
 * 在当前调用形态下是否真的执行（代理 / 自调用 / 内部转调）。</p>
 *
 * <p>INV-P11：新增的方法论文字只写「核对什么、如何输出」，不含漏洞结论性或倾向性用语。</p>
 */
class EntryPatrolMethodologyV2Test {

    /** 倾向性用语黑名单（AGENTS.md「Agent 提示词开发约束」）：不得出现在方法论增量里。 */
    private static final String[] TENDENCY_WORDS = {
            "疑似", "很可能", "缺少", "缺失", "存在漏洞的", "是漏洞", "漏掉", "重点确认", "重点关注",
            "应当发现", "预期能发现", "此处有", "必然"};

    @TempDir
    Path directory;

    private final AtomicReference<String> systemPrompt = new AtomicReference<String>();

    @Test
    void 方法论增量覆盖约束完备性的七个方面与声明式控制的执行路径() {
        String prompt = EntryPatrolPrompts.systemPrompt(true);

        assertTrue(prompt.contains("约束完备性"), prompt);
        for (String aspect : new String[]{"频次", "重试", "幂等", "状态前置条件", "状态迁移",
                "时间窗口", "起止边界", "数值边界", "往返", "绑定对象", "有效状态"}) {
            assertTrue(prompt.contains(aspect), "约束完备性应覆盖: " + aspect);
        }
        assertTrue(prompt.contains("实际调用路径"), "声明式控制的执行路径核对");
        for (String form : new String[]{"代理", "自调用", "内部转调"}) {
            assertTrue(prompt.contains(form), "调用形态应覆盖: " + form);
        }
    }

    @Test
    void 方法论增量不含倾向性用语() {
        String additions = EntryPatrolPrompts.methodologyV2Additions();

        for (String word : TENDENCY_WORDS) {
            assertFalse(additions.contains(word), "方法论增量不得含倾向性用语「" + word + "」: " + additions);
        }
    }

    @Test
    void 开关关闭时系统提示词不变() {
        assertEquals(EntryPatrolPrompts.SYSTEM_PROMPT_BASE, EntryPatrolPrompts.systemPrompt(false));
        assertFalse(EntryPatrolPrompts.SYSTEM_PROMPT_BASE.contains("约束完备性"));
        // 技能绑定的提示词没有内置锚点时，增量整体附加而不丢失
        String skillPrompt = EntryPatrolPrompts.applyMethodologyV2("自定义技能方法论正文。");
        assertTrue(skillPrompt.startsWith("自定义技能方法论正文。"));
        assertTrue(skillPrompt.contains("约束完备性"));
        assertEquals(null, EntryPatrolPrompts.applyMethodologyV2(null));
    }

    @Test
    void 开关开启时发给模型的系统提示词带方法论增量() throws Exception {
        orchestrator(true).patrolBatch(EntryPatrolOrchestrator.EntryPatrolOptions.builder()
                .projectId(7L).jobId(11L).concurrency(1).priorityFloor(0).maxEntries(10).build(),
                mock(EntryPatrolOrchestrator.ProgressReporter.class));

        assertTrue(systemPrompt.get().contains("约束完备性"), systemPrompt.get());
    }

    @Test
    void 开关关闭时发给模型的系统提示词不变() throws Exception {
        orchestrator(false).patrolBatch(EntryPatrolOrchestrator.EntryPatrolOptions.builder()
                .projectId(7L).jobId(12L).concurrency(1).priorityFloor(0).maxEntries(10).build(),
                mock(EntryPatrolOrchestrator.ProgressReporter.class));

        assertEquals(EntryPatrolPrompts.SYSTEM_PROMPT_BASE, systemPrompt.get());
    }

    private EntryPatrolOrchestrator orchestrator(boolean methodologyV2) throws java.io.IOException {
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(directory.resolve("source.zip")))) {
            output.putNextEntry(new ZipEntry("Orders.java"));
            output.write("class Orders { void read() {} } // marker".getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        EntryInventoryService inventory = mock(EntryInventoryService.class);
        ProjectConfigService configurations = mock(ProjectConfigService.class);
        SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid("source.zip");
        when(configurations.getProjectConfigByProjectId(7L)).thenReturn(config);
        when(inventory.loadEntries(7L)).thenReturn(Collections.singletonList(entry()));
        EntryPatrolResultRepository results = mock(EntryPatrolResultRepository.class);
        when(results.save(any(EntryPatrolResult.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(invoker.completeTurn(anyList(), any(), isNull(), eq(false), isNull(), isNull(), isNull()))
                .thenAnswer(invocation -> {
                    systemPrompt.set(((AuditLlmMessage) ((List<?>) invocation.getArgument(0)).get(0)).getContent());
                    AuditLlmResult reply = new AuditLlmResult();
                    reply.setFullAnswer("{\"verdict\":\"需要人工复核\"}");
                    return reply;
                });
        EntryPatrolOrchestrator built = new EntryPatrolOrchestrator(inventory, configurations,
                mock(FindingEvidencePersistenceService.class), invoker, results,
                mock(VulnerabilityRepository.class), mock(VulnIntelQueryService.class));
        ReflectionTestUtils.setField(built, "uploadFilePath", directory.toString());
        ReflectionTestUtils.setField(built, "enabled", true);
        ReflectionTestUtils.setField(built, "intelPassEnabled", false);
        ReflectionTestUtils.setField(built, "maxTurns", 1);
        ReflectionTestUtils.setField(built, "methodologyV2Enabled", methodologyV2);
        return built;
    }

    private static EntryRecord entry() {
        EntryRecord entry = new EntryRecord();
        entry.setLogicalId("Orders.java#read#1");
        entry.setFilePath("Orders.java");
        entry.setClassName("Orders");
        entry.setMethodName("read");
        entry.setLine(1);
        entry.setRoute("/api/orders");
        entry.setHttpMethod("GET");
        entry.setPriorityScore(5);
        return entry;
    }
}
