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
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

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
 * TODO-227 / W2（INV-P7）：开关开启时巡检用户提示词带制品配置清单段——Agent 据此知道制品内有
 * 哪些配置文件可点名取全文，而不是凭源码注释推断配置取值。开关关闭时提示词不变。
 */
class EntryPatrolConfigSectionInjectionTest {

    @TempDir
    Path directory;

    private final AtomicReference<String> userPrompt = new AtomicReference<String>();

    @BeforeEach
    void setup() throws Exception {
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(directory.resolve("source.zip")))) {
            output.putNextEntry(new ZipEntry("Orders.java"));
            output.write("class Orders { void read() {} } // marker".getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
            output.putNextEntry(new ZipEntry("src/main/resources/application.yml"));
            output.write("mall:\n  console:\n    area-patterns: /api/console/**\n".getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
    }

    private EntryPatrolOrchestrator orchestrator(boolean configDiscovery) {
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
                    AuditLlmMessage user = ((java.util.List<AuditLlmMessage>) invocation.getArgument(0)).get(1);
                    userPrompt.set(user.getContent());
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
        ReflectionTestUtils.setField(built, "configDiscoveryEnabled", configDiscovery);
        return built;
    }

    @Test
    void 开关开启时巡检提示词带配置清单段() {
        orchestrator(true).patrolBatch(EntryPatrolOrchestrator.EntryPatrolOptions.builder()
                .projectId(7L).jobId(11L).concurrency(1).priorityFloor(0).maxEntries(10).build(),
                mock(EntryPatrolOrchestrator.ProgressReporter.class));

        assertTrue(userPrompt.get().contains("<artifact_config_files>"), userPrompt.get());
        assertTrue(userPrompt.get().contains("src/main/resources/application.yml"), userPrompt.get());
    }

    @Test
    void 开关关闭时巡检提示词不变() {
        orchestrator(false).patrolBatch(EntryPatrolOrchestrator.EntryPatrolOptions.builder()
                .projectId(7L).jobId(12L).concurrency(1).priorityFloor(0).maxEntries(10).build(),
                mock(EntryPatrolOrchestrator.ProgressReporter.class));

        assertFalse(userPrompt.get().contains("<artifact_config_files>"), userPrompt.get());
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
