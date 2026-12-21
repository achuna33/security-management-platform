package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.SkillEngineStreamingTurnRunner;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 工作台整改第 27 条：补跑成功后清理首轮 failed 旧行，按「逻辑键 + 文件路径」认入口。
 *
 * <p>PHP 的逻辑键是「类名@方法」，admin 与 api 两个模块里的 {@code Order@Delete} 是两个入口。改动前清理只按逻辑键，
 * 且同逻辑键在本批出现多次时干脆不清；现在按文件区分，两个入口各清各的，不会删到对方。
 * 同一文件下同逻辑键的多个变体（路由不同）仍然不清，见 {@link LegacyPatrolAuxiliaryTest}。</p>
 */
class EntryPatrolSameNameEntryCleanupTest {

    private static final String LOGICAL_ID = "Order@Delete";
    private static final String ADMIN_FILE = "app/admin/controller/Order.php";
    private static final String API_FILE = "app/api/controller/Order.php";

    @TempDir Path directory;
    EntryInventoryService inventory = mock(EntryInventoryService.class);
    ProjectConfigService configurations = mock(ProjectConfigService.class);
    SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
    EntryPatrolResultRepository results = mock(EntryPatrolResultRepository.class);
    FindingEvidencePersistenceService findings = mock(FindingEvidencePersistenceService.class);
    EntryPatrolOrchestrator orchestrator;
    ProjectConfigDTO config = new ProjectConfigDTO();
    List<EntryRecord> entries;
    List<EntryPatrolResult> saved = Collections.synchronizedList(new ArrayList<EntryPatrolResult>());

    @BeforeEach
    void setup() throws Exception {
        writeArchive();
        config.setFileUuid("source.zip");
        entries = Arrays.asList(entry("/admin/order/delete", ADMIN_FILE), entry("/api/order/delete", API_FILE));
        when(configurations.getProjectConfigByProjectId(7L)).thenReturn(config);
        when(inventory.loadEntries(7L)).thenReturn(entries);
        when(results.save(any(EntryPatrolResult.class))).thenAnswer(invocation -> {
            EntryPatrolResult row = invocation.getArgument(0);
            saved.add(row);
            return row;
        });
        orchestrator = new EntryPatrolOrchestrator(inventory, configurations, findings, invoker, results,
                mock(VulnerabilityRepository.class), mock(VulnIntelQueryService.class));
        ReflectionTestUtils.setField(orchestrator, "uploadFilePath", directory.toString());
        ReflectionTestUtils.setField(orchestrator, "enabled", true);
        ReflectionTestUtils.setField(orchestrator, "coverageFactsInjectionEnabled", true);
        ReflectionTestUtils.setField(orchestrator, "maxTurns", 1);
    }

    @Test
    void 同名入口分属两个文件_补跑成功后各清各的失败旧行() throws Exception {
        ReflectionTestUtils.setField(orchestrator, "failedEntryRetry", 1);
        AtomicInteger calls = new AtomicInteger();
        when(invoker.completeTurn(anyList(), any(), isNull(), eq(false), isNull(), isNull(), isNull()))
                .thenAnswer(invocation -> calls.incrementAndGet() <= 2 ? failed() : reply("需要人工复核"));

        batch();

        assertEquals(4, calls.get(), "两个入口首轮都失败，各补跑一次");
        assertEquals(2, saved.stream().filter(row -> "failed".equals(row.getVerdict())).count());
        assertEquals(2, saved.stream().filter(row -> "review".equals(row.getVerdict())).count());
        verify(results).deleteSupersededFailedRows(11L, LOGICAL_ID, ADMIN_FILE);
        verify(results).deleteSupersededFailedRows(11L, LOGICAL_ID, API_FILE);
        verify(results, times(2)).deleteSupersededFailedRows(anyLong(), anyString(), anyString());
    }

    @Test
    void 补跑仍失败时不清理旧行() throws Exception {
        ReflectionTestUtils.setField(orchestrator, "failedEntryRetry", 1);
        when(invoker.completeTurn(anyList(), any(), isNull(), eq(false), isNull(), isNull(), isNull()))
                .thenAnswer(invocation -> failed());

        batch();

        assertEquals(2, saved.size());
        verify(results, times(0)).deleteSupersededFailedRows(anyLong(), anyString(), anyString());
    }

    private void batch() {
        orchestrator.patrolBatch(EntryPatrolOrchestrator.EntryPatrolOptions.builder().projectId(7L).jobId(11L)
                .concurrency(1).priorityFloor(0).maxEntries(10).build(), mock(EntryPatrolOrchestrator.ProgressReporter.class));
    }

    private static AuditLlmResult failed() {
        AuditLlmResult failed = new AuditLlmResult();
        failed.setError("controlled provider failure");
        return failed;
    }

    private AuditLlmResult reply(String verdict) {
        AuditLlmResult reply = new AuditLlmResult();
        reply.setFullAnswer("{\"verdict\":\"" + verdict + "\"}");
        return reply;
    }

    private static EntryRecord entry(String route, String filePath) {
        EntryRecord entry = new EntryRecord();
        entry.setLogicalId(LOGICAL_ID);
        entry.setFilePath(filePath);
        entry.setClassName("Order");
        entry.setMethodName("Delete");
        entry.setLine(1);
        entry.setRoute(route);
        entry.setHttpMethod("POST");
        entry.setPriorityScore(5);
        return entry;
    }

    private void writeArchive() throws Exception {
        Map<String, String> files = new LinkedHashMap<String, String>();
        files.put(ADMIN_FILE, "<?php class Order { function Delete() { $id = input('id'); } }");
        files.put(API_FILE, "<?php class Order { function Delete() { $id = input('id'); } }");
        files.put("Security.java", "class Security { void register() { registry.addInterceptor(control).addPathPatterns(\"/api/**\"); } }");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(directory.resolve("source.zip")))) {
            for (Map.Entry<String, String> file : files.entrySet()) {
                output.putNextEntry(new ZipEntry(file.getKey()));
                output.write(file.getValue().getBytes(StandardCharsets.UTF_8));
                output.closeEntry();
            }
        }
    }
}
