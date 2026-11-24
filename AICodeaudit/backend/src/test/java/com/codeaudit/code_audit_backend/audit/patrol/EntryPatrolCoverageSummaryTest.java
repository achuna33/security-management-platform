package com.codeaudit.code_audit_backend.audit.patrol;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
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
import java.util.Arrays;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * TODO-227 / W1 批次摘要的覆盖口径（INV-P5）：批次结束时摘要必须说明清单里每个入口的去向。
 * 用例：清单 3 个入口、门槛 3，只有 1 个进入巡检——此前摘要只报 total=1、跳过 0，
 * 另外 2 个入口的去向无从得知。
 */
class EntryPatrolCoverageSummaryTest {

    @TempDir
    Path directory;

    private EntryPatrolOrchestrator orchestrator;
    private String completedSummary;
    private String errored;

    @BeforeEach
    void setup() throws Exception {
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(directory.resolve("source.zip")))) {
            output.putNextEntry(new ZipEntry("Orders.java"));
            output.write("class Orders { void read() {} } // marker".getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        EntryInventoryService inventory = mock(EntryInventoryService.class);
        ProjectConfigService configurations = mock(ProjectConfigService.class);
        SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
        EntryPatrolResultRepository results = mock(EntryPatrolResultRepository.class);
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid("source.zip");
        when(configurations.getProjectConfigByProjectId(7L)).thenReturn(config);
        when(inventory.loadEntries(7L)).thenReturn(Arrays.asList(
                entry("Orders.java#close#1", 6), entry("Cart.java#list#2", 1), entry("Ops.java#cache#3", 1)));
        when(results.save(any(EntryPatrolResult.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(invoker.completeTurn(anyList(), any(), isNull(), eq(false), isNull(), isNull(), isNull()))
                .thenAnswer(invocation -> {
                    AuditLlmResult reply = new AuditLlmResult();
                    reply.setFullAnswer("{\"verdict\":\"需要人工复核\"}");
                    return reply;
                });
        orchestrator = new EntryPatrolOrchestrator(inventory, configurations,
                mock(FindingEvidencePersistenceService.class), invoker, results,
                mock(VulnerabilityRepository.class), mock(VulnIntelQueryService.class));
        ReflectionTestUtils.setField(orchestrator, "uploadFilePath", directory.toString());
        ReflectionTestUtils.setField(orchestrator, "enabled", true);
        ReflectionTestUtils.setField(orchestrator, "intelPassEnabled", false);
        ReflectionTestUtils.setField(orchestrator, "maxTurns", 1);
    }

    @Test
    void 批次摘要说明每个入口的去向_低于门槛的入口计入未纳入且有清单() {
        orchestrator.patrolBatch(EntryPatrolOrchestrator.EntryPatrolOptions.builder()
                .projectId(7L).jobId(11L).concurrency(1).priorityFloor(3).maxEntries(10).build(), reporter());

        assertNull(errored, "批次不应报错");
        JSONObject summary = JSON.parseObject(completedSummary);
        JSONObject coverage = summary.getJSONObject("coverage");
        assertEquals("PARTIAL", coverage.getString("coverageState"));
        assertEquals(3, coverage.getIntValue("inventoryTotal"));
        assertEquals(1, coverage.getIntValue("selected"), "只有 1 个入口实际送审");
        assertEquals(0, coverage.getIntValue("reused"));
        JSONArray excluded = coverage.getJSONArray("excluded");
        assertEquals(1, excluded.size());
        assertEquals("PRIORITY_FLOOR", excluded.getJSONObject(0).getString("reason"));
        assertEquals(Arrays.asList("Cart.java#list#2", "Ops.java#cache#3"),
                excluded.getJSONObject(0).getJSONArray("entries").toJavaList(String.class));
        assertEquals(3, coverage.getIntValue("selected") + coverage.getIntValue("reused")
                + excluded.getJSONObject(0).getIntValue("count"), "入口总数 = 已审 + 复用 + 未纳入");
    }

    private EntryPatrolOrchestrator.ProgressReporter reporter() {
        return new EntryPatrolOrchestrator.ProgressReporter() {
            @Override
            public void onStart(int total) {
            }

            @Override
            public void onEntryDone(String logicalId, String verdict, String detail) {
            }

            @Override
            public void onProgress(int processed, int total) {
            }

            @Override
            public void onError(String message) {
                errored = message;
            }

            @Override
            public void onComplete(String summaryJson) {
                completedSummary = summaryJson;
            }
        };
    }

    private static EntryRecord entry(String logicalId, int score) {
        EntryRecord entry = new EntryRecord();
        entry.setLogicalId(logicalId);
        entry.setFilePath(logicalId.substring(0, logicalId.indexOf('#')));
        entry.setClassName("Orders");
        entry.setMethodName("read");
        entry.setLine(1);
        entry.setRoute("/api/" + logicalId);
        entry.setHttpMethod("GET");
        entry.setPriorityScore(score);
        return entry;
    }
}
