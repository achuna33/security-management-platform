package com.codeaudit.code_audit_backend.audit.patrol;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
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
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * TODO-228 / W4-2（INV-P9）：供应商配额耗尽时批次暂停——配额错误命中后，未启动的入口不再调用模型、
 * 不落 failed 行；摘要记缓审数、原因与覆盖口径。
 *
 * <p>背景：作业 153 有 76 个入口因「已达到 5 小时的使用上限」被逐个记 failed（每个入口都白白
 * 重试 3 次），作业仍记 success。退避重试对配额耗尽无效，继续派发只会把剩余入口全部烧成失败。</p>
 */
class EntryPatrolQuotaPauseTest {

    private static final String QUOTA_ERROR = "Error code: 429, with error text {\"error\":{\"code\":\"1309\","
            + "\"message\":\"已达到 5 小时的使用上限，请稍后再试\"}}";

    @TempDir
    Path directory;

    private final AtomicInteger modelCalls = new AtomicInteger();
    private final List<EntryPatrolResult> saved = Collections.synchronizedList(new ArrayList<EntryPatrolResult>());
    private String completedSummary;
    private String errored;

    @BeforeEach
    void setup() throws Exception {
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(directory.resolve("source.zip")))) {
            output.putNextEntry(new ZipEntry("Orders.java"));
            output.write("class Orders { void read() {} } // marker".getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
    }

    /** 从第 {@code errorFromCall} 次调用起（含）返回配额错误——模拟配额耗尽后每次调用都失败。 */
    private EntryPatrolOrchestrator orchestrator(boolean quotaPause, int errorFromCall) {
        EntryInventoryService inventory = mock(EntryInventoryService.class);
        ProjectConfigService configurations = mock(ProjectConfigService.class);
        SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid("source.zip");
        when(configurations.getProjectConfigByProjectId(7L)).thenReturn(config);
        List<EntryRecord> entries = new ArrayList<EntryRecord>();
        for (int i = 1; i <= 5; i++) {
            entries.add(entry("Orders.java#read#" + i));
        }
        when(inventory.loadEntries(7L)).thenReturn(entries);
        EntryPatrolResultRepository results = mock(EntryPatrolResultRepository.class);
        when(results.save(any(EntryPatrolResult.class))).thenAnswer(invocation -> {
            EntryPatrolResult row = invocation.getArgument(0);
            saved.add(row);
            return row;
        });
        when(invoker.completeTurn(anyList(), any(), isNull(), eq(false), isNull(), isNull(), isNull()))
                .thenAnswer(invocation -> {
                    int call = modelCalls.incrementAndGet();
                    AuditLlmResult reply = new AuditLlmResult();
                    if (call >= errorFromCall) {
                        reply.setError(QUOTA_ERROR);
                    } else {
                        reply.setFullAnswer("{\"verdict\":\"需要人工复核\"}");
                    }
                    return reply;
                });
        EntryPatrolOrchestrator built = new EntryPatrolOrchestrator(inventory, configurations,
                mock(FindingEvidencePersistenceService.class), invoker, results,
                mock(VulnerabilityRepository.class), mock(VulnIntelQueryService.class));
        ReflectionTestUtils.setField(built, "uploadFilePath", directory.toString());
        ReflectionTestUtils.setField(built, "enabled", true);
        ReflectionTestUtils.setField(built, "intelPassEnabled", false);
        ReflectionTestUtils.setField(built, "maxTurns", 1);
        ReflectionTestUtils.setField(built, "quotaPauseEnabled", quotaPause);
        return built;
    }

    private void run(EntryPatrolOrchestrator orchestrator) {
        orchestrator.patrolBatch(EntryPatrolOrchestrator.EntryPatrolOptions.builder()
                .projectId(7L).jobId(153L).concurrency(1).priorityFloor(0).maxEntries(10).build(), reporter());
    }

    @Test
    void 配额错误命中后_其余入口零调用_无失败行_摘要记缓审() {
        run(orchestrator(true, 3));

        assertNull(errored, "批次不报错");
        assertEquals(3, modelCalls.get(), "第 3 次调用撞上配额后不再派发第 4、5 个入口");
        assertTrue(saved.stream().noneMatch(row -> "failed".equals(row.getVerdict())), "无入口记 failed: " + verdicts());
        assertEquals(3, saved.stream().filter(row -> "skipped".equals(row.getVerdict())
                && String.valueOf(row.getDetail()).startsWith("QUOTA_PAUSE")).count(), "3 个入口记为缓审: " + verdicts());

        JSONObject summary = parseSummaryOrFail(completedSummary);
        assertEquals(Boolean.TRUE, summary.getBoolean("paused"));
        assertEquals(3, summary.getIntValue("deferred"));
        assertTrue(summary.getString("pauseReason").contains("使用上限"));
        JSONObject coverage = summary.getJSONObject("coverage");
        JSONArray excluded = coverage.getJSONArray("excluded");
        JSONObject quotaGroup = null;
        for (int i = 0; i < excluded.size(); i++) {
            if ("PROVIDER_QUOTA".equals(excluded.getJSONObject(i).getString("reason"))) {
                quotaGroup = excluded.getJSONObject(i);
            }
        }
        assertTrue(quotaGroup != null && quotaGroup.getIntValue("count") == 3, "未纳入按模型配额分组: " + excluded);
        assertEquals(5, coverage.getIntValue("selected") + coverage.getIntValue("reused") + quotaGroup.getIntValue("count"),
                "入口总数 = 已审 + 复用 + 未纳入");
    }

    @Test
    void 开关关闭_行为不变() {
        run(orchestrator(false, 3));

        assertEquals(5, modelCalls.get(), "现状：剩余入口照常逐个派发");
        assertEquals(3, saved.stream().filter(row -> "failed".equals(row.getVerdict())).count(),
                "现状：撞上配额的入口逐个记 failed: " + verdicts());
        JSONObject summary = parseSummaryOrFail(completedSummary);
        assertNull(summary.get("paused"));
        assertEquals(0, summary.getIntValue("deferred"));
    }

    private String verdicts() {
        StringBuilder sb = new StringBuilder();
        for (EntryPatrolResult row : saved) {
            sb.append(row.getLogicalId()).append('=').append(row.getVerdict()).append("; ");
        }
        return sb.toString();
    }

    /** 摘要必须是合法 JSON：解析失败时把原文带进断言信息（摘要要落库并由前端解析）。 */
    private static JSONObject parseSummaryOrFail(String summaryJson) {
        try {
            return JSON.parseObject(summaryJson);
        } catch (RuntimeException e) {
            throw new AssertionError("批次摘要不是合法 JSON: " + summaryJson, e);
        }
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

    private static EntryRecord entry(String logicalId) {
        EntryRecord entry = new EntryRecord();
        entry.setLogicalId(logicalId);
        entry.setFilePath("Orders.java");
        entry.setClassName("Orders");
        entry.setMethodName("read");
        entry.setLine(1);
        entry.setRoute("/api/orders/" + logicalId.substring(logicalId.lastIndexOf('#') + 1));
        entry.setHttpMethod("GET");
        entry.setPriorityScore(5);
        return entry;
    }
}
