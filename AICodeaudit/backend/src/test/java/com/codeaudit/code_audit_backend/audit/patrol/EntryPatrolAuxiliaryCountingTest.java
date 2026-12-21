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
import com.alibaba.fastjson2.JSONObject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 批次摘要与上报回调的计数口径（2026-12-21 巡检完成卡对不上总数）：摘要顶层的五类只数入口，项目情报
 * 单元走辅助单元回调并记在 {@code auxiliary} 里；失败补跑成功走替换回调（任务行据此撤回首轮的失败）。
 */
class EntryPatrolAuxiliaryCountingTest {
    @TempDir Path directory;
    EntryInventoryService inventory = mock(EntryInventoryService.class);
    ProjectConfigService configurations = mock(ProjectConfigService.class);
    SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
    EntryPatrolResultRepository results = mock(EntryPatrolResultRepository.class);
    EntryPatrolOrchestrator orchestrator;
    EntryPatrolOrchestrator.ProgressReporter reporter = mock(EntryPatrolOrchestrator.ProgressReporter.class);
    ProjectConfigDTO config = new ProjectConfigDTO();
    List<EntryRecord> entries;
    List<EntryPatrolResult> saved = Collections.synchronizedList(new ArrayList<EntryPatrolResult>());

    @BeforeEach
    void setup() throws Exception {
        writeArchive();
        config.setFileUuid("source.zip");
        entries = Arrays.asList(entry("/api/a", "app-a"), entry("/api/b", "app-b"));
        when(configurations.getProjectConfigByProjectId(7L)).thenReturn(config);
        when(inventory.loadEntries(7L)).thenReturn(entries);
        when(results.save(any(EntryPatrolResult.class))).thenAnswer(invocation -> {
            EntryPatrolResult row = invocation.getArgument(0); saved.add(row); return row;
        });
        orchestrator = new EntryPatrolOrchestrator(inventory, configurations,
                mock(FindingEvidencePersistenceService.class), invoker, results,
                mock(VulnerabilityRepository.class), mock(VulnIntelQueryService.class));
        ReflectionTestUtils.setField(orchestrator, "uploadFilePath", directory.toString());
        ReflectionTestUtils.setField(orchestrator, "enabled", true);
        ReflectionTestUtils.setField(orchestrator, "coverageFactsInjectionEnabled", true);
        ReflectionTestUtils.setField(orchestrator, "maxTurns", 1);
    }

    @Test
    void 项目情报单元_不计入口五类_经辅助单元回调上报并记入auxiliary() throws Exception {
        ReflectionTestUtils.setField(orchestrator, "intelPassEnabled", true);
        ReflectionTestUtils.setField(orchestrator, "intelPassMaxTurns", 1);
        when(invoker.completeTurn(anyList(), any(), isNull(), eq(false), isNull(), isNull(), isNull()))
                .thenAnswer(invocation -> {
                    List<AuditLlmMessage> messages = invocation.getArgument(0);
                    if (String.valueOf(messages.get(0).getContent()).contains("已知漏洞指纹定位")) {
                        AuditLlmResult failed = new AuditLlmResult(); failed.setError("controlled provider failure");
                        return failed;
                    }
                    return reply("不是漏洞");
                });

        batch();

        verify(reporter).onAuxiliaryUnitDone(eq("project-intel"), eq("failed"), startsWith("INTEL: "));
        verify(reporter, never()).onEntryDone(eq("project-intel"), any(), any());
        JSONObject summary = completedSummary();
        assertEquals(2, summary.getIntValue("total"));
        assertEquals(2, summary.getIntValue("rejected"), "两个入口都是控制完备");
        assertEquals(0, summary.getIntValue("failed"), "情报单元失败不算入口失败");
        assertEquals(2, summary.getIntValue("confirmed") + summary.getIntValue("rejected")
                + summary.getIntValue("review") + summary.getIntValue("skipped") + summary.getIntValue("failed"),
                "五类之和等于入口总数");
        assertEquals("failed", summary.getJSONObject("auxiliary").getString("intel"));
        assertEquals(3, saved.size(), "情报单元照常落一行结果");
    }

    @Test
    void 没有辅助单元时摘要不带auxiliary键() throws Exception {
        when(invoker.completeTurn(anyList(), any(), isNull(), eq(false), isNull(), isNull(), isNull()))
                .thenAnswer(invocation -> reply("不是漏洞"));

        batch();

        JSONObject summary = completedSummary();
        assertNull(summary.get("auxiliary"), "摘要与改动前同形");
        verify(reporter, never()).onAuxiliaryUnitDone(any(), any(), any());
    }

    @Test
    void 补跑成功_经替换回调上报_摘要失败数归零() throws Exception {
        ReflectionTestUtils.setField(orchestrator, "failedEntryRetry", 1);
        Map<String, AtomicInteger> calls = new ConcurrentHashMap<String, AtomicInteger>();
        when(invoker.completeTurn(anyList(), any(), isNull(), eq(false), isNull(), isNull(), isNull()))
                .thenAnswer(invocation -> {
                    List<AuditLlmMessage> messages = invocation.getArgument(0);
                    String route = messages.get(1).getContent().contains("路由: /api/a") ? "/api/a" : "/api/b";
                    if (calls.computeIfAbsent(route, ignored -> new AtomicInteger()).incrementAndGet() == 1) {
                        AuditLlmResult failed = new AuditLlmResult(); failed.setError("controlled provider failure");
                        return failed;
                    }
                    return reply("需要人工复核");
                });

        batch();

        verify(reporter, times(2)).onEntryRedone(eq("Orders.java#read#1"), eq("failed"), eq("review"), startsWith("补跑"));
        verify(reporter, never()).onEntryDone(anyString(), eq("review"), anyString());
        JSONObject summary = completedSummary();
        assertEquals(2, summary.getIntValue("review"));
        assertEquals(0, summary.getIntValue("failed"));
        assertEquals(2, saved.stream().filter(row -> "failed".equals(row.getVerdict())).count());
        assertEquals(2, saved.stream().filter(row -> "review".equals(row.getVerdict())).count());
        assertFalse(summary.containsKey("auxiliary"));
    }

    private void batch() {
        orchestrator.patrolBatch(EntryPatrolOrchestrator.EntryPatrolOptions.builder().projectId(7L).jobId(11L)
                .concurrency(1).priorityFloor(0).maxEntries(10).build(), reporter);
    }

    private JSONObject completedSummary() {
        ArgumentCaptor<String> summary = ArgumentCaptor.forClass(String.class);
        verify(reporter).onComplete(summary.capture());
        return JSONObject.parseObject(summary.getValue());
    }

    private static AuditLlmResult reply(String verdict) {
        AuditLlmResult reply = new AuditLlmResult(); reply.setFullAnswer("{\"verdict\":\"" + verdict + "\"}"); return reply;
    }

    private static EntryRecord entry(String route, String application) {
        EntryRecord entry = new EntryRecord(); entry.setLogicalId("Orders.java#read#1"); entry.setFilePath("Orders.java");
        entry.setClassName("Orders"); entry.setMethodName("read"); entry.setLine(1); entry.setRoute(route);
        entry.setHttpMethod("GET"); entry.setPriorityScore(5); entry.getTransportBinding().put("applicationRef", application);
        return entry;
    }

    private void writeArchive() throws Exception {
        Map<String, String> files = new java.util.LinkedHashMap<String, String>();
        files.put("Orders.java", "class Orders { void read() {} } // original");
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
