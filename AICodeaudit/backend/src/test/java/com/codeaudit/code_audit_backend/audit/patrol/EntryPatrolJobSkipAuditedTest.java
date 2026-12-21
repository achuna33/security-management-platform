package com.codeaudit.code_audit_backend.audit.patrol;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.finding.CrossStreamMergeService;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.repository.EntryPatrolJobRepository;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * TODO-229 / W5（INV-P10）：同制品指纹下，已终态入口再次自动巡检时模型调用为 0 次。
 *
 * <p>流程：第一轮批次记录每个入口的指纹；第二轮自动巡检时，上一轮已终态（确认 / 否决）且指纹
 * 未变的入口进跳过集（编排器不再为它调用模型）。复核 / 失败的入口重审；显式"全量重巡"不跳过；
 * 开关关闭时不记录指纹也不跳过（现状）。</p>
 */
@ExtendWith(MockitoExtension.class)
class EntryPatrolJobSkipAuditedTest {

    @Mock private EntryPatrolJobRepository jobRepository;
    @Mock private EntryPatrolResultRepository resultRepository;
    @Mock private EntryPatrolOrchestrator entryPatrolOrchestrator;
    @Mock private EntryPatrolSettingsService entryPatrolSettingsService;
    @Mock private AiChatSessionService aiChatSessionService;
    @Mock private EntryInventoryService entryInventoryService;
    @Mock private CrossStreamMergeService crossStreamMergeService;
    @Mock private FindingMergeService findingMergeService;
    @Mock private EntryPatrolDeepAuditService entryPatrolDeepAuditService;
    @Mock private ProjectConfigService projectConfigService;

    private final Map<Long, EntryPatrolJob> store = new HashMap<Long, EntryPatrolJob>();
    private final List<EntryPatrolJob> history = new ArrayList<EntryPatrolJob>();
    private final List<EntryPatrolResult> previousRows = new ArrayList<EntryPatrolResult>();

    private EntryPatrolJobService service;

    @BeforeEach
    void setUp() throws Exception {
        Path dir = Files.createTempDirectory("patrol-skip");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(dir.resolve("source.zip")))) {
            zip.putNextEntry(new ZipEntry("A.java"));
            zip.write("class A { void a() {} }".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
            zip.putNextEntry(new ZipEntry("B.java"));
            zip.write("class B { void b() {} }".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
            // 工作台整改第 27 条：PHP 同名入口分属两个文件
            zip.putNextEntry(new ZipEntry(ADMIN_ORDER_PHP));
            zip.write("<?php class Order { function delete() { /* admin */ } }".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
            zip.putNextEntry(new ZipEntry(API_ORDER_PHP));
            zip.write("<?php class Order { function delete() { /* api */ } }".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        service = new EntryPatrolJobService(jobRepository, resultRepository, entryPatrolOrchestrator,
                entryPatrolSettingsService, aiChatSessionService, entryInventoryService,
                crossStreamMergeService, findingMergeService, entryPatrolDeepAuditService);
        ReflectionTestUtils.setField(service, "projectConfigService", projectConfigService);
        ReflectionTestUtils.setField(service, "uploadFilePath", dir.toString());
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid("source.zip");
        lenient().when(projectConfigService.getProjectConfigByProjectId(68L)).thenReturn(config);
        lenient().when(entryInventoryService.loadEntries(68L))
                .thenReturn(Arrays.asList(entry("A.java#a#1", "A.java"), entry("B.java#b#1", "B.java")));
        lenient().when(jobRepository.save(any(EntryPatrolJob.class))).thenAnswer(invocation -> {
            EntryPatrolJob job = invocation.getArgument(0);
            if (job.getId() == null) {
                job.setId(100L + store.size());
                history.add(0, job);
            }
            store.put(job.getId(), job);
            return job;
        });
        lenient().when(jobRepository.findById(anyLong())).thenAnswer(invocation ->
                Optional.ofNullable(store.get(invocation.<Long>getArgument(0))));
        lenient().when(jobRepository.findTop3ByProjectIdOrderByCreatedAtDesc(68L))
                .thenAnswer(invocation -> new ArrayList<EntryPatrolJob>(history));
        lenient().when(resultRepository.findLatestRowsByJobId(anyLong()))
                .thenAnswer(invocation -> new ArrayList<EntryPatrolResult>(previousRows));
    }

    private static final String ADMIN_ORDER_PHP = "app/admin/controller/Order.php";
    private static final String API_ORDER_PHP = "app/api/controller/Order.php";
    private static final String ADMIN_ORDER_KEY = "Order@Delete|" + ADMIN_ORDER_PHP;

    private static EntryRecord entry(String logicalId, String filePath) {
        EntryRecord entry = new EntryRecord();
        entry.setLogicalId(logicalId);
        entry.setFilePath(filePath);
        entry.setClassName(filePath.replace(".java", ""));
        entry.setMethodName("m");
        entry.setLine(1);
        entry.setPriorityScore(5);
        return entry;
    }

    /** 结果行带着文件路径（现网入口行都有）：身份键 = 逻辑键 + 文件路径。 */
    private static EntryPatrolResult row(String logicalId, String filePath, String verdict) {
        EntryPatrolResult row = new EntryPatrolResult();
        row.setLogicalId(logicalId);
        row.setFilePath(filePath);
        row.setVerdict(verdict);
        return row;
    }

    private void enable(boolean enabled) {
        ReflectionTestUtils.setField(service, "skipAuditedEnabled", enabled);
    }

    private java.util.Set<String> skipSetOfLastDispatch() {
        ArgumentCaptor<EntryPatrolOrchestrator.EntryPatrolOptions> captor =
                ArgumentCaptor.forClass(EntryPatrolOrchestrator.EntryPatrolOptions.class);
        verify(entryPatrolOrchestrator, timeout(2000).atLeastOnce()).patrolBatch(captor.capture(), any());
        return captor.getValue().getSkipLogicalIds();
    }

    @Test
    void 第一轮记录指纹_第二轮跳过上一轮已终态且未变的入口() {
        enable(true);

        service.createAndStart(68L, 1, 3, 50);
        assertEquals(Collections.emptySet(), skipSetOfLastDispatch(), "没有上一轮：全部巡检");
        String firstOptions = history.get(0).getOptionsJson();
        assertTrue(JSON.parseObject(firstOptions).getJSONObject("entryFingerprints").containsKey("A.java#a#1|A.java"),
                "第一轮记录入口指纹（键 = 逻辑键 + 文件路径）: " + firstOptions);

        history.get(0).setStatus(EntryPatrolJob.JobStatus.success);
        previousRows.clear();
        previousRows.add(row("A.java#a#1", "A.java", "confirmed"));
        previousRows.add(row("B.java#b#1", "B.java", "review"));
        service.createAndStart(68L, 1, 3, 50);

        assertEquals(Collections.singleton("A.java#a#1|A.java"), skipSetOfLastDispatch(),
                "A 已确认且入口未变 → 不再调用模型；B 上轮是复核 → 重审");
    }

    @Test
    void 全部入口都已终态且未变_不新建作业_沿用上一批次() {
        enable(true);
        service.createAndStart(68L, 1, 3, 50);
        Long firstJobId = history.get(0).getId();
        history.get(0).setStatus(EntryPatrolJob.JobStatus.success);
        previousRows.add(row("A.java#a#1", "A.java", "confirmed"));
        previousRows.add(row("B.java#b#1", "B.java", "rejected"));
        // 等第一轮的异步派发真正发生后清空调用记录（否则它会晚于清空动作被计入"不应再有调用"）
        verify(entryPatrolOrchestrator, timeout(2000).atLeastOnce()).patrolBatch(any(), any());
        org.mockito.Mockito.clearInvocations(entryPatrolOrchestrator);

        EntryPatrolJobService.PatrolJobStartResult reused = service.createAndStart(68L, 1, 3, 50);

        assertEquals(firstJobId, reused.getJobId(), "沿用上一批次");
        assertEquals(1, history.size(), "没有新作业");
        verify(entryPatrolOrchestrator, org.mockito.Mockito.after(400).never()).patrolBatch(any(), any());
    }

    @Test
    void 全量重巡不跳过() {
        enable(true);
        service.createAndStart(68L, 1, 3, 50);
        history.get(0).setStatus(EntryPatrolJob.JobStatus.success);
        previousRows.add(row("A.java#a#1", "A.java", "confirmed"));

        service.createAndStart(68L, 1, 3, 50, true);

        assertTrue(skipSetOfLastDispatch().isEmpty(), "显式全量重巡：已终态入口也重审");
    }

    @Test
    void 开关关闭_不记录指纹也不跳过() {
        enable(false);
        service.createAndStart(68L, 1, 3, 50);
        assertTrue(!JSON.parseObject(history.get(0).getOptionsJson()).containsKey("entryFingerprints"),
                "开关关闭：作业不记录指纹（现状）");
        history.get(0).setStatus(EntryPatrolJob.JobStatus.success);
        EntryPatrolJob previous = history.get(0);
        previous.setOptionsJson("{\"entryFingerprints\":{\"A.java#a#1|A.java\":\"x\"}}");
        previousRows.add(row("A.java#a#1", "A.java", "confirmed"));

        service.createAndStart(68L, 1, 3, 50);

        assertTrue(skipSetOfLastDispatch().isEmpty());
    }

    // ── 工作台整改第 27 条：PHP 的逻辑键是「类名@方法」，同名入口分属不同文件时各是各的 ──

    private void usePhpSameNameEntries() {
        when(entryInventoryService.loadEntries(68L)).thenReturn(Arrays.asList(
                entry("Order@Delete", ADMIN_ORDER_PHP), entry("Order@Delete", API_ORDER_PHP)));
    }

    @Test
    void PHP同名入口分属两个文件_只跳过上一轮已终态的那一个() {
        enable(true);
        usePhpSameNameEntries();
        service.createAndStart(68L, 1, 3, 50);
        String firstOptions = history.get(0).getOptionsJson();
        assertEquals(new HashSet<String>(Arrays.asList(ADMIN_ORDER_KEY, "Order@Delete|" + API_ORDER_PHP)),
                JSON.parseObject(firstOptions).getJSONObject("entryFingerprints").keySet(),
                "第一轮两个同名入口各记一条指纹: " + firstOptions);

        history.get(0).setStatus(EntryPatrolJob.JobStatus.success);
        previousRows.clear();
        previousRows.add(row("Order@Delete", ADMIN_ORDER_PHP, "confirmed"));
        previousRows.add(row("Order@Delete", API_ORDER_PHP, "review"));
        service.createAndStart(68L, 1, 3, 50);

        assertEquals(Collections.singleton(ADMIN_ORDER_KEY), skipSetOfLastDispatch(),
                "admin 的那个入口上轮已确认 → 跳过；api 的同名入口上轮是复核 → 重审（改动前会被连带跳过）");
    }

    @Test
    void 上一轮指纹是改动前只按逻辑键记的_对不上就不跳过() {
        enable(true);
        usePhpSameNameEntries();
        service.createAndStart(68L, 1, 3, 50);
        history.get(0).setStatus(EntryPatrolJob.JobStatus.success);
        // 改动前落库的形态：指纹表的键只有逻辑键
        history.get(0).setOptionsJson("{\"entryFingerprints\":{\"Order@Delete\":\"old\"}}");
        previousRows.add(row("Order@Delete", ADMIN_ORDER_PHP, "confirmed"));
        previousRows.add(row("Order@Delete", API_ORDER_PHP, "rejected"));

        service.createAndStart(68L, 1, 3, 50);

        assertTrue(skipSetOfLastDispatch().isEmpty(), "旧键对不上身份键：宁可多审一次，也不误跳过");
        assertEquals(new HashSet<String>(Arrays.asList(ADMIN_ORDER_KEY, "Order@Delete|" + API_ORDER_PHP)),
                JSON.parseObject(history.get(0).getOptionsJson()).getJSONObject("entryFingerprints").keySet(),
                "新一轮按身份键重新记指纹");
    }
}
