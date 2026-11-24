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
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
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
 * TODO-228 / W4-1（INV-P8）：巡检接入结论校验式收割（开关 {@code ai.audit.entry-patrol.harvest-enabled}）。
 *
 * <p>背景：末轮 108 个单元中 20 个结论不可解析（叙述体 16、JSON 截断 3、工具标签 1），
 * 这些单元整段白跑——识别了也落不了库。开启后：首答不符合输出纪律 → 追加一次无工具收割；
 * system prompt 附输出长度预算。关闭时行为逐项不变。</p>
 */
class EntryPatrolHarvestWiringTest {

    @TempDir
    Path directory;

    /** 模型逐次回复（首答在前）；用完后重复最后一条。 */
    private String[] answers = {
        "经核查，该入口的登录态由拦截器统一校验，我判断不存在问题。",
        "{\"verdict\":\"不是漏洞\"}"};
    private final AtomicInteger modelCalls = new AtomicInteger();
    private final AtomicReference<String> systemPrompt = new AtomicReference<String>();
    private final List<EntryPatrolResult> saved = Collections.synchronizedList(new ArrayList<EntryPatrolResult>());

    @BeforeEach
    void setup() throws Exception {
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(directory.resolve("source.zip")))) {
            output.putNextEntry(new ZipEntry("Orders.java"));
            output.write("class Orders { void read() {} } // marker".getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
    }

    private EntryPatrolOrchestrator orchestrator(boolean harvestEnabled) {
        EntryInventoryService inventory = mock(EntryInventoryService.class);
        ProjectConfigService configurations = mock(ProjectConfigService.class);
        SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid("source.zip");
        when(configurations.getProjectConfigByProjectId(7L)).thenReturn(config);
        when(inventory.loadEntries(7L)).thenReturn(Collections.singletonList(entry()));
        EntryPatrolResultRepository results = mock(EntryPatrolResultRepository.class);
        when(results.save(any(EntryPatrolResult.class))).thenAnswer(invocation -> {
            EntryPatrolResult row = invocation.getArgument(0);
            saved.add(row);
            return row;
        });
        when(invoker.completeTurn(anyList(), any(), isNull(), eq(false), isNull(), isNull(), isNull()))
                .thenAnswer(invocation -> {
                    systemPrompt.set(((AuditLlmMessage) ((List<?>) invocation.getArgument(0)).get(0)).getContent());
                    int call = modelCalls.getAndIncrement();
                    AuditLlmResult reply = new AuditLlmResult();
                    reply.setFullAnswer(answers[Math.min(call, answers.length - 1)]);
                    return reply;
                });
        EntryPatrolOrchestrator built = new EntryPatrolOrchestrator(inventory, configurations,
                mock(FindingEvidencePersistenceService.class), invoker, results,
                mock(VulnerabilityRepository.class), mock(VulnIntelQueryService.class));
        ReflectionTestUtils.setField(built, "uploadFilePath", directory.toString());
        ReflectionTestUtils.setField(built, "enabled", true);
        ReflectionTestUtils.setField(built, "intelPassEnabled", false);
        ReflectionTestUtils.setField(built, "maxTurns", 1);
        ReflectionTestUtils.setField(built, "harvestEnabled", harvestEnabled);
        return built;
    }

    private void run(EntryPatrolOrchestrator orchestrator) {
        orchestrator.patrolBatch(EntryPatrolOrchestrator.EntryPatrolOptions.builder()
                .projectId(7L).jobId(11L).concurrency(1).priorityFloor(0).maxEntries(10).build(),
                mock(EntryPatrolOrchestrator.ProgressReporter.class));
    }

    @Test
    void 开关开启_首答为叙述体时追加一次收割_以约定格式答案定结论() {
        run(orchestrator(true));

        assertEquals(2, modelCalls.get(), "叙述体首答 + 一次格式收割");
        assertEquals("rejected", saved.get(0).getVerdict(), "收割得到的「不是漏洞」成为该入口的结论");
        assertFalse(String.valueOf(saved.get(0).getDetail()).contains("CONCLUSION_UNPARSEABLE"));
        assertTrue(systemPrompt.get().contains("输出长度预算"), "system prompt 附输出长度预算");
    }

    @Test
    void 开关关闭_行为不变() {
        run(orchestrator(false));

        assertEquals(1, modelCalls.get(), "不追加收割调用");
        assertEquals("review", saved.get(0).getVerdict());
        assertTrue(String.valueOf(saved.get(0).getDetail()).contains("CONCLUSION_UNPARSEABLE"),
                "现状：叙述体按结论不可解析转复核");
        assertFalse(systemPrompt.get().contains("输出长度预算"), "关闭时 system prompt 不变");
    }

    /** 输出在 risk_evidence 中途被截断的「存在漏洞」——即便修复后能解析，也不得据此确认。 */
    private static final String TRUNCATED_CONFIRMATION = "{\"verdict\":\"存在漏洞\",\"vuln_category\":\"IDOR\","
            + "\"authz_present\":\"是\",\"authz_evidence\":{\"layers\":[\"INTERCEPTOR\"],\"detail\":\"d\"},"
            + "\"ownership_binding\":\"否\",\"client_trust_violation\":\"否\","
            + "\"risk_evidence\":\"订单详情按 id 直取，未比对属主";

    @Test
    void 开关开启_输出被截断时先收割_仍截断则转复核并标注输出截断() {
        answers = new String[]{TRUNCATED_CONFIRMATION, TRUNCATED_CONFIRMATION};
        run(orchestrator(true));

        assertEquals(2, modelCalls.get(), "截断答案不符合输出纪律 → 追加一次收割");
        assertEquals("review", saved.get(0).getVerdict(), "截断的「存在漏洞」不得确认");
        assertTrue(String.valueOf(saved.get(0).getDetail()).contains("OUTPUT_TRUNCATED"), String.valueOf(saved.get(0).getDetail()));
    }

    @Test
    void 开关关闭_截断输出同样转复核并标注_不再按不可解析丢弃() {
        answers = new String[]{TRUNCATED_CONFIRMATION};
        run(orchestrator(false));

        assertEquals(1, modelCalls.get());
        assertEquals("review", saved.get(0).getVerdict());
        assertTrue(String.valueOf(saved.get(0).getDetail()).contains("OUTPUT_TRUNCATED"), String.valueOf(saved.get(0).getDetail()));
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
