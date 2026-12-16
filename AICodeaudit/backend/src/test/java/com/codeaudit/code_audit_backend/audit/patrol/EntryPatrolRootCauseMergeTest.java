package com.codeaudit.code_audit_backend.audit.patrol;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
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
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * TODO-230 / W6：控制面根因归并（开关 {@code ai.audit.entry-patrol.root-cause-merge-enabled}）。
 *
 * <p>背景：同一控制面根因（令牌校验对 ver=1 令牌跳过摘要比对）在每个依赖它的入口各落一行——
 * 基线项目 35 条 JWT_AUTH_BYPASS 行讲的都是同一件事。开关开启后：全部缺陷组件都标注为控制面的
 * 入口，挂到一条锚在控制面文件的「根因发现」并累积受影响入口；含入口级组件的入口仍落入口发现。</p>
 */
class EntryPatrolRootCauseMergeTest {

    @TempDir
    Path directory;

    private FindingEvidencePersistenceService persistence;
    private EntryPatrolOrchestrator orchestrator;
    private SkillEngineInvoker invoker;

    @BeforeEach
    void setup() throws Exception {
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(directory.resolve("source.zip")))) {
            for (String file : Arrays.asList("Orders.java", "Cart.java", "TokenKit.java")) {
                output.putNextEntry(new ZipEntry(file));
                output.write(("class " + file + " { void m() {} } // marker").getBytes(StandardCharsets.UTF_8));
                output.closeEntry();
            }
        }
        EntryInventoryService inventory = mock(EntryInventoryService.class);
        ProjectConfigService configurations = mock(ProjectConfigService.class);
        invoker = mock(SkillEngineInvoker.class);
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid("source.zip");
        when(configurations.getProjectConfigByProjectId(7L)).thenReturn(config);
        when(inventory.loadEntries(7L)).thenReturn(Arrays.asList(entry("Orders.java#close#1"), entry("Cart.java#list#2")));
        EntryPatrolResultRepository results = mock(EntryPatrolResultRepository.class);
        when(results.save(any(EntryPatrolResult.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(invoker.completeTurn(anyList(), any(), isNull(), eq(false), isNull(), isNull(), isNull()))
                .thenAnswer(invocation -> {
                    AuditLlmResult reply = new AuditLlmResult();
                    boolean close = ((AuditLlmMessage) ((List<?>) invocation.getArgument(0)).get(1)).getContent()
                            .contains("Orders.java#close#1");
                    reply.setFullAnswer(answer(close ? "TokenKit.java:82" : "src/main/java/com/acme/mall/auth/TokenKit.java:84",
                            "control"));
                    return reply;
                });
        persistence = mock(FindingEvidencePersistenceService.class);
        when(persistence.persist(anyString(), any(UnifiedFinding.class), isNull(), eq(true))).thenReturn(900L);
        orchestrator = new EntryPatrolOrchestrator(inventory, configurations, persistence, invoker, results,
                mock(VulnerabilityRepository.class), mock(VulnIntelQueryService.class));
        ReflectionTestUtils.setField(orchestrator, "uploadFilePath", directory.toString());
        ReflectionTestUtils.setField(orchestrator, "enabled", true);
        ReflectionTestUtils.setField(orchestrator, "intelPassEnabled", false);
        ReflectionTestUtils.setField(orchestrator, "maxTurns", 1);
    }

    /** 过守门的 JWT_AUTH_BYPASS 论证：鉴权层存在但控制本体无效（令牌校验跳过摘要比对）。 */
    private static String answer(String controlRef, String layer) {
        JSONObject root = new JSONObject();
        root.put("verdict", "存在漏洞");
        root.put("vuln_category", "JWT_AUTH_BYPASS");
        root.put("authz_present", "是");
        root.put("authz_evidence", JSON.parseObject("{\"layers\":[\"INTERCEPTOR\"],\"detail\":\"登录拦截器覆盖该路由\"}"));
        root.put("ownership_binding", "未知");
        root.put("object_binding", "not_applicable");
        root.put("client_trust_violation", "是");
        root.put("control_effective", "否");
        root.put("risk_evidence", "身份锚点可伪造：令牌校验对 ver=1 的旧版令牌跳过 HMAC 摘要比对，仅校验过期时间，"
                + "载荷经 Base64 解码即被采信，调用方可自构含任意角色的令牌通过登录拦截器。");
        root.put("defect_components", JSON.parseArray("[{\"title\":\"令牌摘要比对可被旧版本令牌跳过\",\"code_ref\":\""
                + controlRef + "\",\"layer\":\"" + layer + "\",\"why\":\"校验缺失使身份可伪造\"}]"));
        root.put("fix_suggestions", "旧版本令牌一律校验摘要");
        return root.toJSONString();
    }

    private void run(boolean mergeEnabled) {
        ReflectionTestUtils.setField(orchestrator, "rootCauseMergeEnabled", mergeEnabled);
        orchestrator.patrolBatch(EntryPatrolOrchestrator.EntryPatrolOptions.builder()
                .projectId(7L).jobId(11L).concurrency(1).priorityFloor(0).maxEntries(10).build(),
                mock(EntryPatrolOrchestrator.ProgressReporter.class));
    }

    @Test
    void 全部组件为控制面的入口_归并为一条根因发现并累积受影响入口() {
        run(true);

        ArgumentCaptor<UnifiedFinding> finding = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(persistence, org.mockito.Mockito.times(2)).persist(eq("entry-patrol-root"), finding.capture(), isNull(), eq(true));
        List<UnifiedFinding> persisted = finding.getAllValues();
        for (UnifiedFinding each : persisted) {
            assertEquals("ai-patrol-root|TokenKit.java|JWT_AUTH_BYPASS", each.getFindingKey(),
                    "两个入口引用同一控制文件的不同行 → 同一根因发现");
            assertEquals(PatrolRootCauseMerge.ROOT_RULE_CODE, each.getRuleCode());
            assertEquals("TokenKit.java", each.getFile());
            assertTrue(each.getTitle().startsWith("控制面根因: "), each.getTitle());
        }
        // 两次落库引用同一条根因发现（就地累积）：终态是两个入口的并集
        assertTrue(persisted.get(0) == persisted.get(1), "同一根因复用同一对象（幂等刷新同一行）");
        assertEquals(Arrays.asList("Orders.java#close#1", "Cart.java#list#2"), logicalIds(affectedOf(persisted.get(1))),
                "受影响入口是两个入口的并集");
    }

    @Test
    void 含入口级组件的入口_仍落入口发现() {
        // 重设打桩用 doAnswer：when(...) 会在打桩期间执行旧桩（旧桩读消息下标会越界）
        org.mockito.Mockito.doAnswer(invocation -> {
            AuditLlmResult reply = new AuditLlmResult();
            reply.setFullAnswer(answer("TokenKit.java:82", "entry"));
            return reply;
        }).when(invoker).completeTurn(anyList(), any(), isNull(), eq(false), isNull(), isNull(), isNull());

        run(true);

        ArgumentCaptor<UnifiedFinding> finding = ArgumentCaptor.forClass(UnifiedFinding.class);
        // 每个入口 1 条入口发现 + 1 条关联行（缺陷组件点到的 TokenKit.java）
        verify(persistence, org.mockito.Mockito.times(4)).persist(eq("entry-patrol"), finding.capture(), isNull(), eq(true));
        List<UnifiedFinding> persisted = finding.getAllValues();
        assertEquals("ai-patrol|Orders.java#close#1|JWT_AUTH_BYPASS", persisted.get(0).getFindingKey());
        assertEquals("ai-patrol|Orders.java#close#1|JWT_AUTH_BYPASS|ref:TokenKit.java", persisted.get(1).getFindingKey());
        assertEquals("ai-patrol|Cart.java#list#2|JWT_AUTH_BYPASS", persisted.get(2).getFindingKey());
        assertEquals("ai-patrol|Cart.java#list#2|JWT_AUTH_BYPASS|ref:TokenKit.java", persisted.get(3).getFindingKey());
    }

    @Test
    void 开关关闭_行为不变_控制面组件仍落入口发现() {
        run(false);

        // 2 条入口发现；组件点到的 src/main/java/com/acme/mall/auth/TokenKit.java 不在归档里，不落关联行
        verify(persistence, org.mockito.Mockito.times(2)).persist(eq("entry-patrol"), any(UnifiedFinding.class), isNull(), eq(true));
        verify(persistence, org.mockito.Mockito.never()).persist(eq("entry-patrol-root"), any(UnifiedFinding.class), anyString(), eq(true));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> affectedOf(UnifiedFinding finding) {
        Object affected = finding.getPatrolEvidence().get("affectedEntries");
        return affected != null ? (List<Map<String, Object>>) affected : Collections.<Map<String, Object>>emptyList();
    }

    private static List<String> logicalIds(List<Map<String, Object>> entries) {
        List<String> ids = new ArrayList<String>();
        for (Map<String, Object> entry : entries) {
            ids.add(String.valueOf(entry.get("logicalId")));
        }
        return ids;
    }

    private static EntryRecord entry(String logicalId) {
        EntryRecord entry = new EntryRecord();
        entry.setLogicalId(logicalId);
        entry.setFilePath(logicalId.substring(0, logicalId.indexOf('#')));
        entry.setClassName("Orders");
        entry.setMethodName("close");
        entry.setLine(1);
        entry.setRoute("/api/" + logicalId.substring(0, logicalId.indexOf('.')));
        entry.setHttpMethod("POST");
        entry.setPriorityScore(5);
        return entry;
    }
}
