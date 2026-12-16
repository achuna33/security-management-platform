package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.ai.EntryPatrolAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelQueryService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.verify;

/**
 * 巡检确认后的「关联层」行拆分：只对缺陷组件（defect_components[].code_ref）点到的文件追加关联行，
 * 不按 risk_evidence 论证文字里出现的文件名拆。
 *
 * <p>背景（2026-12-16 深链 Java 实跑 + 主平台真实数据）：模型论证时常点名 safe 的同类入口作正面对照
 * （「同库对照组 X.java:23 实现 owner 比对，本链缺失」），也会引用本来正确的控制（「登录拦截有效
 * （LoginTokenInterceptor.java:L60）」）。按文字拆行会把这两类文件挂上漏洞行。</p>
 */
class EntryPatrolSecondaryHintsTest {

    private static final String ENTRY = "Beta/OrderController.java";

    /** 论证文字：点名了对照范例和一个正确的控制，缺陷链上的文件反而没点全。 */
    private static final String PROSE = "同库对照组 Alpha/OrderService.java:23 实现了属主比对，本链缺失；"
            + "登录拦截有效（LoginTokenInterceptor.java:L60 未登录抛 NOT_LOGIN），身份由令牌派生；"
            + "仓储层无属主过滤，任意登录用户可按 id 读取他人订单。";

    private static final String ENTRY_COMPONENT =
            "{\"title\":\"入口直传客户端 id\",\"code_ref\":\"Beta/OrderController.java:18\",\"layer\":\"entry\"}";
    private static final String SERVICE_COMPONENT =
            "{\"title\":\"Service 无属主比对\",\"code_ref\":\"Beta/OrderService.java:15\",\"layer\":\"entry\"}";

    @TempDir
    Path directory;

    private static String components(String... items) {
        return "[" + String.join(",", items) + "]";
    }

    private static EntryPatrolAnswerParser.Parsed answer(String componentsJson, String evidenceRefsJson,
                                                          String prose) {
        return EntryPatrolAnswerParser.parse("{\"verdict\":\"存在漏洞\",\"vuln_category\":\"IDOR\","
                + "\"risk_evidence\":\"" + prose + "\",\"defect_components\":" + componentsJson
                + ",\"evidence_refs\":" + evidenceRefsJson + "}");
    }

    /** 归档：入口 + 各样例文件（OrderService 超过 256 字节——存在性校验须用窗口化读取）。 */
    private void archive(String... extraEntries) throws IOException {
        Map<String, byte[]> entries = new LinkedHashMap<String, byte[]>();
        entries.put(ENTRY, "class OrderController { Order detail(Long id) { return service.find(id); } }"
                .getBytes(StandardCharsets.UTF_8));
        byte[] service = new byte[900];
        Arrays.fill(service, (byte) 'a');
        entries.put("Beta/OrderService.java", service);
        entries.put("Alpha/OrderService.java", "class AlphaOrderService {}".getBytes(StandardCharsets.UTF_8));
        entries.put("LoginTokenInterceptor.java", "class LoginTokenInterceptor {}".getBytes(StandardCharsets.UTF_8));
        for (String entry : extraEntries) {
            entries.put(entry, "class X {}".getBytes(StandardCharsets.UTF_8));
        }
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(directory.resolve("source.zip")))) {
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                output.putNextEntry(new ZipEntry(e.getKey()));
                output.write(e.getValue());
                output.closeEntry();
            }
        }
    }

    /** 直接调 persistSecondaryRefs，回传落库的关联行文件（按落库顺序）。 */
    private List<String> relatedFiles(EntryPatrolAnswerParser.Parsed parsed) throws IOException {
        FindingEvidencePersistenceService persistence = mock(FindingEvidencePersistenceService.class);
        EntryPatrolOrchestrator orchestrator = new EntryPatrolOrchestrator(mock(EntryInventoryService.class),
                mock(ProjectConfigService.class), persistence, mock(SkillEngineInvoker.class),
                mock(EntryPatrolResultRepository.class), mock(VulnerabilityRepository.class),
                mock(VulnIntelQueryService.class));
        EntryRecord entry = new EntryRecord();
        entry.setLogicalId(ENTRY + "#detail#18");
        entry.setFilePath(ENTRY);
        entry.setMethodName("detail");
        entry.setLine(18);
        try (ProjectArchiveSession session = ProjectArchiveSession.open(
                directory.toString(), "source", new DefaultCodeParser())) {
            ReflectionTestUtils.invokeMethod(orchestrator, "persistSecondaryRefs", session, 7L, entry, parsed, 1L);
        }
        ArgumentCaptor<UnifiedFinding> related = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(persistence, atLeast(0)).persist(anyString(), related.capture(), isNull(), eq(true));
        List<String> files = new ArrayList<String>();
        for (UnifiedFinding finding : related.getAllValues()) {
            files.add(finding.getFile());
        }
        return files;
    }

    @Test
    void 对照引用和正确的控制不落关联行() throws IOException {
        archive();
        EntryPatrolAnswerParser.Parsed parsed = answer(
                components(ENTRY_COMPONENT, SERVICE_COMPONENT),
                "[{\"kind\":\"code_ref\",\"ref\":\"Beta/OrderService.java:15-16\",\"quote\":\"findById(id)\",\"note\":\"无属主比对\"},"
                        + "{\"kind\":\"contrast_ref\",\"ref\":\"Alpha/OrderService.java:23\",\"quote\":\"if (!owner.equals(uid)) throw …\","
                        + "\"note\":\"对照组实现了属主比对\"}]",
                PROSE);

        assertEquals(Arrays.asList("Beta/OrderService.java"), relatedFiles(parsed),
                "只落缺陷组件点到的 Service；对照范例 Alpha/OrderService.java 与正确的 LoginTokenInterceptor.java 不得挂漏洞行");
    }

    @Test
    void 只在代码证据里点到的文件不落关联行() throws IOException {
        archive("Beta/OrderRepository.java");
        EntryPatrolAnswerParser.Parsed parsed = answer(
                components(ENTRY_COMPONENT, SERVICE_COMPONENT),
                "[{\"kind\":\"code_ref\",\"ref\":\"Beta/OrderRepository.java:12\",\"quote\":\"WHERE id = #{id} AND uid = #{uid}\","
                        + "\"note\":\"属主绑定实现正确（非漏洞点）\"}]",
                "仓储层属主绑定实现正确，缺陷在 Service 层；任意登录用户可按 id 读取他人订单。");

        assertEquals(Arrays.asList("Beta/OrderService.java"), relatedFiles(parsed),
                "code_ref 证据也会引用正确的控制，不是缺陷组件就不落行");
    }

    @Test
    void 论证文字没点名的缺陷组件也落关联行() throws IOException {
        archive("Beta/OrderRepository.java");
        EntryPatrolAnswerParser.Parsed parsed = answer(
                components(ENTRY_COMPONENT, SERVICE_COMPONENT,
                        "{\"title\":\"仓储无属主过滤\",\"code_ref\":\"Beta/OrderRepository.java:12\",\"layer\":\"entry\"}"),
                "[]",
                "仓储层无属主过滤，任意登录用户可按 id 读取他人订单。");

        assertEquals(Arrays.asList("Beta/OrderService.java", "Beta/OrderRepository.java"), relatedFiles(parsed),
                "缺陷组件就是缺陷链，论证文字没写文件名也要落锚点行");
    }

    @Test
    void 制品里不存在的组件文件丢弃() throws IOException {
        archive();
        EntryPatrolAnswerParser.Parsed parsed = answer(
                components(ENTRY_COMPONENT, SERVICE_COMPONENT,
                        "{\"title\":\"幻影\",\"code_ref\":\"Ghost/OrderRepository.java:12\",\"layer\":\"entry\"}"),
                "[]", PROSE);

        assertEquals(Arrays.asList("Beta/OrderService.java"), relatedFiles(parsed),
                "制品里读不到的文件不落行（防台账幻影行）");
    }

    /** 走完整巡检流程（patrolBatch → 守门 → 落库），回传以 entry-patrol 引擎落库的全部 finding。 */
    private List<UnifiedFinding> patrolFindings(String answerJson) {
        EntryInventoryService inventory = mock(EntryInventoryService.class);
        ProjectConfigService configurations = mock(ProjectConfigService.class);
        SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid("source.zip");
        when(configurations.getProjectConfigByProjectId(7L)).thenReturn(config);
        EntryRecord entry = new EntryRecord();
        entry.setLogicalId(ENTRY + "#detail#18");
        entry.setFilePath(ENTRY);
        entry.setClassName("OrderController");
        entry.setMethodName("detail");
        entry.setLine(18);
        entry.setPriorityScore(5);
        when(inventory.loadEntries(7L)).thenReturn(Arrays.asList(entry));
        EntryPatrolResultRepository results = mock(EntryPatrolResultRepository.class);
        when(results.save(any(EntryPatrolResult.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(invoker.completeTurn(anyList(), any(), isNull(), eq(false), isNull(), isNull(), isNull()))
                .thenAnswer(invocation -> {
                    AuditLlmResult reply = new AuditLlmResult();
                    reply.setFullAnswer(answerJson);
                    return reply;
                });
        FindingEvidencePersistenceService persistence = mock(FindingEvidencePersistenceService.class);
        when(persistence.persist(anyString(), any(UnifiedFinding.class), isNull(), eq(true))).thenReturn(900L);
        EntryPatrolOrchestrator orchestrator = new EntryPatrolOrchestrator(inventory, configurations, persistence,
                invoker, results, mock(VulnerabilityRepository.class), mock(VulnIntelQueryService.class));
        ReflectionTestUtils.setField(orchestrator, "uploadFilePath", directory.toString());
        ReflectionTestUtils.setField(orchestrator, "enabled", true);
        ReflectionTestUtils.setField(orchestrator, "intelPassEnabled", false);
        ReflectionTestUtils.setField(orchestrator, "maxTurns", 1);
        orchestrator.patrolBatch(EntryPatrolOrchestrator.EntryPatrolOptions.builder()
                .projectId(7L).jobId(11L).concurrency(1).priorityFloor(0).maxEntries(10).build(),
                mock(EntryPatrolOrchestrator.ProgressReporter.class));
        ArgumentCaptor<UnifiedFinding> persisted = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(persistence, atLeast(0)).persist(anyString(), persisted.capture(), isNull(), eq(true));
        return persisted.getAllValues();
    }

    @Test
    void 巡检全流程只给缺陷组件落关联行() throws IOException {
        archive();
        String answer = "{\"verdict\":\"存在漏洞\",\"vuln_category\":\"IDOR\",\"authz_present\":\"是\","
                + "\"object_binding\":\"owner_missing\",\"risk_evidence\":\"" + PROSE + "\","
                + "\"defect_components\":" + components(ENTRY_COMPONENT, SERVICE_COMPONENT) + ","
                + "\"evidence_refs\":[{\"kind\":\"contrast_ref\",\"ref\":\"Alpha/OrderService.java:23\","
                + "\"quote\":\"if (!owner.equals(uid)) throw …\",\"note\":\"对照组实现了属主比对\"}],"
                + "\"fix_suggestions\":\"按会话身份过滤\"}";

        List<String> files = new ArrayList<String>();
        for (UnifiedFinding finding : patrolFindings(answer)) {
            files.add(finding.getFile());
        }

        assertEquals(Arrays.asList(ENTRY, "Beta/OrderService.java"), files,
                "主行锚在入口；关联行只落在缺陷组件点到的 Service，对照范例与正确的控制不落行");
    }

    @Test
    void 关联行按组件顺序至多三条且入口自身不重复落行() throws IOException {
        archive("Beta/OrderRepository.java", "Beta/OrderMapper.java", "Beta/OrderEntity.java", "Beta/Fifth.java");
        EntryPatrolAnswerParser.Parsed parsed = answer(
                components(ENTRY_COMPONENT, SERVICE_COMPONENT,
                        "{\"code_ref\":\"Beta/OrderRepository.java:12\",\"layer\":\"entry\"}",
                        "{\"code_ref\":\"Beta/OrderMapper.java:20\",\"layer\":\"entry\"}",
                        "{\"code_ref\":\"Beta/OrderEntity.java:3\",\"layer\":\"entry\"}",
                        "{\"code_ref\":\"Beta/Fifth.java:1\",\"layer\":\"entry\"}"),
                "[]", PROSE);

        // 组件 6 个：入口自身不重复落行，其余按顺序取前 3 个
        assertEquals(Arrays.asList("Beta/OrderService.java", "Beta/OrderRepository.java", "Beta/OrderMapper.java"),
                relatedFiles(parsed));
    }
}
