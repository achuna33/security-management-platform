package com.codeaudit.code_audit_backend.audit.patrol;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.WorkerGraphChainBackfillService;
import com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.EntryPatrolAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.EntryRouteFactsService;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityFilterPageDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityPageDTO;
import com.codeaudit.code_audit_backend.finding.CrossStreamMergeService;
import com.codeaudit.code_audit_backend.finding.FindingAiSuggestionMapper;
import com.codeaudit.code_audit_backend.finding.FindingAiSyncService;
import com.codeaudit.code_audit_backend.finding.FindingFingerprintService;
import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.finding.VulnerabilityAiConclusionBackupService;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.EntryPatrolResultRepository;
import com.codeaudit.code_audit_backend.repository.FindingEvidenceRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityH2Schema;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.service.impl.VulnerabilityServiceImpl;
import com.codeaudit.code_audit_backend.vulnintel.VulnIntelQueryService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.util.ReflectionTestUtils;

import javax.persistence.EntityManager;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * CI 管线保真回归（TODO-231 / W8-3，无模型）：以夹具回放一轮入口巡检的落库调用，经真实 SQL（H2）
 * 走完「扫描 → 巡检落库 → 人工处置 → 再巡检 → 同制品重扫 → 各列表口径」全链路，断言
 * INV-P1（重扫不删 LLM 行）、INV-P2（结论列只含白名单规范值）、INV-P3（同指纹只有一行、
 * 人工字段不被覆盖）、INV-P4（任务行 ∪ 巡检行在各列表口径下集合一致）。
 *
 * <p>回放点是编排器一审 confirmed 后的 {@code persistFinding}（解析结论 → 幂等落库 → 结论回写），
 * 深审回放 {@link PatrolConclusionWriter}；台账列表（project_findings）一路由
 * {@code PatrolFindingBackfillServiceTest} 与台账服务测试覆盖，不在此重复。</p>
 */
@DataJpaTest(properties = {
        "spring.jpa.hibernate.ddl-auto=none",
        "spring.sql.init.mode=never"
})
class PatrolPipelineFidelityRegressionTest {

    private static final Long PROJECT_ID = 7L;
    private static final long TASK_ROUND1 = 100L;
    private static final long TASK_ROUND2 = 101L;
    private static final long TASK_OTHER_ENGINE = 102L;
    private static final String ENGINE = "JAVA_DEEP";
    private static final Set<String> CANONICAL_CONCLUSIONS = new HashSet<String>(Arrays.asList(
            AiAuditAnswerParser.CONCLUSION_VULNERABLE, AiAuditAnswerParser.CONCLUSION_NOT_VULNERABLE,
            AiAuditAnswerParser.CONCLUSION_NEEDS_REVIEW, null));

    @Autowired
    private VulnerabilityRepository vulnerabilityRepository;
    @Autowired
    private AuditTaskRepository auditTaskRepository;
    @Autowired
    private JdbcTemplate jdbcTemplate;
    @Autowired
    private EntityManager entityManager;

    private VulnerabilityServiceImpl vulnerabilityService;
    private EntryPatrolOrchestrator orchestrator;
    private final List<EntryRecord> entries = new ArrayList<EntryRecord>();
    private final Map<String, String> answers = new LinkedHashMap<String, String>();
    private JSONObject deep;

    @BeforeEach
    void setUp() throws IOException {
        VulnerabilityH2Schema.create(jdbcTemplate);
        VulnerabilityH2Schema.seedProject(jdbcTemplate, PROJECT_ID, "fidelity-7");
        VulnerabilityH2Schema.seedScanTask(jdbcTemplate, TASK_ROUND1, PROJECT_ID, ENGINE, 10);
        VulnerabilityH2Schema.seedScanTask(jdbcTemplate, TASK_ROUND2, PROJECT_ID, ENGINE, 20);
        VulnerabilityH2Schema.seedScanTask(jdbcTemplate, TASK_OTHER_ENGINE, PROJECT_ID, "INTERNAL", 15);

        ProjectService projectService = mock(ProjectService.class);
        Project project = new Project();
        project.setId(PROJECT_ID);
        lenient().when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(project);
        vulnerabilityService = new VulnerabilityServiceImpl(vulnerabilityRepository, auditTaskRepository,
                projectService, mock(ComponentVulnerabilityRepository.class), mock(FindingTriageService.class),
                mock(FindingAiSyncService.class), mock(FindingAiSuggestionMapper.class),
                mock(FindingEvidenceRepository.class), new ObjectMapper(),
                mock(CrossStreamMergeService.class), mock(EntryRouteFactsService.class));

        WorkerGraphChainBackfillService graphBackfill = mock(WorkerGraphChainBackfillService.class);
        lenient().when(graphBackfill.backfillIfFrameOnly(any(), any(), anyList()))
                .thenReturn(Collections.emptyList());
        // 指纹服务用真实实现：任务无关的 LLM 行只按指纹幂等，指纹为空时会退化成每次新插
        FindingEvidencePersistenceService persistence = new FindingEvidencePersistenceService(vulnerabilityService,
                mock(FindingEvidenceRepository.class), new ObjectMapper(), mock(AuditChainStoreService.class),
                new FindingFingerprintService(), mock(VulnerabilityAiConclusionBackupService.class),
                graphBackfill);
        orchestrator = new EntryPatrolOrchestrator(mock(EntryInventoryService.class),
                mock(ProjectConfigService.class), persistence, mock(SkillEngineInvoker.class),
                mock(EntryPatrolResultRepository.class), vulnerabilityRepository,
                mock(VulnIntelQueryService.class));

        loadFixture();
    }

    /** INV-P1 + INV-P3：同制品重扫只换扫描行；巡检行 id 集合不变，再巡检不新增行、不覆盖人工处置。 */
    @Test
    void 同制品重扫后巡检行原样保留_再巡检同指纹复用且人工状态不被覆盖() {
        scanRound(TASK_ROUND1);
        vulnerabilityService.addVulnerabilityReturnId(sast("sast-internal-a", "C.java", 30), TASK_OTHER_ENGINE);
        List<Long> patrolRows = replayPatrol();
        assertEquals(3, patrolRows.size(), "夹具中 3 个 confirmed 入口各落一行");
        assertEquals(0, count("file LIKE '%ProfileController.java'"), "判定不是漏洞的入口不落 LLM 行");

        // 人工处置：状态字段由人改，后续批次不得覆盖
        Vulnerability triaged = vulnerabilityRepository.findById(patrolRows.get(0)).orElseThrow(AssertionError::new);
        triaged.setStatus("fixed");
        vulnerabilityRepository.save(triaged);
        entityManager.flush();
        entityManager.clear();

        List<Long> rePatrolled = replayPatrol();
        assertEquals(patrolRows, rePatrolled, "INV-P3：同指纹再次确认复用既有行，不新增");
        assertEquals(3, count("audit_task_id IS NULL AND UPPER(COALESCE(discovery_source, '')) = 'LLM'"));
        assertEquals("fixed", column(patrolRows.get(0), "status"), "INV-P3：人工处置的状态不被引擎字段刷新覆盖");

        rescan(TASK_ROUND2);
        scanRound(TASK_ROUND2);

        assertEquals(patrolRows, sortedIds("audit_task_id IS NULL AND UPPER(COALESCE(discovery_source, '')) = 'LLM'"),
                "INV-P1：同制品重扫后巡检行 id 集合不变");
        assertEquals(0, count("audit_task_id = " + TASK_ROUND1), "上一轮同族引擎的扫描行按任务快照换掉");
        assertEquals(2, count("audit_task_id = " + TASK_ROUND2), "新一轮扫描行就位");
        assertEquals(1, count("audit_task_id = " + TASK_OTHER_ENGINE), "其他引擎的扫描行不随本次重扫删除");
        assertEquals("fixed", column(patrolRows.get(0), "status"), "重扫不影响巡检行的人工状态");
    }

    /** INV-P2：一审 / 深审回写与幂等落库之后，结论列只有白名单规范值；深审段落重复回写只保留一份。 */
    @Test
    void 全链路后结论列只有白名单规范值_深审段落重复回写只保留一份() {
        scanRound(TASK_ROUND1);
        List<Long> patrolRows = replayPatrol();
        Long deepTarget = patrolRows.get(confirmedIndex(deep.getString("logicalId")));

        PatrolConclusionWriter.markDeepConfirmed(vulnerabilityRepository, deepTarget,
                deep.getString("rootCause"), deep.getString("triggerBrief"), deep.getString("poc"));
        entityManager.flush();
        entityManager.clear();
        // 深审结果重放（重扫后批末深审重跑）：结论仍是规范值，description 里只有一个深审段落
        replayPatrol();
        PatrolConclusionWriter.markDeepConfirmed(vulnerabilityRepository, deepTarget,
                deep.getString("rootCause"), deep.getString("triggerBrief"), deep.getString("poc"));
        entityManager.flush();
        entityManager.clear();

        for (Long id : patrolRows) {
            assertEquals(AiAuditAnswerParser.CONCLUSION_VULNERABLE, column(id, "ai_audit_conclusion"),
                    "confirmed 行 " + id + " 的结论是规范值");
        }
        for (String conclusion : conclusions()) {
            assertTrue(CANONICAL_CONCLUSIONS.contains(conclusion), "结论越出白名单: " + conclusion);
            assertTrue(conclusion == null || conclusion.length() <= 24, "结论超过 24 字: " + conclusion);
        }
        String description = column(deepTarget, "description");
        assertEquals(1, countOccurrences(description, PatrolConclusionWriter.DEEP_BLOCK_MARKER),
                "深审段落整段替换而非追加: " + description);
        assertTrue(description.contains(deep.getString("poc")), "深审 PoC 并入 description");
        assertTrue(description.indexOf(PatrolConclusionWriter.DEEP_BLOCK_MARKER) > 0,
                "标记之前的一审论证保留");
    }

    /** INV-P4：并集口径下缺陷审计分页、分组视图、列表分页、导出取数对「任务行 ∪ 巡检行」集合一致。 */
    @Test
    void 任务行与巡检行在各列表口径下集合一致() {
        scanRound(TASK_ROUND1);
        List<Long> patrolRows = replayPatrol();
        rescan(TASK_ROUND2);
        scanRound(TASK_ROUND2);
        entityManager.flush();
        entityManager.clear();

        List<Long> taskRows = sortedIds("audit_task_id = " + TASK_ROUND2);
        Set<Long> expected = new HashSet<Long>(taskRows);
        expected.addAll(patrolRows);

        ReflectionTestUtils.setField(vulnerabilityService, "defectViewUnionPatrolEnabled", true);
        VulnerabilityPageDTO flat = vulnerabilityService.getVulnerabilityPage(PROJECT_ID, null, null, 0, 200);
        VulnerabilityPageDTO grouped = vulnerabilityService.getVulnerabilityPageGrouped(PROJECT_ID, null, null, 0, 200);
        VulnerabilityFilterPageDTO listed =
                vulnerabilityService.getVulnerabilitiesByFilterPaged(PROJECT_ID, null, null, null, null,
                        null, null, null, null, 0, 200);
        List<Long> exported = ids(vulnerabilityService.getVulnerabilitiesByFilter(
                PROJECT_ID, null, null, null, null, null));

        assertEquals(expected, new HashSet<Long>(ids(flat.getItems())), "缺陷审计分页（平铺）");
        assertEquals(expected.size(), flat.getTotal(), "分页总数按并集计");
        assertEquals(expected, new HashSet<Long>(ids(grouped.getItems())), "缺陷审计分页（分组）");
        assertEquals(expected.size(), grouped.getTotal());
        assertEquals(expected, new HashSet<Long>(ids(listed.getItems())), "漏洞列表分页");
        assertEquals(expected.size(), listed.getTotal());
        assertEquals(expected, new HashSet<Long>(exported), "导出取数");
        assertFalse(Collections.disjoint(ids(flat.getItems()), patrolRows), "巡检行在默认视图可见");

        // 开关关闭 = 并集上线前的行为：分页回到任务快照口径；全量取数（导出）仍含巡检行
        ReflectionTestUtils.setField(vulnerabilityService, "defectViewUnionPatrolEnabled", false);
        VulnerabilityPageDTO snapshot = vulnerabilityService.getVulnerabilityPage(PROJECT_ID, null, null, 0, 200);
        assertEquals(new HashSet<Long>(taskRows), new HashSet<Long>(ids(snapshot.getItems())));
    }

    /** 一轮扫描产物：同族引擎任务下的两个任务行。 */
    private void scanRound(long taskId) {
        vulnerabilityService.addVulnerabilityReturnId(sast("sast-" + taskId + "-a", "A.java", 10), taskId);
        vulnerabilityService.addVulnerabilityReturnId(sast("sast-" + taskId + "-b", "B.java", 20), taskId);
        entityManager.flush();
    }

    /** 扫描管线的引擎隔离清理（SastRuleNeo4jEngine 在落新产物前调用），随后落第二轮产物。 */
    private void rescan(long newTaskId) {
        vulnerabilityService.deleteByProjectIdAndEngineScope(PROJECT_ID, ENGINE);
        entityManager.flush();
        entityManager.clear();
        assertNotNull(auditTaskRepository.findById(newTaskId).orElse(null));
    }

    /** 回放一轮巡检：confirmed 入口经编排器 persistFinding 落库并回写结论；返回巡检行 id（按夹具顺序）。 */
    private List<Long> replayPatrol() {
        List<Long> ids = new ArrayList<Long>();
        for (EntryRecord entry : entries) {
            EntryPatrolAnswerParser.Parsed parsed = EntryPatrolAnswerParser.parse(answers.get(entry.getLogicalId()));
            assertNotNull(parsed, entry.getLogicalId());
            assertFalse(parsed.isParseFailed(), "夹具解析失败: " + entry.getLogicalId());
            if (!EntryPatrolAnswerParser.VERDICT_VULNERABLE.equals(parsed.getVerdict())) {
                continue;
            }
            Long vulnerabilityId = ReflectionTestUtils.invokeMethod(
                    orchestrator, "persistFinding", null, PROJECT_ID, entry, parsed);
            assertNotNull(vulnerabilityId, "落库失败 entry=" + entry.getLogicalId());
            ids.add(vulnerabilityId);
        }
        entityManager.flush();
        return ids;
    }

    private void loadFixture() throws IOException {
        try (InputStream in = getClass().getResourceAsStream("/patrol/patrol-replay-fixture.json")) {
            assertNotNull(in, "缺少夹具 /patrol/patrol-replay-fixture.json");
            JSONObject root = JSON.parseObject(new String(readAll(in), StandardCharsets.UTF_8));
            JSONArray items = root.getJSONArray("entries");
            for (int i = 0; i < items.size(); i++) {
                JSONObject item = items.getJSONObject(i);
                EntryRecord entry = new EntryRecord();
                entry.setLogicalId(item.getString("logicalId"));
                entry.setFilePath(item.getString("filePath"));
                entry.setClassName(item.getString("className"));
                entry.setMethodName(item.getString("methodName"));
                entry.setLine(item.getIntValue("line"));
                entry.setRoute(item.getString("route"));
                entry.setHttpMethod(item.getString("httpMethod"));
                entry.setPriorityScore(9);
                entries.add(entry);
                answers.put(entry.getLogicalId(), item.getJSONObject("answer").toJSONString());
            }
            deep = root.getJSONObject("deep");
        }
    }

    private static byte[] readAll(InputStream in) throws IOException {
        java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int read;
        while ((read = in.read(chunk)) > 0) {
            buffer.write(chunk, 0, read);
        }
        return buffer.toByteArray();
    }

    private static VulnerabilityDTO sast(String fingerprint, String file, int line) {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setProjectId(PROJECT_ID);
        dto.setFile("src/main/java/com/example/shop/" + file);
        dto.setLine(String.valueOf(line));
        dto.setMethodName("list");
        dto.setType("SQL_INJECTION");
        dto.setSeverity("HIGH");
        dto.setStatus("open");
        dto.setDiscoverySource("SAST");
        dto.setFindingFingerprint(fingerprint);
        return dto;
    }

    /** 夹具中 confirmed 入口的序号（即回放返回列表的下标）。 */
    private int confirmedIndex(String logicalId) {
        int index = 0;
        for (EntryRecord entry : entries) {
            if (!EntryPatrolAnswerParser.VERDICT_VULNERABLE.equals(
                    EntryPatrolAnswerParser.parse(answers.get(entry.getLogicalId())).getVerdict())) {
                continue;
            }
            if (entry.getLogicalId().equals(logicalId)) {
                return index;
            }
            index++;
        }
        throw new AssertionError("夹具中没有 confirmed 入口 " + logicalId);
    }

    private List<Long> sortedIds(String condition) {
        return jdbcTemplate.queryForList(
                "SELECT id FROM vulnerabilities WHERE project_id = " + PROJECT_ID + " AND " + condition + " ORDER BY id",
                Long.class);
    }

    private int count(String condition) {
        return jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM vulnerabilities WHERE project_id = " + PROJECT_ID + " AND " + condition,
                Integer.class);
    }

    private String column(Long id, String column) {
        return jdbcTemplate.queryForObject(
                "SELECT " + column + " FROM vulnerabilities WHERE id = ?", String.class, id);
    }

    private List<String> conclusions() {
        return jdbcTemplate.queryForList(
                "SELECT ai_audit_conclusion FROM vulnerabilities WHERE project_id = " + PROJECT_ID, String.class);
    }

    private static List<Long> ids(List<VulnerabilityDTO> dtos) {
        List<Long> ids = new ArrayList<Long>();
        for (VulnerabilityDTO dto : dtos) {
            ids.add(dto.getId());
        }
        return ids;
    }

    private static int countOccurrences(String text, String marker) {
        int count = 0;
        for (int at = text == null ? -1 : text.indexOf(marker); at >= 0; at = text.indexOf(marker, at + marker.length())) {
            count++;
        }
        return count;
    }
}
