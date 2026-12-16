package com.codeaudit.code_audit_backend.scan;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.SastSinkDedupGate;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintFindingKeys;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintTrackingReport;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintTrackingCoordinator;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.finding.FindingFingerprintService;
import com.codeaudit.code_audit_backend.finding.VulnerabilityAiConclusionBackupService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 附加检测器通道（{@link ScanPipelineWorker#persistArtifactFindings}）接入无损折叠闸门的回归（TODO-249）。
 *
 * <p>检测器行没有落库闸门，每条都会落漏洞行，所以这里的每一条被折叠都意味着少一条漏洞行；
 * 用例逐情形核对「少落的那条确实被上游（CPG）或同通道的更强行覆盖」。</p>
 */
class ScanPipelineWorkerArtifactDedupTest {

    private static final long PROJECT_ID = 1L;
    private static final long TASK_ID = 9L;
    private static final String RUN_ID = "run-1";

    private static final String MAPPER_XML = "src/main/resources/mapper/UserMapper.xml";
    private static final String WEB_HANDLE = "com.x.Web.handle()";
    private static final String SVC_CALL = "com.x.Svc.call()";
    private static final String MAPPER_SELECT = "com.x.mapper.UserMapper.selectList()";
    private static final long ARTIFACT_TAINT_RULE_ID = -1001L;

    private final VulnerabilityService vulnerabilityService = mock(VulnerabilityService.class);
    private final VulnerabilityAiConclusionBackupService backupService =
            mock(VulnerabilityAiConclusionBackupService.class);
    private final FindingEvidencePersistenceService evidenceService =
            mock(FindingEvidencePersistenceService.class);
    private final AtomicLong vulnerabilityIds = new AtomicLong(100L);

    // ------------------------------------------------------------ 夹具

    private ScanPipelineWorker worker(SastSinkDedupGate.Mode mode) {
        ScanPipelineWorker worker = mock(ScanPipelineWorker.class, org.mockito.Mockito.CALLS_REAL_METHODS);
        ReflectionTestUtils.setField(worker, "vulnerabilityService", vulnerabilityService);
        ReflectionTestUtils.setField(worker, "aiConclusionBackupService", backupService);
        ReflectionTestUtils.setField(worker, "findingFingerprintService", new FindingFingerprintService());
        ReflectionTestUtils.setField(worker, "findingEvidencePersistenceService", evidenceService);
        if (mode != null) {
            ReflectionTestUtils.setField(worker, "sinkDedupGate", SastSinkDedupGate.fixed(mode));
        }
        when(vulnerabilityService.addVulnerabilityReturnId(any(VulnerabilityDTO.class), any()))
                .thenAnswer(invocation -> vulnerabilityIds.incrementAndGet());
        return worker;
    }

    private static ScanExecutionContext context() {
        return ScanExecutionContext.builder().projectId(PROJECT_ID).taskId(TASK_ID).build();
    }

    private static VulnerabilityDTO dto(String type, String slink, String file, String line, String severity) {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setProjectId(PROJECT_ID);
        dto.setType(type);
        dto.setSlink(slink);
        dto.setFile(file);
        dto.setLine(line);
        dto.setSeverity(severity);
        dto.setName("检测器发现");
        dto.setStatus("open");
        dto.setHit(Boolean.TRUE);
        dto.setMethodName("call");
        return dto;
    }

    /** 单节点回退（非 XML 的检测器行）：没有链信息。 */
    private static VulnerabilityDTO ssrfRow(String slink, String file, String line) {
        return dto("SSRF", slink, file, line, "HIGH");
    }

    private static String multiHopCallGraph(String... logicalIds) {
        Map<String, Object> row = new HashMap<String, Object>();
        StringBuilder relationship = new StringBuilder();
        String[] classNames = {"com.x.Web", "com.x.Svc", "com.x.mapper.UserMapper", "com.x.Other"};
        String[] names = {"handle", "call", "selectList", "run"};
        for (int i = 0; i < logicalIds.length; i++) {
            String variable = String.valueOf((char) ('a' + i));
            Map<String, Object> properties = new HashMap<String, Object>();
            properties.put("logicalId", logicalIds[i]);
            properties.put("className", classNames[i]);
            properties.put("name", names[i]);
            properties.put("line", String.valueOf(10 * (i + 1)));
            Map<String, Object> node = new HashMap<String, Object>();
            node.put("id", logicalIds[i]);
            node.put("name", names[i]);
            node.put("properties", properties);
            row.put(variable, node);
            if (relationship.length() > 0) {
                relationship.append("->");
            }
            relationship.append(variable);
        }
        row.put("relationship", relationship.toString());
        return JSONObject.toJSONString(row);
    }

    private static String mapperSinkKey() {
        return SastSinkDedupGate.sinkKey("SQL_INJECTION", null, MAPPER_XML, 30);
    }

    /** 上游（CPG）通道的保留索引：同一 sink 上的一条带链保留行。 */
    private static SastSinkDedupGate.RetainedIndex cpgRetained(String sinkKey, String chainKey,
                                                                FindingVerdict verdict) {
        String type = sinkKey.substring(0, sinkKey.indexOf('|'));
        SastSinkDedupGate.Candidate cpg = SastSinkDedupGate.Candidate.of(type, sinkKey, chainKey,
                "DEFAULT-12", verdict, null, "HIGH");
        return SastSinkDedupGate.fixed(SastSinkDedupGate.Mode.ON)
                .plan("CPG", Collections.singletonList(cpg), candidate -> candidate, null)
                .retainedIndex();
    }

    private static String ssrfSink(String className, int line) {
        return SastSinkDedupGate.sinkKey("SSRF", className, null, line);
    }

    private ScanPipelineWorker.ArtifactPersistOutcome persist(SastSinkDedupGate.Mode mode,
                                                              SastSinkDedupGate.RetainedIndex cpgIndex,
                                                              VulnerabilityDTO... dtos) {
        return worker(mode).persistArtifactFindings(context(), RUN_ID, Arrays.asList(dtos), null, cpgIndex);
    }

    private List<VulnerabilityDTO> landedRows() {
        ArgumentCaptor<VulnerabilityDTO> rows = ArgumentCaptor.forClass(VulnerabilityDTO.class);
        verify(vulnerabilityService, atLeast(0)).addVulnerabilityReturnId(rows.capture(), eq(TASK_ID));
        return new ArrayList<VulnerabilityDTO>(rows.getAllValues());
    }

    private VulnerabilityDTO mapperRow(String callGraph) {
        VulnerabilityDTO dto = dto("SQL_INJECTION", "sqli-mybatis-dollar", MAPPER_XML, "30", "HIGH");
        dto.setMethodName("selectList");
        dto.setCallGraph(callGraph);
        return dto;
    }

    /**
     * 走一遍检测器污点追踪（把引擎判定写回 DTO），再带报告落库——与流水线里的真实顺序一致。
     * 报告只登记首链节点的 vulnKey，判定由参数给出。
     */
    private ScanPipelineWorker.ArtifactPersistOutcome persistAfterTaint(SastSinkDedupGate.Mode mode,
                                                                         VulnerabilityDTO dto,
                                                                         FindingVerdict tracked,
                                                                         SastSinkDedupGate.RetainedIndex cpgIndex)
            throws Exception {
        ScanPipelineWorker worker = worker(mode);
        TaintTrackingCoordinator coordinator = mock(TaintTrackingCoordinator.class);
        ReflectionTestUtils.setField(worker, "taintTrackingCoordinator", coordinator);
        List<VulnerabilityDTO> findings = Collections.singletonList(dto);
        // 初值取反：断言「引擎判定已写回」才有区分度
        dto.setHit(!Boolean.TRUE.equals(tracked.toLegacyHit()));

        Map<String, Boolean> legacy = new HashMap<String, Boolean>();
        Map<String, FindingVerdict> verdicts = new HashMap<String, FindingVerdict>();
        Map<String, String> reasons = new HashMap<String, String>();
        String vulnKey = "com.x.Web:handle:10";
        TaintTrackingReport.record(legacy, verdicts, reasons, ARTIFACT_TAINT_RULE_ID, vulnKey, tracked, null);
        when(coordinator.parseDetailed(eq((int) PROJECT_ID), any())).thenReturn(
                new TaintTrackingReport(legacy, verdicts, reasons, null));

        ScanExecutionContext ctx = context();
        Object taintOutcome = ReflectionTestUtils.invokeMethod(worker, "applyArtifactTaintTracking", ctx, findings);
        assertEquals(tracked.toLegacyHit(), dto.getHit(), "引擎判定已写回 DTO");
        return ReflectionTestUtils.invokeMethod(worker, "persistArtifactFindings", ctx, RUN_ID, findings,
                taintOutcome, cpgIndex);
    }

    // ------------------------------------------------------------ 跨通道：CPG 已在同 sink 落行

    @Test
    void weakerDetectorRowIsNotLandedAgain() {
        // 方案里的真实形态（案例 16652）：CPG 规则与检测器规则命中同一个 sink，检测器行没有链信息
        VulnerabilityDTO detector = ssrfRow("java-ssrf", "src/main/java/com/x/Svc.java", "50");

        ScanPipelineWorker.ArtifactPersistOutcome outcome = persist(SastSinkDedupGate.Mode.ON,
                cpgRetained(ssrfSink("com.x.Svc", 50), "com.x.Web.handle()->" + SVC_CALL, FindingVerdict.PROVEN),
                detector);

        assertTrue(landedRows().isEmpty(), "漏洞行不再重复落");
        assertEquals(0, outcome.persistedCount);
        assertEquals(1, outcome.sinkDedupFolded);
        assertEquals(SastSinkDedupGate.Mode.ON, outcome.sinkDedupMode);
        verify(evidenceService, never()).persist(any(), any(UnifiedFinding.class), any(), anyBoolean());
    }

    @Test
    void classFileAndSourcePathsAreTheSameSink() {
        VulnerabilityDTO fromJar = ssrfRow("java-ssrf", "BOOT-INF/classes/com/x/Svc.class", "50");

        ScanPipelineWorker.ArtifactPersistOutcome outcome = persist(SastSinkDedupGate.Mode.ON,
                cpgRetained(ssrfSink("com.x.Svc", 50), "c", FindingVerdict.PROVEN), fromJar);

        assertTrue(landedRows().isEmpty(), "制品内的 class 路径与 CPG 的类名归一到同一个 sink");
        assertEquals(1, outcome.sinkDedupFolded);
    }

    @Test
    void rowWithoutUpstreamCoverageIsLanded() {
        VulnerabilityDTO detector = ssrfRow("java-ssrf", "src/main/java/com/x/Svc.java", "50");

        ScanPipelineWorker.ArtifactPersistOutcome outcome = persist(SastSinkDedupGate.Mode.ON,
                cpgRetained(ssrfSink("com.x.Svc", 51), "c", FindingVerdict.PROVEN), detector);

        assertEquals(1, landedRows().size(), "CPG 侧没有这个 sink 的保留行：检测器行是唯一漏洞行");
        assertEquals(1, outcome.persistedCount);
        assertEquals(0, outcome.sinkDedupFolded);
        assertEquals(1, outcome.evidencePersistedCount);
    }

    @Test
    void differentTypeOnTheSameSinkIsLanded() {
        VulnerabilityDTO detector = dto("XXE", "java-xxe", "src/main/java/com/x/Svc.java", "50", "HIGH");

        ScanPipelineWorker.ArtifactPersistOutcome outcome = persist(SastSinkDedupGate.Mode.ON,
                cpgRetained(ssrfSink("com.x.Svc", 50), "c", FindingVerdict.PROVEN), detector);

        assertEquals(1, landedRows().size());
        assertEquals(0, outcome.sinkDedupFolded);
    }

    // ------------------------------------------------------------ 跨通道：带链的检测器行（映射 XML）

    @Test
    void multiHopRowOnTheCpgChainIsFolded() {
        VulnerabilityDTO detector = mapperRow(multiHopCallGraph(WEB_HANDLE, SVC_CALL, MAPPER_SELECT));

        ScanPipelineWorker.ArtifactPersistOutcome outcome = persist(SastSinkDedupGate.Mode.ON,
                cpgRetained(mapperSinkKey(), WEB_HANDLE + "->" + SVC_CALL + "->" + MAPPER_SELECT,
                        FindingVerdict.CANDIDATE), detector);

        assertTrue(landedRows().isEmpty(), "同 sink 同链：上游已有这条链");
        assertEquals(1, outcome.sinkDedupFolded);
    }

    @Test
    void multiHopRowOnAnotherChainOfTheSameSinkIsLanded() {
        VulnerabilityDTO detector = mapperRow(multiHopCallGraph(WEB_HANDLE, SVC_CALL, MAPPER_SELECT));

        ScanPipelineWorker.ArtifactPersistOutcome outcome = persist(SastSinkDedupGate.Mode.ON,
                cpgRetained(mapperSinkKey(), "com.x.Other.run()->" + SVC_CALL + "->" + MAPPER_SELECT,
                        FindingVerdict.PROVEN), detector);

        assertEquals(1, landedRows().size(), "入口不同的另一条路径：不能并");
        assertEquals(0, outcome.sinkDedupFolded);
    }

    @Test
    void multiHopRowWhoseChainCannotBeReadIsNeverFolded() {
        // 多跳 relationship 但没有节点：证明不了是同一条链，只能照常落行
        VulnerabilityDTO detector = mapperRow("{\"relationship\":\"a->b\"}");

        ScanPipelineWorker.ArtifactPersistOutcome outcome = persist(SastSinkDedupGate.Mode.ON,
                cpgRetained(mapperSinkKey(), "com.x.Web.handle()->" + SVC_CALL, FindingVerdict.PROVEN), detector);

        assertEquals(1, landedRows().size(), "证据构建失败的行照样落漏洞行");
        assertEquals(0, outcome.sinkDedupFolded);
        assertEquals(1, outcome.evidenceFailureCount, "证据失败按原口径计数，不受折叠改造影响");
        assertEquals(0, outcome.evidencePersistedCount);
    }

    @Test
    void strongerDetectorRowIsKept() throws Exception {
        // 检测器侧污点追踪坐实（PROVEN），上游同链只有 CANDIDATE：折叠会让这个 sink 的判定降级
        VulnerabilityDTO detector = mapperRow(multiHopCallGraph(WEB_HANDLE, SVC_CALL, MAPPER_SELECT));

        ScanPipelineWorker.ArtifactPersistOutcome outcome = persistAfterTaint(SastSinkDedupGate.Mode.ON, detector,
                FindingVerdict.PROVEN,
                cpgRetained(mapperSinkKey(), WEB_HANDLE + "->" + SVC_CALL + "->" + MAPPER_SELECT,
                        FindingVerdict.CANDIDATE));

        assertEquals(1, landedRows().size());
        assertEquals(0, outcome.sinkDedupFolded);
        verify(vulnerabilityService).syncProofStatusFromEvidence(anyLong(), eq("PROVEN"), eq(Boolean.TRUE), any());
    }

    @Test
    void weakerTrackedVerdictOnTheCpgChainIsFolded() throws Exception {
        VulnerabilityDTO detector = mapperRow(multiHopCallGraph(WEB_HANDLE, SVC_CALL, MAPPER_SELECT));

        ScanPipelineWorker.ArtifactPersistOutcome outcome = persistAfterTaint(SastSinkDedupGate.Mode.ON, detector,
                FindingVerdict.NOT_REACHABLE,
                cpgRetained(mapperSinkKey(), WEB_HANDLE + "->" + SVC_CALL + "->" + MAPPER_SELECT,
                        FindingVerdict.PROVEN));

        assertTrue(landedRows().isEmpty());
        assertEquals(1, outcome.sinkDedupFolded);
    }

    // ------------------------------------------------------------ 守卫

    @Test
    void twoSpellingsOfOneClassCountAsAmbiguous() {
        // 守卫按原始路径计数：同一类的两种写法分不清上游对应哪个文件，按歧义处理（只会少折叠）
        VulnerabilityDTO sourceForm = ssrfRow("java-ssrf", "src/main/java/com/x/Svc.java", "50");
        VulnerabilityDTO classForm = ssrfRow("java-ssrf", "BOOT-INF/classes/com/x/Svc.class", "50");

        ScanPipelineWorker.ArtifactPersistOutcome outcome = persist(SastSinkDedupGate.Mode.ON,
                cpgRetained(ssrfSink("com.x.Svc", 50), "c", FindingVerdict.PROVEN), sourceForm, classForm);

        assertEquals(2, landedRows().size());
        assertEquals(0, outcome.sinkDedupFolded);
    }

    @Test
    void ambiguousClassIdentityIsNeverFolded() {
        // 多模块仓库里两个文件推出同一个类身份：分不清上游保留的是哪一个，两条都留
        VulnerabilityDTO fromModuleA = ssrfRow("java-ssrf", "module-a/src/main/java/com/x/Svc.java", "50");
        VulnerabilityDTO fromModuleB = ssrfRow("java-ssrf", "module-b/src/main/java/com/x/Svc.java", "50");

        ScanPipelineWorker.ArtifactPersistOutcome outcome = persist(SastSinkDedupGate.Mode.ON,
                cpgRetained(ssrfSink("com.x.Svc", 50), "c", FindingVerdict.PROVEN), fromModuleA, fromModuleB);

        assertEquals(2, landedRows().size());
        assertEquals(0, outcome.sinkDedupFolded);
    }

    @Test
    void testSourcesAreNotFoldedIntoMainSourceSinks() {
        VulnerabilityDTO testSource = ssrfRow("java-ssrf", "src/test/java/com/x/Svc.java", "50");

        ScanPipelineWorker.ArtifactPersistOutcome outcome = persist(SastSinkDedupGate.Mode.ON,
                cpgRetained(ssrfSink("com.x.Svc", 50), "c", FindingVerdict.PROVEN), testSource);

        assertEquals(1, landedRows().size());
        assertEquals(0, outcome.sinkDedupFolded);
    }

    // ------------------------------------------------------------ 通道内：同 sink 多条检测器行

    @Test
    void sameSinkDetectorRowsKeepTheStrongestOne() {
        // 两条检测器规则命中同一行：判定与置信度相同，严重度高的那条保留（弱的先到也不影响）
        VulnerabilityDTO low = ssrfRow("java-ssrf-1", "src/main/java/com/x/Svc.java", "50");
        low.setSeverity("LOW");
        VulnerabilityDTO critical = ssrfRow("java-ssrf-2", "src/main/java/com/x/Svc.java", "50");
        critical.setSeverity("CRITICAL");

        ScanPipelineWorker.ArtifactPersistOutcome outcome = persist(SastSinkDedupGate.Mode.ON,
                SastSinkDedupGate.RetainedIndex.empty(), low, critical);

        List<VulnerabilityDTO> landed = landedRows();
        assertEquals(1, landed.size());
        assertEquals("java-ssrf-2", landed.get(0).getSlink());
        assertEquals("CRITICAL", landed.get(0).getSeverity(), "保留行的漏洞行严重度不低于被折叠行");
        ArgumentCaptor<UnifiedFinding> evidence = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(evidenceService).persist(eq(RUN_ID), evidence.capture(), any(), eq(false));
        assertEquals("CRITICAL", evidence.getValue().getSeverity(), "证据行与漏洞行同步");
        assertEquals(1, outcome.sinkDedupFolded);
    }

    @Test
    void foldedDetectorRowIsStillLandedWhenTheRetainedOneFails() {
        VulnerabilityDTO low = ssrfRow("java-ssrf-1", "src/main/java/com/x/Svc.java", "50");
        low.setSeverity("LOW");
        VulnerabilityDTO critical = ssrfRow("java-ssrf-2", "src/main/java/com/x/Svc.java", "50");
        critical.setSeverity("CRITICAL");
        ScanPipelineWorker worker = worker(SastSinkDedupGate.Mode.ON);
        when(vulnerabilityService.addVulnerabilityReturnId(
                argThat(dto -> dto != null && "java-ssrf-2".equals(dto.getSlink())), any()))
                .thenThrow(new IllegalStateException("模拟数据库写失败"));

        ScanPipelineWorker.ArtifactPersistOutcome outcome = worker.persistArtifactFindings(
                context(), RUN_ID, Arrays.asList(low, critical), null, SastSinkDedupGate.RetainedIndex.empty());

        List<String> slinks = new ArrayList<String>();
        for (VulnerabilityDTO row : landedRows()) {
            slinks.add(row.getSlink());
        }
        assertEquals(Arrays.asList("java-ssrf-2", "java-ssrf-1"), slinks, "保留的那条没落成：被折叠的行照常落漏洞行");
        assertEquals(1, outcome.persistedCount);
        assertEquals(1, outcome.persistenceFailureCount);
    }

    @Test
    void detectorRowsOnDifferentLinesAreSeparateSinks() {
        VulnerabilityDTO line50 = ssrfRow("java-ssrf", "src/main/java/com/x/Svc.java", "50");
        VulnerabilityDTO line80 = ssrfRow("java-ssrf", "src/main/java/com/x/Svc.java", "80");

        persist(SastSinkDedupGate.Mode.ON, SastSinkDedupGate.RetainedIndex.empty(), line50, line80);

        assertEquals(2, landedRows().size());
    }

    // ------------------------------------------------------------ 模式

    @Test
    void offShadowAndMissingGateStillLandEveryRow() {
        SastSinkDedupGate.RetainedIndex index = cpgRetained(ssrfSink("com.x.Svc", 50), "c", FindingVerdict.PROVEN);

        ScanPipelineWorker.ArtifactPersistOutcome off = persist(SastSinkDedupGate.Mode.OFF, index,
                ssrfRow("java-ssrf", "src/main/java/com/x/Svc.java", "50"));
        assertEquals(1, landedRows().size(), "off：与接入前逐行一致");
        assertEquals(0, off.sinkDedupFolded);
        clearInvocations(vulnerabilityService);

        ScanPipelineWorker.ArtifactPersistOutcome shadow = persist(SastSinkDedupGate.Mode.SHADOW, index,
                ssrfRow("java-ssrf", "src/main/java/com/x/Svc.java", "50"));
        assertEquals(1, landedRows().size(), "shadow：照常落行");
        assertEquals(1, shadow.sinkDedupFolded, "shadow 的计数是「若开启会折叠多少」");
        clearInvocations(vulnerabilityService);

        ScanPipelineWorker.ArtifactPersistOutcome missingGate = persist(null, index,
                ssrfRow("java-ssrf", "src/main/java/com/x/Svc.java", "50"));
        assertEquals(1, landedRows().size(), "闸门未装配：等价于 off");
        assertEquals(SastSinkDedupGate.Mode.OFF, missingGate.sinkDedupMode);
        assertEquals(0, missingGate.sinkDedupFolded);
    }

    @Test
    void emptyUpstreamIndexNeverFolds() {
        VulnerabilityDTO detector = ssrfRow("java-ssrf", "src/main/java/com/x/Svc.java", "50");

        ScanPipelineWorker.ArtifactPersistOutcome outcome =
                persist(SastSinkDedupGate.Mode.ON, SastSinkDedupGate.RetainedIndex.empty(), detector);

        assertEquals(1, landedRows().size());
        assertFalse(landedRows().get(0).getFindingFingerprint().isEmpty(), "位置指纹照常补齐（TODO-089 口径不变）");
    }
}
