package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.analysis.FindingEvidencePersistenceService;
import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.rule.SastRuleSchemaValidator;
import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.audit.cpg.taint.ChainTrace;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintConfidencePolicy;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintFindingKeys;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintTrackingReport;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintTrackingCoordinator;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.finding.VulnerabilityAiConclusionBackupService;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.ScanStageExecutorService;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalSastFilter;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * sourceRequired 源闸门（Schema v3，finding 22816 双报整改）回归：
 * 规则声明源语义强制时，链源 API 证据必须命中 sourcePattern——
 * 普通文件上传链（MultipartFile → Files.copy，源证据 @RequestParam/getOriginalFilename）
 * 在 Zip Slip 规则下只落证据不落漏洞行；真解压链（ZipEntry.getName）照常落库；
 * 未开启 sourceRequired 的规则行为不变；污点降级（无报告/无轨迹）放行。
 */
class SastRuleNeo4jEngineSourceGateTest {

    private static final int PROJECT_ID = 7;
    private static final long TASK_ID = 5L;

    private final SastRuleService sastRuleService = mock(SastRuleService.class);
    private final ProjectService projectService = mock(ProjectService.class);
    private final SastCallChainQueryService queryService = mock(SastCallChainQueryService.class);
    private final SastRuleSchemaValidator validator = mock(SastRuleSchemaValidator.class);
    private final TaintTrackingCoordinator taintCoordinator = mock(TaintTrackingCoordinator.class);
    private final FindingEvidencePersistenceService persistenceService =
            mock(FindingEvidencePersistenceService.class);
    private final AtomicLong vulnerabilityIds = new AtomicLong(500L);

    private final Map<Long, SastRule> rulesById = new LinkedHashMap<Long, SastRule>();
    /** 每条规则的链源 API 证据（qualified key → 证据集合），驱动 parseDetailed 返回的报告。 */
    private final Map<Long, LinkedHashSet<String>> evidenceByRule = new LinkedHashMap<Long, LinkedHashSet<String>>();

    private SastRule rule(long id, String name, boolean sourceRequired) {
        SastRule rule = new SastRule();
        rule.setId(id);
        rule.setRuleName(name);
        rule.setRuleType("ARBITRARY_FILE_WRITE");
        rule.setSeverity("HIGH");
        rule.setLanguage("java");
        String pattern = "sink" + id + "\\\\(";
        rule.setMethodSinkPattern(pattern);
        rule.setSourcePattern("(?:ZipEntry\\.getName|JarEntry\\.getName|getNextEntry)");
        rule.setSourceRequired(sourceRequired);
        rule.setCallChainLimit(50);
        rulesById.put(id, rule);
        when(validator.resolveMethodSinkPattern(rule)).thenReturn(pattern);
        return rule;
    }

    /** 该规则的命中行（finding 22816 形态：上传链，尾跳 Files.copy）。 */
    private void hits(SastRule rule, Map<String, Object> row) throws IOException {
        String pattern = rule.getMethodSinkPattern();
        when(queryService.queryCallChainsDetailed(anyInt(), org.mockito.ArgumentMatchers.eq(pattern), any(), any()))
                .thenReturn(new SastCallChainQueryResult(
                        Arrays.asList(row), false, 1L, 1, 1, 50, 12, 50, 1));
    }

    private static Map<String, Object> methodNode(String className, String name, Integer callSiteLine) {
        Map<String, Object> properties = new HashMap<String, Object>();
        properties.put("name", name);
        properties.put("className", className);
        properties.put("logicalId", className + "." + name + "()");
        if (callSiteLine != null) {
            properties.put("callSiteLine", callSiteLine);
        }
        Map<String, Object> node = new HashMap<String, Object>();
        node.put("id", PROJECT_ID + "\u001f" + className + "." + name);
        node.put("name", name);
        node.put("properties", properties);
        return node;
    }

    /** 上传链：FileUploadController.upload → FileUploadService.uploadFileWithFileOutputStream → Files.copy@95 */
    private static Map<String, Object> uploadChainRow() {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("a", methodNode("com.example.vuln.controller.FileUploadController",
                "uploadFileWithFileOutputStream", null));
        row.put("b", methodNode("com.example.vuln.service.FileUploadService",
                "uploadFileWithFileOutputStream", 116));
        row.put("c", methodNode("java.nio.file.Files", "copy", 95));
        row.put("relationship", "a->b->c");
        return row;
    }

    private void evidence(SastRule rule, String... items) {
        evidenceByRule.put(rule.getId(), new LinkedHashSet<String>(Arrays.asList(items)));
    }

    /** parseDetailed 返回带逐链源证据的完整报告：每条启用规则一条 PROVEN 轨迹。 */
    private TaintTrackingReport reportOf(Map<String, Object> row) {
        Map<String, Boolean> legacyVerdicts = new HashMap<String, Boolean>();
        Map<String, FindingVerdict> verdicts = new HashMap<String, FindingVerdict>();
        Map<String, String> reasons = new HashMap<String, String>();
        Map<String, TaintConfidencePolicy.ChainTraceSummary> summaries =
                new HashMap<String, TaintConfidencePolicy.ChainTraceSummary>();
        for (SastRule rule : rulesById.values()) {
            for (String key : DefaultEngineFindingFactory.legacyTaintLookupKeys(row)) {
                ChainTrace trace = new ChainTrace(rule.getId(), key, 2);
                trace.setVerdict(FindingVerdict.PROVEN);
                LinkedHashSet<String> evidence = evidenceByRule.get(rule.getId());
                if (evidence != null) {
                    trace.addSourceApiEvidence(evidence);
                }
                TaintTrackingReport.recordTrace(summaries, trace);
                TaintTrackingReport.record(legacyVerdicts, verdicts, reasons,
                        rule.getId(), key, FindingVerdict.PROVEN, null);
            }
        }
        return new TaintTrackingReport(legacyVerdicts, verdicts, reasons, summaries, null);
    }

    private SastRuleNeo4jEngine engine(Map<String, Object> row) throws IOException {
        SastRuleNeo4jEngine engine = new SastRuleNeo4jEngine(
                sastRuleService,
                projectService,
                mock(VulnerabilityService.class),
                taintCoordinator,
                mock(CPGParserEngine.class),
                mock(ComponentVulnerabilityRepository.class),
                mock(ProjectComponentRepository.class),
                queryService,
                mock(SastScanProperties.class),
                mock(IncrementalSastFilter.class),
                mock(ScanStageExecutorService.class),
                validator,
                persistenceService,
                new TaintResumeStore(),
                mock(VulnerabilityAiConclusionBackupService.class));
        when(sastRuleService.getEnabledRulesForLanguage(anyString()))
                .thenReturn(new ArrayList<SastRule>(rulesById.values()));
        when(sastRuleService.getRuleById(any())).thenAnswer(invocation ->
                rulesById.get((Long) invocation.getArguments()[0]));
        when(projectService.getProjectEntityById((long) PROJECT_ID)).thenReturn(new Project());
        when(persistenceService.persist(any(), any(UnifiedFinding.class), any(), anyBoolean(), any()))
                .thenAnswer(invocation -> vulnerabilityIds.incrementAndGet());
        when(taintCoordinator.parseDetailed(anyInt(), anyMap(), any())).thenReturn(reportOf(row));
        return engine;
    }

    private boolean anyVulnerabilityRowPersisted() {
        ArgumentCaptor<Boolean> vulnerabilityRows = ArgumentCaptor.forClass(Boolean.class);
        verify(persistenceService, atLeast(0)).persist(
                any(), any(UnifiedFinding.class), any(), vulnerabilityRows.capture(), any());
        for (Boolean row : vulnerabilityRows.getAllValues()) {
            if (row) {
                return true;
            }
        }
        return false;
    }

    private boolean anyEvidenceOnlyPersisted() {
        ArgumentCaptor<Boolean> vulnerabilityRows = ArgumentCaptor.forClass(Boolean.class);
        verify(persistenceService, atLeast(0)).persist(
                any(), any(UnifiedFinding.class), any(), vulnerabilityRows.capture(), any());
        for (Boolean row : vulnerabilityRows.getAllValues()) {
            if (!row) {
                return true;
            }
        }
        return false;
    }

    private void run(SastRuleNeo4jEngine engine) throws IOException {
        ScanExecutionContext ctx = ScanExecutionContext.builder()
                .taskId(TASK_ID).projectId((long) PROJECT_ID).language("java").build();
        engine.executeForTaskDetailed(ctx, null);
    }

    @Test
    void plainUploadChainIsFilteredForSourceRequiredZipRule() throws IOException {
        SastRule zipRule = rule(101L, "Zip Slip检测", true);
        hits(zipRule, uploadChainRow());
        // 22816 形态的链源证据：上传绑定 + 文件名读取，无 zip API
        evidence(zipRule, "@RequestParam", "MultipartFile.getOriginalFilename");

        run(engine(uploadChainRow()));

        assertTrue(anyEvidenceOnlyPersisted(), "源语义不符应只落证据（evidence-only）");
        assertFalse(anyVulnerabilityRowPersisted(), "普通上传链不许落 Zip Slip 漏洞行");
    }

    @Test
    void realZipChainStillPersistsForSourceRequiredRule() throws IOException {
        SastRule zipRule = rule(102L, "Zip Slip检测", true);
        hits(zipRule, uploadChainRow());
        evidence(zipRule, "@RequestParam", "ZipEntry.getName", "ZipInputStream.getNextEntry");

        run(engine(uploadChainRow()));

        assertTrue(anyVulnerabilityRowPersisted(), "真解压链（zip 源证据命中）照常落库");
    }

    @Test
    void sourceRequiredOffKeepsLegacyBehavior() throws IOException {
        SastRule writeRule = rule(103L, "任意文件写入检测", false);
        hits(writeRule, uploadChainRow());
        evidence(writeRule, "@RequestParam", "MultipartFile.getOriginalFilename");

        run(engine(uploadChainRow()));

        assertTrue(anyVulnerabilityRowPersisted(), "未开启 sourceRequired 的规则行为不变");
        assertFalse(anyEvidenceOnlyPersisted(), "不该出现 evidence-only 行");
    }

    @Test
    void missingTraceEvidencePassesThrough() throws IOException {
        // 污点轨迹存在但没识别出任何源 API：证据缺失≠源不匹配 → 放行（不因引擎局限灭规则）
        SastRule zipRule = rule(104L, "Zip Slip检测", true);
        hits(zipRule, uploadChainRow());

        SastRuleNeo4jEngine engineInstance = engine(uploadChainRow());
        // 覆盖：parseDetailed 返回无轨迹摘要的报告（fromLegacy 形态）
        Map<String, Boolean> legacy = new HashMap<String, Boolean>();
        Map<String, FindingVerdict> verdicts = new HashMap<String, FindingVerdict>();
        Map<String, String> reasons = new HashMap<String, String>();
        for (String key : DefaultEngineFindingFactory.legacyTaintLookupKeys(uploadChainRow())) {
            legacy.put(TaintFindingKeys.qualified(zipRule.getId(), key), Boolean.TRUE);
            verdicts.put(TaintFindingKeys.qualified(zipRule.getId(), key), FindingVerdict.PROVEN);
        }
        when(taintCoordinator.parseDetailed(anyInt(), anyMap(), any()))
                .thenReturn(new TaintTrackingReport(legacy, verdicts, reasons, null));

        run(engineInstance);

        assertTrue(anyVulnerabilityRowPersisted(), "无轨迹摘要（lookup=null）时闸门放行");
    }
}
