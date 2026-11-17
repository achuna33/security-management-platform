package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.analysis.chain.model.MethodRef;
import com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.FindingEvidence;
import com.codeaudit.code_audit_backend.repository.FindingEvidenceRepository;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import com.codeaudit.code_audit_backend.analysis.chain.graph.UnionGraphEdgeWriter;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class FindingEvidencePersistenceServiceTest {

    @Mock
    private VulnerabilityService vulnerabilityService;
    @Mock
    private FindingEvidenceRepository findingEvidenceRepository;
    @Mock
    private AuditChainStoreService auditChainStoreService;
    @Mock
    private com.codeaudit.code_audit_backend.finding.FindingFingerprintService fingerprintService;
    @Mock
    private com.codeaudit.code_audit_backend.finding.VulnerabilityAiConclusionBackupService aiConclusionBackupService;
    @Mock
    private WorkerGraphChainBackfillService workerGraphChainBackfillService;

    private FindingEvidencePersistenceService service;

    @BeforeEach
    void setUp() {
        service = new FindingEvidencePersistenceService(
                vulnerabilityService, findingEvidenceRepository, new ObjectMapper(), auditChainStoreService,
                fingerprintService, aiConclusionBackupService, workerGraphChainBackfillService);
        // L3 回填默认空（lenient：有边链分支不会触发调用，避免 strict stubs 报 unused）
        org.mockito.Mockito.lenient().when(workerGraphChainBackfillService.backfillIfFrameOnly(
                any(), any(), anyList())).thenReturn(Collections.emptyList());
    }

    @Test
    void chainsSnapshotsAreForwardedToChainStore() {
        UnifiedFinding finding = finding(FindingVerdict.PROVEN);
        finding.setVulnerabilityId(5L);
        Map<String, Object> snapshot = new LinkedHashMap<String, Object>();
        snapshot.put("nodes", Arrays.asList("com.foo.A.a()V", "com.foo.B.b()V"));
        snapshot.put("verdict", "PROVEN");
        finding.setChains(Collections.singletonList(snapshot));
        when(findingEvidenceRepository.findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                "run-1", "fp-1", "INTERNAL_FAST")).thenReturn(Optional.empty());

        service.persist("run-1", finding, "{}", false);

        verify(auditChainStoreService).storeFromSnapshots(eq(7L), eq(5L), any(), eq(finding.getChains()),
                any(MethodRef.class), eq("DEFAULT-11"), eq("rule-v2"));
    }

    @Test
    void chainMaterializationWritesSastSeededEdgesIntoUnionGraph() {
        UnifiedFinding finding = finding(FindingVerdict.PROVEN);
        finding.setVulnerabilityId(5L);
        Map<String, Object> snapshot = new LinkedHashMap<String, Object>();
        snapshot.put("nodes", Arrays.asList("com.foo.A.a()V", "com.foo.B.b()V"));
        snapshot.put("sourceKind", "http-param");
        finding.setChains(Collections.singletonList(snapshot));
        when(findingEvidenceRepository.findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                "run-1", "fp-1", "INTERNAL_FAST")).thenReturn(Optional.empty());

        UnionGraphEdgeWriter writer = org.mockito.Mockito.mock(UnionGraphEdgeWriter.class);
        ReflectionTestUtils.setField(service, "unionGraphEdgeWriter", writer);
        ReflectionTestUtils.setField(service, "unionGraphMaterializeEnabled", Boolean.TRUE);

        service.persist("run-1", finding, "{}", false);

        org.mockito.ArgumentCaptor<java.util.List<UnionGraphEdgeWriter.EdgeSpec>> specsCaptor =
                org.mockito.ArgumentCaptor.forClass(java.util.List.class);
        org.mockito.Mockito.verify(writer).writeEdges(specsCaptor.capture());
        java.util.List<UnionGraphEdgeWriter.EdgeSpec> specs = specsCaptor.getValue();
        org.junit.jupiter.api.Assertions.assertEquals(1, specs.size());
        UnionGraphEdgeWriter.EdgeSpec spec = specs.get(0);
        org.junit.jupiter.api.Assertions.assertEquals("com.foo.A.a()V", spec.getFromKey());
        org.junit.jupiter.api.Assertions.assertEquals("com.foo.B.b()V", spec.getToKey());
        org.junit.jupiter.api.Assertions.assertEquals("UNKNOWN", spec.getKind());
        org.junit.jupiter.api.Assertions.assertEquals("INTERNAL_FAST", spec.getEngine());
        org.junit.jupiter.api.Assertions.assertEquals("rule-v2", spec.getRuleVersion());
        org.junit.jupiter.api.Assertions.assertFalse(spec.isHeuristic());
        // http-param 入口（HTTP_ROUTE）→ EXPOSES 写入
        org.mockito.Mockito.verify(writer).writeEntry("com.foo.A.a()V", "HTTP_ROUTE", "http-param");
    }

    @Test
    void chainMaterializationSkippedWhenWriterAbsentOrFlagOff() {
        UnifiedFinding finding = finding(FindingVerdict.PROVEN);
        Map<String, Object> snapshot = new LinkedHashMap<String, Object>();
        snapshot.put("nodes", Arrays.asList("com.foo.A.a()V", "com.foo.B.b()V"));
        finding.setChains(Collections.singletonList(snapshot));
        when(findingEvidenceRepository.findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                "run-1", "fp-1", "INTERNAL_FAST")).thenReturn(Optional.empty());

        // writer 为 null（单测构造）→ 图物化零路径；链落库不受影响（storeFromSnapshots 照常）
        service.persist("run-1", finding, "{}", false);
        org.mockito.Mockito.verify(auditChainStoreService).storeFromSnapshots(
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.anyList(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any());
    }

    @Test
    void emptyChainsSkipChainStore_entirelyForLegacyFindings() {
        UnifiedFinding finding = finding(FindingVerdict.PROVEN);
        finding.setChains(null);
        when(findingEvidenceRepository.findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                "run-1", "fp-1", "INTERNAL_FAST")).thenReturn(Optional.empty());

        service.persist("run-1", finding, "{}", false);

        verifyNoInteractions(auditChainStoreService);
    }

    @Test
    void phpEnvelopeChainsFallbackToChainStore_whenFindingChainsEmpty() {
        UnifiedFinding finding = finding(FindingVerdict.PROVEN);
        finding.setChains(null);
        finding.setVulnerabilityId(5L);
        String phpEnvelope = "{\"schemaVersion\":\"php-call-graph/v1\",\"mapperCallerGraph\":{"
                + "\"chains\":[{\"relationship\":\"php0->php1\","
                + "\"php0\":{\"properties\":{\"logicalId\":\"a\",\"entryType\":\"file\"}},"
                + "\"php1\":{\"properties\":{\"logicalId\":\"b\"}}}]}}";
        when(findingEvidenceRepository.findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                "run-1", "fp-1", "INTERNAL_FAST")).thenReturn(Optional.empty());

        service.persist("run-1", finding, phpEnvelope, false);

        // finding.chains 为空但 callGraphJson 携带 PHP 包络 → 走 storeChains（适配后落库）
        verify(auditChainStoreService).storeChains(eq(7L), eq(5L), any(), anyList());
        verify(auditChainStoreService, never()).storeFromSnapshots(any(), any(), any(), anyList(),
                any(MethodRef.class), any(), any());
    }

    @Test
    void workerChainV2Envelope优先于快照_同一finding只走一条() {
        // 多语言链证据 PR-2：v2 信封在场时 finding.chains 快照不再消费（避免双写 chainId）
        UnifiedFinding finding = finding(FindingVerdict.PROVEN);
        finding.setVulnerabilityId(5L);
        Map<String, Object> snapshot = new LinkedHashMap<String, Object>();
        snapshot.put("nodes", Arrays.asList("com.foo.A.a()V", "com.foo.B.b()V"));
        finding.setChains(Collections.singletonList(snapshot));
        String v2Envelope = "{\"schemaVersion\":\"worker-call-graph/v2\",\"language\":\"go\","
                + "\"engine\":\"GO_DEEP\","
                + "\"chains\":[{\"entry\":{\"type\":\"HTTP_ROUTE\",\"ref\":\"WEB_REQUEST\"},"
                + "\"nodes\":[{\"logicalId\":\"demo.Handler\"},{\"logicalId\":\"demo.Query\"}],"
                + "\"verdict\":\"PROVEN\",\"coverage\":{\"status\":\"COMPLETE\"}}]}";
        when(findingEvidenceRepository.findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                "run-1", "fp-1", "INTERNAL_FAST")).thenReturn(Optional.empty());

        service.persist("run-1", finding, v2Envelope, false);

        // v2 分支：WorkerChainAdapter 产物经 storeChains 落库；快照路径不再触发
        ArgumentCaptor<List<com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain>> chainsCaptor =
                ArgumentCaptor.forClass(List.class);
        verify(auditChainStoreService).storeChains(eq(7L), eq(5L), any(), chainsCaptor.capture());
        assertEquals(1, chainsCaptor.getValue().size());
        assertEquals(1, chainsCaptor.getValue().get(0).getEdges().size());
        verify(auditChainStoreService, never()).storeFromSnapshots(any(), any(), any(), anyList(),
                any(MethodRef.class), any(), any());
    }

    @Test
    void workerChainV2Envelope单节点链合法落库() {
        // G3 修复：同帧单节点链（零边）不再被丢弃
        UnifiedFinding finding = finding(FindingVerdict.PROVEN);
        finding.setVulnerabilityId(5L);
        finding.setChains(null);
        String v2Envelope = "{\"schemaVersion\":\"worker-call-graph/v2\",\"language\":\"go\","
                + "\"engine\":\"GO_DEEP\","
                + "\"chains\":[{\"entry\":{\"type\":\"HTTP_ROUTE\",\"ref\":\"WEB_REQUEST\"},"
                + "\"nodes\":[{\"logicalId\":\"demo.HandlerExec\",\"file\":\"api.go\",\"line\":38}],"
                + "\"verdict\":\"PROVEN\",\"coverage\":{\"status\":\"COMPLETE\"}}]}";
        when(findingEvidenceRepository.findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                "run-1", "fp-1", "INTERNAL_FAST")).thenReturn(Optional.empty());

        service.persist("run-1", finding, v2Envelope, false);

        ArgumentCaptor<List<com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain>> chainsCaptor =
                ArgumentCaptor.forClass(List.class);
        verify(auditChainStoreService).storeChains(eq(7L), eq(5L), any(), chainsCaptor.capture());
        assertEquals(1, chainsCaptor.getValue().size());
        assertTrue(chainsCaptor.getValue().get(0).getEdges().isEmpty());
        assertEquals(com.codeaudit.code_audit_backend.analysis.chain.model.EntryPointType.HTTP_ROUTE,
                chainsCaptor.getValue().get(0).getEntry().getType());
    }

    @Test
    void 运行级链证据摘要_累计与消费() {
        // PR-6 观测面：persist 累计 per-run 指标，logChainEvidenceRunSummary 消费后清零（幂等）
        UnifiedFinding finding = finding(FindingVerdict.PROVEN);
        finding.setVulnerabilityId(5L);
        finding.setChains(null);
        String v2Envelope = "{\"schemaVersion\":\"worker-call-graph/v2\",\"language\":\"go\","
                + "\"engine\":\"GO_DEEP\",\"paths\":[],"
                + "\"chains\":[{\"entry\":{\"type\":\"HTTP_ROUTE\"},"
                + "\"nodes\":[{\"logicalId\":\"demo.Handler\"},{\"logicalId\":\"demo.Query\"}],"
                + "\"verdict\":\"PROVEN\",\"coverage\":{\"status\":\"COMPLETE\"}}]}";
        when(findingEvidenceRepository.findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                "run-stats-1", "fp-1", "INTERNAL_FAST")).thenReturn(Optional.empty());

        service.persist("run-stats-1", finding, v2Envelope, false);

        Map<String, Object> summary = service.logChainEvidenceRunSummary("run-stats-1");
        assertEquals(Long.valueOf(1), summary.get("findings"));
        assertEquals(Long.valueOf(1), summary.get("withCallGraphV2"));
        assertEquals(Long.valueOf(1), summary.get("chainsMaterialized"));
        assertEquals(Double.valueOf(100.0d), summary.get("chainRatePercent"));
        assertTrue(((Number) summary.get("envelopeCharsMax")).longValue() > 0);
        // 消费后清零：再次调用返回 null（幂等）
        assertTrue(service.logChainEvidenceRunSummary("run-stats-1") == null);
    }

    @Test
    void nullScoreAndNullVerdictBecomeCandidate045OnDtoAndEvidence() throws Exception {
        UnifiedFinding finding = finding(null);
        finding.setConfidenceScore(null);
        finding.setProofStatus(null);
        when(vulnerabilityService.addVulnerabilityReturnId(any(VulnerabilityDTO.class), eq(42L))).thenReturn(99L);
        when(findingEvidenceRepository.findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                "run-1", "fp-1", "INTERNAL_FAST")).thenReturn(Optional.empty());

        service.persist("run-1", finding, "{}", true);

        ArgumentCaptor<VulnerabilityDTO> vulnerability = ArgumentCaptor.forClass(VulnerabilityDTO.class);
        verify(vulnerabilityService).addVulnerabilityReturnId(vulnerability.capture(), eq(42L));
        assertEquals("CANDIDATE", vulnerability.getValue().getProofStatus());
        assertEquals(0.45d, vulnerability.getValue().getConfidenceScore(), 0.0001d);

        ArgumentCaptor<FindingEvidence> evidence = ArgumentCaptor.forClass(FindingEvidence.class);
        verify(findingEvidenceRepository).save(evidence.capture());
        assertEquals("CANDIDATE", evidence.getValue().getProofStatus());
        assertEquals(0.45d, evidence.getValue().getConfidenceScore(), 0.0001d);
        JsonNode envelope = new ObjectMapper().readTree(evidence.getValue().getEvidenceJson());
        assertEquals(0.45d, envelope.path("finding").path("confidenceScore").asDouble(), 0.0001d);
        assertEquals("staticVerdict", envelope.path("finding").path("scoreBreakdown").path("formula").asText());
        assertTrue(envelope.path("finding").path("scoreBreakdown").path("basePercent").isMissingNode());
    }

    @Test
    void presetCandidate09SurvivesPersistCaps() {
        UnifiedFinding finding = finding(FindingVerdict.CANDIDATE);
        finding.setConfidenceScore(0.9d);
        when(findingEvidenceRepository.findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                "run-1", "fp-1", "INTERNAL_FAST")).thenReturn(Optional.empty());

        service.persist("run-1", finding, "{}", false);

        ArgumentCaptor<FindingEvidence> evidence = ArgumentCaptor.forClass(FindingEvidence.class);
        verify(findingEvidenceRepository).save(evidence.capture());
        assertEquals(0.9d, evidence.getValue().getConfidenceScore(), 0.0001d);
    }

    @Test
    void discoverySourceFollowsSastWhitelistNotAiBlacklist() {
        // SAST 白名单引擎 → SAST；AI_MEM 及未登记白名单的 AI 通道 → LLM（反转语义锁定）
        String[][] cases = {
                {"INTERNAL_FAST", "SAST"},
                {"JAVA_DEEP", "SAST"},
                {"CODEQL", "SAST"},
                {"AI_MEM", "LLM"},
                {"AI_RAG", "LLM"},
        };
        for (String[] c : cases) {
            UnifiedFinding finding = finding(FindingVerdict.CANDIDATE);
            finding.setEngine(c[0]);
            when(findingEvidenceRepository.findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                    "run-1", "fp-1", c[0])).thenReturn(Optional.empty());
            when(vulnerabilityService.addVulnerabilityReturnId(any(VulnerabilityDTO.class), eq(42L))).thenReturn(99L);

            service.persist("run-1", finding, "{}", true);

            ArgumentCaptor<VulnerabilityDTO> vulnerability = ArgumentCaptor.forClass(VulnerabilityDTO.class);
            verify(vulnerabilityService, org.mockito.Mockito.times(1))
                    .addVulnerabilityReturnId(vulnerability.capture(), eq(42L));
            assertEquals(c[1], vulnerability.getValue().getDiscoverySource(),
                    "engine=" + c[0] + " 的发现来源标注");

            // 每个循环重置交互记录，captor 只捕获当轮 DTO
            org.mockito.Mockito.clearInvocations(vulnerabilityService);
        }
    }

    @Test
    void javaDeepFindingWithoutBreakdownGetsStaticFormulaInEvidenceJson() throws Exception {
        UnifiedFinding finding = finding(FindingVerdict.CANDIDATE);
        finding.setEngine("JAVA_DEEP");
        finding.setConfidenceScore(0.45d);
        finding.setScoreBreakdown(null);
        when(findingEvidenceRepository.findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                "run-deep", "fp-1", "JAVA_DEEP")).thenReturn(Optional.empty());

        service.persist("run-deep", finding, "{}", false);

        ArgumentCaptor<FindingEvidence> evidence = ArgumentCaptor.forClass(FindingEvidence.class);
        verify(findingEvidenceRepository).save(evidence.capture());
        JsonNode envelope = new ObjectMapper().readTree(evidence.getValue().getEvidenceJson());
        assertEquals("staticVerdict", envelope.path("finding").path("scoreBreakdown").path("formula").asText());
        assertTrue(envelope.path("finding").path("scoreBreakdown").path("basePercent").isMissingNode());
    }

    @Test
    void labelsGoAstTaintAsPartialValueFlow() {
        UnifiedFinding finding = finding(FindingVerdict.PROVEN);
        finding.setEngine("GO_DEEP");
        finding.setAlgorithmVersion("go-deep-ast-taint/3");
        when(findingEvidenceRepository.findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                "run-go", "fp-1", "GO_DEEP")).thenReturn(Optional.empty());

        service.persist("run-go", finding, "{}", false);

        ArgumentCaptor<FindingEvidence> evidence = ArgumentCaptor.forClass(FindingEvidence.class);
        verify(findingEvidenceRepository).save(evidence.capture());
        assertTrue(evidence.getValue().getEvidenceJson().contains("\"reason\":\"GO_VALUE_FLOW_PARTIAL\""));
    }

    private UnifiedFinding finding(FindingVerdict verdict) {
        EvidenceStep source = EvidenceStep.builder()
                .sequence(0).kind("SOURCE").role("SOURCE").logicalId("source.Type.entry()V").build();
        EvidenceStep sink = EvidenceStep.builder()
                .sequence(1).kind("SINK").role("SINK").file("sink.Type").line(88)
                .methodName("execute").logicalId("sink.Type.execute()V").build();
        return UnifiedFinding.builder()
                .findingKey("fp-1")
                .projectId(7L)
                .auditTaskId(42L)
                .engine("INTERNAL_FAST")
                .engineVersion("internal-default/1")
                .algorithmVersion("taint-v2")
                .ruleCode("DEFAULT-11")
                .ruleVersion("rule-v2")
                .rulePattern("sink.*")
                .title("SQL injection")
                .description("description")
                .recommendation("recommendation")
                .type("SQL_INJECTION")
                .severity("HIGH")
                .file("sink.Type")
                .line(88)
                .methodName("execute")
                .proofStatus(verdict)
                .confidenceScore(0.95d)
                .evidence(Arrays.asList(source, sink))
                .build();
    }
}
