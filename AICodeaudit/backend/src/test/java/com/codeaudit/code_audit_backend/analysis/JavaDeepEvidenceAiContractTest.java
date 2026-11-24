package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.audit.ai.AuditEvidenceContext;
import com.codeaudit.code_audit_backend.audit.ai.AuditEvidenceContextService;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.FindingEvidence;
import com.codeaudit.code_audit_backend.repository.FindingEvidenceRepository;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class JavaDeepEvidenceAiContractTest {

    @Test
    void workerEvidenceRemainsAvailableWhenAiLoadsPersistedFinding() {
        VulnerabilityService vulnerabilityService = mock(VulnerabilityService.class);
        FindingEvidenceRepository evidenceRepository = mock(FindingEvidenceRepository.class);
        SastRuleService sastRuleService = mock(SastRuleService.class);
        AtomicReference<FindingEvidence> stored = new AtomicReference<FindingEvidence>();

        when(vulnerabilityService.addVulnerabilityReturnId(any(VulnerabilityDTO.class), eq(42L)))
                .thenReturn(99L);
        when(evidenceRepository.findFirstByProjectIdAndAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                any(), eq("run-contract"), eq("sast:1001:Demo.java:4:run"), eq("JAVA_DEEP")))
                .thenReturn(Optional.empty());
        when(evidenceRepository.save(any(FindingEvidence.class))).thenAnswer(invocation -> {
            FindingEvidence value = invocation.getArgument(0);
            value.setId(501L);
            stored.set(value);
            return value;
        });
        when(evidenceRepository.findFirstByVulnerabilityIdOrderByIdDesc(99L))
                .thenAnswer(invocation -> Optional.ofNullable(stored.get()));

        FindingEvidencePersistenceService canonical = new FindingEvidencePersistenceService(
                vulnerabilityService, evidenceRepository, new ObjectMapper(),
                mock(com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService.class),
                mock(com.codeaudit.code_audit_backend.finding.FindingFingerprintService.class),
                mock(com.codeaudit.code_audit_backend.finding.VulnerabilityAiConclusionBackupService.class),
                backfillStub());
        JavaDeepFindingPersistenceService persistence = new JavaDeepFindingPersistenceService(
                sastRuleService, canonical);

        Map<String, Object> source = new LinkedHashMap<String, Object>();
        source.put("kind", "dataflow_source");
        source.put("file", "Demo.java");
        source.put("line", 3);
        source.put("variable", "cmd");
        source.put("sourceKind", "HTTP_REQUEST_PARAMETER");
        source.put("provenance", "SERVLET_API_CALL");
        source.put("trustBoundary", "HTTP_REQUEST");
        Map<String, Object> call = new LinkedHashMap<String, Object>();
        call.put("kind", "dataflow_call");
        call.put("file", "Demo.java");
        call.put("line", 4);
        call.put("owner", "example.CommandService");
        call.put("methodName", "execute");
        call.put("descriptor", "(Ljava/lang/String;)V");
        call.put("targetSignature", "example.CommandServiceImpl.execute(Ljava/lang/String;)V");
        call.put("resolvedTargets", Collections.singletonList(
                "example.CommandServiceImpl.execute(Ljava/lang/String;)V"));
        call.put("targetSetComplete", Boolean.TRUE);
        call.put("targetResolutionReason", "JVM_OWNER_NAME_DESCRIPTOR");
        Map<String, Object> sink = new LinkedHashMap<String, Object>();
        sink.put("kind", "dataflow_sink");
        sink.put("file", "Demo.java");
        sink.put("line", 4);
        sink.put("owner", "java.lang.Runtime");
        sink.put("invokedName", "exec");
        sink.put("descriptor", "(Ljava/lang/String;)Ljava/lang/Process;");
        sink.put("descriptorValidation", "JVM_DESCRIPTOR_VALIDATED");
        sink.put("criticalSlots", Collections.singletonList("argument:0"));
        sink.put("securityContext", "COMMAND_EXECUTION");
        sink.put("controlFlowComplete", Boolean.TRUE);
        sink.put("cfgBlockCount", 5);
        sink.put("cfgEdgeCount", 5);
        sink.put("exceptionalEdgeCount", 0);
        sink.put("ssaVersions", Collections.singletonMap("cmd", Collections.singletonList("cmd@3")));
        sink.put("phiMergeCount", 1);
        sink.put("filterStatus", "TAINT_REACHABLE");
        sink.put("dominanceStatus", "NOT_APPLICABLE");
        sink.put("controlFlowDegradationReasons", Collections.emptyList());
        Map<String, Object> row = new LinkedHashMap<String, Object>();
        row.put("ruleCode", "sast:1001");
        row.put("file", "Demo.java");
        row.put("line", 4);
        row.put("methodName", "run");
        row.put("proofStatus", "PROVEN");
        row.put("dataFlowEvidence", Arrays.asList(source, call, sink));

        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-contract")
                .projectId(7L)
                .taskId(42L)
                .build();
        AnalysisResult result = AnalysisResult.builder()
                .analysisRunId("run-contract")
                .effectiveEngine("JAVA_DEEP")
                .analyzerVersion("java-analysis-worker-0.15.0")
                .modelPackVersion("rules-v3")
                .legacyRuleResults(Collections.singletonMap(
                        1001L, Collections.singletonList(row)))
                .build();

        assertEquals(1, persistence.persist(request, result));
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(99L);
        AuditEvidenceContext context = new AuditEvidenceContextService(
                evidenceRepository, new ObjectMapper()).load(vulnerability);

        assertTrue(context.isAvailable());
        assertFalse(context.isEvidenceComplete());
        assertTrue(context.getDegradationReason().contains("VALUE_FLOW_PARTIAL"));
        assertTrue(context.getFormattedEvidence().contains("sourceKind=HTTP_REQUEST_PARAMETER"));
        assertTrue(context.getFormattedEvidence().contains("provenance=SERVLET_API_CALL"));
        assertTrue(context.getFormattedEvidence().contains("criticalSlots=[\"argument:0\"]"));
        assertTrue(context.getFormattedEvidence().contains("securityContext=COMMAND_EXECUTION"));
        assertTrue(context.getFormattedEvidence().contains("invokedName=exec"));
        assertTrue(context.getFormattedEvidence().contains(
                "descriptorValidation=JVM_DESCRIPTOR_VALIDATED"));
        assertTrue(context.getFormattedEvidence().contains("owner=example.CommandService"));
        assertTrue(context.getFormattedEvidence().contains(
                "method=example.CommandServiceImpl.execute(Ljava/lang/String;)V"));
        assertTrue(context.getFormattedEvidence().contains("descriptor=(Ljava/lang/String;)V"));
        assertTrue(context.getFormattedEvidence().contains("targetSetComplete=true"));
        assertTrue(context.getFormattedEvidence().contains("targetResolutionReason=JVM_OWNER_NAME_DESCRIPTOR"));
        assertTrue(context.getFormattedEvidence().contains("controlFlowComplete=true"));
        assertTrue(context.getFormattedEvidence().contains("cfgBlocks=5"));
        assertTrue(context.getFormattedEvidence().contains("ssaVersions={\"cmd\":[\"cmd@3\"]}"));
        assertTrue(context.getFormattedEvidence().contains("phiMerges=1"));
        assertTrue(context.getFormattedEvidence().contains("filterStatus=TAINT_REACHABLE"));
        assertTrue(context.getFormattedEvidence().contains("dominanceStatus=NOT_APPLICABLE"));
    }

    /** L3 回填服务的空实现 stub（该测试不覆盖回填行为，仅需可注入）。 */
    private static WorkerGraphChainBackfillService backfillStub() {
        WorkerGraphChainBackfillService stub = mock(WorkerGraphChainBackfillService.class);
        org.mockito.Mockito.lenient().when(stub.backfillIfFrameOnly(any(), any(),
                org.mockito.ArgumentMatchers.anyList())).thenReturn(Collections.emptyList());
        return stub;
    }
}
