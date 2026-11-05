package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.FindingEvidence;
import com.codeaudit.code_audit_backend.repository.FindingEvidenceRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuditEvidenceContextServiceTest {

    @Mock
    private FindingEvidenceRepository repository;

    @Test
    void parsesVersionedEvidenceAndRelatedMethods() {
        FindingEvidence evidence = new FindingEvidence();
        evidence.setId(9L);
        evidence.setVulnerabilityId(3L);
        evidence.setAnalysisRunId("run-1");
        evidence.setEngine("INTERNAL");
        evidence.setProofStatus("NOT_REACHABLE");
        evidence.setEvidenceJson("{"
                + "\"schemaVersion\":\"semantic-evidence/v2\","
                + "\"coverage\":{\"complete\":true},"
                + "\"finding\":{\"evidence\":[{"
                + "\"sequence\":1,\"kind\":\"RETURN\",\"role\":\"PROPAGATION\","
                + "\"methodSignature\":\"org.example.Test.doSomething()Ljava/lang/String;\","
                + "\"description\":\"returns a clean constant\"}]}}");
        when(repository.findFirstByVulnerabilityIdOrderByIdDesc(eq(3L)))
                .thenReturn(Optional.of(evidence));

        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(3L);
        vulnerability.setProofStatus("CANDIDATE");
        AuditEvidenceContext context = new AuditEvidenceContextService(repository, new ObjectMapper())
                .load(vulnerability);

        assertTrue(context.isAvailable());
        assertTrue(context.isEvidenceComplete());
        assertEquals("NOT_REACHABLE", context.getProofStatus());
        assertEquals(1, context.safeRelatedMethods().size());
        assertEquals("org.example.Test.doSomething()Ljava/lang/String;",
                context.safeRelatedMethods().get(0).getLogicalSignature());
        assertTrue(context.getFormattedEvidence().contains("returns a clean constant"));
    }

    @Test
    void legacyEvidenceIsNeverReportedAsComplete() {
        FindingEvidence evidence = new FindingEvidence();
        evidence.setId(10L);
        evidence.setVulnerabilityId(4L);
        evidence.setAnalysisRunId("run-legacy");
        evidence.setEngine("INTERNAL");
        evidence.setProofStatus("NOT_REACHABLE");
        evidence.setEvidenceJson("{\"finding\":{\"evidence\":[{"
                + "\"kind\":\"SINK\",\"logicalId\":\"sink.Type.execute()V\"}]}}");
        when(repository.findFirstByVulnerabilityIdOrderByIdDesc(eq(4L)))
                .thenReturn(Optional.of(evidence));

        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(4L);
        AuditEvidenceContext context = new AuditEvidenceContextService(repository, new ObjectMapper())
                .load(vulnerability);

        assertTrue(context.isAvailable());
        assertFalse(context.isEvidenceComplete());
        assertTrue(context.getDegradationReason().contains("EVIDENCE_SCHEMA_UNVERSIONED"));
    }

    @Test
    void methodPathOnlyEnvelopeKeepsExplicitIncompleteReason() {
        FindingEvidence evidence = new FindingEvidence();
        evidence.setId(11L);
        evidence.setVulnerabilityId(5L);
        evidence.setAnalysisRunId("run-current");
        evidence.setEngine("INTERNAL_FAST");
        evidence.setProofStatus("NOT_REACHABLE");
        evidence.setEvidenceJson("{"
                + "\"schemaVersion\":\"finding-evidence/v1\","
                + "\"coverage\":{\"complete\":false,\"reason\":\"METHOD_PATH_ONLY\"},"
                + "\"finding\":{\"evidence\":[{"
                + "\"kind\":\"SINK\",\"logicalId\":\"sink.Type.execute()V\"}]}}");
        when(repository.findFirstByVulnerabilityIdOrderByIdDesc(eq(5L)))
                .thenReturn(Optional.of(evidence));

        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(5L);
        AuditEvidenceContext context = new AuditEvidenceContextService(repository, new ObjectMapper())
                .load(vulnerability);

        assertTrue(context.isAvailable());
        assertFalse(context.isEvidenceComplete());
        assertEquals("finding-evidence/v1", context.getSchemaVersion());
        assertTrue(context.getDegradationReason().contains("METHOD_PATH_ONLY"));
    }

    @Test
    void exposesSourceProvenanceAndSinkSlotsToAiContext() {
        FindingEvidence evidence = new FindingEvidence();
        evidence.setId(12L);
        evidence.setVulnerabilityId(6L);
        evidence.setAnalysisRunId("run-java-deep");
        evidence.setEngine("JAVA_DEEP");
        evidence.setProofStatus("PROVEN");
        evidence.setEvidenceJson("{"
                + "\"schemaVersion\":\"finding-evidence/v1\","
                + "\"coverage\":{\"complete\":false,\"reason\":\"METHOD_PATH_ONLY\"},"
                + "\"finding\":{\"evidence\":["
                + "{\"sequence\":0,\"kind\":\"dataflow_source\",\"role\":\"SOURCE\","
                + "\"attributes\":{\"sourceKind\":\"HTTP_REQUEST_PARAMETER\","
                + "\"provenance\":\"SERVLET_API_CALL\",\"trustBoundary\":\"HTTP_REQUEST\"}},"
                + "{\"sequence\":1,\"kind\":\"dataflow_sink\",\"role\":\"SINK\","
                + "\"attributes\":{\"criticalSlots\":[\"argument:0\"],"
                + "\"securityContext\":\"COMMAND_EXECUTION\"}}]}}");
        when(repository.findFirstByVulnerabilityIdOrderByIdDesc(eq(6L)))
                .thenReturn(Optional.of(evidence));

        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(6L);
        AuditEvidenceContext context = new AuditEvidenceContextService(repository, new ObjectMapper())
                .load(vulnerability);

        assertTrue(context.getFormattedEvidence().contains("sourceKind=HTTP_REQUEST_PARAMETER"));
        assertTrue(context.getFormattedEvidence().contains("provenance=SERVLET_API_CALL"));
        assertTrue(context.getFormattedEvidence().contains("trustBoundary=HTTP_REQUEST"));
        assertTrue(context.getFormattedEvidence().contains("criticalSlots=[\"argument:0\"]"));
        assertTrue(context.getFormattedEvidence().contains("securityContext=COMMAND_EXECUTION"));
    }

    @Test
    void retainsGoEvidenceMethodReferencesForSourceCodeExtraction() {
        FindingEvidence evidence = new FindingEvidence();
        evidence.setId(13L);
        evidence.setVulnerabilityId(7L);
        evidence.setAnalysisRunId("run-go-deep");
        evidence.setEngine("GO_DEEP");
        evidence.setProofStatus("CANDIDATE");
        evidence.setEvidenceJson("{"
                + "\"schemaVersion\":\"finding-evidence/v1\","
                + "\"coverage\":{\"complete\":false,\"reason\":\"GO_VALUE_FLOW_PARTIAL\"},"
                + "\"finding\":{\"evidence\":["
                + "{\"sequence\":1,\"kind\":\"TAINT_SOURCE\",\"role\":\"SOURCE\","
                + "\"logicalId\":\"go:example.com/audit#Handlerfunc(input string)\","
                + "\"file\":\"handler.go\",\"line\":3,\"methodName\":\"Handler\"},"
                + "{\"sequence\":2,\"kind\":\"TAINT_SINK\",\"role\":\"SINK\","
                + "\"logicalId\":\"go:example.com/audit#runQueryfunc(query string)\","
                + "\"file\":\"handler.go\",\"line\":7,\"methodName\":\"runQuery\"}]}}");
        when(repository.findFirstByVulnerabilityIdOrderByIdDesc(eq(7L)))
                .thenReturn(Optional.of(evidence));

        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(7L);
        AuditEvidenceContext context = new AuditEvidenceContextService(repository, new ObjectMapper())
                .load(vulnerability);

        assertTrue(context.isAvailable());
        assertFalse(context.isEvidenceComplete());
        assertTrue(context.getDegradationReason().contains("GO_VALUE_FLOW_PARTIAL"));
        assertEquals(2, context.safeRelatedMethods().size());
        assertEquals("handler.go", context.safeRelatedMethods().get(0).getFile());
        assertEquals("go:example.com/audit#runQueryfunc(query string)",
                context.safeRelatedMethods().get(1).getLogicalSignature());
    }

    /**
     * TODO-194：携带私有方法可达性证明的证据视为完备（守门放行否定结论），
     * 证明四事实渲染进模型可见的 formattedEvidence——即使 coverage 未标 complete
     * （防御性兜底：证明本身即完备性声明）。
     */
    @Test
    void reachabilityProofCarryingEvidenceIsComplete() {
        FindingEvidence evidence = new FindingEvidence();
        evidence.setId(11L);
        evidence.setVulnerabilityId(8L);
        evidence.setAnalysisRunId("run-proof");
        evidence.setEngine("INTERNAL_FAST");
        evidence.setProofStatus("NOT_REACHABLE");
        evidence.setEvidenceJson("{"
                + "\"schemaVersion\":\"finding-evidence/v1\","
                + "\"coverage\":{\"complete\":false,\"reason\":\"METHOD_PATH_ONLY\"},"
                + "\"finding\":{"
                + "\"reachabilityProof\":{"
                + "\"kind\":\"PRIVATE_METHOD_NO_CALLERS\","
                + "\"method\":\"org.foo.util.l.c(Ljava/lang/String;)\","
                + "\"declaredIn\":\"org.foo.util.l\","
                + "\"modifiers\":\"private static\","
                + "\"inClassCallSites\":0,\"inClassInEdges\":0,"
                + "\"crossClassInEdges\":0,\"reflectionInEdges\":0},"
                + "\"evidence\":[{"
                + "\"sequence\":1,\"kind\":\"SOURCE\",\"role\":\"SOURCE\","
                + "\"logicalId\":\"org.foo.util.l.c(Ljava/lang/String;)\"}]}}");
        when(repository.findFirstByVulnerabilityIdOrderByIdDesc(eq(8L)))
                .thenReturn(Optional.of(evidence));

        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setId(8L);
        vulnerability.setProofStatus("NOT_REACHABLE");
        AuditEvidenceContext context = new AuditEvidenceContextService(repository, new ObjectMapper())
                .load(vulnerability);

        assertTrue(context.isAvailable());
        assertTrue(context.isEvidenceComplete(), "携带可达性证明 → 证据完备，守门放行否定结论");
        assertTrue(context.getFormattedEvidence().contains("reachabilityProof: kind=PRIVATE_METHOD_NO_CALLERS"),
                "证明摘要应渲染进模型可见证据: " + context.getFormattedEvidence());
        assertTrue(context.getFormattedEvidence().contains("crossClassInEdges=0"));
    }
}
