package com.codeaudit.code_audit_backend.audit.ai.evidence;

import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import static org.junit.jupiter.api.Assertions.*;

class SourceEvidenceRequirementTest {
    private final byte[] bytes = "class Orders { void load() { String text = \"订单😀\"; } void unrelated() {} }"
            .getBytes(StandardCharsets.UTF_8);

    @Test
    void javaWorkerMetadataCannotRelabelAnotherMethodAsTheRequiredEntryBody() {
        String source = new String(bytes, StandardCharsets.UTF_8); int start = source.indexOf("void unrelated");
        SourceMethodBoundary forged = new SourceMethodBoundary(); forged.setContractVersion(2); forged.setFile("Orders.java");
        forged.setMethodName("load"); forged.setSourceSha256(SourceEvidenceBundle.sha256(bytes));
        forged.setParser("javaparser"); forged.setParserVersion("fixture/1"); forged.setParseStatus("PARSED"); forged.setBodyState("BODY_PRESENT");
        forged.setByteStart(source.substring(0, start).getBytes(StandardCharsets.UTF_8).length);
        forged.setByteEndExclusive(source.substring(0, source.lastIndexOf('}')).trim().getBytes(StandardCharsets.UTF_8).length);
        SourceEvidenceBundle resolved = SourceMethodResolver.resolve("artifact", "Orders.java", bytes, "load", 1, 1000,
                java.util.Collections.singletonList(forged));
        assertTrue(resolved.getContent().startsWith("void load()"));
        assertFalse(requirement(resolved).coveredBy(method("unrelated")));
    }

    @Test
    void legacyJavaTabBomCrLfAndRecordMethodsProduceAccurateUtf16Targets() {
        String method = "void load() { String text = \"订单😀\"; }";
        String source = "\uFEFFrecord Orders(int id) {\r\n\t" + method + " void other() {}\r\n}";
        SourceEvidenceBundle evidence = SourceMethodResolver.resolve("artifact", "Orders.java", source.getBytes(StandardCharsets.UTF_8), "load", 2, 1000);
        assertEquals("METHOD_COMPLETE", evidence.getExtent()); assertEquals(method, evidence.getContent());
        assertEquals(2, evidence.getDeliveredRange().getStartLine()); assertEquals(2, evidence.getDeliveredRange().getStartColumn());
        assertTrue(requirement(evidence).coveredBy(evidence));
    }

    @Test
    void correctMethodCoversTargetButSameLineUnrelatedMethodDoesNot() {
        SourceEvidenceBundle load = method("load");
        SourceEvidenceRequirement requirement = requirement(load);
        assertTrue(requirement.coveredBy(load));
        assertFalse(requirement.coveredBy(method("unrelated")));
        assertEquals(load.getDeliveredRange().getStartLine(), method("unrelated").getDeliveredRange().getStartLine());
    }

    @Test
    void fullFileCanCoverRequiredMethodWithoutPretendingTheFileIsOnlyThatMethod() {
        SourceEvidenceBundle full = SourceEvidenceBundle.fromSource("artifact", "Orders.java", bytes, 1, 1, Integer.MAX_VALUE, 1000);
        assertEquals("FILE_COMPLETE", full.getExtent());
        assertTrue(requirement(method("load")).coveredBy(full));
        assertTrue(requirement(method("unrelated")).coveredBy(full));
    }

    @Test
    void clippingWindowsMissingSourceAndChangedHashCannotCoverTarget() {
        SourceEvidenceBundle source = method("load");
        SourceEvidenceRequirement requirement = requirement(source);
        source.limitContent(4); assertFalse(requirement.coveredBy(source));
        source = method("load"); source.setExtent("WINDOW"); assertFalse(requirement.coveredBy(source));
        source = method("load"); source.setSourceSha256("different"); assertFalse(requirement.coveredBy(source));
        source = method("load"); source.setFile("Different.java"); assertFalse(requirement.coveredBy(source));
        source = method("load"); source.setDeliveredRange(null); assertFalse(requirement.coveredBy(source));
        assertFalse(requirement.coveredBy(null));
    }

    @Test
    void unresolvedInvalidOrInvertedTargetsFailClosed() {
        SourceEvidenceBundle source = method("load");
        SourceEvidenceRequirement requirement = requirement(source);
        requirement.setResolution("UNRESOLVED"); assertFalse(requirement.coveredBy(source));
        requirement.setResolution("RESOLVED"); requirement.setVersion("future"); assertFalse(requirement.coveredBy(source));
        requirement.setVersion(SourceEvidenceRequirement.VERSION); requirement.setRequiredRange(new SourceEvidenceBundle.Range(1, 9, 1, 2));
        assertFalse(requirement.coveredBy(source));
        requirement.setRequiredRange(new SourceEvidenceBundle.Range(0, 1, 1, 4)); assertFalse(requirement.coveredBy(source));
    }

    @Test
    void exactDeclarationRangeCanUseAnUntruncatedWindowButMethodsAndHistoricalTargetsCannot() {
        byte[] declaration = "preamble\nclass Order { Long id; }\ntrailer".getBytes(StandardCharsets.UTF_8);
        SourceEvidenceBundle window = SourceEvidenceBundle.fromSource("artifact", "Order.java", declaration, 2, 1, 2, 1000);
        assertEquals("WINDOW", window.getExtent());
        SourceEvidenceRequirement target = new SourceEvidenceRequirement(); target.setFile("Order.java");
        target.setSourceSha256(window.getSourceSha256()); target.setRequiredRange(window.getExtractedRange()); target.setResolution("RESOLVED");
        assertFalse(target.coveredBy(window)); target.setRangeKind("DECLARATION"); assertTrue(target.coveredBy(window));
        target.setMethodName("load"); assertFalse(target.coveredBy(window)); target.setMethodName(null);
        target.setVersion("claim-source-requirement/1"); assertFalse(target.coveredBy(window));
        target.setRangeKind(null); assertTrue(target.coveredBy(SourceEvidenceBundle.fromSource("artifact", "Order.java", declaration, 1, 1, Integer.MAX_VALUE, 1000)));
        target.setVersion(SourceEvidenceRequirement.VERSION); target.setRangeKind("DECLARATION");
        SourceEvidenceBundle wrongRange = SourceEvidenceBundle.fromSource("artifact", "Order.java", declaration, 3, 1, 3, 1000);
        assertFalse(target.coveredBy(wrongRange)); window.limitContent(5); assertFalse(target.coveredBy(window));
    }

    private SourceEvidenceBundle method(String name) {
        return SourceMethodResolver.resolve("artifact", "Orders.java", bytes, name, 1, 1000);
    }

    private SourceEvidenceRequirement requirement(SourceEvidenceBundle source) {
        SourceEvidenceRequirement requirement = new SourceEvidenceRequirement();
        requirement.setTargetId("load"); requirement.setFile(source.getFile());
        requirement.setSourceSha256(source.getSourceSha256()); requirement.setRequiredRange(source.getResolvedMethodRange());
        requirement.setResolution("RESOLVED"); return requirement;
    }
}
