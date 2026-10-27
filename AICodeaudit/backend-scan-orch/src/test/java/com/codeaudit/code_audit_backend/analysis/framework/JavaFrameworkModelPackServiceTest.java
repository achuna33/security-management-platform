package com.codeaudit.code_audit_backend.analysis.framework;

import com.codeaudit.code_audit_backend.audit.cpg.CPGEdge;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JavaFrameworkModelPackServiceTest {

    @Test
    void classpathPackIsHealthyAndContainsRequiredKinds() {
        JavaFrameworkModelPackService service = new JavaFrameworkModelPackService();
        assertTrue(service.enabledAndHealthy(), service.healthCheck().getReason());
        FrameworkModelPack pack = service.getPack();
        assertEquals("java-framework-models", pack.getModelId());
        assertEquals("1.5.0", pack.getVersion());
        assertEquals("java", pack.getLanguage());
        assertTrue(pack.hasKind("source"));
        assertTrue(pack.hasKind("sink"));
        assertTrue(pack.hasKind("propagator"));
        assertTrue(pack.hasKind("sanitizer"));
    }

    @Test
    void disabledPackDoesNotAdvertiseHealth() {
        JavaFrameworkModelPackService service = JavaFrameworkModelPackService.disabled();
        assertFalse(service.enabledAndHealthy());
        assertTrue(service.syntheticCalls("Caller.m", "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;")
                .isEmpty());
    }

    @Test
    void syntheticCallCarriesModelIdentity() {
        JavaFrameworkModelPackService service = new JavaFrameworkModelPackService();
        List<CPGEdge> edges = service.syntheticCalls(
                "com.example.Job.run",
                "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;");
        assertEquals(1, edges.size());
        CPGEdge edge = edges.get(0);
        assertTrue(edge.isSynthetic());
        assertEquals(CPGEdge.EdgeType.CALLS, edge.getType());
        assertEquals("java-framework-models", edge.getModelId());
        assertEquals("1.5.0", edge.getModelVersion());
        assertEquals(Double.valueOf(0.7d), edge.getConfidence());
        assertTrue(edge.getReason().startsWith("framework-model:"));
    }

    @Test
    void sourceEntriesWithMarkersCoversAllSourceKindsAndSupersetOfBuiltin() {
        JavaFrameworkModelPackService service = new JavaFrameworkModelPackService();
        java.util.List<FrameworkModelEntry> entries = service.sourceEntriesWithMarkers();
        org.junit.jupiter.api.Assertions.assertFalse(entries.isEmpty());
        java.util.Set<String> kinds = new java.util.HashSet<String>();
        for (FrameworkModelEntry entry : entries) {
            kinds.add(entry.getSourceKind());
            org.junit.jupiter.api.Assertions.assertFalse(entry.getMarkers().isEmpty());
        }
        // 覆盖内置标记的全部入口档（包为超集，SourceClassifier 回落不改变判定）
        org.junit.jupiter.api.Assertions.assertTrue(kinds.contains("MQ"));
        org.junit.jupiter.api.Assertions.assertTrue(kinds.contains("RPC"));
        org.junit.jupiter.api.Assertions.assertTrue(kinds.contains("SCHEDULED"));
        org.junit.jupiter.api.Assertions.assertTrue(kinds.contains("DESERIALIZATION"));
        org.junit.jupiter.api.Assertions.assertTrue(kinds.contains("WEB_REQUEST"));
        java.util.Set<String> ids = new java.util.HashSet<String>();
        java.util.Set<String> entryKinds = new java.util.HashSet<String>();
        for (FrameworkModelEntry entry : service.getPack().getEntries()) {
            ids.add(entry.getId());
            entryKinds.add(entry.getKind());
        }
        org.junit.jupiter.api.Assertions.assertTrue(ids.contains("jpa-post-load"));
        org.junit.jupiter.api.Assertions.assertTrue(ids.contains("jpa-entity-manager-native-query"));
        org.junit.jupiter.api.Assertions.assertTrue(ids.contains("hibernate-session-sql-query"));
        org.junit.jupiter.api.Assertions.assertTrue(ids.contains("spring-security-authentication-principal"));
        org.junit.jupiter.api.Assertions.assertTrue(ids.contains("spring-security-html-escape"));
        org.junit.jupiter.api.Assertions.assertTrue(entryKinds.contains("source"));
        org.junit.jupiter.api.Assertions.assertTrue(entryKinds.contains("sink"));
        org.junit.jupiter.api.Assertions.assertTrue(entryKinds.contains("sanitizer"));
    }

    @Test
    void sourceEntriesEmptyWhenPackDisabled() {
        org.junit.jupiter.api.Assertions.assertTrue(
                JavaFrameworkModelPackService.disabled().sourceEntriesWithMarkers().isEmpty());
    }
}
