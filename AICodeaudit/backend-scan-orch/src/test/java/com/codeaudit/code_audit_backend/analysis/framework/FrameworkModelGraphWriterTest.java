package com.codeaudit.code_audit_backend.analysis.framework;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FrameworkModelGraphWriterTest {

    @Test
    void edgeParamsCarryModelIdentity() {
        JavaFrameworkModelPackService service = new JavaFrameworkModelPackService();
        FrameworkModelPack pack = service.getPack();
        FrameworkModelEntry sink = null;
        for (FrameworkModelEntry entry : pack.getEntries()) {
            if ("sink".equalsIgnoreCase(entry.getKind())) {
                sink = entry;
                break;
            }
        }
        Map<String, Object> params = FrameworkModelGraphWriter.edgeParams(7L, pack, sink);
        assertEquals(7L, params.get("projectId"));
        assertEquals("java-framework-models", params.get("modelId"));
        assertEquals("1.1.0", params.get("modelVersion"));
        assertTrue(String.valueOf(params.get("reason")).startsWith("framework-model:"));
        assertEquals("exec", FrameworkModelGraphWriter.signatureNeedle(
                "java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;"));
    }

    @Test
    void persistIsNoopWithoutDriver() {
        FrameworkModelGraphWriter writer = new FrameworkModelGraphWriter(
                new JavaFrameworkModelPackService(), null);
        assertEquals(0, writer.persist(1L));
    }
}
