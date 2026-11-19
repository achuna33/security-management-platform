package com.codeaudit.code_audit_backend.audit.ai.evidence;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class AuditRunContextTest {
    @Test
    void fingerprintIgnoresAttemptOwnershipButInvalidatesSemanticInputs() {
        AuditRunContext context = context();
        String fingerprint = context.fingerprint();
        context.setOwnerId(20L);
        context.setPlanId(9L);
        assertEquals(fingerprint, context.fingerprint());
        context.setPromptDigest("different prompt");
        assertNotEquals(fingerprint, context.fingerprint());
    }

    @Test
    void unknownModelRevisionDisablesCrossTaskReuseAndMissingContextIsRejected() {
        AuditRunContext context = context();
        assertFalse(context.permitsCrossTaskReuse());
        context.setModelRevision("unknown");
        assertFalse(context.permitsCrossTaskReuse());
        context.setModelRevision("revision-1");
        assertTrue(context.permitsCrossTaskReuse());
        context.setSnapshotId(null);
        assertThrows(IllegalArgumentException.class, context::fingerprint);
    }

    private AuditRunContext context() {
        AuditRunContext context = new AuditRunContext();
        context.setProjectId(1L);
        context.setOwnerKind("ENTRY_PATROL");
        context.setOwnerId(1L);
        context.setSnapshotId(1L);
        context.setArtifactRef("artifact.zip");
        context.setArtifactSha256("artifact-sha");
        context.setInventoryVersion("inventory/2");
        context.setExtractorVersion("extractor/2");
        context.setFactsDigest("facts-sha");
        context.setPolicyDigest("policy-sha");
        context.setConfigDigest("config-sha");
        context.setModelFingerprint("provider/model/params");
        context.setPromptDigest("prompt-sha");
        context.setSkillDigest("skill-sha");
        context.setToolsetDigest("tools-sha");
        context.setEvaluationMode("mock");
        return context;
    }
}
