package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext;
import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;

class ArchiveSourceIdentityTest {
    @TempDir Path directory;

    @Test
    void identityMatchesActualOpenedArchiveAndIsUnavailableAfterClose() throws Exception {
        Path archive = archive("source.zip", "original");
        ProjectArchiveSession session = ProjectArchiveSession.open(directory.toString(), "source.zip", null);
        ArchiveSourceIdentity identity = session.verifySourceIdentity();
        assertEquals(archive.toString(), identity.getArtifactRef());
        assertEquals(SourceEvidenceBundle.sha256(Files.readAllBytes(archive)), identity.getArtifactSha256());
        assertEquals(identity.getArtifactSha256(), identity.getEffectiveSha256());
        assertEquals(identity.fingerprint(), session.verifySourceIdentity().fingerprint());
        session.close();
        assertThrows(java.io.IOException.class, session::verifySourceIdentity);
    }

    @Test
    void sameUuidContentReplacementInvalidatesAnAlreadyOpenedSession() throws Exception {
        archive("source.zip", "original");
        try (ProjectArchiveSession session = ProjectArchiveSession.open(directory.toString(), "source.zip", null)) {
            session.verifySourceIdentity();
            archive("source.zip", "changed");
            assertThrows(java.io.IOException.class, session::verifySourceIdentity);
        }
    }

    @Test
    void sameBytesOnAnotherInodeDoNotRebindAnExistingZipHandle() throws Exception {
        Path archive = archive("source.zip", "original");
        try (ProjectArchiveSession session = ProjectArchiveSession.open(directory.toString(), "source.zip", null)) {
            Path replacement = directory.resolve("replacement.zip");
            Files.copy(archive, replacement);
            Files.setLastModifiedTime(replacement, Files.getLastModifiedTime(archive));
            Files.move(replacement, archive, StandardCopyOption.REPLACE_EXISTING);
            assertThrows(java.io.IOException.class, session::verifySourceIdentity);
        }
    }

    @Test
    void snapshotIdentityRetainsExplicitProjectFactsAndVersionBinding() throws Exception {
        Path archive = archive("source.zip", "original");
        AuditRunContext context = context(archive);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            assertEquals(Long.valueOf(7), session.getBoundProjectId());
            assertEquals(Long.valueOf(3), session.getBoundSnapshotId());
            assertEquals(context.getFactsDigest(), session.getBoundFactsDigest());
            assertEquals(context.getInventoryVersion(), session.getBoundInventoryVersion());
            assertEquals(context.getExtractorVersion(), session.getBoundExtractorVersion());
        }
    }

    @Test
    void mismatchedSnapshotDigestAndSymlinkNeverAcquireSourceIdentity() throws Exception {
        Path archive = archive("source.zip", "original");
        AuditRunContext context = context(archive); context.setArtifactSha256("wrong");
        assertThrows(java.io.IOException.class, () -> ProjectArchiveSession.openSnapshot(context, null));
        Files.createSymbolicLink(directory.resolve("alias.zip"), archive);
        try (ProjectArchiveSession session = ProjectArchiveSession.open(directory.toString(), "alias.zip", null)) {
            assertThrows(java.io.IOException.class, session::verifySourceIdentity);
        }
    }

    @Test
    void convertedArchiveBindsBothOriginalBytesAndTheEffectiveZip() throws Exception {
        Path original = directory.resolve("original.rar"); Files.write(original, "original bytes".getBytes(StandardCharsets.UTF_8));
        Path effective = archive("effective.zip", "expanded");
        com.codeaudit.code_audit_backend.utils.archive.ArchiveReadHandle handle =
                new com.codeaudit.code_audit_backend.utils.archive.ArchiveReadHandle(original, effective,
                        com.codeaudit.code_audit_backend.utils.archive.ArchiveFormat.RAR,
                        com.codeaudit.code_audit_backend.utils.archive.ArchiveFormat.ZIP, null);
        ArchiveSourceIdentity identity = ArchiveSourceIdentity.capture(handle, ArchiveSourceIdentity.captureFile(original));
        assertNotEquals(identity.getArtifactSha256(), identity.getEffectiveSha256());
        identity.verify(); archive("effective.zip", "different expansion");
        assertThrows(java.io.IOException.class, identity::verify);
        ArchiveSourceIdentity another = ArchiveSourceIdentity.capture(handle, ArchiveSourceIdentity.captureFile(original));
        Files.write(original, "changed original".getBytes(StandardCharsets.UTF_8));
        assertThrows(java.io.IOException.class, another::verify);
    }

    private Path archive(String name, String content) throws Exception {
        Path archive = directory.resolve(name);
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(archive))) {
            output.putNextEntry(new ZipEntry("Orders.java"));
            output.write(content.getBytes(StandardCharsets.UTF_8)); output.closeEntry();
        }
        return archive;
    }

    private AuditRunContext context(Path archive) throws Exception {
        AuditRunContext context = new AuditRunContext();
        context.setProjectId(7L); context.setSnapshotId(3L); context.setOwnerId(1L); context.setOwnerKind("TEST");
        context.setArtifactRef(archive.toString()); context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(archive)));
        context.setInventoryVersion("entry-variant/2"); context.setExtractorVersion("source-and-worker/2");
        context.setFactsDigest("facts"); context.setPolicyDigest("policy"); context.setConfigDigest("config");
        context.setModelFingerprint("model"); context.setPromptDigest("prompt"); context.setSkillDigest("skill");
        context.setToolsetDigest("tools"); context.setEvaluationMode("TEST");
        return context;
    }
}
