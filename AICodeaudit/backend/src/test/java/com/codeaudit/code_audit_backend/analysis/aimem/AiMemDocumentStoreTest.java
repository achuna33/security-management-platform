package com.codeaudit.code_audit_backend.analysis.aimem;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.web.MockMultipartFile;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import java.io.ByteArrayOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AiMemDocumentStoreTest {

    @TempDir
    Path tempDir;

    @Test
    void overrideWinsThenResetRestoresBuiltin() throws Exception {
        AiMemDocumentStore store = new AiMemDocumentStore();
        store.setDocumentDirForTest(tempDir.toString());
        String builtin = store.get("security-audit").getContent();
        assertTrue(builtin.contains("submit_findings"));
        store.save("security-audit", "---\nname: security-audit\ndescription: custom desc\n---\n# custom\n");
        AiMemDocumentStore.DocumentView overridden = store.get("security-audit");
        assertTrue(overridden.isOverridden());
        assertTrue(overridden.getContent().contains("# custom"));
        assertEquals("custom desc", overridden.getDescription());
        store.reset("security-audit");
        assertFalse(store.get("security-audit").isOverridden());
        assertTrue(store.get("security-audit").getContent().contains("submit_findings"));
    }

    @Test
    void importZipRejectsPathTraversalAndUnknownEntries() throws Exception {
        AiMemDocumentStore store = new AiMemDocumentStore();
        store.setDocumentDirForTest(tempDir.toString());
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        ZipOutputStream zip = new ZipOutputStream(buffer);
        zip.putNextEntry(new ZipEntry("../evil.md"));
        zip.write("nope".getBytes(StandardCharsets.UTF_8));
        zip.closeEntry();
        zip.close();
        MockMultipartFile file = new MockMultipartFile("file", "bad.zip", "application/zip", buffer.toByteArray());
        assertThrows(IllegalArgumentException.class, () -> store.importZip(file, true));
    }

    @Test
    void importAndExportRoundTripPlaybook() throws Exception {
        AiMemDocumentStore store = new AiMemDocumentStore();
        store.setDocumentDirForTest(tempDir.toString());
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        ZipOutputStream zip = new ZipOutputStream(buffer);
        zip.putNextEntry(new ZipEntry("playbook.md"));
        zip.write("# imported playbook\n".getBytes(StandardCharsets.UTF_8));
        zip.closeEntry();
        zip.close();
        MockMultipartFile file = new MockMultipartFile("file", "docs.zip", "application/zip", buffer.toByteArray());
        assertEquals(1, store.importZip(file, true));
        assertTrue(store.get("playbook").getContent().contains("imported playbook"));
        byte[] exported = store.exportZip();
        assertTrue(exported.length > 100);
    }
}
