package com.codeaudit.code_audit_backend.analysis.aimem;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle;

class AiMemSourceInventoryTest {

    @TempDir
    Path tempDir;

    @Test
    void prefersWarConfigAndJspOverVendorJavascript() throws Exception {
        Path war = tempDir.resolve("im-client.war");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(war))) {
            put(zip, "WEB-INF/classes/static/js/jquery-3.4.1.min.js", "/* jquery vendor */");
            put(zip, "WEB-INF/classes/static/app_js/im-common.js", "function sendMsg(){}");
            put(zip, "WEB-INF/web.xml", "<web-app><filter-name>SecureFilter</filter-name></web-app>");
            put(zip, "WEB-INF/jsp/encryptDecrypt.jsp", "<% String token = request.getParameter(\"token\"); %>");
            put(zip, "WEB-INF/classes/application.properties", "server.port=8080");
        }
        List<AiMemSourceInventory.SourceSnippet> snippets = AiMemSourceInventory.read(war, 3, 1200);
        assertEquals(3, snippets.size());
        assertEquals("WEB-INF/web.xml", snippets.get(0).getPath());
        assertEquals("WEB-INF/classes/application.properties", snippets.get(1).getPath());
        assertEquals("WEB-INF/jsp/encryptDecrypt.jsp", snippets.get(2).getPath());
        for (AiMemSourceInventory.SourceSnippet snippet : snippets) {
            assertFalse(snippet.getPath().contains("jquery"), snippet.getPath());
        }
    }

    @Test
    void scoresAuthControllersAboveStaticJs() {
        assertTrue(AiMemSourceInventory.score("WEB-INF/classes/com/demo/SecureFilter.class")
                > AiMemSourceInventory.score("WEB-INF/classes/static/app_js/im-common.js"));
        assertTrue(AiMemSourceInventory.isLowValue("WEB-INF/classes/static/js/jquery.min.js"));
    }

    @Test
    void sourceReceiptMatchesFullOriginalBytesAndDoesNotIncludeDisplayMarkers() throws Exception {
        String text = "allow(用户, 😀);\r\nreturn true;\n";
        Files.write(tempDir.resolve("policy.ts"), text.getBytes(StandardCharsets.UTF_8));
        AiMemSourceInventory.SourceSnippet snippet = AiMemSourceInventory.read(tempDir, 1, 1000).get(0);
        SourceEvidenceBundle source = snippet.getSourceEvidence();
        assertNotNull(source);
        assertEquals(text, source.getContent());
        assertEquals("FILE_COMPLETE", source.getExtent());
        assertEquals(SourceEvidenceBundle.sha256(text.getBytes(StandardCharsets.UTF_8)), source.getSourceSha256());
        source.setContent("mutated");
        assertEquals(text, snippet.getSourceEvidence().getContent());
    }

    @Test
    void characterWindowKeepsWholeUnicodeCharactersAndFullFileDigest() throws Exception {
        String text = "abcd😀efgh\n";
        Files.write(tempDir.resolve("policy.py"), text.getBytes(StandardCharsets.UTF_8));
        AiMemSourceInventory.SourceSnippet snippet = AiMemSourceInventory.read(tempDir, 1, 5).get(0);
        SourceEvidenceBundle source = snippet.getSourceEvidence();
        assertNotNull(source);
        assertEquals("abcd", source.getContent());
        assertEquals("WINDOW", source.getExtent());
        assertTrue(source.isTruncated());
        assertEquals(5, source.getDeliveredRange().getEndColumnExclusive());
        assertEquals("abcd\n/* truncated */", snippet.getContent());
        assertEquals(SourceEvidenceBundle.sha256(text.getBytes(StandardCharsets.UTF_8)), source.getSourceSha256());
    }

    @Test
    void byteTruncatedSourceHasNoWholeFileDigestReceipt() throws Exception {
        byte[] bytes = new byte[2000];
        java.util.Arrays.fill(bytes, (byte) 'a');
        Files.write(tempDir.resolve("large.go"), bytes);
        AiMemSourceInventory.SourceSnippet snippet = AiMemSourceInventory.read(tempDir, 1, 30).get(0);
        assertTrue(snippet.isTruncated());
        assertNull(snippet.getSourceEvidence());
    }

    @Test
    void invalidUtf8RemainsAnUnverifiedDisplayInsteadOfAReceipt() throws Exception {
        Files.write(tempDir.resolve("invalid.php"), new byte[]{'a', (byte) 0xc3, (byte) 0x28});
        AiMemSourceInventory.SourceSnippet snippet = AiMemSourceInventory.read(tempDir, 1, 1000).get(0);
        assertNull(snippet.getSourceEvidence());
    }

    @Test
    void bytecodePreviewCannotBecomeOriginalSourceEvidence() throws Exception {
        java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
        java.io.DataOutputStream output = new java.io.DataOutputStream(bytes);
        output.writeInt(0xCAFEBABE); output.writeShort(0); output.writeShort(52); output.writeShort(2);
        output.writeByte(1); output.writeUTF("https://target.invalid/test"); output.flush();
        Files.write(tempDir.resolve("Controller.class"), bytes.toByteArray());
        List<AiMemSourceInventory.SourceSnippet> snippets = AiMemSourceInventory.read(tempDir, 1, 1000);
        assertEquals(1, snippets.size());
        for (AiMemSourceInventory.SourceSnippet snippet : snippets) assertNull(snippet.getSourceEvidence());
    }

    @Test
    void nestedArchiveReceiptRetainsEntryPathAndOriginalBytes() throws Exception {
        java.io.ByteArrayOutputStream nestedBytes = new java.io.ByteArrayOutputStream();
        try (ZipOutputStream nested = new ZipOutputStream(nestedBytes)) {
            put(nested, "app/policy.py", "allow(用户)\r\n");
        }
        Path archive = tempDir.resolve("project.zip");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(archive))) {
            zip.putNextEntry(new ZipEntry("lib/app.jar"));
            zip.write(nestedBytes.toByteArray()); zip.closeEntry();
        }
        AiMemSourceInventory.SourceSnippet snippet = AiMemSourceInventory.read(archive, 1, 1000).get(0);
        assertEquals("lib/app.jar!/app/policy.py", snippet.getSourceEvidence().getFile());
        assertEquals(archive.toAbsolutePath().normalize().toString(), snippet.getSourceEvidence().getArtifactRef());
        assertEquals("allow(用户)\r\n", snippet.getSourceEvidence().getContent());
    }

    private static void put(ZipOutputStream zip, String name, String content) throws Exception {
        zip.putNextEntry(new ZipEntry(name));
        zip.write(content.getBytes(StandardCharsets.UTF_8));
        zip.closeEntry();
    }
}
