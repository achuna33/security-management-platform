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

    private static void put(ZipOutputStream zip, String name, String content) throws Exception {
        zip.putNextEntry(new ZipEntry(name));
        zip.write(content.getBytes(StandardCharsets.UTF_8));
        zip.closeEntry();
    }
}
