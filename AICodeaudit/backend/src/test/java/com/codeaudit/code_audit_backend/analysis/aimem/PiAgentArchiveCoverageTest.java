package com.codeaudit.code_audit_backend.analysis.aimem;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Real archive fixtures for the Pi Agent inventory/read coverage gate. */
class PiAgentArchiveCoverageTest {

    @TempDir
    Path tempDir;

    @Test
    void outerContainersAreExcludedButNestedFirstPartySourcesAreReviewable() throws Exception {
        Path artifact = tempDir.resolve("artifact");
        Files.createDirectories(artifact);
        byte[] plugin = zipBytes("plugin/FirstParty.java", "class FirstParty { String value = \"user\"; }\n");
        Path war = artifact.resolve("app.war");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(war))) {
            put(zip, "WEB-INF/classes/demo/Controller.java", "class Controller { void run() {} }\n");
            put(zip, "WEB-INF/lib/first-party-plugin.jar", plugin);
            put(zip, "static/logo.png", "not source");
        }

        PiAgentTools tools = new PiAgentTools(artifact, PiSkillCatalog.load(null), 4000, 20);
        String inventory = tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        assertTrue(inventory.contains("/target/app.war"), inventory);
        assertTrue(inventory.contains("app.war!/WEB-INF/classes/demo/Controller.java"), inventory);
        assertTrue(inventory.contains("app.war!/WEB-INF/lib/first-party-plugin.jar!/plugin/FirstParty.java"), inventory);

        String controller = tools.execute(PiAgentTools.READ,
                "{\"path\":\"/target/app.war!/WEB-INF/classes/demo/Controller.java\"}");
        String pluginSource = tools.execute(PiAgentTools.READ,
                "{\"path\":\"/target/app.war!/WEB-INF/lib/first-party-plugin.jar!/plugin/FirstParty.java\"}");
        assertTrue(controller.contains("class Controller"), controller);
        assertTrue(pluginSource.contains("class FirstParty"), pluginSource);

        tools.setFinalTurn(true);
        String accepted = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + completeSummary() + "}");
        assertTrue(accepted.startsWith("accepted"), accepted);
        Map<?, ?> summary = tools.auditSummary();
        Map<?, ?> inventorySummary = (Map<?, ?>) summary.get("inventory");
        assertEquals(3, ((Number) inventorySummary.get("filesSkipped")).intValue(), summary.toString());
        List<?> exclusions = (List<?>) summary.get("exclusions");
        assertTrue(containsPath(exclusions, "app.war"), exclusions.toString());
        assertTrue(containsPath(exclusions, "app.war!/WEB-INF/lib/first-party-plugin.jar"), exclusions.toString());
    }

    @Test
    void corruptNestedArchiveCreatesSpecificPartialDebt() throws Exception {
        Path artifact = tempDir.resolve("artifact");
        Files.createDirectories(artifact);
        Path war = artifact.resolve("broken.war");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(war))) {
            put(zip, "A.java", "class A {}\n");
            put(zip, "WEB-INF/lib/broken.jar", "this is not a zip stream");
        }

        PiAgentTools tools = new PiAgentTools(artifact, PiSkillCatalog.load(null), 4000, 20);
        String inventory = tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        assertTrue(inventory.contains("broken.war!/WEB-INF/lib/broken.jar"), inventory);
        String source = tools.execute(PiAgentTools.READ,
                "{\"path\":\"/target/broken.war!/A.java\"}");
        assertTrue(source.contains("class A"), source);

        tools.setFinalTurn(true);
        String accepted = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + completeSummary() + "}");
        assertTrue(accepted.startsWith("accepted"), accepted);
        assertEquals("PARTIAL", tools.auditSummary().get("status"), tools.auditSummary().toString());
        List<?> unresolved = (List<?>) tools.auditSummary().get("unresolved");
        assertTrue(containsIdPrefix(unresolved, "archive-invalid-"), unresolved.toString());
    }

    @Test
    void nestedArchiveDepthLimitIsReportedAsDebt() throws Exception {
        byte[] nested = zipBytes("level-5/Leaf.java", "class Leaf {}\n");
        for (int i = 4; i >= 1; i--) {
            nested = zipBytes("level-" + i + ".jar", nested);
        }
        Path artifact = tempDir.resolve("artifact");
        Files.createDirectories(artifact);
        Path war = artifact.resolve("deep.war");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(war))) {
            put(zip, "WEB-INF/lib/level-0.jar", nested);
        }

        PiAgentTools tools = new PiAgentTools(artifact, PiSkillCatalog.load(null), 4000, 20);
        tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        tools.setFinalTurn(true);
        String accepted = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + completeSummary() + "}");
        assertTrue(accepted.startsWith("accepted"), accepted);
        assertEquals("PARTIAL", tools.auditSummary().get("status"), tools.auditSummary().toString());
        List<?> unresolved = (List<?>) tools.auditSummary().get("unresolved");
        assertTrue(containsIdPrefix(unresolved, "archive-depth-"), unresolved.toString());
    }

    @Test
    void unknownCompressedNestedEntryOverReadLimitCreatesArchiveSizeDebt() throws Exception {
        Path artifact = tempDir.resolve("artifact");
        Files.createDirectories(artifact);

        // Do not set the uncompressed size on this DEFLATED entry.  The local
        // header therefore uses a data descriptor and ZipInputStream exposes
        // getSize() == -1 until the entry has been consumed.  The payload is
        // intentionally just over PiAgentTools' 16 MiB bounded read limit,
        // while remaining small on disk because it compresses well.
        byte[] source = new byte[16 * 1024 * 1024 + 1];
        byte[] prefix = "class UnknownSize {\n".getBytes(StandardCharsets.UTF_8);
        System.arraycopy(prefix, 0, source, 0, prefix.length);
        Arrays.fill(source, prefix.length, source.length, (byte) 'A');
        byte[] nested = zipBytesUnknownSize("src/UnknownSize.java", source);
        assertEquals(-1L, firstEntrySize(nested), "fixture must have an unknown local entry size");

        Path war = artifact.resolve("unknown-size.war");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(war))) {
            put(zip, "WEB-INF/lib/unknown-size.jar", nested);
        }

        PiAgentTools tools = new PiAgentTools(artifact, PiSkillCatalog.load(null), 4000, 20);
        String grep = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"UnknownSize\",\"path\":\"/target\"}");
        assertTrue(grep.contains("UnknownSize.java"), grep);

        tools.setFinalTurn(true);
        String accepted = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + completeSummary() + "}");
        assertTrue(accepted.startsWith("accepted"), accepted);
        assertEquals("PARTIAL", tools.auditSummary().get("status"), tools.auditSummary().toString());
        List<?> unresolved = (List<?>) tools.auditSummary().get("unresolved");
        assertTrue(containsIdPrefix(unresolved, "archive-size-"), unresolved.toString());
    }

    private static boolean containsPath(List<?> values, String expected) {
        for (Object value : values) {
            if (value instanceof Map && expected.equals(String.valueOf(((Map<?, ?>) value).get("path")))) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsIdPrefix(List<?> values, String prefix) {
        for (Object value : values) {
            if (value instanceof Map && String.valueOf(((Map<?, ?>) value).get("id")).startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static byte[] zipBytes(String name, String content) throws Exception {
        return zipBytes(name, content.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] zipBytes(String name, byte[] content) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
            put(zip, name, content);
        }
        return bytes.toByteArray();
    }

    private static byte[] zipBytesUnknownSize(String name, byte[] content) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
            ZipEntry entry = new ZipEntry(name);
            entry.setMethod(ZipEntry.DEFLATED);
            zip.putNextEntry(entry);
            zip.write(content);
            zip.closeEntry();
        }
        return bytes.toByteArray();
    }

    private static long firstEntrySize(byte[] archive) throws Exception {
        try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(archive))) {
            ZipEntry entry = zip.getNextEntry();
            return entry == null ? -2L : entry.getSize();
        }
    }

    private static void put(ZipOutputStream zip, String name, String content) throws Exception {
        put(zip, name, content.getBytes(StandardCharsets.UTF_8));
    }

    private static void put(ZipOutputStream zip, String name, byte[] content) throws Exception {
        zip.putNextEntry(new ZipEntry(name));
        zip.write(content);
        zip.closeEntry();
    }

    private static String completeSummary() {
        return "{\"status\":\"COMPLETE\",\"inventory\":{"+
                "\"filesDiscovered\":0,\"filesReviewed\":0,\"filesPartial\":0,"
                + "\"filesSkipped\":0,\"filesUnread\":0,\"artifactsDiscovered\":0,\"services\":0},"
                + "\"coverage\":{\"entriesDiscovered\":0,\"entriesReviewed\":0,\"callablesReviewed\":0,"
                + "\"branchesDiscovered\":0,\"branchesReviewed\":0,\"sinksDiscovered\":0,"
                + "\"sinksReviewed\":0,\"callersReconciled\":0},\"unresolved\":[],"
                + "\"exclusions\":[],\"limitations\":[],\"reviewPasses\":[]}";
    }
}
