package com.codeaudit.code_audit_backend.analysis.aimem;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The per-scan walk replay cache must be invisible: replayed walks produce
 * byte-identical grep output, keep debt bookkeeping stable, and degrade to a
 * full walk when disabled or overwhelmed.
 */
class PiAgentWalkCacheTest {

    @TempDir
    Path tempDir;

    @Test
    void repeatedGrepsReplayIdenticalOutput() throws Exception {
        PiAgentTools tools = new PiAgentTools(artifactWithMixedMembers(), PiSkillCatalog.load(null),
                4000, 20);
        String first = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"needle|getRuntime|select\",\"path\":\"/target\"}");
        String second = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"needle|getRuntime|select\",\"path\":\"/target\"}");
        assertTrue(first.contains(":const["), first);
        assertTrue(first.contains("Plain.java:1:"), first);
        assertEquals(stripMarkers(first), stripMarkers(second));
    }

    @Test
    void findThenGrepRefillsCacheWithContentAndStaysStable() throws Exception {
        PiAgentTools tools = new PiAgentTools(artifactWithMixedMembers(), PiSkillCatalog.load(null),
                4000, 20);
        tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        // First grep cannot replay the content-less find fill; it re-fills
        // with content, and the second grep replays it.
        String first = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"needle\",\"path\":\"/target\"}");
        String second = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"needle\",\"path\":\"/target\"}");
        assertTrue(first.contains("Plain.java"), first);
        assertEquals(stripMarkers(first), stripMarkers(second));
    }

    @Test
    void corruptedNestedArchiveDebtIsRecordedOnceAcrossReplays() throws Exception {
        Path artifact = tempDir.resolve("artifact");
        Files.createDirectories(artifact);
        Path zip = artifact.resolve("broken.zip");
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(zip))) {
            put(out, "src/A.java", "class A { String s = \"needle\"; }\n");
            put(out, "WEB-INF/lib/broken.jar", "this is not a zip stream");
        }
        PiAgentTools tools = new PiAgentTools(artifact, PiSkillCatalog.load(null), 4000, 20);
        String first = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"needle\",\"path\":\"/target\"}");
        String second = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"needle\",\"path\":\"/target\"}");
        assertEquals(stripMarkers(first), stripMarkers(second));

        tools.setFinalTurn(true);
        String accepted = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + completeSummary() + "}");
        assertTrue(accepted.startsWith("accepted"), accepted);
        assertEquals("PARTIAL", tools.auditSummary().get("status"), tools.auditSummary().toString());
        int invalidDebts = 0;
        for (Object item : (List<?>) tools.auditSummary().get("unresolved")) {
            String id = item instanceof Map ? String.valueOf(((Map<?, ?>) item).get("id")) : "";
            if (id.startsWith("archive-")) {
                invalidDebts++;
            }
        }
        assertEquals(1, invalidDebts, tools.auditSummary().toString());
    }

    @Test
    void zeroBudgetFallsBackToFullWalksWithIdenticalOutput() throws Exception {
        PiAgentTools tools = new PiAgentTools(artifactWithMixedMembers(), PiSkillCatalog.load(null),
                4000, 20, 0L);
        String first = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"needle\",\"path\":\"/target\"}");
        String second = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"needle\",\"path\":\"/target\"}");
        assertEquals(stripMarkers(first), stripMarkers(second));
    }

    @Test
    void uncachedLargeMembersReplayIdentically() throws Exception {
        Path artifact = tempDir.resolve("artifact");
        Files.createDirectories(artifact);
        Path zip = artifact.resolve("delivery.zip");
        StringBuilder big = new StringBuilder();
        big.append("class Big { String s = \"needle\";\n");
        for (int i = 0; i < 20000; i++) {
            big.append("    int filler").append(i).append(" = ").append(i).append(";\n");
        }
        big.append("}\n");
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(zip))) {
            put(out, "src/Big.txt", big.toString());
            put(out, "src/Small.txt", "small needle\n");
        }
        PiAgentTools tools = new PiAgentTools(artifact, PiSkillCatalog.load(null), 4000, 20);
        String first = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"needle\",\"path\":\"/target\"}");
        String second = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"needle\",\"path\":\"/target\"}");
        assertTrue(first.indexOf("Big.txt") >= 0 && first.indexOf("Small.txt") >= 0, first);
        assertEquals(stripMarkers(first), stripMarkers(second));
    }

    /** zip -> jar -> class, plus text and binary members. */
    private Path artifactWithMixedMembers() throws Exception {
        byte[] classBytes = syntheticClass("java/lang/Runtime", "getRuntime", "needle-constant");
        Path artifact = tempDir.resolve("artifact");
        Files.createDirectories(artifact);
        Path zip = artifact.resolve("delivery.zip");
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(zip))) {
            put(out, "BOOT-INF/lib/inner.jar",
                    zipBytes("BOOT-INF/classes/com/acme/Foo.class", classBytes));
            put(out, "static/logo.png", fakePng());
            put(out, "src/Plain.java", "class Plain { String q = \"needle\"; }\n");
        }
        return artifact;
    }

    /** Drop the per-call receipt marker that only exists on the first line. */
    private static String stripMarkers(String output) {
        int newline = output.indexOf('\n');
        if (newline < 0) {
            return output.replaceAll("\\s*(\\[)?receiptId=[^]]*\\]?", "");
        }
        String head = output.substring(0, newline).replaceAll("\\s*(\\[)?receiptId=[^]]*\\]?", "");
        return head + output.substring(newline);
    }

    private static byte[] syntheticClass(String... constants) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        DataOutputStream data = new DataOutputStream(out);
        data.writeInt(0xCAFEBABE);
        data.writeShort(0);
        data.writeShort(52);
        data.writeShort(constants.length + 1);
        for (String value : constants) {
            byte[] utf = value.getBytes(StandardCharsets.UTF_8);
            data.writeByte(1);
            data.writeShort(utf.length);
            data.write(utf);
        }
        data.flush();
        return out.toByteArray();
    }

    private static byte[] fakePng() {
        return new byte[]{(byte) 0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n',
                0, 0, 0, 0x0D, 'I', 'H', 'D', 'R'};
    }

    private static byte[] zipBytes(String name, byte[] content) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
            put(zip, name, content);
        }
        return bytes.toByteArray();
    }

    private static void put(ZipOutputStream zip, String name, byte[] content) throws Exception {
        zip.putNextEntry(new ZipEntry(name));
        zip.write(content);
        zip.closeEntry();
    }

    private static void put(ZipOutputStream zip, String name, String content) throws Exception {
        put(zip, name, content.getBytes(StandardCharsets.UTF_8));
    }

    private static String completeSummary() {
        return "{\"status\":\"COMPLETE\",\"inventory\":{"
                + "\"filesDiscovered\":0,\"filesReviewed\":0,\"filesPartial\":0,"
                + "\"filesSkipped\":0,\"filesUnread\":0,\"artifactsDiscovered\":0,\"services\":0},"
                + "\"coverage\":{\"entriesDiscovered\":0,\"entriesReviewed\":0,\"callablesReviewed\":0,"
                + "\"branchesDiscovered\":0,\"branchesReviewed\":0,\"sinksDiscovered\":0,"
                + "\"sinksReviewed\":0,\"callersReconciled\":0},\"unresolved\":[],"
                + "\"exclusions\":[],\"limitations\":[],\"reviewPasses\":[]}";
    }
}
