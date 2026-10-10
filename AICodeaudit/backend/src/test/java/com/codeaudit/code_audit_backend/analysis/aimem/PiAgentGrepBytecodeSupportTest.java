package com.codeaudit.code_audit_backend.analysis.aimem;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * grep over archive targets must stay useful for compiled bytecode: class
 * members match constant-pool strings with :const[i]: indexes, binary assets
 * never produce mojibake hits, and text members keep the line-based contract.
 */
class PiAgentGrepBytecodeSupportTest {

    @TempDir
    Path tempDir;

    @Test
    void classMembersMatchConstantPoolStringsWithConstIndexes() throws Exception {
        byte[] classBytes = syntheticClass("java/lang/Runtime", "getRuntime",
                "select * from users where name = ?", "GrepFixture");
        Path artifact = tempDir.resolve("artifact");
        Files.createDirectories(artifact);
        Path zip = artifact.resolve("delivery.zip");
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(zip))) {
            put(out, "BOOT-INF/lib/inner.jar",
                    zipBytes("BOOT-INF/classes/com/acme/GrepFixture.class", classBytes));
            put(out, "static/logo.png", fakePng());
            put(out, "src/Plain.java", "class Plain { String q = \"x\"; }\n");
        }

        PiAgentTools tools = new PiAgentTools(artifact, PiSkillCatalog.load(null), 4000, 20);
        String method = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"getRuntime\",\"path\":\"/target\"}");
        assertTrue(method.contains(
                "delivery.zip!/BOOT-INF/lib/inner.jar!/BOOT-INF/classes/com/acme/GrepFixture.class:const["),
                method);
        assertFalse(method.contains("\ufffd"), method);

        String classRef = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"java/lang/Runtime\",\"path\":\"/target\"}");
        assertTrue(classRef.contains("GrepFixture.class:const["), classRef);

        String sql = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"select \\\\* from\",\"path\":\"/target\"}");
        assertTrue(sql.contains("select * from users where name = ?"), sql);

        String sourceSyntax = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"Runtime\\\\.getRuntime\",\"path\":\"/target\"}");
        assertTrue(sourceSyntax.contains("(no matches)"), sourceSyntax);

        String textHit = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"class Plain\",\"path\":\"/target\"}");
        assertTrue(textHit.contains("delivery.zip!/src/Plain.java:1:"), textHit);
    }

    @Test
    void binaryMembersAreSkippedWithoutBreakingCoverageBookkeeping() throws Exception {
        Path artifact = tempDir.resolve("artifact");
        Files.createDirectories(artifact);
        Path zip = artifact.resolve("delivery.zip");
        byte[] disguisedBinary = new byte[]{'n', 'e', 'e', 'd', 'l', 'e', 0, 't', 'e', 'x', 't'};
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(zip))) {
            put(out, "config/app.yml", disguisedBinary);
            put(out, "src/Real.java", "class Real {}\n");
        }

        PiAgentTools tools = new PiAgentTools(artifact, PiSkillCatalog.load(null), 4000, 20);
        String grep = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"needle\",\"path\":\"/target\"}");
        assertTrue(grep.contains("(no matches)"), grep);

        String inventory = tools.execute(PiAgentTools.FIND, "{\"path\":\"/target\"}");
        assertTrue(inventory.contains("delivery.zip!/config/app.yml"), inventory);

        // The binary skip itself must not surface as coverage debt: after the
        // full reviewable set is read, a submission carries no archive-* debts.
        // (Full COMPLETE would additionally require the 8-pass audit_pass
        // protocol, which is orthogonal to the grep binary-skip behavior.)
        tools.execute(PiAgentTools.READ, "{\"path\":\"/target/delivery.zip!/config/app.yml\"}");
        tools.execute(PiAgentTools.READ, "{\"path\":\"/target/delivery.zip!/src/Real.java\"}");
        tools.setFinalTurn(true);
        String accepted = tools.execute(PiAgentTools.SUBMIT,
                "{\"findings\":[],\"auditSummary\":" + completeSummary() + "}");
        assertTrue(accepted.startsWith("accepted"), accepted);
        List<?> unresolved = (List<?>) tools.auditSummary().get("unresolved");
        for (Object item : unresolved) {
            String id = item instanceof Map ? String.valueOf(((Map<?, ?>) item).get("id")) : "";
            assertFalse(id.startsWith("archive-"),
                    "binary skip must not create archive debt: " + unresolved);
        }
    }

    @Test
    void realCompiledClassIsSearchableWhenJavacAvailable() throws Exception {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        Assumptions.assumeTrue(compiler != null, "system java compiler unavailable");

        String source = "public class Real {\n"
                + "    String query = \"select * from users where name = ?\";\n"
                + "    void run() throws Exception {\n"
                + "        Runtime.getRuntime().exec(\"calc\");\n"
                + "    }\n"
                + "}\n";
        Path src = tempDir.resolve("Real.java");
        Files.write(src, source.getBytes(StandardCharsets.UTF_8));
        Path classes = tempDir.resolve("classes");
        Files.createDirectories(classes);
        assertEquals(0, compiler.run(null, null, null,
                "-d", classes.toString(), src.toString()), "javac fixture must compile");
        byte[] realClass = Files.readAllBytes(classes.resolve("Real.class"));

        Path artifact = tempDir.resolve("artifact");
        Files.createDirectories(artifact);
        Path zip = artifact.resolve("delivery.zip");
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(zip))) {
            put(out, "BOOT-INF/lib/app.jar",
                    zipBytes("com/acme/Real.class", realClass));
        }

        PiAgentTools tools = new PiAgentTools(artifact, PiSkillCatalog.load(null), 4000, 20);
        String method = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"getRuntime\",\"path\":\"/target\"}");
        assertTrue(method.contains(
                "delivery.zip!/BOOT-INF/lib/app.jar!/com/acme/Real.class:const["), method);
        assertFalse(method.contains("\ufffd"), method);

        String classRef = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"java/lang/Runtime\",\"path\":\"/target\"}");
        assertTrue(classRef.contains("com/acme/Real.class:const["), classRef);

        String sql = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"select \\\\* from\",\"path\":\"/target\"}");
        assertTrue(sql.contains("select * from users where name = ?"), sql);

        String sourceSyntax = tools.execute(PiAgentTools.GREP,
                "{\"pattern\":\"Runtime\\\\.getRuntime\",\"path\":\"/target\"}");
        assertTrue(sourceSyntax.contains("(no matches)"), sourceSyntax);
    }

    /** Minimal constant pool the extractor accepts: magic, version, tag-1 entries only. */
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
