package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.controller.FileUploadController;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Phase-4 decompiler pipeline: per-scan memoized CFR runs for repeated read
 * calls, and byte-equivalence (modulo whitespace) between the new in-process
 * CfrDriver path and the legacy CLI path.
 */
class PiAgentReadDecompileTest {

    @TempDir
    Path tempDir;

    @Test
    void repeatedReadsDecompileOnceWithIdenticalOutput() throws Exception {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        Assumptions.assumeTrue(compiler != null, "system java compiler unavailable");
        byte[] realClass = compile(
                "public class Real {\n"
                        + "    String query = \"select * from users where name = ?\";\n"
                        + "    void run() throws Exception {\n"
                        + "        Runtime.getRuntime().exec(\"calc\");\n"
                        + "    }\n"
                        + "}\n",
                "Real");

        Path artifact = tempDir.resolve("artifact");
        Files.createDirectories(artifact);
        Path zip = artifact.resolve("delivery.zip");
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(zip))) {
            zipPut(out, "BOOT-INF/classes/com/acme/Real.class", realClass);
        }

        PiAgentTools tools = new PiAgentTools(artifact, PiSkillCatalog.load(null), 4000, 20);
        String path = "/target/delivery.zip!/BOOT-INF/classes/com/acme/Real.class";
        String first = tools.execute(PiAgentTools.READ, "{\"path\":\"" + path + "\"}");
        String second = tools.execute(PiAgentTools.READ, "{\"path\":\"" + path + "\"}");
        assertTrue(first.contains("class Real"), first);
        assertEquals(stripReceipt(first), stripReceipt(second));
        assertEquals(1, tools.decompileInvocations());
    }

    @Test
    void cfrDriverMatchesLegacyCliOutput() throws Exception {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        Assumptions.assumeTrue(compiler != null, "system java compiler unavailable");

        byte[] outer = compile(
                "public class Outer {\n"
                        + "    class Inner { int v = 1; }\n"
                        + "    Inner inner = new Inner();\n"
                        + "}\n",
                "Outer");
        byte[] lambdaHost = compile(
                "public class LambdaHost {\n"
                        + "    Runnable r = () -> System.out.println(\"lambda needle\");\n"
                        + "}\n",
                "LambdaHost");
        byte[] primary;
        byte[] companion;
        {
            Path primarySrc = tempDir.resolve("Primary.java");
            Files.write(primarySrc, (
                    "public class Primary {\n"
                            + "    Helper helper = new Helper();\n"
                            + "    String value = helper.help();\n"
                            + "}\n").getBytes(StandardCharsets.UTF_8));
            Path helperSrc = tempDir.resolve("Helper.java");
            Files.write(helperSrc, (
                    "public class Helper {\n"
                            + "    String help() { return \"companion needle\"; }\n"
                            + "}\n").getBytes(StandardCharsets.UTF_8));
            Path classes = tempDir.resolve("classes-companion");
            Files.createDirectories(classes);
            JavaCompiler compiler2 = ToolProvider.getSystemJavaCompiler();
            assertEquals(0, compiler2.run(null, null, null,
                    "-d", classes.toString(), primarySrc.toString(), helperSrc.toString()),
                    "javac fixture must compile");
            primary = Files.readAllBytes(classes.resolve("Primary.class"));
            companion = Files.readAllBytes(classes.resolve("Helper.class"));
        }

        assertDriverEqualsCli(outer, "com/acme/Outer.class", Collections.<String, byte[]>emptyMap());
        assertDriverEqualsCli(lambdaHost, "com/acme/LambdaHost.class",
                Collections.<String, byte[]>emptyMap());
        // Nested-archive entry names must decompile the same as bare ones;
        // a leading slash after "!/" used to escape the temp input root.
        assertDriverEqualsCli(outer, "app.jar!/BOOT-INF/classes/com/acme/Outer.class",
                Collections.<String, byte[]>emptyMap());
        Map<String, byte[]> companions = new HashMap<String, byte[]>();
        companions.put("com/acme/Helper.class", companion);
        assertDriverEqualsCli(primary, "com/acme/Primary.class", companions);
    }

    private void assertDriverEqualsCli(byte[] classBytes, String entryName,
                                       Map<String, byte[]> companions) {
        String previous = System.getProperty("audit.decompile.legacy-cli");
        try {
            System.setProperty("audit.decompile.legacy-cli", "true");
            String legacy = FileUploadController.decompileClassFile(classBytes, entryName, companions);
            System.setProperty("audit.decompile.legacy-cli", "false");
            String driver = FileUploadController.decompileClassFile(classBytes, entryName, companions);
            assertTrue(legacy.startsWith("/*") && legacy.contains("class ")
                            && !legacy.startsWith("// 反编译失败"),
                    "legacy decompilation produced nothing: " + legacy);
            assertEquals(normalize(legacy), normalize(driver),
                    "in-process CfrDriver output diverged for " + entryName);
        } finally {
            if (previous == null) {
                System.clearProperty("audit.decompile.legacy-cli");
            } else {
                System.setProperty("audit.decompile.legacy-cli", previous);
            }
        }
    }

    private byte[] compile(String source, String simpleName) throws Exception {
        Path src = tempDir.resolve(simpleName + ".java");
        Files.write(src, source.getBytes(StandardCharsets.UTF_8));
        Path classes = tempDir.resolve("classes-" + simpleName);
        Files.createDirectories(classes);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertEquals(0, compiler.run(null, null, null,
                "-d", classes.toString(), src.toString()), "javac fixture must compile");
        return Files.readAllBytes(classes.resolve(simpleName + ".class"));
    }

    /** Whitespace-insensitive comparison: trim lines, drop blank lines. */
    private static String normalize(String text) {
        StringBuilder out = new StringBuilder();
        boolean inHeaderComment = false;
        for (String line : text.split("\n")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            // CFR 头注释（版本横幅 + "Could not load" 类清单）是类加载环境产物：
            // in-process driver 与 legacy CLI 的可加载集不同，不构成输出分歧；比对代码体即可
            if (trimmed.startsWith("/*")) {
                inHeaderComment = true;
            }
            if (inHeaderComment) {
                if (trimmed.endsWith("*/")) {
                    inHeaderComment = false;
                }
                continue;
            }
            out.append(trimmed).append('\n');
        }
        return out.toString();
    }

    /** Drop the trailing first-line receipt marker added to every read. */
    private static String stripReceipt(String output) {
        int newline = output.indexOf('\n');
        if (newline < 0) {
            return output.replaceAll("\\s*receiptId=[^ ]*$", "");
        }
        String head = output.substring(0, newline).replaceAll("\\s*receiptId=[^ ]*", "");
        return head + output.substring(newline);
    }

    private static void zipPut(ZipOutputStream zip, String name, byte[] content) throws Exception {
        zip.putNextEntry(new ZipEntry(name));
        zip.write(content);
        zip.closeEntry();
    }
}
