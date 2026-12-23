package com.codeaudit.javaanalysisworker.cli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CLI 端到端：内置默认规则包 + 临时源码目录 → 报告文件落盘 + 退出码语义。
 */
class ScanCliTest {

    @TempDir
    Path tempDir;

    @Test
    void runsScanWithBundledDefaultRulePackAndWritesReports() throws Exception {
        Path sourceDir = tempDir.resolve("src");
        Files.createDirectories(sourceDir);
        Files.write(sourceDir.resolve("Demo.java"), Arrays.asList(
                "class Demo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String cmd = request.getParameter(\"cmd\");",
                "    Runtime.getRuntime().exec(cmd);",
                "  }",
                "}"), StandardCharsets.UTF_8);
        Path safeDir = tempDir.resolve("safe");
        Files.createDirectories(safeDir);
        Files.write(safeDir.resolve("Safe.java"), Arrays.asList(
                "class Safe {",
                "  String greet(String name) {",
                "    return \"hello \" + name;",
                "  }",
                "}"), StandardCharsets.UTF_8);

        String outPrefix = tempDir.resolve("report").toString();
        int exitCode = ScanCli.run(new String[] {
                "--cli", "--source", tempDir.toString(), "--out", outPrefix, "--format", "both" });

        Path jsonReport = Paths.get(outPrefix + ".json");
        Path mdReport = Paths.get(outPrefix + ".md");
        assertTrue(Files.exists(jsonReport), "JSON 报告应生成: " + jsonReport);
        assertTrue(Files.exists(mdReport), "Markdown 报告应生成: " + mdReport);

        String markdown = new String(Files.readAllBytes(mdReport), StandardCharsets.UTF_8);
        assertTrue(markdown.contains("AICodeaudit Java 扫描报告"), "Markdown 应含标题");
        assertTrue(markdown.contains("Runtime") || markdown.contains("exec"),
                "命令注入样例应出现在报告中:\n" + markdown);

        // 内置规则包的每个模式都要能被引擎加载（曾有一条规则的 source 正则被按逗号切碎，带 4 条 INVALID_RULE_PATTERN）
        String json = new String(Files.readAllBytes(jsonReport), StandardCharsets.UTF_8);
        assertFalse(json.contains("INVALID_RULE_PATTERN"), "内置规则包不应有无法编译的模式");

        // 有发现 → 退出码 1（扫描器惯例）
        assertEquals(1, exitCode);
    }

    @Test
    void missingSourceArgumentFailsFast() {
        int exitCode = ScanCli.run(new String[] {"--cli"});
        assertEquals(2, exitCode);
    }

    @Test
    void nonexistentSourcePathFailsFast() {
        int exitCode = ScanCli.run(new String[] {
                "--cli", "--source", tempDir.resolve("no-such-dir").toString() });
        assertEquals(2, exitCode);
    }
}
