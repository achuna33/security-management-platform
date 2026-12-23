package com.codeaudit.code_audit_backend.utils.archive;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 钉死：后端两个模块的主代码里，读压缩包一律走统一口径——流式读取带 {@link ZipEntryCharsets#ZIP_ENTRY_NAMES}，
 * 随机读取走 {@link ArchiveJars#open} / {@link ArchiveZips#open}。JDK 的读取器遇到非 UTF-8 的文件名会抛异常，
 * 一个裸的 {@code new ZipInputStream(in)} 就足以让含中文名的制品整包扫描失败。
 */
class ArchiveReadersGuardTest {

    /** 允许直接 new {@code JarFile} 的文件：工厂本身，以及读应用自身运行 jar 取版本信息的那一处。 */
    private static final List<String> MAY_OPEN_JAR_FILE =
            Arrays.asList("ArchiveJars.java", "SystemVersionServiceImpl.java");
    /** 允许直接 new {@code ZipFile} 的文件：工厂本身。 */
    private static final List<String> MAY_OPEN_ZIP_FILE = Collections.singletonList("ArchiveZips.java");

    private static final Pattern NEW_JAR_FILE = Pattern.compile("\\bnew\\s+(?:java\\.util\\.jar\\.)?JarFile\\s*\\(");
    private static final Pattern NEW_ZIP_FILE = Pattern.compile("\\bnew\\s+(?:java\\.util\\.zip\\.)?ZipFile\\s*\\(");
    private static final Pattern NEW_ZIP_INPUT_STREAM =
            Pattern.compile("\\bnew\\s+(?:java\\.util\\.zip\\.)?ZipInputStream\\s*\\(");
    private static final Pattern NEW_JAR_INPUT_STREAM =
            Pattern.compile("\\bnew\\s+(?:java\\.util\\.jar\\.)?JarInputStream\\s*\\(");

    @Test
    void everyZipReaderUsesTheSharedCharsetOrFactory() throws IOException {
        List<String> violations = new ArrayList<>();
        int scanned = 0;
        for (Path root : mainSourceRoots()) {
            try (Stream<Path> files = Files.walk(root)) {
                for (Path file : files.filter(p -> p.toString().endsWith(".java"))
                        .sorted().collect(Collectors.toList())) {
                    scanned++;
                    violations.addAll(violationsIn(file.getFileName().toString(),
                            new String(Files.readAllBytes(file), StandardCharsets.UTF_8),
                            root.relativize(file).toString()));
                }
            }
        }
        assertTrue(scanned > 100, "expected to scan the backend sources, got " + scanned + " files");
        assertTrue(violations.isEmpty(), "读压缩包要走统一口径（流式带 ZIP_ENTRY_NAMES，随机读取走 ArchiveJars / "
                + "ArchiveZips 工厂），以下位置直接 new 了 JDK 读取器：\n" + String.join("\n", violations));
    }

    /** 守卫自己得判得准：否则上面那条断言为空也可能只是因为守卫什么都没查出来。 */
    @Test
    void theGuardRecognisesViolationsAndAllowedForms() {
        assertEquals(1, violationsIn("SomeService.java",
                "try (ZipInputStream in = new ZipInputStream(input)) {", "SomeService.java").size());
        assertEquals(1, violationsIn("SomeService.java",
                "try (ZipInputStream in = new java.util.zip.ZipInputStream(input, StandardCharsets.UTF_8)) {",
                "SomeService.java").size());
        assertEquals(1, violationsIn("SomeService.java", "try (ZipFile zip = new ZipFile(file)) {",
                "SomeService.java").size());
        assertEquals(1, violationsIn("SomeService.java", "try (JarFile jar = new JarFile(file.toFile())) {",
                "SomeService.java").size());
        assertEquals(1, violationsIn("SomeService.java", "ZipFile zip = new ZipFile(file, otherCharset);",
                "SomeService.java").size());

        assertTrue(violationsIn("SomeService.java",
                "try (ZipInputStream in = new ZipInputStream(input, ZIP_ENTRY_NAMES)) {",
                "SomeService.java").isEmpty());
        assertTrue(violationsIn("SomeService.java", "ZipFile zip = ArchiveZips.open(file);",
                "SomeService.java").isEmpty());
        assertTrue(violationsIn("SomeService.java", "ZipFile jar = ArchiveJars.open(file.toFile());",
                "SomeService.java").isEmpty());
        // 注释、字符串、Javadoc 里的写法不算
        assertTrue(violationsIn("SomeService.java", String.join("\n",
                "// new ZipFile(file)",
                "/* new JarFile(file) */",
                "/** {@code new ZipInputStream(in)} */",
                "String example = \"new ZipFile(file, charset)\";",
                "char quote = '\"';",
                "String trailing = \"a\\\"b\"; ZipFile zip = ArchiveZips.open(file);"),
                "SomeService.java").isEmpty());
        // 白名单只对对应的那个文件、那种读取器生效
        assertTrue(violationsIn("ArchiveJars.java", "JarFile jar = new JarFile(path);",
                "ArchiveJars.java").isEmpty());
        assertEquals(1, violationsIn("ArchiveJars.java", "ZipFile zip = new ZipFile(path, charset);",
                "ArchiveJars.java").size());
        assertTrue(violationsIn("ArchiveZips.java", "ZipFile zip = new ZipFile(path, charset);",
                "ArchiveZips.java").isEmpty());
        assertEquals(1, violationsIn("ArchiveZips.java", "JarFile jar = new JarFile(path);",
                "ArchiveZips.java").size());
        assertEquals(1, violationsIn("ArchiveZips.java", "ZipInputStream in = new ZipInputStream(input);",
                "ArchiveZips.java").size());
    }

    private static List<String> violationsIn(String name, String source, String shown) {
        String code = codeOnly(source);
        List<String> found = new ArrayList<>();
        if (!MAY_OPEN_JAR_FILE.contains(name)) {
            found.addAll(report(code, NEW_JAR_FILE, shown, "new JarFile(…) → ArchiveJars.open(…)"));
        }
        if (!MAY_OPEN_ZIP_FILE.contains(name)) {
            found.addAll(report(code, NEW_ZIP_FILE, shown, "new ZipFile(…) → ArchiveZips.open(…)"));
        }
        found.addAll(report(code, NEW_JAR_INPUT_STREAM, shown, "new JarInputStream(…) 不在本项目口径内"));
        Matcher streams = NEW_ZIP_INPUT_STREAM.matcher(code);
        while (streams.find()) {
            int open = code.indexOf('(', streams.start());
            String arguments = code.substring(open + 1, matchingClose(code, open));
            if (!arguments.contains("ZIP_ENTRY_NAMES")) {
                found.add(describe(code, streams.start(), shown, "new ZipInputStream(in, ZIP_ENTRY_NAMES)"));
            }
        }
        return found;
    }

    private static List<String> report(String code, Pattern pattern, String file, String fix) {
        List<String> found = new ArrayList<>();
        Matcher matcher = pattern.matcher(code);
        while (matcher.find()) {
            found.add(describe(code, matcher.start(), file, fix));
        }
        return found;
    }

    private static String describe(String code, int index, String file, String fix) {
        int line = 1;
        for (int i = 0; i < index; i++) {
            if (code.charAt(i) == '\n') {
                line++;
            }
        }
        return "  " + file + ":" + line + "  应为 " + fix;
    }

    private static int matchingClose(String code, int open) {
        int depth = 0;
        for (int i = open; i < code.length(); i++) {
            char c = code.charAt(i);
            if (c == '(') {
                depth++;
            } else if (c == ')' && --depth == 0) {
                return i;
            }
        }
        throw new IllegalStateException("unbalanced parentheses");
    }

    /** 把注释、字符串、字符字面量替换成等长空白，只留代码；保留换行以便报出行号。 */
    private static String codeOnly(String source) {
        char[] out = source.toCharArray();
        String state = "code";
        int i = 0;
        while (i < out.length) {
            char c = out[i];
            char next = i + 1 < out.length ? out[i + 1] : '\0';
            switch (state) {
                case "code":
                    if (c == '/' && next == '/') {
                        state = "line";
                        out[i++] = ' ';
                        out[i++] = ' ';
                    } else if (c == '/' && next == '*') {
                        state = "block";
                        out[i++] = ' ';
                        out[i++] = ' ';
                    } else if (c == '"') {
                        state = "string";
                        out[i++] = ' ';
                    } else if (c == '\'') {
                        state = "char";
                        out[i++] = ' ';
                    } else {
                        i++;
                    }
                    break;
                case "line":
                    if (c == '\n') {
                        state = "code";
                    } else {
                        out[i] = ' ';
                    }
                    i++;
                    break;
                case "block":
                    if (c == '*' && next == '/') {
                        state = "code";
                        out[i++] = ' ';
                        out[i++] = ' ';
                    } else {
                        if (c != '\n') {
                            out[i] = ' ';
                        }
                        i++;
                    }
                    break;
                default:
                    boolean closing = (state.equals("string") && c == '"') || (state.equals("char") && c == '\'');
                    if (c == '\\') {
                        out[i++] = ' ';
                        if (i < out.length) {
                            out[i++] = ' ';
                        }
                    } else if (closing) {
                        state = "code";
                        out[i++] = ' ';
                    } else {
                        if (c != '\n') {
                            out[i] = ' ';
                        }
                        i++;
                    }
                    break;
            }
        }
        return new String(out);
    }

    /** 本模块（backend-scan-orch）与 backend 的主代码根目录；surefire 的工作目录是模块根。 */
    private static List<Path> mainSourceRoots() {
        List<Path> roots = new ArrayList<>();
        roots.add(ownSourceRoot());
        Path backend = Paths.get("..", "backend", "src", "main", "java").normalize();
        if (Files.isDirectory(backend)) {
            roots.add(backend);
        }
        return roots;
    }

    private static Path ownSourceRoot() {
        return Paths.get("src", "main", "java");
    }
}