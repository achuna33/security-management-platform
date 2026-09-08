package com.codeaudit.code_audit_backend.analysis.aimem;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 从制品中抽取给 LLM 的源码/配置摘录。WAR/JAR 按审计价值排序，避免 zip 顺序把
 * jquery 等静态资源塞满窗口，并优先收录 JSP、web.xml 与 WEB-INF/classes 字节码字符串。
 */
final class AiMemSourceInventory {

    private static final Set<String> EXTENSIONS = Collections.unmodifiableSet(new LinkedHashSet<String>(Arrays.asList(
            ".java", ".kt", ".groovy", ".xml", ".yml", ".yaml", ".properties",
            ".go", ".php", ".cs", ".js", ".ts", ".jsx", ".tsx", ".py",
            ".jsp", ".jspx", ".html", ".gradle", ".kts", ".conf", ".json", ".class")));

    private AiMemSourceInventory() {
    }

    static List<SourceSnippet> read(Path artifactPath, int maxFiles, int maxFileChars) throws IOException {
        if (artifactPath == null || !Files.exists(artifactPath)) {
            throw new IllegalArgumentException("AI 技能引擎制品不存在");
        }
        List<Candidate> candidates = new ArrayList<Candidate>();
        long maxBytes = Math.max(1024, (long) maxFileChars * 4);
        if (Files.isDirectory(artifactPath)) {
            walk(artifactPath, artifactPath, maxBytes, candidates, new int[]{0});
        } else {
            readZip(artifactPath, maxBytes, candidates);
        }
        Collections.sort(candidates, new Comparator<Candidate>() {
            @Override
            public int compare(Candidate left, Candidate right) {
                int byScore = Integer.compare(right.score, left.score);
                return byScore != 0 ? byScore : left.path.compareTo(right.path);
            }
        });
        int limit = Math.max(1, maxFiles);
        List<SourceSnippet> sources = new ArrayList<SourceSnippet>();
        for (int i = 0; i < candidates.size() && sources.size() < limit; i++) {
            Candidate candidate = candidates.get(i);
            add(sources, candidate.path, candidate.bytes, maxFileChars, candidate.classFile);
        }
        return sources;
    }

    private static void readZip(Path artifactPath, long maxBytes, List<Candidate> candidates) throws IOException {
        try (ZipFile zip = new ZipFile(artifactPath.toFile())) {
            java.util.Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory() || !matches(entry.getName()) || isLowValue(entry.getName())) {
                    continue;
                }
                if (entry.getSize() > maxBytes && !entry.getName().toLowerCase(Locale.ROOT).endsWith(".class")) {
                    continue;
                }
                try (InputStream input = zip.getInputStream(entry)) {
                    byte[] bytes = readLimited(input, maxBytes);
                    candidates.add(new Candidate(entry.getName(), bytes, score(entry.getName())));
                }
            }
        }
    }

    private static void walk(Path root, Path directory, long maxBytes, List<Candidate> candidates, int[] visited)
            throws IOException {
        if (visited[0] > 20000) {
            return;
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(directory)) {
            for (Path child : stream) {
                visited[0]++;
                String name = child.getFileName().toString();
                if (name.startsWith(".") || "node_modules".equals(name) || "target".equals(name)
                        || "dist".equals(name) || "vendor".equals(name)) {
                    continue;
                }
                if (Files.isDirectory(child)) {
                    walk(root, child, maxBytes, candidates, visited);
                    continue;
                }
                String relative = root.relativize(child).toString().replace('\\', '/');
                if (!matches(relative) || isLowValue(relative)) {
                    continue;
                }
                if (Files.size(child) > maxBytes && !relative.toLowerCase(Locale.ROOT).endsWith(".class")) {
                    continue;
                }
                candidates.add(new Candidate(relative, Files.readAllBytes(child), score(relative)));
            }
        }
    }

    private static void add(List<SourceSnippet> sources, String path, byte[] bytes, int maxFileChars,
                            boolean classFile) {
        String text = classFile ? classPreview(path, bytes) : new String(bytes, StandardCharsets.UTF_8);
        if (text == null || text.trim().isEmpty()) {
            return;
        }
        if (text.length() > maxFileChars) {
            text = text.substring(0, maxFileChars) + "\n/* truncated */";
        }
        sources.add(new SourceSnippet(path.replace('\\', '/'), text));
    }

    private static boolean matches(String path) {
        String lower = path.toLowerCase(Locale.ROOT);
        if (lower.contains("$") && lower.endsWith(".class")) {
            return false;
        }
        for (String ext : EXTENSIONS) {
            if (lower.endsWith(ext)) {
                return true;
            }
        }
        String name = lower.substring(lower.lastIndexOf('/') + 1);
        return "pom.xml".equals(name) || "web.xml".equals(name) || "application.yml".equals(name);
    }

    static boolean isLowValue(String path) {
        String lower = path.toLowerCase(Locale.ROOT);
        if (lower.contains("/web-inf/lib/") || lower.contains("/node_modules/") || lower.contains("/vendor/")) {
            return true;
        }
        if (lower.contains("jquery") || lower.contains(".min.js") || lower.endsWith("-min.js")) {
            return true;
        }
        if (lower.contains("fastclick") || lower.contains("webuploader") || lower.contains("autolinker")) {
            return true;
        }
        if (lower.contains("cryptojs") || lower.contains("weui") || lower.contains("/swipe.js")
                || lower.contains("foxibox") || lower.contains("panzoom")) {
            return true;
        }
        return false;
    }

    static int score(String path) {
        String lower = path.toLowerCase(Locale.ROOT).replace('\\', '/');
        String name = lower.substring(lower.lastIndexOf('/') + 1);
        if ("web.xml".equals(name)) {
            return 100;
        }
        if (name.startsWith("application") && (name.endsWith(".properties") || name.endsWith(".yml")
                || name.endsWith(".yaml"))) {
            return 98;
        }
        if ("pom.xml".equals(name)) {
            return 92;
        }
        if (containsAny(lower, "controller", "filter", "security", "oauth", "auth", "kms", "sign")) {
            return 90;
        }
        if (lower.contains("/web-inf/jsp/") || lower.endsWith(".jsp") || lower.endsWith(".jspx")) {
            return 84;
        }
        if (lower.endsWith(".class") && lower.contains("/web-inf/classes/")) {
            return 80;
        }
        if (name.startsWith("im-") && name.endsWith(".js")) {
            return 72;
        }
        if (lower.endsWith(".properties") || lower.endsWith(".xml") || lower.endsWith(".yml")) {
            return 68;
        }
        if (lower.endsWith(".java") || lower.endsWith(".php") || lower.endsWith(".go") || lower.endsWith(".py")) {
            return 66;
        }
        if (lower.endsWith(".js") || lower.endsWith(".ts")) {
            return 40;
        }
        return 30;
    }

    private static boolean containsAny(String lower, String... tokens) {
        for (String token : tokens) {
            if (lower.contains(token)) {
                return true;
            }
        }
        return false;
    }

    static byte[] readLimited(InputStream input, long maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        long total = 0;
        int read;
        while ((read = input.read(buffer)) >= 0) {
            total += read;
            if (total > maxBytes) {
                if (read > 0) {
                    int remain = (int) Math.max(0, maxBytes - (total - read));
                    if (remain > 0) {
                        out.write(buffer, 0, remain);
                    }
                }
                break;
            }
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }

    static String classPreview(String path, byte[] bytes) {
        List<String> strings = extractClassUtf8(bytes);
        if (strings.isEmpty()) {
            return "";
        }
        StringBuilder text = new StringBuilder();
        text.append("# bytecode strings from ").append(path).append('\n');
        for (int i = 0; i < strings.size(); i++) {
            text.append(strings.get(i)).append('\n');
            if (text.length() > 8000) {
                break;
            }
        }
        return text.toString();
    }

    static List<String> extractClassUtf8(byte[] bytes) {
        List<String> out = new ArrayList<String>();
        if (bytes == null || bytes.length < 10) {
            return out;
        }
        try {
            DataInputStream in = new DataInputStream(new java.io.ByteArrayInputStream(bytes));
            int magic = in.readInt();
            if (magic != 0xCAFEBABE) {
                return out;
            }
            in.readUnsignedShort();
            in.readUnsignedShort();
            int count = in.readUnsignedShort();
            for (int i = 1; i < count; i++) {
                int tag = in.readUnsignedByte();
                switch (tag) {
                    case 1:
                        int length = in.readUnsignedShort();
                        byte[] utf = new byte[length];
                        in.readFully(utf);
                        String value = new String(utf, StandardCharsets.UTF_8);
                        if (usefulClassString(value) && !out.contains(value)) {
                            out.add(value);
                        }
                        break;
                    case 3:
                    case 4:
                    case 9:
                    case 10:
                    case 11:
                    case 12:
                    case 18:
                        skipFully(in, 4);
                        break;
                    case 5:
                    case 6:
                        skipFully(in, 8);
                        i++;
                        break;
                    case 7:
                    case 8:
                    case 16:
                    case 19:
                    case 20:
                        skipFully(in, 2);
                        break;
                    case 15:
                        skipFully(in, 3);
                        break;
                    default:
                        return out;
                }
            }
        } catch (EOFException ignored) {
            return out;
        } catch (IOException ignored) {
            return out;
        }
        return out;
    }

    private static void skipFully(DataInputStream in, int n) throws IOException {
        int skipped = 0;
        while (skipped < n) {
            long step = in.skip(n - skipped);
            if (step <= 0) {
                if (in.read() < 0) {
                    throw new EOFException();
                }
                skipped++;
            } else {
                skipped += (int) step;
            }
        }
    }

    static boolean usefulClassString(String value) {
        if (value == null) {
            return false;
        }
        String trimmed = value.trim();
        if (trimmed.length() < 3 || trimmed.length() > 240) {
            return false;
        }
        if (trimmed.startsWith("(") || trimmed.startsWith("[")) {
            return false;
        }
        if (trimmed.startsWith("java/") || trimmed.startsWith("javax/") || trimmed.startsWith("sun/")
                || trimmed.startsWith("jdk/") || trimmed.startsWith("kotlin/")) {
            return false;
        }
        if (trimmed.startsWith("org/springframework/") || trimmed.startsWith("org/apache/")
                || trimmed.startsWith("org/slf4j/") || trimmed.startsWith("org/hibernate/")) {
            return false;
        }
        boolean interesting = trimmed.startsWith("/")
                || trimmed.contains("http")
                || trimmed.contains("sql")
                || trimmed.contains("SELECT")
                || trimmed.contains("password")
                || trimmed.contains("token")
                || trimmed.contains("Mapping")
                || trimmed.contains("Auth")
                || trimmed.contains("permit")
                || hasNonAscii(trimmed)
                || trimmed.contains(".");
        if (!interesting) {
            return Character.isLetter(trimmed.charAt(0)) && trimmed.length() >= 6;
        }
        return true;
    }

    private static boolean hasNonAscii(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) > 127) {
                return true;
            }
        }
        return false;
    }

    private static final class Candidate {
        private final String path;
        private final byte[] bytes;
        private final int score;
        private final boolean classFile;

        private Candidate(String path, byte[] bytes, int score) {
            this.path = path;
            this.bytes = bytes;
            this.score = score;
            this.classFile = path.toLowerCase(Locale.ROOT).endsWith(".class");
        }
    }

    static final class SourceSnippet {
        private final String path;
        private final String content;

        SourceSnippet(String path, String content) {
            this.path = path;
            this.content = content;
        }

        String getPath() {
            return path;
        }

        String getContent() {
            return content;
        }
    }
}
