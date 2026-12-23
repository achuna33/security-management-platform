package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle;
import java.io.ByteArrayOutputStream;
import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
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
import java.util.zip.ZipInputStream;
import static com.codeaudit.code_audit_backend.utils.archive.ZipEntryCharsets.ZIP_ENTRY_NAMES;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveZips;

/**
 * 从制品中抽取给 LLM 的源码/配置摘录。WAR/JAR 按审计价值排序，避免 zip 顺序把
 * jquery 等静态资源塞满窗口，并优先收录 JSP、web.xml 与 WEB-INF/classes 字节码字符串。
 */
final class AiMemSourceInventory {

    private static final Set<String> EXTENSIONS = Collections.unmodifiableSet(new LinkedHashSet<String>(Arrays.asList(
            ".java", ".kt", ".groovy", ".xml", ".yml", ".yaml", ".properties",
            ".go", ".php", ".cs", ".js", ".ts", ".jsx", ".tsx", ".py",
            ".rb", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".swift", ".m", ".mm",
            ".scala", ".kt", ".dart", ".lua", ".pl", ".r", ".sh", ".bash", ".zsh",
            ".sql", ".proto", ".graphql", ".toml", ".ini", ".env", ".jsp", ".jspx",
            ".html", ".gradle", ".kts", ".conf", ".json", ".class", ".ftl", ".vm",
            ".mustache", ".hbs", ".ejs", ".vue", ".svelte", ".bat", ".ps1")));
    private static final int MAX_ARCHIVE_DEPTH = 3;
    private static final int MAX_ARCHIVE_ENTRIES = 50000;

    private AiMemSourceInventory() {
    }

    static List<SourceSnippet> read(Path artifactPath, int maxFiles, int maxFileChars) throws IOException {
        List<List<SourceSnippet>> shards = readShards(artifactPath, maxFiles, maxFileChars, 1);
        if (shards.isEmpty()) {
            return new ArrayList<SourceSnippet>();
        }
        return shards.get(0);
    }

    /**
     * Build deterministic, bounded source shards for providers that cannot
     * execute the Pi tool loop.  The old one-shot reader returned only the top
     * {@code maxFiles} candidates, which silently discarded lower-ranked files
     * (often sibling controllers or configuration).  Shards retain the same
     * score ordering while making the omission an explicit, resumable budget.
     */
    static List<List<SourceSnippet>> readShards(Path artifactPath, int maxFiles,
                                                  int maxFileChars, int maxShards) throws IOException {
        return readShardPage(artifactPath, maxFiles, maxFileChars, maxShards, 0).getShards();
    }

    /**
     * Read one deterministic page of source shards.
     *
     * <p>The no-tools compatibility path is deliberately bounded per model
     * invocation, but the inventory itself must not be bounded to that first
     * page.  This method returns the total candidate count, a stable content
     * fingerprint and the next candidate offset so callers can persist a
     * cursor and continue with the files that did not fit in the first page.</n+     */
    static SourceShardPage readShardPage(Path artifactPath, int maxFiles,
                                         int maxFileChars, int maxShards,
                                         int startOffset) throws IOException {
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
        int shardSize = Math.max(1, maxFiles);
        int shardLimit = Math.max(1, maxShards);
        int safeStart = Math.max(0, Math.min(startOffset, candidates.size()));
        long requestedEnd = (long) safeStart + (long) shardSize * (long) shardLimit;
        int end = (int) Math.min((long) candidates.size(), requestedEnd);
        List<List<SourceSnippet>> shards = new ArrayList<List<SourceSnippet>>();
        for (int start = safeStart; start < end; start += shardSize) {
            List<SourceSnippet> shard = new ArrayList<SourceSnippet>();
            int shardEnd = Math.min(end, start + shardSize);
            for (int i = start; i < shardEnd; i++) {
                Candidate candidate = candidates.get(i);
                add(shard, candidate.path, candidate.bytes, maxFileChars,
                        candidate.classFile, candidate.truncated, artifactPath.toAbsolutePath().normalize().toString());
            }
            if (!shard.isEmpty()) {
                shards.add(shard);
            }
        }
        return new SourceShardPage(shards, safeStart, end, candidates.size(),
                end < candidates.size(), inventoryFingerprint(candidates));
    }

    private static String inventoryFingerprint(List<Candidate> candidates) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            if (candidates != null) {
                for (Candidate candidate : candidates) {
                    if (candidate == null) {
                        continue;
                    }
                    updateDigest(digest, candidate.path);
                    updateDigest(digest, Integer.toString(candidate.score));
                    updateDigest(digest, candidate.truncated ? "1" : "0");
                    digest.update(candidate.bytes == null ? new byte[0] : candidate.bytes);
                    digest.update((byte) 0);
                }
            }
            byte[] bytes = digest.digest();
            StringBuilder result = new StringBuilder(bytes.length * 2);
            for (byte value : bytes) {
                result.append(Character.forDigit((value >>> 4) & 0x0f, 16));
                result.append(Character.forDigit(value & 0x0f, 16));
            }
            return result.toString();
        } catch (NoSuchAlgorithmException impossible) {
            // SHA-256 is mandatory on the supported JDKs.  Returning a stable
            // fallback keeps cursor validation fail-safe on an unusual runtime.
            return Integer.toHexString(candidates == null ? 0 : candidates.hashCode());
        }
    }

    private static void updateDigest(MessageDigest digest, String value) {
        digest.update((value == null ? "" : value).getBytes(StandardCharsets.UTF_8));
        digest.update((byte) 0);
    }

    private static void readZip(Path artifactPath, long maxBytes, List<Candidate> candidates) throws IOException {
        try (ZipFile zip = ArchiveZips.open(artifactPath.toFile())) {
            java.util.Enumeration<? extends ZipEntry> entries = zip.entries();
            int[] visited = new int[]{0};
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }
                if (++visited[0] > MAX_ARCHIVE_ENTRIES) {
                    continue;
                }
                String name = entry.getName().replace('\\', '/');
                boolean archive = isArchiveName(name);
                if (!archive && (!matches(name) || isLowValue(name))) {
                    continue;
                }
                try (InputStream input = zip.getInputStream(entry)) {
                    LimitedBytes limited = readLimitedWithFlag(input, maxBytes);
                    byte[] bytes = limited.bytes;
                    // ZipFile normally exposes the central-directory size, but
                    // keep the stream observation as the source of truth too.
                    // A malformed/data-descriptor entry may report -1 even
                    // after it has crossed the read budget.
                    boolean truncated = limited.truncated
                            || (entry.getSize() >= 0 && entry.getSize() > maxBytes);
                    if (matches(name) && !isLowValue(name)) {
                        candidates.add(new Candidate(name, bytes, score(name), truncated));
                    }
                    if (archive) {
                        readNestedZip(bytes, name, maxBytes, candidates, 1, visited);
                    }
                }
            }
        }
    }

    private static void readNestedZip(byte[] archive, String archivePath, long maxBytes,
                                      List<Candidate> candidates, int depth, int[] visited) throws IOException {
        if (archive == null || depth > MAX_ARCHIVE_DEPTH) {
            return;
        }
        try (ZipInputStream input = new ZipInputStream(new ByteArrayInputStream(archive), ZIP_ENTRY_NAMES)) {
            ZipEntry entry;
            while ((entry = input.getNextEntry()) != null) {
                if (entry.isDirectory() || ++visited[0] > MAX_ARCHIVE_ENTRIES) {
                    if (visited[0] > MAX_ARCHIVE_ENTRIES) {
                        return;
                    }
                    continue;
                }
                LimitedBytes limited = readLimitedWithFlag(input, maxBytes);
                byte[] bytes = limited.bytes;
                String name = archivePath + "!/" + entry.getName().replace('\\', '/');
                boolean truncated = limited.truncated
                        || (entry.getSize() >= 0 && entry.getSize() > maxBytes);
                if (matches(name) && !isLowValue(name)) {
                    candidates.add(new Candidate(name, bytes, score(name), truncated));
                }
                if (isArchiveName(name)) {
                    readNestedZip(bytes, name, maxBytes, candidates, depth + 1, visited);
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
                if (".git".equals(name) || ".svn".equals(name) || ".hg".equals(name)) {
                    continue;
                }
                if (Files.isDirectory(child)) {
                    walk(root, child, maxBytes, candidates, visited);
                    continue;
                }
                String relative = root.relativize(child).toString().replace('\\', '/');
                boolean archive = isArchiveName(relative);
                if (!archive && (!matches(relative) || isLowValue(relative))) {
                    continue;
                }
                long size = Files.size(child);
                byte[] bytes;
                boolean truncated;
                try (InputStream input = Files.newInputStream(child)) {
                    LimitedBytes limited = readLimitedWithFlag(input, maxBytes);
                    bytes = limited.bytes;
                    truncated = limited.truncated;
                }
                truncated = truncated || size > maxBytes;
                if (matches(relative) && !isLowValue(relative)) {
                    candidates.add(new Candidate(relative, bytes, score(relative), truncated));
                }
                if (archive) {
                    readNestedZip(bytes, relative, maxBytes, candidates, 1, visited);
                }
            }
        }
    }

    private static void add(List<SourceSnippet> sources, String path, byte[] bytes, int maxFileChars,
                            boolean classFile, boolean truncated, String artifactRef) {
        String text = classFile ? classPreview(path, bytes) : new String(bytes, StandardCharsets.UTF_8);
        if (text == null || text.trim().isEmpty()) {
            return;
        }
        SourceEvidenceBundle evidence = null;
        if (!classFile && !truncated) {
            SourceEvidenceBundle candidate = SourceEvidenceBundle.fromSource(artifactRef, path, bytes,
                    1, 1, Integer.MAX_VALUE, Math.max(1, maxFileChars));
            if ("FOUND".equals(candidate.getResolution()) && !candidate.getContent().isEmpty()) {
                if (candidate.isTruncated()) candidate.setExtent("WINDOW");
                evidence = candidate;
            }
        }
        if (text.length() > maxFileChars) {
            int end = Math.max(0, maxFileChars);
            if (end > 0 && Character.isHighSurrogate(text.charAt(end - 1))) end--;
            text = text.substring(0, end) + "\n/* truncated */";
        } else if (truncated) {
            text = text + "\n/* source entry truncated by inventory limit */";
        }
        sources.add(new SourceSnippet(path.replace('\\', '/'), text, truncated, evidence));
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
        return "pom.xml".equals(name) || "web.xml".equals(name) || "application.yml".equals(name)
                || "application.yaml".equals(name) || "application.properties".equals(name)
                || "dockerfile".equals(name) || "makefile".equals(name) || "jenkinsfile".equals(name)
                || name.startsWith(".env");
    }

    static boolean isLowValue(String path) {
        String lower = path == null ? "" : path.toLowerCase(Locale.ROOT).replace('\\', '/');
        // These markers identify bundled browser libraries, but the same words
        // are perfectly valid names for first-party controllers/configuration
        // (for example CryptoJsController.java or panzoom-auth.php).  Restrict
        // the heuristic to JavaScript assets so source files are never silently
        // omitted from the bounded compatibility audit.
        boolean javascriptAsset = lower.endsWith(".js") || lower.endsWith(".mjs")
                || lower.endsWith(".cjs");
        if (!javascriptAsset) {
            return false;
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

    private static boolean isArchiveName(String path) {
        String lower = path == null ? "" : path.toLowerCase(Locale.ROOT);
        return lower.endsWith(".jar") || lower.endsWith(".war") || lower.endsWith(".ear")
                || lower.endsWith(".zip");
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
        return readLimitedWithFlag(input, maxBytes).bytes;
    }

    /**
     * Read a bounded stream and retain whether the stream actually crossed the
     * limit.  Archive entries read through ZipInputStream commonly use a data
     * descriptor, so {@link ZipEntry#getSize()} can be unknown (-1); relying on
     * metadata alone silently turns a truncated source into a complete shard.
     */
    private static LimitedBytes readLimitedWithFlag(InputStream input, long maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        long total = 0;
        boolean truncated = false;
        int read;
        while ((read = input.read(buffer)) >= 0) {
            if (read == 0) {
                continue;
            }
            total += read;
            if (total > maxBytes) {
                if (read > 0) {
                    int remain = (int) Math.max(0, maxBytes - (total - read));
                    if (remain > 0) {
                        out.write(buffer, 0, remain);
                    }
                }
                truncated = true;
                break;
            }
            out.write(buffer, 0, read);
        }
        return new LimitedBytes(out.toByteArray(), truncated);
    }

    private static final class LimitedBytes {
        private final byte[] bytes;
        private final boolean truncated;

        private LimitedBytes(byte[] bytes, boolean truncated) {
            this.bytes = bytes;
            this.truncated = truncated;
        }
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
        return extractClassUtf8(bytes, false);
    }

    /**
     * forSearch keeps identifier-style constants (java/lang/Runtime and
     * friends) that the preview filter drops: a grep for "Runtime" must still
     * locate the reference inside bytecode.
     */
    static List<String> extractClassUtf8(byte[] bytes, boolean forSearch) {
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
            java.util.Set<String> seen = new java.util.HashSet<String>();
            for (int i = 1; i < count; i++) {
                int tag = in.readUnsignedByte();
                switch (tag) {
                    case 1:
                        int length = in.readUnsignedShort();
                        byte[] utf = new byte[length];
                        in.readFully(utf);
                        String value = new String(utf, StandardCharsets.UTF_8);
                        boolean keep = forSearch
                                ? searchableClassString(value)
                                : usefulClassString(value);
                        if (keep && seen.add(value)) {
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

    /**
     * Constant strings kept for grep matching: only basic printability is
     * required so short identifiers and framework references stay searchable.
     * Output truncation happens at hit-render time, not here.
     */
    private static boolean searchableClassString(String value) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') {
                return false;
            }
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
        private final boolean truncated;

        private Candidate(String path, byte[] bytes, int score, boolean truncated) {
            this.path = path;
            this.bytes = bytes;
            this.score = score;
            this.classFile = path.toLowerCase(Locale.ROOT).endsWith(".class");
            this.truncated = truncated;
        }
    }

    /** Immutable page metadata used by the resumable no-tools auditor. */
    static final class SourceShardPage {
        private final List<List<SourceSnippet>> shards;
        private final int startOffset;
        private final int nextOffset;
        private final int totalCandidates;
        private final boolean hasMore;
        private final String inventoryFingerprint;

        private SourceShardPage(List<List<SourceSnippet>> shards, int startOffset,
                                int nextOffset, int totalCandidates, boolean hasMore,
                                String inventoryFingerprint) {
            this.shards = shards == null
                    ? new ArrayList<List<SourceSnippet>>() : shards;
            this.startOffset = Math.max(0, startOffset);
            this.nextOffset = Math.max(this.startOffset, nextOffset);
            this.totalCandidates = Math.max(0, totalCandidates);
            this.hasMore = hasMore;
            this.inventoryFingerprint = inventoryFingerprint == null ? "" : inventoryFingerprint;
        }

        List<List<SourceSnippet>> getShards() {
            return shards;
        }

        int getStartOffset() {
            return startOffset;
        }

        int getNextOffset() {
            return nextOffset;
        }

        int getTotalCandidates() {
            return totalCandidates;
        }

        boolean hasMore() {
            return hasMore;
        }

        String getInventoryFingerprint() {
            return inventoryFingerprint;
        }
    }

    static final class SourceSnippet {
        private final String path;
        private final String content;
        private final boolean truncated;
        private final SourceEvidenceBundle sourceEvidence;

        SourceSnippet(String path, String content, boolean truncated) {
            this(path, content, truncated, null);
        }

        private SourceSnippet(String path, String content, boolean truncated, SourceEvidenceBundle sourceEvidence) {
            this.path = path;
            this.content = content;
            this.truncated = truncated;
            this.sourceEvidence = sourceEvidence;
        }

        String getPath() {
            return path;
        }

        String getContent() {
            return content;
        }

        boolean isTruncated() {
            return truncated;
        }

        SourceEvidenceBundle getSourceEvidence() {
            return sourceEvidence == null ? null : com.alibaba.fastjson2.JSON.parseObject(
                    com.alibaba.fastjson2.JSON.toJSONString(sourceEvidence), SourceEvidenceBundle.class);
        }
    }
}
