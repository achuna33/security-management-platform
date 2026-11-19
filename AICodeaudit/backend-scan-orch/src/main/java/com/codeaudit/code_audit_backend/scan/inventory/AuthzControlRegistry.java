package com.codeaudit.code_audit_backend.scan.inventory;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import lombok.extern.slf4j.Slf4j;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;

/**
 * TODO-212/PR-C（TODO-215）：鉴权控制注册表——从制品源码确定性提取「控制注册事实」。
 *
 * <p>把「拦截器是否覆盖该入口」从 LLM 自证升级为确定性计算的提取侧。P0 提取面（方案 §3.2）：</p>
 * <ul>
 *   <li>Spring {@code addInterceptors} 链式语句：{@code addPathPatterns}/{@code excludePathPatterns}
 *       字面量（语句内无 addPathPatterns = Spring 语义「拦截全部」→ include=["/**"]）；</li>
 *   <li>{@code @WebFilter(urlPatterns=...)}（无 urlPatterns = Servlet 语义 /* ）；</li>
 *   <li>{@code @Component} + {@code implements Filter/OncePerRequestFilter}（Spring Boot 默认注册 /* ）；</li>
 *   <li>web.xml：{@code filter-mapping/url-pattern} 与 {@code security-constraint/url-pattern}。</li>
 * </ul>
 *
 * <p>保守纪律（KD7）：提取不到 pattern 证据不声称覆盖——bare 形态只在能确认注册语义时按框架默认
 * 全量声明；提取面外的框架（sa-token 路由拦截/自研网关）不入注册表（消费侧落 UNKNOWN，
 * 由 LLM 检索兜底），绝不因「矩阵里没有」硬判无防护。</p>
 */
@Slf4j
public final class AuthzControlRegistry {
    public static final String VERSION = "authz-control-registry/2";

    public enum ControlKind { INTERCEPTOR, WEB_FILTER, SERVLET_FILTER, FILTER_MAPPING, SECURITY_CONSTRAINT }

    /** 单条控制注册：include/exclude 路径模式 + 来源定位。 */
    public static final class Registration {
        private final ControlKind kind;
        private final List<String> includePatterns;
        private final List<String> excludePatterns;
        private final String sourceRef;

        Registration(ControlKind kind, List<String> includePatterns, List<String> excludePatterns,
                     String sourceRef) {
            this.kind = kind;
            this.includePatterns = Collections.unmodifiableList(new ArrayList<String>(includePatterns));
            this.excludePatterns = Collections.unmodifiableList(new ArrayList<String>(excludePatterns));
            this.sourceRef = sourceRef;
        }

        public ControlKind kind() {
            return kind;
        }

        public List<String> includePatterns() {
            return includePatterns;
        }

        public List<String> excludePatterns() {
            return excludePatterns;
        }

        public String sourceRef() {
            return sourceRef;
        }
    }

    private static final int MAX_REGISTRATIONS = 200;
    private static final int MAX_PER_FILE = 20;
    private static final int MAX_FILE_BYTES = 512 * 1024;
    private static final int MAX_SCAN_ENTRIES = 10000;
    private static final long MAX_SOURCE_BYTES = 16L * 1024 * 1024;
    /** 链式语句向前看行数上限（addInterceptor(...) 换行书写形态）。 */
    private static final int STATEMENT_LOOKAHEAD_LINES = 15;

    private static final List<String> SOURCE_EXTENSIONS = Arrays.asList(".java", ".kt", ".xml");

    private static final Pattern ADD_INTERCEPTOR = Pattern.compile("\\baddInterceptor\\s*\\(");
    private static final Pattern ADD_PATH_PATTERNS = Pattern.compile(
            "\\baddPathPatterns\\s*\\(([^)]*)\\)");
    private static final Pattern EXCLUDE_PATH_PATTERNS = Pattern.compile(
            "\\bexcludePathPatterns\\s*\\(([^)]*)\\)");
    private static final Pattern QUOTED = Pattern.compile("\"([^\"]*)\"");
    private static final Pattern WEB_FILTER = Pattern.compile("@WebFilter\\s*\\(");
    private static final Pattern URL_PATTERNS_ANNOTATION = Pattern.compile(
            "urlPatterns\\s*=\\s*\\{?\\s*([^)]*?)\\s*\\}?\\s*[,)]");
    private static final Pattern FILTER_MAPPING_BLOCK = Pattern.compile(
            "<filter-mapping>(.*?)</filter-mapping>", Pattern.DOTALL);
    private static final Pattern SECURITY_CONSTRAINT_BLOCK = Pattern.compile(
            "<security-constraint>(.*?)</security-constraint>", Pattern.DOTALL);
    private static final Pattern URL_PATTERN_XML = Pattern.compile(
            "<url-pattern>\\s*([^<]+?)\\s*</url-pattern>");

    private final List<Registration> registrations;
    private final List<String> extractionDebts;

    private AuthzControlRegistry(List<Registration> registrations) {
        this(registrations, Collections.<String>emptyList());
    }

    private AuthzControlRegistry(List<Registration> registrations, List<String> extractionDebts) {
        this.registrations = Collections.unmodifiableList(new ArrayList<Registration>(registrations));
        this.extractionDebts = Collections.unmodifiableList(new ArrayList<String>(new java.util.LinkedHashSet<String>(extractionDebts)));
    }

    public static AuthzControlRegistry empty() {
        return new AuthzControlRegistry(Collections.<Registration>emptyList(), Collections.singletonList("REGISTRY_NOT_EXTRACTED"));
    }

    public List<String> extractionDebts() {
        return extractionDebts;
    }

    public String extractionState() {
        return extractionDebts.isEmpty() ? "COMPLETE_BOUNDED_SCAN" : "PARTIAL";
    }

    public List<Registration> registrations() {
        return registrations;
    }

    public boolean isEmpty() {
        return registrations.isEmpty();
    }

    /**
     * 从制品归档提取（单次 zip 遍历；失败/非 zip 一律空表——消费侧按 UNKNOWN 兜底）。
     */
    public static AuthzControlRegistry extract(ProjectArchiveSession session) {
        if (session == null || !session.isZipReady()) {
            return empty();
        }
        List<Registration> found = new ArrayList<Registration>();
        List<String> debts = new ArrayList<String>();
        java.util.Set<String> names = new java.util.HashSet<String>();
        int scanned = 0;
        long remaining = MAX_SOURCE_BYTES;
        try {
            Enumeration<? extends ZipEntry> en = session.zipEntries();
            while (en.hasMoreElements() && found.size() < MAX_REGISTRATIONS && scanned++ < MAX_SCAN_ENTRIES && remaining > 0) {
                ZipEntry ze = en.nextElement();
                String name = ze.getName();
                if (ze.isDirectory() || !isCandidateEntry(name)) {
                    continue;
                }
                if (!validSourceName(name) || !names.add(name)) {
                    debts.add("REGISTRY_MEMBER_AMBIGUOUS:" + name);
                    continue;
                }
                if (ze.getSize() < 0 || ze.getSize() > MAX_FILE_BYTES) debts.add("REGISTRY_SOURCE_TRUNCATED:" + name);
                remaining -= ze.getSize() < 0 ? MAX_FILE_BYTES : Math.min(ze.getSize(), MAX_FILE_BYTES);
                String text = session.readEntryText(name, MAX_FILE_BYTES);
                if (text == null) {
                    debts.add("REGISTRY_SOURCE_UNREADABLE:" + name);
                    continue;
                }
                int before = found.size();
                if (name.endsWith(".xml")) {
                    extractXml(name, text, found);
                } else {
                    extractJava(name, text, found);
                }
                if (found.size() - before >= MAX_PER_FILE) debts.add("REGISTRY_PER_FILE_LIMIT:" + name);
            }
            if (en.hasMoreElements() || found.size() >= MAX_REGISTRATIONS) debts.add("REGISTRY_TOTAL_LIMIT");
            if (scanned >= MAX_SCAN_ENTRIES || remaining <= 0) debts.add("REGISTRY_SCAN_LIMIT");
        } catch (Exception e) {
            debts.add("REGISTRY_READ_FAILED");
            log.warn("鉴权控制注册表提取异常（返回已提取部分）: {}", e.getMessage());
        }
        return cap(found, debts);
    }

    /**
     * TODO-212/PR-C C4（TODO-215）：ZipFile 直读通道——扫描管线侧（EntryInventoryService
     * 覆盖式重建）直接复用其已打开的 ZipFile，免开归档会话。
     */
    public static AuthzControlRegistry extractZip(java.util.zip.ZipFile zipFile) {
        if (zipFile == null) {
            return empty();
        }
        List<Registration> found = new ArrayList<Registration>();
        List<String> debts = new ArrayList<String>();
        java.util.Set<String> names = new java.util.HashSet<String>();
        int scanned = 0;
        long remaining = MAX_SOURCE_BYTES;
        try {
            Enumeration<? extends ZipEntry> en = zipFile.entries();
            while (en.hasMoreElements() && found.size() < MAX_REGISTRATIONS && scanned++ < MAX_SCAN_ENTRIES && remaining > 0) {
                ZipEntry ze = en.nextElement();
                String name = ze.getName();
                if (ze.isDirectory() || !isCandidateEntry(name)) {
                    continue;
                }
                if (!validSourceName(name) || !names.add(name)) {
                    debts.add("REGISTRY_MEMBER_AMBIGUOUS:" + name);
                    continue;
                }
                if (ze.getSize() < 0 || ze.getSize() > MAX_FILE_BYTES) debts.add("REGISTRY_SOURCE_TRUNCATED:" + name);
                remaining -= ze.getSize() < 0 ? MAX_FILE_BYTES : Math.min(ze.getSize(), MAX_FILE_BYTES);
                String text = readZipEntryText(zipFile, name);
                if (text == null) {
                    debts.add("REGISTRY_SOURCE_UNREADABLE:" + name);
                    continue;
                }
                int before = found.size();
                if (name.endsWith(".xml")) {
                    extractXml(name, text, found);
                } else {
                    extractJava(name, text, found);
                }
                if (found.size() - before >= MAX_PER_FILE) debts.add("REGISTRY_PER_FILE_LIMIT:" + name);
            }
            if (en.hasMoreElements() || found.size() >= MAX_REGISTRATIONS) debts.add("REGISTRY_TOTAL_LIMIT");
            if (scanned >= MAX_SCAN_ENTRIES || remaining <= 0) debts.add("REGISTRY_SCAN_LIMIT");
        } catch (Exception e) {
            debts.add("REGISTRY_READ_FAILED");
            log.warn("鉴权控制注册表提取异常（ZipFile 通道，返回已提取部分）: {}", e.getMessage());
        }
        return cap(found, debts);
    }

    private static AuthzControlRegistry cap(List<Registration> found, List<String> debts) {
        if (found.size() > MAX_REGISTRATIONS) {
            return new AuthzControlRegistry(
                    new ArrayList<Registration>(found.subList(0, MAX_REGISTRATIONS)), debts);
        }
        return new AuthzControlRegistry(found, debts);
    }

    private static boolean validSourceName(String name) {
        if (name.length() > 2048 || name.startsWith("/") || name.contains("\\") || name.indexOf(':') >= 0) return false;
        for (String part : name.split("/", -1)) if (part.isEmpty() || ".".equals(part) || "..".equals(part)) return false;
        return true;
    }

    private static String readZipEntryText(java.util.zip.ZipFile zipFile, String name) {
        try (java.io.InputStream in = zipFile.getInputStream(zipFile.getEntry(name))) {
            if (in == null) {
                return null;
            }
            java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
            byte[] chunk = new byte[8192];
            int read;
            int total = 0;
            while ((read = in.read(chunk)) > 0 && total < MAX_FILE_BYTES) {
                int allowed = Math.min(read, MAX_FILE_BYTES - total);
                buffer.write(chunk, 0, allowed);
                total += allowed;
            }
            return new String(buffer.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    private static boolean isCandidateEntry(String name) {
        String lower = name.toLowerCase();
        for (String ext : SOURCE_EXTENSIONS) {
            if (lower.endsWith(ext)) {
                return true;
            }
        }
        return false;
    }

    private static void extractJava(String entryPath, String text, List<Registration> out) {
        String[] lines = text.split("\n", -1);
        int perFile = 0;
        // 形态一：addInterceptor 链式语句（含 addPathPatterns/excludePathPatterns）
        for (int i = 0; i < lines.length && perFile < MAX_PER_FILE && out.size() < MAX_REGISTRATIONS; i++) {
            if (!ADD_INTERCEPTOR.matcher(lines[i]).find()) {
                continue;
            }
            String statement = joinStatement(lines, i);
            List<String> includes = collectQuoted(firstMatch(ADD_PATH_PATTERNS, statement));
            List<String> excludes = collectQuoted(firstMatch(EXCLUDE_PATH_PATTERNS, statement));
            if (includes.isEmpty()) {
                // Spring 语义：注册未限定路径 = 拦截全部
                includes = Collections.singletonList("/**");
            }
            out.add(new Registration(ControlKind.INTERCEPTOR, includes, excludes,
                    entryPath + ":L" + (i + 1)));
            perFile++;
        }
        // 形态二：@WebFilter(urlPatterns=...)
        for (int i = 0; i < lines.length && perFile < MAX_PER_FILE && out.size() < MAX_REGISTRATIONS; i++) {
            if (!WEB_FILTER.matcher(lines[i]).find()) {
                continue;
            }
            String window = joinStatement(lines, i);
            List<String> includes = collectQuoted(firstMatch(URL_PATTERNS_ANNOTATION, window));
            if (includes.isEmpty()) {
                includes = Collections.singletonList("/*");
            }
            out.add(new Registration(ControlKind.WEB_FILTER, includes,
                    Collections.<String>emptyList(), entryPath + ":L" + (i + 1)));
            perFile++;
        }
        // 形态三：@Component 注册的通用 Filter（Spring Boot 默认 /*）
        if (perFile < MAX_PER_FILE && text.contains("@Component")
                && (text.contains("implements Filter") || text.contains("OncePerRequestFilter"))) {
            out.add(new Registration(ControlKind.SERVLET_FILTER,
                    Collections.singletonList("/*"), Collections.<String>emptyList(),
                    entryPath + ":L1"));
        }
    }

    private static void extractXml(String entryPath, String text, List<Registration> out) {
        int perFile = 0;
        Matcher fm = FILTER_MAPPING_BLOCK.matcher(text);
        while (fm.find() && perFile < MAX_PER_FILE && out.size() < MAX_REGISTRATIONS) {
            List<String> patterns = collectXmlUrlPatterns(fm.group(1));
            if (!patterns.isEmpty()) {
                out.add(new Registration(ControlKind.FILTER_MAPPING, patterns,
                        Collections.<String>emptyList(), entryPath + ":L" + lineOf(text, fm.start())));
                perFile++;
            }
        }
        Matcher sc = SECURITY_CONSTRAINT_BLOCK.matcher(text);
        while (sc.find() && perFile < MAX_PER_FILE && out.size() < MAX_REGISTRATIONS) {
            List<String> patterns = collectXmlUrlPatterns(sc.group(1));
            if (!patterns.isEmpty()) {
                out.add(new Registration(ControlKind.SECURITY_CONSTRAINT, patterns,
                        Collections.<String>emptyList(), entryPath + ":L" + lineOf(text, sc.start())));
                perFile++;
            }
        }
    }

    private static List<String> collectXmlUrlPatterns(String block) {
        List<String> values = new ArrayList<String>();
        Matcher m = URL_PATTERN_XML.matcher(block);
        while (m.find()) {
            values.add(m.group(1));
        }
        return values;
    }

    /** 自起始行拼接语句窗口（到分号或前瞻上限）。 */
    private static String joinStatement(String[] lines, int start) {
        StringBuilder sb = new StringBuilder();
        for (int i = start; i < lines.length && i <= start + STATEMENT_LOOKAHEAD_LINES; i++) {
            sb.append(lines[i]).append('\n');
            if (lines[i].indexOf(';') >= 0) {
                break;
            }
        }
        return sb.toString();
    }

    private static String firstMatch(Pattern pattern, String input) {
        Matcher m = pattern.matcher(input);
        return m.find() ? m.group(1) : null;
    }

    private static List<String> collectQuoted(String argsText) {
        List<String> values = new ArrayList<String>();
        if (argsText == null) {
            return values;
        }
        Matcher m = QUOTED.matcher(argsText);
        while (m.find()) {
            values.add(m.group(1));
        }
        return values;
    }

    private static int lineOf(String text, int position) {
        int line = 1;
        for (int i = 0; i < position && i < text.length(); i++) {
            if (text.charAt(i) == '\n') {
                line++;
            }
        }
        return line;
    }
}
