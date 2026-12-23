package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.scan.config.FrameworkConfigEntryRegistry;
import com.codeaudit.code_audit_backend.scan.config.SpringXmlEntryParser;
import com.codeaudit.code_audit_backend.scan.config.StrutsXmlEntryParser;
import com.codeaudit.code_audit_backend.scan.config.WebXmlEntryParser;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import javax.annotation.PostConstruct;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveZips;

/**
 * M5/TODO-100：项目全局状态上下文——扫描时采集制品的「运行时/部署事实」快照，
 * 供 AI 复核注入（该文件是否仅安装未锁时可访问、调试开关、lockfile 完整性等
 * 直接影响漏洞真实可达性的事实，此前复核只能看到缺陷局部的链与码）。
 *
 * <p>存储 {@code project_scan_context}（建表幂等）：project_id 唯一，每轮扫描覆盖，
 * context_json 为事实键值对。采集失败不阻塞管线（返回空快照）。
 *
 * <p>事实口径（v1）：
 * <ul>
 *   <li>installLocks：安装锁类文件（install.lock 等）的相对路径与内容标记（是否安装完成态）</li>
 *   <li>envDebugOn：.env 系文件中 APP_DEBUG=true</li>
 *   <li>envFiles：.env 系文件清单（存在性）</li>
 *   <li>manifestsWithoutLock：有 manifest 无 lockfile 的包管理器（供应链漂移信号）</li>
 *   <li>frameworkHints：探测到的框架/语言 manifest 清单</li>
 * </ul>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class ProjectGlobalContextService {

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;

    private static final int MAX_LOCK_SNIPPET = 64;

    @PostConstruct
    void ensureSchema() {
        jdbcTemplate.execute("create table if not exists project_scan_context ("
                + "project_id bigint primary key, "
                + "last_task_id bigint, "
                + "context_json mediumtext, "
                + "updated_at timestamp not null default current_timestamp on update current_timestamp)");
    }

    /** 采集并持久化（每项目覆盖写）。返回采集到的上下文（失败时为空 map）。 */
    public Map<String, Object> collectAndPersist(Long projectId, Long taskId, Path artifactPath) {
        Map<String, Object> context = collect(artifactPath);
        try {
            String json = objectMapper.writeValueAsString(context);
            jdbcTemplate.update(
                    "insert into project_scan_context (project_id, last_task_id, context_json, updated_at) "
                            + "values (?, ?, ?, current_timestamp) "
                            + "on duplicate key update last_task_id = values(last_task_id), "
                            + "context_json = values(context_json), updated_at = current_timestamp",
                    projectId, taskId, json);
        } catch (Exception e) {
            log.warn("[ProjectGlobalContext] 上下文持久化失败（不阻塞管线）projectId={} reason={}",
                    projectId, e.getMessage());
        }
        return context;
    }

    /** 读最近一次扫描的全局上下文（供 AI 复核注入；无记录返回空 map）。 */
    public Map<String, Object> loadLatest(Long projectId) {
        try {
            String json = jdbcTemplate.queryForObject(
                    "select context_json from project_scan_context where project_id = ?",
                    String.class, projectId);
            if (json == null || json.trim().isEmpty()) {
                return new LinkedHashMap<String, Object>();
            }
            return objectMapper.readValue(json, Map.class);
        } catch (Exception e) {
            return new LinkedHashMap<String, Object>();
        }
    }

    private Map<String, Object> collect(Path artifactPath) {
        Map<String, Object> context = new LinkedHashMap<String, Object>();
        if (artifactPath == null || !Files.exists(artifactPath)) {
            return context;
        }
        try {
            Path normalized = artifactPath.toAbsolutePath().normalize();
            String name = normalized.getFileName() != null ? normalized.getFileName().toString() : "";
            String lower = name.toLowerCase();
            if (lower.endsWith(".zip") || lower.endsWith(".jar") || lower.endsWith(".war")) {
                collectZip(normalized, context);
            } else if (Files.isDirectory(normalized)) {
                // 目录制品：仅探测根层与一层子目录（CI 常见形态），完整遍历成本留给 zip 主路径
                collectDirectoryShallow(normalized, context);
            }
        } catch (Exception e) {
            log.warn("[ProjectGlobalContext] 上下文采集失败（返回空快照）path={} reason={}",
                    artifactPath, e.getMessage());
        }
        return context;
    }

    private void collectZip(Path zipPath, Map<String, Object> context) throws Exception {
        Map<String, String> installLocks = new LinkedHashMap<String, String>();
        Map<String, Boolean> envDebug = new LinkedHashMap<String, Boolean>();
        Map<String, Boolean> manifests = new LinkedHashMap<String, Boolean>();
        FrameworkConfigEntryRegistry.Builder configEntries = FrameworkConfigEntryRegistry.builder();
        try (ZipFile zip = ArchiveZips.open(zipPath.toFile())) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }
                String entryName = entry.getName().replace('\\', '/');
                if (entryName.contains("node_modules/") || entryName.contains("vendor/")
                        || entryName.contains("/.git/") || entryName.contains("__MACOSX")) {
                    continue;
                }
                String fileName = lowerFileName(entryName);
                // 安装锁类文件：存在性与内容标记（install-end=安装完成；时间戳=半安装窗口期）
                if (fileName.endsWith("install.lock") || fileName.endsWith("install.lock.txt")) {
                    installLocks.put(entryName, readSnippet(zip, entry));
                    continue;
                }
                if (fileName.equals(".env") || fileName.startsWith(".env.")) {
                    String text = readText(zip, entry, 64 * 1024);
                    envDebug.put(entryName, text != null && text.matches("(?s).*APP_DEBUG\\s*=\\s*true.*"));
                    continue;
                }
                for (String manifest : new String[] {"composer.json", "package.json", "go.mod", "pom.xml"}) {
                    if (fileName.equals(manifest)) {
                        manifests.put(entryName, true);
                    }
                }
                for (String lock : new String[] {"composer.lock", "package-lock.json", "pnpm-lock.yaml",
                        "yarn.lock", "go.sum"}) {
                    if (fileName.equals(lock)) {
                        manifests.put(lockMarker(lock), true);
                    }
                }
                // TODO-176/177：框架配置入口（web.xml / struts.xml）
                collectFrameworkConfigEntry(fileName, manifests,
                        readText(zip, entry, MAX_CONFIG_XML_CHARS), configEntries);
            }
        }
        if (!installLocks.isEmpty()) {
            context.put("installLocks", installLocks);
        }
        if (!envDebug.isEmpty()) {
            context.put("envFiles", envDebug.keySet());
            boolean debugOn = false;
            for (Boolean value : envDebug.values()) {
                debugOn = debugOn || Boolean.TRUE.equals(value);
            }
            context.put("envDebugOn", debugOn);
        }
        putManifestCompleteness(manifests, context);
        putFrameworkConfigEntries(configEntries.build(), context);
    }

    private void collectDirectoryShallow(Path root, Map<String, Object> context) throws Exception {
        Map<String, String> installLocks = new LinkedHashMap<String, String>();
        Map<String, Boolean> envDebug = new LinkedHashMap<String, Boolean>();
        Map<String, Boolean> manifests = new LinkedHashMap<String, Boolean>();
        FrameworkConfigEntryRegistry.Builder configEntries = FrameworkConfigEntryRegistry.builder();
        probeDirectoryEntry(root, root, installLocks, envDebug, manifests, configEntries);
        try (java.nio.file.DirectoryStream<Path> stream = Files.newDirectoryStream(root)) {
            for (Path child : stream) {
                if (Files.isDirectory(child)) {
                    String name = child.getFileName().toString();
                    if ("node_modules".equals(name) || "vendor".equals(name) || ".git".equals(name)) {
                        continue;
                    }
                    probeDirectoryEntry(root, child, installLocks, envDebug, manifests, configEntries);
                }
            }
        }
        if (!installLocks.isEmpty()) {
            context.put("installLocks", installLocks);
        }
        if (!envDebug.isEmpty()) {
            context.put("envFiles", envDebug.keySet());
            boolean debugOn = false;
            for (Boolean value : envDebug.values()) {
                debugOn = debugOn || Boolean.TRUE.equals(value);
            }
            context.put("envDebugOn", debugOn);
        }
        putManifestCompleteness(manifests, context);
        putFrameworkConfigEntries(configEntries.build(), context);
    }

    private void probeDirectoryEntry(Path root, Path dir, Map<String, String> installLocks,
                                     Map<String, Boolean> envDebug, Map<String, Boolean> manifests,
                                     FrameworkConfigEntryRegistry.Builder configEntries) throws Exception {
        try (java.nio.file.DirectoryStream<Path> stream = Files.newDirectoryStream(dir)) {
            for (Path file : stream) {
                if (!Files.isRegularFile(file)) {
                    continue;
                }
                String relative = root.relativize(file.toAbsolutePath().normalize()).toString().replace('\\', '/');
                String fileName = lowerFileName(relative);
                if (fileName.endsWith("install.lock")) {
                    byte[] bytes = Files.readAllBytes(file);
                    installLocks.put(relative, snippet(new String(bytes, StandardCharsets.UTF_8)));
                    continue;
                }
                if (fileName.equals(".env") || fileName.startsWith(".env.")) {
                    String text = new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
                    if (text.length() > 64 * 1024) {
                        text = text.substring(0, 64 * 1024);
                    }
                    envDebug.put(relative, text.matches("(?s).*APP_DEBUG\\s*=\\s*true.*"));
                    continue;
                }
                for (String manifest : new String[] {"composer.json", "package.json", "go.mod", "pom.xml"}) {
                    if (fileName.equals(manifest)) {
                        manifests.put(relative, true);
                    }
                }
                for (String lock : new String[] {"composer.lock", "package-lock.json", "pnpm-lock.yaml",
                        "yarn.lock", "go.sum"}) {
                    if (fileName.equals(lock)) {
                        manifests.put(lockMarker(lock), true);
                    }
                }
                // TODO-176/177：框架配置入口（web.xml / struts.xml）
                if (isFrameworkConfigFile(fileName)) {
                    byte[] bytes = Files.readAllBytes(file);
                    String text = new String(bytes, StandardCharsets.UTF_8);
                    if (text.length() > MAX_CONFIG_XML_CHARS) {
                        text = text.substring(0, MAX_CONFIG_XML_CHARS);
                    }
                    collectFrameworkConfigEntry(fileName, manifests, text, configEntries);
                }
            }
        }
    }

    /** manifest/lock 完整性：有 manifest 无 lock 的包管理器列表（供应链漂移信号）。 */
    private void putManifestCompleteness(Map<String, Boolean> manifests, Map<String, Object> context) {
        java.util.List<String> withoutLock = new java.util.ArrayList<String>();
        if (manifests.containsKey("composer.json") && !manifests.containsKey("lock:composer.lock")) {
            withoutLock.add("composer");
        }
        if (manifests.containsKey("package.json")
                && !manifests.containsKey("lock:package-lock.json")
                && !manifests.containsKey("lock:pnpm-lock.yaml")
                && !manifests.containsKey("lock:yarn.lock")) {
            withoutLock.add("npm");
        }
        if (manifests.containsKey("go.mod") && !manifests.containsKey("lock:go.sum")) {
            withoutLock.add("go");
        }
        if (!manifests.isEmpty()) {
            context.put("frameworkHints", manifests.keySet());
        }
        if (!withoutLock.isEmpty()) {
            context.put("manifestsWithoutLock", withoutLock);
        }
    }

    private static String lockMarker(String lockName) {
        return "lock:" + lockName;
    }

    private static String lowerFileName(String entryName) {
        String lower = entryName.toLowerCase();
        return lower.contains("/") ? lower.substring(lower.lastIndexOf('/') + 1) : lower;
    }

    // ---- TODO-176/177：框架配置入口（web.xml / struts.xml）采集 ----

    private static final int MAX_CONFIG_XML_CHARS = 2 * 1024 * 1024;
    private static final int MAX_CONFIG_ENTRIES = 2000;
    private static final int MAX_CONFIG_ENTRY_SUMMARY = 50;

    private final StrutsXmlEntryParser strutsXmlEntryParser = new StrutsXmlEntryParser();
    private final WebXmlEntryParser webXmlEntryParser = new WebXmlEntryParser();
    private final SpringXmlEntryParser springXmlEntryParser = new SpringXmlEntryParser();

    private static boolean isFrameworkConfigFile(String fileName) {
        return "web.xml".equals(fileName) || "struts.xml".equals(fileName)
                || "struts-plugin.xml".equals(fileName)
                // J04-1：老 Spring MVC / Dubbo XML 声明式入口
                || fileName.endsWith("-servlet.xml")
                || fileName.equals("spring.xml")
                || (fileName.startsWith("applicationContext") && fileName.endsWith(".xml"))
                || (fileName.startsWith("dubbo") && fileName.endsWith(".xml"))
                // 候选池：任意 .xml 由内容标记（<beans/<struts/<web-app/dubbo:service）嗅探后再解析
                || fileName.endsWith(".xml");
    }

    /**
     * 内容标记嗅探：短名单文件直接解析；其余 .xml 须含框架标记才进解析器
     * （真实工程里 dubbo 配置常命名为 provider.xml/spring-*.xml，文件名白名单覆盖不到）。
     */
    private static boolean isNamedFrameworkConfig(String fileName) {
        return "web.xml".equals(fileName) || "struts.xml".equals(fileName)
                || "struts-plugin.xml".equals(fileName)
                || fileName.endsWith("-servlet.xml")
                || fileName.equals("spring.xml")
                || (fileName.startsWith("applicationContext") && fileName.endsWith(".xml"))
                || (fileName.startsWith("dubbo") && fileName.endsWith(".xml"));
    }

    private static boolean hasFrameworkContentMarker(String content) {
        if (content == null) {
            return false;
        }
        // 只看开头段（根元素与命名空间声明都在头部；避免大文档全文扫描）
        String head = content.length() > 8192 ? content.substring(0, 8192) : content;
        return head.contains("<beans") || head.contains("dubbo:service")
                || head.contains("<struts") || head.contains("<web-app");
    }

    private void collectFrameworkConfigEntry(String fileName, Map<String, Boolean> manifests,
            String content, FrameworkConfigEntryRegistry.Builder builder) {
        if (!isFrameworkConfigFile(fileName) || content == null) {
            return;
        }
        boolean strutsLike = fileName.startsWith("struts");
        boolean webXml = fileName.equals("web.xml");
        if (!isNamedFrameworkConfig(fileName)) {
            // 候选池内容嗅探：按根元素/命名空间标记路由到对应解析器
            String head = content.length() > 8192 ? content.substring(0, 8192) : content;
            strutsLike = head.contains("<struts");
            webXml = head.contains("<web-app");
            if (!strutsLike && !webXml && !head.contains("<beans") && !head.contains("dubbo:service")) {
                return;
            }
        }
        manifests.put(fileName, Boolean.TRUE);
        java.util.List<FrameworkConfigEntryRegistry.ConfigEntry> parsed;
        if (strutsLike) {
            parsed = strutsXmlEntryParser.parse(content).getEntries();
        } else if (webXml) {
            parsed = webXmlEntryParser.parse(content);
        } else {
            // Spring MVC / Dubbo XML（非 beans 根的常规 XML 静默返回空）
            parsed = springXmlEntryParser.parse(content);
        }
        for (FrameworkConfigEntryRegistry.ConfigEntry entry : parsed) {
            if (builder.size() >= MAX_CONFIG_ENTRIES) {
                return;
            }
            builder.add(entry);
        }
    }

    private void putFrameworkConfigEntries(FrameworkConfigEntryRegistry registry, Map<String, Object> context) {
        if (registry.isEmpty()) {
            return;
        }
        java.util.List<Map<String, String>> summary = new java.util.ArrayList<Map<String, String>>();
        for (FrameworkConfigEntryRegistry.ConfigEntry entry : registry.getEntries()) {
            if (summary.size() >= MAX_CONFIG_ENTRY_SUMMARY) {
                break;
            }
            Map<String, String> row = new LinkedHashMap<String, String>();
            row.put("framework", entry.getKind().framework());
            row.put("kind", entry.getKind().name().toLowerCase(java.util.Locale.ROOT));
            row.put("className", entry.getClassName());
            row.put("methodName", entry.getMethodName() != null
                    ? entry.getMethodName()
                    : (entry.getKind() == FrameworkConfigEntryRegistry.EntryKind.ACTION ? "execute" : ""));
            if (entry.getRoute() != null) {
                row.put("route", entry.getRoute());
            }
            summary.add(row);
        }
        context.put("frameworks", registry.frameworks());
        context.put("frameworkConfigEntryCount", registry.size());
        context.put("frameworkConfigEntries", summary);
    }

    private static String readSnippet(ZipFile zip, ZipEntry entry) {
        String text = readText(zip, entry, MAX_LOCK_SNIPPET);
        return text != null ? text : "";
    }

    private static String readText(ZipFile zip, ZipEntry entry, int maxChars) {
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(zip.getInputStream(entry), StandardCharsets.UTF_8))) {
            StringBuilder builder = new StringBuilder();
            char[] buffer = new char[2048];
            int read;
            while (builder.length() < maxChars && (read = reader.read(buffer)) >= 0) {
                builder.append(buffer, 0, read);
            }
            return builder.toString();
        } catch (Exception e) {
            return null;
        }
    }

    private static String snippet(String text) {
        return text != null && text.length() > MAX_LOCK_SNIPPET
                ? text.substring(0, MAX_LOCK_SNIPPET) : (text != null ? text : "");
    }
}
