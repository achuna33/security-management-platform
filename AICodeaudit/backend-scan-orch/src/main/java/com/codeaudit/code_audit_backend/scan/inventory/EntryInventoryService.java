package com.codeaudit.code_audit_backend.scan.inventory;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import javax.annotation.PostConstruct;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 项目级入口清单服务（TODO-191 PR-A）——扫描后从制品提取入口清单并覆盖写
 * {@code entry_inventory} 表，供入口巡检轨道（PR-B）与 AI 复核上下文消费。
 *
 * <p>与 {@code ProjectGlobalContextService} 同款纪律：JdbcTemplate + ensureSchema
 * （ddl-auto=update 双保险之外的自足建表）、zip/目录遍历、失败不阻塞管线（log warn）。
 * 开关 {@code ai.audit.entry-inventory.enabled}（默认 true——纯产出面，无消费方时零风险）。</p>
 *
 * <p>边界：Java 源走 {@link AnnotationRouteEntryExtractor}；Node/C#/PHP 的
 * facts.routes 归一由 {@link FactsRouteEntryNormalizer} 承载（扫描期 worker facts
 * 接线在 PR-F）；配置声明式入口（web.xml/struts/spring-xml/dubbo XML）并轨在 PR-F。</p>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class EntryInventoryService {

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;

    @Value("${ai.audit.entry-inventory.enabled:true}")
    private boolean enabled;

    private final com.codeaudit.code_audit_backend.scan.config.StrutsXmlEntryParser strutsXmlEntryParser =
            new com.codeaudit.code_audit_backend.scan.config.StrutsXmlEntryParser();
    private final com.codeaudit.code_audit_backend.scan.config.WebXmlEntryParser webXmlEntryParser =
            new com.codeaudit.code_audit_backend.scan.config.WebXmlEntryParser();
    private final com.codeaudit.code_audit_backend.scan.config.SpringXmlEntryParser springXmlEntryParser =
            new com.codeaudit.code_audit_backend.scan.config.SpringXmlEntryParser();

    private static final int MAX_FILES = 20000;
    private static final int MAX_ENTRIES = 5000;
    private static final int MAX_SOURCE_BYTES = 2 * 1024 * 1024;

    @PostConstruct
    void ensureSchema() {
        jdbcTemplate.execute("create table if not exists entry_inventory ("
                + "id bigint auto_increment primary key, "
                + "project_id bigint not null, "
                + "scan_task_id bigint, "
                + "framework varchar(64) not null, "
                + "entry_kind varchar(48) not null, "
                + "http_method varchar(16), "
                + "route varchar(512), "
                + "class_name varchar(255), "
                + "class_fqn varchar(512), "
                + "method_name varchar(255) not null, "
                + "logical_id varchar(768), "
                + "file_path varchar(1024), "
                + "line int, "
                + "param_profile_json text, "
                + "priority_score int not null default 1, "
                + "created_at timestamp not null default current_timestamp, "
                + "index idx_entry_inventory_project (project_id, priority_score))");
    }

    /** 扫描后采集并持久化（每项目覆盖写）。返回入口条数（失败/关闭返回 -1）。 */
    public int collectAndPersist(Long projectId, Long taskId, Path artifactPath) {
        if (!enabled || projectId == null || artifactPath == null || !Files.exists(artifactPath)) {
            return -1;
        }
        List<EntryRecord> entries = new ArrayList<EntryRecord>();
        try {
            Path normalized = artifactPath.toAbsolutePath().normalize();
            String lower = normalized.getFileName().toString().toLowerCase(Locale.ROOT);
            if (lower.endsWith(".zip") || lower.endsWith(".jar") || lower.endsWith(".war")) {
                collectZip(normalized, entries);
            } else if (Files.isDirectory(normalized)) {
                collectDirectory(normalized, entries, new int[]{0});
            }
        } catch (Exception e) {
            log.warn("[EntryInventory] 清单采集失败（不阻塞管线）projectId={} reason={}", projectId, e.getMessage());
            return -1;
        }
        if (entries.size() > MAX_ENTRIES) {
            entries = new ArrayList<EntryRecord>(entries.subList(0, MAX_ENTRIES));
        }
        try {
            persist(projectId, taskId, entries);
        } catch (Exception e) {
            log.warn("[EntryInventory] 清单持久化失败（不阻塞管线）projectId={} reason={}", projectId, e.getMessage());
            return -1;
        }
        return entries.size();
    }

    /** 读项目当前入口清单（巡检编排/测试消费；按优先级降序）。 */
    public List<EntryRecord> loadEntries(Long projectId) {
        List<EntryRecord> records = new ArrayList<EntryRecord>();
        try {
            List<Map<String, Object>> rows = jdbcTemplate.queryForList(
                    "select framework, entry_kind, http_method, route, class_name, class_fqn, method_name, "
                            + "logical_id, file_path, line, param_profile_json, priority_score "
                            + "from entry_inventory where project_id = ? order by priority_score desc, id",
                    projectId);
            for (Map<String, Object> row : rows) {
                EntryRecord record = new EntryRecord();
                record.setFramework(String.valueOf(row.get("framework")));
                record.setEntryKind(EntryRecord.EntryKind.valueOf(String.valueOf(row.get("entry_kind"))));
                record.setHttpMethod((String) row.get("http_method"));
                record.setRoute((String) row.get("route"));
                record.setClassName((String) row.get("class_name"));
                record.setClassFqn((String) row.get("class_fqn"));
                record.setMethodName(String.valueOf(row.get("method_name")));
                record.setLogicalId((String) row.get("logical_id"));
                record.setFilePath((String) row.get("file_path"));
                record.setLine(row.get("line") != null ? ((Number) row.get("line")).intValue() : 0);
                record.setPriorityScore(((Number) row.get("priority_score")).intValue());
                String profileJson = (String) row.get("param_profile_json");
                if (profileJson != null && !profileJson.isEmpty()) {
                    record.setParamProfile(objectMapper.readValue(profileJson, EntryRecord.ParamProfile.class));
                }
                records.add(record);
            }
        } catch (Exception e) {
            log.warn("[EntryInventory] 清单读取失败 projectId={} reason={}", projectId, e.getMessage());
        }
        return records;
    }

    private void collectZip(Path zipPath, List<EntryRecord> entries) throws Exception {
        int[] fileCount = {0};
        try (ZipFile zip = new ZipFile(zipPath.toFile())) {
            Enumeration<? extends ZipEntry> zipEntries = zip.entries();
            while (zipEntries.hasMoreElements() && entries.size() < MAX_ENTRIES) {
                ZipEntry entry = zipEntries.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }
                String name = entry.getName().replace('\\', '/');
                if (name.contains("node_modules/") || name.contains("vendor/")
                        || name.contains("/.git/") || name.contains("__MACOSX") || name.contains("/test/")
                        || name.startsWith("test/")) {
                    continue;
                }
                if (entry.getSize() > MAX_SOURCE_BYTES) {
                    continue;
                }
                if (name.endsWith(".java")) {
                    if (++fileCount[0] > MAX_FILES) {
                        log.warn("[EntryInventory] 文件数超上限截断 projectId 扫描 path={}", zipPath);
                        break;
                    }
                    entries.addAll(AnnotationRouteEntryExtractor.extract(readText(zip, entry), name));
                } else if (name.endsWith(".go")) {
                    // TODO-191 PR-F：Go 近似入口（Handler 形参形态）
                    if (++fileCount[0] > MAX_FILES) {
                        log.warn("[EntryInventory] 文件数超上限截断 projectId 扫描 path={}", zipPath);
                        break;
                    }
                    entries.addAll(GoSourceEntryExtractor.extract(readText(zip, entry), name));
                } else if (name.endsWith(".js") || name.endsWith(".ts")) {
                    // Node.js 入口提取（多语言基准驱动，2026-11-01）
                    if (++fileCount[0] > MAX_FILES) {
                        break;
                    }
                    entries.addAll(NodeSourceEntryExtractor.extract(readText(zip, entry), name));
                } else if (name.endsWith(".cs")) {
                    // C# 入口提取（多语言基准驱动，2026-11-01）
                    if (++fileCount[0] > MAX_FILES) {
                        break;
                    }
                    entries.addAll(CsharpSourceEntryExtractor.extract(readText(zip, entry), name));
                } else if (name.endsWith(".php")) {
                    // PHP 入口提取（调研 §10-4：Route:: 定义 + ThinkPHP 控制器约定路由）
                    if (++fileCount[0] > MAX_FILES) {
                        break;
                    }
                    entries.addAll(PHPSourceEntryExtractor.extract(readText(zip, entry), name));
                } else if (name.endsWith(".py")) {
                    // Python 入口提取（调研 §10-4：装饰器路由 + Django path()）
                    if (++fileCount[0] > MAX_FILES) {
                        break;
                    }
                    entries.addAll(PythonSourceEntryExtractor.extract(readText(zip, entry), name));
                } else if (name.endsWith(".xml")) {
                    // TODO-191 PR-F：配置声明式入口并轨（web.xml/struts/spring-xml/dubbo）
                    appendConfigEntries(fileNameOf(name), readText(zip, entry), entries);
                }
            }
        }
    }

    private void collectDirectory(Path dir, List<EntryRecord> entries, int[] fileCount) throws Exception {
        try (java.util.stream.Stream<Path> children = Files.list(dir)) {
            for (Path child : (Iterable<Path>) children::iterator) {
                if (entries.size() >= MAX_ENTRIES) {
                    return;
                }
                String name = child.getFileName().toString();
                if (Files.isDirectory(child)) {
                    String lower = name.toLowerCase(Locale.ROOT);
                    if ("node_modules".equals(lower) || "vendor".equals(lower) || ".git".equals(lower)
                            || "test".equals(lower) || "target".equals(lower) || "build".equals(lower)) {
                        continue;
                    }
                    collectDirectory(child, entries, fileCount);
                } else if (isSupportedSource(name) && Files.size(child) <= MAX_SOURCE_BYTES) {
                    if (++fileCount[0] > MAX_FILES) {
                        log.warn("[EntryInventory] 文件数超上限截断 path={}", dir);
                        return;
                    }
                    String source = new String(Files.readAllBytes(child), StandardCharsets.UTF_8);
                    String relative = dir.relativize(child.getParent() != null ? child.getParent() : child).toString();
                    String path = relative.isEmpty() ? name : relative.replace('\\', '/') + "/" + name;
                    entries.addAll(extractByExtension(name, source, path));
                }
            }
        }
    }

    private void persist(Long projectId, Long taskId, List<EntryRecord> entries) throws Exception {
        jdbcTemplate.update("delete from entry_inventory where project_id = ?", projectId);
        if (entries.isEmpty()) {
            return;
        }
        List<Object[]> batch = new ArrayList<Object[]>(entries.size());
        for (EntryRecord record : entries) {
            batch.add(new Object[]{
                    projectId, taskId, record.getFramework(), record.getEntryKind().name(),
                    record.getHttpMethod(), record.getRoute(), record.getClassName(), record.getClassFqn(),
                    record.getMethodName(), record.getLogicalId(), record.getFilePath(), record.getLine(),
                    objectMapper.writeValueAsString(record.getParamProfile()), record.getPriorityScore()});
        }
        jdbcTemplate.batchUpdate(
                "insert into entry_inventory (project_id, scan_task_id, framework, entry_kind, http_method, "
                        + "route, class_name, class_fqn, method_name, logical_id, file_path, line, "
                        + "param_profile_json, priority_score) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                batch);
    }

    private static String fileNameOf(String entryName) {
        int slash = Math.max(entryName.lastIndexOf('/'), entryName.lastIndexOf('\\'));
        return slash >= 0 ? entryName.substring(slash + 1) : entryName;
    }

    /** 目录采集支持的语言面（与 collectZip 分支对齐：调研 §10-4 前 js/ts/cs/php/py 目录形态缺失）。 */
    private static boolean isSupportedSource(String name) {
        return name.endsWith(".java") || name.endsWith(".go") || name.endsWith(".js")
                || name.endsWith(".ts") || name.endsWith(".cs") || name.endsWith(".php")
                || name.endsWith(".py");
    }

    private static List<EntryRecord> extractByExtension(String name, String source, String path) {
        if (name.endsWith(".java")) {
            return AnnotationRouteEntryExtractor.extract(source, path);
        }
        if (name.endsWith(".go")) {
            return GoSourceEntryExtractor.extract(source, path);
        }
        if (name.endsWith(".js") || name.endsWith(".ts")) {
            return NodeSourceEntryExtractor.extract(source, path);
        }
        if (name.endsWith(".cs")) {
            return CsharpSourceEntryExtractor.extract(source, path);
        }
        if (name.endsWith(".php")) {
            return PHPSourceEntryExtractor.extract(source, path);
        }
        if (name.endsWith(".py")) {
            return PythonSourceEntryExtractor.extract(source, path);
        }
        return java.util.Collections.emptyList();
    }

    /** 配置声明式入口并轨（ProjectGlobalContextService 同款嗅探路由，简化复用解析器）。 */
    private void appendConfigEntries(String fileName, String content, List<EntryRecord> entries) {
        if (content == null || content.trim().isEmpty() || entries.size() >= MAX_ENTRIES) {
            return;
        }
        String head = content.length() > 8192 ? content.substring(0, 8192) : content;
        java.util.List<com.codeaudit.code_audit_backend.scan.config.FrameworkConfigEntryRegistry.ConfigEntry> parsed;
        try {
            boolean strutsLike = fileName.startsWith("struts") || head.contains("<struts");
            boolean webXml = fileName.equals("web.xml") || head.contains("<web-app");
            if (strutsLike) {
                parsed = strutsXmlEntryParser.parse(content).getEntries();
            } else if (webXml) {
                parsed = webXmlEntryParser.parse(content);
            } else if (head.contains("<beans") || head.contains("dubbo:service")) {
                parsed = springXmlEntryParser.parse(content);
            } else {
                return;
            }
        } catch (Exception e) {
            log.debug("[EntryInventory] 配置入口解析失败 file={} reason={}", fileName, e.getMessage());
            return;
        }
        for (com.codeaudit.code_audit_backend.scan.config.FrameworkConfigEntryRegistry.ConfigEntry config
                : parsed) {
            if (entries.size() >= MAX_ENTRIES) {
                return;
            }
            EntryRecord record = new EntryRecord();
            record.setFramework(config.getKind().framework());
            record.setEntryKind(EntryRecord.EntryKind.CONFIG_DECLARED);
            record.setRoute(config.getRoute());
            record.setClassName(config.getClassName());
            record.setMethodName(config.getMethodName() != null ? config.getMethodName() : "");
            record.setFilePath(fileName);
            record.setLogicalId(fileName + "#" + record.getMethodName());
            EntryRecord.ParamProfile profile = record.getParamProfile();
            String lowerRoute = record.getRoute() != null ? record.getRoute().toLowerCase(Locale.ROOT) : "";
            profile.setAdminFlavored(lowerRoute.contains("admin") || lowerRoute.contains("manage")
                    || lowerRoute.contains("console"));
            profile.setWriteOperation(record.getMethodName().toLowerCase(Locale.ROOT).startsWith("delete")
                    || record.getMethodName().toLowerCase(Locale.ROOT).startsWith("update")
                    || record.getMethodName().toLowerCase(Locale.ROOT).startsWith("save"));
            record.setPriorityScore(1 + (profile.isAdminFlavored() ? 4 : 0)
                    + (profile.isWriteOperation() ? 2 : 0));
            entries.add(record);
        }
    }

    private static String readText(ZipFile zip, ZipEntry entry) throws Exception {
        try (InputStream input = zip.getInputStream(entry);
             java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream()) {
            byte[] chunk = new byte[8192];
            int n;
            while ((n = input.read(chunk)) > 0) {
                buffer.write(chunk, 0, n);
            }
            return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
        }
    }
}
