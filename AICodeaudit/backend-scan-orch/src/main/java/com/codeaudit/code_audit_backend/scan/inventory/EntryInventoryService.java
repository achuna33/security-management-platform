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
import com.codeaudit.code_audit_backend.utils.archive.ArchiveZips;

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

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private EvidenceSnapshotBuilder snapshotBuilder;

    @Value("${ai.audit.entry-inventory.enabled:true}")
    private boolean enabled;

    /**
     * TODO-212/PR-H（TODO-220）：非 HTTP 入口（MQ 监听器/定时任务/RPC/GQL）提取开关。
     * 默认 false=清单仅 Web 形态（现行为）；开启后并轨 noSessionContext 入口。
     */
    @Value("${ai.audit.non-http-entries.enabled:false}")
    private boolean nonHttpEntriesEnabled;

    /**
     * TODO-212/PR-C C4（TODO-215）：拦截器覆盖矩阵生产开关（纯事实产出面——entry-inventory
     * 同族先例，默认 true；消费闸 facts-injection-enabled 独立门控注入行为）。
     */
    @Value("${ai.audit.interceptor-coverage.enabled:true}")
    private boolean interceptorCoverageEnabled;

    /**
     * TODO-227 / W1：入口打分修正口径（{@link EntryScoring}）——路径变量一律算外部标识、读取类入口加权、
     * 运维/审核语义管理面信号。只影响巡检排序，不影响任何结论；清单随下次扫描重算。
     * 默认 false=原口径。
     */
    @Value("${ai.audit.entry-patrol.scoring-v2-enabled:false}")
    private boolean scoringV2Enabled;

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
        // TODO-212/PR-C C4（TODO-215）：拦截器覆盖矩阵表（随扫描覆盖式重建；调试/前端/审计消费三用）
        jdbcTemplate.execute("create table if not exists authz_control_coverage ("
                + "id bigint auto_increment primary key, "
                + "project_id bigint not null, "
                + "entry_logical_id varchar(768) not null, "
                + "route varchar(512), "
                + "http_method varchar(16), "
                + "coverage varchar(16) not null, "
                + "control_kind varchar(32), "
                + "control_pattern varchar(1024), "
                + "origin_ref varchar(1024), "
                + "scan_task_id bigint, "
                + "created_at timestamp not null default current_timestamp, "
                + "index idx_authz_coverage_project (project_id, coverage))");
    }

    /** 扫描后采集并持久化（每项目覆盖写）。返回入口条数（失败/关闭返回 -1）。 */
    public int collectAndPersist(Long projectId, Long taskId, Path artifactPath) {
        return collectAndPersist(projectId, taskId, artifactPath, null, null, null);
    }

    public int collectAndPersist(Long projectId, Long taskId, Path artifactPath,
            Map<String, Object> workerGraph, String language, String expectedSha256) {
        return collectAndPersist(projectId, taskId, artifactPath, workerGraph, language, expectedSha256, null);
    }

    public int collectAndPersist(Long projectId, Long taskId, Path artifactPath,
            Map<String, Object> workerGraph, String language, String expectedSha256,
            Map<String, Object> businessRelationFacts) {
        if (!enabled || projectId == null || artifactPath == null || !Files.exists(artifactPath)) {
            return -1;
        }
        List<EntryRecord> entries = new ArrayList<EntryRecord>();
        List<String> debts = new ArrayList<String>();
        EvidenceSnapshotBuilder.FrozenArtifact frozen = null;
        try {
            if (snapshotBuilder != null) {
                frozen = snapshotBuilder.freeze(projectId, artifactPath, expectedSha256);
                artifactPath = frozen.getArtifactPath();
            }
            Path normalized = artifactPath.toAbsolutePath().normalize();
            String lower = normalized.getFileName().toString().toLowerCase(Locale.ROOT);
            if (lower.endsWith(".zip") || lower.endsWith(".jar") || lower.endsWith(".war")) {
                collectZip(normalized, entries, debts);
            } else if (Files.isDirectory(normalized)) {
                collectDirectory(normalized, entries, new int[]{0});
                debts.add("LEGACY_DIRECTORY_COLLECTION_WITHOUT_FROZEN_SNAPSHOT");
            } else {
                debts.add("UNSUPPORTED_ARTIFACT_FORMAT");
            }
            for (EntryRecord entry : entries) {
                entry.getProvenance().add("source:entry-extractor");
                if (entry.getLanguage() == null) {
                    entry.setLanguage(sourceLanguage(entry.getFilePath(), language));
                }
            }
            if (workerGraph != null && workerGraph.get("routes") instanceof List) {
                try {
                    List<Map<String, Object>> routes = mapRows(workerGraph.get("routes"));
                    List<Map<String, Object>> nodes = mapRows(workerGraph.get("nodes"));
                    entries.addAll(FactsRouteEntryNormalizer.normalize(routes, nodes, language, null));
                } catch (IllegalArgumentException limit) {
                    debts.add(limit.getMessage());
                }
            }
        } catch (Exception e) {
            log.warn("[EntryInventory] 清单采集失败（不阻塞管线）projectId={} reason={}", projectId, e.getMessage());
            return -1;
        }
        if (entries.size() > MAX_ENTRIES) {
            debts.add("ENTRY_VARIANT_LIMIT");
            entries = new ArrayList<EntryRecord>(entries.subList(0, MAX_ENTRIES));
        }
        try {
            if (frozen != null) {
                snapshotBuilder.publish(frozen, taskId,
                        com.codeaudit.code_audit_backend.audit.ai.evidence.AuditWorkerFacts.combine(workerGraph, businessRelationFacts),
                        entries, debts);
            }
            persist(projectId, taskId, entries);
        } catch (Exception e) {
            log.warn("[EntryInventory] 清单持久化失败（不阻塞管线）projectId={} reason={}", projectId, e.getMessage());
            return -1;
        }
        // TODO-212/PR-C C4（TODO-215）：拦截器覆盖矩阵随扫描覆盖式重建（纯事实产出面；
        // 失败不阻塞管线、不回滚清单——审计消费侧另有会话内按需计算兜底）
        if (interceptorCoverageEnabled) {
            try {
                Path normalized = artifactPath.toAbsolutePath().normalize();
                String lower = normalized.getFileName().toString().toLowerCase(Locale.ROOT);
                if (lower.endsWith(".zip") || lower.endsWith(".jar") || lower.endsWith(".war")) {
                    rebuildCoverage(projectId, taskId, normalized, entries);
                }
            } catch (Exception e) {
                log.warn("[EntryInventory] 覆盖矩阵重建失败（不阻塞管线）projectId={} reason={}",
                        projectId, e.getMessage());
            }
        }
        return entries.size();
    }

    private static List<Map<String, Object>> mapRows(Object value) {
        List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
        if (value instanceof List) {
            for (Object row : (List<?>) value) {
                if (row instanceof Map) {
                    rows.add((Map<String, Object>) row);
                }
            }
        }
        return rows;
    }

    private static String sourceLanguage(String file, String fallback) {
        if (file != null) {
            if (file.endsWith(".java")) return "java";
            if (file.endsWith(".go")) return "go";
            if (file.endsWith(".ts") || file.endsWith(".tsx")) return "typescript";
            if (file.endsWith(".js") || file.endsWith(".jsx")) return "javascript";
            if (file.endsWith(".py")) return "python";
            if (file.endsWith(".php")) return "php";
            if (file.endsWith(".cs")) return "csharp";
        }
        return fallback;
    }

    /**
     * TODO-212/PR-C C4：覆盖矩阵覆盖式重建——ZipFile 直读提取控制注册表 → 对全部入口
     * 三态判定 → 每入口一行（COVERED 时每命中注册一行，带 kind/pattern/origin 定位）。
     */
    private void rebuildCoverage(Long projectId, Long taskId, Path zipPath, List<EntryRecord> entries)
            throws Exception {
        AuthzControlRegistry registry;
        try (ZipFile zip = ArchiveZips.open(zipPath.toFile())) {
            registry = AuthzControlRegistry.extractZip(zip);
        }
        jdbcTemplate.update("delete from authz_control_coverage where project_id = ?", projectId);
        if (entries.isEmpty()) {
            return;
        }
        List<Object[]> batch = new ArrayList<Object[]>();
        for (EntryRecord entry : entries) {
            AuthzCoverageComputer.Verdict verdict =
                    AuthzCoverageComputer.coverageOf(entry.getRoute(), registry);
            if (verdict.coverage() == AuthzCoverageComputer.Coverage.COVERED) {
                for (AuthzControlRegistry.Registration reg : verdict.matched()) {
                    batch.add(coverageRow(projectId, taskId, entry, verdict.coverage().name(),
                            reg.kind().name(), String.valueOf(reg.includePatterns()), reg.sourceRef()));
                }
            } else {
                batch.add(coverageRow(projectId, taskId, entry, verdict.coverage().name(), null, null, null));
            }
        }
        jdbcTemplate.batchUpdate(
                "insert into authz_control_coverage (project_id, entry_logical_id, route, http_method, "
                        + "coverage, control_kind, control_pattern, origin_ref, scan_task_id) "
                        + "values (?,?,?,?,?,?,?,?,?)",
                batch);
        log.info("[EntryInventory] 覆盖矩阵重建完成 projectId={} rows={} entries={}",
                projectId, batch.size(), entries.size());
    }

    private static Object[] coverageRow(Long projectId, Long taskId, EntryRecord entry, String coverage,
                                        String controlKind, String controlPattern, String originRef) {
        return new Object[]{projectId, entry.getLogicalId(), entry.getRoute(), entry.getHttpMethod(),
                coverage, controlKind, controlPattern, originRef, taskId};
    }

    /**
     * TODO-212/PR-C C4：读项目当前覆盖矩阵（/api/ai-audit/entry-patrol/coverage 端点供数；
     * 按入口聚合返回行，UNKNOWN/EXCLUDED 行 control_* 为 null）。
     */
    public List<Map<String, Object>> loadCoverage(Long projectId) {
        try {
            return jdbcTemplate.queryForList(
                    "select entry_logical_id, route, http_method, coverage, control_kind, control_pattern, "
                            + "origin_ref, scan_task_id, created_at from authz_control_coverage "
                            + "where project_id = ? order by coverage, entry_logical_id, id",
                    projectId);
        } catch (Exception e) {
            log.warn("[EntryInventory] 覆盖矩阵读取失败 projectId={} reason={}", projectId, e.getMessage());
            return new ArrayList<Map<String, Object>>();
        }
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

    private void collectZip(Path zipPath, List<EntryRecord> entries, List<String> debts) throws Exception {
        int[] fileCount = {0};
        try (ZipFile zip = ArchiveZips.open(zipPath.toFile())) {
            Enumeration<? extends ZipEntry> zipEntries = zip.entries();
            while (zipEntries.hasMoreElements()) {
                ZipEntry entry = zipEntries.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }
                String name = entry.getName().replace('\\', '/');
                if (entries.size() >= MAX_ENTRIES) {
                    debts.add("ENTRY_VARIANT_LIMIT");
                    break;
                }
                if (name.contains("node_modules/") || name.contains("vendor/")
                        || name.contains("/.git/") || name.contains("__MACOSX") || name.contains("/test/")
                        || name.startsWith("test/")) {
                    debts.add("SOURCE_PATH_EXCLUDED:" + name);
                    continue;
                }
                if (entry.getSize() > MAX_SOURCE_BYTES) {
                    debts.add("SOURCE_SIZE_LIMIT:" + name);
                    continue;
                }
                String lowerName = name.toLowerCase(Locale.ROOT);
                if (lowerName.endsWith(".cpp") || lowerName.endsWith(".c") || lowerName.endsWith(".h")
                        || lowerName.endsWith(".cc") || lowerName.endsWith(".rb")
                        || lowerName.endsWith(".kt") || lowerName.endsWith(".groovy")) {
                    debts.add("UNSUPPORTED_ENTRY_ADAPTER:" + name);
                }
                if (isSupportedSource(name) && fileCount[0] >= MAX_FILES) {
                    debts.add("SOURCE_FILE_LIMIT");
                    break;
                }
                if (name.endsWith(".java")) {
                    if (++fileCount[0] > MAX_FILES) {
                        log.warn("[EntryInventory] 文件数超上限截断 projectId 扫描 path={}", zipPath);
                        break;
                    }
                    String javaText = readText(zip, entry);
                    entries.addAll(AnnotationRouteEntryExtractor.extract(javaText, name, scoringV2Enabled));
                    // TODO-212/PR-H（TODO-220）：非 HTTP 入口并轨（开关默认关——清单形态零变化）
                    if (nonHttpEntriesEnabled) {
                        entries.addAll(NonHttpEntryExtractor.extract(javaText, name));
                    }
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
            if (fileCount[0] == 0) {
                debts.add("NO_SUPPORTED_SOURCE");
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

    private List<EntryRecord> extractByExtension(String name, String source, String path) {
        if (name.endsWith(".java")) {
            return AnnotationRouteEntryExtractor.extract(source, path, scoringV2Enabled);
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
                if (buffer.size() + n > MAX_SOURCE_BYTES) {
                    throw new java.io.IOException("SOURCE_SIZE_LIMIT:" + entry.getName());
                }
                buffer.write(chunk, 0, n);
            }
            return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
        }
    }
}
