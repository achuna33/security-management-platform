package com.codeaudit.code_audit_backend.controller;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.neo4j.driver.Driver;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.codeaudit.code_audit_backend.scan.ScanTaskProgressBridge;
import com.codeaudit.code_audit_backend.service.Neo4jGraphHealthService;
import com.codeaudit.code_audit_backend.service.Neo4jService;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import org.springframework.beans.factory.annotation.Autowired;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@RestController
@RequestMapping("/api/neo4j")
public class Neo4jController {

    @Value("${spring.neo4j.uri}")
    private String neo4jUri;

    @Value("${spring.neo4j.authentication.username}")
    private String neo4jUsername;

    @Value("${spring.neo4j.authentication.password}")
    private String neo4jPassword;

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    private static final Logger log = LoggerFactory.getLogger(Neo4jController.class);

    private final Neo4jService neo4jService;
    private final Neo4jGraphHealthService neo4jGraphHealthService;
    private final ScanTaskProgressBridge scanTaskProgressBridge;
    private final Driver neo4jDriver;

    @Autowired
    public Neo4jController(
            Neo4jService neo4jService,
            Neo4jGraphHealthService neo4jGraphHealthService,
            ScanTaskProgressBridge scanTaskProgressBridge,
            Driver neo4jDriver) {
        this.neo4jService = neo4jService;
        this.neo4jGraphHealthService = neo4jGraphHealthService;
        this.scanTaskProgressBridge = scanTaskProgressBridge;
        this.neo4jDriver = neo4jDriver;
    }

    @GetMapping("/health")
    public ResponseEntity<?> checkHealth(Long projectId, Boolean includeIntegrity) {
        long start = System.currentTimeMillis();
        Map<String, Object> response = new HashMap<>();
        response.put("uri", neo4jUri);
        response.put("username", neo4jUsername);
        response.put("password", neo4jPassword != null && !neo4jPassword.isEmpty() ? "******" : "未设置");
        try (org.neo4j.driver.Session session = neo4jDriver.session()) {
            session.run("RETURN 1 AS ok").single();
            response.put("status", "ok");
            response.put("message", "Neo4j连接正常");
            response.put("latencyMs", System.currentTimeMillis() - start);
            if (projectId != null || Boolean.TRUE.equals(includeIntegrity)) {
                response.put("graphIntegrity", neo4jGraphHealthService.check(projectId));
            }
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            Map<String, Object> details = new HashMap<>();
            details.put("uri", neo4jUri);
            details.put("username", neo4jUsername);
            details.put("latencyMs", System.currentTimeMillis() - start);
            return ResponseEntity.status(ErrorCode.SERVICE_UNAVAILABLE.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.SERVICE_UNAVAILABLE,
                            "Neo4j连接失败: " + e.getMessage(), details));
        }
    }

    @GetMapping("/test-connection")
    public ResponseEntity<?> testConnection() {
        try {
            try (org.neo4j.driver.Session session = neo4jDriver.session()) {
                session.run("MATCH (n) RETURN count(n) AS count").single();
            }

            Map<String, Object> response = new HashMap<>();
            response.put("status", "ok");
            response.put("message", "Neo4j连接成功！");
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR,
                            "Neo4j连接失败: " + e.getMessage(), null));
        }
    }

    /**
     * 将项目文件解析调用方法后保存至 Neo4j（后台异步执行）。
     *
     * @deprecated 请使用 {@code POST /api/scan-tasks}。本接口仅用于单独重建关系图。
     */
    @Deprecated
    @GetMapping("/save-method-call-graph")
    public ResponseEntity<?> saveMethodCallGraph(String filename, Long projectId) {
        Map<String, Object> response = new HashMap<>();
        response.put("status", "gone");
        response.put("message", "该接口已停用，请使用 POST /api/scan-tasks");
        response.put("deprecated", true);
        response.put("deprecation", "请改用 POST /api/scan-tasks；进度见 GET /api/audit-tasks/{taskId}/progress");
        return ResponseEntity.status(HttpStatus.GONE)
                .header("Deprecation", "true")
                .header("Link", "</api/scan-tasks>; rel=\"successor-version\"")
                .body(response);
    }

    /**
     * 查询Neo4j数据库中的数据条目数量
     *
     * @param projectId 项目ID（可选，不指定则查询所有项目）
     * @return 响应结果
     */
    @GetMapping("/count-methods")
    public ResponseEntity<?> countMethods(Long projectId) {
        try {
            String query;
            if (projectId != null) {
                query = "MATCH (m:Method) WHERE m.projectId = $projectId "
                        + "AND coalesce(m.pendingGraphBuildNew, false) = false "
                        + "RETURN count(m) AS count";
            } else {
                query = "MATCH (m:Method) "
                        + "WHERE coalesce(m.pendingGraphBuildNew, false) = false "
                        + "RETURN count(m) AS count";
            }

            long count = 0;
            try (org.neo4j.driver.Session session = neo4jDriver.session()) {
                org.neo4j.driver.Result result;
                if (projectId != null) {
                    result = session.run(query, org.neo4j.driver.Values.parameters("projectId", projectId));
                } else {
                    result = session.run(query);
                }

                if (result.hasNext()) {
                    count = result.next().get("count").asLong();
                }
            }

            Map<String, Object> response = new HashMap<>();
            response.put("status", "ok");
            response.put("message", "查询成功");
            response.put("count", count);
            if (projectId != null) {
                response.put("projectId", projectId);
            }
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR,
                            "查询失败: " + e.getMessage(), null));
        }
    }

    /**
     * 查询所有项目的方法调用关系图数据
     *
     * @return 响应结果
     */
    @GetMapping("/list-projects")
    public ResponseEntity<?> listProjects() {
        try {
            String query = "MATCH (m:Method) "
                    + "WHERE coalesce(m.pendingGraphBuildNew, false) = false "
                    + "WITH m.projectId AS projectId, count(m) AS count RETURN projectId, count";

            java.util.List<java.util.Map<String, Object>> projects = new java.util.ArrayList<>();
            try (org.neo4j.driver.Session session = neo4jDriver.session()) {
                org.neo4j.driver.Result result = session.run(query);
                while (result.hasNext()) {
                    org.neo4j.driver.Record record = result.next();
                    java.util.Map<String, Object> project = new java.util.HashMap<>();
                    project.put("projectId", record.get("projectId").asLong());
                    project.put("count", record.get("count").asLong());
                    projects.add(project);
                }
            }

            Map<String, Object> response = new HashMap<>();
            response.put("status", "ok");
            response.put("message", "查询成功");
            response.put("projects", projects);
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR,
                            "查询失败: " + e.getMessage(), null));
        }
    }

    /**
     * 按归档内文件路径查询调用关系图（Phase 2 起 Go 按文件、Java 按类名统一走本端点，
     * 收敛前端裸拼 Cypher 双轨）。
     *
     * <p>响应体与 {@code POST /api/neo4j/execute-query} 成功体同构（status/message/results），
     * 前端 {@code Neo4jRelationGraphView} 可零改消费；额外 meta 携带命中的 file/className、
     * fallback 标记与 hasGoGraph（仅空结果时计算，用于前端区分「未落图」与「该文件无边」）。
     * 查询为参数化只读 Cypher，并对 m/other/r 三侧过滤 pending 未晋升节点（与库内读查询范式一致）。
     */
    @GetMapping("/call-graph/by-file")
    public ResponseEntity<?> callGraphByFile(@RequestParam Long projectId,
            @RequestParam String entryName,
            @RequestParam(required = false) String language) {
        if (projectId == null) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "projectId 不能为空", null));
        }
        String normalizedFile = normalizeEntryPath(entryName);
        if (normalizedFile == null || normalizedFile.isEmpty()) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "entryName 不能为空", null));
        }
        String resolvedLanguage = resolveCallGraphLanguage(language, normalizedFile);
        if ("java".equals(resolvedLanguage)) {
            return callGraphByClass(projectId, normalizedFile);
        }
        if (!"go".equals(resolvedLanguage) && !"php".equals(resolvedLanguage)) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST,
                            "by-file 调用图仅支持 go / java / php，无法按扩展名推断: " + normalizedFile, null));
        }
        try {
            java.util.Map<String, Object> parameters = new HashMap<>();
            parameters.put("projectId", projectId);
            parameters.put("file", normalizedFile);
            parameters.put("language", resolvedLanguage);
            List<java.util.Map<String, Object>> results =
                    neo4jService.executeQuery(FILE_CALL_GRAPH_BY_FILE_CYPHER, parameters);

            String matchedFile = normalizedFile;
            boolean fallbackUsed = false;
            if (results.isEmpty()) {
                String uniqueFile = findUniqueFileByBasename(projectId, resolvedLanguage, basenameOf(normalizedFile));
                if (uniqueFile != null && !uniqueFile.equals(normalizedFile)) {
                    log.warn("[call-graph/by-file] exact 未命中，basename fallback: projectId={} 入参={} 命中={}",
                            projectId, normalizedFile, uniqueFile);
                    parameters.put("file", uniqueFile);
                    results = neo4jService.executeQuery(FILE_CALL_GRAPH_BY_FILE_CYPHER, parameters);
                    matchedFile = uniqueFile;
                    fallbackUsed = true;
                }
            }

            Map<String, Object> response = new HashMap<>();
            response.put("status", "ok");
            response.put("message", "查询成功");
            response.put("results", results);
            Map<String, Object> meta = new HashMap<>();
            meta.put("language", resolvedLanguage);
            meta.put("file", matchedFile);
            meta.put("queryMode", "by-file");
            meta.put("fallback", fallbackUsed);
            // B4：空结果时区分「项目未落图（未扫描/降级完成）」与「该文件无边」；
            // 降级路径（submitCompat）不写任何 Method 节点，hasGraph=false 即其信号。
            meta.put("hasGoGraph", !results.isEmpty() || hasNonPendingGoMethods(projectId, resolvedLanguage));
            response.put("meta", meta);
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR,
                            "查询执行失败: " + e.getMessage(), null));
        }
    }

    /** Java 分支：entryName 归一为 JVM 类全名后按 className 查询（与原前端拼 Cypher 行为零回归）。 */
    private ResponseEntity<?> callGraphByClass(Long projectId, String entryName) {
        String className = entryNameToJvmClassName(entryName);
        try {
            java.util.Map<String, Object> parameters = new HashMap<>();
            parameters.put("projectId", projectId);
            parameters.put("className", className);
            List<java.util.Map<String, Object>> results =
                    neo4jService.executeQuery(JAVA_CALL_GRAPH_BY_CLASS_CYPHER, parameters);

            Map<String, Object> response = new HashMap<>();
            response.put("status", "ok");
            response.put("message", "查询成功");
            response.put("results", results);
            Map<String, Object> meta = new HashMap<>();
            meta.put("language", "java");
            meta.put("className", className);
            meta.put("queryMode", "by-class");
            meta.put("fallback", false);
            response.put("meta", meta);
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR,
                            "查询执行失败: " + e.getMessage(), null));
        }
    }

    /**
     * 按文件一跳邻域（go / php 共用，语言参数化）：调用方与被调方双向；三重 pending 过滤
     * 防止扫描进行中/半途回滚时查出未晋升脏节点（范式同 MethodRepository.findCallRelationsByClassName）。
     */
    private static final String FILE_CALL_GRAPH_BY_FILE_CYPHER =
            "MATCH (m:Method)-[r:CALLS]-(other:Method) "
            + "WHERE m.projectId = $projectId AND other.projectId = $projectId "
            + "AND m.language = $language AND m.file = $file "
            + "AND coalesce(m.pendingGraphBuildNew, false) = false "
            + "AND coalesce(other.pendingGraphBuildNew, false) = false "
            + "AND coalesce(r.pendingGraphBuildNew, false) = false "
            + "RETURN m, r, other LIMIT 500";

    /**
     * Java 一跳邻域：className 精确匹配（与原前端行为一致，不前缀展开内部类）；
     * 旧图节点无 language 属性，coalesce 兜底为 java。
     */
    private static final String JAVA_CALL_GRAPH_BY_CLASS_CYPHER =
            "MATCH (m:Method)-[r:CALLS]-(other:Method) "
            + "WHERE m.projectId = $projectId AND other.projectId = $projectId "
            + "AND coalesce(m.language, 'java') = 'java' "
            + "AND m.className = $className "
            + "AND coalesce(m.pendingGraphBuildNew, false) = false "
            + "AND coalesce(other.pendingGraphBuildNew, false) = false "
            + "AND coalesce(r.pendingGraphBuildNew, false) = false "
            + "RETURN m, r, other LIMIT 500";

    /** basename 唯一性探测（go / php 共用，语言参数化）：仅当恰好一个文件命中时才允许 fallback（LIMIT 2 即可判定歧义）。 */
    private static final String FILE_UNIQUE_FILE_BY_BASENAME_CYPHER =
            "MATCH (m:Method) "
            + "WHERE m.projectId = $projectId AND m.language = $language "
            + "AND coalesce(m.pendingGraphBuildNew, false) = false "
            + "AND m.file ENDS WITH '/' + $basename "
            + "RETURN DISTINCT m.file AS file LIMIT 2";

    private static final String GRAPH_METHOD_COUNT_CYPHER =
            "MATCH (m:Method) "
            + "WHERE m.projectId = $projectId AND m.language = $language "
            + "AND coalesce(m.pendingGraphBuildNew, false) = false "
            + "RETURN count(m) AS count";

    private boolean hasNonPendingGoMethods(Long projectId, String language) {
        try {
            java.util.Map<String, Object> parameters = new HashMap<>();
            parameters.put("projectId", projectId);
            parameters.put("language", language);
            List<java.util.Map<String, Object>> rows =
                    neo4jService.executeQuery(GRAPH_METHOD_COUNT_CYPHER, parameters);
            if (rows.isEmpty()) {
                return false;
            }
            Object count = rows.get(0).get("count");
            return count instanceof Number && ((Number) count).longValue() > 0;
        } catch (Exception e) {
            log.warn("[call-graph/by-file] hasGoGraph 探测失败，按 false 处理: {}", e.getMessage());
            return false;
        }
    }

    /**
     * 归档 entry → JVM 类全名。与前端原 {@code entryNameToJvmClassName} 语义保持一致
     * （BOOT-INF/classes 剥离、扩展名剥离、/ → .），保证迁移后查询键零漂移。
     */
    static String entryNameToJvmClassName(String entryName) {
        String className = entryName;
        if (className.startsWith("BOOT-INF/classes/")) {
            className = className.substring("BOOT-INF/classes/".length());
        }
        String lower = className.toLowerCase();
        if (lower.endsWith(".class")) {
            className = className.substring(0, className.length() - ".class".length());
        } else if (lower.endsWith(".java")) {
            className = className.substring(0, className.length() - ".java".length());
        }
        return className.replace('/', '.');
    }

    private String findUniqueFileByBasename(Long projectId, String language, String basename) {
        if (basename == null || basename.isEmpty()) {
            return null;
        }
        java.util.Map<String, Object> parameters = new HashMap<>();
        parameters.put("projectId", projectId);
        parameters.put("language", language);
        parameters.put("basename", basename);
        List<java.util.Map<String, Object>> rows =
                neo4jService.executeQuery(FILE_UNIQUE_FILE_BY_BASENAME_CYPHER, parameters);
        if (rows.size() != 1) {
            return null;
        }
        Object file = rows.get(0).get("file");
        return file != null ? String.valueOf(file) : null;
    }

    /** 归档路径归一：反斜杠转正斜杠、去前导 ./ 与前导 /（与 Worker 落库侧 normalizeZipEntryName 语义对齐）。 */
    static String normalizeEntryPath(String raw) {
        if (raw == null) {
            return null;
        }
        String normalized = raw.trim().replace('\\', '/');
        while (normalized.startsWith("./")) {
            normalized = normalized.substring(2);
        }
        while (normalized.startsWith("/")) {
            normalized = normalized.substring(1);
        }
        return normalized;
    }

    static String basenameOf(String path) {
        if (path == null) {
            return null;
        }
        int index = path.lastIndexOf('/');
        return index >= 0 ? path.substring(index + 1) : path;
    }

    /** language 显式参数优先；缺省按扩展名推断（.go→go，.java/.class→java，.php→php）。 */
    static String resolveCallGraphLanguage(String explicit, String entryName) {
        if (explicit != null && !explicit.trim().isEmpty()) {
            return explicit.trim().toLowerCase();
        }
        String lower = entryName.toLowerCase();
        if (lower.endsWith(".go")) {
            return "go";
        }
        if (lower.endsWith(".java") || lower.endsWith(".class")) {
            return "java";
        }
        if (lower.endsWith(".php")) {
            return "php";
        }
        return "unknown";
    }

    /**
     * 执行Cypher查询语句，用于关系图查询
     *
     * @param request 查询请求，包含cypher语句
     * @return 响应结果
     */
    @PostMapping("/execute-query")
    public ResponseEntity<?> executeQuery(@RequestBody Map<String, String> request) {
        try {
            String cypherQuery = request.get("cypher");
            if (cypherQuery == null || cypherQuery.trim().isEmpty()) {
                return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                        .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "查询语句不能为空", null));
            }
            java.util.List<java.util.Map<String, Object>> results = neo4jService.executeQuery(cypherQuery);

            Map<String, Object> response = new HashMap<>();
            response.put("status", "ok");
            response.put("message", "查询成功");
            response.put("results", results);
            response.put("query", cypherQuery);
            return ResponseEntity.ok(response);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        } catch (Exception e) {
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR,
                            "查询执行失败: " + e.getMessage(), null));
        }
    }

    /**
     * 查询解析进度（legacy 桥接）。
     *
     * @deprecated 请使用 {@code GET /api/audit-tasks/{taskId}/progress}
     */
    @Deprecated
    @GetMapping("/parse-progress")
    public ResponseEntity<?> getParseProgress(Long projectId) {
        try {
            if (projectId == null) {
                return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                        .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "项目ID不能为空", null));
            }
            Map<String, Object> body = scanTaskProgressBridge.buildParseProgressResponse(projectId);
            body.put("deprecated", true);
            body.put("deprecation", "请改用 GET /api/audit-tasks/{taskId}/progress");
            return ResponseEntity.ok()
                    .header("Deprecation", "true")
                    .header("Link", "</api/audit-tasks/{id}/progress>; rel=\"successor-version\"")
                    .body(body);
        } catch (Exception e) {
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR,
                            "获取进度失败: " + e.getMessage(), null));
        }
    }
}
