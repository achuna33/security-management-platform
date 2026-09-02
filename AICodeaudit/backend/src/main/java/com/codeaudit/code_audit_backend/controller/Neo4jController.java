package com.codeaudit.code_audit_backend.controller;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.neo4j.driver.Driver;

import java.util.HashMap;
import java.util.Map;

import com.codeaudit.code_audit_backend.scan.ScanTaskProgressBridge;
import com.codeaudit.code_audit_backend.service.Neo4jGraphHealthService;
import com.codeaudit.code_audit_backend.service.Neo4jService;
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
            response.put("status", "error");
            response.put("message", "Neo4j连接失败: " + e.getMessage());
            response.put("error", e.getMessage());
            response.put("latencyMs", System.currentTimeMillis() - start);
            return ResponseEntity.status(503).body(response);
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
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("status", "error");
            errorResponse.put("message", "Neo4j连接失败: " + e.getMessage());
            errorResponse.put("error", e.getMessage());
            return ResponseEntity.status(500).body(errorResponse);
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
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("status", "error");
            errorResponse.put("message", "查询失败: " + e.getMessage());
            errorResponse.put("error", e.getMessage());
            return ResponseEntity.status(500).body(errorResponse);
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
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("status", "error");
            errorResponse.put("message", "查询失败: " + e.getMessage());
            errorResponse.put("error", e.getMessage());
            return ResponseEntity.status(500).body(errorResponse);
        }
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
                Map<String, Object> errorResponse = new HashMap<>();
                errorResponse.put("status", "error");
                errorResponse.put("message", "查询语句不能为空");
                return ResponseEntity.badRequest().body(errorResponse);
            }
            java.util.List<java.util.Map<String, Object>> results = neo4jService.executeQuery(cypherQuery);

            Map<String, Object> response = new HashMap<>();
            response.put("status", "ok");
            response.put("message", "查询成功");
            response.put("results", results);
            response.put("query", cypherQuery);
            return ResponseEntity.ok(response);
        } catch (IllegalArgumentException e) {
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("status", "error");
            errorResponse.put("message", e.getMessage());
            errorResponse.put("error", e.getMessage());
            return ResponseEntity.badRequest().body(errorResponse);
        } catch (Exception e) {
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("status", "error");
            errorResponse.put("message", "查询执行失败: " + e.getMessage());
            errorResponse.put("error", e.getMessage());
            return ResponseEntity.status(500).body(errorResponse);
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
                Map<String, Object> errorResponse = new HashMap<>();
                errorResponse.put("status", "error");
                errorResponse.put("message", "项目ID不能为空");
                return ResponseEntity.badRequest().body(errorResponse);
            }
            Map<String, Object> body = scanTaskProgressBridge.buildParseProgressResponse(projectId);
            body.put("deprecated", true);
            body.put("deprecation", "请改用 GET /api/audit-tasks/{taskId}/progress");
            return ResponseEntity.ok()
                    .header("Deprecation", "true")
                    .header("Link", "</api/audit-tasks/{id}/progress>; rel=\"successor-version\"")
                    .body(body);
        } catch (Exception e) {
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("status", "error");
            errorResponse.put("message", "获取进度失败: " + e.getMessage());
            errorResponse.put("error", e.getMessage());
            return ResponseEntity.status(500).body(errorResponse);
        }
    }
}
