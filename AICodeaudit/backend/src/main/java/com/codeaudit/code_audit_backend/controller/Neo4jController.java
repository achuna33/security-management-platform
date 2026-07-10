package com.codeaudit.code_audit_backend.controller;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;

import com.codeaudit.code_audit_backend.scan.CallGraphParseService;
import com.codeaudit.code_audit_backend.scan.ScanTaskProgressBridge;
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
    private final CallGraphParseService callGraphParseService;
    private final ScanTaskProgressBridge scanTaskProgressBridge;

    @Autowired
    public Neo4jController(
            Neo4jService neo4jService,
            CallGraphParseService callGraphParseService,
            ScanTaskProgressBridge scanTaskProgressBridge) {
        this.neo4jService = neo4jService;
        this.callGraphParseService = callGraphParseService;
        this.scanTaskProgressBridge = scanTaskProgressBridge;
    }

    @GetMapping("/health")
    public ResponseEntity<?> checkHealth() {
        Map<String, Object> response = new HashMap<>();
        response.put("status", "info");
        response.put("message", "Neo4j配置信息");
        response.put("uri", neo4jUri);
        response.put("username", neo4jUsername);
        response.put("password", neo4jPassword != null && !neo4jPassword.isEmpty() ? "******" : "未设置");
        response.put("note", "Neo4j服务正在运行在端口7687，但需要正确的用户名和密码才能连接。");
        return ResponseEntity.ok(response);
    }

    @GetMapping("/test-connection")
    public ResponseEntity<?> testConnection() {
        try {
            org.neo4j.driver.AuthToken authToken = org.neo4j.driver.AuthTokens.basic(neo4jUsername, neo4jPassword);
            org.neo4j.driver.Driver driver = org.neo4j.driver.GraphDatabase.driver(neo4jUri, authToken);

            try (org.neo4j.driver.Session session = driver.session()) {
                session.run("MATCH (n) RETURN count(n) AS count").single();
            }

            driver.close();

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
        try {
            Path uploadDirPath = Paths.get(uploadFilePath);
            if (!Files.exists(uploadDirPath)) {
                Files.createDirectories(uploadDirPath);
            }
            Path artifactPath = callGraphParseService.resolveUploadedArtifactPath(filename);
            if (artifactPath == null) {
                Path primary = Paths.get(uploadFilePath).resolve(filename == null ? "" : filename.replace("\\", "/"))
                        .normalize();
                Map<String, Object> err = new HashMap<>();
                err.put("status", "error");
                err.put("message", "上传文件/目录不存在或已被删除，请重新操作后再解析。配置路径: " + primary.toAbsolutePath());
                return ResponseEntity.badRequest().body(err);
            }

            try {
                callGraphParseService.assertArtifactIntegrity(artifactPath, filename, projectId);
            } catch (IllegalStateException integrityEx) {
                Map<String, Object> err = new HashMap<>();
                err.put("status", "error");
                err.put("message", integrityEx.getMessage());
                return ResponseEntity.status(409).body(err);
            }

            new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        callGraphParseService.parseCallGraph(projectId, filename, null);
                    } catch (Exception e) {
                        log.error("解析项目文件时出错: {}", e.getMessage(), e);
                    }
                }
            }).start();

            Map<String, Object> response = new HashMap<>();
            response.put("status", "ok");
            response.put("message", "解析任务已开始，正在后台处理...");
            response.put("filename", filename);
            response.put("projectId", projectId);
            response.put("deprecated", true);
            response.put("deprecation", "请改用 POST /api/scan-tasks；进度见 GET /api/audit-tasks/{taskId}/progress");
            return ResponseEntity.ok()
                    .header("Deprecation", "true")
                    .header("Link", "</api/scan-tasks>; rel=\"successor-version\"")
                    .body(response);

        } catch (Exception e) {
            Map<String, Object> err = new HashMap<>();
            err.put("status", "error");
            err.put("message", "保存方法调用关系失败: " + e.getMessage());
            return ResponseEntity.status(500).body(err);
        }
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
            org.neo4j.driver.AuthToken authToken = org.neo4j.driver.AuthTokens.basic(neo4jUsername, neo4jPassword);
            org.neo4j.driver.Driver driver = org.neo4j.driver.GraphDatabase.driver(neo4jUri, authToken);

            String query;
            if (projectId != null) {
                query = "MATCH (m:Method) WHERE m.projectId = $projectId RETURN count(m) AS count";
            } else {
                query = "MATCH (m:Method) RETURN count(m) AS count";
            }

            long count = 0;
            try (org.neo4j.driver.Session session = driver.session()) {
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

            driver.close();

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
            org.neo4j.driver.AuthToken authToken = org.neo4j.driver.AuthTokens.basic(neo4jUsername, neo4jPassword);
            org.neo4j.driver.Driver driver = org.neo4j.driver.GraphDatabase.driver(neo4jUri, authToken);

            String query = "MATCH (m:Method) WITH m.projectId AS projectId, count(m) AS count RETURN projectId, count";

            java.util.List<java.util.Map<String, Object>> projects = new java.util.ArrayList<>();
            try (org.neo4j.driver.Session session = driver.session()) {
                org.neo4j.driver.Result result = session.run(query);
                while (result.hasNext()) {
                    org.neo4j.driver.Record record = result.next();
                    java.util.Map<String, Object> project = new java.util.HashMap<>();
                    project.put("projectId", record.get("projectId").asLong());
                    project.put("count", record.get("count").asLong());
                    projects.add(project);
                }
            }

            driver.close();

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
