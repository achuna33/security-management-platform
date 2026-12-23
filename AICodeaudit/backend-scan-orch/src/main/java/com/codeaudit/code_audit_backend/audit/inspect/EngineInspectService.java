package com.codeaudit.code_audit_backend.audit.inspect;

import com.codeaudit.code_audit_backend.analysis.worker.JavaDeepWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.PhpAnalysisWorkerClient;
import com.codeaudit.code_audit_backend.analysis.worker.WorkerInspectResponses;
import com.codeaudit.code_audit_backend.audit.cpg.CPGParseResult;
import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.controller.FileUploadController;
import com.codeaudit.code_audit_backend.scan.ProjectGraphMutationGuard;
import com.codeaudit.code_audit_backend.service.Neo4jService;
import com.codeaudit.code_audit_backend.service.UploadPathHealingService;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveEntryUtils;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveReadHandle;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveResolver;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveJars;

/**
 * 代码审计页四 Tab（结构树/语法树/属性图/调用链路）统一路由：
 * Server 只负责读归档与转发，语言分析能力落在对应分析引擎（worker）上。
 *
 * <ul>
 *   <li><b>php</b> → php-analysis-worker {@code POST /worker/v2/inspect/*}（源码由
 *       Server 读归档后内联下发，worker 不触碰制品路径，保持无状态）；</li>
 *   <li><b>go</b>   → ast 复用既有 go-analysis-worker ast-dump（经
 *       {@link FileUploadController#getJarFileAST} 的 .go 分支）；</li>
 *   <li><b>java 家族</b> → 单文件 {@code .java} AST 优先 java-analysis-worker
 *       {@code POST /worker/v1/inspect/ast}；不可达回落 JVM 门面
 *       （{@code source=server-jvm-facade}）。语法树/CPG 仍走门面（E-04 后续刀）；</li>
 *   <li><b>调用链路</b> → 跨文件链路读引擎扫描落库的 Neo4j Method/CALLS 图
 *       （查询口径与 Neo4jController by-file 一致）；PHP 在图未落库/未命中时
 *       降级为引擎按需单文件调用图（engine-on-demand）。</li>
 * </ul>
 *
 * <p>失败语义对齐 go ast-dump 契约：引擎不可用不抛 500，以 200 + 可读降级文本带内返回。</p>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class EngineInspectService {

    /** 与 go ast-dump / php worker InspectService.MAX_SOURCE_BYTES 对齐（512 KiB）。 */
    private static final int MAX_INSPECT_SOURCE_BYTES = 512 * 1024;

    private static final String SOURCE_ENGINE = "engine";
    private static final String SOURCE_JVM_FACADE = "server-jvm-facade";

    // ── Neo4j by-file / by-class：O-02 单一口径 {@link CallGraphByFileQueries} ──

    private final FileUploadController fileUploadController;
    private final PhpAnalysisWorkerClient phpAnalysisWorkerClient;
    private final com.codeaudit.code_audit_backend.analysis.worker.PythonAnalysisWorkerClient pythonAnalysisWorkerClient;
    private final JavaDeepWorkerClient javaDeepWorkerClient;
    private final UploadPathHealingService uploadPathHealingService;
    private final CPGParserEngine cpgParserEngine;
    private final ProjectGraphMutationGuard projectGraphMutationGuard;
    private final Neo4jService neo4jService;

    // ------------------------------------------------------------ 结构树 Tab（引擎 AST）

    public ResponseEntity<?> ast(String filename, String entryName) {
        if (isPhpEntry(entryName)) {
            return phpTextInspect(filename, entryName, "ast", "PHP AST",
                    (entry, source) -> phpAnalysisWorkerClient.inspectAst(entry, source).getAstText());
        }
        if (isPythonEntry(entryName) && pythonAnalysisWorkerClient != null
                && pythonAnalysisWorkerClient.inspectAvailable()) {
            return pythonWorkerAst(filename, entryName);
        }
        if (javaDeepWorkerClient != null && javaDeepWorkerClient.inspectAvailable()) {
            if (isJavaSourceEntry(entryName)) {
                return javaWorkerAst(filename, entryName);
            }
            if (isClassEntry(entryName)) {
                return javaWorkerAstClass(filename, entryName);
            }
        }
        // go ast-dump；java worker 不可用 → JVM 门面
        return withSource(fileUploadController.getJarFileAST(filename, entryName),
                isGoEntry(entryName) ? SOURCE_ENGINE : SOURCE_JVM_FACADE);
    }

    /** Python：worker ast-dump 同步导出；不可达时 200 + 可读降级文本（对齐 go 失败语义）。 */
    private ResponseEntity<?> pythonWorkerAst(String filename, String entryName) {
        EntrySource source = readEntryText(filename, entryName);
        if (source.errorResponse != null) {
            return source.errorResponse;
        }
        try {
            com.codeaudit.code_audit_backend.analysis.worker.PythonAstDumpResponse dump =
                    pythonAnalysisWorkerClient.astDump(entryName, source.text);
            Map<String, Object> body = new LinkedHashMap<String, Object>();
            body.put("success", !dump.isParseError());
            body.put("message", dump.isParseError() ? "Python 源码语法错误" : "成功");
            // content 为前端 fetchAstContent 的统一取值字段（FileContentResponse 契约）；astText 保留供诊断
            body.put("content", dump.getAstText());
            body.put("astText", dump.getAstText());
            body.put("source", SOURCE_ENGINE);
            body.put("engine", "PYTHON_SAST");
            body.put("parseError", dump.isParseError());
            return ResponseEntity.ok(body);
        } catch (Exception workerFailure) {
            log.warn("[code-inspect/ast] python worker 不可达 entry={} reason={}", entryName,
                    workerFailure.getMessage());
            Map<String, Object> body = new LinkedHashMap<String, Object>();
            body.put("success", false);
            body.put("message", "Python AST 暂不可用（python-analysis-worker 未启用或不可达）："
                    + workerFailure.getMessage());
            body.put("content", "// Python AST 暂不可用：worker 未启用或不可达");
            body.put("astText", "// Python AST 暂不可用：worker 未启用或不可达");
            body.put("source", SOURCE_ENGINE);
            body.put("engine", "PYTHON_SAST");
            body.put("engineUnavailable", true);
            return ResponseEntity.ok(body);
        }
    }

    // ------------------------------------------------------------ 语法树 Tab（具体语法树）

    public ResponseEntity<?> syntaxTree(String filename, String entryName) {
        if (isPhpEntry(entryName)) {
            return phpTextInspect(filename, entryName, "syntax-tree", "PHP 具体语法树",
                    (entry, source) -> phpAnalysisWorkerClient.inspectSyntaxTree(entry, source).getAstText());
        }
        if (isJavaSourceEntry(entryName)
                && javaDeepWorkerClient != null
                && javaDeepWorkerClient.inspectAvailable()) {
            return javaWorkerSyntaxTree(filename, entryName);
        }
        return withSource(fileUploadController.getJarFileAntlrAST(filename, entryName), SOURCE_JVM_FACADE);
    }

    // ------------------------------------------------------------ 属性图 Tab（CPG）

    public ResponseEntity<?> cpg(Long projectId, String filename, String entryName) {
        if (isPhpEntry(entryName)) {
            return phpCpg(filename, entryName);
        }
        if (isClassEntry(entryName) || isJavaSourceEntry(entryName)) {
            return javaCpg(projectId, filename, entryName);
        }
        return ResponseEntity.ok(cpgBody(
                CPGParseResult.createFailure("// 暂不支持该文件类型生成属性图（当前支持 .php / .class / 单文件 .java）"),
                SOURCE_JVM_FACADE));
    }

    /** PHP：引擎 inspect/cpg → CPGParseResult 同构响应（nodes/edges 前端零改消费）。 */
    private ResponseEntity<?> phpCpg(String filename, String entryName) {
        EntrySource source = readEntryText(filename, entryName);
        if (source.errorResponse != null) {
            return source.errorResponse;
        }
        try {
            WorkerInspectResponses.CpgResponse cpg = phpAnalysisWorkerClient.inspectCpg(entryName, source.text);
            if (cpg.isParseError()) {
                return ResponseEntity.ok(cpgBody(
                        CPGParseResult.createFailure(cpg.getAstText()), SOURCE_ENGINE));
            }
            Map<String, Object> body = new LinkedHashMap<String, Object>();
            body.put("success", true);
            body.put("message", "php-analysis-worker 单文件 CPG 构建成功");
            Map<String, Object> graph = new LinkedHashMap<String, Object>();
            graph.put("nodes", cpg.getNodes());
            graph.put("edges", cpg.getEdges());
            body.put("cpgGraph", graph);
            body.put("nodeCount", cpg.getNodes() == null ? 0 : cpg.getNodes().size());
            body.put("edgeCount", cpg.getEdges() == null ? 0 : cpg.getEdges().size());
            body.put("truncated", Boolean.TRUE.equals(cpg.getTruncated()));
            body.put("source", SOURCE_ENGINE);
            body.put("engine", "PHP_SAST");
            return ResponseEntity.ok(body);
        } catch (Exception workerFailure) {
            log.warn("[code-inspect/cpg] php worker 不可达 entry={} reason={}", entryName,
                    workerFailure.getMessage());
            Map<String, Object> body = cpgBody(
                    CPGParseResult.createFailure(
                            "// PHP 属性图暂不可用（php-analysis-worker 未启用或不可达）："
                            + workerFailure.getMessage()),
                    SOURCE_ENGINE);
            body.put("engineUnavailable", true);
            return ResponseEntity.ok(body);
        }
    }

    /** Java 家族：.java 优先 worker inspect/cpg；失败或 .class 走 JVM 门面。 */
    private ResponseEntity<?> javaCpg(Long projectId, String filename, String entryName) {
        if (javaDeepWorkerClient != null && javaDeepWorkerClient.inspectAvailable()) {
            if (isJavaSourceEntry(entryName)) {
                ResponseEntity<?> worker = javaWorkerCpg(filename, entryName);
                if (worker != null) {
                    return worker;
                }
            } else if (isClassEntry(entryName)) {
                ResponseEntity<?> worker = javaWorkerCpgClass(filename, entryName);
                if (worker != null) {
                    return worker;
                }
            }
        }
        try {
            Path uploadPath = uploadPathHealingService.resolve(filename);
            if (!Files.exists(uploadPath)) {
                return ResponseEntity.badRequest().body("Jar file not found");
            }
            if (projectId != null) {
                projectGraphMutationGuard.assertProjectIdle(projectId);
            }
            // acquireProject(null) 内部返回 noop 租约，无需分叉
            try (ProjectGraphMutationGuard.Lease ignored = projectGraphMutationGuard.acquireProject(projectId)) {
                if (isClassEntry(entryName)) {
                    EntryBytes bytes = readEntryBytes(uploadPath, entryName);
                    if (bytes.errorResponse != null) {
                        return bytes.errorResponse;
                    }
                    String className = entryName.replace(".class", "").replace('/', '.');
                    className = className.replaceFirst("BOOT-INF.classes.", "");
                    CPGParseResult result = cpgParserEngine.parseBytecode(bytes.bytes, className, projectId);
                    return ResponseEntity.ok(cpgBody(result, SOURCE_JVM_FACADE));
                }
                // .java 条目：上传制品本身是单文件源码时直接解析；归档内 .java 无独立 CPG 路径
                if (uploadPath.toString().toLowerCase(Locale.ROOT).endsWith(".java")) {
                    CPGParseResult result = cpgParserEngine.parseFile(uploadPath.toString(), projectId);
                    return ResponseEntity.ok(cpgBody(result, SOURCE_JVM_FACADE));
                }
                return ResponseEntity.ok(cpgBody(
                        CPGParseResult.createFailure("// 归档内 .java 条目暂不支持属性图（请选择 .class 或 .php 条目）"),
                        SOURCE_JVM_FACADE));
            }
        } catch (IllegalStateException e) {
            return ResponseEntity.status(409).body(e.getMessage());
        } catch (Exception e) {
            log.error("[code-inspect/cpg] java 解析失败 entry={}", entryName, e);
            return ResponseEntity.status(500).body("Failed to parse: " + e.getMessage());
        }
    }

    // ------------------------------------------------------------ 调用链路 Tab

    /**
     * 调用链路：跨文件链路读引擎扫描落库的 Neo4j Method/CALLS（go/java/php），
     * PHP 图未命中时降级为 php-analysis-worker 按需单文件调用图（engine-on-demand）。
     * 响应体与 /api/neo4j/call-graph/by-file 同构（status/message/results/meta），
     * 前端 Neo4jRelationGraphView 零改消费。
     */
    public ResponseEntity<?> callGraph(Long projectId, String filename, String entryName, String language) {
        String normalizedFile = normalizeEntryPath(entryName);
        if (normalizedFile == null || normalizedFile.isEmpty()) {
            return ResponseEntity.badRequest().body("entryName 不能为空");
        }
        String resolvedLanguage = resolveCallGraphLanguage(language, normalizedFile);
        if ("java".equals(resolvedLanguage)) {
            return callGraphByClass(projectId, normalizedFile);
        }
        if (!"go".equals(resolvedLanguage) && !"php".equals(resolvedLanguage)
                && !"python".equals(resolvedLanguage)) {
            return ResponseEntity.badRequest().body(
                    "调用链路仅支持 go / java / php / python，无法按扩展名推断: " + normalizedFile);
        }
        try {
            List<Map<String, Object>> results = queryByFile(projectId, normalizedFile, resolvedLanguage);
            String matchedFile = normalizedFile;
            boolean fallbackUsed = false;
            if (results.isEmpty()) {
                String uniqueFile = findUniqueFileByBasename(projectId, resolvedLanguage, basenameOf(normalizedFile));
                if (uniqueFile != null && !uniqueFile.equals(normalizedFile)) {
                    results = queryByFile(projectId, uniqueFile, resolvedLanguage);
                    matchedFile = uniqueFile;
                    fallbackUsed = true;
                }
            }

            Map<String, Object> response = new LinkedHashMap<String, Object>();
            response.put("status", "ok");
            Map<String, Object> meta = new LinkedHashMap<String, Object>();
            meta.put("language", resolvedLanguage);
            meta.put("file", matchedFile);
            meta.put("queryMode", "by-file");
            meta.put("fallback", fallbackUsed);

            if (results.isEmpty() && "php".equals(resolvedLanguage) && filename != null) {
                // 引擎按需单文件调用图：不依赖扫描是否落图，PHP 交互体验兜底
                ResponseEntity<?> onDemand = phpOnDemandCallGraph(projectId, filename, normalizedFile);
                if (onDemand != null) {
                    return onDemand;
                }
            }
            response.put("message", "查询成功");
            response.put("results", results);
            // 键名与 /api/neo4j/call-graph/by-file 对齐（前端据 hasGoGraph 区分未落图/无边）
            meta.put("hasGoGraph", !results.isEmpty()
                    || hasNonPendingMethods(projectId, resolvedLanguage));
            response.put("meta", meta);
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            log.error("[code-inspect/call-graph] 查询失败 projectId={} entry={}", projectId, normalizedFile, e);
            return ResponseEntity.status(500).body("查询执行失败: " + e.getMessage());
        }
    }

    /** PHP 引擎按需调用图 → Neo4j by-file 同构 rows（m/r/other）；worker 不可达返回 null 走空态。 */
    private ResponseEntity<?> phpOnDemandCallGraph(Long projectId, String filename, String entryName) {
        EntrySource source = readEntryText(filename, entryName);
        if (source.errorResponse != null) {
            return null;
        }
        try {
            WorkerInspectResponses.CallGraphResponse graph =
                    phpAnalysisWorkerClient.inspectCallGraph(entryName, source.text);
            if (graph.isParseError()) {
                return null;
            }
            Map<String, Object> nodeIndex = new HashMap<String, Object>();
            if (graph.getNodes() != null) {
                for (WorkerInspectResponses.CallGraphNode node : graph.getNodes()) {
                    nodeIndex.put(node.getId(), toNeo4jLikeNode(node, entryName));
                }
            }
            List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
            if (graph.getEdges() != null) {
                for (WorkerInspectResponses.CallGraphEdge edge : graph.getEdges()) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> caller = (Map<String, Object>) nodeIndex.get(edge.getFrom());
                    @SuppressWarnings("unchecked")
                    Map<String, Object> callee = (Map<String, Object>) nodeIndex.get(edge.getTo());
                    if (caller == null || callee == null) {
                        continue;
                    }
                    Map<String, Object> relationship = new LinkedHashMap<String, Object>();
                    relationship.put("type", "CALLS");
                    relationship.put("startNodeId", caller.get("id"));
                    relationship.put("endNodeId", callee.get("id"));
                    Map<String, Object> relationshipProperties = new LinkedHashMap<String, Object>();
                    if (edge.getLine() != null && edge.getLine() > 0) {
                        relationshipProperties.put("line", edge.getLine());
                    }
                    relationship.put("properties", relationshipProperties);
                    Map<String, Object> row = new LinkedHashMap<String, Object>();
                    row.put("m", caller);
                    row.put("r", relationship);
                    row.put("other", callee);
                    rows.add(row);
                }
            }
            Map<String, Object> response = new LinkedHashMap<String, Object>();
            response.put("status", "ok");
            response.put("message", "php-analysis-worker 按需单文件调用图（Neo4j 图未命中）");
            response.put("results", rows);
            Map<String, Object> meta = new LinkedHashMap<String, Object>();
            meta.put("language", "php");
            meta.put("file", entryName);
            meta.put("queryMode", "engine-on-demand");
            meta.put("fallback", false);
            meta.put("hasGoGraph", false);
            meta.put("source", SOURCE_ENGINE);
            meta.put("dotText", graph.getDotText());
            meta.put("truncated", Boolean.TRUE.equals(graph.getTruncated()));
            response.put("meta", meta);
            return ResponseEntity.ok(response);
        } catch (Exception workerFailure) {
            log.warn("[code-inspect/call-graph] php 按需调用图不可达 entry={} reason={}", entryName,
                    workerFailure.getMessage());
            return null;
        }
    }

    private Map<String, Object> toNeo4jLikeNode(WorkerInspectResponses.CallGraphNode node, String entryName) {
        String display = node.getName();
        if (node.getClassName() != null && !node.getClassName().isEmpty()
                && !"top-level".equals(node.getKind()) && !"closure".equals(node.getKind())) {
            display = node.getClassName() + "::" + node.getName();
        }
        Map<String, Object> properties = new LinkedHashMap<String, Object>();
        properties.put("logicalId", display);
        properties.put("name", node.getName());
        properties.put("file", entryName);
        if (node.getClassName() != null) {
            properties.put("className", node.getClassName());
        }
        if (node.getKind() != null) {
            properties.put("kind", node.getKind());
        }
        if (node.getLine() != null) {
            properties.put("line", node.getLine());
        }
        boolean external = Boolean.TRUE.equals(node.getExternal());
        properties.put("external", external);
        Map<String, Object> neo4jNode = new LinkedHashMap<String, Object>();
        neo4jNode.put("id", "php-inspect:" + node.getId());
        neo4jNode.put("labels", Collections.singletonList(external ? "ExternalMethod" : "Method"));
        neo4jNode.put("properties", properties);
        return neo4jNode;
    }

    private ResponseEntity<?> callGraphByClass(Long projectId, String entryName) {
        String className = entryNameToJvmClassName(entryName);
        try {
            Map<String, Object> parameters = new HashMap<String, Object>();
            parameters.put("projectId", projectId);
            parameters.put("className", className);
            List<Map<String, Object>> results = neo4jService.executeQuery(
                    CallGraphByFileQueries.JAVA_CALL_GRAPH_BY_CLASS, parameters);
            Map<String, Object> response = new LinkedHashMap<String, Object>();
            response.put("status", "ok");
            response.put("message", "查询成功");
            response.put("results", results);
            Map<String, Object> meta = new LinkedHashMap<String, Object>();
            meta.put("language", "java");
            meta.put("className", className);
            meta.put("queryMode", "by-class");
            meta.put("fallback", false);
            response.put("meta", meta);
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            log.error("[code-inspect/call-graph] by-class 查询失败 projectId={} class={}", projectId, className, e);
            return ResponseEntity.status(500).body("查询执行失败: " + e.getMessage());
        }
    }

    private List<Map<String, Object>> queryByFile(Long projectId, String file, String language) {
        Map<String, Object> parameters = new HashMap<String, Object>();
        parameters.put("projectId", projectId);
        parameters.put("file", file);
        parameters.put("language", language);
        return neo4jService.executeQuery(CallGraphByFileQueries.FILE_CALL_GRAPH_BY_FILE, parameters);
    }

    private String findUniqueFileByBasename(Long projectId, String language, String basename) {
        if (basename == null || basename.isEmpty()) {
            return null;
        }
        Map<String, Object> parameters = new HashMap<String, Object>();
        parameters.put("projectId", projectId);
        parameters.put("language", language);
        parameters.put("basename", basename);
        List<Map<String, Object>> rows = neo4jService.executeQuery(
                CallGraphByFileQueries.FILE_UNIQUE_FILE_BY_BASENAME, parameters);
        if (rows.size() != 1) {
            return null;
        }
        Object file = rows.get(0).get("file");
        return file != null ? String.valueOf(file) : null;
    }

    private boolean hasNonPendingMethods(Long projectId, String language) {
        try {
            Map<String, Object> parameters = new HashMap<String, Object>();
            parameters.put("projectId", projectId);
            parameters.put("language", language);
            List<Map<String, Object>> rows = neo4jService.executeQuery(
                    CallGraphByFileQueries.GRAPH_METHOD_COUNT, parameters);
            if (rows.isEmpty()) {
                return false;
            }
            Object count = rows.get(0).get("count");
            return count instanceof Number && ((Number) count).longValue() > 0;
        } catch (Exception e) {
            return false;
        }
    }

    private ResponseEntity<?> javaWorkerAst(String filename, String entryName) {
        EntrySource source = readEntryText(filename, entryName);
        if (source.errorResponse != null) {
            return source.errorResponse;
        }
        try {
            WorkerInspectResponses.AstResponse ast = javaDeepWorkerClient.inspectAst(entryName, source.text);
            Map<String, Object> response = new LinkedHashMap<String, Object>();
            response.put("filename", entryName);
            response.put("size", source.text.getBytes(StandardCharsets.UTF_8).length);
            response.put("content", ast.getAstText());
            response.put("source", SOURCE_ENGINE);
            response.put("engine", "JAVA_DEEP");
            response.put("parseError", Boolean.valueOf(ast.isParseError()));
            return ResponseEntity.ok(response);
        } catch (Exception workerFailure) {
            log.warn("[code-inspect/ast] java worker 不可达，回落 JVM 门面 entry={} reason={}",
                    entryName, workerFailure.getMessage());
            return withSource(fileUploadController.getJarFileAST(filename, entryName), SOURCE_JVM_FACADE);
        }
    }

    private ResponseEntity<?> javaWorkerAstClass(String filename, String entryName) {
        Path uploadPath;
        try {
            uploadPath = uploadPathHealingService.resolve(filename);
        } catch (IOException e) {
            return withSource(fileUploadController.getJarFileAST(filename, entryName), SOURCE_JVM_FACADE);
        }
        EntryBytes bytes = readEntryBytes(uploadPath, entryName);
        if (bytes.errorResponse != null) {
            return bytes.errorResponse;
        }
        if (bytes.bytes.length > MAX_INSPECT_SOURCE_BYTES) {
            return ResponseEntity.ok(oversizeBody(entryName));
        }
        try {
            String encoded = java.util.Base64.getEncoder().encodeToString(bytes.bytes);
            WorkerInspectResponses.AstResponse ast = javaDeepWorkerClient.inspectAst(entryName, null, encoded);
            Map<String, Object> response = new LinkedHashMap<String, Object>();
            response.put("filename", entryName);
            response.put("size", Integer.valueOf(bytes.bytes.length));
            response.put("content", ast.getAstText());
            response.put("source", SOURCE_ENGINE);
            response.put("engine", "JAVA_DEEP");
            response.put("parseError", Boolean.valueOf(ast.isParseError()));
            return ResponseEntity.ok(response);
        } catch (Exception workerFailure) {
            log.warn("[code-inspect/ast] java worker class 不可达，回落 JVM 门面 entry={} reason={}",
                    entryName, workerFailure.getMessage());
            return withSource(fileUploadController.getJarFileAST(filename, entryName), SOURCE_JVM_FACADE);
        }
    }

    private ResponseEntity<?> javaWorkerSyntaxTree(String filename, String entryName) {
        EntrySource source = readEntryText(filename, entryName);
        if (source.errorResponse != null) {
            return source.errorResponse;
        }
        try {
            WorkerInspectResponses.AstResponse ast = javaDeepWorkerClient.inspectSyntaxTree(entryName, source.text);
            Map<String, Object> response = new LinkedHashMap<String, Object>();
            response.put("filename", entryName);
            response.put("size", source.text.getBytes(StandardCharsets.UTF_8).length);
            response.put("content", ast.getAstText());
            response.put("source", SOURCE_ENGINE);
            response.put("engine", "JAVA_DEEP");
            response.put("parseError", Boolean.valueOf(ast.isParseError()));
            return ResponseEntity.ok(response);
        } catch (Exception workerFailure) {
            log.warn("[code-inspect/syntax-tree] java worker 不可达，回落 JVM 门面 entry={} reason={}",
                    entryName, workerFailure.getMessage());
            return withSource(fileUploadController.getJarFileAntlrAST(filename, entryName), SOURCE_JVM_FACADE);
        }
    }

    private ResponseEntity<?> javaWorkerCpg(String filename, String entryName) {
        EntrySource source = readEntryText(filename, entryName);
        if (source.errorResponse != null) {
            return source.errorResponse;
        }
        try {
            WorkerInspectResponses.CpgResponse cpg = javaDeepWorkerClient.inspectCpg(entryName, source.text);
            if (cpg.isParseError()) {
                return ResponseEntity.ok(cpgBody(
                        CPGParseResult.createFailure(cpg.getAstText()), SOURCE_ENGINE));
            }
            Map<String, Object> body = new LinkedHashMap<String, Object>();
            body.put("success", true);
            body.put("message", "java-analysis-worker 单文件 CPG 构建成功");
            Map<String, Object> graph = new LinkedHashMap<String, Object>();
            graph.put("nodes", cpg.getNodes());
            graph.put("edges", cpg.getEdges());
            body.put("cpgGraph", graph);
            body.put("nodeCount", cpg.getNodeCount());
            body.put("edgeCount", cpg.getEdgeCount());
            body.put("truncated", Boolean.TRUE.equals(cpg.getTruncated()));
            body.put("source", SOURCE_ENGINE);
            body.put("engine", "JAVA_DEEP");
            return ResponseEntity.ok(body);
        } catch (Exception workerFailure) {
            log.warn("[code-inspect/cpg] java worker 不可达，回落 JVM 门面 entry={} reason={}",
                    entryName, workerFailure.getMessage());
            return null;
        }
    }

    private ResponseEntity<?> javaWorkerCpgClass(String filename, String entryName) {
        Path uploadPath;
        try {
            uploadPath = uploadPathHealingService.resolve(filename);
        } catch (IOException e) {
            return null;
        }
        EntryBytes bytes = readEntryBytes(uploadPath, entryName);
        if (bytes.errorResponse != null) {
            return bytes.errorResponse;
        }
        if (bytes.bytes.length > MAX_INSPECT_SOURCE_BYTES) {
            return ResponseEntity.ok(oversizeBody(entryName));
        }
        try {
            String encoded = java.util.Base64.getEncoder().encodeToString(bytes.bytes);
            WorkerInspectResponses.CpgResponse cpg = javaDeepWorkerClient.inspectCpg(entryName, null, encoded);
            if (cpg.isParseError()) {
                return ResponseEntity.ok(cpgBody(
                        CPGParseResult.createFailure(cpg.getAstText()), SOURCE_ENGINE));
            }
            Map<String, Object> body = new LinkedHashMap<String, Object>();
            body.put("success", true);
            body.put("message", "java-analysis-worker class CPG 构建成功");
            Map<String, Object> graph = new LinkedHashMap<String, Object>();
            graph.put("nodes", cpg.getNodes());
            graph.put("edges", cpg.getEdges());
            body.put("cpgGraph", graph);
            body.put("nodeCount", cpg.getNodeCount());
            body.put("edgeCount", cpg.getEdgeCount());
            body.put("truncated", Boolean.TRUE.equals(cpg.getTruncated()));
            body.put("source", SOURCE_ENGINE);
            body.put("engine", "JAVA_DEEP");
            return ResponseEntity.ok(body);
        } catch (Exception workerFailure) {
            log.warn("[code-inspect/cpg] java worker class 不可达，回落 JVM 门面 entry={} reason={}",
                    entryName, workerFailure.getMessage());
            return null;
        }
    }

    // ------------------------------------------------------------ PHP 文本类检视（ast / syntax-tree）

    private interface PhpTextInspect {
        String extract(String entryName, String sourceText);
    }

    private ResponseEntity<?> phpTextInspect(String filename, String entryName, String kind,
            String display, PhpTextInspect inspect) {
        EntrySource source = readEntryText(filename, entryName);
        if (source.errorResponse != null) {
            return source.errorResponse;
        }
        Map<String, Object> response = new LinkedHashMap<String, Object>();
        response.put("filename", entryName);
        response.put("size", source.text.getBytes(StandardCharsets.UTF_8).length);
        response.put("source", SOURCE_ENGINE);
        response.put("engine", "PHP_SAST");
        try {
            String text = inspect.extract(entryName, source.text);
            response.put("content", text);
            return ResponseEntity.ok(response);
        } catch (Exception workerFailure) {
            log.warn("[code-inspect/{}] php worker 不可达 entry={} reason={}", kind, entryName,
                    workerFailure.getMessage());
            response.put("content", "// " + display + "暂不可用（php-analysis-worker 未启用或不可达）："
                    + workerFailure.getMessage());
            response.put("engineUnavailable", true);
            return ResponseEntity.ok(response);
        }
    }

    // ------------------------------------------------------------ 归档条目读取

    private static final class EntrySource {
        final String text;
        final ResponseEntity<?> errorResponse;

        EntrySource(String text, ResponseEntity<?> errorResponse) {
            this.text = text;
            this.errorResponse = errorResponse;
        }
    }

    private static final class EntryBytes {
        final byte[] bytes;
        final ResponseEntity<?> errorResponse;

        EntryBytes(byte[] bytes, ResponseEntity<?> errorResponse) {
            this.bytes = bytes;
            this.errorResponse = errorResponse;
        }
    }

    private EntrySource readEntryText(String filename, String entryName) {
        EntryBytes bytes = readEntryBytes(resolveUpload(filename), entryName);
        if (bytes.errorResponse != null) {
            return new EntrySource(null, bytes.errorResponse);
        }
        if (bytes.bytes.length > MAX_INSPECT_SOURCE_BYTES) {
            return new EntrySource(null, ResponseEntity.ok(oversizeBody(entryName)));
        }
        return new EntrySource(new String(bytes.bytes, StandardCharsets.UTF_8), null);
    }

    private static Map<String, Object> oversizeBody(String entryName) {
        Map<String, Object> response = new LinkedHashMap<String, Object>();
        response.put("content", "// 该文件超过 512 KiB，跳过引擎检视: " + entryName);
        response.put("filename", entryName);
        response.put("size", 0);
        response.put("source", SOURCE_ENGINE);
        return response;
    }

    private Path resolveUpload(String filename) {
        try {
            return uploadPathHealingService.resolve(filename);
        } catch (IOException e) {
            throw new IllegalArgumentException("归档解析失败: " + e.getMessage(), e);
        }
    }

    private EntryBytes readEntryBytes(Path archivePath, String entryName) {
        try {
            if (!Files.exists(archivePath)) {
                return new EntryBytes(null, ResponseEntity.badRequest().body("Jar file not found"));
            }
            try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(archivePath);
                    ZipFile jarFile = ArchiveJars.open(handle.getEffectivePath().toFile())) {
                ZipEntry entry = ArchiveEntryUtils.findJarEntry(jarFile, entryName);
                if (entry == null) {
                    return new EntryBytes(null, ResponseEntity.badRequest().body("File not found in archive"));
                }
                try (InputStream is = jarFile.getInputStream(entry)) {
                    return new EntryBytes(ArchiveEntryUtils.readAllBytes(is), null);
                }
            }
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (IOException e) {
            throw new IllegalArgumentException("归档读取失败: " + e.getMessage(), e);
        }
    }

    // ------------------------------------------------------------ 通用工具

    /** CPGParseResult → 响应体（追加 source 标注，字段名与旧 /api/cpg/parse 响应保持一致）。 */
    private static Map<String, Object> cpgBody(CPGParseResult result, String source) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("success", result.isSuccess());
        body.put("message", result.getMessage());
        body.put("cpgGraph", result.getCpgGraph());
        body.put("nodeCount", result.getNodeCount());
        body.put("edgeCount", result.getEdgeCount());
        body.put("parsingTime", result.getParsingTime());
        body.put("source", source);
        return body;
    }

    /** 在旧处理器响应体上补 source 标注（引擎/JVM 门面），供前端提示数据来源。 */
    @SuppressWarnings("unchecked")
    private ResponseEntity<?> withSource(ResponseEntity<?> origin, String source) {
        if (origin == null || !(origin.getBody() instanceof Map)) {
            return origin;
        }
        Map<String, Object> body = new LinkedHashMap<String, Object>((Map<String, Object>) origin.getBody());
        body.put("source", source);
        if (isGoBranch(source)) {
            body.put("engine", "GO_DEEP");
        }
        return new ResponseEntity<Object>(body, origin.getHeaders(), origin.getStatusCode());
    }

    private boolean isGoBranch(String source) {
        return SOURCE_ENGINE.equals(source);
    }

    private static boolean isPhpEntry(String entryName) {
        return entryName != null && entryName.toLowerCase(Locale.ROOT).endsWith(".php");
    }

    private static boolean isPythonEntry(String entryName) {
        return entryName != null && entryName.toLowerCase(Locale.ROOT).endsWith(".py");
    }

    private static boolean isGoEntry(String entryName) {
        return entryName != null && entryName.toLowerCase(Locale.ROOT).endsWith(".go");
    }

    private static boolean isClassEntry(String entryName) {
        return entryName != null && entryName.toLowerCase(Locale.ROOT).endsWith(".class");
    }

    private static boolean isJavaSourceEntry(String entryName) {
        return entryName != null && entryName.toLowerCase(Locale.ROOT).endsWith(".java");
    }

    static String entryNameToJvmClassName(String entryName) {
        return CallGraphByFileQueries.entryNameToJvmClassName(entryName);
    }

    static String normalizeEntryPath(String raw) {
        return CallGraphByFileQueries.normalizeEntryPath(raw);
    }

    static String basenameOf(String path) {
        return CallGraphByFileQueries.basenameOf(path);
    }

    static String resolveCallGraphLanguage(String explicit, String entryName) {
        return CallGraphByFileQueries.resolveCallGraphLanguage(explicit, entryName);
    }
}
