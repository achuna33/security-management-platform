package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.inspect.EngineInspectService;
import com.codeaudit.code_audit_backend.audit.inspect.LanguageInspectService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * 代码审计页交互检视统一入口（/api/code-inspect/*，取代历史 jar-* 命名：
 * 该页早已不只服务 JAR 制品，zip 上传的 php/go/java 源码同走此链路）。
 *
 * <p>职责边界：Server 读归档 + 按语言路由转发，语言分析能力在分析引擎
 * （php-analysis-worker inspect.* / go-analysis-worker ast-dump）上实现；
 * java 单文件 .java AST/语法树/CPG 与 .class CPG 优先 java-analysis-worker inspect；worker 不可达回落门面。
 * 旧 {@code /api/files/jar-*}、{@code /api/cpg/parse/project-file}、
 * {@code /api/neo4j/call-graph/by-file} 端点保留不动（存量调用方平滑迁移）。</p>
 *
 * <ul>
 *   <li>GET /api/code-inspect/ast             结构树 Tab（引擎 AST 概览树）</li>
 *   <li>GET /api/code-inspect/syntax-tree     语法树 Tab（具体语法树）</li>
 *   <li>GET /api/code-inspect/cpg             属性图 Tab（单文件代码属性图）</li>
 *   <li>GET /api/code-inspect/call-graph      调用链路 Tab（跨文件 Neo4j 图 + PHP 引擎按需兜底）</li>
 *   <li>GET /api/code-inspect/structure       归档结构树（文件树，制品 IO 归 Server）</li>
 *   <li>GET /api/code-inspect/file-content    归档内条目源码（含 .class 反编译）</li>
 *   <li>GET /api/code-audit/inspect/capabilities  Inspect SPI 能力聚合（前端 Tab 门控）</li>
 * </ul>
 */
@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
@Slf4j
public class CodeInspectController {

    private final EngineInspectService engineInspectService;
    private final LanguageInspectService languageInspectService;
    private final FileUploadController fileUploadController;

    /** 结构树 Tab：引擎 AST 概览树（php→引擎；go→worker ast-dump；java→JVM 门面）。 */
    @GetMapping("/code-inspect/ast")
    public ResponseEntity<?> ast(@RequestParam String filename, @RequestParam String entryName) {
        return engineInspectService.ast(filename, entryName);
    }

    /** 语法树 Tab：具体语法树（php→引擎；java→JVM 门面 ANTLR 风格）。 */
    @GetMapping("/code-inspect/syntax-tree")
    public ResponseEntity<?> syntaxTree(@RequestParam String filename, @RequestParam String entryName) {
        return engineInspectService.syntaxTree(filename, entryName);
    }

    /** 属性图 Tab：单文件 CPG（php→引擎；java .class/.java→JVM 门面）。 */
    @GetMapping("/code-inspect/cpg")
    public ResponseEntity<?> cpg(@RequestParam String filename,
            @RequestParam String entryName,
            @RequestParam(required = false) Long projectId) {
        return engineInspectService.cpg(projectId, filename, entryName);
    }

    /**
     * 调用链路 Tab：跨文件链路读引擎扫描落库的 Neo4j Method/CALLS；
     * PHP 图未命中时降级为 php-analysis-worker 按需单文件调用图。
     */
    @GetMapping("/code-inspect/call-graph")
    public ResponseEntity<?> callGraph(@RequestParam Long projectId,
            @RequestParam String filename,
            @RequestParam String entryName,
            @RequestParam(required = false) String language) {
        if (projectId == null) {
            return ResponseEntity.badRequest().body("projectId 不能为空");
        }
        return engineInspectService.callGraph(projectId, filename, entryName, language);
    }

    /** 归档结构树（历史 /api/files/jar-structure 的引擎无关命名；实现归 Server 制品 IO）。 */
    @GetMapping("/code-inspect/structure")
    public ResponseEntity<?> structure(@RequestParam String filename) {
        return fileUploadController.getJarStructure(filename);
    }

    /** 归档内条目源码（历史 /api/files/jar-file-content；含 className 多级解析与 .class 反编译）。 */
    @GetMapping("/code-inspect/file-content")
    public ResponseEntity<?> fileContent(
            @RequestParam(required = false) String filename,
            @RequestParam(required = false) String entryName,
            @RequestParam(required = false) String projectId,
            @RequestParam(required = false, defaultValue = "false") boolean sourceProject,
            @RequestParam(required = false) String className,
            @RequestParam(required = false) String methodName,
            @RequestParam(required = false) String calleeLogicalId,
            @RequestParam(required = false) String callerLogicalId,
            @RequestParam(required = false, defaultValue = "0") int primaryLine) {
        return fileUploadController.getJarFileContent(filename, entryName, projectId, sourceProject,
                className, methodName, calleeLogicalId, callerLogicalId, primaryLine);
    }

    /** Inspect SPI 能力聚合（前端 Tab 门控；此前该路径缺失导致前端长期走扩展名兜底）。 */
    @GetMapping("/code-audit/inspect/capabilities")
    public ResponseEntity<?> inspectCapabilities(
            @RequestParam(required = false) Long projectId,
            @RequestParam(required = false) String languageHint) {
        return ResponseEntity.ok(languageInspectService.resolve(projectId, languageHint));
    }
}
