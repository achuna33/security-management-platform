package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.cpg.CPGFlowService;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.scan.ProjectGraphMutationGuard;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveEntryUtils;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveReadHandle;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveResolver;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveTypeUtil;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

/**
 * CPG Flow Controller
 * 处理基于数据流的Graph构建和保存操作
 */
@RestController
@RequestMapping("/api/cpg/flow")
@RequiredArgsConstructor
@Slf4j
public class CPGFlowController {

    private final CPGFlowService cpgFlowService;
    private final ProjectService projectService;
    private final FileInfoService fileInfoService;
    private final ProjectGraphMutationGuard projectGraphMutationGuard;

    /**
     * 基于Java源码构建Flow Graph并保存到Neo4j
     * @param projectId 项目ID
     * @param file Java源码文件
     * @return 响应结果
     */
    @PostMapping("/build")
    public ResponseEntity<String> buildFlowGraph(
            @RequestParam("projectId") Long projectId,
            @RequestParam("file") MultipartFile file) {
        try {
            projectGraphMutationGuard.assertProjectIdle(projectId);
            try (ProjectGraphMutationGuard.Lease ignored =
                         projectGraphMutationGuard.acquireProject(projectId)) {
                // 验证项目是否存在
                Project project = projectService.getProjectEntityById(projectId);
                if (project == null) {
                    return ResponseEntity.status(HttpStatus.NOT_FOUND).body("Project not found");
                }

                // 读取文件内容
                String code = new String(file.getBytes(), StandardCharsets.UTF_8);

                // 解析源码
                CodeParser parser = new DefaultCodeParser();
                CodeParser.ParseResult parseResult = parser.parseSourceCode(code);

                // 构建并保存Flow Graph
                cpgFlowService.buildAndSaveFlowGraph(parseResult, projectId, code, null, null);

                return ResponseEntity.ok("Flow graph built and saved to Neo4j successfully");
            }
        } catch (IllegalStateException e) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(e.getMessage());
        } catch (IOException e) {
            log.error("Error reading file", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("Error reading file");
        } catch (Exception e) {
            log.error("Error building flow graph", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("Error building flow graph: " + e.getMessage());
        }
    }

    /**
     * 基于Java源码字符串构建Flow Graph并保存到Neo4j
     * @param projectId 项目ID
     * @param code Java源码字符串
     * @return 响应结果
     */
    @PostMapping("/build-from-code")
    public ResponseEntity<String> buildFlowGraphFromCode(
            @RequestParam("projectId") Long projectId,
            @RequestBody String code) {
        try {
            projectGraphMutationGuard.assertProjectIdle(projectId);
            try (ProjectGraphMutationGuard.Lease ignored =
                         projectGraphMutationGuard.acquireProject(projectId)) {
                // 验证项目是否存在
                Project project = projectService.getProjectEntityById(projectId);
                if (project == null) {
                    return ResponseEntity.status(HttpStatus.NOT_FOUND).body("Project not found");
                }

                // 解析源码
                CodeParser parser = new DefaultCodeParser();
                CodeParser.ParseResult parseResult = parser.parseSourceCode(code);

                // 构建并保存Flow Graph
                cpgFlowService.buildAndSaveFlowGraph(parseResult, projectId, code, null, null);

                return ResponseEntity.ok("Flow graph built and saved to Neo4j successfully");
            }
        } catch (IllegalStateException e) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(e.getMessage());
        } catch (Exception e) {
            log.error("Error building flow graph", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("Error building flow graph: " + e.getMessage());
        }
    }
    
    /**
     * 根据文件名和入口名称构建Flow Graph并保存到Neo4j
     * @param filename 文件名
     * @param entryName 入口名称
     * @param projectId 项目ID
     * @return 响应结果
     */
    @PostMapping("/build-by-class")
    public ResponseEntity<String> buildFlowGraphByClass(
            @RequestParam("filename") String filename,
            @RequestParam("entryName") String entryName,
            @RequestParam("projectId") Long projectId) {
        try {
            projectGraphMutationGuard.assertProjectIdle(projectId);
            try (ProjectGraphMutationGuard.Lease ignored =
                         projectGraphMutationGuard.acquireProject(projectId)) {
                // 验证项目是否存在
                Project project = projectService.getProjectEntityById(projectId);
                if (project == null) {
                    return ResponseEntity.status(HttpStatus.NOT_FOUND).body("Project not found");
                }

                // 构建文件路径
                String filePath = "/Users/ayahaoe/Documents/trae_projects/AICodeaudit/backend/uploads/" + filename;

                // 读取文件内容
                byte[] fileBytes = Files.readAllBytes(Paths.get(filePath));

                // 解析源码
                CodeParser parser = new DefaultCodeParser();
                CodeParser.ParseResult parseResult;

                // 检查文件是否为归档文件（jar/zip/rar 等）
                if (ArchiveTypeUtil.isZipContainer(ArchiveTypeUtil.detectByFilename(filename))
                        || ArchiveTypeUtil.detectByFilename(filename) == com.codeaudit.code_audit_backend.utils.archive.ArchiveFormat.RAR) {
                    // 从JAR文件中提取指定类文件
                    log.info("Extracting class {} from JAR file {}", entryName, filename);
                    try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(Paths.get(filePath));
                         java.util.zip.ZipFile jarFile = new java.util.zip.ZipFile(handle.getEffectivePath().toFile())) {
                        // 将类名转换为JAR中的路径格式
                        String classPath = entryName.replace('.', '/') + ".class";
                        java.util.zip.ZipEntry jarEntry = ArchiveEntryUtils.findZipEntry(jarFile, classPath);

                        // 如果直接找不到，尝试Spring Boot可执行JAR的路径格式
                        if (jarEntry == null) {
                            String springBootClassPath = "BOOT-INF/classes/" + classPath;
                            jarEntry = ArchiveEntryUtils.findZipEntry(jarFile, springBootClassPath);
                            log.info("Trying Spring Boot path: {}", springBootClassPath);
                        }

                        if (jarEntry != null) {
                            try (java.io.InputStream inputStream = jarFile.getInputStream(jarEntry)) {
                                byte[] classBytes = ArchiveEntryUtils.readAllBytes(inputStream);
                                String fullCode = FileUploadController.decompileClassFile(classBytes, entryName);

                                parseResult = parser.parseSourceCode(fullCode);
                                // 构建并保存Flow Graph
                                cpgFlowService.buildAndSaveFlowGraph(parseResult, projectId, fullCode, null, null);
                            } catch (Exception e) {
                                log.error("解析 JAR 类并构建 Flow Graph 失败 entryName={}", entryName, e);
                            }
                        } else {
                            log.error("Class {} not found in JAR file {}", entryName, filename);
                            log.error("Tried paths: {}, BOOT-INF/classes/{}", classPath, classPath);
                            return ResponseEntity.status(HttpStatus.NOT_FOUND).body("Class not found in JAR file");
                        }
                    }
                }

                return ResponseEntity.ok("Flow graph built and saved to Neo4j successfully");
            }
        } catch (IllegalStateException e) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(e.getMessage());
        } catch (IOException e) {
            log.error("Error reading file", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("Error reading file: " + e.getMessage());
        } catch (Exception e) {
            log.error("Error building flow graph", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("Error building flow graph: " + e.getMessage());
        }
    }
}
