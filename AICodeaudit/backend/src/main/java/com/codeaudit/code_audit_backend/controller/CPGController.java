package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.audit.cpg.CPGParseResult;
import com.codeaudit.code_audit_backend.audit.cpg.CPGStats;
import com.codeaudit.code_audit_backend.scan.ProjectGraphMutationGuard;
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

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

/**
 * CPG (Code Property Graph) 控制器
 * 提供CPG相关的API接口
 */
@RestController
@RequestMapping("/api/cpg")
@RequiredArgsConstructor
@Slf4j
public class CPGController {
    
    private final CPGParserEngine cpgParserEngine;
    private final ProjectGraphMutationGuard projectGraphMutationGuard;
    
    // 上传文件存储目录
    private static final String UPLOAD_DIR = "/Users/ayahaoe/Documents/trae_projects/AICodeaudit/backend/uploads/";
    
    /**
     * 解析单个Java文件
     * @param projectId 项目ID
     * @param file Java文件
     * @return 解析结果
     */
    @PostMapping("/parse/file")
    public ResponseEntity<?> parseFile(
            @RequestParam("projectId") Long projectId,
            @RequestParam("file") MultipartFile file) {
        try {
            // 保存文件到临时目录
            Path tempPath = Files.createTempFile("temp", ".java");
            Files.copy(file.getInputStream(), tempPath, StandardCopyOption.REPLACE_EXISTING);
            
            // 解析文件
            CPGParseResult result = cpgParserEngine.parseFile(tempPath.toString(), projectId);
            
            // 删除临时文件
            Files.deleteIfExists(tempPath);
            
            if (result.isSuccess()) {
                return ResponseEntity.ok(result);
            } else {
                return ResponseEntity.badRequest().body(result);
            }
            
        } catch (Exception e) {
            log.error("Failed to parse file", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("Failed to parse file: " + e.getMessage());
        }
    }
    
    /**
     * 解析JAR文件
     * @param projectId 项目ID
     * @param file JAR文件
     * @return 解析结果
     */
    @PostMapping("/parse/jar")
    public ResponseEntity<?> parseJar(
            @RequestParam("projectId") Long projectId,
            @RequestParam("file") MultipartFile file) {
        try {
            projectGraphMutationGuard.assertProjectIdle(projectId);
            try (ProjectGraphMutationGuard.Lease ignored =
                         projectGraphMutationGuard.acquireProject(projectId)) {
                // 保存文件到临时目录
                Path tempPath = Files.createTempFile("temp", ".jar");
                Files.copy(file.getInputStream(), tempPath, StandardCopyOption.REPLACE_EXISTING);

                // 解析JAR文件
                CPGParseResult result = cpgParserEngine.parseJar(tempPath.toString(), projectId);

                // 删除临时文件
                Files.deleteIfExists(tempPath);

                if (result.isSuccess()) {
                    return ResponseEntity.ok(result);
                } else {
                    return ResponseEntity.badRequest().body(result);
                }
            }
            
        } catch (IllegalStateException e) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(e.getMessage());
        } catch (Exception e) {
            log.error("Failed to parse JAR file", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("Failed to parse JAR file: " + e.getMessage());
        }
    }
    
    /**
     * 解析字节码
     * @param projectId 项目ID
     * @param className 类名
     * @param file 字节码文件
     * @return 解析结果
     */
    @PostMapping("/parse/bytecode")
    public ResponseEntity<?> parseBytecode(
            @RequestParam("projectId") Long projectId,
            @RequestParam("className") String className,
            @RequestParam("file") MultipartFile file) {
        try {
            // 读取字节码
            byte[] bytecode = file.getBytes();
            
            // 解析字节码
            CPGParseResult result = cpgParserEngine.parseBytecode(bytecode, className, projectId);
            
            if (result.isSuccess()) {
                return ResponseEntity.ok(result);
            } else {
                return ResponseEntity.badRequest().body(result);
            }
            
        } catch (Exception e) {
            log.error("Failed to parse bytecode", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("Failed to parse bytecode: " + e.getMessage());
        }
    }
    
    /**
     * 清理项目的CPG数据
     * @param projectId 项目ID
     * @return 清理结果
     */
    @DeleteMapping("/clear")
    public ResponseEntity<?> clearCPG(@RequestParam("projectId") Long projectId) {
        try {
            projectGraphMutationGuard.assertProjectIdle(projectId);
            try (ProjectGraphMutationGuard.Lease ignored =
                         projectGraphMutationGuard.acquireProject(projectId)) {
                cpgParserEngine.clearCPG(projectId);
            }
            return ResponseEntity.ok("CPG data cleared successfully");
        } catch (IllegalStateException e) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(e.getMessage());
        } catch (Exception e) {
            log.error("Failed to clear CPG data", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("Failed to clear CPG data: " + e.getMessage());
        }
    }
    
    /**
     * 获取CPG统计信息
     * @param projectId 项目ID
     * @return 统计信息
     */
    @GetMapping("/stats")
    public ResponseEntity<?> getCPGStats(@RequestParam("projectId") Long projectId) {
        try {
            CPGStats stats = cpgParserEngine.getCPGStats(projectId);
            return ResponseEntity.ok(stats);
        } catch (Exception e) {
            log.error("Failed to get CPG stats", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("Failed to get CPG stats: " + e.getMessage());
        }
    }
    
    /**
     * 解析项目文件
     * @param projectId 项目ID
     * @param filePath 文件路径
     * @param entryName JAR文件中的条目名称（可选）
     * @return 解析结果
     */
    @PostMapping("/parse/project-file")
    public ResponseEntity<?> parseProjectFile(
            @RequestParam("projectId") Long projectId,
            @RequestParam("filePath") String filePath,
            @RequestParam(value = "entryName", required = false) String entryName) {
        try {
            log.info("Parsing project file: {} for project {}, entryName: {}", filePath, projectId, entryName);
            
            // 处理文件路径，将相对路径转换为绝对路径
            String actualFilePath;
            if (filePath.startsWith("/uploads/")) {
                // 前端传递的是相对路径，需要转换为绝对路径
                String filename = filePath.substring("/uploads/".length());
                actualFilePath = UPLOAD_DIR + filename;
                log.info("Converted relative path to absolute path: {}", actualFilePath);
            } else {
                // 已经是绝对路径，直接使用
                actualFilePath = filePath;
            }
            
            // 检查文件是否存在
            File file = new File(actualFilePath);
            if (!file.exists()) {
                log.error("File not found: {}", actualFilePath);
                return ResponseEntity.badRequest().body("File not found: " + actualFilePath);
            }

            projectGraphMutationGuard.assertProjectIdle(projectId);
            try (ProjectGraphMutationGuard.Lease ignored =
                         projectGraphMutationGuard.acquireProject(projectId)) {

                // 根据文件类型选择解析方法
                CPGParseResult result;
                if (ArchiveTypeUtil.isZipContainer(ArchiveTypeUtil.detectByFilename(actualFilePath))
                        && entryName != null && !entryName.isEmpty()) {
                    // 解析JAR文件中的单个类文件
                    log.info("Parsing specific entry {} from JAR file", entryName);
                    try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(java.nio.file.Paths.get(actualFilePath));
                         java.util.zip.ZipFile zipFile = new java.util.zip.ZipFile(handle.getEffectivePath().toFile())) {
                        java.util.zip.ZipEntry entry = ArchiveEntryUtils.findZipEntry(zipFile, entryName);
                        if (entry == null) {
                            return ResponseEntity.badRequest().body("Entry not found in JAR file: " + entryName);
                        }
                        byte[] classBytes;
                        try (java.io.InputStream is = zipFile.getInputStream(entry)) {
                            classBytes = ArchiveEntryUtils.readAllBytes(is);
                        }
                        String className = entryName.replace(".class", "").replace('/', '.');
                        className = className.replaceFirst("BOOT-INF.classes.", "");
                        result = cpgParserEngine.parseBytecode(classBytes, className, projectId);
                    }
                } else if (ArchiveTypeUtil.isZipContainer(ArchiveTypeUtil.detectByFilename(actualFilePath))
                        || ArchiveTypeUtil.detectByFilename(actualFilePath) == com.codeaudit.code_audit_backend.utils.archive.ArchiveFormat.RAR) {
                    // 解析整个JAR文件
                    try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(java.nio.file.Paths.get(actualFilePath))) {
                        result = cpgParserEngine.parseJar(handle.getEffectivePath().toString(), projectId);
                    }
                } else if (actualFilePath.endsWith(".java")) {
                    // 解析Java文件
                    result = cpgParserEngine.parseFile(actualFilePath, projectId);
                } else {
                    return ResponseEntity.badRequest().body("Unsupported file type");
                }

                if (result.isSuccess()) {
                    return ResponseEntity.ok(result);
                } else {
                    return ResponseEntity.badRequest().body(result);
                }
            }
            
        } catch (IllegalStateException e) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(e.getMessage());
        } catch (Exception e) {
            log.error("Failed to parse project file", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("Failed to parse project file: " + e.getMessage());
        }
    }
    
    /**
     * 健康检查
     * @return 健康状态
     */
    @GetMapping("/health")
    public ResponseEntity<?> healthCheck() {
        return ResponseEntity.ok("CPG Parser Engine is healthy");
    }
}
