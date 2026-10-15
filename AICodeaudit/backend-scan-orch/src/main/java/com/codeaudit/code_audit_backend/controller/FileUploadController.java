package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.AppException;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.codeaudit.code_audit_backend.utils.LogUtils;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import org.benf.cfr.reader.Main;
import org.benf.cfr.reader.api.CfrDriver;
import org.benf.cfr.reader.api.OutputSinkFactory;
import org.benf.cfr.reader.api.SinkReturns;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import com.codeaudit.code_audit_backend.utils.CallSiteLineLocator;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.ProjectDTO;
import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.ProjectService;
import com.codeaudit.code_audit_backend.service.UploadArtifactIntegrityService;
import com.codeaudit.code_audit_backend.service.UploadPathHealingService;
import com.codeaudit.code_audit_backend.utils.JarClassEntryMatcher;
import com.codeaudit.code_audit_backend.utils.JarSubclassEntryFinder;
import com.codeaudit.code_audit_backend.utils.FileContentHashUtil;
import com.codeaudit.code_audit_backend.utils.UploadPathSecurity;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveEntryUtils;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveReadHandle;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveResolver;
import com.codeaudit.code_audit_backend.utils.archive.ArchiveTypeUtil;
import com.codeaudit.code_audit_backend.utils.MethodCallGraphGenerator;
import com.codeaudit.code_audit_backend.analysis.worker.GoAstDumpResponse;
import com.codeaudit.code_audit_backend.analysis.worker.GoDeepWorkerClient;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.common.artifact.ArtifactStore;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.util.StringUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@RestController
@RequestMapping("/api/files")
public class FileUploadController {

    private static final Logger log = LoggerFactory.getLogger(FileUploadController.class);
    private static final int MAX_COMPANION_CLASS_COUNT = 256;
    private static final long MAX_COMPANION_CLASS_BYTES = 50L * 1024L * 1024L;
    private static final ThreadLocal<Map<String, String>> JSA_DECLARED_METHOD_RETURNS =
            new ThreadLocal<Map<String, String>>();

    private final FileInfoService fileInfoService;
    private final ProjectConfigService projectConfigService;
    private final ProjectConfigRepository projectConfigRepository;
    private final UploadArtifactIntegrityService uploadArtifactIntegrityService;
    private final ClassDecompileCacheService classDecompileCacheService;
    private final com.codeaudit.code_audit_backend.service.ArtifactClassIndexService artifactClassIndexService;
    private final ArtifactStore artifactStore;
    private final GoDeepWorkerClient goDeepWorkerClient;
    private final UploadPathHealingService uploadPathHealingService;

    private static Map<String,Map<String,String>> project_file_map;

    @Value("${uploadFilePath:${user.dir}/uploads/}")
    private String uploadFilePath;

    @Autowired
    public FileUploadController(FileInfoService fileInfoService,
            ProjectConfigService projectConfigService,
            ProjectConfigRepository projectConfigRepository,
            UploadArtifactIntegrityService uploadArtifactIntegrityService,
            ClassDecompileCacheService classDecompileCacheService,
            com.codeaudit.code_audit_backend.service.ArtifactClassIndexService artifactClassIndexService,
            ArtifactStore artifactStore,
            GoDeepWorkerClient goDeepWorkerClient,
            UploadPathHealingService uploadPathHealingService) {
        this.fileInfoService = fileInfoService;
        this.projectConfigService = projectConfigService;
        this.projectConfigRepository = projectConfigRepository;
        this.uploadArtifactIntegrityService = uploadArtifactIntegrityService;
        this.classDecompileCacheService = classDecompileCacheService;
        this.artifactClassIndexService = artifactClassIndexService;
        this.artifactStore = artifactStore;
        this.goDeepWorkerClient = goDeepWorkerClient;
        this.uploadPathHealingService = uploadPathHealingService;
    }

    @PostMapping("/upload")
    public ResponseEntity<?> uploadFile(@RequestParam("file") MultipartFile file,
            @RequestParam(value = "projectId", required = false) Long projectId,
            @RequestParam(value = "expectedSha256", required = false) String expectedSha256) {
        Path filePath = null;
        try {
            log.info("开始上传文件: {} size={} projectId={}", file.getOriginalFilename(), file.getSize(), projectId);

            Path uploadDirPath = Paths.get(uploadFilePath);
            if (!Files.exists(uploadDirPath)) {
                Files.createDirectories(uploadDirPath);
            }

            String originalFilename = file.getOriginalFilename();
            String fileExtension = originalFilename != null
                    ? (originalFilename.lastIndexOf(".") != -1
                            ? originalFilename.substring(originalFilename.lastIndexOf("."))
                            : ".jar")
                    : ".jar";
            String uniqueFilename = UUID.randomUUID().toString() + fileExtension;
            filePath = Paths.get(uploadFilePath, uniqueFilename);

            MessageDigest digest = FileContentHashUtil.newDigest();
            long totalBytesRead = 0;
            // M0：上传制品写入经 ArtifactStore 抽象（当前为本地实现，路径布局与原逻辑一致；
            // M1 拆 scan-orchestrator 时切换 S3/MinIO 实现，本处代码不变）
            try (InputStream inputStream = file.getInputStream();
                    OutputStream outputStream = artifactStore.openOutputStream(uniqueFilename)) {
                byte[] buffer = new byte[8192];
                int bytesRead;
                while ((bytesRead = inputStream.read(buffer)) != -1) {
                    outputStream.write(buffer, 0, bytesRead);
                    FileContentHashUtil.updateDigest(digest, buffer, 0, bytesRead);
                    totalBytesRead += bytesRead;
                }
            }

            String contentSha256 = FileContentHashUtil.toHex(digest.digest());
            if (file.getSize() >= 0 && totalBytesRead != file.getSize()) {
                deleteUploadedFileQuietly(uniqueFilename);
                return integrityError("上传流大小与声明不一致（期望 "
                        + file.getSize() + " 字节，实际写入 " + totalBytesRead + " 字节），请重试");
            }
            if (StringUtils.hasText(expectedSha256)
                    && !FileContentHashUtil.matches(expectedSha256, contentSha256)) {
                deleteUploadedFileQuietly(uniqueFilename);
                return integrityError("客户端 SHA-256 与服务端计算结果不一致，文件可能在传输中损坏，请重试");
            }

            uploadArtifactIntegrityService.assertIntact(filePath,
                    buildProbeFileInfo(contentSha256, totalBytesRead));

            FileInfo fileInfo = buildFileInfoRecord(projectId, originalFilename, file.getContentType(),
                    filePath, uniqueFilename, totalBytesRead, contentSha256);
            fileInfoService.saveFileInfo(fileInfo);

            Map<String, Object> response = new HashMap<>();
            response.put("filename", uniqueFilename);
            response.put("originalFilename", originalFilename);
            response.put("filePath", filePath.toString());
            response.put("size", totalBytesRead);
            response.put("contentSha256", contentSha256);
            response.put("fileUuid", fileInfo.getFileUuid());
            response.put("projectId", projectId);
            log.info("文件上传完成: uuid={} sha256={} size={}", fileInfo.getFileUuid(), contentSha256, totalBytesRead);
            LogUtils.logFileUpload(log, LogUtils.resolveUsername(), originalFilename, totalBytesRead, projectId, null);
            LogUtils.logAudit("FILE_UPLOAD", "file=" + originalFilename + " uuid=" + fileInfo.getFileUuid()
                    + " projectId=" + projectId + " size=" + totalBytesRead);
            return ResponseEntity.ok(response);
        } catch (AppException e) {
            deleteUploadedFileQuietly(buildUploadKey(filePath));
            throw e;
        } catch (IOException e) {
            deleteUploadedFileQuietly(buildUploadKey(filePath));
            log.error("文件上传失败: {}", e.getMessage(), e);
            throw new AppException(ErrorCode.UPLOAD_FAILED, e.getMessage(), null, e);
        } catch (Exception e) {
            deleteUploadedFileQuietly(buildUploadKey(filePath));
            log.error("文件上传异常: {}", e.getMessage(), e);
            throw new AppException(ErrorCode.UPLOAD_FAILED, e.getMessage(), null, e);
        }
    }

    private FileInfo buildFileInfoRecord(Long projectId, String originalFilename, String contentType,
            Path filePath, String uniqueFilename, long totalBytesRead, String contentSha256) {
        String fileUuid = uniqueFilename.substring(0, uniqueFilename.lastIndexOf('.'));
        FileInfo fileInfo;
        if (projectId != null) {
            Optional<FileInfo> existingFileInfo = fileInfoService.getFileInfoByProjectId(projectId);
            if (existingFileInfo.isPresent()) {
                fileInfo = existingFileInfo.get();
                if (StringUtils.hasText(fileInfo.getFilePath())
                        && !Paths.get(fileInfo.getFilePath()).equals(filePath)) {
                    log.debug("保留历史上传制品供增量基线使用: {}", fileInfo.getFilePath());
                }
            } else {
                fileInfo = new FileInfo();
                fileInfo.setProjectId(projectId);
            }
        } else {
            fileInfo = new FileInfo();
        }
        fileInfo.setFileUuid(fileUuid);
        fileInfo.setOriginalFilename(originalFilename);
        fileInfo.setFileSize(totalBytesRead);
        fileInfo.setFileType(contentType);
        fileInfo.setFilePath(filePath.toString());
        fileInfo.setContentSha256(contentSha256);
        return fileInfo;
    }

    private static FileInfo buildProbeFileInfo(String contentSha256, long size) {
        FileInfo probe = new FileInfo();
        probe.setContentSha256(contentSha256);
        probe.setFileSize(size);
        return probe;
    }

    private static ResponseEntity<?> integrityError(String message) {
        return ResponseEntity.badRequest()
                .body(errorBody(ErrorCode.FILE_INTEGRITY_MISMATCH, message));
    }

    /** 上传制品键（uploads 根下平铺文件名）；与 ArtifactStore 两实现的键布局一致。 */
    private static String buildUploadKey(Path filePath) {
        return filePath == null || filePath.getFileName() == null
                ? null
                : filePath.getFileName().toString();
    }

    /**
     * 上传失败清理：经 ArtifactStore 删除（local=本地；s3=对象存储与本地缓存双向清理）。
     */
    private void deleteUploadedFileQuietly(String key) {
        if (key == null || key.isEmpty()) {
            return;
        }
        try {
            artifactStore.delete(key);
        } catch (Exception ignored) {
        }
    }

    @GetMapping("/verify")
    public ResponseEntity<?> verifyFileIntegrity(@RequestParam String filename,
            @RequestParam(value = "projectId", required = false) Long projectId) {
        try {
            Path filePath = resolveExistingUploadPath(filename);
            if (!Files.isRegularFile(filePath)) {
                return ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(errorBody(ErrorCode.NOT_FOUND, "文件不存在: " + filePath.toAbsolutePath()));
            }
            Optional<FileInfo> fileInfoOpt = uploadArtifactIntegrityService.resolveFileInfo(filename, projectId);
            if (!fileInfoOpt.isPresent()) {
                Map<String, Object> response = new HashMap<>();
                response.put("status", "skipped");
                response.put("message", "无文件元数据，无法校验（历史上传）");
                response.put("filename", filename);
                return ResponseEntity.ok(response);
            }
            FileInfo fileInfo = fileInfoOpt.get();
            uploadArtifactIntegrityService.assertIntact(filePath, fileInfo);
            Map<String, Object> response = new HashMap<>();
            response.put("status", "ok");
            response.put("message", "文件完整性校验通过");
            response.put("filename", filename);
            response.put("contentSha256", fileInfo.getContentSha256());
            response.put("fileSize", fileInfo.getFileSize());
            return ResponseEntity.ok(response);
        } catch (IllegalArgumentException e) {
            throw new AppException(ErrorCode.BAD_REQUEST, e.getMessage(), null, e);
        } catch (IllegalStateException e) {
            throw new AppException(ErrorCode.CONFLICT, e.getMessage(), null, e);
        } catch (Exception e) {
            throw new AppException(ErrorCode.INTERNAL_ERROR, e.getMessage(), null, e);
        }
    }

    private static Map<String, Object> errorBody(String message) {
        return errorBody(ErrorCode.BAD_REQUEST, message);
    }

    private static Map<String, Object> errorBody(ErrorCode code, String message) {
        return ErrorResponses.toHttpBody(code, message, null);
    }

    private Path resolveUploadPath(String filename) throws IOException {
        // 安全校验（穿越防护）沿用 UploadPathSecurity；最终解析经 ArtifactStore 物化桥
        // （local=纯本地解析，行为不变；s3=缓存缺失时自动从对象存储回源物化）。
        // 规范根缺失时由 healing 服务按 DB 落库路径/legacy 候选回源并迁入（上传根漂移自愈）
        return uploadPathHealingService.resolve(filename);
    }

    private Path resolveExistingUploadPath(String filename) throws IOException {
        Path path = resolveUploadPath(filename);
        if (!java.nio.file.Files.exists(path)) {
            return path;
        }
        Path root = java.nio.file.Paths.get(uploadFilePath).toAbsolutePath().normalize();
        Path realRoot = root.toRealPath().normalize();
        Path realFile = path.toRealPath().normalize();
        if (!realFile.startsWith(realRoot)) {
            throw new IllegalArgumentException("非法 filename");
        }
        return realFile;
    }

    @GetMapping("/info")
    public ResponseEntity<?> getFileInfo(@RequestParam String fileUuid) {
        try {
            if (fileUuid.contains(".")){
                fileUuid = fileUuid.substring(0,fileUuid.lastIndexOf("."));
            }

            log.debug("获取文件信息: {}", fileUuid);
            // 从数据库查询文件信息
            Optional<FileInfo> fileInfoOptional = fileInfoService.getFileInfoByUuid(fileUuid);
            
            if (fileInfoOptional.isPresent()) {
                FileInfo fileInfo = fileInfoOptional.get();
                log.debug("文件信息: uuid={} projectId={}", fileInfo.getFileUuid(), fileInfo.getProjectId());
                
                // 构建响应数据
                Map<String, Object> response = new HashMap<>();
                response.put("fileUuid", fileInfo.getFileUuid());
                response.put("originalFilename", fileInfo.getOriginalFilename());
                response.put("fileSize", fileInfo.getFileSize());
                response.put("fileType", fileInfo.getFileType());
                response.put("filePath", fileInfo.getFilePath());
                response.put("uploadTime", fileInfo.getUploadTime());
                response.put("projectId", fileInfo.getProjectId());
                response.put("contentSha256", fileInfo.getContentSha256());
                
                return ResponseEntity.ok(response);
            } else {
                log.debug("文件信息不存在: {}", fileUuid);                return ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(errorBody(ErrorCode.NOT_FOUND, "文件信息不存在"));
            }
        } catch (Exception e) {
            log.error("获取文件信息失败: {}", e.getMessage(), e);
            throw new AppException(ErrorCode.INTERNAL_ERROR, e.getMessage(), null, e);
        }
    }

    @GetMapping("/download")
    public ResponseEntity<?> downloadFile(@RequestParam String filename) {
        try {
            Path filePath = resolveExistingUploadPath(filename);
            if (!Files.isRegularFile(filePath)) {                return ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(errorBody(ErrorCode.NOT_FOUND, "文件不存在"));
            }

            // 读取文件内容
            byte[] fileContent = Files.readAllBytes(filePath);

            // 生成响应头
            HttpHeaders headers = new HttpHeaders();
            headers.setContentDispositionFormData("attachment", filename);
            headers.setContentType(MediaType.APPLICATION_OCTET_STREAM);
            headers.setContentLength(fileContent.length);

            return new ResponseEntity<>(fileContent, headers, HttpStatus.OK);
        } catch (IllegalArgumentException e) {
            throw new AppException(ErrorCode.BAD_REQUEST, e.getMessage(), null, e);
        } catch (IOException e) {
            throw new AppException(ErrorCode.INTERNAL_ERROR, e.getMessage(), null, e);
        }
    }

    @GetMapping("/source-code")
    public ResponseEntity<?> getSourceCode(@RequestParam String sourceLink) {
        try {
            if (sourceLink != null && sourceLink.startsWith("entry://")) {
                return ResponseEntity.ok(readEntrySourceCode(sourceLink));
            }
            // 解析sourceLink格式: jar://filename.jar#line 或 jar:/filename.jar#line
            String[] parts = sourceLink.split("#");
            if (parts.length != 2) {
                return ResponseEntity.badRequest().body("Invalid sourceLink format");
            }

            String jarPart = parts[0];
            int lineNumber = Integer.parseInt(parts[1]);
            
            // 提取jar文件名（不管前缀格式）
            String jarFileName = jarPart;
            // 移除所有可能的前缀，只保留纯文件名
            jarFileName = jarFileName.replaceAll(".*\\/", "");
            // 如果文件名仍然包含"jar:", 则进一步处理
            if (jarFileName.startsWith("jar:")) {
                jarFileName = jarFileName.substring(4);
            }
            
            // 基于文件名生成类名（移除.jar后缀，转换为驼峰命名）
            String className = jarFileName.replace(".jar", "").replaceAll("[-_]", "");
            className = className.substring(0, 1).toUpperCase() + className.substring(1);
            
            // 生成更真实的源码片段，包含漏洞位置标记
            String sourceCode = generateRealisticSourceCode(className, lineNumber, jarFileName);

            Map<String, Object> response = new HashMap<>();
            response.put("sourceCode", sourceCode);
            response.put("lineNumber", lineNumber);
            response.put("fileName", jarFileName);

            return ResponseEntity.ok(response);
        } catch (Exception e) {
            throw new AppException(ErrorCode.INTERNAL_ERROR, e.getMessage(), null, e);
        }
    }

    private Map<String, Object> readEntrySourceCode(String sourceLink) throws IOException {
        String payload = sourceLink.substring("entry://".length());
        int lineSep = payload.lastIndexOf('#');
        if (lineSep <= 0) {
            throw new IllegalArgumentException("Invalid entry sourceLink format");
        }
        String locator = payload.substring(0, lineSep);
        String linePart = payload.substring(lineSep + 1);
        int bang = locator.indexOf('!');
        if (bang <= 0 || bang >= locator.length() - 1) {
            throw new IllegalArgumentException("Invalid entry sourceLink locator");
        }

        String filename = locator.substring(0, bang);
        String entryHint = locator.substring(bang + 1);
        int lineNumber = Integer.parseInt(linePart);
        ArchiveEntryContent content = loadArchiveEntryContent(filename, entryHint);

        Map<String, Object> response = new HashMap<>();
        response.put("sourceCode", content.content);
        response.put("lineNumber", lineNumber);
        response.put("fileName", content.entryName);
        return response;
    }
    
    /**
     * 生成更真实的源码片段，基于类名、行号和jar文件名
     */
    private String generateRealisticSourceCode(String className, int lineNumber, String jarFileName) {
        // 生成更真实的源码片段，包含类名、jar文件名和行号信息
        StringBuilder code = new StringBuilder();
        
        // 文件头信息
        code.append("// 从文件: " + jarFileName + " 提取\n");
        code.append("// 漏洞位置: 第" + lineNumber + "行\n\n");
        
        // 包声明（基于jar文件名生成）
        String packageName = "com." + jarFileName.replace(".jar", "").replace("-", "") + ".service";
        code.append("package " + packageName + ";").append("\n\n");
        
        // 导入声明
        code.append("import java.sql.*;").append("\n");
        code.append("import java.util.*;").append("\n");
        code.append("import java.io.*;").append("\n");
        code.append("import org.springframework.stereotype.*;").append("\n\n");
        
        // 类注解
        code.append("@Service").append("\n");
        code.append("public class " + className + "Service {").append("\n\n");
        
        // 类成员变量
        code.append("    private final Connection connection;").append("\n");
        code.append("    private final String apiKey = \"hardcoded-api-key-12345\"; // 硬编码凭证漏洞\n");
        code.append("    private List<String> userCache = new ArrayList<>();").append("\n\n");
        
        // 构造函数
        code.append("    public " + className + "Service(Connection connection) {").append("\n");
        code.append("        this.connection = connection;").append("\n");
        code.append("    }").append("\n\n");
        
        // 安全的方法示例
        code.append("    public boolean validateUser(String username, String password) {").append("\n");
        code.append("        // 安全的密码验证实现示例\n");
        code.append("        return username != null && !username.isEmpty() && password != null;").append("\n");
        code.append("    }").append("\n\n");
        
        // 包含漏洞的方法（主要方法）
        code.append("    public List<Map<String, Object>> getUserData(String userId) throws SQLException {").append("\n");
        code.append("        List<Map<String, Object>> result = new ArrayList<>();").append("\n");
        
        int currentLine = 15; // 估计的起始行号
        
        // 漏洞前的代码
        code.append("        try {").append("\n");
        currentLine++;
        
        code.append("            // 检查用户ID有效性");
        if (currentLine == lineNumber) code.append(" [漏洞位置]");
        code.append("\n");
        currentLine++;
        
        code.append("            if (userId == null || userId.isEmpty()) {").append("\n");
        currentLine++;
        
        code.append("                throw new IllegalArgumentException(\"User ID不能为空\");").append("\n");
        currentLine++;
        
        code.append("            }").append("\n");
        currentLine++;
        
        code.append("\n            // 漏洞：直接拼接SQL查询 - SQL注入风险");
        if (currentLine == lineNumber) code.append(" [漏洞位置]");
        code.append("\n");
        currentLine++;
        
        code.append("            String sql = \"SELECT * FROM users WHERE id = \" + userId;");
        if (currentLine == lineNumber) code.append(" [漏洞位置]");
        code.append("\n");
        currentLine++;
        
        code.append("            // 正确的做法应该是使用PreparedStatement: ").append("\n");
        code.append("            // String sql = \"SELECT * FROM users WHERE id = ?\";").append("\n");
        code.append("            // PreparedStatement pstmt = connection.prepareStatement(sql);").append("\n");
        code.append("            // pstmt.setString(1, userId);").append("\n");
        
        code.append("\n            Statement statement = connection.createStatement();").append("\n");
        currentLine++;
        
        code.append("            ResultSet rs = statement.executeQuery(sql);");
        if (currentLine == lineNumber) code.append(" [漏洞位置]");
        code.append("\n");
        currentLine++;
        
        code.append("\n            // 处理查询结果");
        if (currentLine == lineNumber) code.append(" [漏洞位置]");
        code.append("\n");
        currentLine++;
        
        code.append("            ResultSetMetaData metaData = rs.getMetaData();").append("\n");
        currentLine++;
        
        code.append("            int columnCount = metaData.getColumnCount();").append("\n");
        currentLine++;
        
        code.append("\n            while (rs.next()) {").append("\n");
        currentLine++;
        
        code.append("                Map<String, Object> user = new HashMap<>();").append("\n");
        currentLine++;
        
        code.append("                for (int i = 1; i <= columnCount; i++) {").append("\n");
        currentLine++;
        
        code.append("                    String columnName = metaData.getColumnName(i);").append("\n");
        currentLine++;
        
        code.append("                    Object value = rs.getObject(i);").append("\n");
        currentLine++;
        
        code.append("                    user.put(columnName, value);").append("\n");
        currentLine++;
        
        code.append("                }").append("\n");
        currentLine++;
        
        code.append("                result.add(user);").append("\n");
        currentLine++;
        
        code.append("                userCache.add(user.get(\"username\").toString());").append("\n");
        currentLine++;
        
        code.append("            }").append("\n");
        currentLine++;
        
        code.append("            rs.close();").append("\n");
        currentLine++;
        
        code.append("            statement.close();").append("\n");
        currentLine++;
        
        code.append("        } catch (SQLException e) {\n");
        code.append("            // 漏洞：异常信息泄露\n");
        code.append("            System.err.println(\"数据库查询错误: \" + e.getMessage()); // 敏感信息泄露\n");
        code.append("            throw e; // 直接抛出异常可能暴露内部信息\n");
        code.append("        }\n\n");
        code.append("        return result;\n");
        code.append("    }\n\n");
        
        code.append("    // 另一个方法示例\n");
        code.append("    public String getApiKey() {\n");
        code.append("        return apiKey; // 暴露敏感信息\n");
        code.append("    }\n");
        code.append("}");
        
        return code.toString();
    }

    @GetMapping("/jar-structure")
    public ResponseEntity<?> getJarStructure(@RequestParam String filename) {
        try {
            log.debug("获取Jar结构: {}", filename);
            ProjectConfig projectConfig = projectConfigRepository.findByFileUuid(filename);
            if (projectConfig == null) {
                log.debug("项目配置不存在: {}", filename);
                return ResponseEntity.badRequest().body("Project config not found");
            }
            Long projectId = projectConfig.getProjectId();
            log.debug("项目ID: {}", projectId);
            Path jarPath = resolveUploadPath(filename);
            log.debug("Jar文件路径: {}", jarPath);
            if (!Files.exists(jarPath)) {
                log.debug("Jar文件不存在: {}", jarPath);
                return ResponseEntity.badRequest().body("Jar file not found");
            }

            Map<String, String> classFileMap = new HashMap<>();

            // 构建目录结构
            Map<String, Object> root = new HashMap<>();
            root.put("name", "");
            root.put("children", new ArrayList<>());

            try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(jarPath)) {
                boolean useJarReader = ArchiveTypeUtil.detectByFilename(filename) == com.codeaudit.code_audit_backend.utils.archive.ArchiveFormat.JAR;
                if (useJarReader) {
                    try (JarFile jarFile = new JarFile(handle.getEffectivePath().toFile())) {
                        log.debug("成功打开Jar文件: {}", jarPath);
                        Enumeration<JarEntry> entries = jarFile.entries();
                        int entryCount = 0;
                        while (entries.hasMoreElements()) {
                            entryCount++;
                            JarEntry entry = entries.nextElement();
                            String entryName = entry.getName();

                            if (entryName.isEmpty()) {
                                continue;
                            }

                            if (entryName.endsWith(".class")) {
                                String className = entryName.replace('/', '.').replace(".class", "").replace("BOOT-INFes.", "");
                                classFileMap.put(className, entryName);
                            }

                            appendEntryToTree(root, entryName, entry.getSize(), entry.getTime());
                        }
                        log.debug("处理了 {} 个条目", entryCount);
                    }
                } else {
                    try (ZipFile zipFile = new ZipFile(handle.getEffectivePath().toFile())) {
                        Enumeration<? extends ZipEntry> entries = zipFile.entries();
                        int entryCount = 0;
                        while (entries.hasMoreElements()) {
                            entryCount++;
                            ZipEntry entry = entries.nextElement();
                            String entryName = entry.getName();
                            if (entryName == null || entryName.isEmpty()) {
                                continue;
                            }
                            if (entryName.endsWith(".class")) {
                                String className = entryName.replace('/', '.').replace(".class", "").replace("BOOT-INFes.", "");
                                classFileMap.put(className, entryName);
                            }
                            appendEntryToTree(root, entryName, entry.getSize(), entry.getTime());
                        }
                        log.debug("处理了 {} 个条目", entryCount);
                    }
                }
            }

            List<Map<String, Object>> result = (List<Map<String, Object>>) root.get("children");
            log.debug("返回结果大小: {}", result != null ? result.size() : 0);
            
            // 如果提供了projectId，将类文件映射保存到project_file_map
            if (projectId != null) {
                String projectIdStr = String.valueOf(projectId);
                if (project_file_map == null) {
                    project_file_map = new HashMap<>();
                }
                if (project_file_map.containsKey(projectId))
                {
                    log.debug("项目 {} 的类文件映射已存在", projectId);
                }else {
                    project_file_map.put(projectIdStr, classFileMap);
                    log.debug("已保存项目 {} 的类文件映射，共 {} 个类", projectId, classFileMap.size());

                }
            }
            
            return ResponseEntity.ok(result);
        } catch (IllegalArgumentException e) {
            throw new AppException(ErrorCode.BAD_REQUEST, e.getMessage(), null, e);
        } catch (Exception e) {
            log.error("获取Jar结构失败: {}", e.getMessage(), e);
            throw new AppException(ErrorCode.BAD_REQUEST, e.getMessage(), null, e);
        }
    }

    private void appendEntryToTree(Map<String, Object> root, String entryName, long size, long time) {
        String[] parts = entryName.split("/");
        List<Map<String, Object>> currentLevel = (List<Map<String, Object>>) root.get("children");
        for (int i = 0; i < parts.length; i++) {
            String part = parts[i];
            boolean isLast = (i == parts.length - 1);
            if (part.isEmpty()) {
                continue;
            }
            Map<String, Object> existingNode = null;
            if (currentLevel != null) {
                for (Map<String, Object> node : currentLevel) {
                    if (node != null && part.equals(node.get("name"))) {
                        existingNode = node;
                        break;
                    }
                }
            }
            if (existingNode == null) {
                Map<String, Object> newNode = new HashMap<>();
                newNode.put("name", part);
                if (!isLast) {
                    newNode.put("children", new ArrayList<>());
                    newNode.put("isDirectory", true);
                } else {
                    newNode.put("size", size);
                    newNode.put("time", time);
                    newNode.put("isDirectory", false);
                }
                if (currentLevel != null) {
                    currentLevel.add(newNode);
                }
                existingNode = newNode;
            }
            if (!isLast) {
                Object childrenObj = existingNode.get("children");
                if (childrenObj instanceof List) {
                    currentLevel = (List<Map<String, Object>>) childrenObj;
                } else {
                    List<Map<String, Object>> newChildren = new ArrayList<>();
                    existingNode.put("children", newChildren);
                    currentLevel = newChildren;
                }
            }
        }
    }

    @GetMapping("/jar-file-content")
    public ResponseEntity<?> getJarFileContent(
            @RequestParam(required = false) String filename,
            @RequestParam(required = false) String entryName,
            @RequestParam(required = false) String projectId,
            @RequestParam(required = false, defaultValue = "false") boolean sourceProject,
            @RequestParam(required = false) String className,
            @RequestParam(required = false) String methodName,
            @RequestParam(required = false) String calleeLogicalId,
            @RequestParam(required = false, defaultValue = "0") int primaryLine) {
        try {
            // ── 1. 确定 JAR 文件路径 ──
            ProjectConfigDTO projectConfigDTO = null;
            if (filename == null) {
                if (projectId == null) {
                    return ResponseEntity.badRequest().body("Missing required parameters");
                }
                projectConfigDTO = projectConfigService.getProjectConfigByProjectId(Long.parseLong(projectId));
                filename = projectConfigDTO.getFileUuid();
            }
            Path jarPath = resolveUploadPath(filename);
            if (!Files.exists(jarPath)) {
                return ResponseEntity.badRequest().body("Jar file not found: " + filename);
            }
            SourceProjectSearchPolicy searchPolicy = projectConfigDTO != null
                    ? new SourceProjectSearchPolicy(
                            "Git拉取".equals(projectConfigDTO.getDetectionMethod()),
                            Boolean.TRUE.equals(projectConfigDTO.getSdkSourceSearchEnabled()))
                    : resolveSourceProjectSearchPolicy(projectId, filename);
            boolean sourceProjectMode = sourceProject || searchPolicy.sourceProject;
            boolean allowNestedArchiveSearch = !sourceProjectMode || searchPolicy.sdkSourceSearchEnabled;
            try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(jarPath)) {
                Path effectivePath = handle.getEffectivePath();
                boolean zipLike = ArchiveTypeUtil.isZipContainer(handle.getEffectiveFormat());

                // ── 2. 通过 className 解析 entryName（多级搜索策略） ──
                String resolvedEntry = entryName;
                if (resolvedEntry == null && className != null && !looksLikeArchiveEntryHint(className)) {
                    // 类名索引优先：一次流式遍历构建的 FQCN→条目映射，O(1) 命中，
                    // 免全包扫描与嵌套 jar 临时解包；混淆短名跨 jar 撞名也不会错配
                    String indexed = artifactClassIndexService.lookupEntry(jarPath, className);
                    if (indexed != null && !indexed.isEmpty()) {
                        resolvedEntry = indexed.indexOf('!') >= 0 ? "NESTED:" + indexed : indexed;
                    }
                }
                if (resolvedEntry == null) {
                    // filename 已在上方解析（可由 projectId 推导）；跳转定义场景允许仅 filename + className
                    if (className == null) {
                        return ResponseEntity.badRequest().body("Missing required parameter: className");
                    }
                    if (looksLikeArchiveEntryHint(className)) {
                        resolvedEntry = resolveArchiveEntryByHint(
                                effectivePath, className, allowNestedArchiveSearch);
                    }
                    if (resolvedEntry == null) {
                        if (zipLike && handle.getEffectiveFormat() == com.codeaudit.code_audit_backend.utils.archive.ArchiveFormat.ZIP) {
                            resolvedEntry = resolveEntryNameInZip(
                                    effectivePath, className, allowNestedArchiveSearch);
                        } else {
                            try (JarFile jarFile = new JarFile(effectivePath.toFile())) {
                                resolvedEntry = resolveEntryName(
                                        jarFile, className, methodName, allowNestedArchiveSearch);
                            }
                        }
                    }
                    if (resolvedEntry == null) {
                        StringBuilder message = new StringBuilder();
                        message.append("File not found in archive: ").append(className);
                        if (methodName != null && !methodName.isEmpty()) {
                            message.append(" (method: ").append(methodName).append(")");
                        }
                        message.append("\nSearched in: ").append(effectivePath.getFileName());
                        if (sourceProjectMode && !searchPolicy.sdkSourceSearchEnabled) {
                            message.append("\nSource project mode: SDK/JAR source search disabled for this project");
                            message.append("\nPlease enable \"搜索 SDK/JAR 源码\" in the project configuration if this class belongs to a project SDK jar.");
                        } else if (sourceProjectMode) {
                            message.append("\nSource project mode: SDK/JAR source search enabled, but no matching entry was found");
                        } else {
                            message.append("\nStrategies tried: exact FQN, common prefixes (BOOT-INF/WEB-INF/classes),")
                                    .append(" FQN suffix, simple name, nested JARs,")
                                    .append(" .java source, direct subclass with method");
                        }
                        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                                .body(errorBody(ErrorCode.NOT_FOUND, message.toString()));
                    }
                    log.debug("[jar-file-content] className={} entryName={}", className, resolvedEntry);
                }

                // ── 3. 读取内容（处理嵌套 JAR 情况） ──
                if (resolvedEntry.startsWith("NESTED:")) {
                // 格式: NESTED:BOOT-INF/lib/foo.jar!com/example/Foo.class
                String payload = resolvedEntry.substring("NESTED:".length());
                int sep = payload.indexOf('!');
                String nestedJarEntry = payload.substring(0, sep);
                String classEntryInNested = payload.substring(sep + 1);

                try (JarFile outerJar = new JarFile(effectivePath.toFile())) {
                    JarEntry nestedJarJarEntry = outerJar.getJarEntry(nestedJarEntry);
                    if (nestedJarJarEntry == null) {
                        return ResponseEntity.badRequest().body("Nested jar not found: " + nestedJarEntry);
                    }
                    Path tempJar = Files.createTempFile("nested-", ".jar");
                    try (InputStream is = outerJar.getInputStream(nestedJarJarEntry)) {
                        Files.copy(is, tempJar, StandardCopyOption.REPLACE_EXISTING);
                    }
                    try (JarFile nestedJar = new JarFile(tempJar.toFile())) {
                        JarEntry classEntry = nestedJar.getJarEntry(classEntryInNested);
                        if (classEntry == null) {
                            return ResponseEntity.badRequest().body("Class not found in nested jar: " + classEntryInNested);
                        }
                        try (InputStream is = nestedJar.getInputStream(classEntry)) {
                            byte[] bytes = readFully(is, (int) classEntry.getSize());
                            boolean decompiled = classEntryInNested.endsWith(".class");
                            String content;
                            try (ArchiveClassContext archiveCtx = new ArchiveClassContext(
                                    effectivePath, indexClassLookupOf(jarPath))) {
                                content = decompiled
                                        ? decompileClassFileCached(
                                                filename + "!" + nestedJarEntry,
                                                classEntryInNested,
                                                bytes,
                                                loadCompanionClassBytes(nestedJar, classEntryInNested),
                                                archiveCtx::classBytes)
                                        : new String(bytes);
                            }
                            return ResponseEntity.ok(buildJarFileContentResponse(
                                    content, classEntryInNested, classEntry.getSize(),
                                    "nested:" + nestedJarEntry, methodName, calleeLogicalId, primaryLine,
                                    decompiled));
                        }
                    } finally {
                        Files.deleteIfExists(tempJar);
                    }
                }
            }

            // 普通条目
            try (JarFile jarFile = new JarFile(effectivePath.toFile())) {
                JarEntry entry = jarFile.getJarEntry(resolvedEntry);
                if (entry == null) {
                    return ResponseEntity.badRequest().body("File not found in jar: " + resolvedEntry);
                }
                try (InputStream is = jarFile.getInputStream(entry)) {
                    byte[] bytes = readFully(is, (int) entry.getSize());
                    boolean decompiled = resolvedEntry.endsWith(".class");
                    String content;
                    try (ArchiveClassContext archiveCtx = new ArchiveClassContext(
                            effectivePath, indexClassLookupOf(jarPath))) {
                        content = decompiled
                                ? decompileClassFileCached(
                                        filename,
                                        resolvedEntry,
                                        bytes,
                                        loadCompanionClassBytes(jarFile, resolvedEntry),
                                        archiveCtx::classBytes)
                                : new String(bytes);
                    }
                    return ResponseEntity.ok(buildJarFileContentResponse(
                            content, resolvedEntry, entry.getSize(),
                            null, methodName, calleeLogicalId, primaryLine, decompiled));
                }
            }
            }
        } catch (IllegalArgumentException e) {
            throw new AppException(ErrorCode.BAD_REQUEST, e.getMessage(), null, e);
        } catch (IOException e) {
            throw new AppException(ErrorCode.INTERNAL_ERROR, e.getMessage(), null, e);
        }
    }

    private Map<String, Object> buildJarFileContentResponse(String content, String filename, long size,
            String source, String callerMethodName, String calleeLogicalId, int primaryLine,
            boolean decompiled) {
        Map<String, Object> response = new HashMap<>();
        response.put("content", content);
        response.put("filename", filename);
        response.put("size", size);
        if (source != null) {
            response.put("source", source);
        }
        if (calleeLogicalId != null && !calleeLogicalId.isEmpty()) {
            int callSiteLine = CallSiteLineLocator.locate(
                    content, callerMethodName, calleeLogicalId, primaryLine);
            response.put("callSiteLine", callSiteLine);
        }
        if (decompiled) {
            // 展示内容由 .class 反编译生成：行号与字节码行号（调用图/漏洞行号）错位，
            // 前端需退化为文本锚定（方法名定义行 / callSiteLine AST 定位）
            response.put("decompiled", Boolean.TRUE);
        }
        return response;
    }

    private String decompileClassFileCached(String artifactKey, String entryName, byte[] classBytes) {
        return decompileClassFileCached(
                artifactKey,
                entryName,
                classBytes,
                Collections.<String, byte[]>emptyMap());
    }

    private String decompileClassFileCached(String artifactKey,
                                            String entryName,
                                            byte[] classBytes,
                                            Map<String, byte[]> companionClasses) {
        if (classDecompileCacheService == null) {
            return decompileClassFile(classBytes, entryName, companionClasses);
        }
        String content = classDecompileCacheService.getOrDecompile(
                artifactKey, entryName, classBytes, companionClasses);
        return content != null
                ? content
                : decompileClassFile(classBytes, entryName, companionClasses);
    }

    /** TODO-140：带制品归档上下文的反编译（viewer 链路）——缺失依赖从归档解析，根治 NoClassDefFoundError 整类失败。 */
    private String decompileClassFileCached(String artifactKey,
                                            String entryName,
                                            byte[] classBytes,
                                            Map<String, byte[]> companionClasses,
                                            java.util.function.Function<String, byte[]> archiveClassLookup) {
        if (classDecompileCacheService == null) {
            return decompileClassFile(classBytes, entryName, companionClasses, archiveClassLookup);
        }
        String content = classDecompileCacheService.getOrDecompile(
                artifactKey, entryName, classBytes, companionClasses, archiveClassLookup);
        return content != null
                ? content
                : decompileClassFile(classBytes, entryName, companionClasses, archiveClassLookup);
    }

    private ArchiveEntryContent loadArchiveEntryContent(String filename, String entryHint) throws IOException {
        return loadArchiveEntryContent(filename, entryHint, true);
    }

    /** TODO-140：类名索引委托（dotted FQN → 索引条目）；索引不可用返回 null 走归档直查。 */
    private java.util.function.Function<String, String> indexClassLookupOf(Path jarPath) {
        if (artifactClassIndexService == null) {
            return null;
        }
        return dotted -> {
            try {
                return artifactClassIndexService.lookupEntry(jarPath, dotted);
            } catch (RuntimeException e) {
                return null;
            }
        };
    }

    private ArchiveEntryContent loadArchiveEntryContent(String filename, String entryHint,
            boolean allowNestedArchiveSearch) throws IOException {
        Path jarPath = resolveUploadPath(filename);
        if (!Files.exists(jarPath)) {
            throw new IllegalArgumentException("Jar file not found: " + filename);
        }
        try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(jarPath)) {
            Path effectivePath = handle.getEffectivePath();
            String resolvedEntry = resolveArchiveEntryByHint(effectivePath, entryHint, allowNestedArchiveSearch);
            if (resolvedEntry == null) {
                throw new IllegalArgumentException("File not found in archive: " + entryHint);
            }
            if (resolvedEntry.startsWith("NESTED:")) {
                String payload = resolvedEntry.substring("NESTED:".length());
                int sep = payload.indexOf('!');
                String nestedJarEntry = payload.substring(0, sep);
                String classEntryInNested = payload.substring(sep + 1);

                try (JarFile outerJar = new JarFile(effectivePath.toFile())) {
                    JarEntry nestedJarJarEntry = outerJar.getJarEntry(nestedJarEntry);
                    if (nestedJarJarEntry == null) {
                        throw new IllegalArgumentException("Nested jar not found: " + nestedJarEntry);
                    }
                    Path tempJar = Files.createTempFile("nested-", ".jar");
                    try (InputStream is = outerJar.getInputStream(nestedJarJarEntry)) {
                        Files.copy(is, tempJar, StandardCopyOption.REPLACE_EXISTING);
                    }
                    try (JarFile nestedJar = new JarFile(tempJar.toFile())) {
                        JarEntry classEntry = nestedJar.getJarEntry(classEntryInNested);
                        if (classEntry == null) {
                            throw new IllegalArgumentException("Class not found in nested jar: " + classEntryInNested);
                        }
                        try (InputStream is = nestedJar.getInputStream(classEntry)) {
                            byte[] bytes = readFully(is, (int) classEntry.getSize());
                            String content;
                            try (ArchiveClassContext archiveCtx = new ArchiveClassContext(effectivePath, null)) {
                                content = classEntryInNested.endsWith(".class")
                                        ? decompileClassFileCached(
                                                filename + "!" + nestedJarEntry,
                                                classEntryInNested,
                                                bytes,
                                                loadCompanionClassBytes(nestedJar, classEntryInNested),
                                                archiveCtx::classBytes)
                                        : new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
                            }
                            return new ArchiveEntryContent(content, classEntryInNested, classEntry.getSize());
                        }
                    } finally {
                        Files.deleteIfExists(tempJar);
                    }
                }
            }

            try (JarFile jarFile = new JarFile(effectivePath.toFile())) {
                JarEntry entry = jarFile.getJarEntry(resolvedEntry);
                if (entry == null) {
                    throw new IllegalArgumentException("File not found in archive: " + resolvedEntry);
                }
                try (InputStream is = jarFile.getInputStream(entry)) {
                    byte[] bytes = readFully(is, (int) entry.getSize());
                    String content;
                    try (ArchiveClassContext archiveCtx = new ArchiveClassContext(effectivePath, null)) {
                        content = resolvedEntry.endsWith(".class")
                                ? decompileClassFileCached(
                                        filename,
                                        resolvedEntry,
                                        bytes,
                                        loadCompanionClassBytes(jarFile, resolvedEntry),
                                        archiveCtx::classBytes)
                                : new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
                    }
                    return new ArchiveEntryContent(content, resolvedEntry, entry.getSize());
                }
            }
        }
    }

    private String resolveArchiveEntryByHint(Path archivePath, String entryHint) throws IOException {
        return resolveArchiveEntryByHint(archivePath, entryHint, true);
    }

    private String resolveArchiveEntryByHint(Path archivePath, String entryHint, boolean allowNestedArchiveSearch)
            throws IOException {
        if (!StringUtils.hasText(entryHint)) {
            return null;
        }
        String normalizedHint = normalizeArchiveEntryPath(entryHint);
        try (ZipFile zipFile = new ZipFile(archivePath.toFile())) {
            if (zipFile.getEntry(entryHint) != null) {
                return entryHint;
            }
            String bestMatch = null;
            List<String> nestedJarEntries = new ArrayList<String>();
            Enumeration<? extends ZipEntry> entries = zipFile.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }
                String name = entry.getName().replace('\\', '/');
                if (isNestedJarEntryName(name)) {
                    if (allowNestedArchiveSearch) {
                        nestedJarEntries.add(name);
                    }
                    continue;
                }
                String normalizedEntry = normalizeArchiveEntryPath(name);
                if (normalizedHint.equals(normalizedEntry) || name.endsWith("/" + normalizedHint)) {
                    bestMatch = JarClassEntryMatcher.pickShortestEntry(bestMatch, name);
                }
            }
            if (bestMatch != null) {
                return bestMatch;
            }
            if (!allowNestedArchiveSearch) {
                return null;
            }

            for (String nestedJarName : nestedJarEntries) {
                ZipEntry nestedJarEntry = zipFile.getEntry(nestedJarName);
                if (nestedJarEntry == null) {
                    continue;
                }
                Path tempJar = null;
                try {
                    tempJar = Files.createTempFile("nested-source-", ".jar");
                    try (InputStream is = zipFile.getInputStream(nestedJarEntry)) {
                        Files.copy(is, tempJar, StandardCopyOption.REPLACE_EXISTING);
                    }
                    try (ZipFile nestedZip = new ZipFile(tempJar.toFile())) {
                        Enumeration<? extends ZipEntry> nestedEntries = nestedZip.entries();
                        while (nestedEntries.hasMoreElements()) {
                            ZipEntry nested = nestedEntries.nextElement();
                            if (nested.isDirectory()) {
                                continue;
                            }
                            String nestedName = nested.getName().replace('\\', '/');
                            String normalizedNested = normalizeArchiveEntryPath(nestedName);
                            if (normalizedHint.equals(normalizedNested) || nestedName.endsWith("/" + normalizedHint)) {
                                return "NESTED:" + nestedJarName + "!" + nestedName;
                            }
                        }
                    }
                } finally {
                    if (tempJar != null) {
                        try {
                            Files.deleteIfExists(tempJar);
                        } catch (IOException ignored) {
                        }
                    }
                }
            }
        }
        return null;
    }

    // ─────────────────────────────────────────────────────────────────────
    // 多级类名搜索策略
    // ─────────────────────────────────────────────────────────────────────

    /**
     * 在 JAR 文件中按优先级从高到低查找与指定类名对应的 entry 路径。
     *
     * <p>搜索策略（按优先级）：
     * <ol>
     *   <li><b>精确路径匹配</b>：{@code com/example/Foo.class}（直接命中，最快）</li>
     *   <li><b>常见前缀规范化</b>：剥除 {@code BOOT-INF/classes/}、{@code WEB-INF/classes/}、
     *       {@code classes/} 前缀后再做精确匹配，覆盖 Spring Boot fat-jar 和 WAR 两种打包格式</li>
     *   <li><b>FQN 后缀匹配</b>：entry 规范化后以 {@code /com/example/Foo.class} 结尾；
     *       同时也命中传入 FQN 比 entry 更短的情形（多个结果取最短路径者）</li>
     *   <li><b>简单类名后缀匹配</b>：entry 规范化后以 {@code /Foo.class} 结尾；
     *       适用于只知道类名不知道包名的情形（多个结果取最短路径者）</li>
     *   <li><b>嵌套 JAR 搜索</b>：遍历归档内 {@code *.jar} 并展开其内容做 1-4 级搜索；
     *       找到后返回特殊 {@code NESTED:xxx.jar!yyy.class} 格式供调用方处理</li>
     *   <li><b>.java 源文件匹配</b>：当 JAR 内含有源码时（如 sources jar），
     *       按类名匹配 {@code .java} 文件</li>
     * </ol>
     *
     * @param jarFile   已打开的 JAR 文件
     * @param className 全限定类名，点分格式（如 {@code com.example.Foo}）；
     *                  也接受简单类名（如 {@code Foo}）或部分包路径（如 {@code service.Foo}）
     * @return 命中的 entry 路径（若为嵌套 JAR 则格式为 {@code NESTED:lib/foo.jar!com/example/Foo.class}），
     *         未找到时返回 {@code null}
     */
    private String resolveEntryName(JarFile jarFile, String className, String methodName) throws IOException {
        return resolveEntryName(jarFile, className, methodName, true);
    }

    private String resolveEntryName(JarFile jarFile, String className, String methodName, boolean allowNestedJarSearch)
            throws IOException {
        // 类名 → entry 路径（点换斜杠 + .class）
        String classEntry = className.replace('.', '/') + ".class";
        String simpleName = JarClassEntryMatcher.extractSimpleName(className);

        // 常见前缀列表
        String[] commonPrefixes = {"BOOT-INF/classes/", "WEB-INF/classes/", "classes/"};

        // ── 第1级：精确路径匹配 ──
        if (jarFile.getJarEntry(classEntry) != null) {
            return classEntry;
        }

        // ── 第2级：常见前缀规范化后精确匹配 ──
        for (String prefix : commonPrefixes) {
            String full = prefix + classEntry;
            if (jarFile.getJarEntry(full) != null) {
                return full;
            }
        }

        // ── 第3&4级：遍历所有条目做后缀匹配 ──
        String fqnSuffix = "/" + classEntry;

        String bestFqnMatch = null;
        String bestSimpleMatch = null;
        List<String> nestedJarEntries = new ArrayList<>();
        String bestJavaSourceMatch = null;

        Enumeration<JarEntry> entries = jarFile.entries();
        while (entries.hasMoreElements()) {
            JarEntry entry = entries.nextElement();
            if (entry.isDirectory()) continue;
            String name = entry.getName();

            // 收集嵌套 JAR（第5级）
            if (isNestedJarEntryName(name)) {
                if (allowNestedJarSearch) {
                    nestedJarEntries.add(name);
                }
                continue;
            }

            if (name.endsWith(".class")) {
                // 规范化（剥离常见前缀）
                String normalized = name;
                for (String prefix : commonPrefixes) {
                    if (normalized.startsWith(prefix)) {
                        normalized = normalized.substring(prefix.length());
                        break;
                    }
                }
                if (normalized.equals(classEntry) || normalized.endsWith(fqnSuffix)) {
                    bestFqnMatch = JarClassEntryMatcher.pickShortestEntry(bestFqnMatch, name);
                } else if (JarClassEntryMatcher.entryMatchesSimpleName(normalized, simpleName, ".class")) {
                    bestSimpleMatch = JarClassEntryMatcher.pickShortestEntry(bestSimpleMatch, name);
                }
            } else if (name.endsWith(".java")) {
                String javaClass = name.replace('/', '.').replace(".java", "");
                for (String prefix : new String[]{"BOOT-INF.classes.", "WEB-INF.classes.", "classes."}) {
                    if (javaClass.startsWith(prefix)) {
                        javaClass = javaClass.substring(prefix.length());
                        break;
                    }
                }
                if (JarClassEntryMatcher.matchesJavaClassFqn(javaClass, className)) {
                    bestJavaSourceMatch = JarClassEntryMatcher.pickShortestEntry(bestJavaSourceMatch, name);
                }
            }
        }

        if (bestFqnMatch != null) return bestFqnMatch;
        if (bestSimpleMatch != null) return bestSimpleMatch;

        // ── 第5级：在嵌套 JAR 中搜索 ──
        if (allowNestedJarSearch) {
            for (String nestedJarName : nestedJarEntries) {
                JarEntry nestedJarEntry = jarFile.getJarEntry(nestedJarName);
                if (nestedJarEntry == null) continue;
                Path tempJar = null;
                try {
                    tempJar = Files.createTempFile("nested-search-", ".jar");
                    try (InputStream is = jarFile.getInputStream(nestedJarEntry)) {
                        Files.copy(is, tempJar, StandardCopyOption.REPLACE_EXISTING);
                    }
                    try (JarFile nestedJarFile = new JarFile(tempJar.toFile())) {
                        String found = resolveInSimpleJar(nestedJarFile, classEntry, simpleName, fqnSuffix);
                        if (found != null) {
                            return "NESTED:" + nestedJarName + "!" + found;
                        }
                    }
                } catch (Exception ignored) {
                    // 忽略个别嵌套 JAR 的解析错误，继续搜索
                } finally {
                    if (tempJar != null) {
                        try { Files.deleteIfExists(tempJar); } catch (IOException ignored) {}
                    }
                }
            }
        }

        // ── 第6级：.java 源文件匹配 ──
        if (bestJavaSourceMatch != null) {
            return bestJavaSourceMatch;
        }

        // ── 第7级：直接子类 + 方法声明（父类未打入包内时） ──
        return JarSubclassEntryFinder.findDirectSubclassWithMethod(jarFile, className, methodName);
    }

    /**
     * 在普通（非嵌套）JAR 中做快速多级查找，供嵌套 JAR 搜索（第5级）复用。
     */
    private String resolveInSimpleJar(JarFile jarFile, String classEntry, String simpleName,
                                       String fqnSuffix) {
        if (jarFile.getJarEntry(classEntry) != null) return classEntry;
        String bestFqn = null;
        String bestSimple = null;
        Enumeration<JarEntry> entries = jarFile.entries();
        while (entries.hasMoreElements()) {
            JarEntry entry = entries.nextElement();
            if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
            String name = entry.getName();
            if (name.equals(classEntry) || name.endsWith(fqnSuffix)) {
                bestFqn = JarClassEntryMatcher.pickShortestEntry(bestFqn, name);
            } else if (JarClassEntryMatcher.entryMatchesSimpleName(name, simpleName, ".class")) {
                bestSimple = JarClassEntryMatcher.pickShortestEntry(bestSimple, name);
            }
        }
        return bestFqn != null ? bestFqn : bestSimple;
    }

    private String resolveEntryNameInZip(Path zipPath, String className) throws IOException {
        return resolveEntryNameInZip(zipPath, className, true);
    }

    private String resolveEntryNameInZip(Path zipPath, String className, boolean allowNestedArchiveSearch)
            throws IOException {
        String classEntry = className.replace('.', '/') + ".class";
        String javaEntry = className.replace('.', '/') + ".java";
        String simpleName = JarClassEntryMatcher.extractSimpleName(className);
        String[] commonPrefixes = {"BOOT-INF/classes/", "WEB-INF/classes/", "classes/"};
        String fqnClassSuffix = "/" + classEntry;
        String fqnJavaSuffix = "/" + javaEntry;

        String bestClassMatch = null;
        String bestSimpleMatch = null;
        String bestJavaSourceMatch = null;
        List<String> nestedArchiveEntries = new ArrayList<String>();
        try (ZipFile zipFile = new ZipFile(zipPath.toFile())) {
            Enumeration<? extends ZipEntry> entries = zipFile.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                String name = entry.getName();

                if (isNestedJarEntryName(name)) {
                    if (allowNestedArchiveSearch) {
                        nestedArchiveEntries.add(name);
                    }
                    continue;
                }

                if (name.endsWith(".class")) {
                    String normalized = name;
                    for (String prefix : commonPrefixes) {
                        if (normalized.startsWith(prefix)) {
                            normalized = normalized.substring(prefix.length());
                            break;
                        }
                    }

                    if (normalized.equals(classEntry) || normalized.endsWith(fqnClassSuffix)) {
                        bestClassMatch = JarClassEntryMatcher.pickShortestEntry(bestClassMatch, name);
                        continue;
                    }

                    if (JarClassEntryMatcher.entryMatchesSimpleName(normalized, simpleName, ".class")) {
                        bestSimpleMatch = JarClassEntryMatcher.pickShortestEntry(bestSimpleMatch, name);
                    }
                    continue;
                }

                if (name.endsWith(".java")) {
                    String normalized = name;
                    for (String prefix : commonPrefixes) {
                        if (normalized.startsWith(prefix)) {
                            normalized = normalized.substring(prefix.length());
                            break;
                        }
                    }
                    int javaMarker = normalized.indexOf("src/main/java/");
                    if (javaMarker >= 0) {
                        normalized = normalized.substring(javaMarker + "src/main/java/".length());
                    }

                    if (normalized.equals(javaEntry) || normalized.endsWith(fqnJavaSuffix)) {
                        bestJavaSourceMatch = JarClassEntryMatcher.pickShortestEntry(bestJavaSourceMatch, name);
                        continue;
                    }

                    if (JarClassEntryMatcher.entryMatchesSimpleName(normalized, simpleName, ".java")) {
                        bestJavaSourceMatch = JarClassEntryMatcher.pickShortestEntry(bestJavaSourceMatch, name);
                    }
                }
            }

            if (bestClassMatch != null) {
                return bestClassMatch;
            }

            // 嵌套归档搜索只认 FQCN 精确/后缀匹配：依赖入包后全包存在大量同名混淆类
            // （/a.class 数十计），跨 jar 简单名兜底必然命中错误文件（如 dm/jdbc/a/a.class）
            if (allowNestedArchiveSearch) {
                for (String nestedArchiveName : nestedArchiveEntries) {
                    ZipEntry nestedArchiveEntry = zipFile.getEntry(nestedArchiveName);
                    if (nestedArchiveEntry == null) {
                        continue;
                    }
                    Path tempJar = null;
                    try {
                        tempJar = Files.createTempFile("nested-zip-search-", ".jar");
                        try (InputStream is = zipFile.getInputStream(nestedArchiveEntry)) {
                            Files.copy(is, tempJar, StandardCopyOption.REPLACE_EXISTING);
                        }
                        try (ZipFile nestedZip = new ZipFile(tempJar.toFile())) {
                            String found = resolveFqnInSimpleZip(nestedZip, classEntry, javaEntry);
                            if (found != null) {
                                return "NESTED:" + nestedArchiveName + "!" + found;
                            }
                        }
                    } catch (Exception ignored) {
                        // 忽略个别嵌套归档解析失败，继续搜索其他依赖
                    } finally {
                        if (tempJar != null) {
                            try {
                                Files.deleteIfExists(tempJar);
                            } catch (IOException ignored) {
                            }
                        }
                    }
                }
            }

            // 顶层简单名兜底仅对项目自身源码安全（不跨依赖 jar）
            if (bestSimpleMatch != null) {
                return bestSimpleMatch;
            }
        }
        return bestJavaSourceMatch;
    }

    /** 嵌套归档内仅 FQCN 精确/后缀匹配（class 或 java），不做简单名兜底。 */
    private String resolveFqnInSimpleZip(ZipFile zipFile, String classEntry, String javaEntry)
            throws IOException {
        String fqnClassSuffix = "/" + classEntry;
        String fqnJavaSuffix = "/" + javaEntry;
        String bestClass = null;
        String bestJava = null;
        Enumeration<? extends ZipEntry> entries = zipFile.entries();
        while (entries.hasMoreElements()) {
            ZipEntry entry = entries.nextElement();
            if (entry.isDirectory()) {
                continue;
            }
            String name = entry.getName();
            if (name.endsWith(".class")) {
                if (name.equals(classEntry) || name.endsWith(fqnClassSuffix)) {
                    bestClass = JarClassEntryMatcher.pickShortestEntry(bestClass, name);
                }
            } else if (name.endsWith(".java")) {
                if (name.equals(javaEntry) || name.endsWith(fqnJavaSuffix)) {
                    bestJava = JarClassEntryMatcher.pickShortestEntry(bestJava, name);
                }
            }
        }
        if (bestClass != null) {
            return bestClass;
        }
        return bestJava;
    }


    private String normalizeArchiveEntryPath(String path) {
        String normalized = path == null ? "" : path.trim().replace('\\', '/');
        while (normalized.startsWith("/")) {
            normalized = normalized.substring(1);
        }
        if (normalized.startsWith("BOOT-INF/classes/")) {
            normalized = normalized.substring("BOOT-INF/classes/".length());
        } else if (normalized.startsWith("WEB-INF/classes/")) {
            normalized = normalized.substring("WEB-INF/classes/".length());
        }
        int javaMarker = normalized.indexOf("src/main/java/");
        if (javaMarker >= 0) {
            normalized = normalized.substring(javaMarker);
        }
        int resourcesMarker = normalized.indexOf("src/main/resources/");
        if (resourcesMarker >= 0) {
            normalized = normalized.substring(resourcesMarker);
        }
        return normalized;
    }

    private boolean looksLikeArchiveEntryHint(String className) {
        if (!StringUtils.hasText(className)) {
            return false;
        }
        String trimmed = className.trim();
        String lower = trimmed.toLowerCase(Locale.ROOT);
        return trimmed.contains("/")
                || trimmed.contains("\\")
                || lower.endsWith(".java")
                || lower.endsWith(".xml")
                || lower.endsWith(".class")
                || lower.endsWith(".php");
    }

    private boolean isNestedJarEntryName(String name) {
        return StringUtils.hasText(name)
                && name.replace('\\', '/').toLowerCase().endsWith(".jar");
    }

    private SourceProjectSearchPolicy resolveSourceProjectSearchPolicy(String projectId, String filename) {
        ProjectConfigDTO projectConfigDTO = null;
        if (StringUtils.hasText(projectId) && projectConfigService != null) {
            try {
                projectConfigDTO = projectConfigService.getProjectConfigByProjectId(Long.parseLong(projectId));
            } catch (Exception ignored) {
            }
        }
        if (projectConfigDTO != null) {
            return new SourceProjectSearchPolicy(
                    "Git拉取".equals(projectConfigDTO.getDetectionMethod()),
                    Boolean.TRUE.equals(projectConfigDTO.getSdkSourceSearchEnabled()));
        }

        if (StringUtils.hasText(filename) && projectConfigRepository != null) {
            ProjectConfig projectConfig = projectConfigRepository.findByFileUuid(filename);
            if (projectConfig != null) {
                return new SourceProjectSearchPolicy(
                        "Git拉取".equals(projectConfig.getDetectionMethod()),
                        Boolean.TRUE.equals(projectConfig.getSdkSourceSearchEnabled()));
            }
        }
        return new SourceProjectSearchPolicy(false, false);
    }

    private static final class SourceProjectSearchPolicy {
        private final boolean sourceProject;
        private final boolean sdkSourceSearchEnabled;

        private SourceProjectSearchPolicy(boolean sourceProject, boolean sdkSourceSearchEnabled) {
            this.sourceProject = sourceProject;
            this.sdkSourceSearchEnabled = sdkSourceSearchEnabled;
        }
    }

    private static final class ArchiveEntryContent {
        private final String content;
        private final String entryName;
        private final long size;

        private ArchiveEntryContent(String content, String entryName, long size) {
            this.content = content;
            this.entryName = entryName;
            this.size = size;
        }
    }

    /**
     * 安全地从 InputStream 读取全部字节（处理 read() 不一定一次读满的边界情况）。
     */
    private byte[] readFully(InputStream is, int size) throws IOException {
        if (size <= 0) {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) != -1) baos.write(buf, 0, n);
            return baos.toByteArray();
        }
        byte[] bytes = new byte[size];
        int offset = 0;
        while (offset < size) {
            int n = is.read(bytes, offset, size - offset);
            if (n == -1) break;
            offset += n;
        }
        return bytes;
    }

    private Map<String, byte[]> loadCompanionClassBytes(JarFile jarFile, String targetEntryName)
            throws IOException {
        if (jarFile == null || !StringUtils.hasText(targetEntryName)) {
            return Collections.emptyMap();
        }
        String normalizedTarget = ArchiveEntryUtils.normalizeEntryPath(targetEntryName);
        if (!normalizedTarget.endsWith(".class")) {
            return Collections.emptyMap();
        }

        Map<String, byte[]> companions = new LinkedHashMap<String, byte[]>();
        long totalBytes = 0L;
        Enumeration<JarEntry> entries = jarFile.entries();
        while (entries.hasMoreElements() && companions.size() < MAX_COMPANION_CLASS_COUNT) {
            JarEntry entry = entries.nextElement();
            if (entry.isDirectory()) {
                continue;
            }
            String candidate = ArchiveEntryUtils.normalizeEntryPath(entry.getName());
            if (candidate.equals(normalizedTarget)
                    || !isSameClassFamily(candidate, normalizedTarget)) {
                continue;
            }
            long declaredSize = entry.getSize();
            if (declaredSize > MAX_COMPANION_CLASS_BYTES
                    || (declaredSize > 0 && totalBytes + declaredSize > MAX_COMPANION_CLASS_BYTES)) {
                log.warn("跳过过大的反编译伴随类 target={} companion={} size={}",
                        normalizedTarget, candidate, declaredSize);
                continue;
            }
            try (InputStream inputStream = jarFile.getInputStream(entry)) {
                byte[] bytes = readFully(inputStream, (int) declaredSize);
                if (totalBytes + bytes.length > MAX_COMPANION_CLASS_BYTES) {
                    break;
                }
                companions.put(candidate, bytes);
                totalBytes += bytes.length;
            }
        }
        return companions;
    }

    private static boolean isSameClassFamily(String candidateEntryName, String targetEntryName) {
        if (!candidateEntryName.endsWith(".class") || !targetEntryName.endsWith(".class")) {
            return false;
        }
        String targetClass = targetEntryName.substring(0, targetEntryName.length() - ".class".length());
        int innerSeparator = targetClass.indexOf('$');
        String outerClass = innerSeparator >= 0
                ? targetClass.substring(0, innerSeparator)
                : targetClass;
        String candidateClass = candidateEntryName.substring(
                0, candidateEntryName.length() - ".class".length());
        return candidateClass.equals(outerClass) || candidateClass.startsWith(outerClass + "$");
    }


    /** Go ast-dump 单文件源码上限（与 Worker 侧 MaxSourceBytes 对齐，512 KiB）。 */
    private static final int MAX_GO_AST_SOURCE_BYTES = 512 * 1024;

    @GetMapping("/jar-file-ast")
    public ResponseEntity<?> getJarFileAST(@RequestParam String filename, @RequestParam String entryName) {
        try {
            Path jarPath = resolveUploadPath(filename);
            if (!Files.exists(jarPath)) {
                return ResponseEntity.badRequest().body("Jar file not found");
            }

            String normalizedEntry = entryName == null ? "" : entryName.replace('\\', '/');
            if (normalizedEntry.toLowerCase().endsWith(".go")) {
                return getGoAst(jarPath, normalizedEntry);
            }

            try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(jarPath);
                 JarFile jarFile = new JarFile(handle.getEffectivePath().toFile())) {
                JarEntry entry = jarFile.getJarEntry(entryName);
                if (entry == null) {
                    return ResponseEntity.badRequest().body("File not found in jar");
                }

                try (InputStream is = jarFile.getInputStream(entry)) {
                    byte[] bytes = new byte[(int) entry.getSize()];
                    is.read(bytes);

                    String astContent;
                    if (entryName.endsWith(".class")) {
                        // 使用 ASM 生成 AST 语法树
                        astContent = generateAST(bytes, entryName);
                    } else if (entryName.endsWith(".java")) {
                        // 使用 JavaParser 从 Java 源码生成仿字节码 AST 语法树
                        astContent = generateJavaSourceAST(bytes, entryName);
                    } else {
                        // 对于非 class/java 文件，返回提示信息
                        astContent = "// 仅支持 .class 或 .java 文件生成 AST 语法树";
                    }

                    Map<String, Object> response = new HashMap<>();
                    response.put("content", astContent);
                    response.put("filename", entryName);
                    response.put("size", entry.getSize());
                    return ResponseEntity.ok(response);
                }
            }
        } catch (IllegalArgumentException e) {
            throw new AppException(ErrorCode.BAD_REQUEST, e.getMessage(), null, e);
        } catch (IOException e) {
            throw new AppException(ErrorCode.INTERNAL_ERROR, e.getMessage(), null, e);
        }
    }

    /**
     * .go 条目：归档内读出源码后转发 go-analysis-worker ast-dump 同步导出。
     * 语法错误（parseError）由 Worker 以 200 带内返回，此处原样透传；
     * Worker 不可用时不抛 500，返回可读降级文本，保持树选中体验。
     */
    private ResponseEntity<?> getGoAst(Path jarPath, String entryName) throws IOException {
        try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(jarPath);
                JarFile jarFile = new JarFile(handle.getEffectivePath().toFile())) {
            JarEntry entry = ArchiveEntryUtils.findJarEntry(jarFile, entryName);
            if (entry == null) {
                return ResponseEntity.badRequest().body("File not found in jar");
            }
            String resolvedEntryName = entry.getName().replace('\\', '/');
            String astContent;
            try (InputStream is = jarFile.getInputStream(entry)) {
                byte[] bytes = ArchiveEntryUtils.readAllBytes(is);
                if (bytes.length > MAX_GO_AST_SOURCE_BYTES) {
                    astContent = "// 该 .go 文件超过 512 KiB，跳过 go/ast 导出";
                } else {
                    astContent = dumpGoAst(resolvedEntryName, new String(bytes, StandardCharsets.UTF_8));
                }
            }
            Map<String, Object> response = new HashMap<>();
            response.put("content", astContent);
            response.put("filename", resolvedEntryName);
            response.put("size", entry.getSize());
            return ResponseEntity.ok(response);
        }
    }

    private String dumpGoAst(String entryName, String sourceText) {
        try {
            GoAstDumpResponse dump = goDeepWorkerClient.astDump(entryName, sourceText);
            return dump.getAstText();
        } catch (Exception workerFailure) {
            log.warn("[jar-file-ast] go ast-dump 失败 entry={} reason={}", entryName,
                    workerFailure.getMessage());
            return "// Go AST 暂不可用（go-analysis-worker 未启用或不可达）："
                    + workerFailure.getMessage();
        }
    }

    @GetMapping("/jar-file-antlr-ast")
    public ResponseEntity<?> getJarFileAntlrAST(@RequestParam String filename, @RequestParam String entryName) {
        try {
            Path jarPath = resolveUploadPath(filename);
            if (!Files.exists(jarPath)) {
                return ResponseEntity.badRequest().body("Jar file not found");
            }

            try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(jarPath);
                 JarFile jarFile = new JarFile(handle.getEffectivePath().toFile())) {
                JarEntry entry = jarFile.getJarEntry(entryName);
                if (entry == null) {
                    return ResponseEntity.badRequest().body("File not found in jar");
                }

                try (InputStream is = jarFile.getInputStream(entry)) {
                    byte[] bytes = new byte[(int) entry.getSize()];
                    is.read(bytes);
                    
                    String astContent;
                    if (entryName.endsWith(".class")) {
                        // 对于class文件，先反编译为Java代码，再使用ANTLR生成AST
                        String javaCode = decompileClass(bytes);
                        astContent = generateAntlrAST(javaCode, entryName);
                    } else if (entryName.endsWith(".java")) {
                        // 对于Java文件，直接使用ANTLR生成AST
                        String javaCode = new String(bytes);
                        astContent = generateAntlrAST(javaCode, entryName);
                    } else {
                        // 对于非Java文件，返回提示信息
                        astContent = "// 仅支持Java文件生成ANTLR-AST语法树";
                    }

                    Map<String, Object> response = new HashMap<>();
                    response.put("content", astContent);
                    response.put("filename", entryName);
                    response.put("size", entry.getSize());
                    return ResponseEntity.ok(response);
                }
            }
        } catch (IllegalArgumentException e) {
            throw new AppException(ErrorCode.BAD_REQUEST, e.getMessage(), null, e);
        } catch (IOException e) {
            throw new AppException(ErrorCode.INTERNAL_ERROR, e.getMessage(), null, e);
        }
    }

    @GetMapping("/jar-file-method-call-graph")
    public ResponseEntity<?> getJarFileMethodCallGraph(@RequestParam String filename, @RequestParam String entryName, @RequestParam(required = false) Long projectId) {
        try {
            Path jarPath = resolveUploadPath(filename);
            if (!Files.exists(jarPath)) {
                return ResponseEntity.badRequest().body("Jar file not found");
            }

            try (ArchiveReadHandle handle = ArchiveResolver.resolveForRead(jarPath);
                 JarFile jarFile = new JarFile(handle.getEffectivePath().toFile())) {
                JarEntry entry = ArchiveEntryUtils.findJarEntry(jarFile, entryName);
                if (entry == null) {
                    return ResponseEntity.badRequest().body("File not found in jar");
                }

                String resolvedEntryName = entry.getName().replace('\\', '/');

                try (InputStream is = jarFile.getInputStream(entry)) {
                    byte[] bytes = ArchiveEntryUtils.readAllBytes(is);

                    String graphContent;
                    if (resolvedEntryName.endsWith(".class")) {
                        graphContent = generateMethodCallGraph(bytes, resolvedEntryName, projectId);
                    } else {
                        graphContent = "// 仅支持 class 文件生成方法调用关系图";
                    }

                    Map<String, Object> response = new HashMap<>();
                    response.put("content", graphContent);
                    response.put("filename", resolvedEntryName);
                    response.put("size", entry.getSize());
                    return ResponseEntity.ok(response);
                }
            }
        } catch (IllegalArgumentException e) {
            throw new AppException(ErrorCode.BAD_REQUEST, e.getMessage(), null, e);
        } catch (IOException e) {
            throw new AppException(ErrorCode.INTERNAL_ERROR, e.getMessage(), null, e);
        }
    }

    /**
     * 使用 MethodCallGraphGenerator 生成方法调用关系图
     */
    private String generateMethodCallGraph(byte[] classBytes, String entryName, Long projectId) {
        try {
            // 提取类名（去掉.class后缀，将/替换为.）
            String className = entryName.replace(".class", "").replace('/', '.');
            className = className.replaceFirst("BOOT-INF.classes.", "");
            // 创建 MethodCallGraphGenerator 实例
            MethodCallGraphGenerator generator = new MethodCallGraphGenerator();
            
            // 分析类字节码，生成方法调用关系图
            Map<String, Set<String>> callGraph = generator.analyzeClass(classBytes, className);
            
            // 如果提供了projectId，保存到Neo4j数据库
            // if (projectId != null) {
            //     methodCallGraphService.saveMethodCallGraph(callGraph, projectId);
            // }
            
            // 生成 DOT 格式的关系图
            String dotGraph = generator.generateDotGraph();
            
            return dotGraph;
        } catch (Exception e) {
            return "// 生成方法调用关系图失败: " + e.getMessage();
        }
    }

    /**
     * 使用 ASM 生成 AST 语法树
     */
    private String generateAST(byte[] classBytes, String entryName) {
        try {
            // 创建 ClassReader 来读取字节码
            ClassReader classReader = new ClassReader(classBytes);
            
            // 创建一个 StringWriter 来存储 AST 内容
            StringWriter sw = new StringWriter();
            PrintWriter pw = new PrintWriter(sw);
            
            // 创建一个简单的 ClassVisitor 来生成 AST
            classReader.accept(new ASTClassVisitor(Opcodes.ASM9, pw), ClassReader.EXPAND_FRAMES);
            
            return sw.toString();
        } catch (Exception e) {
            return "// 生成 AST 语法树失败: " + e.getMessage();
        }
    }

    /**
     * 使用 ANTLR 生成 AST 语法树
     */
    private String generateAntlrAST(String javaCode, String entryName) {
        try {
            // 由于这是一个演示项目，我们使用字符串操作来模拟 ANTLR 生成 AST
            // 实际项目中，应该使用 ANTLR 的 Java 语法规则和解析器
            
            StringBuilder astBuilder = new StringBuilder();
            astBuilder.append("// ANTLR 生成的 AST 语法树\n");
            astBuilder.append("// 文件名: " + entryName + "\n\n");
            
            // 简单解析 Java 代码结构
            String[] lines = javaCode.split("\\n");
            int indent = 0;
            
            for (String line : lines) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("//")) {
                    continue;
                }
                
                // 减少缩进
                if (line.startsWith("}") || line.startsWith("]") || line.startsWith(")")) {
                    indent--;
                }
                
                // 添加缩进
                for (int i = 0; i < indent; i++) {
                    astBuilder.append("  ");
                }
                
                // 简单分类
                if (line.startsWith("public class") || line.startsWith("class")) {
                    astBuilder.append("ClassDeclaration: " + line + "\n");
                    indent++;
                } else if (line.startsWith("public static void main")) {
                    astBuilder.append("MainMethod: " + line + "\n");
                    indent++;
                } else if (line.startsWith("public") || line.startsWith("private") || line.startsWith("protected")) {
                    if (line.contains("=")) {
                        astBuilder.append("FieldDeclaration: " + line + "\n");
                    } else if (line.contains("(")) {
                        astBuilder.append("MethodDeclaration: " + line + "\n");
                        indent++;
                    }
                } else if (line.startsWith("if (")) {
                    astBuilder.append("IfStatement: " + line + "\n");
                    indent++;
                } else if (line.startsWith("for (")) {
                    astBuilder.append("ForLoop: " + line + "\n");
                    indent++;
                } else if (line.startsWith("while (")) {
                    astBuilder.append("WhileLoop: " + line + "\n");
                    indent++;
                } else if (line.startsWith("System.out.println(")) {
                    astBuilder.append("PrintStatement: " + line + "\n");
                } else if (line.endsWith(";")) {
                    astBuilder.append("Statement: " + line + "\n");
                } else if (line.startsWith("{") || line.startsWith("[") || line.startsWith("(")) {
                    astBuilder.append("BlockStart: " + line + "\n");
                    indent++;
                } else if (line.startsWith("}") || line.startsWith("]") || line.startsWith(")")) {
                    astBuilder.append("BlockEnd: " + line + "\n");
                }
            }
            
            return astBuilder.toString();
        } catch (Exception e) {
            return "// 生成 ANTLR-AST 语法树失败: " + e.getMessage();
        }
    }

    /**
     * ASM ClassVisitor，用于生成 AST 语法树
     */
    private static class ASTClassVisitor extends ClassVisitor {
        private final PrintWriter pw;
        private int indent = 0;

        public ASTClassVisitor(int api, PrintWriter pw) {
            super(api);
            this.pw = pw;
        }

        private void printIndent() {
            for (int i = 0; i < indent; i++) {
                pw.print("  ");
            }
        }

        @Override
        public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
            printIndent();
            pw.println("Class: " + name);
            indent++;
            
            if (superName != null) {
                printIndent();
                pw.println("Super: " + superName);
            }
            
            if (interfaces != null && interfaces.length > 0) {
                printIndent();
                pw.print("Interfaces: ");
                for (int i = 0; i < interfaces.length; i++) {
                    pw.print(interfaces[i]);
                    if (i < interfaces.length - 1) {
                        pw.print(", ");
                    }
                }
                pw.println();
            }
        }

        @Override
        public FieldVisitor visitField(int access, String name, String descriptor, String signature, Object value) {
            printIndent();
            pw.println("Field: " + name + " (" + descriptor + ")");
            return null;
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
            printIndent();
            pw.println("Method: " + name + " " + descriptor);
            indent++;
            
            if (exceptions != null && exceptions.length > 0) {
                printIndent();
                pw.print("Exceptions: ");
                for (int i = 0; i < exceptions.length; i++) {
                    pw.print(exceptions[i]);
                    if (i < exceptions.length - 1) {
                        pw.print(", ");
                    }
                }
                pw.println();
            }
            
            return new ASTMethodVisitor(api, null, pw, indent);
        }

        @Override
        public void visitEnd() {
            indent--;
        }
    }

    /**
     * ASM MethodVisitor，用于生成方法的 AST 语法树
     */
    private static class ASTMethodVisitor extends MethodVisitor {
        private final PrintWriter pw;
        private int indent;

        public ASTMethodVisitor(int api, MethodVisitor mv, PrintWriter pw, int indent) {
            super(api, mv);
            this.pw = pw;
            this.indent = indent;
        }

        private void printIndent() {
            for (int i = 0; i < indent; i++) {
                pw.print("  ");
            }
        }

        @Override
        public void visitLineNumber(int line, org.objectweb.asm.Label start) {
            printIndent();
            pw.println("Line: " + line);
        }

        @Override
        public void visitInsn(int opcode) {
            printIndent();
            pw.println("Insn: " + opcode);
        }

        @Override
        public void visitVarInsn(int opcode, int var) {
            printIndent();
            pw.println("VarInsn: " + opcode + " " + var);
        }

        @Override
        public void visitFieldInsn(int opcode, String owner, String name, String descriptor) {
            printIndent();
            pw.println("FieldInsn: " + opcode + " " + owner + "." + name + " " + descriptor);
        }

        @Override
        public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
            printIndent();
            pw.println("MethodInsn: " + opcode + " " + owner.replace('/', '.') + "." + name + " " + descriptor);
        }

        @Override
        public void visitTypeInsn(int opcode, String type) {
            printIndent();
            pw.println("TypeInsn: " + opcode + " " + type);
        }

        @Override
        public void visitLdcInsn(Object value) {
            printIndent();
            pw.println("LdcInsn: " + value);
        }

        @Override
        public void visitEnd() {
            // 方法结束
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    // Java 源码 → 仿字节码 AST 生成（镜像 generateAST 的 class 格式）
    // ═══════════════════════════════════════════════════════════════════════

    /**
     * 使用 JavaParser 从 Java 源码生成类似字节码的 AST 语法树文本，
     * 格式尽可能与 generateAST()（ASM 扫描 .class）保持一致：
     *   Class:  / Super:  / Field:  / Method:  / Line:  /
     *   VarInsn:  / MethodInsn:  / FieldInsn:  / TypeInsn:  / LdcInsn:  / Insn:
     */
    private String generateJavaSourceAST(byte[] javaSourceBytes, String entryName) {
        try {
            String sourceCode = new String(javaSourceBytes, java.nio.charset.StandardCharsets.UTF_8);
            com.github.javaparser.JavaParser javaParser = new com.github.javaparser.JavaParser();
            com.github.javaparser.ParseResult<com.github.javaparser.ast.CompilationUnit> pr =
                    javaParser.parse(sourceCode);

            if (!pr.isSuccessful() || !pr.getResult().isPresent()) {
                return "// 解析 Java 源码失败: " + pr.getProblems();
            }

            com.github.javaparser.ast.CompilationUnit cu = pr.getResult().get();
            StringWriter sw = new StringWriter();
            PrintWriter pw = new PrintWriter(sw);

            // 构建 import 映射：简单名 → FQN
            Map<String, String> importMap = new HashMap<>();
            for (com.github.javaparser.ast.ImportDeclaration imp : cu.getImports()) {
                if (!imp.isAsterisk() && !imp.isStatic()) {
                    String fqn = imp.getNameAsString();
                    int lastDot = fqn.lastIndexOf('.');
                    if (lastDot >= 0) importMap.put(fqn.substring(lastDot + 1), fqn);
                }
            }

            String packageName = cu.getPackageDeclaration()
                    .map(pd -> pd.getNameAsString()).orElse("");

            for (com.github.javaparser.ast.body.TypeDeclaration<?> typeDecl : cu.getTypes()) {
                jsaIndexDeclaredTypes(typeDecl, packageName, importMap);
            }
            Map<String, String> declaredMethodReturns = new HashMap<String, String>();
            for (com.github.javaparser.ast.body.TypeDeclaration<?> typeDecl : cu.getTypes()) {
                jsaIndexDeclaredMethodReturns(typeDecl, packageName, importMap, declaredMethodReturns);
            }
            JSA_DECLARED_METHOD_RETURNS.set(declaredMethodReturns);

            // 用数组持有缩进状态（镜像 ASM ClassVisitor 中方法 indent 只增不减的行为）
            int[] indent = {0};

            for (com.github.javaparser.ast.body.TypeDeclaration<?> typeDecl : cu.getTypes()) {
                jsaGenerateType(typeDecl, packageName, importMap, pw, indent);
            }

            return sw.toString();
        } catch (Exception e) {
            return "// 生成 Java 源码 AST 失败: " + e.getMessage();
        } finally {
            JSA_DECLARED_METHOD_RETURNS.remove();
        }
    }

    /** 打印带缩进的一行（每级 2 个空格，与 ASTClassVisitor 一致） */
    private static void jsaPrint(PrintWriter pw, int indent, String text) {
        for (int i = 0; i < indent; i++) pw.print("  ");
        pw.println(text);
    }

    /**
     * 生成类型声明的 AST 文本（镜像 ASTClassVisitor.visit / visitMethod / visitEnd）。
     * 故意不在每个 Method 结束后减少 indent，复现 ASM visitor 的"嵌套"外观。
     */
    private void jsaGenerateType(
            com.github.javaparser.ast.body.TypeDeclaration<?> typeDecl,
            String packageOrQualified,
            Map<String, String> importMap,
            PrintWriter pw,
            int[] indent) {

        String qualifiedName = packageOrQualified.isEmpty()
                ? typeDecl.getNameAsString()
                : packageOrQualified + "." + typeDecl.getNameAsString();
        String internalName = qualifiedName.replace('.', '/');
        String superInternal = "java/lang/Object";

        // Class 行（与 ASTClassVisitor.visit 相同）
        pw.println("Class: " + internalName);
        indent[0]++;

        // Super / Interfaces
        if (typeDecl instanceof com.github.javaparser.ast.body.ClassOrInterfaceDeclaration) {
            com.github.javaparser.ast.body.ClassOrInterfaceDeclaration cid =
                    (com.github.javaparser.ast.body.ClassOrInterfaceDeclaration) typeDecl;
            if (!cid.isInterface()) {
                if (!cid.getExtendedTypes().isEmpty()) {
                    superInternal = jsaResolveInternal(cid.getExtendedTypes(0).getNameAsString(), importMap);
                    jsaPrint(pw, indent[0], "Super: " + superInternal);
                } else {
                    jsaPrint(pw, indent[0], "Super: java/lang/Object");
                }
                if (!cid.getImplementedTypes().isEmpty()) {
                    StringBuilder sb = new StringBuilder("Interfaces: ");
                    for (int i = 0; i < cid.getImplementedTypes().size(); i++) {
                        if (i > 0) sb.append(", ");
                        sb.append(jsaResolveInternal(
                                cid.getImplementedTypes().get(i).getNameAsString(), importMap));
                    }
                    jsaPrint(pw, indent[0], sb.toString());
                }
            }
        }
        String superClass = superInternal.replace('/', '.');

        Map<String, String> classFieldTypes = new java.util.LinkedHashMap<>();

        // 字段（与 ASTClassVisitor.visitField 一致）
        for (com.github.javaparser.ast.body.FieldDeclaration fd : typeDecl.getFields()) {
            for (com.github.javaparser.ast.body.VariableDeclarator vd : fd.getVariables()) {
                String fieldDesc = jsaTypeDesc(fd.getElementType().asString(), importMap);
                classFieldTypes.put(vd.getNameAsString(), fieldDesc);
                jsaPrint(pw, indent[0], "Field: " + vd.getNameAsString()
                        + " (" + fieldDesc + ")");
            }
        }

        // 默认构造器（若无显式构造器）
        if (typeDecl.getConstructors().isEmpty()) {
            jsaPrint(pw, indent[0], "Method: <init> ()V");
            indent[0]++;
            typeDecl.getBegin().ifPresent(p -> jsaPrint(pw, indent[0], "Line: " + p.line));
            jsaPrint(pw, indent[0], "VarInsn: 25 0");
            jsaPrint(pw, indent[0], "MethodInsn: 183 " + superClass + ".<init> ()V");
            jsaPrint(pw, indent[0], "Insn: 177");
            // 故意不减少 indent（镜像 ASM 行为）
        }

        // 显式构造器
        for (com.github.javaparser.ast.body.ConstructorDeclaration cd : typeDecl.getConstructors()) {
            StringBuilder desc = new StringBuilder("(");
            for (com.github.javaparser.ast.body.Parameter p : cd.getParameters())
                desc.append(jsaTypeDesc(p.getType().asString() + (p.isVarArgs() ? "[]" : ""), importMap));
            desc.append(")V");
            jsaPrint(pw, indent[0], "Method: <init> " + desc);
            indent[0]++;

            // 变量上下文
            Map<String, Integer> slots = new java.util.LinkedHashMap<>();
            Map<String, String> types = new java.util.LinkedHashMap<>();
            int[] next = {0};
            slots.put("this", next[0]); types.put("this", "L" + internalName + ";"); next[0]++;
            for (com.github.javaparser.ast.body.Parameter p : cd.getParameters()) {
                String jt = jsaTypeDesc(p.getType().asString(), importMap);
                slots.put(p.getNameAsString(), next[0]); types.put(p.getNameAsString(), jt);
                next[0] += (jt.equals("J") || jt.equals("D")) ? 2 : 1;
            }

            cd.getBegin().ifPresent(p -> jsaPrint(pw, indent[0], "Line: " + p.line));
            jsaProcessBlock(cd.getBody(), pw, indent[0], importMap, slots, types, classFieldTypes,
                    next, qualifiedName, superClass, false);
            // 故意不减少 indent
        }

        // 普通方法
        for (com.github.javaparser.ast.body.MethodDeclaration md : typeDecl.getMethods()) {
            boolean isStatic = md.isStatic();
            String retDesc = jsaTypeDesc(md.getType().asString(), importMap);
            StringBuilder desc = new StringBuilder("(");
            for (com.github.javaparser.ast.body.Parameter p : md.getParameters())
                desc.append(jsaTypeDesc(p.getType().asString() + (p.isVarArgs() ? "[]" : ""), importMap));
            desc.append(")").append(retDesc);
            jsaPrint(pw, indent[0], "Method: " + md.getNameAsString() + " " + desc);
            indent[0]++;

            // 变量上下文
            Map<String, Integer> slots = new java.util.LinkedHashMap<>();
            Map<String, String> types = new java.util.LinkedHashMap<>();
            int[] next = {0};
            if (!isStatic) {
                slots.put("this", next[0]); types.put("this", "L" + internalName + ";"); next[0]++;
            }
            for (com.github.javaparser.ast.body.Parameter p : md.getParameters()) {
                String jt = jsaTypeDesc(p.getType().asString(), importMap);
                slots.put(p.getNameAsString(), next[0]); types.put(p.getNameAsString(), jt);
                next[0] += (jt.equals("J") || jt.equals("D")) ? 2 : 1;
            }

            md.getBegin().ifPresent(p -> jsaPrint(pw, indent[0], "Line: " + p.line));
            md.getBody().ifPresent(body ->
                    jsaProcessBlock(body, pw, indent[0], importMap, slots, types, classFieldTypes,
                            next, qualifiedName, superClass, isStatic));
            // 故意不减少 indent
        }

        // 嵌套类型（递归）
        for (com.github.javaparser.ast.Node node : typeDecl.getMembers()) {
            if (node instanceof com.github.javaparser.ast.body.TypeDeclaration) {
                jsaGenerateType((com.github.javaparser.ast.body.TypeDeclaration<?>) node,
                        qualifiedName, importMap, pw, indent);
            }
        }

        indent[0]--;
    }

    /** 处理语句块 */
    private void jsaProcessBlock(
            com.github.javaparser.ast.stmt.BlockStmt block,
            PrintWriter pw, int indent,
            Map<String, String> importMap,
            Map<String, Integer> slots, Map<String, String> types, Map<String, String> classFieldTypes,
            int[] next, String currentClass, String superClass, boolean isStatic) {
        if (block == null) return;
        for (com.github.javaparser.ast.stmt.Statement s : block.getStatements())
            jsaProcessStmt(s, pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic);
    }

    /** 处理单条语句，生成对应伪字节码指令 */
    private void jsaProcessStmt(
            com.github.javaparser.ast.stmt.Statement stmt,
            PrintWriter pw, int indent,
            Map<String, String> importMap,
            Map<String, Integer> slots, Map<String, String> types, Map<String, String> classFieldTypes,
            int[] next, String currentClass, String superClass, boolean isStatic) {

        if (stmt instanceof com.github.javaparser.ast.stmt.BlockStmt) {
            jsaProcessBlock((com.github.javaparser.ast.stmt.BlockStmt) stmt,
                    pw, indent, importMap, slots, types, classFieldTypes, next, currentClass, superClass, isStatic);

        } else if (stmt instanceof com.github.javaparser.ast.stmt.ExpressionStmt) {
            com.github.javaparser.ast.expr.Expression expr =
                    ((com.github.javaparser.ast.stmt.ExpressionStmt) stmt).getExpression();
            stmt.getBegin().ifPresent(p -> jsaPrint(pw, indent, "Line: " + p.line));
            jsaProcessExpr(expr, pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic, true);

        } else if (stmt instanceof com.github.javaparser.ast.stmt.ReturnStmt) {
            com.github.javaparser.ast.stmt.ReturnStmt ret =
                    (com.github.javaparser.ast.stmt.ReturnStmt) stmt;
            stmt.getBegin().ifPresent(p -> jsaPrint(pw, indent, "Line: " + p.line));
            if (ret.getExpression().isPresent()) {
                com.github.javaparser.ast.expr.Expression retExpr = ret.getExpression().get();
                jsaProcessExpr(retExpr, pw, indent, importMap, slots, types, classFieldTypes,
                        next, currentClass, superClass, isStatic, false);
                // 根据推断的返回类型选择指令
                String retType = jsaInferExprType(retExpr, importMap, types, classFieldTypes, currentClass, superClass);
                if (retType.equals("I") || retType.equals("Z") || retType.equals("B")
                        || retType.equals("C") || retType.equals("S"))
                    jsaPrint(pw, indent, "Insn: 172"); // ireturn
                else if (retType.equals("J"))
                    jsaPrint(pw, indent, "Insn: 173"); // lreturn
                else if (retType.equals("F"))
                    jsaPrint(pw, indent, "Insn: 174"); // freturn
                else if (retType.equals("D"))
                    jsaPrint(pw, indent, "Insn: 175"); // dreturn
                else
                    jsaPrint(pw, indent, "Insn: 176"); // areturn
            } else {
                jsaPrint(pw, indent, "Insn: 177"); // return (void)
            }

        } else if (stmt instanceof com.github.javaparser.ast.stmt.ThrowStmt) {
            stmt.getBegin().ifPresent(p -> jsaPrint(pw, indent, "Line: " + p.line));
            jsaProcessExpr(((com.github.javaparser.ast.stmt.ThrowStmt) stmt).getExpression(),
                    pw, indent, importMap, slots, types, classFieldTypes, next, currentClass, superClass, isStatic, false);
            jsaPrint(pw, indent, "Insn: 191"); // athrow

        } else if (stmt instanceof com.github.javaparser.ast.stmt.IfStmt) {
            com.github.javaparser.ast.stmt.IfStmt ifStmt =
                    (com.github.javaparser.ast.stmt.IfStmt) stmt;
            stmt.getBegin().ifPresent(p -> jsaPrint(pw, indent, "Line: " + p.line));
            jsaProcessExpr(ifStmt.getCondition(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic, false);
            jsaProcessStmt(ifStmt.getThenStmt(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic);
            ifStmt.getElseStmt().ifPresent(e ->
                    jsaProcessStmt(e, pw, indent, importMap, slots, types, classFieldTypes,
                            next, currentClass, superClass, isStatic));

        } else if (stmt instanceof com.github.javaparser.ast.stmt.WhileStmt) {
            com.github.javaparser.ast.stmt.WhileStmt ws =
                    (com.github.javaparser.ast.stmt.WhileStmt) stmt;
            // 不为 while 语句本身发出 Line，由条件和循环体内部的语句各自发出
            jsaProcessWhileCondition(ws.getCondition(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic);
            jsaProcessStmt(ws.getBody(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic);

        } else if (stmt instanceof com.github.javaparser.ast.stmt.DoStmt) {
            com.github.javaparser.ast.stmt.DoStmt ds =
                    (com.github.javaparser.ast.stmt.DoStmt) stmt;
            jsaProcessStmt(ds.getBody(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic);
            jsaProcessWhileCondition(ds.getCondition(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic);

        } else if (stmt instanceof com.github.javaparser.ast.stmt.ForStmt) {
            com.github.javaparser.ast.stmt.ForStmt fs =
                    (com.github.javaparser.ast.stmt.ForStmt) stmt;
            // for 循环初始化由各 VariableDeclarationExpr 自带 Line
            fs.getInitialization().forEach(init ->
                    jsaProcessExpr(init, pw, indent, importMap, slots, types, classFieldTypes,
                            next, currentClass, superClass, isStatic, true));
            fs.getCompare().ifPresent(cmp ->
                    jsaProcessExpr(cmp, pw, indent, importMap, slots, types, classFieldTypes,
                            next, currentClass, superClass, isStatic, false));
            jsaProcessStmt(fs.getBody(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic);
            fs.getUpdate().forEach(upd ->
                    jsaProcessExpr(upd, pw, indent, importMap, slots, types, classFieldTypes,
                            next, currentClass, superClass, isStatic, true));

        } else if (stmt instanceof com.github.javaparser.ast.stmt.ForEachStmt) {
            com.github.javaparser.ast.stmt.ForEachStmt fes =
                    (com.github.javaparser.ast.stmt.ForEachStmt) stmt;
            stmt.getBegin().ifPresent(p -> jsaPrint(pw, indent, "Line: " + p.line));
            jsaProcessExpr(fes.getIterable(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic, false);
            // 循环变量槽
            String loopVar = fes.getVariable().getVariables().get(0).getNameAsString();
            String loopType = jsaTypeDesc(fes.getVariable().getElementType().asString(), importMap);
            if (!slots.containsKey(loopVar)) {
                slots.put(loopVar, next[0]); types.put(loopVar, loopType); next[0]++;
            }
            jsaPrint(pw, indent, "VarInsn: 58 " + slots.get(loopVar));
            jsaProcessStmt(fes.getBody(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic);

        } else if (stmt instanceof com.github.javaparser.ast.stmt.TryStmt) {
            com.github.javaparser.ast.stmt.TryStmt ts =
                    (com.github.javaparser.ast.stmt.TryStmt) stmt;
            // try-with-resources 的资源初始化
            ts.getResources().forEach(res ->
                    jsaProcessExpr(res, pw, indent, importMap, slots, types, classFieldTypes,
                            next, currentClass, superClass, isStatic, true));
            jsaProcessBlock(ts.getTryBlock(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic);
            ts.getCatchClauses().forEach(cc -> {
                String exName = cc.getParameter().getNameAsString();
                cc.getBegin().ifPresent(p -> jsaPrint(pw, indent, "Line: " + p.line));
                if (!slots.containsKey(exName)) {
                    slots.put(exName, next[0]);
                    // UnionType（多异常 catch）统一为 Ljava/lang/Exception;（公共父类）
                    com.github.javaparser.ast.type.Type exType = cc.getParameter().getType();
                    String exDesc = (exType instanceof com.github.javaparser.ast.type.UnionType)
                            ? "Ljava/lang/Exception;"
                            : jsaTypeDesc(exType.asString(), importMap);
                    types.put(exName, exDesc);
                    next[0]++;
                }
                jsaPrint(pw, indent, "VarInsn: 58 " + slots.get(exName));
                jsaProcessBlock(cc.getBody(), pw, indent, importMap, slots, types, classFieldTypes,
                        next, currentClass, superClass, isStatic);
            });
            ts.getFinallyBlock().ifPresent(fb ->
                    jsaProcessBlock(fb, pw, indent, importMap, slots, types, classFieldTypes,
                            next, currentClass, superClass, isStatic));

        } else if (stmt instanceof com.github.javaparser.ast.stmt.SwitchStmt) {
            com.github.javaparser.ast.stmt.SwitchStmt sw2 =
                    (com.github.javaparser.ast.stmt.SwitchStmt) stmt;
            stmt.getBegin().ifPresent(p -> jsaPrint(pw, indent, "Line: " + p.line));
            jsaProcessExpr(sw2.getSelector(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic, false);
            sw2.getEntries().forEach(entry -> entry.getStatements().forEach(s ->
                    jsaProcessStmt(s, pw, indent, importMap, slots, types, classFieldTypes,
                            next, currentClass, superClass, isStatic)));

        } else if (stmt instanceof com.github.javaparser.ast.stmt.ExplicitConstructorInvocationStmt) {
            // super(...) / this(...) 构造器委托
            com.github.javaparser.ast.stmt.ExplicitConstructorInvocationStmt eci =
                    (com.github.javaparser.ast.stmt.ExplicitConstructorInvocationStmt) stmt;
            stmt.getBegin().ifPresent(p -> jsaPrint(pw, indent, "Line: " + p.line));
            jsaPrint(pw, indent, "VarInsn: 25 0"); // aload_0
            eci.getArguments().forEach(arg ->
                    jsaProcessExpr(arg, pw, indent, importMap, slots, types, classFieldTypes,
                            next, currentClass, superClass, isStatic, false));
            StringBuilder argDesc = new StringBuilder("(");
            eci.getArguments().forEach(a ->
                    argDesc.append(jsaInferExprType(a, importMap, types, classFieldTypes, currentClass, superClass)));
            argDesc.append(")V");
            String target = eci.isThis()
                    ? currentClass   // 已是点分格式
                    : superClass;
            jsaPrint(pw, indent, "MethodInsn: 183 " + target + ".<init> " + argDesc);

        } else if (stmt instanceof com.github.javaparser.ast.stmt.SynchronizedStmt) {
            com.github.javaparser.ast.stmt.SynchronizedStmt synced =
                    (com.github.javaparser.ast.stmt.SynchronizedStmt) stmt;
            stmt.getBegin().ifPresent(p -> jsaPrint(pw, indent, "Line: " + p.line));
            jsaProcessExpr(synced.getExpression(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic, false);
            jsaProcessBlock(synced.getBody(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic);

        } else if (stmt instanceof com.github.javaparser.ast.stmt.AssertStmt) {
            com.github.javaparser.ast.stmt.AssertStmt as =
                    (com.github.javaparser.ast.stmt.AssertStmt) stmt;
            stmt.getBegin().ifPresent(p -> jsaPrint(pw, indent, "Line: " + p.line));
            jsaProcessExpr(as.getCheck(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic, false);
        }
        // BreakStmt / ContinueStmt / LabeledStmt / EmptyStmt 等无对应指令，跳过
    }

    /**
     * 处理表达式，按求值顺序生成伪字节码指令序列。
     * @param popResult  若为 true 且表达式有返回值，在末尾追加 Insn:87（POP）
     */
    private void jsaProcessExpr(
            com.github.javaparser.ast.expr.Expression expr,
            PrintWriter pw, int indent,
            Map<String, String> importMap,
            Map<String, Integer> slots, Map<String, String> types, Map<String, String> classFieldTypes,
            int[] next, String currentClass, String superClass, boolean isStatic, boolean popResult) {

        if (expr == null) return;

        // ── 变量声明（含初始化）──────────────────────────────────────────────
        if (expr instanceof com.github.javaparser.ast.expr.VariableDeclarationExpr) {
            com.github.javaparser.ast.expr.VariableDeclarationExpr vde =
                    (com.github.javaparser.ast.expr.VariableDeclarationExpr) expr;
            String baseType = jsaTypeDesc(vde.getElementType().asString(), importMap);
            for (com.github.javaparser.ast.body.VariableDeclarator vd : vde.getVariables()) {
                String varName = vd.getNameAsString();
                if (!slots.containsKey(varName)) {
                    slots.put(varName, next[0]);
                    types.put(varName, baseType);
                    next[0] += (baseType.equals("J") || baseType.equals("D")) ? 2 : 1;
                }
                vd.getInitializer().ifPresent(init -> {
                    jsaProcessExpr(init, pw, indent, importMap, slots, types, classFieldTypes,
                            next, currentClass, superClass, isStatic, false);
                    int storeOp = jsaStoreOp(baseType);
                    jsaPrint(pw, indent, "VarInsn: " + storeOp + " " + slots.get(varName));
                });
            }

        // ── 赋值 ─────────────────────────────────────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.AssignExpr) {
            com.github.javaparser.ast.expr.AssignExpr ae =
                    (com.github.javaparser.ast.expr.AssignExpr) expr;
            com.github.javaparser.ast.expr.Expression target = ae.getTarget();
            if (target instanceof com.github.javaparser.ast.expr.NameExpr) {
                String varName = ((com.github.javaparser.ast.expr.NameExpr) target).getNameAsString();
                jsaProcessExpr(ae.getValue(), pw, indent, importMap, slots, types, classFieldTypes,
                        next, currentClass, superClass, isStatic, false);
                if (slots.containsKey(varName)) {
                    String vt = types.getOrDefault(varName, "Ljava/lang/Object;");
                    jsaPrint(pw, indent, "VarInsn: " + jsaStoreOp(vt) + " " + slots.get(varName));
                }
            } else if (target instanceof com.github.javaparser.ast.expr.FieldAccessExpr) {
                com.github.javaparser.ast.expr.FieldAccessExpr fae =
                        (com.github.javaparser.ast.expr.FieldAccessExpr) target;
                jsaProcessExpr(fae.getScope(), pw, indent, importMap, slots, types, classFieldTypes,
                        next, currentClass, superClass, isStatic, false);
                jsaProcessExpr(ae.getValue(), pw, indent, importMap, slots, types, classFieldTypes,
                        next, currentClass, superClass, isStatic, false);
                String ownerType = jsaResolveExprType(fae.getScope(), importMap, slots, types, classFieldTypes,
                        currentClass, superClass);
                String fieldDesc = jsaInferExprType(ae.getValue(), importMap, types, classFieldTypes,
                        currentClass, superClass);
                jsaPrint(pw, indent, "FieldInsn: 181 " + ownerType + "."
                        + fae.getNameAsString() + " " + fieldDesc); // putfield
            } else if (target instanceof com.github.javaparser.ast.expr.ArrayAccessExpr) {
                com.github.javaparser.ast.expr.ArrayAccessExpr aae =
                        (com.github.javaparser.ast.expr.ArrayAccessExpr) target;
                jsaProcessExpr(aae.getName(), pw, indent, importMap, slots, types, classFieldTypes,
                        next, currentClass, superClass, isStatic, false);
                jsaProcessExpr(aae.getIndex(), pw, indent, importMap, slots, types, classFieldTypes,
                        next, currentClass, superClass, isStatic, false);
                jsaProcessExpr(ae.getValue(), pw, indent, importMap, slots, types, classFieldTypes,
                        next, currentClass, superClass, isStatic, false);
                jsaPrint(pw, indent, "Insn: 83"); // aastore
            } else {
                jsaProcessExpr(ae.getValue(), pw, indent, importMap, slots, types, classFieldTypes,
                        next, currentClass, superClass, isStatic, false);
            }

        // ── 方法调用 ─────────────────────────────────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.MethodCallExpr) {
            com.github.javaparser.ast.expr.MethodCallExpr mce =
                    (com.github.javaparser.ast.expr.MethodCallExpr) expr;
            String methodName = mce.getNameAsString();
            String owner;
            int opcode;

            if (mce.getScope().isPresent()) {
                com.github.javaparser.ast.expr.Expression scope = mce.getScope().get();
                // 判断是否为静态调用：scope 是类名（大写开头且不是变量）
                boolean scopeIsClass = jsaIsClassRef(scope, importMap, slots);
                if (scope instanceof com.github.javaparser.ast.expr.SuperExpr) {
                    opcode = 183; // invokespecial
                    owner = superClass;
                    jsaPrint(pw, indent, "VarInsn: 25 0"); // aload_0
                } else if (scopeIsClass) {
                    // 静态调用：解析类名为 FQN（点分格式）
                    opcode = 184;
                    String rawName = scope.toString();
                    // 先查 importMap，再走 jsaResolveInternal
                    if (importMap.containsKey(rawName))
                        owner = importMap.get(rawName);
                    else
                        owner = jsaResolveInternal(rawName, importMap).replace('/', '.');
                } else {
                    // 虚方法：加载接收者，类型来自 jsaResolveExprType
                    opcode = 182;
                    owner = jsaResolveExprType(scope, importMap, slots, types, classFieldTypes, currentClass, superClass);
                    jsaProcessExpr(scope, pw, indent, importMap, slots, types, classFieldTypes,
                            next, currentClass, superClass, isStatic, false);
                }
            } else {
                // 无 scope → implicit this（实例方法）或当前类静态
                owner = currentClass;
                opcode = isStatic ? 184 : 182;
                if (!isStatic) jsaPrint(pw, indent, "VarInsn: 25 0"); // aload_0 (implicit this)
            }

            // 加载参数
            mce.getArguments().forEach(arg ->
                    jsaProcessExpr(arg, pw, indent, importMap, slots, types, classFieldTypes,
                            next, currentClass, superClass, isStatic, false));

            // 构建描述符（owner 已是点分格式，直接使用，与 ASM visitMethodInsn 的 owner.replace('/','.') 一致）
            StringBuilder argDesc = new StringBuilder("(");
            mce.getArguments().forEach(a ->
                    argDesc.append(jsaInferExprType(a, importMap, types, classFieldTypes, currentClass, superClass)));
            argDesc.append(")");
            String retType = jsaInferMethodReturnType(mce, importMap, slots, types, classFieldTypes, currentClass, superClass, owner);
            argDesc.append(retType);

            jsaPrint(pw, indent, "MethodInsn: " + opcode + " "
                    + owner + "." + methodName + " " + argDesc);

            if (popResult && !retType.equals("V"))
                jsaPrint(pw, indent, "Insn: 87"); // pop

        // ── 构造器调用（new Foo(...)）──────────────────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.ObjectCreationExpr) {
            com.github.javaparser.ast.expr.ObjectCreationExpr oce =
                    (com.github.javaparser.ast.expr.ObjectCreationExpr) expr;
            String typeName = oce.getType().getNameAsString();
            String resolvedInternal = jsaResolveInternal(typeName, importMap);
            // 转为点分格式（与 ASM visitMethodInsn owner.replace('/','.') 对齐）
            String resolvedDot = resolvedInternal.replace('/', '.');

            jsaPrint(pw, indent, "TypeInsn: 187 " + resolvedInternal); // new
            jsaPrint(pw, indent, "Insn: 89"); // dup（new 之后由编译器插入，typeInsn 不在输出中）

            // 先按顺序处理所有参数（嵌套的 new 会先发出自己的 Insn:89）
            oce.getArguments().forEach(arg ->
                    jsaProcessExpr(arg, pw, indent, importMap, slots, types, classFieldTypes,
                            next, currentClass, superClass, isStatic, false));

            // 构建构造器参数描述符：优先查已知 JDK 构造器声明类型，不可知时按实参推断
            String knownDesc = jsaKnownCtorDesc(resolvedDot, oce.getArguments().size());
            String ctorDesc;
            if (knownDesc != null) {
                ctorDesc = knownDesc;
            } else {
                StringBuilder argDesc = new StringBuilder("(");
                oce.getArguments().forEach(a ->
                        argDesc.append(jsaInferExprType(a, importMap, types, classFieldTypes, currentClass, superClass)));
                argDesc.append(")V");
                ctorDesc = argDesc.toString();
            }

            jsaPrint(pw, indent, "MethodInsn: 183 " + resolvedDot + ".<init> " + ctorDesc);

        // ── 变量引用（NameExpr）─────────────────────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.NameExpr) {
            String varName = ((com.github.javaparser.ast.expr.NameExpr) expr).getNameAsString();
            if (slots.containsKey(varName)) {
                String vt = types.getOrDefault(varName, "Ljava/lang/Object;");
                jsaPrint(pw, indent, "VarInsn: " + jsaLoadOp(vt) + " " + slots.get(varName));
            } else if (classFieldTypes.containsKey(varName)) {
                jsaPrint(pw, indent, "VarInsn: 25 0");
                jsaPrint(pw, indent, "FieldInsn: 180 " + currentClass + "." + varName + " "
                        + classFieldTypes.get(varName));
            }
            // 类名引用（如 Runtime, System）不产生指令

        // ── 字段访问（FieldAccessExpr）──────────────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.FieldAccessExpr) {
            com.github.javaparser.ast.expr.FieldAccessExpr fae =
                    (com.github.javaparser.ast.expr.FieldAccessExpr) expr;
            boolean scopeIsClass = jsaIsClassRef(fae.getScope(), importMap, slots);
            if (!scopeIsClass) {
                jsaProcessExpr(fae.getScope(), pw, indent, importMap, slots, types, classFieldTypes,
                        next, currentClass, superClass, isStatic, false);
            }
            String ownerType = jsaResolveExprType(fae.getScope(), importMap, slots, types, classFieldTypes,
                    currentClass, superClass);
            int fieldOp = scopeIsClass ? 178 : 180; // getstatic or getfield
            jsaPrint(pw, indent, "FieldInsn: " + fieldOp + " "
                    + ownerType + "." + fae.getNameAsString() + " "
                    + jsaResolveFieldDesc(fae, importMap, slots, types, classFieldTypes, currentClass, superClass));

        // ── 字面量 ────────────────────────────────────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.StringLiteralExpr) {
            jsaPrint(pw, indent, "LdcInsn: " +
                    ((com.github.javaparser.ast.expr.StringLiteralExpr) expr).asString());

        } else if (expr instanceof com.github.javaparser.ast.expr.IntegerLiteralExpr) {
            try {
                int val = Integer.parseInt(((com.github.javaparser.ast.expr.IntegerLiteralExpr) expr).getValue());
                if (val >= -1 && val <= 5)
                    jsaPrint(pw, indent, "Insn: " + (val == -1 ? 2 : 3 + val)); // iconst_m1..iconst_5
                else
                    jsaPrint(pw, indent, "LdcInsn: " + val);
            } catch (NumberFormatException e) {
                jsaPrint(pw, indent, "LdcInsn: " +
                        ((com.github.javaparser.ast.expr.IntegerLiteralExpr) expr).getValue());
            }

        } else if (expr instanceof com.github.javaparser.ast.expr.LongLiteralExpr) {
            String lval = ((com.github.javaparser.ast.expr.LongLiteralExpr) expr).getValue();
            if ("0L".equals(lval) || "0l".equals(lval) || "0".equals(lval))
                jsaPrint(pw, indent, "Insn: 9"); // lconst_0
            else if ("1L".equals(lval) || "1l".equals(lval) || "1".equals(lval))
                jsaPrint(pw, indent, "Insn: 10"); // lconst_1
            else
                jsaPrint(pw, indent, "LdcInsn: " + lval);

        } else if (expr instanceof com.github.javaparser.ast.expr.DoubleLiteralExpr) {
            jsaPrint(pw, indent, "LdcInsn: " +
                    ((com.github.javaparser.ast.expr.DoubleLiteralExpr) expr).getValue());

        } else if (expr instanceof com.github.javaparser.ast.expr.CharLiteralExpr) {
            jsaPrint(pw, indent, "LdcInsn: " +
                    ((com.github.javaparser.ast.expr.CharLiteralExpr) expr).getValue());

        } else if (expr instanceof com.github.javaparser.ast.expr.BooleanLiteralExpr) {
            boolean bval = ((com.github.javaparser.ast.expr.BooleanLiteralExpr) expr).getValue();
            jsaPrint(pw, indent, "Insn: " + (bval ? 4 : 3)); // iconst_1 or iconst_0

        } else if (expr instanceof com.github.javaparser.ast.expr.NullLiteralExpr) {
            jsaPrint(pw, indent, "Insn: 1"); // aconst_null

        } else if (expr instanceof com.github.javaparser.ast.expr.ClassExpr) {
            String className = ((com.github.javaparser.ast.expr.ClassExpr) expr).getType().asString();
            jsaPrint(pw, indent, "LdcInsn: " + jsaResolveInternal(className, importMap));

        // ── this / super 引用 ────────────────────────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.ThisExpr) {
            jsaPrint(pw, indent, "VarInsn: 25 0"); // aload_0

        } else if (expr instanceof com.github.javaparser.ast.expr.SuperExpr) {
            jsaPrint(pw, indent, "VarInsn: 25 0"); // aload_0

        // ── 强制转型 ─────────────────────────────────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.CastExpr) {
            com.github.javaparser.ast.expr.CastExpr ce =
                    (com.github.javaparser.ast.expr.CastExpr) expr;
            jsaProcessExpr(ce.getExpression(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic, false);
            String castType = jsaTypeDesc(ce.getType().asString(), importMap);
            if (!castType.equals("I") && !castType.equals("J") && !castType.equals("D") && !castType.equals("F"))
                jsaPrint(pw, indent, "TypeInsn: 192 " + jsaTypeInsnOperand(ce.getType().asString(), importMap)); // checkcast

        // ── instanceof ───────────────────────────────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.InstanceOfExpr) {
            com.github.javaparser.ast.expr.InstanceOfExpr ioe =
                    (com.github.javaparser.ast.expr.InstanceOfExpr) expr;
            jsaProcessExpr(ioe.getExpression(),
                    pw, indent, importMap, slots, types, classFieldTypes, next, currentClass, superClass, isStatic, false);
            jsaPrint(pw, indent, "TypeInsn: 193 " + jsaTypeInsnOperand(ioe.getType().asString(), importMap)); // instanceof

        // ── 一元运算 ─────────────────────────────────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.UnaryExpr) {
            com.github.javaparser.ast.expr.UnaryExpr ue =
                    (com.github.javaparser.ast.expr.UnaryExpr) expr;
            com.github.javaparser.ast.expr.UnaryExpr.Operator op = ue.getOperator();
            jsaProcessExpr(ue.getExpression(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic, false);
            if (op == com.github.javaparser.ast.expr.UnaryExpr.Operator.MINUS)
                jsaPrint(pw, indent, "Insn: 116"); // ineg
            else if (op == com.github.javaparser.ast.expr.UnaryExpr.Operator.BITWISE_COMPLEMENT)
                jsaPrint(pw, indent, "Insn: 130"); // ixor
            // PREFIX/POSTFIX INCREMENT/DECREMENT: 使用 iinc，此处简化跳过

        // ── 二元运算 ─────────────────────────────────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.BinaryExpr) {
            com.github.javaparser.ast.expr.BinaryExpr be =
                    (com.github.javaparser.ast.expr.BinaryExpr) expr;
            if (be.getOperator() == com.github.javaparser.ast.expr.BinaryExpr.Operator.PLUS
                    && jsaInvolveString(be, importMap, types, classFieldTypes, currentClass, superClass)) {
                // Java 编译器将字符串 + 拼接编译成 StringBuilder 链
                java.util.List<com.github.javaparser.ast.expr.Expression> parts = new java.util.ArrayList<>();
                jsaFlattenStringConcat(be, parts);
                jsaPrint(pw, indent, "TypeInsn: 187 java/lang/StringBuilder"); // new
                jsaPrint(pw, indent, "Insn: 89"); // dup for new StringBuilder
                jsaPrint(pw, indent, "MethodInsn: 183 java.lang.StringBuilder.<init> ()V");
                for (com.github.javaparser.ast.expr.Expression part : parts) {
                    jsaProcessExpr(part, pw, indent, importMap, slots, types, classFieldTypes,
                            next, currentClass, superClass, isStatic, false);
                    String pt = jsaInferExprType(part, importMap, types, classFieldTypes, currentClass, superClass);
                    jsaPrint(pw, indent, "MethodInsn: 182 java.lang.StringBuilder.append ("
                            + jsaAppendParam(pt) + ")Ljava/lang/StringBuilder;");
                }
                jsaPrint(pw, indent, "MethodInsn: 182 java.lang.StringBuilder.toString ()Ljava/lang/String;");
            } else {
                jsaProcessExpr(be.getLeft(), pw, indent, importMap, slots, types, classFieldTypes,
                        next, currentClass, superClass, isStatic, false);
                jsaProcessExpr(be.getRight(), pw, indent, importMap, slots, types, classFieldTypes,
                        next, currentClass, superClass, isStatic, false);
                // 比较运算等跳转指令在输出中不体现，不添加
            }

        // ── 括号表达式 ───────────────────────────────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.EnclosedExpr) {
            jsaProcessExpr(((com.github.javaparser.ast.expr.EnclosedExpr) expr).getInner(),
                    pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic, popResult);

        // ── 三元运算 ─────────────────────────────────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.ConditionalExpr) {
            com.github.javaparser.ast.expr.ConditionalExpr condExpr =
                    (com.github.javaparser.ast.expr.ConditionalExpr) expr;
            jsaProcessExpr(condExpr.getCondition(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic, false);
            jsaProcessExpr(condExpr.getThenExpr(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic, false);
            jsaProcessExpr(condExpr.getElseExpr(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic, false);

        // ── 数组创建 ─────────────────────────────────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.ArrayCreationExpr) {
            com.github.javaparser.ast.expr.ArrayCreationExpr ace =
                    (com.github.javaparser.ast.expr.ArrayCreationExpr) expr;
            ace.getLevels().forEach(level -> level.getDimension().ifPresent(dim ->
                    jsaProcessExpr(dim, pw, indent, importMap, slots, types, classFieldTypes,
                            next, currentClass, superClass, isStatic, false)));
            String componentType = ace.getElementType().asString();
            jsaPrint(pw, indent, "TypeInsn: 189 " + jsaTypeInsnOperand(componentType, importMap)); // anewarray

        // ── 数组访问 ─────────────────────────────────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.ArrayAccessExpr) {
            com.github.javaparser.ast.expr.ArrayAccessExpr aae =
                    (com.github.javaparser.ast.expr.ArrayAccessExpr) expr;
            jsaProcessExpr(aae.getName(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic, false);
            jsaProcessExpr(aae.getIndex(), pw, indent, importMap, slots, types, classFieldTypes,
                    next, currentClass, superClass, isStatic, false);
            jsaPrint(pw, indent, "Insn: 50"); // aaload

        // ── 数组初始化器 ──────────────────────────────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.ArrayInitializerExpr) {
            ((com.github.javaparser.ast.expr.ArrayInitializerExpr) expr).getValues().forEach(v ->
                    jsaProcessExpr(v, pw, indent, importMap, slots, types, classFieldTypes,
                            next, currentClass, superClass, isStatic, false));

        // ── lambda / 方法引用（不展开，仅标记）──────────────────────────────
        } else if (expr instanceof com.github.javaparser.ast.expr.LambdaExpr
                || expr instanceof com.github.javaparser.ast.expr.MethodReferenceExpr) {
            // lambda/方法引用在字节码层面对应 invokedynamic，此处略去
        }
    }

    // ────────────────────────────────────────────────────────────────────────
    // 辅助方法
    // ────────────────────────────────────────────────────────────────────────

    /** 判断表达式是否为类名引用（而非变量），用于区分 invokestatic vs invokevirtual */
    private static boolean jsaIsClassRef(
            com.github.javaparser.ast.expr.Expression scope,
            Map<String, String> importMap,
            Map<String, Integer> slots) {
        if (scope instanceof com.github.javaparser.ast.expr.NameExpr) {
            String name = ((com.github.javaparser.ast.expr.NameExpr) scope).getNameAsString();
            // 大写开头且不是变量 → 类名引用
            return Character.isUpperCase(name.charAt(0)) && !slots.containsKey(name);
        }
        if (scope instanceof com.github.javaparser.ast.expr.FieldAccessExpr) {
            com.github.javaparser.ast.expr.FieldAccessExpr fae =
                    (com.github.javaparser.ast.expr.FieldAccessExpr) scope;
            return jsaIsClassRef(fae.getScope(), importMap, slots);
        }
        return false;
    }

    /** 获取表达式的 JVM 所属类型（用于确定 MethodInsn / FieldInsn 的 owner） */
    private String jsaResolveExprType(
            com.github.javaparser.ast.expr.Expression expr,
            Map<String, String> importMap,
            Map<String, Integer> slots,
            Map<String, String> types,
            Map<String, String> classFieldTypes,
            String currentClass,
            String superClass) {
        if (expr instanceof com.github.javaparser.ast.expr.NameExpr) {
            String name = ((com.github.javaparser.ast.expr.NameExpr) expr).getNameAsString();
            if (importMap.containsKey(name)) return importMap.get(name);
            if (types.containsKey(name)) {
                String jt = types.get(name);
                // jt 形如 "Ljava/io/BufferedReader;" → 还原为点分类名
                if (jt.startsWith("L") && jt.endsWith(";"))
                    return jt.substring(1, jt.length() - 1).replace('/', '.');
                return jt;
            }
            if (classFieldTypes.containsKey(name)) {
                return jsaDescToOwner(classFieldTypes.get(name), currentClass);
            }
            // 大写开头的未知标识符尝试内置解析（如 Runtime, Process 等）
            if (Character.isUpperCase(name.charAt(0))) {
                String resolved = jsaResolveInternal(name, importMap);
                if (!resolved.equals(name)) return resolved.replace('/', '.');
            }
            return name; // best-effort
        }
        if (expr instanceof com.github.javaparser.ast.expr.ThisExpr) return currentClass;
        if (expr instanceof com.github.javaparser.ast.expr.SuperExpr) return superClass;
        if (expr instanceof com.github.javaparser.ast.expr.FieldAccessExpr) {
            com.github.javaparser.ast.expr.FieldAccessExpr fae =
                    (com.github.javaparser.ast.expr.FieldAccessExpr) expr;
            return jsaDescToOwner(
                    jsaResolveFieldDesc(fae, importMap, slots, types, classFieldTypes, currentClass, superClass),
                    currentClass);
        }
        if (expr instanceof com.github.javaparser.ast.expr.MethodCallExpr) {
            // 链式调用：返回类型为被调方法的返回值类型
            com.github.javaparser.ast.expr.MethodCallExpr mce =
                    (com.github.javaparser.ast.expr.MethodCallExpr) expr;
            String owner = mce.getScope().isPresent()
                    ? jsaResolveExprType(mce.getScope().get(), importMap, slots, types, classFieldTypes, currentClass, superClass)
                    : currentClass;
            String ret = jsaInferMethodReturnType(mce, importMap, slots, types, classFieldTypes, currentClass, superClass, owner);
            return jsaDescToOwner(ret, owner);
        }
        if (expr instanceof com.github.javaparser.ast.expr.ObjectCreationExpr) {
            String typeName = ((com.github.javaparser.ast.expr.ObjectCreationExpr) expr)
                    .getType().getNameAsString();
            String internal = jsaResolveInternal(typeName, importMap);
            return internal.replace('/', '.');
        }
        return currentClass;
    }

    /** 推断表达式的 JVM 类型描述符（用于参数类型） */
    private String jsaInferExprType(
            com.github.javaparser.ast.expr.Expression expr,
            Map<String, String> importMap,
            Map<String, String> types,
            Map<String, String> classFieldTypes,
            String currentClass,
            String superClass) {
        if (expr == null) return "Ljava/lang/Object;";
        if (expr instanceof com.github.javaparser.ast.expr.StringLiteralExpr) return "Ljava/lang/String;";
        if (expr instanceof com.github.javaparser.ast.expr.IntegerLiteralExpr) return "I";
        if (expr instanceof com.github.javaparser.ast.expr.LongLiteralExpr)    return "J";
        if (expr instanceof com.github.javaparser.ast.expr.DoubleLiteralExpr)  return "D";
        if (expr instanceof com.github.javaparser.ast.expr.CharLiteralExpr)    return "C";
        if (expr instanceof com.github.javaparser.ast.expr.BooleanLiteralExpr) return "Z";
        if (expr instanceof com.github.javaparser.ast.expr.NullLiteralExpr)    return "Ljava/lang/Object;";
        if (expr instanceof com.github.javaparser.ast.expr.ObjectCreationExpr) {
            String t = ((com.github.javaparser.ast.expr.ObjectCreationExpr) expr).getType().getNameAsString();
            return "L" + jsaResolveInternal(t, importMap) + ";";
        }
        if (expr instanceof com.github.javaparser.ast.expr.NameExpr) {
            String name = ((com.github.javaparser.ast.expr.NameExpr) expr).getNameAsString();
            if (types.containsKey(name)) return types.get(name);
            if (classFieldTypes.containsKey(name)) return classFieldTypes.get(name);
        }
        if (expr instanceof com.github.javaparser.ast.expr.FieldAccessExpr) {
            return jsaResolveFieldDesc((com.github.javaparser.ast.expr.FieldAccessExpr) expr,
                    importMap, java.util.Collections.<String, Integer>emptyMap(), types, classFieldTypes, currentClass, superClass);
        }
        if (expr instanceof com.github.javaparser.ast.expr.MethodCallExpr) {
            com.github.javaparser.ast.expr.MethodCallExpr mce =
                    (com.github.javaparser.ast.expr.MethodCallExpr) expr;
            String owner = mce.getScope().isPresent()
                    ? jsaResolveExprType(mce.getScope().get(), importMap, java.util.Collections.<String, Integer>emptyMap(),
                    types, classFieldTypes, currentClass, superClass)
                    : currentClass;
            return jsaInferMethodReturnType(mce, importMap, java.util.Collections.<String, Integer>emptyMap(),
                    types, classFieldTypes, currentClass, superClass, owner);
        }
        if (expr instanceof com.github.javaparser.ast.expr.CastExpr) {
            return jsaTypeDesc(((com.github.javaparser.ast.expr.CastExpr) expr).getType().asString(), importMap);
        }
        return "Ljava/lang/Object;";
    }

    private String jsaTypeInsnOperand(String typeName, Map<String, String> importMap) {
        String desc = jsaTypeDesc(typeName, importMap);
        if (desc.startsWith("L") && desc.endsWith(";")) {
            return desc.substring(1, desc.length() - 1);
        }
        return desc;
    }

    private void jsaIndexDeclaredTypes(
            com.github.javaparser.ast.body.TypeDeclaration<?> typeDecl,
            String ownerQualifiedName,
            Map<String, String> importMap) {
        String qualifiedName = ownerQualifiedName == null || ownerQualifiedName.isEmpty()
                ? typeDecl.getNameAsString()
                : ownerQualifiedName + "." + typeDecl.getNameAsString();
        importMap.put(typeDecl.getNameAsString(), qualifiedName);
        for (com.github.javaparser.ast.Node member : typeDecl.getMembers()) {
            if (member instanceof com.github.javaparser.ast.body.TypeDeclaration) {
                jsaIndexDeclaredTypes((com.github.javaparser.ast.body.TypeDeclaration<?>) member,
                        qualifiedName, importMap);
            }
        }
    }

    private void jsaIndexDeclaredMethodReturns(
            com.github.javaparser.ast.body.TypeDeclaration<?> typeDecl,
            String ownerQualifiedName,
            Map<String, String> importMap,
            Map<String, String> declaredMethodReturns) {
        String qualifiedName = ownerQualifiedName == null || ownerQualifiedName.isEmpty()
                ? typeDecl.getNameAsString()
                : ownerQualifiedName + "." + typeDecl.getNameAsString();
        for (com.github.javaparser.ast.body.MethodDeclaration method : typeDecl.getMethods()) {
            String key = qualifiedName + "." + method.getNameAsString() + "#" + method.getParameters().size();
            declaredMethodReturns.put(key, jsaTypeDesc(method.getType().asString(), importMap));
        }
        for (com.github.javaparser.ast.Node member : typeDecl.getMembers()) {
            if (member instanceof com.github.javaparser.ast.body.TypeDeclaration) {
                jsaIndexDeclaredMethodReturns((com.github.javaparser.ast.body.TypeDeclaration<?>) member,
                        qualifiedName, importMap, declaredMethodReturns);
            }
        }
    }

    /**
     * 启发式推断方法调用返回类型描述符。
     * 通过 owner + 方法名匹配常见 JDK 方法，大幅提升方法描述符的准确性。
     */
    private String jsaInferMethodReturnType(
            com.github.javaparser.ast.expr.MethodCallExpr mce,
            Map<String, String> importMap,
            Map<String, Integer> slots,
            Map<String, String> types,
            Map<String, String> classFieldTypes,
            String currentClass,
            String superClass,
            String owner) {
        String mName = mce.getNameAsString();
        String ownerLc = owner.toLowerCase();
        Map<String, String> declaredMethodReturns = JSA_DECLARED_METHOD_RETURNS.get();
        if (declaredMethodReturns != null) {
            String declared = declaredMethodReturns.get(owner + "." + mName + "#" + mce.getArguments().size());
            if (declared != null) {
                return declared;
            }
        }

        // java.lang.StringBuilder / StringBuffer
        if (ownerLc.contains("stringbuilder") || ownerLc.contains("stringbuffer")) {
            if ("append".equals(mName) || "insert".equals(mName) || "delete".equals(mName)
                    || "replace".equals(mName) || "reverse".equals(mName))
                return ownerLc.contains("stringbuffer")
                        ? "Ljava/lang/StringBuffer;" : "Ljava/lang/StringBuilder;";
            if ("toString".equals(mName) || "substring".equals(mName)) return "Ljava/lang/String;";
            if ("length".equals(mName) || "capacity".equals(mName)) return "I";
        }
        // java.lang.String
        if (ownerLc.contains("string")) {
            if ("toString".equals(mName) || "substring".equals(mName) || "trim".equals(mName)
                    || "toLowerCase".equals(mName) || "toUpperCase".equals(mName)
                    || "replace".equals(mName) || "replaceAll".equals(mName)
                    || "concat".equals(mName) || "intern".equals(mName)
                    || "format".equals(mName) || "valueOf".equals(mName))
                return "Ljava/lang/String;";
            if ("length".equals(mName) || "indexOf".equals(mName) || "lastIndexOf".equals(mName)
                    || "compareTo".equals(mName) || "compareToIgnoreCase".equals(mName))
                return "I";
            if ("isEmpty".equals(mName) || "equals".equals(mName) || "equalsIgnoreCase".equals(mName)
                    || "contains".equals(mName) || "startsWith".equals(mName)
                    || "endsWith".equals(mName) || "matches".equals(mName))
                return "Z";
            if ("charAt".equals(mName)) return "C";
            if ("toCharArray".equals(mName)) return "[C";
            if ("getBytes".equals(mName)) return "[B";
        }
        // java.lang.Runtime
        if (ownerLc.contains("runtime")) {
            if ("getRuntime".equals(mName)) return "Ljava/lang/Runtime;";
            if ("exec".equals(mName)) return "Ljava/lang/Process;";
        }
        // java.lang.Process
        if (ownerLc.contains("process")) {
            if ("getInputStream".equals(mName) || "getErrorStream".equals(mName))
                return "Ljava/io/InputStream;";
            if ("getOutputStream".equals(mName)) return "Ljava/io/OutputStream;";
            if ("waitFor".equals(mName)) return "I";
            if ("exitValue".equals(mName)) return "I";
        }
        // java.io.BufferedReader / Reader
        if (ownerLc.contains("reader") || ownerLc.contains("buffered")) {
            if ("readLine".equals(mName)) return "Ljava/lang/String;";
            if ("read".equals(mName)) return "I";
        }
        // java.io.InputStream / OutputStream
        if (ownerLc.contains("stream")) {
            if ("read".equals(mName)) return "I";
            if ("available".equals(mName)) return "I";
        }
        // java.lang.Exception / Throwable
        if (ownerLc.contains("exception") || ownerLc.contains("throwable")
                || ownerLc.contains("error")) {
            if ("getMessage".equals(mName) || "getLocalizedMessage".equals(mName)
                    || "toString".equals(mName)) return "Ljava/lang/String;";
            if ("getCause".equals(mName)) return "Ljava/lang/Throwable;";
            if ("getStackTrace".equals(mName)) return "[Ljava/lang/StackTraceElement;";
        }
        // java.util.Collection / List / Set
        if (ownerLc.contains("list") || ownerLc.contains("set")
                || ownerLc.contains("collection") || ownerLc.contains("queue")) {
            if ("size".equals(mName)) return "I";
            if ("isEmpty".equals(mName) || "contains".equals(mName) || "add".equals(mName)
                    || "remove".equals(mName)) return "Z";
            if ("get".equals(mName)) return "Ljava/lang/Object;";
            if ("iterator".equals(mName)) return "Ljava/util/Iterator;";
            if ("toArray".equals(mName)) return "[Ljava/lang/Object;";
        }
        // java.util.Map
        if (ownerLc.contains("map")) {
            if ("get".equals(mName) || "put".equals(mName) || "remove".equals(mName))
                return "Ljava/lang/Object;";
            if ("containsKey".equals(mName) || "containsValue".equals(mName)
                    || "isEmpty".equals(mName)) return "Z";
            if ("size".equals(mName)) return "I";
            if ("keySet".equals(mName)) return "Ljava/util/Set;";
            if ("values".equals(mName)) return "Ljava/util/Collection;";
            if ("entrySet".equals(mName)) return "Ljava/util/Set;";
        }
        // java.util.Iterator
        if (ownerLc.contains("iterator")) {
            if ("next".equals(mName)) return "Ljava/lang/Object;";
            if ("hasNext".equals(mName)) return "Z";
        }
        // java.lang.Object 通用
        if ("toString".equals(mName)) return "Ljava/lang/String;";
        if ("hashCode".equals(mName)) return "I";
        if ("equals".equals(mName)) return "Z";
        if ("getClass".equals(mName)) return "Ljava/lang/Class;";
        // void 常见方法
        if ("println".equals(mName) || "print".equals(mName) || "printf".equals(mName)
                || "flush".equals(mName) || "close".equals(mName)
                || "write".equals(mName) || "notify".equals(mName)
                || "notifyAll".equals(mName) || "wait".equals(mName)
                || "run".equals(mName) || "start".equals(mName)
                || "interrupt".equals(mName) || "join".equals(mName)
                || "setAccessible".equals(mName) || "addShutdownHook".equals(mName))
            return "V";

        return "Ljava/lang/Object;"; // 保守占位
    }

    private String jsaResolveFieldDesc(
            com.github.javaparser.ast.expr.FieldAccessExpr fae,
            Map<String, String> importMap,
            Map<String, Integer> slots,
            Map<String, String> types,
            Map<String, String> classFieldTypes,
            String currentClass,
            String superClass) {
        String fieldName = fae.getNameAsString();
        com.github.javaparser.ast.expr.Expression scope = fae.getScope();
        boolean scopeIsClass = jsaIsClassRef(scope, importMap, slots);
        if (!scopeIsClass && scope instanceof com.github.javaparser.ast.expr.ThisExpr && classFieldTypes.containsKey(fieldName)) {
            return classFieldTypes.get(fieldName);
        }
        if (!scopeIsClass && scope instanceof com.github.javaparser.ast.expr.SuperExpr && classFieldTypes.containsKey(fieldName)) {
            return classFieldTypes.get(fieldName);
        }
        String ownerType = jsaResolveExprType(scope, importMap, slots, types, classFieldTypes, currentClass, superClass);
        if ("java.lang.System".equals(ownerType)) {
            if ("out".equals(fieldName) || "err".equals(fieldName)) return "Ljava/io/PrintStream;";
            if ("in".equals(fieldName)) return "Ljava/io/InputStream;";
        }
        if ("java.lang.Math".equals(ownerType) && ("PI".equals(fieldName) || "E".equals(fieldName))) {
            return "D";
        }
        return "Ljava/lang/Object;";
    }

    private String jsaDescToOwner(String desc, String fallbackOwner) {
        if (desc == null) return fallbackOwner;
        if (desc.startsWith("L") && desc.endsWith(";")) {
            return desc.substring(1, desc.length() - 1).replace('/', '.');
        }
        if (desc.startsWith("[")) {
            return desc;
        }
        return fallbackOwner;
    }

    /** 将 Java 类型名转换为 JVM 描述符，支持数组、泛型擦除 */
    private String jsaTypeDesc(String javaType, Map<String, String> importMap) {
        if (javaType == null || javaType.isEmpty()) return "V";
        String type = javaType.trim();
        // 数组
        if (type.endsWith("[]"))
            return "[" + jsaTypeDesc(type.substring(0, type.length() - 2).trim(), importMap);
        if (type.endsWith("..."))
            return "[" + jsaTypeDesc(type.substring(0, type.length() - 3).trim(), importMap);
        // 泛型擦除
        int lt = type.indexOf('<');
        if (lt != -1) type = type.substring(0, lt).trim();
        // 基本类型
        switch (type) {
            case "void":    return "V";
            case "boolean": return "Z";
            case "byte":    return "B";
            case "char":    return "C";
            case "short":   return "S";
            case "int":     return "I";
            case "long":    return "J";
            case "float":   return "F";
            case "double":  return "D";
        }
        return "L" + jsaResolveInternal(type, importMap) + ";";
    }

    /** 将简单/全限定类名转换为 JVM 内部格式（/分隔） */
    private static String jsaResolveInternal(String simpleName, Map<String, String> importMap) {
        if (simpleName == null || simpleName.isEmpty()) return "java/lang/Object";
        if (simpleName.contains("/")) return simpleName;
        if (simpleName.contains("."))  return simpleName.replace('.', '/');
        if (importMap != null && importMap.containsKey(simpleName))
            return importMap.get(simpleName).replace('.', '/');
        // java.lang
        switch (simpleName) {
            case "Object":           return "java/lang/Object";
            case "String":           return "java/lang/String";
            case "StringBuilder":    return "java/lang/StringBuilder";
            case "StringBuffer":     return "java/lang/StringBuffer";
            case "Integer":          return "java/lang/Integer";
            case "Long":             return "java/lang/Long";
            case "Double":           return "java/lang/Double";
            case "Float":            return "java/lang/Float";
            case "Boolean":          return "java/lang/Boolean";
            case "Byte":             return "java/lang/Byte";
            case "Short":            return "java/lang/Short";
            case "Character":        return "java/lang/Character";
            case "Number":           return "java/lang/Number";
            case "Math":             return "java/lang/Math";
            case "System":           return "java/lang/System";
            case "Runtime":          return "java/lang/Runtime";
            case "Process":          return "java/lang/Process";
            case "ProcessBuilder":   return "java/lang/ProcessBuilder";
            case "Thread":           return "java/lang/Thread";
            case "Runnable":         return "java/lang/Runnable";
            case "Exception":        return "java/lang/Exception";
            case "Throwable":        return "java/lang/Throwable";
            case "RuntimeException": return "java/lang/RuntimeException";
            case "Error":            return "java/lang/Error";
            case "Class":            return "java/lang/Class";
            case "Enum":             return "java/lang/Enum";
            case "Void":             return "java/lang/Void";
            case "Iterable":         return "java/lang/Iterable";
            case "Comparable":       return "java/lang/Comparable";
            case "AutoCloseable":    return "java/lang/AutoCloseable";
        }
        // java.io
        switch (simpleName) {
            case "InputStream":         return "java/io/InputStream";
            case "OutputStream":        return "java/io/OutputStream";
            case "Reader":              return "java/io/Reader";
            case "Writer":              return "java/io/Writer";
            case "File":                return "java/io/File";
            case "IOException":         return "java/io/IOException";
            case "BufferedReader":      return "java/io/BufferedReader";
            case "BufferedWriter":      return "java/io/BufferedWriter";
            case "PrintWriter":         return "java/io/PrintWriter";
            case "PrintStream":         return "java/io/PrintStream";
            case "InputStreamReader":   return "java/io/InputStreamReader";
            case "OutputStreamWriter":  return "java/io/OutputStreamWriter";
            case "FileInputStream":     return "java/io/FileInputStream";
            case "FileOutputStream":    return "java/io/FileOutputStream";
            case "DataInputStream":     return "java/io/DataInputStream";
            case "DataOutputStream":    return "java/io/DataOutputStream";
            case "ObjectInputStream":   return "java/io/ObjectInputStream";
            case "ObjectOutputStream":  return "java/io/ObjectOutputStream";
            case "ByteArrayInputStream": return "java/io/ByteArrayInputStream";
            case "Serializable":        return "java/io/Serializable";
        }
        // java.util
        switch (simpleName) {
            case "List":          return "java/util/List";
            case "ArrayList":     return "java/util/ArrayList";
            case "LinkedList":    return "java/util/LinkedList";
            case "Set":           return "java/util/Set";
            case "HashSet":       return "java/util/HashSet";
            case "TreeSet":       return "java/util/TreeSet";
            case "Map":           return "java/util/Map";
            case "HashMap":       return "java/util/HashMap";
            case "TreeMap":       return "java/util/TreeMap";
            case "LinkedHashMap": return "java/util/LinkedHashMap";
            case "Collection":    return "java/util/Collection";
            case "Collections":   return "java/util/Collections";
            case "Arrays":        return "java/util/Arrays";
            case "Iterator":      return "java/util/Iterator";
            case "Optional":      return "java/util/Optional";
            case "Date":          return "java/util/Date";
            case "UUID":          return "java/util/UUID";
            case "Scanner":       return "java/util/Scanner";
            case "Random":        return "java/util/Random";
            case "Properties":    return "java/util/Properties";
            case "Stack":         return "java/util/Stack";
        }
        // java.net
        switch (simpleName) {
            case "URL":    return "java/net/URL";
            case "URI":    return "java/net/URI";
            case "Socket": return "java/net/Socket";
        }
        // java.sql
        switch (simpleName) {
            case "Connection":  return "java/sql/Connection";
            case "Statement":   return "java/sql/Statement";
            case "ResultSet":   return "java/sql/ResultSet";
            case "PreparedStatement": return "java/sql/PreparedStatement";
        }
        return simpleName; // best-effort：按原样输出
    }

    /** 根据 JVM 类型描述符返回对应的 load 指令 opcode */
    private static int jsaLoadOp(String jvmType) {
        if (jvmType == null) return 25; // aload
        switch (jvmType) {
            case "I": case "Z": case "B": case "C": case "S": return 21; // iload
            case "J": return 22; // lload
            case "F": return 23; // fload
            case "D": return 24; // dload
            default:  return 25; // aload
        }
    }

    /** 根据 JVM 类型描述符返回对应的 store 指令 opcode */
    private static int jsaStoreOp(String jvmType) {
        if (jvmType == null) return 58; // astore
        switch (jvmType) {
            case "I": case "Z": case "B": case "C": case "S": return 54; // istore
            case "J": return 55; // lstore
            case "F": return 56; // fstore
            case "D": return 57; // dstore
            default:  return 58; // astore
        }
    }

    // ────────────────────────────────────────────────────────────────────────
    // 辅助方法 – while 条件、字符串拼接、已知构造器类型
    // ────────────────────────────────────────────────────────────────────────

    /**
     * 处理 while/do 条件，特别识别 {@code (x = expr) != null} 模式：
     * 该模式在字节码中体现为 [求值 expr] + [Insn:89 dup] + [VarInsn store]，
     * 而 null 比较是一条跳转指令，不需要把 null 值显式入栈。
     */
    private void jsaProcessWhileCondition(
            com.github.javaparser.ast.expr.Expression cond,
            PrintWriter pw, int indent,
            Map<String, String> importMap,
            Map<String, Integer> slots, Map<String, String> types, Map<String, String> classFieldTypes,
            int[] next, String currentClass, String superClass, boolean isStatic) {

        // 匹配模式：(assign) != null  或  null != (assign)
        if (cond instanceof com.github.javaparser.ast.expr.BinaryExpr) {
            com.github.javaparser.ast.expr.BinaryExpr be =
                    (com.github.javaparser.ast.expr.BinaryExpr) cond;
            boolean isNullCheck =
                    be.getOperator() == com.github.javaparser.ast.expr.BinaryExpr.Operator.NOT_EQUALS
                    || be.getOperator() == com.github.javaparser.ast.expr.BinaryExpr.Operator.EQUALS;
            if (isNullCheck) {
                com.github.javaparser.ast.expr.Expression assignSide = null;
                if (be.getRight() instanceof com.github.javaparser.ast.expr.NullLiteralExpr
                        && be.getLeft() instanceof com.github.javaparser.ast.expr.AssignExpr)
                    assignSide = be.getLeft();
                else if (be.getLeft() instanceof com.github.javaparser.ast.expr.NullLiteralExpr
                        && be.getRight() instanceof com.github.javaparser.ast.expr.AssignExpr)
                    assignSide = be.getRight();

                if (assignSide instanceof com.github.javaparser.ast.expr.AssignExpr) {
                    com.github.javaparser.ast.expr.AssignExpr ae =
                            (com.github.javaparser.ast.expr.AssignExpr) assignSide;
                    // 1. 求值 RHS（如 reader.readLine()）
                    jsaProcessExpr(ae.getValue(), pw, indent, importMap, slots, types, classFieldTypes,
                            next, currentClass, superClass, isStatic, false);
                    // 2. dup：结果留在栈上供分支判断，同时准备一份用于 store
                    jsaPrint(pw, indent, "Insn: 89");
                    // 3. store 到目标变量
                    com.github.javaparser.ast.expr.Expression lhs = ae.getTarget();
                    if (lhs instanceof com.github.javaparser.ast.expr.NameExpr) {
                        String varName = ((com.github.javaparser.ast.expr.NameExpr) lhs).getNameAsString();
                        if (!slots.containsKey(varName)) {
                            slots.put(varName, next[0]);
                            types.put(varName, "Ljava/lang/String;"); // readLine 返回 String
                            next[0]++;
                        }
                        jsaPrint(pw, indent, "VarInsn: 58 " + slots.get(varName));
                    }
                    // null 比较是跳转指令，不体现在输出中
                    return;
                }
            }
        }
        // 默认：直接处理条件表达式
        jsaProcessExpr(cond, pw, indent, importMap, slots, types, classFieldTypes,
                next, currentClass, superClass, isStatic, false);
    }

    /**
     * 判断 BinaryExpr 是否涉及字符串拼接（至少一侧为字符串类型）。
     * 用于决定是否将 + 展开为 StringBuilder 链。
     */
    private boolean jsaInvolveString(
            com.github.javaparser.ast.expr.BinaryExpr be,
            Map<String, String> importMap,
            Map<String, String> types,
            Map<String, String> classFieldTypes,
            String currentClass,
            String superClass) {
        return jsaIsStringType(jsaInferExprType(be.getLeft(), importMap, types, classFieldTypes, currentClass, superClass))
                || jsaIsStringType(jsaInferExprType(be.getRight(), importMap, types, classFieldTypes, currentClass, superClass));
    }

    private static boolean jsaIsStringType(String desc) {
        return "Ljava/lang/String;".equals(desc);
    }

    /**
     * 将形如 {@code a + b + c} 的嵌套 BinaryExpr(+) 展开为线性列表 [a, b, c]。
     * 只展开连续的 PLUS；碰到非 PLUS 的 BinaryExpr 则视为单一操作数加入列表。
     */
    private void jsaFlattenStringConcat(
            com.github.javaparser.ast.expr.Expression expr,
            java.util.List<com.github.javaparser.ast.expr.Expression> parts) {
        if (expr instanceof com.github.javaparser.ast.expr.BinaryExpr) {
            com.github.javaparser.ast.expr.BinaryExpr be =
                    (com.github.javaparser.ast.expr.BinaryExpr) expr;
            if (be.getOperator() == com.github.javaparser.ast.expr.BinaryExpr.Operator.PLUS) {
                jsaFlattenStringConcat(be.getLeft(), parts);
                jsaFlattenStringConcat(be.getRight(), parts);
                return;
            }
        }
        parts.add(expr);
    }

    /**
     * 将 JVM 类型描述符映射到 StringBuilder.append 的参数类型。
     * 对于原始类型使用精确描述符（如 I, J, D, C, Z），
     * 对 String 使用 Ljava/lang/String;，其余使用 Ljava/lang/Object;。
     */
    private static String jsaAppendParam(String jvmType) {
        if (jvmType == null) return "Ljava/lang/Object;";
        switch (jvmType) {
            case "I": case "Z": case "B": case "C": case "S":
            case "J": case "F": case "D": return jvmType;
            case "Ljava/lang/String;": return "Ljava/lang/String;";
            case "[C": return "[C";
            default: return "Ljava/lang/Object;";
        }
    }

    /**
     * 查询常见 JDK 构造器的声明参数描述符。
     * 避免用实参的实际类型（如 InputStreamReader）替代声明类型（如 Reader）。
     *
     * @param clazz    点分全限定类名，如 "java.io.BufferedReader"
     * @param argCount 实参数量
     * @return 完整构造器描述符（如 "(Ljava/io/Reader;)V"），不可知时返回 null
     */
    private static String jsaKnownCtorDesc(String clazz, int argCount) {
        if (argCount == 0) return "()V"; // 无参构造器始终准确
        switch (clazz) {
            // java.io
            case "java.io.BufferedReader":
                if (argCount == 1) return "(Ljava/io/Reader;)V";
                if (argCount == 2) return "(Ljava/io/Reader;I)V";
                break;
            case "java.io.BufferedWriter":
                if (argCount == 1) return "(Ljava/io/Writer;)V";
                if (argCount == 2) return "(Ljava/io/Writer;I)V";
                break;
            case "java.io.InputStreamReader":
                if (argCount == 1) return "(Ljava/io/InputStream;)V";
                if (argCount == 2) return "(Ljava/io/InputStream;Ljava/lang/String;)V";
                if (argCount == 2) return "(Ljava/io/InputStream;Ljava/nio/charset/Charset;)V";
                break;
            case "java.io.OutputStreamWriter":
                if (argCount == 1) return "(Ljava/io/OutputStream;)V";
                if (argCount == 2) return "(Ljava/io/OutputStream;Ljava/lang/String;)V";
                break;
            case "java.io.PrintWriter":
                if (argCount == 1) return "(Ljava/io/Writer;)V";
                if (argCount == 2) return "(Ljava/io/Writer;Z)V";
                break;
            case "java.io.DataInputStream":
                if (argCount == 1) return "(Ljava/io/InputStream;)V";
                break;
            case "java.io.DataOutputStream":
                if (argCount == 1) return "(Ljava/io/OutputStream;)V";
                break;
            case "java.io.ObjectInputStream":
                if (argCount == 1) return "(Ljava/io/InputStream;)V";
                break;
            case "java.io.ObjectOutputStream":
                if (argCount == 1) return "(Ljava/io/OutputStream;)V";
                break;
            case "java.io.FileInputStream":
                if (argCount == 1) return "(Ljava/lang/String;)V";
                break;
            case "java.io.FileOutputStream":
                if (argCount == 1) return "(Ljava/lang/String;)V";
                if (argCount == 2) return "(Ljava/lang/String;Z)V";
                break;
            case "java.io.FileReader":
                if (argCount == 1) return "(Ljava/lang/String;)V";
                break;
            case "java.io.FileWriter":
                if (argCount == 1) return "(Ljava/lang/String;)V";
                if (argCount == 2) return "(Ljava/lang/String;Z)V";
                break;
            case "java.io.ByteArrayInputStream":
                if (argCount == 1) return "([B)V";
                if (argCount == 3) return "([BII)V";
                break;
            // java.lang
            case "java.lang.StringBuilder":
                if (argCount == 1) return "(Ljava/lang/String;)V";
                break;
            case "java.lang.StringBuffer":
                if (argCount == 1) return "(Ljava/lang/String;)V";
                break;
            case "java.lang.Thread":
                if (argCount == 1) return "(Ljava/lang/Runnable;)V";
                break;
            // java.util
            case "java.util.ArrayList":
                if (argCount == 1) return "(Ljava/util/Collection;)V";
                break;
            case "java.util.HashMap":
                if (argCount == 1) return "(Ljava/util/Map;)V";
                break;
            case "java.util.Scanner":
                if (argCount == 1) return "(Ljava/io/InputStream;)V";
                break;
        }
        return null;
    }

    /**
     * 使用 CFR 反编译 class 文件
     */
    private String decompileClass(byte[] classBytes) {
        // 调用现有的反编译方法
        return decompileClassFile(classBytes, "");
    }

    public static String decompileClassFile(byte[] classBytes, String entryName) {
        return decompileClassFile(
                classBytes, entryName, Collections.<String, byte[]>emptyMap());
    }

    /** Escape hatch: -Daudit.decompile.legacy-cli=true restores the CLI path for one release. */
    private static boolean legacyDecompilerCli() {
        return Boolean.getBoolean("audit.decompile.legacy-cli");
    }

    public static String decompileClassFile(byte[] classBytes,
                                            String entryName,
                                            Map<String, byte[]> companionClasses) {
        return legacyDecompilerCli()
                ? decompileViaCli(classBytes, entryName, companionClasses)
                : decompileViaDriver(classBytes, entryName, companionClasses, null);
    }

    /**
     * TODO-140：带归档类查找的反编译。archiveClassLookup 形如 {@code a/b/C.class -> bytes}：
     * 命中即作为 CFR 类源供给（跨类引用完整解析，依赖库无需在后端 classpath 上）；
     * 未命中且非 JDK 前缀不再回退 Class.forName——NoClassDefFoundError（如
     * org/apache/http/client/HttpClient）逃逸导致整类失败的路径由此根治，
     * 交由 CFR 内建降级（头注释 Could not load + 尽力反编译）兜底。
     */
    public static String decompileClassFile(byte[] classBytes,
                                            String entryName,
                                            Map<String, byte[]> companionClasses,
                                            java.util.function.Function<String, byte[]> archiveClassLookup) {
        return legacyDecompilerCli()
                ? decompileViaCli(classBytes, entryName, companionClasses)
                : decompileViaDriver(classBytes, entryName, companionClasses, archiveClassLookup);
    }

    private static String decompileViaCli(byte[] classBytes,
                                          String entryName,
                                          Map<String, byte[]> companionClasses) {
        Path tempInputDir = null;
        Path tempOutputDir = null;
        try {
            if (classBytes == null || classBytes.length == 0) {
                return "// 反编译失败: class 字节码为空";
            }
            tempInputDir = Files.createTempDirectory("cfr-input");
            tempOutputDir = Files.createTempDirectory("cfr-output");

            String targetEntryName = normalizeDecompilerEntryName(entryName);
            if (companionClasses != null && !companionClasses.isEmpty()) {
                for (Map.Entry<String, byte[]> companion : companionClasses.entrySet()) {
                    if (companion.getValue() == null || companion.getValue().length == 0) {
                        continue;
                    }
                    String companionEntryName = normalizeDecompilerEntryName(companion.getKey());
                    if (targetEntryName.equals(companionEntryName)) {
                        continue;
                    }
                    writeDecompilerInput(tempInputDir, companionEntryName, companion.getValue());
                }
            }
            Path tempClassFile = writeDecompilerInput(tempInputDir, targetEntryName, classBytes);

            Main.main(new String[] {
                    tempClassFile.toString(),
                    "--outputdir", tempOutputDir.toString(),
                    "--silent", "false"
            });

            Path generatedJava = findGeneratedJavaFile(tempOutputDir, targetEntryName);
            if (generatedJava == null) {
                return "// 反编译成功，但没有输出结果";
            }
            return new String(Files.readAllBytes(generatedJava), StandardCharsets.UTF_8);
        } catch (Throwable e) {
            // Throwable（含 Error）：CFR 解析跨类引用时会 Class.forName 回退到本进程类路径，
            // 依赖类引用后端没有的库（httpclient 等）抛 NoClassDefFoundError——按单类失败降级，
            // 不得拖垮整次扫描
            return "// 反编译失败: " + e.getMessage();
        } finally {
            deleteDecompilerTempTree(tempInputDir);
            deleteDecompilerTempTree(tempOutputDir);
        }
    }

    /**
     * In-process CFR via CfrDriver: the same decompiler core as the CLI
     * entry, but output is collected from an in-memory sink - no output
     * directory tree, no file lookup, and no process-level exit risk from
     * Main.main.
     */
    private static String decompileViaDriver(byte[] classBytes,
                                             String entryName,
                                             Map<String, byte[]> companionClasses) {
        return decompileViaDriver(classBytes, entryName, companionClasses, null);
    }

    private static String decompileViaDriver(byte[] classBytes,
                                             String entryName,
                                             Map<String, byte[]> companionClasses,
                                             java.util.function.Function<String, byte[]> archiveClassLookup) {
        Path tempInputDir = null;
        try {
            if (classBytes == null || classBytes.length == 0) {
                return "// 反编译失败: class 字节码为空";
            }
            tempInputDir = Files.createTempDirectory("cfr-input");

            String targetEntryName = normalizeDecompilerEntryName(entryName);
            if (companionClasses != null && !companionClasses.isEmpty()) {
                for (Map.Entry<String, byte[]> companion : companionClasses.entrySet()) {
                    if (companion.getValue() == null || companion.getValue().length == 0) {
                        continue;
                    }
                    String companionEntryName = normalizeDecompilerEntryName(companion.getKey());
                    if (targetEntryName.equals(companionEntryName)) {
                        continue;
                    }
                    writeDecompilerInput(tempInputDir, companionEntryName, companion.getValue());
                }
            }
            Path tempClassFile = writeDecompilerInput(tempInputDir, targetEntryName, classBytes);

            final List<SinkReturns.Decompiled> outputs = new ArrayList<SinkReturns.Decompiled>();
            OutputSinkFactory sinkFactory = new OutputSinkFactory() {
                @Override
                public List<SinkClass> getSupportedSinks(SinkType sinkType,
                                                         Collection<SinkClass> available) {
                    return sinkType == SinkType.JAVA
                            ? Collections.singletonList(SinkClass.DECOMPILED)
                            : Collections.<SinkClass>emptyList();
                }

                @Override
                public <T> Sink<T> getSink(SinkType sinkType, SinkClass sinkClass) {
                    if (sinkType != SinkType.JAVA) {
                        return null;
                    }
                    @SuppressWarnings("unchecked")
                    Sink<T> sink = (Sink<T>) new Sink<SinkReturns.Decompiled>() {
                        @Override
                        public void write(SinkReturns.Decompiled decompiled) {
                            outputs.add(decompiled);
                        }
                    };
                    return sink;
                }
            };
            new CfrDriver.Builder()
                    .withOutputSink(sinkFactory)
                    // TODO-140：归档上下文类源取代默认源的 Class.forName 无防护回退
                    .withClassFileSource(new ArchiveContextClassFileSource(
                            tempInputDir, archiveClassLookup))
                    .build()
                    .analyse(Collections.singletonList(tempClassFile.toString()));

            SinkReturns.Decompiled selected = selectDecompiledOutput(outputs, targetEntryName);
            if (selected == null) {
                return "// 反编译成功，但没有输出结果";
            }
            return selected.getJava();
        } catch (Throwable e) {
            // Throwable（含 Error）：CFR 解析跨类方法引用时 Class.forName 回退到本进程类路径，
            // 依赖类引用后端没有的库（如 httpclient）抛 NoClassDefFoundError——按单类失败降级
            return "// 反编译失败: " + e.getMessage();
        } finally {
            deleteDecompilerTempTree(tempInputDir);
        }
    }

    /**
     * TODO-140：归档上下文 CFR 类源——取代默认源的 Class.forName 无防护回退。
     * 解析次序：temp 输入树（目标类+同伴类）→ 归档查找（a/b/C.class → bytes）
     * → JDK 前缀受控反射读取（Throwable 全捕获）。
     * 其余未命中抛 FileNotFoundException，交 CFR 内建降级（头注释 Could not load + 尽力反编译），
     * 不再让 NoClassDefFoundError 逃逸成「// 反编译失败」整类占位。
     */
    private static final class ArchiveContextClassFileSource
            implements org.benf.cfr.reader.api.ClassFileSource {
        private final Path tempInputDir;
        private final java.util.function.Function<String, byte[]> archiveClassLookup;

        ArchiveContextClassFileSource(Path tempInputDir,
                java.util.function.Function<String, byte[]> archiveClassLookup) {
            this.tempInputDir = tempInputDir;
            this.archiveClassLookup = archiveClassLookup;
        }

        @Override
        public void informAnalysisRelativePathDetail(String usePath, String spec) {
        }

        @Override
        public java.util.Collection<String> addJar(String jar) {
            return Collections.emptyList();
        }

        @Override
        public String getPossiblyRenamedPath(String path) {
            return path;
        }

        @Override
        public org.benf.cfr.reader.bytecode.analysis.parse.utils.Pair<byte[], String> getClassFileContent(
                String path) throws java.io.IOException {
            byte[] bytes = readFromTempTree(path);
            if (bytes == null && archiveClassLookup != null) {
                try {
                    bytes = archiveClassLookup.apply(normalizeClassResourcePath(path));
                } catch (RuntimeException e) {
                    bytes = null;
                }
            }
            if (bytes == null) {
                bytes = readFromRuntimeJdk(path);
            }
            if (bytes == null || bytes.length == 0) {
                // 未命中：交给 CFR 内建降级（Could not load 头注释 + 尽力反编译）
                throw new java.io.FileNotFoundException(path);
            }
            return org.benf.cfr.reader.bytecode.analysis.parse.utils.Pair.make(bytes, path);
        }

        /** temp 输入树读取（解析后必须仍在根内，防路径穿越）。 */
        private byte[] readFromTempTree(String path) throws java.io.IOException {
            if (tempInputDir == null || path == null || path.isEmpty()) {
                return null;
            }
            Path resolved = tempInputDir.resolve(path).normalize();
            if (!resolved.startsWith(tempInputDir) || !Files.isRegularFile(resolved)) {
                return null;
            }
            return Files.readAllBytes(resolved);
        }

        /** 多版本 jar 的版本化条目剥离前缀后再问归档（META-INF/versions/9/a/b/C.class → a/b/C.class）。 */
        private static String normalizeClassResourcePath(String path) {
            if (path != null && path.startsWith("META-INF/versions/")) {
                int slash = path.indexOf('/', "META-INF/versions/".length());
                if (slash > 0) {
                    return path.substring(slash + 1);
                }
            }
            return path;
        }

        /** JDK 前缀才允许运行时反射读取；Throwable 全捕获——Error 也不允许逃逸。 */
        private static byte[] readFromRuntimeJdk(String path) {
            if (path == null || !path.endsWith(".class")) {
                return null;
            }
            String dotted = path.substring(0, path.length() - ".class".length()).replace('/', '.');
            boolean jdkPrefix = dotted.startsWith("java.")
                    || dotted.startsWith("javax.")
                    || dotted.startsWith("jdk.")
                    || dotted.startsWith("sun.")
                    || dotted.startsWith("com.sun.");
            if (!jdkPrefix) {
                return null;
            }
            try {
                Class<?> cls = Class.forName(dotted);
                java.net.URL url = cls.getResource(path.substring(path.lastIndexOf('/') + 1));
                if (url == null) {
                    return null;
                }
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                try (java.io.InputStream is = url.openStream()) {
                    byte[] buf = new byte[8192];
                    for (int n; (n = is.read(buf)) >= 0; ) {
                        out.write(buf, 0, n);
                    }
                }
                return out.toByteArray();
            } catch (Throwable t) {
                return null;
            }
        }
    }

    /**
     * TODO-140：制品归档类上下文——CFR 归档查找委托（AutoCloseable 释放持有的 ZipFile）。
     * entryIndexLookup 非空（类名索引可用）：{@code a/b/C.class} → dotted → 索引条目
     * （平铺或 {@code 嵌套.jar!内部条目}）→ 字节；为空时退化直查：外层条目
     * （含 BOOT-INF/classes 等前缀）→ 逐个嵌套 jar 懒解析（预算内）。
     * 结果记忆化 + 类数/字节预算；线程不安全（单次反编译请求内使用）。
     */
    static final class ArchiveClassContext implements AutoCloseable {
        private static final int MAX_CLASSES = 512;
        private static final long MAX_NESTED_BYTES = 64L * 1024 * 1024;
        private static final String[] DIRECT_PREFIXES = {"", "BOOT-INF/classes/", "WEB-INF/classes/"};

        private final Path archivePath;
        private final java.util.function.Function<String, String> entryIndexLookup;
        private final Map<String, byte[]> memo = new HashMap<>();
        private final Map<String, Map<String, byte[]>> nestedJars = new HashMap<>();
        private final java.util.List<String> nestedJarNames = new ArrayList<>();
        private int nestedCursor;
        private long nestedBytesLoaded;
        private java.util.zip.ZipFile zip;
        private boolean zipOpenFailed;

        ArchiveClassContext(Path archivePath,
                java.util.function.Function<String, String> entryIndexLookup) {
            this.archivePath = archivePath;
            this.entryIndexLookup = entryIndexLookup;
        }

        /** a/b/C.class → 字节；未命中/超预算返回 null。 */
        byte[] classBytes(String classResourcePath) {
            if (classResourcePath == null || !classResourcePath.endsWith(".class")) {
                return null;
            }
            String path = normalizeVersionedPath(classResourcePath);
            byte[] hit = memo.get(path);
            if (hit != null) {
                return hit;
            }
            if (memo.size() >= MAX_CLASSES) {
                return null;
            }
            byte[] bytes = null;
            if (entryIndexLookup != null) {
                String indexed = null;
                try {
                    indexed = entryIndexLookup.apply(toDotted(path));
                } catch (RuntimeException ignored) {
                    indexed = null;
                }
                if (indexed != null && !indexed.isEmpty()) {
                    bytes = readIndexedEntry(indexed);
                }
            }
            if (bytes == null) {
                bytes = readDirect(path);
            }
            if (bytes != null && bytes.length > 0) {
                memo.put(path, bytes);
                return bytes;
            }
            return null;
        }

        /** 索引条目读取：含 '!' 为嵌套（嵌套.jar!内部条目），否则平铺条目。 */
        private byte[] readIndexedEntry(String indexedEntry) {
            int bang = indexedEntry.indexOf('!');
            if (bang <= 0 || bang >= indexedEntry.length() - 1) {
                return readZipEntry(indexedEntry);
            }
            String nestedJarName = indexedEntry.substring(0, bang);
            String classEntry = indexedEntry.substring(bang + 1);
            Map<String, byte[]> nested = loadNestedJar(nestedJarName);
            return nested != null ? nested.get(classEntry) : null;
        }

        /** 平铺直查：外层条目（常见 classes 前缀逐一尝试）→ 嵌套 jar 懒扫描。 */
        private byte[] readDirect(String path) {
            java.util.zip.ZipFile z = zip();
            if (z == null) {
                return null;
            }
            for (String prefix : DIRECT_PREFIXES) {
                byte[] hit = readZipEntry(prefix + path);
                if (hit != null) {
                    return hit;
                }
            }
            return scanNestedJars(path);
        }

        /** 逐个懒解析嵌套 jar 直至命中；已解析的按名记忆化。 */
        private byte[] scanNestedJars(String path) {
            java.util.zip.ZipFile z = zip();
            if (z == null) {
                return null;
            }
            if (nestedJarNames.isEmpty()) {
                java.util.Enumeration<? extends java.util.zip.ZipEntry> entries = z.entries();
                while (entries.hasMoreElements()) {
                    String name = entries.nextElement().getName();
                    if (name.endsWith(".jar") || name.endsWith(".war")) {
                        nestedJarNames.add(name);
                    }
                }
            }
            while (nestedCursor < nestedJarNames.size()) {
                String name = nestedJarNames.get(nestedCursor++);
                Map<String, byte[]> nested = loadNestedJar(name);
                if (nested != null) {
                    byte[] hit = nested.get(path);
                    if (hit != null) {
                        return hit;
                    }
                }
                if (nestedBytesLoaded >= MAX_NESTED_BYTES) {
                    return null;
                }
            }
            return null;
        }

        /** 嵌套 jar 整包读入并解析为 类条目 → 字节（预算护栏，超限返回 null）。 */
        private Map<String, byte[]> loadNestedJar(String nestedJarName) {
            Map<String, byte[]> cached = nestedJars.get(nestedJarName);
            if (cached != null) {
                return cached;
            }
            java.util.zip.ZipFile z = zip();
            if (z == null) {
                return null;
            }
            try {
                java.util.zip.ZipEntry entry = z.getEntry(nestedJarName);
                if (entry == null || entry.isDirectory()) {
                    nestedJars.put(nestedJarName, Collections.emptyMap());
                    return Collections.emptyMap();
                }
                byte[] jarBytes;
                try (java.io.InputStream is = z.getInputStream(entry)) {
                    java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                    byte[] buf = new byte[8192];
                    for (int n; (n = is.read(buf)) >= 0; ) {
                        out.write(buf, 0, n);
                    }
                    jarBytes = out.toByteArray();
                }
                if (nestedBytesLoaded + jarBytes.length > MAX_NESTED_BYTES) {
                    nestedJars.put(nestedJarName, Collections.emptyMap());
                    return Collections.emptyMap();
                }
                nestedBytesLoaded += jarBytes.length;
                Map<String, byte[]> classes = new HashMap<>();
                try (java.util.zip.ZipInputStream zis =
                        new java.util.zip.ZipInputStream(new java.io.ByteArrayInputStream(jarBytes))) {
                    for (java.util.zip.ZipEntry e; (e = zis.getNextEntry()) != null; ) {
                        if (e.isDirectory() || !e.getName().endsWith(".class")) {
                            continue;
                        }
                        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                        byte[] buf = new byte[8192];
                        for (int n; (n = zis.read(buf)) >= 0; ) {
                            out.write(buf, 0, n);
                        }
                        classes.put(e.getName(), out.toByteArray());
                    }
                }
                nestedJars.put(nestedJarName, classes);
                return classes;
            } catch (java.io.IOException e) {
                nestedJars.put(nestedJarName, Collections.emptyMap());
                return Collections.emptyMap();
            }
        }

        private byte[] readZipEntry(String entryName) {
            java.util.zip.ZipFile z = zip();
            if (z == null) {
                return null;
            }
            try {
                java.util.zip.ZipEntry entry = z.getEntry(entryName);
                if (entry == null || entry.isDirectory()) {
                    return null;
                }
                try (java.io.InputStream is = z.getInputStream(entry)) {
                    java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                    byte[] buf = new byte[8192];
                    for (int n; (n = is.read(buf)) >= 0; ) {
                        out.write(buf, 0, n);
                    }
                    return out.toByteArray();
                }
            } catch (java.io.IOException e) {
                return null;
            }
        }

        private java.util.zip.ZipFile zip() {
            if (zip != null || zipOpenFailed) {
                return zip;
            }
            try {
                zip = new java.util.zip.ZipFile(archivePath.toFile());
            } catch (java.io.IOException e) {
                zipOpenFailed = true;
            }
            return zip;
        }

        private static String normalizeVersionedPath(String path) {
            if (path.startsWith("META-INF/versions/")) {
                int slash = path.indexOf('/', "META-INF/versions/".length());
                if (slash > 0) {
                    return path.substring(slash + 1);
                }
            }
            return path;
        }

        private static String toDotted(String classResourcePath) {
            return classResourcePath
                    .substring(0, classResourcePath.length() - ".class".length())
                    .replace('/', '.');
        }

        @Override
        public void close() {
            if (zip != null) {
                try {
                    zip.close();
                } catch (java.io.IOException ignored) {
                }
                zip = null;
            }
        }
    }

    /**
     * Mirror of {@link #findGeneratedJavaFile}'s pick order, in class-name
     * space: exact package+class, then simple class name, then the outer
     * class name, then the first emitted output.
     */
    private static SinkReturns.Decompiled selectDecompiledOutput(
            List<SinkReturns.Decompiled> outputs, String targetEntryName) {
        if (outputs.isEmpty()) {
            return null;
        }
        String expectedPath = targetEntryName.substring(
                0, targetEntryName.length() - ".class".length());
        int slash = expectedPath.lastIndexOf('/');
        String expectedPackage = slash < 0 ? "" : expectedPath.substring(0, slash).replace('/', '.');
        String expectedClassName = expectedPath.substring(slash + 1);
        for (SinkReturns.Decompiled output : outputs) {
            if (expectedPackage.equals(nullToEmpty(output.getPackageName()))
                    && expectedClassName.equals(output.getClassName())) {
                return output;
            }
        }
        for (SinkReturns.Decompiled output : outputs) {
            if (expectedClassName.equals(output.getClassName())) {
                return output;
            }
        }
        String outerClassName = expectedClassName.contains("$")
                ? expectedClassName.substring(0, expectedClassName.indexOf('$'))
                : expectedClassName;
        for (SinkReturns.Decompiled output : outputs) {
            if (outerClassName.equals(output.getClassName())) {
                return output;
            }
        }
        return outputs.get(0);
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }

    private static String normalizeDecompilerEntryName(String entryName) {
        String normalized = ArchiveEntryUtils.normalizeEntryPath(entryName);
        int nestedSeparator = normalized.lastIndexOf('!');
        if (nestedSeparator >= 0) {
            normalized = normalized.substring(nestedSeparator + 1);
            // The "!/" separator leaves a leading slash that would turn the
            // temp-input resolve into an absolute path outside the input root.
            while (normalized.startsWith("/")) {
                normalized = normalized.substring(1);
            }
        }
        if (normalized.isEmpty()) {
            return "DecompiledClass.class";
        }
        if (!normalized.endsWith(".class")) {
            normalized = normalized.indexOf('/') >= 0
                    ? normalized + ".class"
                    : normalized.replace('.', '/') + ".class";
        }
        return normalized;
    }

    private static Path writeDecompilerInput(Path inputRoot, String entryName, byte[] bytes)
            throws IOException {
        Path output = inputRoot.resolve(entryName).normalize();
        if (!output.startsWith(inputRoot) || !entryName.endsWith(".class")) {
            throw new IOException("invalid class entry path: " + entryName);
        }
        Path parent = output.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.write(output, bytes);
        return output;
    }

    private static Path findGeneratedJavaFile(Path outputRoot, String targetEntryName)
            throws IOException {
        String expectedPath = targetEntryName.substring(
                0, targetEntryName.length() - ".class".length()) + ".java";
        Path exact = outputRoot.resolve(expectedPath).normalize();
        if (exact.startsWith(outputRoot) && Files.isRegularFile(exact)) {
            return exact;
        }

        String targetFileName = Paths.get(targetEntryName).getFileName().toString();
        String targetSimpleName = targetFileName.substring(
                0, targetFileName.length() - ".class".length());
        String outerSimpleName = targetSimpleName.contains("$")
                ? targetSimpleName.substring(0, targetSimpleName.indexOf('$'))
                : targetSimpleName;
        List<Path> generated = new ArrayList<Path>();
        try (java.util.stream.Stream<Path> paths = Files.walk(outputRoot)) {
            paths.filter(Files::isRegularFile)
                    .filter(path -> path.toString().endsWith(".java"))
                    .forEach(generated::add);
        }
        Collections.sort(generated);
        for (Path candidate : generated) {
            if (candidate.getFileName().toString().equals(targetSimpleName + ".java")) {
                return candidate;
            }
        }
        for (Path candidate : generated) {
            if (candidate.getFileName().toString().equals(outerSimpleName + ".java")) {
                return candidate;
            }
        }
        return generated.isEmpty() ? null : generated.get(0);
    }

    private static void deleteDecompilerTempTree(Path root) {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (java.util.stream.Stream<Path> paths = Files.walk(root)) {
            paths.sorted(Collections.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException e) {
                    log.warn("清理反编译临时目录失败: {}", path, e);
                }
            });
        } catch (IOException e) {
            log.warn("遍历反编译临时目录失败: {}", root, e);
        }
    }
}
