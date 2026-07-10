package com.audit.controller;

import com.audit.model.File;
import com.audit.service.FileService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.ContentDisposition;
import com.audit.util.SecurityUtils;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import com.audit.model.User;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/files")
public class FileController {
    private static final Logger logger = LoggerFactory.getLogger(FileController.class);

    @Autowired
    private FileService fileService;

    // 获取当前用户的文件列表
    @GetMapping
    public ResponseEntity<List<File>> getUserFiles() {
        logger.info("Getting files for current user");

        User user = SecurityUtils.getCurrentUser();
        List<File> files = fileService.getUserFiles(user);
        logger.info("Found {} files for user: {}", files.size(), user.getUsername());

        return new ResponseEntity<>(files, HttpStatus.OK);
    }

    // 下载文件
    @GetMapping("/{id}")
    public ResponseEntity<byte[]> downloadFile(@PathVariable Long id) {
        logger.info("Downloading file with ID: {}", id);

        try {
            // 获取文件信息
            File file = fileService.getFileById(id);
            if (file == null) {
                logger.error("File not found with ID: {}", id);
                return new ResponseEntity<>(HttpStatus.NOT_FOUND);
            }

            User user = SecurityUtils.getCurrentUser();
            if (!file.getUser().getId().equals(user.getId())) {
                logger.error("User {} does not have access to file {}", user.getUsername(), id);
                return new ResponseEntity<>(HttpStatus.FORBIDDEN);
            }

            // 读取文件内容
            Path filePath = Paths.get(file.getFilePath());
            byte[] fileContent = Files.readAllBytes(filePath);

            // 设置响应头
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_OCTET_STREAM);
            ContentDisposition contentDisposition = ContentDisposition.builder("attachment")
                    .filename(file.getFileName(), StandardCharsets.UTF_8)
                    .build();
            headers.setContentDisposition(contentDisposition);
            headers.setContentLength(fileContent.length);

            logger.info("File {} downloaded successfully", file.getFileName());
            return new ResponseEntity<>(fileContent, headers, HttpStatus.OK);
        } catch (IOException e) {
            logger.error("Error downloading file: {}", e.getMessage());
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    // 删除文件
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteFile(@PathVariable Long id) {
        logger.info("Deleting file with ID: {}", id);

        try {
            // 获取文件信息
            File file = fileService.getFileById(id);
            if (file == null) {
                logger.error("File not found with ID: {}", id);
                return new ResponseEntity<>(HttpStatus.NOT_FOUND);
            }

            User user = SecurityUtils.getCurrentUser();
            if (!file.getUser().getId().equals(user.getId())) {
                logger.error("User {} does not have access to file {}", user.getUsername(), id);
                return new ResponseEntity<>(HttpStatus.FORBIDDEN);
            }

            // 删除文件
            fileService.deleteFile(id);
            logger.info("File {} deleted successfully", file.getFileName());
            return new ResponseEntity<>(HttpStatus.NO_CONTENT);
        } catch (IOException e) {
            logger.error("Error deleting file: {}", e.getMessage());
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    /**
     * 上传图片接口（供漏洞编辑弹窗中的 Markdown 编辑器使用）
     * POST /api/files/upload
     * 返回 JSON: { "url": "/api/files/image/{uuid-filename}" }
     */
    @PostMapping("/upload")
    public ResponseEntity<Map<String, String>> uploadImage(
            @RequestParam("file") MultipartFile file) {
        logger.info("Uploading image: {}", file.getOriginalFilename());

        if (file.isEmpty()) {
            logger.error("Uploaded file is empty");
            return new ResponseEntity<>(HttpStatus.BAD_REQUEST);
        }

        try {
            // 获取原始文件名和扩展名
            String originalFilename = file.getOriginalFilename();
            String extension = "";
            if (originalFilename != null && originalFilename.contains(".")) {
                extension = originalFilename.substring(originalFilename.lastIndexOf("."));
            }

            // 使用 UUID 生成唯一文件名，避免冲突
            String uuidFilename = UUID.randomUUID().toString() + extension;

            // 保存到 uploads/ 根目录
            Path uploadDir = Paths.get("uploads");
            if (!Files.exists(uploadDir)) {
                Files.createDirectories(uploadDir);
            }

            Path filePath = uploadDir.resolve(uuidFilename);
            Files.write(filePath, file.getBytes());
            logger.info("Image saved to: {}", filePath);

            // 返回可供浏览器内联访问的 URL
            Map<String, String> result = new HashMap<>();
            result.put("url", "/api/files/image/" + uuidFilename);
            return new ResponseEntity<>(result, HttpStatus.OK);
        } catch (IOException e) {
            logger.error("Error uploading image: {}", e.getMessage());
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    /**
     * 图片内联查看接口（供 Markdown 编辑器中的 img 标签直接引用）
     * GET /api/files/image/{filename}
     * 以 inline 方式返回图片内容，让浏览器直接渲染
     */
    @GetMapping("/image/{filename}")
    public ResponseEntity<byte[]> viewImage(@PathVariable String filename) {
        logger.info("Viewing image: {}", filename);

        // 安全校验：禁止路径穿越攻击
        if (filename.contains("..") || filename.contains("/") || filename.contains("\\")) {
            logger.warn("Suspicious filename detected: {}", filename);
            return new ResponseEntity<>(HttpStatus.BAD_REQUEST);
        }

        try {
            Path filePath = Paths.get("uploads").resolve(filename).normalize();

            if (!Files.exists(filePath)) {
                logger.error("Image not found: {}", filename);
                return new ResponseEntity<>(HttpStatus.NOT_FOUND);
            }

            byte[] imageContent = Files.readAllBytes(filePath);

            // 根据扩展名确定 Content-Type
            String lowerName = filename.toLowerCase();
            MediaType mediaType;
            if (lowerName.endsWith(".png")) {
                mediaType = MediaType.IMAGE_PNG;
            } else if (lowerName.endsWith(".gif")) {
                mediaType = MediaType.IMAGE_GIF;
            } else if (lowerName.endsWith(".svg")) {
                mediaType = MediaType.valueOf("image/svg+xml");
            } else if (lowerName.endsWith(".webp")) {
                mediaType = MediaType.valueOf("image/webp");
            } else {
                // jpg / jpeg / 其他默认
                mediaType = MediaType.IMAGE_JPEG;
            }

            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(mediaType);
            // 使用 inline 让浏览器直接显示而不是下载
            headers.setContentDisposition(
                    ContentDisposition.builder("inline").filename(filename, StandardCharsets.UTF_8).build());
            headers.setContentLength(imageContent.length);

            logger.info("Image {} served successfully", filename);
            return new ResponseEntity<>(imageContent, headers, HttpStatus.OK);
        } catch (IOException e) {
            logger.error("Error reading image: {}", e.getMessage());
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }
}
