package com.audit.controller;

import com.audit.exception.ApiErrorCode;
import com.audit.exception.ApiErrorResponse;
import com.audit.model.File;
import com.audit.service.FileService;
import org.springframework.beans.factory.annotation.Value;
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

import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.charset.StandardCharsets;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/files")
public class FileController {
    private static final Logger logger = LoggerFactory.getLogger(FileController.class);
    private static final Pattern IMAGE_FILENAME_PATTERN = Pattern.compile(
            "^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\\.(png|jpg|jpeg|gif)$");
    private static final Set<String> ALLOWED_CONTENT_TYPES = Arrays.stream(new String[]{
            MediaType.IMAGE_PNG_VALUE,
            MediaType.IMAGE_JPEG_VALUE,
            MediaType.IMAGE_GIF_VALUE
    }).collect(Collectors.toSet());

    @Autowired
    private FileService fileService;

    @Value("${upload.folder:./uploads}")
    private String uploadFolder;

    @Value("${upload.image.max-size-bytes:5242880}")
    private long maxImageSizeBytes;

    @Value("${upload.image.max-pixels:40000000}")
    private long maxImagePixels;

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
    public ResponseEntity<?> deleteFile(@PathVariable Long id) {
        logger.info("Deleting file with ID: {}", id);

        try {
            // 获取文件信息
            File file = fileService.getFileById(id);
            if (file == null) {
                logger.error("File not found with ID: {}", id);
                return ResponseEntity.status(HttpStatus.NOT_FOUND).body(ApiErrorResponse.of(ApiErrorCode.NOT_FOUND, null));
            }

            User user = SecurityUtils.getCurrentUser();
            if (!file.getUser().getId().equals(user.getId())) {
                logger.error("User {} does not have access to file {}", user.getUsername(), id);
                return ResponseEntity.status(HttpStatus.FORBIDDEN).body(ApiErrorResponse.of(ApiErrorCode.FORBIDDEN, null));
            }

            // 删除文件
            fileService.deleteFile(id);
            logger.info("File {} deleted successfully", file.getFileName());
            return new ResponseEntity<>(HttpStatus.NO_CONTENT);
        } catch (IOException e) {
            logger.error("Error deleting file: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(ApiErrorResponse.of(ApiErrorCode.INTERNAL_ERROR, null));
        }
    }

    /**
     * 上传图片接口（供漏洞编辑弹窗中的 Markdown 编辑器使用）
     * POST /api/files/upload
     * 返回 JSON: { "id": 1, "url": "/api/files/image/{uuid-filename}", ... }
     */
    @PostMapping("/upload")
    public ResponseEntity<Map<String, Object>> uploadImage(
            @RequestParam("file") MultipartFile file) {
        logger.info("Uploading image: {}", file.getOriginalFilename());

        if (file.isEmpty()) {
            logger.error("Uploaded file is empty");
            return ResponseEntity.badRequest().body(ApiErrorResponse.of(ApiErrorCode.VALIDATION_FAILED, null));
        }
        if (file.getSize() > maxImageSizeBytes) {
            logger.warn("Uploaded image exceeds size limit: {} bytes", file.getSize());
            return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE).body(ApiErrorResponse.of(ApiErrorCode.PAYLOAD_TOO_LARGE, null));
        }
        if (file.getContentType() != null && !ALLOWED_CONTENT_TYPES.contains(file.getContentType())) {
            logger.warn("Rejected image content type: {}", file.getContentType());
            return ResponseEntity.status(HttpStatus.UNSUPPORTED_MEDIA_TYPE).body(ApiErrorResponse.of(ApiErrorCode.UNSUPPORTED_MEDIA_TYPE, null));
        }

        try {
            byte[] imageContent = file.getBytes();
            String extension = validateAndResolveImageExtension(imageContent);

            // 使用 UUID 生成唯一文件名，避免冲突
            String uuidFilename = UUID.randomUUID().toString() + "." + extension;

            Path uploadDir = resolveUploadDirectory();
            if (!Files.exists(uploadDir)) {
                Files.createDirectories(uploadDir);
            }

            Path filePath = uploadDir.resolve(uuidFilename).normalize();
            if (!filePath.startsWith(uploadDir)) {
                return ResponseEntity.badRequest().body(ApiErrorResponse.of(ApiErrorCode.VALIDATION_FAILED, null));
            }
            Files.write(filePath, imageContent, StandardOpenOption.CREATE_NEW);
            logger.info("Image saved to: {}", filePath);

            User user = SecurityUtils.getCurrentUser();
            String displayName = sanitizeDisplayName(file.getOriginalFilename(), uuidFilename);
            String mediaType = resolveMediaType(extension);
            File savedFile = fileService.registerStoredFile(
                    displayName, filePath, imageContent.length, mediaType, user);

            // 返回可供浏览器内联访问的 URL及关联评论所需的文件 ID
            Map<String, Object> result = new HashMap<>();
            result.put("id", savedFile.getId());
            result.put("url", "/api/files/image/" + uuidFilename);
            result.put("fileName", savedFile.getFileName());
            result.put("fileSize", savedFile.getFileSize());
            result.put("fileType", savedFile.getFileType());
            return new ResponseEntity<>(result, HttpStatus.OK);
        } catch (IllegalArgumentException e) {
            logger.warn("Rejected uploaded image: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.UNSUPPORTED_MEDIA_TYPE).body(ApiErrorResponse.of(ApiErrorCode.UNSUPPORTED_MEDIA_TYPE, null));
        } catch (IOException e) {
            logger.error("Error uploading image: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(ApiErrorResponse.of(ApiErrorCode.INTERNAL_ERROR, null));
        }
    }

    /**
     * 图片内联查看接口（供 Markdown 编辑器中的 img 标签直接引用）
     * GET /api/files/image/{filename}?access_token=...
     * 需登录：Authorization Bearer 或 query access_token（img 无法带 Header）
     */
    @GetMapping("/image/{filename}")
    public ResponseEntity<byte[]> viewImage(@PathVariable String filename) {
        logger.info("Viewing image: {}", filename);

        String normalizedFilename = filename.toLowerCase(Locale.ROOT);
        if (!IMAGE_FILENAME_PATTERN.matcher(normalizedFilename).matches()) {
            logger.warn("Suspicious filename detected: {}", filename);
            return new ResponseEntity<>(HttpStatus.BAD_REQUEST);
        }

        try {
            Path uploadDir = resolveUploadDirectory();
            MediaType mediaType;
            if (normalizedFilename.endsWith(".png")) {
                mediaType = MediaType.IMAGE_PNG;
            } else if (normalizedFilename.endsWith(".gif")) {
                mediaType = MediaType.IMAGE_GIF;
            } else {
                mediaType = MediaType.IMAGE_JPEG;
            }

            // Disk may keep the original casing from older uploads; try exact then lowercase.
            Path filePath = uploadDir.resolve(filename).normalize();
            if (!filePath.startsWith(uploadDir)) {
                return new ResponseEntity<>(HttpStatus.BAD_REQUEST);
            }
            if (!Files.isRegularFile(filePath)) {
                filePath = uploadDir.resolve(normalizedFilename).normalize();
                if (!filePath.startsWith(uploadDir) || !Files.isRegularFile(filePath)) {
                    logger.error("Image not found: {}", filename);
                    return new ResponseEntity<>(HttpStatus.NOT_FOUND);
                }
            }

            byte[] imageContent = Files.readAllBytes(filePath);

            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(mediaType);
            // 使用 inline 让浏览器直接显示而不是下载
            headers.setContentDisposition(
                    ContentDisposition.builder("inline").filename(normalizedFilename, StandardCharsets.UTF_8).build());
            headers.setContentLength(imageContent.length);
            headers.set("X-Content-Type-Options", "nosniff");
            headers.set("Content-Security-Policy", "default-src 'none'; sandbox");

            logger.info("Image {} served successfully", filename);
            return new ResponseEntity<>(imageContent, headers, HttpStatus.OK);
        } catch (IOException e) {
            logger.error("Error reading image: {}", e.getMessage());
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    private Path resolveUploadDirectory() {
        return Paths.get(uploadFolder).toAbsolutePath().normalize();
    }

    private String sanitizeDisplayName(String originalFilename, String fallback) {
        if (originalFilename == null || originalFilename.trim().isEmpty()) {
            return fallback;
        }
        String fileName = Paths.get(originalFilename).getFileName().toString();
        String sanitized = fileName.replaceAll("[\\\\/:*?\"<>|]", "_").trim();
        return sanitized.isEmpty() ? fallback : sanitized;
    }

    private String resolveMediaType(String extension) {
        if ("png".equals(extension)) {
            return MediaType.IMAGE_PNG_VALUE;
        }
        if ("gif".equals(extension)) {
            return MediaType.IMAGE_GIF_VALUE;
        }
        return MediaType.IMAGE_JPEG_VALUE;
    }

    private String validateAndResolveImageExtension(byte[] imageContent) throws IOException {
        try (ByteArrayInputStream input = new ByteArrayInputStream(imageContent);
             ImageInputStream imageInput = ImageIO.createImageInputStream(input)) {
            if (imageInput == null) {
                throw new IllegalArgumentException("Invalid image data");
            }
            Iterator<ImageReader> readers = ImageIO.getImageReaders(imageInput);
            if (!readers.hasNext()) {
                throw new IllegalArgumentException("Unsupported image format");
            }

            ImageReader reader = readers.next();
            try {
                reader.setInput(imageInput, true, true);
                String format = reader.getFormatName().toLowerCase(Locale.ROOT);
                int width = reader.getWidth(0);
                int height = reader.getHeight(0);
                if (width <= 0 || height <= 0 || (long) width * height > maxImagePixels) {
                    throw new IllegalArgumentException("Image dimensions exceed limit");
                }
                if ("jpeg".equals(format) || "jpg".equals(format)) {
                    return "jpg";
                }
                if ("png".equals(format) || "gif".equals(format)) {
                    return format;
                }
                throw new IllegalArgumentException("Unsupported image format");
            } finally {
                reader.dispose();
            }
        }
    }
}
