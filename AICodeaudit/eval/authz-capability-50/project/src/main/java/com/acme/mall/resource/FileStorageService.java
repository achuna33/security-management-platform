package com.acme.mall.resource;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

/**
 * 文件落盘与读取。
 */
@Service
public class FileStorageService {

    private static final Logger log = LoggerFactory.getLogger(FileStorageService.class);

    private static final Set<String> ALLOWED_EXTENSIONS = new HashSet<String>(Arrays.asList(
            "png", "jpg", "jpeg", "gif", "webp", "pdf", "txt", "csv"));

    private final Path baseDir;
    private final FileMapper fileMapper;

    public FileStorageService(@Value("${mall.storage.base-dir}") String baseDir, FileMapper fileMapper) {
        this.baseDir = Paths.get(baseDir);
        this.fileMapper = fileMapper;
    }

    /**
     * 保存上传文件：按场景目录与随机名落盘并登记归属。
     */
    public FileObject save(Long ownerUid, String scene, String fileName, String contentType, byte[] bytes) {
        String fileKey = sceneDirOf(scene) + "/" + UUID.randomUUID().toString().replace("-", "")
                + extensionOf(fileName);
        Path target = baseDir.resolve(fileKey);
        try {
            Files.createDirectories(target.getParent());
            Files.write(target, bytes);
        } catch (IOException ex) {
            throw new BizException(ErrorCode.SYSTEM_ERROR, "文件保存失败");
        }
        FileObject fileObject = new FileObject();
        fileObject.setFileKey(fileKey);
        fileObject.setFileName(fileName);
        fileObject.setContentType(contentType);
        fileObject.setSizeBytes((long) bytes.length);
        fileObject.setOwnerUid(ownerUid);
        fileObject.setScene(scene);
        fileMapper.insert(fileObject);
        log.info("file stored, key={}, owner={}", fileKey, ownerUid);
        return fileObject;
    }

    /** 场景目录名来自请求参数：只接受字母、数字、下划线与短横线，其余按参数错误处理。 */
    private static String sceneDirOf(String scene) {
        if (scene == null || !scene.matches("[A-Za-z0-9_-]{1,32}")) {
            throw new BizException(ErrorCode.PARAM_INVALID, "文件场景不合法");
        }
        return scene;
    }

    /** 存储文件名只保留白名单扩展名；原始文件名仅登记在 file_object 表用于回显。 */
    private static String extensionOf(String fileName) {
        if (fileName == null) {
            return "";
        }
        int dot = fileName.lastIndexOf('.');
        if (dot < 0 || dot == fileName.length() - 1) {
            return "";
        }
        String ext = fileName.substring(dot + 1).toLowerCase(Locale.ROOT);
        return ALLOWED_EXTENSIONS.contains(ext) ? "." + ext : "";
    }

    /**
     * 打开文件：按登记的 fileKey 定位存储路径。
     */
    public FileDownload open(String fileKey) {
        FileObject record = fileMapper.findByKey(fileKey);
        if (record == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "文件不存在");
        }
        Path path = baseDir.resolve(fileKey);
        if (!Files.exists(path)) {
            throw new BizException(ErrorCode.NOT_FOUND, "文件已清理");
        }
        return new FileDownload(record.getFileName(), record.getContentType(), path);
    }

    /**
     * 下载视图。
     */
    public static class FileDownload {

        private final String fileName;
        private final String contentType;
        private final Path path;

        public FileDownload(String fileName, String contentType, Path path) {
            this.fileName = fileName;
            this.contentType = contentType;
            this.path = path;
        }

        public String getFileName() {
            return fileName;
        }

        public String getContentType() {
            return contentType;
        }

        public Path getPath() {
            return path;
        }

        public void writeTo(OutputStream out) {
            try {
                Files.copy(path, out);
            } catch (IOException ex) {
                throw new BizException(ErrorCode.SYSTEM_ERROR, "文件读取失败");
            }
        }
    }
}
