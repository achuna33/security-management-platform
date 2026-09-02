package com.audit.service;

import com.audit.model.File;
import com.audit.model.User;
import com.audit.repository.FileRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

@Service
public class FileService {
    private static final Logger logger = LoggerFactory.getLogger(FileService.class);

    @Autowired
    private FileRepository fileRepository;

    // 文件存储根目录
    private final String ROOT_UPLOAD_DIR = "uploads";

    // 保存文件到用户个人文件夹（不带系统名称）
    public File saveFile(String fileName, byte[] fileContent, User user) throws IOException {
        return saveFile(fileName, fileContent, user, null);
    }

    // 保存文件到用户个人文件夹（带系统名称，用于报告分组）
    public File saveFile(String fileName, byte[] fileContent, User user, String systemName) throws IOException {
        logger.info("Saving file: {} for user: {}, systemName: {}", fileName, user.getUsername(), systemName);

        // 创建用户个人文件夹路径
        Path userDir = Paths.get(ROOT_UPLOAD_DIR, "users", user.getUsername());

        // 确保文件夹存在
        if (!Files.exists(userDir)) {
            Files.createDirectories(userDir);
            logger.debug("Created user directory: {}", userDir);
        }

        // 生成文件路径
        Path filePath = userDir.resolve(fileName);

        // 保存文件内容
        Files.write(filePath, fileContent);
        logger.debug("File saved to: {}", filePath);

        // 创建文件记录
        File file = new File();
        file.setFileName(fileName);
        file.setFilePath(filePath.toString());
        file.setFileSize((long) fileContent.length);
        file.setFileType(getFileType(fileName));
        file.setSystemName(systemName);
        file.setUser(user);

        // 保存到数据库
        File savedFile = fileRepository.save(file);
        logger.info("File saved to database with ID: {}", savedFile.getId());

        return savedFile;
    }

    public File registerStoredFile(
            String fileName,
            Path filePath,
            long fileSize,
            String fileType,
            User user) {
        File file = new File();
        file.setFileName(fileName);
        file.setFilePath(filePath.toAbsolutePath().normalize().toString());
        file.setFileSize(fileSize);
        file.setFileType(fileType);
        file.setUser(user);
        return fileRepository.save(file);
    }

    // 获取用户的所有文件
    public List<File> getUserFiles(User user) {
        logger.info("Getting files for user: {}", user.getUsername());
        return fileRepository.findByUser(user);
    }

    // 获取用户的所有文件（通过用户ID）
    public List<File> getUserFiles(Long userId) {
        logger.info("Getting files for user ID: {}", userId);
        return fileRepository.findByUserId(userId);
    }

    // 根据ID获取文件
    public File getFileById(Long id) {
        logger.info("Getting file by ID: {}", id);
        return fileRepository.findById(id).orElse(null);
    }

    // 删除文件
    public void deleteFile(Long id) throws IOException {
        logger.info("Deleting file with ID: {}", id);

        File file = fileRepository.findById(id).orElse(null);
        if (file != null) {
            // 删除物理文件
            Path filePath = Paths.get(file.getFilePath());
            if (Files.exists(filePath)) {
                Files.delete(filePath);
                logger.debug("Deleted physical file: {}", filePath);
            }

            // 删除数据库记录
            fileRepository.delete(file);
            logger.info("File deleted from database");
        }
    }

    // 根据文件扩展名获取文件类型
    private String getFileType(String fileName) {
        int lastDotIndex = fileName.lastIndexOf('.');
        if (lastDotIndex > 0) {
            return fileName.substring(lastDotIndex + 1).toLowerCase();
        }
        return "unknown";
    }
}
