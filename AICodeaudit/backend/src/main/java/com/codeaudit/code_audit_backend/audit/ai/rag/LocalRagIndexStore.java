package com.codeaudit.code_audit_backend.audit.ai.rag;

import com.alibaba.fastjson2.JSON;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

@Component
public class LocalRagIndexStore {

    @Value("${uploadFilePath:${user.dir}/uploads/}")
    private String uploadFilePath;

    public Path indexPath(Long projectId) {
        return Paths.get(uploadFilePath, "rag", String.valueOf(projectId), "index.json");
    }

    public LocalRagIndex load(Long projectId) {
        Path path = indexPath(projectId);
        if (!Files.isRegularFile(path)) {
            return null;
        }
        try {
            byte[] bytes = Files.readAllBytes(path);
            return JSON.parseObject(new String(bytes, StandardCharsets.UTF_8), LocalRagIndex.class);
        } catch (IOException e) {
            return null;
        }
    }

    public void save(LocalRagIndex index) throws IOException {
        if (index == null || index.getProjectId() == null) {
            return;
        }
        Path path = indexPath(index.getProjectId());
        Files.createDirectories(path.getParent());
        byte[] bytes = JSON.toJSONString(index).getBytes(StandardCharsets.UTF_8);
        Files.write(path, bytes);
    }

    public boolean delete(Long projectId) {
        Path path = indexPath(projectId);
        try {
            boolean gone = Files.deleteIfExists(path);
            Path dir = path.getParent();
            if (dir != null && Files.isDirectory(dir)) {
                try {
                    Files.delete(dir);
                } catch (IOException ignored) {
                    // 目录非空则保留
                }
            }
            return gone;
        } catch (IOException e) {
            return false;
        }
    }

    public boolean exists(Long projectId) {
        return Files.isRegularFile(indexPath(projectId));
    }
}
