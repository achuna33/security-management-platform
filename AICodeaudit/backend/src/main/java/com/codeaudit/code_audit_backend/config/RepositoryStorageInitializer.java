package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.utils.RepositoryStoragePaths;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.annotation.PostConstruct;

/**
 * 应用启动时确保 {@code uploads/repositories} 目录存在。
 */
@Component
public class RepositoryStorageInitializer {

    @Value("${uploadFilePath:${user.dir}/uploads/}")
    private String uploadFilePath;

    @PostConstruct
    public void initRepositoriesDirectory() {
        RepositoryStoragePaths.ensureRootExists(uploadFilePath);
    }
}
