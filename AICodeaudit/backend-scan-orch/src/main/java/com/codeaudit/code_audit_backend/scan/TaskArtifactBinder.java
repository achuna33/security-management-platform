package com.codeaudit.code_audit_backend.scan;

import org.springframework.util.StringUtils;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * 任务制品必须绑定本次快照路径，不能回退到项目当前上传文件。
 */
public final class TaskArtifactBinder {

    private TaskArtifactBinder() {
    }

    /**
     * @param snapshotPath 任务记录的制品路径
     * @param fallbackByFilename 仅当任务没有快照路径时，才允许按文件名解析（旧任务）
     */
    public static Path resolve(String snapshotPath, String filename, FilenameResolver fallbackByFilename) {
        if (StringUtils.hasText(snapshotPath)) {
            Path path = Paths.get(snapshotPath.trim()).normalize();
            if (Files.exists(path) && (Files.isRegularFile(path) || Files.isDirectory(path))) {
                return path;
            }
            return null;
        }
        if (fallbackByFilename == null || !StringUtils.hasText(filename)) {
            return null;
        }
        return fallbackByFilename.resolve(filename);
    }

    public interface FilenameResolver {
        Path resolve(String filename);
    }
}
