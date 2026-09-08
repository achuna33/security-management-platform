package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
@Slf4j
public class CallGraphBuildStateService {

    public static final String STATUS_RUNNING = "running";
    public static final String STATUS_SUCCESS = "success";
    public static final String STATUS_PARTIAL = "partial";
    public static final String STATUS_FAILED = "failed";

    private static final int MAX_ERROR_LENGTH = 4000;

    private final ProjectConfigRepository projectConfigRepository;

    public void markRunning(Long projectId, String graphBuildId) {
        ProjectConfig config = findConfig(projectId);
        if (config == null) {
            return;
        }
        config.setCallGraphBuildStatus(STATUS_RUNNING);
        config.setCallGraphBuildId(graphBuildId);
        config.setCallGraphBuildStartedAt(LocalDateTime.now());
        config.setCallGraphBuildFinishedAt(null);
        config.setCallGraphBuildError(null);
        config.setCallGraphContentSha256(null);
        config.setCallGraphCacheMetadataJson(null);
        projectConfigRepository.save(config);
    }

    public void markFinished(Long projectId, String graphBuildId, CallGraphParseStats stats) {
        ProjectConfig config = findConfig(projectId);
        if (config == null) {
            return;
        }
        boolean complete = stats != null && stats.isComplete();
        config.setCallGraphBuildStatus(complete ? STATUS_SUCCESS : STATUS_PARTIAL);
        config.setCallGraphBuildId(graphBuildId);
        config.setCallGraphBuildFinishedAt(LocalDateTime.now());
        config.setCallGraphBuildError(complete ? null : truncate("调用图解析不完整: "
                + (stats != null ? stats.toLogLine() : "stats=null")));
        if (!complete) {
            config.setCallGraphContentSha256(null);
            config.setCallGraphCacheMetadataJson(null);
        }
        projectConfigRepository.save(config);
    }

    public void markFailed(Long projectId, String graphBuildId, Throwable failure) {
        ProjectConfig config = findConfig(projectId);
        if (config == null) {
            return;
        }
        config.setCallGraphBuildStatus(STATUS_FAILED);
        config.setCallGraphBuildId(graphBuildId);
        config.setCallGraphBuildFinishedAt(LocalDateTime.now());
        config.setCallGraphBuildError(truncate(failure != null ? failure.getMessage() : "unknown failure"));
        config.setCallGraphContentSha256(null);
        config.setCallGraphCacheMetadataJson(null);
        projectConfigRepository.save(config);
    }

    private ProjectConfig findConfig(Long projectId) {
        if (projectId == null) {
            return null;
        }
        ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
        if (config == null) {
            log.warn("调用图构建状态更新跳过：projectConfig 不存在 projectId={}", projectId);
        }
        return config;
    }

    private static String truncate(String value) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        return value.length() <= MAX_ERROR_LENGTH ? value : value.substring(0, MAX_ERROR_LENGTH);
    }
}
