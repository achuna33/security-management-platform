package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptions;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

/**
 * 调用图缓存只复用相同制品、相同建图语义且具有完整解析证据的图。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class CallGraphCacheService {

    private static final String FINGERPRINT_PREFIX = "cg:v2:";

    /**
     * 建图器版本（TODO-198）：参与复用指纹哈希。解析器算法、边建模、类名消歧等
     * 建图语义变更时必须递增本版本，否则同制品存量图在分析器升级后永不重建。
     */
    static final String GRAPH_BUILDER_VERSION = "v1-2026-11-06";

    private final ProjectConfigRepository projectConfigRepository;
    private final MethodRepository methodRepository;
    private final CallGraphSemanticProfileProvider semanticProfileProvider;
    private final ObjectMapper objectMapper;

    @Value("${scan.callgraph.reuse-enabled:true}")
    private boolean reuseEnabled;

    /** 兼容旧调用方；语义配置从项目配置和当前运行时环境解析。 */
    public boolean canReuseCallGraph(Long projectId, String currentSha256) {
        return canReuseCallGraph(projectId, currentSha256, null);
    }

    public boolean canReuseCallGraph(Long projectId,
                                     String currentSha256,
                                     ScanOptions scanOptions) {
        if (!reuseEnabled || projectId == null || !StringUtils.hasText(currentSha256)) {
            return false;
        }
        ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
        if (config == null
                || !StringUtils.hasText(config.getCallGraphContentSha256())
                || !StringUtils.hasText(config.getCallGraphCacheMetadataJson())) {
            return false;
        }
        if (!CallGraphBuildStateService.STATUS_SUCCESS.equals(config.getCallGraphBuildStatus())) {
            log.warn("调用图构建状态为 {}，禁止复用 projectId={}",
                    config.getCallGraphBuildStatus(), projectId);
            return false;
        }
        String stored = config.getCallGraphContentSha256().trim();
        if (!stored.startsWith(FINGERPRINT_PREFIX)) {
            log.info("调用图缓存使用旧指纹，执行一次性失效 projectId={} fingerprint={}", projectId, stored);
            return false;
        }
        try {
            CallGraphSemanticProfile profile = semanticProfileProvider.resolve(scanOptions, config);
            String expected = buildCallGraphFingerprint(currentSha256, profile);
            if (!expected.equalsIgnoreCase(stored)) {
                return false;
            }
            CallGraphCacheMetadata metadata = objectMapper.readValue(
                    config.getCallGraphCacheMetadataJson(), CallGraphCacheMetadata.class);
            if (!metadata.reusableWith(profile)) {
                log.info("调用图缓存元数据不完整或语义不匹配，禁止复用 projectId={}", projectId);
                return false;
            }
            Long count = methodRepository.countMethodsByProjectId(projectId);
            boolean reusable = count != null && count.longValue() > 0L;
            if (reusable) {
                log.info("调用图可复用 projectId={} fingerprint={} methodNodes={}",
                        projectId, expected, count);
            }
            return reusable;
        } catch (Exception e) {
            log.warn("调用图缓存语义或元数据校验失败，禁止复用 projectId={}: {}",
                    projectId, e.getMessage());
            return false;
        }
    }

    /**
     * 旧入口无法提供解析完整性证据，保留签名但不再创建可复用基线。
     */
    @Deprecated
    public boolean markCallGraphBuilt(Long projectId, String contentSha256) {
        invalidateCallGraph(projectId);
        log.warn("markCallGraphBuilt 缺少 CallGraphParseStats，已拒绝记录调用图基线 projectId={}", projectId);
        return false;
    }

    public boolean markCallGraphBuiltIfComplete(Long projectId,
                                                String contentSha256,
                                                CallGraphParseStats stats) {
        return markCallGraphBuiltIfComplete(projectId, contentSha256, stats, null);
    }

    public boolean markCallGraphBuiltIfComplete(Long projectId,
                                                String contentSha256,
                                                CallGraphParseStats stats,
                                                ScanOptions scanOptions) {
        if (stats == null || !stats.isComplete()) {
            invalidateCallGraph(projectId);
            log.warn("调用图不完整，不记录复用指纹 projectId={} stats={}",
                    projectId, stats != null ? stats.toLogLine() : "null");
            return false;
        }
        if (projectId == null || !StringUtils.hasText(contentSha256)) {
            return false;
        }
        ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
        if (config == null) {
            log.warn("markCallGraphBuiltIfComplete: projectConfig 不存在 projectId={}", projectId);
            return false;
        }
        try {
            CallGraphSemanticProfile profile = semanticProfileProvider.resolve(scanOptions, config);
            CallGraphCacheMetadata metadata = CallGraphCacheMetadata.complete(profile, stats);
            config.setCallGraphContentSha256(buildCallGraphFingerprint(contentSha256, profile));
            config.setCallGraphCacheMetadataJson(objectMapper.writeValueAsString(metadata));
            config.setCallGraphBuildStatus(CallGraphBuildStateService.STATUS_SUCCESS);
            config.setCallGraphBuildFinishedAt(java.time.LocalDateTime.now());
            config.setCallGraphBuildError(null);
            projectConfigRepository.save(config);
            log.info("已记录调用图语义指纹 projectId={} unpackDepth={} profile={}",
                    projectId, profile.getEffectiveUnpackDepth(), profile.getFingerprint());
            return true;
        } catch (Exception e) {
            config.setCallGraphContentSha256(null);
            config.setCallGraphCacheMetadataJson(null);
            projectConfigRepository.save(config);
            log.error("调用图完整但缓存元数据保存失败 projectId={}: {}", projectId, e.getMessage(), e);
            return false;
        }
    }

    static String buildCallGraphFingerprint(String contentSha256,
                                            CallGraphSemanticProfile profile) {
        if (!StringUtils.hasText(contentSha256) || profile == null) {
            throw new IllegalArgumentException("contentSha256 和 semanticProfile 不能为空");
        }
        String input = GRAPH_BUILDER_VERSION + "\n"
                + contentSha256.trim().toLowerCase() + "\n" + profile.getCanonical();
        return FINGERPRINT_PREFIX + CallGraphSemanticProfile.sha256(input);
    }

    public void invalidateCallGraph(Long projectId) {
        if (projectId == null) {
            return;
        }
        ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
        if (config == null
                || (!StringUtils.hasText(config.getCallGraphContentSha256())
                && !StringUtils.hasText(config.getCallGraphCacheMetadataJson()))) {
            return;
        }
        config.setCallGraphContentSha256(null);
        config.setCallGraphCacheMetadataJson(null);
        projectConfigRepository.save(config);
        log.info("已清除调用图缓存标记和元数据 projectId={}", projectId);
    }
}
