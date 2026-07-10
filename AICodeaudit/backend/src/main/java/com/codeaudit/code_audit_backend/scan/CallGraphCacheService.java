package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.neo4j.repository.MethodRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

/**
 * 调用图增量复用：制品 contentSha256 与解包层数均未变且 Neo4j 中已有图数据时跳过重解析。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class CallGraphCacheService {

    private final ProjectConfigRepository projectConfigRepository;
    private final MethodRepository methodRepository;
    private final CallGraphRuntimeConfig callGraphRuntimeConfig;

    @Value("${scan.callgraph.reuse-enabled:true}")
    private boolean reuseEnabled;

    public boolean canReuseCallGraph(Long projectId, String currentSha256) {
        if (!reuseEnabled || projectId == null) {
            return false;
        }
        if (!StringUtils.hasText(currentSha256)) {
            return false;
        }
        ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
        if (config == null || !StringUtils.hasText(config.getCallGraphContentSha256())) {
            return false;
        }
        int unpackDepth = callGraphRuntimeConfig.resolvedUnpackMaxDepth();
        String fingerprint = buildCallGraphFingerprint(currentSha256, unpackDepth, config);
        String stored = config.getCallGraphContentSha256().trim();
        if (!fingerprint.equalsIgnoreCase(stored)
                && !(unpackDepth == 1 && stored.equalsIgnoreCase(currentSha256.trim()))) {
            return false;
        }
        Long count = methodRepository.countMethodsByProjectId(projectId);
        boolean reusable = count != null && count.longValue() > 0L;
        if (reusable) {
            log.info("调用图可复用 projectId={} fingerprint={} methodNodes={}", projectId, fingerprint, count);
        }
        return reusable;
    }

    public void markCallGraphBuilt(Long projectId, String contentSha256) {
        if (projectId == null || !StringUtils.hasText(contentSha256)) {
            return;
        }
        ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
        if (config == null) {
            log.warn("markCallGraphBuilt: projectConfig 不存在 projectId={}", projectId);
            return;
        }
        int unpackDepth = callGraphRuntimeConfig.resolvedUnpackMaxDepth();
        config.setCallGraphContentSha256(buildCallGraphFingerprint(contentSha256, unpackDepth, config));
        projectConfigRepository.save(config);
        log.info("已记录调用图指纹 projectId={} unpackDepth={} sha256={}", projectId, unpackDepth, contentSha256);
    }

    static String buildCallGraphFingerprint(String contentSha256, int unpackDepth) {
        return contentSha256.trim().toLowerCase() + ":unpack:" + Math.max(1, unpackDepth);
    }

    static String buildCallGraphFingerprint(String contentSha256, int unpackDepth, ProjectConfig config) {
        return buildCallGraphFingerprint(contentSha256, unpackDepth)
                + ":cfg:" + buildCallGraphConfigHash(config);
    }

    private static String buildCallGraphConfigHash(ProjectConfig config) {
        String blacklist = config != null && config.getUnzipFileBlacklist() != null
                ? config.getUnzipFileBlacklist().trim().replace("\r\n", "\n").replace('\r', '\n')
                : "";
        String raw = "deps=" + (config != null && Boolean.TRUE.equals(config.getScanDependencies()))
                + "|sca=" + (config != null && Boolean.TRUE.equals(config.getScanComponentVulnerabilities()))
                + "|blacklist=" + blacklist;
        String hash = Integer.toHexString(raw.hashCode());
        return ("00000000" + hash).substring(hash.length());
    }

    public void invalidateCallGraph(Long projectId) {
        if (projectId == null) {
            return;
        }
        ProjectConfig config = projectConfigRepository.findByProjectId(projectId);
        if (config == null || !StringUtils.hasText(config.getCallGraphContentSha256())) {
            return;
        }
        config.setCallGraphContentSha256(null);
        projectConfigRepository.save(config);
        log.info("已清除调用图缓存标记 projectId={}", projectId);
    }
}
