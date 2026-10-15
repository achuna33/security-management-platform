package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.scan.StreamingFileCallback;
import com.codeaudit.code_audit_backend.scan.incremental.ArtifactPathNormalizer;
import com.codeaudit.code_audit_backend.utils.archive.NestedArchiveEntryReader;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * 制品类名索引：FQCN → 完整条目路径（含嵌套记号 {@code lib/xxx.jar!/a/b/C.class}）。
 *
 * <p>构建动机：源码查看的 className→entry 解析此前每次请求都全包扫描 + 嵌套 jar 落盘
 * 临时文件，且跨依赖 jar 的简单名兜底在混淆短名（a/b/c）大量撞名时命中错误文件。
 * 本索引在首次查看时对制品做一次流式遍历（单条目加载，内存有界），之后 O(1) 查表；
 * 与扫描管线共用同一套条目路径口径（NestedArchiveEntryReader 的 {@code !} 记号）。
 *
 * <p>索引进程内缓存（制品按 uuid 命名不可变，以 路径+大小+mtime 为键）；重启后首次
 * 访问重建（300MB 级制品约数秒）。不做简单名兜底——索引语义即 FQCN 精确。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class ArtifactClassIndexService {

    private final CallGraphRuntimeConfig callGraphRuntimeConfig;

    private final Cache<String, Map<String, String>> indexCache = Caffeine.newBuilder()
            .maximumSize(4)
            .expireAfterAccess(60, TimeUnit.MINUTES)
            .build();

    /**
     * 按类名查条目路径。
     *
     * @return 完整条目路径（嵌套形如 {@code lib/foo.jar!/a/b/C.class}，顶层形如 {@code a/b/C.java}）；
     *         索引中无此 FQCN 时返回 null（调用方走原扫描兜底）
     */
    public String lookupEntry(Path artifactPath, String className) {
        if (artifactPath == null || className == null || className.trim().isEmpty()) {
            return null;
        }
        Map<String, String> index = getClassIndex(artifactPath);
        return index.get(className.trim());
    }

    /** 索引大小（可观测性/测试用）。 */
    public int indexSize(Path artifactPath) {
        return getClassIndex(artifactPath).size();
    }

    private Map<String, String> getClassIndex(Path artifactPath) {
        try {
            String cacheKey = artifactPath + ":" + Files.size(artifactPath)
                    + ":" + Files.getLastModifiedTime(artifactPath).toMillis();
            return indexCache.get(cacheKey, key -> buildIndex(artifactPath));
        } catch (IOException e) {
            log.warn("制品类名索引缓存键读取失败 path={}: {}", artifactPath, e.getMessage());
            return buildIndex(artifactPath);
        }
    }

    private Map<String, String> buildIndex(Path artifactPath) {
        Map<String, String> index = new HashMap<String, String>();
        long startedAt = System.currentTimeMillis();
        try {
            NestedArchiveEntryReader.processEntriesStreaming(
                    artifactPath.toFile(),
                    new StreamingFileCallback() {
                        @Override
                        public void onFile(String entryName, byte[] bytes) {
                            String lower = entryName.toLowerCase();
                            if (!lower.endsWith(".class") && !lower.endsWith(".java")) {
                                return;
                            }
                            String fqn = ArtifactPathNormalizer.toClassName(entryName);
                            if (fqn == null || fqn.isEmpty()) {
                                return;
                            }
                            String previous = index.get(fqn);
                            // 多个 jar 存在同名类（shaded 重复）时取最短路径，与既有 pickShortestEntry 口径一致
                            if (previous == null || entryName.length() < previous.length()) {
                                index.put(fqn, entryName);
                            }
                        }
                    },
                    callGraphRuntimeConfig.resolvedUnpackMaxDepth(),
                    256 * 1024 * 1024,
                    2L * 1024L * 1024L * 1024L);
        } catch (Exception e) {
            log.warn("制品类名索引构建失败 path={}: {}", artifactPath, e.getMessage());
            return new HashMap<String, String>();
        }
        log.info("制品类名索引构建完成 path={} classes={} elapsedMs={}",
                artifactPath, index.size(), System.currentTimeMillis() - startedAt);
        return index;
    }
}
