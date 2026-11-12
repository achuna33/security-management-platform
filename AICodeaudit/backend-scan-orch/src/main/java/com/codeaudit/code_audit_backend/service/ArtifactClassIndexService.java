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

import javax.annotation.PreDestroy;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * 制品类名索引：FQCN → 完整条目路径（含嵌套记号 {@code lib/xxx.jar!/a/b/C.class}）。
 *
 * <p>构建动机：源码查看的 className→entry 解析此前每次请求都全包扫描 + 嵌套 jar 落盘
 * 临时文件，且跨依赖 jar 的简单名兜底在混淆短名（a/b/c）大量撞名时命中错误文件。
 * 本索引在首次查看时对制品做一次流式遍历（单条目加载，内存有界），之后 O(1) 查表；
 * 与扫描管线共用同一套条目路径口径（NestedArchiveEntryReader 的 {@code !} 记号）。
 *
 * <p>索引进程内缓存（制品按 uuid 命名不可变，以 路径+大小+mtime 为键）。缓存曾为
 * 4 个 / 60 分钟过期：闲置项目再次查看时，首个用户请求会同步承担全量重建
 * （实测 168MB≈0.9s、290MB/8.6 万类≈3.8s，且流式遍历期间的磁盘争用会把并发
 * 请求从 20ms 拖到秒级）。整改：
 * <ul>
 *   <li>容量 4→16、TTL 60 分钟→24 小时，显著降低重建频率；</li>
 *   <li>{@link #warmupAsync}：在「早于首次源码查看」的时机（缺陷审计页加载项目配置、
 *       扫描完成）后台预热，重建成本移出用户请求线程；</li>
 *   <li>在途构建去重：同一制品并发只跑一次流式遍历，请求线程若撞上预热中的构建
 *       直接共享同一结果，避免叠加 IO。</li>
 * </ul>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class ArtifactClassIndexService {

    private final CallGraphRuntimeConfig callGraphRuntimeConfig;

    private final Cache<String, Map<String, String>> indexCache = Caffeine.newBuilder()
            .maximumSize(16)
            .expireAfterAccess(24, TimeUnit.HOURS)
            .build();

    /** 在途构建去重：cacheKey → 构建未来（同一制品同时只跑一次流式遍历）。 */
    private final ConcurrentMap<String, CompletableFuture<Map<String, String>>> inFlightBuilds =
            new ConcurrentHashMap<>();

    /** 单线程足够（预热一次只有一个制品），且天然避免多制品并发遍历放大磁盘争用。 */
    private final ExecutorService indexBuildExecutor = Executors.newFixedThreadPool(1, runnable -> {
        Thread thread = new Thread(runnable, "artifact-index-builder");
        thread.setDaemon(true);
        return thread;
    });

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

    /**
     * 后台预热索引（不阻塞调用线程）。在「早于首次源码查看」的时机调用
     * （缺陷审计页加载项目配置、扫描完成），让秒级全量遍历发生在用户浏览
     * 漏洞列表期间，而非第一次跳转查看源码时。已缓存或已在途时为空操作。
     */
    public void warmupAsync(Path artifactPath) {
        if (artifactPath == null) {
            return;
        }
        final String cacheKey;
        try {
            cacheKey = cacheKeyOf(artifactPath);
        } catch (IOException e) {
            log.debug("制品类名索引预热跳过（缓存键读取失败）path={}: {}", artifactPath, e.getMessage());
            return;
        }
        if (indexCache.getIfPresent(cacheKey) != null || inFlightBuilds.containsKey(cacheKey)) {
            return;
        }
        inFlightBuilds.computeIfAbsent(cacheKey, key -> {
            CompletableFuture<Map<String, String>> future =
                    CompletableFuture.supplyAsync(() -> buildIndex(artifactPath), indexBuildExecutor);
            future.whenComplete((index, error) -> {
                inFlightBuilds.remove(cacheKey);
                if (error != null) {
                    log.warn("制品类名索引预热失败 path={}: {}", artifactPath, error.getMessage());
                } else if (!index.isEmpty()) {
                    indexCache.put(cacheKey, index);
                }
            });
            return future;
        });
    }

    private Map<String, String> getClassIndex(Path artifactPath) {
        try {
            String cacheKey = cacheKeyOf(artifactPath);
            return indexCache.get(cacheKey, key -> {
                // 预热已在途：直接共享同一构建结果，避免同窗口二次全量遍历叠加 IO
                CompletableFuture<Map<String, String>> inFlight = inFlightBuilds.get(cacheKey);
                if (inFlight != null) {
                    return joinInFlight(inFlight, artifactPath);
                }
                return buildIndex(artifactPath);
            });
        } catch (IOException e) {
            log.warn("制品类名索引缓存键读取失败 path={}: {}", artifactPath, e.getMessage());
            return buildIndex(artifactPath);
        }
    }

    /** 等待在途构建；构建异常时回退同步构建（调用方原本就要承担该成本）。 */
    private Map<String, String> joinInFlight(
            CompletableFuture<Map<String, String>> inFlight, Path artifactPath) {
        try {
            return inFlight.join();
        } catch (CompletionException e) {
            Throwable cause = e.getCause() != null ? e.getCause() : e;
            log.warn("制品类名索引在途构建失败，回退同步构建 path={}: {}", artifactPath, cause.getMessage());
            return buildIndex(artifactPath);
        }
    }

    private String cacheKeyOf(Path artifactPath) throws IOException {
        return artifactPath + ":" + Files.size(artifactPath)
                + ":" + Files.getLastModifiedTime(artifactPath).toMillis();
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

    @PreDestroy
    void shutdownIndexBuildExecutor() {
        indexBuildExecutor.shutdownNow();
    }
}
