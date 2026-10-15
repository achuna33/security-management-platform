package com.codeaudit.code_audit_backend.service.impl;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

/**
 * 多生态依赖拉取编排器：在源码根目录与含构建清单的一级子目录（zip 外层包一层、
 * 前后端分离 monorepo）自动识别 Maven/npm/Go/PHP 清单并执行各拉取器；
 * polyglot 仓库多生态同跑。任一生态失败抛 IllegalStateException（保存配置硬失败）。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class MultiEcosystemDependencyFetcher {

    /** 一级子目录扫描上限：防止超大 monorepo 逐目录拉取失控。 */
    static final int MAX_MANIFEST_DIRS = 10;

    private final List<DependencyPuller> pullers;

    /**
     * 对源码目录执行尽力依赖拉取（无任何适用清单时记日志跳过）。
     * <p>尽力语义：单个依赖/生态失败不阻断其余——全部失败转为失败明细返回，不再抛异常。
     *
     * @param sourceDir 源码根目录（Git 检出目录或上传包解压目录）
     * @param cacheRoot 共享缓存根目录（{uploads}/.dep-cache，随 uploads 卷持久化）
     * @return 失败明细聚合（空=全部成功或无需拉取）
     */
    public List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> fetchDependencies(
            Path sourceDir, Path cacheRoot) {
        List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> failures =
                new ArrayList<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO>();
        if (sourceDir == null || !Files.isDirectory(sourceDir)) {
            return failures;
        }
        List<Path> manifestDirs = manifestDirs(sourceDir);
        if (manifestDirs.isEmpty()) {
            log.info("Dependency fetch skipped: no supported manifests (pom.xml/package.json/go.mod/composer.json) under {}", sourceDir);
            return failures;
        }
        for (Path dir : manifestDirs) {
            for (DependencyPuller puller : pullers) {
                if (puller.applies(dir)) {
                    log.info("Dependency fetch start ecosystem={} dir={}", puller.ecosystem(), dir);
                    List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> result =
                            puller.pull(dir, cacheRoot);
                    if (result != null && !result.isEmpty()) {
                        failures.addAll(result);
                    }
                }
            }
        }
        return failures;
    }

    /** 根目录 + 含任一清单的 depth-1 子目录（目录名排序保证确定性）。 */
    List<Path> manifestDirs(Path sourceDir) {
        List<Path> dirs = new ArrayList<Path>();
        boolean rootHasManifest = false;
        for (DependencyPuller puller : pullers) {
            if (puller.applies(sourceDir)) {
                rootHasManifest = true;
                break;
            }
        }
        if (rootHasManifest) {
            dirs.add(sourceDir);
        }
        try (Stream<Path> children = Files.list(sourceDir)) {
            children.filter(Files::isDirectory)
                    .filter(this::containsManifest)
                    .sorted(Comparator.comparing(Path::getFileName, Comparator.nullsLast(Comparator.naturalOrder())))
                    .limit(rootHasManifest ? MAX_MANIFEST_DIRS - 1 : MAX_MANIFEST_DIRS)
                    .forEach(dirs::add);
        } catch (IOException ex) {
            log.warn("Dependency fetch manifest scan failed under {}: {}", sourceDir, ex.getMessage());
        }
        return dirs;
    }

    private boolean containsManifest(Path dir) {
        for (DependencyPuller puller : pullers) {
            if (puller.applies(dir)) {
                return true;
            }
        }
        return false;
    }
}
