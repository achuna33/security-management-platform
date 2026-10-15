package com.codeaudit.code_audit_backend.service.impl;

import java.nio.file.Path;
import java.util.List;

/**
 * 单生态依赖拉取器：按构建清单自证适用性，把生产依赖下载到包内依赖目录
 * （Maven→target/dependency、npm→node_modules、Go/PHP→vendor），
 * 供"拉取依赖文件"开关启用后由 {@link MultiEcosystemDependencyFetcher} 编排调用。
 * <p>尽力拉取语义：返回失败明细（空=全部成功），不再抛异常阻断保存——
 * 单个依赖失败不影响其他依赖与整体打包。
 */
public interface DependencyPuller {

    /** 生态名（日志与统计用），如 maven / npm / go / composer。 */
    String ecosystem();

    /** 该目录是否适用本拉取器（按根清单文件探测，如 pom.xml / package.json / go.mod / composer.json）。 */
    boolean applies(Path sourceDir);

    /**
     * 在源码目录执行尽力依赖拉取。
     *
     * @param sourceDir 工程目录
     * @param cacheRoot 共享缓存根目录（{uploads}/.dep-cache，随 uploads 卷持久化；各生态自建子目录）
     * @return 失败明细（空=全部成功）；执行层错误（工具链缺失/超时）也转为单条失败记录
     */
    List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> pull(Path sourceDir, Path cacheRoot);
}
