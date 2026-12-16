package com.codeaudit.code_audit_backend.service;

import java.util.List;

/**
 * SVN 源码拉取：与 GitSourceService 同构（缓存复用/依赖尽力拉取/换 uuid 打包/FileInfo 同步），
 * 供「检测方式=SVN拉取」使用。版本路径沿用 GitConfig.branchName 列存储（trunk / branches/x / tags/x）。
 */
public interface SvnSourceService {

    /** 拉取打包结果：包文件名 + 尽力拉取的依赖失败明细（空=全部成功）。 */
    final class SvnFetchOutcome {
        private final String packageFilename;
        private final List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> dependencyFetchFailures;

        public SvnFetchOutcome(String packageFilename,
                List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> dependencyFetchFailures) {
            this.packageFilename = packageFilename;
            this.dependencyFetchFailures = dependencyFetchFailures != null
                    ? dependencyFetchFailures
                    : java.util.Collections.<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO>emptyList();
        }

        public String getPackageFilename() {
            return packageFilename;
        }

        public List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> getDependencyFetchFailures() {
            return dependencyFetchFailures;
        }
    }

    /**
     * 从 SVN 检出源码并打包进 uploads 目录。
     * 拉取失败抛异常（换源语义，阻断保存）；依赖拉取为尽力语义。
     *
     * @param projectId       project id
     * @param svnUrl          SVN 仓库根地址（http(s):// 或 svn://）
     * @param svnPath         版本路径（trunk / branches/x / tags/x；空默认 trunk）
     * @param credentialId    凭证 id（仅 PASSWORD 类；可 null）
     * @param fetchDependencies 打包前拉取依赖（尽力语义）
     * @param forceRefresh    跳过包复用短路（用户勾选"保存时重新拉取源码"）
     */
    SvnFetchOutcome fetchAndPackage(Long projectId, String svnUrl, String svnPath, Long credentialId,
            boolean fetchDependencies, boolean forceRefresh);

    /** 本地源码缓存不可用（工作副本/元数据缺失），调用方应回退远程拉取。 */
    class LocalCacheUnavailableException extends IllegalStateException {

        private static final long serialVersionUID = 1L;

        public LocalCacheUnavailableException(String message) {
            super(message);
        }
    }

    /**
     * 仅依赖口径变化时的重打包：SVN 指针未变，用本地缓存工作副本 →（可选）拉依赖 → 重打包，
     * 全程不访问 SVN 远程。缓存不可用抛 {@link LocalCacheUnavailableException}。
     */
    SvnFetchOutcome repackageFromLocalCache(Long projectId, String svnUrl, String svnPath,
            boolean fetchDependencies);

    /**
     * 列举仓库根下的版本路径（trunk、branches/*、tags/*），供前端版本路径候选。
     */
    List<String> listVersionPaths(String svnUrl, Long credentialId);
}
