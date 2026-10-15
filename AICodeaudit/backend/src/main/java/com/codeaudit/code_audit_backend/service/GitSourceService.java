package com.codeaudit.code_audit_backend.service;

import java.util.List;

public interface GitSourceService {

    /** 拉取打包结果：包文件名 + 尽力拉取的依赖失败明细（空=全部成功）。 */
    final class GitFetchOutcome {
        private final String packageFilename;
        private final List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> dependencyFetchFailures;

        public GitFetchOutcome(String packageFilename,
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
     * Pull source code from Git and package it into uploads directory.
     * Git 拉取失败抛异常（换源语义，阻断保存）；依赖拉取为尽力语义——
     * 单个依赖失败不阻断，失败明细随结果返回。
     *
     * @param projectId project id
     * @param gitUrl git repository url
     * @param gitBranch target branch
     * @param credentialId credential id for private repository
     * @param fetchDependencies download dependencies (Maven/npm/Go/PHP) into
     *                          the package before zipping; manifests are
     *                          auto-detected per ecosystem; failures are
     *                          best-effort collected instead of aborting
     * @param forceRefresh skip package-reuse short-circuit (user checked
     *                          "保存时重新拉取源码")：重新执行依赖拉取并重打包
     * @return outcome: generated package filename in uploads + dependency failures
     */
    GitFetchOutcome fetchAndPackage(Long projectId, String gitUrl, String gitBranch, Long credentialId,
            boolean fetchDependencies, boolean forceRefresh);

    /**
     * List branches from remote git repository.
     *
     * @param gitUrl repository url
     * @param credentialId optional credential id for private repository
     * @return branch name list
     */
    List<String> listRemoteBranches(String gitUrl, Long credentialId);
}
