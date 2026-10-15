package com.codeaudit.code_audit_backend.service;

/**
 * 上传包依赖拉取服务：本地上传 zip 在"拉取依赖文件"开关开启时，
 * 解压→按清单拉依赖→重打包为新制品（换 uuid 并同步 FileInfo，保证完整性校验口径一致）；
 * 开关关闭时若存在旧加工品则还原源上传包。
 * <p>尽力拉取语义：依赖失败不阻断加工，失败明细随结果返回。
 */
public interface UploadedDependencyPackageService {

    /** 加工结果：包文件名 + 尽力拉取的依赖失败明细（空=全部成功/未开启）。 */
    final class ProcessOutcome {
        private final String packageFilename;
        private final java.util.List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> dependencyFetchFailures;

        public ProcessOutcome(String packageFilename,
                java.util.List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> dependencyFetchFailures) {
            this.packageFilename = packageFilename;
            this.dependencyFetchFailures = dependencyFetchFailures != null
                    ? dependencyFetchFailures
                    : java.util.Collections.<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO>emptyList();
        }

        public String getPackageFilename() {
            return packageFilename;
        }

        public java.util.List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> getDependencyFetchFailures() {
            return dependencyFetchFailures;
        }
    }

    /**
     * @param projectId             项目 ID
     * @param fileUuidWithExtension 上传制品文件名（uuid.zip 形式；其他格式原样返回）
     * @param fetchDependencies     是否拉取依赖
     * @return outcome: 实际应挂到 ProjectConfig.fileUuid 的文件名（带扩展名）+ 依赖失败明细
     */
    ProcessOutcome ensureProcessed(Long projectId, String fileUuidWithExtension, boolean fetchDependencies);
}
