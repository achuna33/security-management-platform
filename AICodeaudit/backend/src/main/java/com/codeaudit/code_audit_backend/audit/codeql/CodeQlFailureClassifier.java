package com.codeaudit.code_audit_backend.audit.codeql;

import java.util.Locale;

/**
 * 对 CodeQL 扫描失败做基于日志特征的轻量归因，便于快速定位问题。
 */
public final class CodeQlFailureClassifier {

    public enum FailureCode {
        DOCKER_PLATFORM_MISMATCH,
        DOCKER_PERMISSION_DENIED,
        LOCAL_AUTOBUILD_UNDETECTED,
        UPLOAD_ARCHIVE_NOT_FOUND,
        RUNNER_NOT_FOUND,
        UNKNOWN
    }

    public static final class FailureDiagnosis {
        private final FailureCode code;
        private final String summary;
        private final String suggestion;
        private final String matchedSignal;

        public FailureDiagnosis(FailureCode code, String summary, String suggestion, String matchedSignal) {
            this.code = code;
            this.summary = summary;
            this.suggestion = suggestion;
            this.matchedSignal = matchedSignal;
        }

        public FailureCode getCode() {
            return code;
        }

        public String getSummary() {
            return summary;
        }

        public String getSuggestion() {
            return suggestion;
        }

        public String getMatchedSignal() {
            return matchedSignal;
        }
    }

    private CodeQlFailureClassifier() {
    }

    public static FailureDiagnosis diagnose(Throwable t) {
        String all = flattenMessage(t);
        String lower = all.toLowerCase(Locale.ROOT);

        if (contains(lower, "requested image's platform", "does not match the detected host platform")) {
            return new FailureDiagnosis(
                    FailureCode.DOCKER_PLATFORM_MISMATCH,
                    "Docker 镜像平台与宿主平台不匹配，CodeQL 容器可能无法正常启动。",
                    "为 docker 运行指定匹配的平台或切换可用镜像；若当前主机为 ARM，可先切换到 local runner 验证链路。",
                    "requested image's platform ... does not match the detected host platform");
        }
        if (contains(lower, "setup.py: permission denied")
                || contains(lower, "permission denied", "error 126")) {
            return new FailureDiagnosis(
                    FailureCode.DOCKER_PERMISSION_DENIED,
                    "CodeQL 容器初始化脚本执行权限不足，docker runner 启动失败。",
                    "检查容器镜像兼容性与启动脚本权限；优先验证镜像/平台匹配，再检查容器运行用户与安全策略。",
                    "setup.py: Permission denied / Error 126");
        }
        if (contains(lower, "could not detect a suitable build command")) {
            return new FailureDiagnosis(
                    FailureCode.LOCAL_AUTOBUILD_UNDETECTED,
                    "local runner 的 autobuild 未找到可执行构建命令。",
                    "上传包含源码与构建文件的工程包（pom.xml/gradle 等），或提供显式构建命令。",
                    "Could not detect a suitable build command");
        }
        if (contains(lower, "uploaded archive not found")
                || contains(lower, "filenotfoundexception")
                || contains(lower, "no such file or directory")) {
            return new FailureDiagnosis(
                    FailureCode.UPLOAD_ARCHIVE_NOT_FOUND,
                    "上传代码包路径不可达或路径解析异常（常见于 upload 路径配置与工作目录不一致）。",
                    "核对 uploadFilePath/UPLOAD_FILE_PATH，建议使用绝对路径并确认文件真实存在。",
                    "Uploaded archive not found / FileNotFoundException");
        }
        if (contains(lower, "runner_not_found: codeql cli is not executable")) {
            return new FailureDiagnosis(
                    FailureCode.RUNNER_NOT_FOUND,
                    "本地 CodeQL CLI 不可执行或路径错误。",
                    "检查 codeql.cli.path 是否正确，确认 codeql 二进制存在并有执行权限。",
                    "RUNNER_NOT_FOUND");
        }
        return new FailureDiagnosis(
                FailureCode.UNKNOWN,
                "未命中已知故障特征，需要结合完整日志人工排查。",
                "优先检查 runner 模式、上传包内容、docker 平台与 codeql cli 可执行性。",
                "N/A");
    }

    private static boolean contains(String text, String... needles) {
        for (String n : needles) {
            if (text == null || !text.contains(n)) {
                return false;
            }
        }
        return true;
    }

    private static String flattenMessage(Throwable t) {
        StringBuilder sb = new StringBuilder();
        Throwable cur = t;
        while (cur != null) {
            if (cur.getMessage() != null) {
                sb.append(cur.getMessage()).append('\n');
            }
            cur = cur.getCause();
        }
        return sb.toString();
    }
}
