package com.codeaudit.code_audit_backend.engine.install;

/**
 * 引擎安装命令 Agent 端点路径与常量。SecurityConfig 的 permitAll 与控制器保持对齐：
 * 鉴权即路径中的一次性 token（resolveActive 校验状态与有效期），无需独立 filter。
 */
public final class EngineInstallPaths {

    public static final String PREFIX = "/internal/engine-install";

    public static final String BOOTSTRAP = PREFIX + "/{token}/bootstrap.sh";
    public static final String CONFIG = PREFIX + "/{token}/config";
    public static final String PACKAGE = PREFIX + "/{token}/package";
    public static final String REPORT = PREFIX + "/{token}/report";

    private EngineInstallPaths() {
    }
}
