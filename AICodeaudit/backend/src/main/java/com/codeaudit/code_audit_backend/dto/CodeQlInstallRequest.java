package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/**
 * 触发 CodeQL CLI 安装时的可选参数（zip 服务器路径）。
 */
@Data
public class CodeQlInstallRequest {
    /**
     * 官方 CLI zip 的绝对路径；为空则使用配置项 codeql.install.zip-path。
     */
    private String zipPath;
}
