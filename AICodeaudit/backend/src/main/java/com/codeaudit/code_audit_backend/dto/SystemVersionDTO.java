package com.codeaudit.code_audit_backend.dto;

/**
 * 「关于」页展示的版本信息（只读）。版本取自运行 jar 的 MANIFEST（缺失时退回 Maven pom.properties），
 * 构建时间取 jar 文件的修改时间；取不到时各字段为 null，前端显示占位符而不是报错。
 */
public class SystemVersionDTO {

    /** 构件标识，例如 code-audit-backend */
    private String artifact;
    /** 后端版本，例如 2026.11-SNAPSHOT */
    private String version;
    /** 后端构件的构建时间（ISO-8601，服务器本地时区） */
    private String buildTime;

    public String getArtifact() {
        return artifact;
    }

    public void setArtifact(String artifact) {
        this.artifact = artifact;
    }

    public String getVersion() {
        return version;
    }

    public void setVersion(String version) {
        this.version = version;
    }

    public String getBuildTime() {
        return buildTime;
    }

    public void setBuildTime(String buildTime) {
        this.buildTime = buildTime;
    }
}
